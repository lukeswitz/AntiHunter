// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "fpv.h"

#if AH_FPV

#include "ah_json.h"
#include "ah_network.h"
#include "detect.h"
#include "fpv_logic.h"
#include "hardware.h"
#include "main.h"
#include "scanner.h"
#include "sd_store.h"
#if AH_WEB_UI
#include "web_api.h"
#endif

#include <SPI.h>
#include <driver/gpio.h>
#include <driver/parlio_rx.h>
#include <esp_heap_caps.h>
#include <esp_rom_gpio.h>
#include <esp_wifi.h>
#include <memory>
#include <new>
#include <soc/gpio_reg.h>
#include <soc/gpio_sig_map.h>

extern "C" {
void phy_disable_agc(void);
void phy_rfagc_disable(void);
void phy_wifi_fbw_sel(uint32_t val);
void phy_force_rx_gain(bool enable, uint8_t gainIdx);
void phy_set_freq(uint16_t freqMhz, int offset);
const uint8_t *chm_get_current_channel(void);
}

extern std::atomic<bool> scanning;
extern std::atomic<bool> stopRequested;

namespace {

struct RegOp {
    uint32_t addr;
    uint32_t keep;
    uint32_t set;
};

constexpr RegOp kTapOps[] = {
    {0x60095004u, 0xfffef0ffu, 0x00010000u},
    {0x600a08ccu, 0xff87ffffu, 0x00000000u},
    {0x600a70b8u, 0xfffffff8u, 0x00000001u},
    {0x600a9c04u, 0x00000000u, 0xffffffffu},
    {0x600a0800u, 0xffffffffu, 0x00000004u},
    {0x600a20b4u, 0xfffffffeu, 0x00000000u},
    {0x600a9018u, 0xff03ffffu, 0x006c0000u},
    {0x600a9018u, 0xfffc0fffu, 0x0001a000u},
    {0x600a9018u, 0xfffff03fu, 0x00000640u},
    {0x600a9018u, 0xffffffc0u, 0x01000018u},
    {0x600a9008u, 0xfe01ffffu, 0x00060000u},
};

constexpr uint32_t kRegTapCtrl = 0x600a9004u;
constexpr uint32_t kTapEnable = 0x80000000u;
constexpr uint32_t kTapStartDone = 0x000c0000u;
constexpr uint32_t kTapFirst = 0x00020000u;
constexpr uint32_t kTapLenMask = 0x0001ffffu;
constexpr uint32_t kTapLen = 16384u;

struct RegField {
    uint32_t addr;
    uint32_t mask;
};

constexpr RegField kTouched[] = {
    {0x60095004u, 0x00010f00u}, {0x600a08ccu, 0x00780000u}, {0x600a70b8u, 0x00000007u}, {0x600a9c04u, 0xffffffffu},
    {0x600a0800u, 0x00000004u}, {0x600a20b4u, 0x00000001u}, {0x600a9018u, 0x01ffffffu}, {0x600a9008u, 0x01fe0000u},
    {kRegTapCtrl, 0xffffffffu}, {0x600a0874u, 0x003f0000u}, {0x600a702cu, 0xff800000u}, {0x600a7030u, 0xe0000000u},
    {0x600a705cu, 0xffffffffu}, {0x600a284cu, 0xf7080000u},
};
constexpr size_t kTouchedCount = sizeof(kTouched) / sizeof(kTouched[0]);

constexpr uint8_t kRxGainIdx = 52;

struct Lane {
    uint8_t pin;
    uint8_t diag;
    bool sdBus;
};

constexpr Lane kLanes[8] = {
    {27, 6, false}, {SD_CLK_PIN, 7, true},   {5, 8, false},  {2, 9, false},
    {28, 16, false}, {SD_MOSI_PIN, 17, true}, {26, 18, false}, {3, 19, false},
};

constexpr size_t kCaptureBytes = 512;
constexpr size_t kCaptureSkip = 32;
constexpr uint8_t kCapturesPerChannel = 2;
constexpr uint32_t kSettleMs = 4;
constexpr uint32_t kLookGapMs = 2;
constexpr uint32_t kChannelMs = 14;
constexpr uint32_t kVisitMarginMs = 30;
constexpr uint32_t kTuneWaitMs = 250;
constexpr uint32_t kLeaveWaitMs = 100;
constexpr uint32_t kShortHomeMs = 30;
constexpr uint8_t kMaxVisitTries = 5;
constexpr uint8_t kMaxBadSweeps = 5;
constexpr UBaseType_t kScanPriority = 4;

inline volatile uint32_t &reg(uint32_t addr) { return *reinterpret_cast<volatile uint32_t *>(static_cast<uintptr_t>(addr)); }
inline uint32_t outSelReg(uint8_t pin) { return GPIO_FUNC0_OUT_SEL_CFG_REG + 4u * pin; }

class SdBusHold {
public:
    SdBusHold() {
        SPI.beginTransaction(SPISettings(sdMountedHz, MSBFIRST, SPI_MODE0));
        digitalWrite(SD_CS_PIN, HIGH);
    }
    ~SdBusHold() { SPI.endTransaction(); }
    SdBusHold(const SdBusHold &) = delete;
    SdBusHold &operator=(const SdBusHold &) = delete;
};

class LaneDrive {
public:
    explicit LaneDrive(const SdBusHold &) {
        for (size_t i = 0; i < 8; i++) {
            const Lane &l = kLanes[i];
            sel_[i] = REG_READ(outSelReg(l.pin));
            driven_[i] = (REG_READ(GPIO_ENABLE_REG) >> l.pin) & 1u;
            esp_rom_gpio_connect_out_signal(l.pin, MODEM_DIAG0_IDX + l.diag, false, false);
        }
    }
    ~LaneDrive() {
        for (size_t i = 0; i < 8; i++) {
            const Lane &l = kLanes[i];
            if (!l.sdBus) gpio_output_disable(static_cast<gpio_num_t>(l.pin));
            REG_WRITE(outSelReg(l.pin), sel_[i]);
            if (l.sdBus && !driven_[i]) REG_WRITE(GPIO_ENABLE_W1TC_REG, 1u << l.pin);
        }
    }
    LaneDrive(const LaneDrive &) = delete;
    LaneDrive &operator=(const LaneDrive &) = delete;

private:
    uint32_t sel_[8];
    bool driven_[8];
};

class Receiver {
public:
    ~Receiver() { stop(); }

    bool start() {
        for (const Lane &l : kLanes) {
            if (l.sdBus) continue;
            gpio_config_t cfg = {};
            cfg.pin_bit_mask = 1ULL << l.pin;
            cfg.mode = GPIO_MODE_INPUT;
            if (gpio_config(&cfg) != ESP_OK) return false;
        }
        lanesReady_ = true;
        parlio_rx_unit_config_t cfg = {};
        cfg.trans_queue_depth = 1;
        cfg.max_recv_size = kCaptureBytes;
        cfg.dma_burst_size = 32;
        cfg.data_width = 8;
        cfg.clk_src = PARLIO_CLK_SRC_DEFAULT;
        cfg.exp_clk_freq_hz = 40000000u;
        cfg.clk_in_gpio_num = GPIO_NUM_NC;
        cfg.clk_out_gpio_num = GPIO_NUM_NC;
        cfg.valid_gpio_num = GPIO_NUM_NC;
        for (size_t i = 0; i < 8; i++) cfg.data_gpio_nums[i] = static_cast<gpio_num_t>(kLanes[i].pin);
        cfg.flags.free_clk = 1;
        if (parlio_new_rx_unit(&cfg, &rx_) != ESP_OK) return false;
        parlio_rx_soft_delimiter_config_t dc = {};
        dc.sample_edge = PARLIO_SAMPLE_EDGE_POS;
        dc.bit_pack_order = PARLIO_BIT_PACK_ORDER_LSB;
        dc.eof_data_len = kCaptureBytes;
        if (parlio_new_rx_soft_delimiter(&dc, &delim_) != ESP_OK) return false;
        buf_ = static_cast<uint8_t *>(heap_caps_aligned_alloc(64, kCaptureBytes, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
        if (!buf_ || parlio_rx_unit_enable(rx_, false) != ESP_OK) return false;
        enabled_ = true;
        return parlio_rx_soft_delimiter_start_stop(rx_, delim_, true) == ESP_OK;
    }

    void stop() {
        if (enabled_) parlio_rx_unit_disable(rx_);
        if (delim_) parlio_del_rx_delimiter(delim_);
        if (rx_) parlio_del_rx_unit(rx_);
        heap_caps_free(buf_);
        enabled_ = false;
        delim_ = nullptr;
        rx_ = nullptr;
        buf_ = nullptr;
        if (!lanesReady_) return;
        lanesReady_ = false;
        for (const Lane &l : kLanes) {
            if (l.sdBus) continue;
            gpio_config_t cfg = {};
            cfg.pin_bit_mask = 1ULL << l.pin;
            cfg.mode = GPIO_MODE_DISABLE;
            gpio_config(&cfg);
        }
    }

    fpv::Measure measure(const SdBusHold &bus) {
        fpv::Measure sum = {false, true, 0, 0};
        uint32_t level = 0;
        uint32_t coherence = 0;
        uint8_t n = 0;
        const LaneDrive lanes(bus);
        for (uint8_t k = 0; k < kCapturesPerChannel; k++) {
            if (!capture()) {
                errors++;
                continue;
            }
            const fpv::Measure m = fpv::measureIq(buf_ + kCaptureSkip, kCaptureBytes - kCaptureSkip);
            if (!m.quiet) sum.quiet = false;
            level += m.level;
            coherence += m.coherence;
            n++;
        }
        if (!n) return sum;
        sum.valid = true;
        sum.level = (uint8_t)(level / n);
        sum.coherence = (uint8_t)(coherence / n);
        return sum;
    }

    uint32_t errors = 0;

private:
    parlio_rx_unit_handle_t rx_ = nullptr;
    parlio_rx_delimiter_handle_t delim_ = nullptr;
    uint8_t *buf_ = nullptr;
    bool enabled_ = false;
    bool lanesReady_ = false;

    bool capture() {
        parlio_receive_config_t rc = {};
        rc.delimiter = delim_;
        if (parlio_rx_unit_receive(rx_, buf_, kCaptureBytes, &rc) == ESP_OK &&
            parlio_rx_unit_wait_all_done(rx_, 20) == ESP_OK) return true;
        parlio_rx_unit_disable(rx_);
        enabled_ = parlio_rx_unit_enable(rx_, true) == ESP_OK;
        if (enabled_) parlio_rx_soft_delimiter_start_stop(rx_, delim_, true);
        return false;
    }
};

class Visit {
public:
    ~Visit() { leave(); }

    bool enter(const fpv::Center &c, uint32_t dwellMs) {
        channel_ = c.wifiChannel;
        wifi_scan_config_t sc = {};
        sc.channel = channel_;
        sc.show_hidden = true;
        sc.scan_type = WIFI_SCAN_TYPE_PASSIVE;
        sc.scan_time.passive = dwellMs;
        sc.home_chan_dwell_time = kShortHomeMs;
        const uint32_t t0 = millis();
        esp_err_t rc;
        while ((rc = esp_wifi_scan_start(&sc, false)) != ESP_OK) {
            if (stopRequested || millis() - t0 >= kTuneWaitMs) {
                Serial.printf("[FPV] ch%u visit refused: %s\n", (unsigned)channel_, esp_err_to_name(rc));
                return false;
            }
            vTaskDelay(pdMS_TO_TICKS(5));
        }
        started_ = true;
        const uint32_t t1 = millis();
        while (!here()) {
            if (stopRequested || millis() - t1 >= kTuneWaitMs) return false;
            vTaskDelay(1);
        }
        endMs_ = millis() + dwellMs;
        for (size_t i = 0; i < kTouchedCount; i++) saved_[i] = reg(kTouched[i].addr) & kTouched[i].mask;
        touched_ = true;
        return true;
    }

    bool tune(uint16_t mhz) const {
        vTaskSuspendAll();
        const bool ok = here() && (int32_t)(endMs_ - millis()) >= (int32_t)kChannelMs;
        if (ok) {
            phy_set_freq(mhz, 0);
            openTap();
            phy_disable_agc();
            phy_rfagc_disable();
            phy_wifi_fbw_sel(1);
            phy_force_rx_gain(true, kRxGainIdx);
        }
        xTaskResumeAll();
        return ok;
    }

    bool here() const { return *chm_get_current_channel() == channel_; }

    void leave() {
        if (touched_) {
            vTaskSuspendAll();
            for (size_t i = 0; i < kTouchedCount; i++)
                reg(kTouched[i].addr) = (reg(kTouched[i].addr) & ~kTouched[i].mask) | saved_[i];
            __asm__ __volatile__("fence iorw, iorw" ::: "memory");
            xTaskResumeAll();
            touched_ = false;
        }
        if (!started_) return;
        started_ = false;
        esp_wifi_scan_stop();
        const uint32_t t0 = millis();
        while (here() && millis() - t0 < kLeaveWaitMs) vTaskDelay(1);
    }

private:
    uint32_t saved_[kTouchedCount] = {};
    uint32_t endMs_ = 0;
    uint8_t channel_ = 0;
    bool started_ = false;
    bool touched_ = false;

    static void openTap() {
        for (const RegOp &op : kTapOps) reg(op.addr) = (reg(op.addr) & op.keep) | op.set;
        uint32_t ctrl = reg(kRegTapCtrl) & ~(kTapEnable | kTapStartDone);
        ctrl = ((ctrl | kTapFirst) & ~kTapLenMask) | kTapLen;
        reg(kRegTapCtrl) = ctrl;
        __asm__ __volatile__("fence iorw, iorw" ::: "memory");
        reg(kRegTapCtrl) = ctrl | kTapEnable;
        __asm__ __volatile__("fence iorw, iorw" ::: "memory");
    }
};

uint32_t homeDwellMs() {
#if AH_WEB_UI
    return apReachDuringScan ? AP_HOME_DWELL_MS : kShortHomeMs;
#else
    return 1;
#endif
}

void setResults(const String &text) {
    std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
    antihunter::lastResults = text.c_str();
}

String clockText(uint32_t atMs) {
    const uint32_t ageS = (millis() - atMs) / 1000;
    const time_t now = getRTCEpoch();
    if (now < 1609459200) return String(ageS) + "s ago";
    String t = nodeLocalString(now - (time_t)ageS);
    t.replace("T", " ");
    return t;
}

class Scan {
public:
    Receiver rx;
    fpv::Tracker tracker;
    uint32_t sweeps = 0;

    bool sweep() {
        const uint32_t t0 = millis();
        alive_ = false;
        spectrum_.beginSweep();
        for (uint8_t c = 0; c < fpv::kCenterCount && !stopRequested; c++) {
            visit(c);
            publish(false);
        }
        if (stopRequested) return true;
        if (!alive_) return false;
        const uint32_t now = millis();
        spectrum_.endSweep(tracker, now);
        sweeps++;
        sweepMs_ = now - t0;
        return true;
    }

    void report() {
        while (const fpv::Transmitter *t = tracker.nextNew()) logFind(*t);
        const String head = getNodeId();
        char line[MAX_MESH_SIZE];
        const size_t cap = sizeof(line) - head.length() - 14;
        if (tracker.nextFound(line, cap, millis())) meshEnqueuePrio(head + ": FPV_FOUND: " + line, PRIO_EVENT);
        if (tracker.nextLost(line, cap, millis())) meshEnqueuePrio(head + ": FPV_LOST: " + line, PRIO_EVENT);
    }

    void publish(bool force) {
        if (!force && millis() - publishedMs_ < 1000) return;
        publishedMs_ = millis();
        String s = "Analog FPV Scan\n";
        s += "Sweeps: " + String(sweeps) + "\n";
        s += "Sweep time: " + String(sweepMs_ / 1000.0f, 1) + " s\n";
        s += "Transmitters: " + String(tracker.confirmedCount()) + "\n\n";
        for (uint8_t i = 0; i < tracker.count(); i++) {
            const fpv::Transmitter &t = tracker.at(i);
            if (!t.confirmed) continue;
            char name[3];
            fpv::channelName(t.channel, name);
            s += "Channel " + String(name) + ": " + String(fpv::freqMhz(t.channel)) + " MHz\n";
            s += "  Signal: " + String(t.signal) + "%\n";
            s += "  Peak: " + String(t.peak) + "%\n";
            s += "  Clarity: " + String(t.coherence) + "%\n";
            s += "  First seen: " + clockText(t.firstMs) + "\n";
            s += "  Last seen: " + clockText(t.lastMs) + "\n";
            s += "  State: " + String(t.lost ? "gone" : "on air") + "\n\n";
        }
        s += "Spectrum (MHz=signal%)\n";
        for (uint8_t b = 0; b < fpv::kBandCount; b++) {
            s += String(fpv::kBandLetters[b]) + ":";
            for (uint8_t k = 0; k < fpv::kPerBand; k++) {
                const uint8_t i = b * fpv::kPerBand + k;
                s += " " + String(fpv::freqMhz(i)) + "=";
                if (!fpv::supported(i)) s += "x";
                else if (spectrum_.readings[i].level == fpv::kNoLevel) s += "-";
                else s += String(spectrum_.percent(i));
            }
            s += "\n";
        }
        setResults(s);
    }

    void printStatus() const {
        Serial.printf("[FPV] sweeps=%u sweepMs=%u floor=%u transmitters=%u captureErrors=%u revisits=%u\n",
                      (unsigned)sweeps, (unsigned)sweepMs_, (unsigned)spectrum_.floor, (unsigned)tracker.activeCount(),
                      (unsigned)rx.errors, (unsigned)revisits_);
    }

private:
    fpv::Spectrum spectrum_;
    uint32_t sweepMs_ = 0;
    uint32_t publishedMs_ = 0;
    uint32_t revisits_ = 0;
    bool alive_ = false;

    void visit(uint8_t center) {
        uint8_t todo[fpv::kChannelCount];
        const uint8_t total = fpv::channelsAt(center, todo);
        uint8_t done = 0;
        for (uint8_t tries = 0; done < total && tries < kMaxVisitTries && !stopRequested; tries++) {
#if AH_WEB_UI
            if (apJoinHoldEnter("fpv scan")) {
                while (apJoinHoldActive() && !stopRequested) vTaskDelay(pdMS_TO_TICKS(50));
            }
#endif
            {
                Visit v;
                if (v.enter(fpv::kCenters[center], (total - done) * kChannelMs + kVisitMarginMs)) {
                    while (done < total && !stopRequested && measureAt(v, todo[done])) done++;
                }
            }
            if (done < total) revisits_++;
            vTaskDelay(pdMS_TO_TICKS(homeDwellMs()));
        }
    }

    bool measureAt(const Visit &v, uint8_t idx) {
        const SdBusHold bus;
        if (!v.tune(fpv::freqMhz(idx))) return false;
        fpv::Reading &r = spectrum_.readings[idx];
        for (uint8_t look = 0; look < fpv::kMaxLooks; look++) {
            vTaskDelay(pdMS_TO_TICKS(look ? kLookGapMs : kSettleMs));
            const fpv::Measure m = rx.measure(bus);
            if (!m.valid || !v.here()) return look > 0;
            if (!m.quiet) alive_ = true;
            r.add(m);
            if (!r.wantsAnotherLook()) break;
        }
        return true;
    }

    static void logFind(const fpv::Transmitter &t) {
        char name[3];
        fpv::channelName(t.channel, name);
        JsonDocument doc(AhJsonAllocator::get());
        doc["timestamp"] = getEventTimestamp();
        doc["uav_id"] = "Analog FPV " + String(name) + " " + String(fpv::freqMhz(t.channel)) + " MHz";
        doc["type"] = "Analog video";
        doc["via"] = "fpv";
        doc["mhz"] = fpv::freqMhz(t.channel);
        doc["signal"] = t.signal;
        doc["clarity"] = t.coherence;
        String json;
        serializeJson(doc, json);
        Serial.println("[FPV] " + json);
        logToSD("FPV: " + json);
        logEventToSD("/drones.jsonl", json);
    }
};

}  // namespace

void fpvScanTask(void *pv) {
    sentinel_yieldAndWait(1500);
    const int duration = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int *>(pv)));
    const bool forever = duration <= 0;
    vTaskPrioritySet(nullptr, kScanPriority);
    scanSetCountdown(duration, forever);
    scanning = true;
    Serial.printf("[FPV] Starting analog video scan %s\n",
                  forever ? "(forever)" : ("for " + String(duration) + "s").c_str());
    setResults("Analog FPV Scan\nStarting...\n");

    std::unique_ptr<Scan> scan(new (std::nothrow) Scan);
    const char *failure = nullptr;
    if (!scan) failure = "not enough memory";
    else if (!radioStartFpv()) failure = "the 5 GHz radio did not start";
    else if (!scan->rx.start()) failure = "the receiver did not start";

    if (!failure) {
        const uint32_t start = millis();
        uint32_t nextStatus = start + 5000;
        uint8_t badSweeps = 0;
        while (!stopRequested && (forever || millis() - start < (uint32_t)duration * 1000u)) {
            if (scan->sweep()) {
                badSweeps = 0;
            } else if (++badSweeps >= kMaxBadSweeps) {
                failure = "the radio stopped answering";
                break;
            }
            scan->report();
            if ((int32_t)(millis() - nextStatus) >= 0) {
                scan->printStatus();
                nextStatus += 5000;
            }
        }
    }

    scanning = false;
    if (scan) {
        scan->rx.stop();
        if (scan->sweeps) scan->printStatus();
    }
    radioStopFpv();

    if (failure) {
        Serial.printf("[FPV] Scan failed: %s\n", failure);
        setResults("Analog FPV Scan\nFailed: " + String(failure) + "\n");
        sendToSerial1(getNodeId() + ": FPV_ACK:FAILED", true);
    } else {
        scan->publish(true);
        if (!stopRequested) {
            const String head = getNodeId() + ": FPV_DONE: ";
            char line[MAX_MESH_SIZE];
            scan->tracker.summary(line, sizeof(line) - head.length());
            meshEnqueueDone(head + line);
        }
        Serial.printf("[FPV] Complete: %u sweeps, %u transmitters\n", (unsigned)scan->sweeps,
                      (unsigned)scan->tracker.confirmedCount());
    }
    scan.reset();
    scanSetCountdown(0, false);
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

#endif
