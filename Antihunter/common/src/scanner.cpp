// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "ah_json.h"
#include <SD.h>
#include <WiFi.h>
#include <NimBLEAddress.h>
#include <NimBLEDevice.h>
#include <NimBLEAdvertisedDevice.h>
#include <NimBLEScan.h>
#include <algorithm>
#include <iterator>
#include "randomization.h"
#include <string>
#include <atomic>
#include <mutex>
#include "scanner.h"
#include "hardware.h"
#include "ah_network.h"
#if AH_WEB_UI
#include "web_api.h"
#endif
#include "triangulation.h"
#include "baseline.h"
#include "detect.h"
#include "main.h"
#include "pcap.h"
#include "scanner_internal.h"
#include "bounded.h"
#include "oui_table.h"
#include "ble_class.h"
#include "meshcore_link.h"
#include "fleet_devices.h"
#include "fleet_relay.h"
#include "cache_heap.h"
#include "deauth_window.h"
#include "fpv.h"

extern "C"
{
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "esp_timer.h"
#include "esp_coexist.h"
#include "esp_heap_caps.h"
#ifdef ARDUINO_XIAO_ESP32C5
#include "esp_memory_utils.h"
#endif
}

// RF handlers
bool radioStartSTA();
bool radioStopSTA();
void radioStartBLE();

extern Preferences prefs;
std::vector<Target> targets;
std::vector<String> ssidTargets;

static const size_t IDENTITY_MAC_SNAPSHOT_CAP = 64;
static uint8_t identityMacSnapshot[IDENTITY_MAC_SNAPSHOT_CAP][6];
static std::atomic<uint16_t> identityMacSnapshotCount{0};
static portMUX_TYPE s_snapMux = portMUX_INITIALIZER_UNLOCKED;

struct MacTargetSnap { uint8_t bytes[6]; uint8_t len; };
static const size_t MAC_TARGET_SNAPSHOT_CAP = 256;
static MacTargetSnap macTargetSnapshot[MAC_TARGET_SNAPSHOT_CAP];
static std::atomic<uint16_t> macTargetSnapshotCount{0};
static std::atomic<bool> identityTargetPresentSnap{false};
std::atomic<bool> probeDetectionEnabled(false);
std::atomic<bool> apCaptureEnabled(false);
std::atomic<uint32_t> g_apQueueDrops{0};
std::atomic<uint32_t> g_probeQueueDrops{0};
std::atomic<uint32_t> g_queueDrops[QDROP_COUNT] = {};

void printQueueDrops()
{
    Serial.printf("[QUEUE] Events lost to a full queue: deauth=%u ble=%u droneframe=%u drone=%u auth=%u mac=%u\n",
                  (unsigned)g_queueDrops[QDROP_DEAUTH].load(), (unsigned)g_queueDrops[QDROP_BLE_ADV].load(),
                  (unsigned)g_queueDrops[QDROP_DRONE_FRAME].load(), (unsigned)g_queueDrops[QDROP_DRONE].load(),
                  (unsigned)g_queueDrops[QDROP_AUTH].load(), (unsigned)g_queueDrops[QDROP_MAC].load());
}

QueueHandle_t apInfoQueue = nullptr;
// When set, every captured probe triggers a mesh broadcast (60s dedup still applies).
// Otherwise only CONFIG_TARGETS matches are broadcast. Cleared on task exit.
std::atomic<bool> probeBroadcastAll{false};
QueueHandle_t macQueue = nullptr;
std::atomic<bool> g_dronePinChannel{false};
std::atomic<bool> listScanTriMode(false);
UniqueMacsSet uniqueMacs;
DeviceLastSeenMap deviceLastSeen;
const uint32_t DEDUPE_WINDOW = 30000;
esp_timer_handle_t hopTimer = nullptr;
static uint32_t lastScanStart = 0, lastScanEnd = 0;
uint32_t lastScanSecs = 0;
bool lastScanForever = false;
uint32_t g_curScanEndMs = 0;
bool g_curScanForever = false;
std::atomic<bool> scanStopPending{false};

void scanSetCountdown(int secs, bool forever) {
    g_curScanForever = forever;
    g_curScanEndMs = (forever || secs <= 0) ? 0 : (millis() + (uint32_t)secs * 1000);
    if (forever || secs > 0) scanStopPending.store(false);
}

bool scanBusy() {
    return scanning.load() || workerTaskHandle != nullptr || blueTeamTaskHandle != nullptr;
}

void stopAllScans(bool cancelMeshDrain) {
    baselineTrilatCancel();
    triangulationAbortSetup();
    stopRequested = true;
    scanStopPending.store(true);
    scanSetCountdown(0, false);

    esp_wifi_scan_stop();
    if (pBLEScan) pBLEScan->stop();

    if (cancelMeshDrain && (meshTxDraining.load() || meshTxQueueDepth() > 0)) {
        stopMeshDrain.store(true);
    }

    if (!workerTaskHandle && !blueTeamTaskHandle && !calibrationTaskHandle && !triangulationActive) {
        scanning = false;
        scanStopPending.store(false);
    }
}

static std::string fmtRange(int8_t rssi, bool isBLE) {
    float d = estimateRangeM(rssi, !isBLE);
    if (d < 0.0f) return std::string();
    float s = estimateRangeSigmaM(rssi, !isBLE);
    char buf[40];
    if (d >= 100.0f) snprintf(buf, sizeof(buf), " ~%.0fm+/-%.0f", d, s);
    else if (d >= 10.0f) snprintf(buf, sizeof(buf), " ~%.1fm+/-%.1f", d, s);
    else snprintf(buf, sizeof(buf), " ~%.2fm+/-%.2f", d, s);
    return std::string(buf);
}

static std::string fmtAuth(const Hit &h) {
    if (h.isBLE || h.auth == 0xFF) return std::string();
    const char *a;
    switch (h.auth) {
        case WIFI_AUTH_OPEN: a = "Open"; break;
        case WIFI_AUTH_WEP: a = "WEP"; break;
        case WIFI_AUTH_WPA_PSK: a = "WPA"; break;
        case WIFI_AUTH_WPA2_PSK: a = "WPA2"; break;
        case WIFI_AUTH_WPA_WPA2_PSK: a = "WPA/WPA2"; break;
        case WIFI_AUTH_WPA2_ENTERPRISE: a = "WPA2-EAP"; break;
        case WIFI_AUTH_WPA3_PSK: a = "WPA3"; break;
        case WIFI_AUTH_WPA2_WPA3_PSK: a = "WPA2/WPA3"; break;
        case WIFI_AUTH_WAPI_PSK: a = "WAPI"; break;
        case WIFI_AUTH_OWE: a = "OWE"; break;
        default: a = "Other"; break;
    }
    return std::string(" AUTH=") + a;
}

static constexpr uint8_t SNIFF_MESH_SENT = 0x01;
static constexpr uint8_t SNIFF_TARGET = 0x02;
static constexpr uint8_t SNIFF_DB_MERGED = 0x04;
static constexpr uint8_t SNIFF_DB_LOOKED_UP = 0x08;
PsramTable<SniffDev> snifferDevices;
std::mutex snifferCacheMutex;
uint32_t snifferApSeen = 0;
uint32_t snifferBleSeen = 0;
static uint32_t snifferMeshSent = 0;

static portMUX_TYPE rfConfigMux = portMUX_INITIALIZER_UNLOCKED;

static uint64_t macKey(const uint8_t mac[6], bool ble)
{
    uint64_t k = 0;
    for (int i = 0; i < 6; i++) k = (k << 8) | mac[i];
    return ble ? (k | (1ULL << 48)) : k;
}

void uniqueNote(const uint8_t mac[6], bool ble)
{
    bool isNew = false;
    uniqueMacs.upsert(macKey(mac, ble), millis(), &isNew);
}

static void snifferWarnUnstored()
{
    static uint32_t lastWarnMs = 0;
    if (millis() - lastWarnMs > 10000) {
        lastWarnMs = millis();
        Serial.println("[SNIFFER] Cache region full: new devices go straight to the device database on SD");
    }
}

// true if already known this scan; refreshes last-seen and best RSSI.
static bool snifferTouch(const uint8_t mac[6], bool ble, int8_t rssi, uint8_t ch)
{
    std::lock_guard<std::mutex> lock(snifferCacheMutex);
    auto *e = snifferDevices.find(macKey(mac, ble));
    if (!e) return false;
    e->lastMs = millis();
    e->val.seen++;
    if (rssi > e->val.hit.rssi) {
        e->val.hit.rssi = rssi;
        if (ch) e->val.hit.ch = ch;
    }
    return true;
}

template <typename MacAt> static bool loadDeviceHistory(DeviceDBHistory &history, size_t n, MacAt macAt) {
    history.clear();
    if (n == 0) return true;
    uint8_t *macs = static_cast<uint8_t *>(heap_caps_malloc(n * 6, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!macs) return false;
    for (size_t i = 0; i < n; i++) memcpy(macs + i * 6, macAt(i), 6);
    const bool ok = history.load(macs, n);
    heap_caps_free(macs);
    return ok;
}

template <typename HitAt> static void mergeHitsToDeviceDB(size_t n, HitAt hitAt) {
    DeviceDBHistory history;
    loadDeviceHistory(history, n, [&hitAt](size_t i) { return hitAt(i).mac; });
    for (const bool live : {true, false})
        for (size_t i = 0; i < n; i++)
            if (history.wasLive(hitAt(i).mac) == live && !mergeHitToDeviceDB(hitAt(i), true, history)) g_sdRecordsNotSaved++;
}

struct DroppedHits {
    static constexpr size_t kRoom = 1024;
    Hit *hits = nullptr;
    size_t n = 0;
    std::mutex mutex;

    void add(const Hit &h) {
        std::lock_guard<std::mutex> lock(mutex);
        if (!hits) hits = static_cast<Hit *>(heap_caps_malloc(kRoom * sizeof(Hit), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
        if (!hits) {
            mergeHitsToDeviceDB(1, [&h](size_t) -> const Hit & { return h; });
            return;
        }
        hits[n++] = h;
        if (n == kRoom) flush();
    }
    void save() {
        std::lock_guard<std::mutex> lock(mutex);
        flush();
    }
    void finish() {
        std::lock_guard<std::mutex> lock(mutex);
        flush();
        heap_caps_free(hits);
        hits = nullptr;
    }

private:
    void flush() {
        if (n) mergeHitsToDeviceDB(n, [this](size_t i) -> const Hit & { return hits[i]; });
        n = 0;
    }
};

static DroppedHits s_snifferDropped;

// false when the device was already known; a device the cache region cannot hold goes straight to the device database.
static bool snifferAdd(const Hit &h)
{
    const bool target = matchesMac(h.mac);
    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        bool isNew = false;
        auto *e = snifferDevices.upsert(macKey(h.mac, h.isBLE), millis(), &isNew);
        if (e) {
            if (!isNew) return false;
            e->val.hit = h;
            e->val.seen = 1;
            e->val.flags = target ? SNIFF_TARGET : 0;
            if (h.isBLE) snifferBleSeen++;
            else snifferApSeen++;
            uniqueNote(h.mac, h.isBLE);
            return true;
        }
        snifferWarnUnstored();
    }
    s_snifferDropped.add(h);
    return true;
}

static void snifferEvictToDB(const PsramTable<SniffDev>::Entry &e, void *)
{
    if (e.val.flags & SNIFF_DB_MERGED) {
        DeviceDBHistory none;
        mergeHitToDeviceDB(e.val.hit, false, none);
    } else {
        s_snifferDropped.add(e.val.hit);
    }
}

void snifferCheckpointToDB()
{
    s_snifferDropped.save();
    DeviceDBHistory history;
    size_t n = 0, pending = 0;
    uint8_t *macs = nullptr;
    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        n = snifferDevices.size();
        for (size_t i = 0; i < n; i++)
            if (!(snifferDevices.at(i).val.flags & SNIFF_DB_MERGED)) pending++;
        if (pending) macs = static_cast<uint8_t *>(heap_caps_malloc(pending * 6, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
        size_t k = 0;
        for (size_t i = 0; macs && i < n && k < pending; i++) {
            SniffDev &d = snifferDevices.at(i).val;
            if (!(d.flags & SNIFF_DB_MERGED)) {
                memcpy(macs + 6 * k++, d.hit.mac, 6);
                d.flags |= SNIFF_DB_LOOKED_UP;
            }
        }
    }
    if (macs) {
        history.load(macs, pending);
        heap_caps_free(macs);
    }
    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        n = snifferDevices.size();
        for (const bool live : {true, false}) {
            for (size_t i = 0; i < n; i++) {
                SniffDev &d = snifferDevices.at(i).val;
                if (!(d.flags & (SNIFF_DB_MERGED | SNIFF_DB_LOOKED_UP)) || history.wasLive(d.hit.mac) != live) continue;
                if (mergeHitToDeviceDB(d.hit, !(d.flags & SNIFF_DB_MERGED), history)) d.flags |= SNIFF_DB_MERGED;
            }
        }
    }
    deviceDBFlushPending();
}

static bool hitRanksAbove(const Hit &a, bool aTarget, const Hit &b, bool bTarget)
{
    if (aTarget != bTarget) return aTarget;
    return a.rssi > b.rssi;
}

// Fills out[] with the k best devices (targets first, then strongest); returns count and target count.
static size_t snifferTop(Hit *out, bool *outTarget, size_t k, size_t *nTargets)
{
    size_t n = 0;
    std::lock_guard<std::mutex> lock(snifferCacheMutex);
    for (size_t i = 0; i < snifferDevices.size(); i++) {
        const SniffDev &d = snifferDevices.at(i).val;
        const bool t = d.flags & SNIFF_TARGET;
        if (n == k && !hitRanksAbove(d.hit, t, out[n - 1], outTarget[n - 1])) continue;
        size_t pos = (n < k) ? n++ : n - 1;
        while (pos > 0 && hitRanksAbove(d.hit, t, out[pos - 1], outTarget[pos - 1])) {
            out[pos] = out[pos - 1];
            outTarget[pos] = outTarget[pos - 1];
            pos--;
        }
        out[pos] = d.hit;
        outTarget[pos] = t;
    }
    size_t t = 0;
    while (t < n && outTarget[t]) t++;
    *nTargets = t;
    return n;
}

// BLE
NimBLEScan *pBLEScan;
std::atomic<bool> bleLongRange{false};
std::atomic<bool> bleStepRuns{false};

// One radio listens on one PHY at a time, so adding Coded (BT5 long range) shares time with 1M.
void bleApplyScanPhy()
{
    if (pBLEScan) pBLEScan->setPhy(bleLongRange.load() ? NimBLEScan::SCAN_ALL : NimBLEScan::SCAN_1M);
}
void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type);

// Scan intervals
uint32_t WIFI_SCAN_INTERVAL = 3000;
uint32_t BLE_SCAN_INTERVAL = 4000;

// Scanner status variables
std::atomic<bool> scanning(false);
std::atomic<bool> meshTxDraining(false);
std::atomic<uint32_t> meshDrainSent(0);
std::atomic<uint32_t> meshDrainTotal(0);
std::atomic<bool> stopMeshDrain(false);
std::atomic<uint32_t> meshTxDroppedRateLimit(0);
std::atomic<uint32_t> meshTxDroppedBufFull(0);
std::atomic<uint32_t> meshTxDroppedTriGate(0);
std::atomic<int> totalHits(0);
std::atomic<uint32_t> framesSeen(0);
std::atomic<uint32_t> bleFramesSeen(0);

extern TaskHandle_t blueTeamTaskHandle;


DeviceHistoryMapPsram deviceHistory;
uint32_t deviceAbsenceThreshold = 120000;
uint32_t reappearanceAlertWindow = 300000;
int8_t significantRssiChange = 20;

std::vector<Allowlist> allowlist;
std::mutex allowlistMutex;
std::mutex rfChannelsMtx;

// Scan config
RFScanConfig rfConfig = {
    .wifiChannelTime = 160,
    .wifiScanInterval = 3000,
    .bleScanInterval = 4000,
    .bleScanDuration = 2000,
    .preset = 1,
    .wifiChannels = "1..11",
    .globalRssiThreshold = -95,
    .bandMode = DEFAULT_BAND_MODE
};

extern std::vector<uint8_t> CHANNELS;
extern volatile bool g_sweepHopChannels;
std::atomic<bool> g_deviceScanFleetFrames{false};

uint8_t channelListBandMode() { return rfConfig.bandMode; }
#ifdef ARDUINO_XIAO_ESP32C5
bool channelListSweeping() { return g_sweepHopChannels; }
void channelListNote(const char *msg) { Serial.println(msg); }
#endif

#ifdef ARDUINO_XIAO_ESP32C5
#ifndef AH_RADIOEXEC_STACK
#define AH_RADIOEXEC_STACK 3584
#endif
static bool (*volatile s_radioExecFn)(void) = nullptr;
static volatile bool s_radioExecOk = false;
static SemaphoreHandle_t s_radioExecLock = nullptr;
static SemaphoreHandle_t s_radioExecDone = nullptr;

static void radioExecTask(void *pv) {
    (void)pv;
    s_radioExecOk = s_radioExecFn();
    Serial.printf("[RADIOEXEC] hwm_free=%u stack=%u ok=%d\n",
                  (unsigned)uxTaskGetStackHighWaterMark(NULL), (unsigned)AH_RADIOEXEC_STACK,
                  (int)s_radioExecOk);
    xSemaphoreGive(s_radioExecDone);
    vTaskSuspend(NULL);
}
#endif

static bool ahRadioExec(bool (*fn)(void)) {
#ifdef ARDUINO_XIAO_ESP32C5
    volatile uint8_t probe = 0;
    if (!esp_ptr_external_ram(const_cast<const uint8_t *>(&probe))) {
        return fn();
    }
    static const bool semsReady = [] {
        s_radioExecLock = xSemaphoreCreateMutex();
        s_radioExecDone = xSemaphoreCreateBinary();
        return s_radioExecLock != nullptr && s_radioExecDone != nullptr;
    }();
    SemaphoreHandle_t lock = s_radioExecLock;
    if (!semsReady) {
        Serial.println("[RADIOEXEC] semaphore create failed");
        return false;
    }
    xSemaphoreTake(lock, portMAX_DELAY);
    s_radioExecFn = fn;
    TaskHandle_t h = nullptr;
    if (xTaskCreatePinnedToCore(radioExecTask, "radioexec", AH_RADIOEXEC_STACK, nullptr,
                                uxTaskPriorityGet(NULL), &h, 0) != pdPASS) {
        Serial.printf("[RADIOEXEC] create failed free=%u largest=%u\n",
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
        xSemaphoreGive(lock);
        return false;
    }
    xSemaphoreTake(s_radioExecDone, portMAX_DELAY);
    vTaskDelete(h);
    const bool ok = s_radioExecOk;
    xSemaphoreGive(lock);
    return ok;
#else
    return fn();
#endif
}

#ifdef ARDUINO_XIAO_ESP32C5
static bool applyBandModeNow() {
    static uint8_t appliedBand = 0xFF;
    if (appliedBand != rfConfig.bandMode) {
        if (rfConfig.bandMode != 0) {
            wifi_country_t c = {};
            memcpy(c.cc, COUNTRY, 2);
            c.cc[2] = 0;
            c.schan = 1;
            c.nchan = 11;
            c.max_tx_power = 20;
            c.policy = WIFI_COUNTRY_POLICY_MANUAL;
            c.wifi_5g_channel_mask = WIFI_CHANNEL_36 | WIFI_CHANNEL_40 | WIFI_CHANNEL_44 |
                                     WIFI_CHANNEL_48 | WIFI_CHANNEL_149 | WIFI_CHANNEL_153 |
                                     WIFI_CHANNEL_157 | WIFI_CHANNEL_161 | WIFI_CHANNEL_165;
            esp_wifi_set_country(&c);
        } else {
            esp_wifi_set_country_code(COUNTRY, true);
        }
        appliedBand = rfConfig.bandMode;
        Serial.printf("[RF] Band=%u (0=2.4GHz 1=5GHz 2=both) regdomain applied\n", rfConfig.bandMode);
    }
    const esp_err_t err = esp_wifi_set_band_mode(rfConfig.bandMode == 0 ? WIFI_BAND_MODE_2G_ONLY : WIFI_BAND_MODE_AUTO);
    if (err != ESP_OK) {
        Serial.printf("[RF] Band mode set failed: %s\n", esp_err_to_name(err));
        return false;
    }
    return true;
}
#endif

bool applyBandMode() {
#ifdef ARDUINO_XIAO_ESP32C5
    return ahRadioExec(applyBandModeNow);
#else
    return true;
#endif
}

#ifdef ARDUINO_XIAO_ESP32C5
void setBandMode(uint8_t mode) {
    if (mode > 2) mode = 2;
    rfConfig.bandMode = mode;
    prefs.putUInt("bandMode", mode);
    rebuildActiveChannels();
    Serial.printf("[RF] Band mode set to %u\n", mode);
}
#endif

const uint32_t SCAN_MESH_SLOT_CYCLE_MS = 15000;
const uint32_t SCAN_MESH_NUM_SLOTS = 5;
const uint32_t SCAN_MESH_SLOT_DURATION_MS = SCAN_MESH_SLOT_CYCLE_MS / SCAN_MESH_NUM_SLOTS;
const uint32_t SLOT_GUARD_MS = 200;

const uint32_t MESH_DEDUP_TTL_MIN_S = 0;
const uint32_t MESH_DEDUP_TTL_MAX_S = 3600;
const uint32_t MESH_DEDUP_TTL_DEFAULT_S = 300;
const size_t MESH_DEDUP_MAX_ENTRIES = 5000;
std::atomic<uint32_t> g_meshDedupTtlMs(MESH_DEDUP_TTL_DEFAULT_S * 1000);
std::atomic<bool> g_meshSessionDedup(false);
std::map<String, uint32_t, std::less<String>,
    PsramAllocator<std::pair<const String, uint32_t>>> g_meshSentMacs;
std::mutex g_meshSentMacsMutex;

void setMeshSessionDedup(bool on) { g_meshSessionDedup.store(on); }
bool getMeshSessionDedup() { return g_meshSessionDedup.load(); }

void setMeshDedupTtlSec(uint32_t sec) {
    if (sec > MESH_DEDUP_TTL_MAX_S) sec = MESH_DEDUP_TTL_MAX_S;
    g_meshDedupTtlMs.store(sec * 1000UL);
}

uint32_t getMeshDedupTtlSec() {
    return g_meshDedupTtlMs.load() / 1000UL;
}

bool meshShouldSendMac(const String& mac) {
    bool session = g_meshSessionDedup.load();
    uint32_t ttl = g_meshDedupTtlMs.load();
    if (!session && ttl == 0) return true;
    std::lock_guard<std::mutex> lk(g_meshSentMacsMutex);
    auto it = g_meshSentMacs.find(mac);
    if (it == g_meshSentMacs.end()) return true;
    if (session) return false;
    return (millis() - it->second) >= ttl;
}

void meshMarkMacSent(const String& mac) {
    uint32_t ttl = g_meshDedupTtlMs.load();
    if (ttl == 0) return;
    std::lock_guard<std::mutex> lk(g_meshSentMacsMutex);
    g_meshSentMacs[mac] = millis();
    static uint32_t lastSweep = 0;
    if (g_meshSentMacs.size() > MESH_DEDUP_MAX_ENTRIES && millis() - lastSweep >= 10000) {
        uint32_t now = millis();
        lastSweep = now;
        for (auto it = g_meshSentMacs.begin(); it != g_meshSentMacs.end();) {
            if (now - it->second >= ttl) it = g_meshSentMacs.erase(it);
            else ++it;
        }
    }
}

void meshDedupClear() {
    std::lock_guard<std::mutex> lk(g_meshSentMacsMutex);
    g_meshSentMacs.clear();
}

void setRFPreset(uint8_t preset) {
    switch(preset) {
        case 0:
            rfConfig.wifiChannelTime = 300;
            rfConfig.wifiScanInterval = 5000;
            rfConfig.bleScanInterval = 6000;
            rfConfig.bleScanDuration = 3000;
            rfConfig.globalRssiThreshold = -80;
            break;
        case 1:
            rfConfig.wifiChannelTime = 160;
            rfConfig.wifiScanInterval = 3000;
            rfConfig.bleScanInterval = 4000;
            rfConfig.bleScanDuration = 2000;
            rfConfig.globalRssiThreshold = -95;
            break;
        case 2:
            rfConfig.wifiChannelTime = 110;
            rfConfig.wifiScanInterval = 1500;
            rfConfig.bleScanInterval = 2000;
            rfConfig.bleScanDuration = 1000;
            rfConfig.globalRssiThreshold = -100;
            break;
        default:
            setRFPreset(1);
            return;
    }
    rfConfig.preset = preset;
    const char *presetChannels = "1,2,3,4,5,6,7,8,9,10,11";
    { std::lock_guard<std::mutex> lk(rfChannelsMtx); rfConfig.wifiChannels = presetChannels; }
    parseChannelsCSV(presetChannels);
    prefs.putString("channels", presetChannels);
    WIFI_SCAN_INTERVAL = rfConfig.wifiScanInterval;
    BLE_SCAN_INTERVAL = rfConfig.bleScanInterval;
    
    prefs.putUInt("rfPreset", preset);
    prefs.putInt("globalRSSI", rfConfig.globalRssiThreshold);
    
    Serial.printf("[RF] Preset %d: WiFi chan=%dms interval=%dms, BLE interval=%dms duration=%dms, RSSI threshold=%ddBm\n",
                 preset, rfConfig.wifiChannelTime, rfConfig.wifiScanInterval, 
                 rfConfig.bleScanInterval, rfConfig.bleScanDuration, rfConfig.globalRssiThreshold);
}

void setCustomRFConfig(uint32_t wifiChanTime, uint32_t wifiInterval, uint32_t bleInterval, uint32_t bleDuration, const String &channels, int8_t rssiThreshold) {
    rfConfig.wifiChannelTime = constrain(wifiChanTime, 50, 300);
    rfConfig.wifiScanInterval = constrain(wifiInterval, 1000, 10000);
    rfConfig.bleScanInterval = constrain(bleInterval, 1000, 10000);
    rfConfig.bleScanDuration = constrain(bleDuration, 1000, 5000);
    rfConfig.globalRssiThreshold = constrain(rssiThreshold, -128, -10);
    rfConfig.preset = 3;
    
    if (channels.length() > 0) {
        { std::lock_guard<std::mutex> lk(rfChannelsMtx); rfConfig.wifiChannels = channels; }
        parseChannelsCSV(channels);
        prefs.putString("channels", channels);
    }
    
    WIFI_SCAN_INTERVAL = rfConfig.wifiScanInterval;
    BLE_SCAN_INTERVAL = rfConfig.bleScanInterval;
    
    prefs.putUInt("wifiChanTime", rfConfig.wifiChannelTime);
    prefs.putUInt("wifiInterval", rfConfig.wifiScanInterval);
    prefs.putUInt("bleInterval", rfConfig.bleScanInterval);
    prefs.putUInt("bleDuration", rfConfig.bleScanDuration);
    prefs.putInt("globalRSSI", rfConfig.globalRssiThreshold);
    prefs.putUInt("rfPreset", 3);
    
    Serial.printf("[RF] Custom config: WiFi chan=%dms interval=%dms, BLE interval=%dms duration=%dms, RSSI threshold=%ddBm%s\n",
                 rfConfig.wifiChannelTime, rfConfig.wifiScanInterval, 
                 rfConfig.bleScanInterval, rfConfig.bleScanDuration,
                 rfConfig.globalRssiThreshold,
                 channels.length() > 0 ? (", channels=" + channels).c_str() : "");
}

void setGlobalRssiThreshold(int8_t threshold) {
    if (threshold <= -10) {
        rfConfig.globalRssiThreshold = threshold;
        prefs.putInt("globalRSSI", threshold);
        Serial.printf("[RF] Global RSSI threshold set to %d dBm\n", threshold);
    }
}

void loadRFConfigFromPrefs() {
    uint8_t preset = prefs.getUInt("rfPreset", 1);
    if (preset < 3) {
        setRFPreset(preset);
    } else {
        uint32_t wct = prefs.getUInt("wifiChanTime", 160);
        uint32_t wsi = prefs.getUInt("wifiInterval", 3000);
        uint32_t bsi = prefs.getUInt("bleInterval", 4000);
        uint32_t bsd = prefs.getUInt("bleDuration", 2000);
        String channels = prefsGetString("channels", "1..11");
        int8_t rssiThreshold = prefs.getInt("globalRSSI", -95);
        setCustomRFConfig(wct, wsi, bsi, bsd, channels, rssiThreshold);
    }

#ifdef ARDUINO_XIAO_ESP32C5
    uint8_t bm = prefs.getUInt("bandMode", DEFAULT_BAND_MODE);
    rfConfig.bandMode = (bm > 2) ? DEFAULT_BAND_MODE : bm;
#else
    rfConfig.bandMode = 0;
#endif
    rebuildActiveChannels();

    uint8_t env = prefs.getUChar("rfEnv", (uint8_t)RF_ENV_SUBURBAN);
    if (env > RF_ENV_INDUSTRIAL) env = RF_ENV_SUBURBAN;
    setRFEnvironment((RFEnvironment)env);

#ifdef ARDUINO_XIAO_ESP32C5
    Serial.printf("[RF] Loaded config - Preset: %d, RSSI threshold: %d dBm, band: %u, Env: %d\n", rfConfig.preset, rfConfig.globalRssiThreshold, rfConfig.bandMode, env);
#else
    Serial.printf("[RF] Loaded config - Preset: %d, RSSI threshold: %d dBm, Env: %d\n", rfConfig.preset, rfConfig.globalRssiThreshold, env);
#endif
}

// Detection system variables
DeauthAgg deauthAgg;
std::mutex deauthLogMutex;

void DeauthAgg::add(const DeauthHit &h) {
    total++;
    if (h.toolHint & 0x01) forgeHits++;
    if (h.toolHint & 0x04) bcastHits++;
    const uint32_t now = millis();
    bool isNew = false;
    auto *de = byDst.upsert(macKey(h.destMac, false), now, &isNew);
    if (!de) { untracked++; return; }
    DeauthDstAgg &d = de->val;
    if (isNew) d.channel = h.channel;
    d.count++;
    if (h.isBroadcast) d.broadcastCount++;
    else d.targetedCount++;
    d.lastRssi = h.rssi;
    const uint64_t sk = macKey(h.srcMac, false);
    uint32_t i = 0;
    for (; i < d.srcUsed; i++) if (d.topSrc[i].key == sk) { d.topSrc[i].count++; break; }
    if (i == d.srcUsed) {
        d.distinctSrc++;
        if (d.srcUsed < 5) { d.topSrc[d.srcUsed].key = sk; d.topSrc[d.srcUsed].count = 1; d.srcUsed++; }
    }
    if (!h.isBroadcast) {
        bool un = false;
        auto *ue = srcUnicast.upsert(sk, now, &un);
        if (ue) ue->val++;
        else untracked++;
    }
}

void DeauthAgg::clear() {
    total = forgeHits = bcastHits = untracked = 0;
    byDst.clear();
    srcUnicast.clear();
}

extern String macFmt6(const uint8_t *m);

static String macFromKey(uint64_t k) {
    uint8_t m[6];
    for (int i = 5; i >= 0; i--) { m[i] = (uint8_t)(k & 0xFF); k >>= 8; }
    return macFmt6(m);
}
std::atomic<uint32_t> deauthCount(0);
std::atomic<uint32_t> disassocCount(0);
std::atomic<bool> deauthDetectionEnabled{false};
QueueHandle_t deauthQueue = nullptr;

// Deauth Detection

// Triangulation
TriangulationAccumulator triAccum = {0};
std::atomic<uint8_t> triTargetChannel(0);
std::atomic<uint8_t> triTargetRadio(0);
std::mutex triAccumMutex;
static const uint32_t TRI_SEND_INTERVAL = 2000;

// External declarations
extern Preferences prefs;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern std::vector<uint8_t> CHANNELS;
volatile bool g_sweepHopChannels = false;
static std::vector<uint8_t> g_preSplitChannels;
void splitChannelsBegin(const String &csv) {
    {
        std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
        g_preSplitChannels = CHANNELS;
    }
    g_sweepHopChannels = true;
    parseChannelsCSV(csv);
}
extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern bool isZeroOrBroadcast(const uint8_t *mac);

// Helper functions 
inline uint16_t u16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static const struct { uint8_t oui[3]; const char *vendor; } ouiOverrides[] = {
    {{0x08, 0x00, 0x27}, "Oracle VM"},
};

static uint32_t ouiNumber(const uint8_t *oui)
{
    return ((uint32_t)oui[0] << 16) | ((uint32_t)oui[1] << 8) | oui[2];
}

const char* lookupOuiVendor(const uint8_t *mac)
{
    if (!mac) return nullptr;
    if ((mac[0] & 0x02) && !(mac[0] & 0x01)) return nullptr;

    for (const auto &o : ouiOverrides) {
        if (mac[0] == o.oui[0] && mac[1] == o.oui[1] && mac[2] == o.oui[2]) return o.vendor;
    }

    const uint32_t key = ouiNumber(mac);
    const OuiEntry *const end = OUI_TABLE + OUI_TABLE_SIZE;
    const OuiEntry *const e = std::lower_bound(OUI_TABLE, end, key, [](const OuiEntry &x, uint32_t k) { return ouiNumber(x.oui) < k; });
    return e != end && ouiNumber(e->oui) == key ? OUI_NAMES[e->nameIdx] : nullptr;
}

static bool parseMacLike(const String &ln, Target &out)
{
    if (ln.startsWith("T-") && ln.length() >= 6 && ln.length() <= 9) {
        // T-#### format
        bool validId = true;
        for (size_t i = 2; i < ln.length(); i++) {
            if (!isxdigit(ln[i])) {
                validId = false;
                break;
            }
        }

        if (validId) {
            String idUpper = ln;
            idUpper.toUpperCase();
            memset(&out, 0, sizeof(out));
            strncpy(out.identityId, idUpper.c_str(), sizeof(out.identityId) - 1);
            out.identityId[sizeof(out.identityId) - 1] = '\0';
            out.len = 0;  // 0 indicates identity ID, not MAC
            return true;
        }
    }
    
    // MAC
    String t;
    for (size_t i = 0; i < ln.length(); ++i)
    {
        char c = ln[i];
        if (isxdigit(static_cast<int>(c)))
            t += static_cast<char>(toupper(c));
    }
    if (t.length() == 12)
    {
        for (int i = 0; i < 6; i++)
        {
            out.bytes[i] = static_cast<uint8_t>(strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16));
        }
        out.len = 6;
        return true;
    }
    if (t.length() == 6)
    {
        for (int i = 0; i < 3; i++)
        {
            out.bytes[i] = static_cast<uint8_t>(strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16));
        }
        out.len = 3;
        out.ssid[0] = '\0';
        return true;
    }

    if (ln.length() > 0 && ln.length() <= 32) {
        memset(&out, 0, sizeof(out));
        out.len = 255;
        strncpy(out.ssid, ln.c_str(), sizeof(out.ssid) - 1);
        out.ssid[sizeof(out.ssid) - 1] = '\0';
        return true;
    }

    return false;
}

size_t getTargetCount()
{
    std::lock_guard<std::mutex> lock(randMutex);
    return targets.size();
}

static bool matchesIdentityMacLocked(const char* identityId, const uint8_t* mac)
{
    if (!identityId || strlen(identityId) == 0 || !mac) {
        return false;
    }

    String idStr(identityId);
    auto it = deviceIdentities.find(idStr);
    if (it == deviceIdentities.end()) {
        return false;
    }

    const DeviceIdentity& identity = it->second;

    return std::any_of(identity.macs.begin(), identity.macs.end(),
        [mac](const MacAddress& macAddr) {
            return memcmp(macAddr.bytes.data(), mac, 6) == 0;
        });
}

bool matchesIdentityMac(const char* identityId, const uint8_t* mac)
{
    std::lock_guard<std::mutex> lock(randMutex);
    return matchesIdentityMacLocked(identityId, mac);
}

void rebuildIdentityMacSnapshot()
{
    uint8_t staging[IDENTITY_MAC_SNAPSHOT_CAP][6];
    uint16_t n = 0;
    MacTargetSnap macStaging[MAC_TARGET_SNAPSHOT_CAP];
    uint16_t mn = 0;
    bool idPresent = false;

    {
        std::lock_guard<std::mutex> lock(randMutex);
        for (const auto &t : targets)
        {
            if (t.len == 0 && strlen(t.identityId) > 0) {
                idPresent = true;
                auto it = deviceIdentities.find(String(t.identityId));
                if (it == deviceIdentities.end()) continue;
                for (const auto &macAddr : it->second.macs)
                {
                    if (n >= IDENTITY_MAC_SNAPSHOT_CAP) break;
                    bool dup = false;
                    for (uint16_t j = 0; j < n; j++)
                    {
                        if (memcmp(staging[j], macAddr.bytes.data(), 6) == 0) { dup = true; break; }
                    }
                    if (dup) continue;
                    memcpy(staging[n], macAddr.bytes.data(), 6);
                    n++;
                }
                if (n >= IDENTITY_MAC_SNAPSHOT_CAP) break;
            }
            else if ((t.len == 6 || t.len == 3) && mn < MAC_TARGET_SNAPSHOT_CAP)
            {
                memcpy(macStaging[mn].bytes, t.bytes, 6);
                macStaging[mn].len = t.len;
                mn++;
            }
        }
    }

    portENTER_CRITICAL(&s_snapMux);
    identityMacSnapshotCount.store(0, std::memory_order_release);
    for (uint16_t i = 0; i < n; i++)
    {
        memcpy(identityMacSnapshot[i], staging[i], 6);
    }
    identityMacSnapshotCount.store(n, std::memory_order_release);

    macTargetSnapshotCount.store(0, std::memory_order_release);
    for (uint16_t i = 0; i < mn; i++)
    {
        macTargetSnapshot[i] = macStaging[i];
    }
    macTargetSnapshotCount.store(mn, std::memory_order_release);
    identityTargetPresentSnap.store(idPresent, std::memory_order_release);
    portEXIT_CRITICAL(&s_snapMux);
}

static inline bool matchesIdentityMacSnapshot(const uint8_t *mac)
{
    portENTER_CRITICAL(&s_snapMux);
    uint16_t n = identityMacSnapshotCount.load(std::memory_order_acquire);
    if (n > IDENTITY_MAC_SNAPSHOT_CAP) n = IDENTITY_MAC_SNAPSHOT_CAP;
    bool found = false;
    for (uint16_t i = 0; i < n; i++)
    {
        if (memcmp(identityMacSnapshot[i], mac, 6) == 0) { found = true; break; }
    }
    portEXIT_CRITICAL(&s_snapMux);
    return found;
}

static void loadTargetsList(const String &txt)
{
    {
    std::lock_guard<std::mutex> lock(randMutex);
    targets.clear();
    ssidTargets.clear();
    int start = 0;
    while (start < static_cast<int>(txt.length()))
    {
        int nl = txt.indexOf('\n', start);
        if (nl < 0)
            nl = txt.length();
        String line = txt.substring(start, nl);
        line.trim();
        if (line.length())
        {
            Target t;
            if (parseMacLike(line, t))
            {
                targets.push_back(t);
                if (t.len == 255) {
                    String lower = String(t.ssid);
                    lower.toLowerCase();
                    ssidTargets.push_back(lower);
                }
            }
        }
        start = nl + 1;
    }
    }
    rebuildIdentityMacSnapshot();
}

bool saveTargetsList(const String &txt)
{
    if (prefs.putString("maclist", txt) != txt.length()) {
        Serial.printf("[TARGETS] NVS write failed (%u bytes)\n", (unsigned)txt.length());
        return false;
    }
    loadTargetsList(txt);
    return true;
}

bool matchesSsid(const char *ssid)
{
    if (!ssid || ssid[0] == '\0') return false;
    String lower = String(ssid);
    lower.toLowerCase();
    std::lock_guard<std::mutex> lock(randMutex);
    return std::any_of(ssidTargets.begin(), ssidTargets.end(),
                       [&lower](const String &s) { return lower == s; });
}

bool matchesMac(const uint8_t *mac)
{
    bool allFF = true, allZero = true;
    for (int i = 0; i < 6; i++) {
        if (mac[i] != 0xFF) allFF = false;
        if (mac[i] != 0x00) allZero = false;
    }
    if (allFF || allZero) return false;

    std::lock_guard<std::mutex> lock(randMutex);
    for (const auto &t : targets)
    {
        if (t.len == 0 && strlen(t.identityId) > 0) {
            if (matchesIdentityMacLocked(t.identityId, mac)) {
                return true;
            }
        }
        else if (t.len == 6)
        {
            bool eq = true;
            for (int i = 0; i < 6; i++)
            {
                if (mac[i] != t.bytes[i])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
                return true;
        }
        else if (t.len == 3)
        {
            if (mac[0] == t.bytes[0] && mac[1] == t.bytes[1] && mac[2] == t.bytes[2])
            {
                return true;
            }
        }
    }
    return false;
}

static inline bool IRAM_ATTR matchesMacISR(const uint8_t *mac)
{
    bool hit = false;
    portENTER_CRITICAL(&s_snapMux);
    uint16_t mn = macTargetSnapshotCount.load(std::memory_order_acquire);
    for (uint16_t i = 0; i < mn && !hit; i++)
    {
        const MacTargetSnap &t = macTargetSnapshot[i];
        if (t.len == 6)
        {
            bool eq = true;
            for (int k = 0; k < 6; k++)
            {
                if (mac[k] != t.bytes[k]) { eq = false; break; }
            }
            if (eq) hit = true;
        }
        else if (t.len == 3)
        {
            if (mac[0] == t.bytes[0] && mac[1] == t.bytes[1] && mac[2] == t.bytes[2])
                hit = true;
        }
    }
    const bool idPresent = identityTargetPresentSnap.load(std::memory_order_acquire);
    portEXIT_CRITICAL(&s_snapMux);
    if (hit) return true;
    if (idPresent && matchesIdentityMacSnapshot(mac)) {
        return true;
    }
    return false;
}

static uint8_t scanParkChannel()
{
#if AH_WEB_UI
    const bool keepAp = (WiFi.getMode() & WIFI_MODE_AP) && (apReachDuringScan || WiFi.softAPgetStationNum() > 0);
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    if (keepAp || g_activeChannels.empty()) return (uint8_t)AP_CHANNEL;
#else
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    if (g_activeChannels.empty()) return 0;
#endif
    return g_activeChannels[0];
}

static void hopTimerCb(void *)
{
    if (!hopTimer || activeChannelsEmpty()) return;
    if (g_dronePinChannel.load()) {
        esp_wifi_set_channel(AP_CHANNEL, WIFI_SECOND_CHAN_NONE);
        return;
    }
    static size_t idx = 0;

#if AH_WEB_UI
    if (apHopHold()) return;
    const bool apHasSta = WiFi.softAPgetStationNum() > 0;
#else
    const bool apHasSta = false;
#endif
    const uint8_t triCh = triangulationActive.load() ? triTargetChannel.load() : 0;
    const bool triPin = !apHasSta && triCh >= 1 && triCh <= 14;

#if AH_WEB_UI
    if (apHopScan(idx, apHasSta, triPin)) return;
#endif

    if (triPin) {
        esp_wifi_set_channel(triCh, WIFI_SECOND_CHAN_NONE);
        return;
    }

    const uint8_t ch = activeChannelNext(idx);
    if (ch) esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
}

uint8_t nextActiveScanChannel()
{
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    const std::vector<uint8_t> &pool = g_activeChannels.empty() ? CHANNELS : g_activeChannels;
    if (pool.empty()) return (uint8_t)AP_CHANNEL;
    static size_t i = 0;
    i = (i + 1) % pool.size();
    return pool[i];
}

uint8_t triScanChannel() {
    if (triangulationActive.load()) {
        uint8_t ch = triTargetChannel.load();
        if (ch) return ch;
        return 0;
    }
    return 0;
}


static void IRAM_ATTR detectDeauthFrame(const wifi_promiscuous_pkt_t *ppkt) {
    if (!deauthDetectionEnabled) return;
    if (!deauthQueue) return;
    if (!ppkt || ppkt->rx_ctrl.sig_len < 28) return;

    const uint8_t *payload = ppkt->payload;
    uint8_t version = (payload[0] & 0x03);
    uint8_t type    = (payload[0] >> 2) & 0x03;
    uint8_t subtype = (payload[0] >> 4) & 0x0F;

    if (type != 0 || version != 0) return;

    bool isDisassoc = (subtype == 0x0A);
    bool isDeauth   = (subtype == 0x0C);
    if (!isDisassoc && !isDeauth) return;
    if (payload[1] & 0x08) return;   // retransmit — exact dup, drop (parity with Sentinel)

    DeauthHit hit;
    memcpy(hit.destMac, payload + 4,  6);
    memcpy(hit.srcMac,  payload + 10, 6);
    memcpy(hit.bssid,   payload + 16, 6);
    hit.seqCtrl    = (uint16_t)(payload[22] | (payload[23] << 8));
    hit.reasonCode = (uint16_t)(payload[24] | (payload[25] << 8));
    hit.rssi       = ppkt->rx_ctrl.rssi;
    hit.channel    = ppkt->rx_ctrl.channel;
    hit.timestamp  = millis();
    hit.isDisassoc = isDisassoc;
    hit.isBroadcast = (memcmp(hit.destMac, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
    hit.companyId  = 0;
    hit.toolHint   = 0;
    // tool: FC C0 00 + reason 0x02 + seqCtrl 0xFFF0 (raw bytes 0xF0 0xFF LE).
    // seqCtrl=0xFFF0 is FIXED non-incrementing — legit STA/AP frames increment seq.
    // Combined with reason=2 = high-confidence tool fingerprint.
    if (hit.reasonCode == 0x0002 && hit.seqCtrl == 0xFFF0) hit.toolHint |= 0x01;
    // bit1 was "tool target reason in {1,4,6,7,8}" — REMOVED: these reasons are
    // commonly used by real APs (router reboot, channel switch, etc.) so flagging
    // them alone produces unacceptable false positives. The rate-based detector
    // (≥20 deauths/10s in flood logic below) catches tool floods regardless.
    // tool deauth flood: broadcast dst — informational only, not standalone alert.
    if (hit.isBroadcast) hit.toolHint |= 0x04;

    BaseType_t woken = pdFALSE;
    if (xQueueSendFromISR(deauthQueue, &hit, &woken) != pdTRUE) queueDropNote(QDROP_DEAUTH);
    if (woken) portYIELD_FROM_ISR();
}

static std::atomic<bool> g_sentinelBle{false};
static std::recursive_mutex g_bleLifeMtx;

// Main NimBLE callback
class MyBLEScanCallbacks : public NimBLEScanCallbacks {
    // cppcheck-suppress unusedFunction // NimBLEScanCallbacks override, invoked by NimBLE per advertisement
    void onResult(const NimBLEAdvertisedDevice* advertisedDevice) {
        if (g_sentinelBle.load(std::memory_order_relaxed) && !scanning.load()) {
            const NimBLEAddress &sa = advertisedDevice->getAddress();
            const uint8_t *sv = sa.getVal();
            const uint8_t sm[6] = {sv[5], sv[4], sv[3], sv[2], sv[1], sv[0]};
            const std::vector<uint8_t> &spl = advertisedDevice->getPayload();
            detect_onMeshRadioAdv(sm, sa.getType() == 0 ? 0 : 1, advertisedDevice->getRSSI(),
                                  spl.data(), (uint16_t)spl.size());
            return;
        }
        bleFramesSeen.fetch_add(1, std::memory_order_relaxed);

        int8_t rssi = advertisedDevice->getRSSI();

        if (rssi > -10) return;

        uint8_t mac[6];
        NimBLEAddress addr = advertisedDevice->getAddress();
        String macStr = addr.toString().c_str();
        if (!parseMac6(macStr, mac)) return;

        String deviceName = "";
        if (advertisedDevice->haveName()) {
            std::string nimbleName = advertisedDevice->getName();
            if (nimbleName.length() > 0) {
                deviceName = "";
                for (size_t i = 0; i < nimbleName.length() && i < 31; i++) {
                    uint8_t c = static_cast<uint8_t>(nimbleName[i]);
                    if (c >= 32 && c <= 126) {
                        deviceName += static_cast<char>(c);
                    }
                }
                if (deviceName.length() == 0) {
                    deviceName = "";
                }
            }
        }

        if (randomizationDetectionEnabled && bleAdvQueue && addr.getType() == 1) {
            BleAdvEvent evt = {};
            evt.ms = millis();
            memcpy(evt.mac, mac, 6);
            evt.rssi = rssi;
            strncpy(evt.name, deviceName.c_str(), sizeof(evt.name) - 1);
            evt.name[sizeof(evt.name) - 1] = '\0';
            std::string mfr = advertisedDevice->getManufacturerData();
            evt.mfrDataLen = static_cast<uint8_t>(std::min<size_t>(mfr.size(), sizeof(evt.mfrData)));
            if (evt.mfrDataLen > 0) memcpy(evt.mfrData, mfr.data(), evt.mfrDataLen);
            std::vector<uint8_t> pl = advertisedDevice->getPayload();
            evt.payloadLen = static_cast<uint8_t>(std::min<size_t>(pl.size(), sizeof(evt.payload)));
            if (evt.payloadLen > 0) memcpy(evt.payload, pl.data(), evt.payloadLen);
            if (xQueueSend(bleAdvQueue, &evt, 0) != pdTRUE) queueDropNote(QDROP_BLE_ADV);
        }

        if (droneDetectionEnabled) {
            std::vector<uint8_t> dpl = advertisedDevice->getPayload();
            const uint8_t *dp = dpl.data();
            size_t dlen = dpl.size();
            size_t doff = 0;
            while (doff + 2 <= dlen) {
                uint8_t dl = dp[doff];
                if (dl == 0) { doff += 1; continue; }
                if (doff + 1 + dl > dlen) break;
                if (dp[doff + 1] == 0x16 && dl >= 4 && dp[doff + 2] == 0xFA && dp[doff + 3] == 0xFF) {
                    processDroneOdidBle(mac, rssi, dp + doff + 4, (int)(dlen - (doff + 4)));
                    break;
                }
                doff += 1 + dl;
            }
        }

        if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) {
            return;
        }

        {
            std::vector<uint8_t> payload = advertisedDevice->getPayload();
            detect_onBleAdv(mac, rssi, payload.data(),
                            (uint16_t)payload.size(), nullptr);
        }

        bool isMatch = false;
        if (triangulationActive) {
            isMatch = (triangulationTargetMatches(mac));
        } else {
            isMatch = matchesMac(mac);
        }

        if (isMatch) {
            Hit h;
            memcpy(h.mac, mac, 6);
            h.rssi = rssi;
            h.ch = 0;
            strncpy(h.name, deviceName.c_str(), sizeof(h.name) - 1);
            h.name[sizeof(h.name) - 1] = '\0';
            h.isBLE = true;
            h.bleAddrType = addr.getType();
            if (bleClassifyEnabled) {
                std::vector<uint8_t> pl = advertisedDevice->getPayload();
                bleClassify(pl.data(), pl.size(), h.cls, sizeof(h.cls));
            }

            if (!safeMacQueueSend(&h, pdMS_TO_TICKS(10))) {
                Serial.printf("[BLE] Queue full for %s\n", macStr.c_str());
            }
        }
    }
};

// Probe-system globals shared with scanner_probe.cpp (decls in scanner_internal.h)
ProbeDevicesMap probeDevices;
std::mutex probeMutex;
PsramTable<ProbeName> probeNames;

bool ssidLooksRandom(const char *s, size_t len) {
    if (!s || len < 20) return false;
    bool up = false, lo = false, di = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') up = true;
        else if (c >= 'a' && c <= 'z') lo = true;
        else if (c >= '0' && c <= '9') di = true;
        else return false;
    }
    if (!(up && lo && di)) return false;
    size_t sw = 0;
    for (size_t i = 1; i < len; i++) {
        char a = s[i - 1], b = s[i];
        int ca = (a >= 'A' && a <= 'Z') ? 0 : (a >= 'a' && a <= 'z') ? 1 : 2;
        int cb = (b >= 'A' && b <= 'Z') ? 0 : (b >= 'a' && b <= 'z') ? 1 : 2;
        if (ca != cb) sw++;
    }
    return (sw * 100) / (len - 1) >= 55;
}

bool ssidIsValid(const char *s, size_t len) {
    if (!s || len == 0 || len > 32) return false;
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return false;
        if (c < 0x80) { i++; continue; }
        int n;
        if (c >= 0xC2 && c <= 0xDF) n = 1;
        else if (c >= 0xE0 && c <= 0xEF) n = 2;
        else if (c >= 0xF0 && c <= 0xF4) n = 3;
        else return false;
        if (i + (size_t)n >= len) return false;
        for (int k = 1; k <= n; k++) {
            unsigned char cc = (unsigned char)s[i + k];
            if (cc < 0x80 || cc > 0xBF) return false;
        }
        i += (size_t)n + 1;
    }
    return true;
}

String printableName(const char *s) {
    String out;
    for (; s && *s; ++s) {
        const unsigned char c = (unsigned char)*s;
        if (c >= 0x20 && c != 0x7F) out += (char)c;
    }
    return out;
}

String sanitizeAscii(const char *s, size_t maxLen) {
    String out;
    out.reserve(maxLen);
    for (size_t i = 0; i < maxLen && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&') {
            out += (char)c;
        }
    }
    return out;
}

static std::string sanitizeAsciiStd(const char *s, size_t maxLen) {
    std::string out;
    out.reserve(maxLen);
    for (size_t i = 0; i < maxLen && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\' && c != '<' && c != '>' && c != '&') {
            out += (char)c;
        }
    }
    return out;
}

struct MeshFrameSlot {
    uint16_t seq;
    char txt[fleet::kLineLen];
};
static constexpr uint16_t MESH_FRAME_RING = 256;
static constexpr uint16_t MESH_RESEND_MAX = fleetdev::kAskMaxFrames;
static constexpr uint32_t MESH_RESEND_GAP_MS = 5000;
static MeshFrameSlot *s_meshFrames = nullptr;
static uint16_t s_meshFrameSeq = 1;
static String s_meshScanDone;
static std::mutex s_meshFramesMtx;

static void meshFramesReset() {
    std::lock_guard<std::mutex> lk(s_meshFramesMtx);
    if (!s_meshFrames) {
        s_meshFrames = static_cast<MeshFrameSlot *>(cacheHeapAlloc(MESH_FRAME_RING * sizeof(MeshFrameSlot)));
        if (!s_meshFrames) Serial.println("[MESH] Frame store alloc failed, lost frames cannot be resent");
    }
    if (s_meshFrames)
        for (uint16_t i = 0; i < MESH_FRAME_RING; i++) s_meshFrames[i].seq = 0;
    s_meshFrameSeq = 1;
    s_meshScanDone = "";
}

static uint16_t meshFrameNextSeq() {
    std::lock_guard<std::mutex> lk(s_meshFramesMtx);
    return s_meshFrameSeq;
}

static void meshFrameKeep(uint16_t seq, const String &frame) {
    std::lock_guard<std::mutex> lk(s_meshFramesMtx);
    if (s_meshFrames) {
        MeshFrameSlot &s = s_meshFrames[seq % MESH_FRAME_RING];
        s.seq = seq;
        strlcpy(s.txt, frame.c_str(), sizeof(s.txt));
    }
    if (seq == s_meshFrameSeq && s_meshFrameSeq < 65535) s_meshFrameSeq++;
}

static void meshFrameKeepDone(const String &summary) {
    std::lock_guard<std::mutex> lk(s_meshFramesMtx);
    s_meshScanDone = summary;
}

void deviceScanResend(const String &arg) {
    const int round = arg.indexOf(':');
    const String list = round >= 0 ? arg.substring(round + 1) : arg;
    if (list.length() == 0) {
        String done;
        {
            std::lock_guard<std::mutex> lk(s_meshFramesMtx);
            done = s_meshScanDone;
        }
        const bool ok = done.length() && meshEnqueue(done);
        Serial.printf("[MESH] Scan summary %s\n", ok ? "sent again" : "not available");
        return;
    }
    static uint32_t s_lastResendMs = 0;
    const uint32_t now = millis();
    if (s_lastResendMs && now - s_lastResendMs < MESH_RESEND_GAP_MS) {
        Serial.println("[MESH] Resend request ignored, the last one was under 5 s ago");
        return;
    }
    s_lastResendMs = now | 1;
    uint8_t asked[MESH_FRAME_RING / 8] = {0};
    uint16_t sent = 0, gone = 0, taken = 0;
    int p = 0;
    char txt[fleet::kLineLen];
    while (p < (int)list.length() && taken < MESH_RESEND_MAX) {
        int c = list.indexOf(',', p);
        if (c < 0) c = list.length();
        const long seq = list.substring(p, c).toInt();
        p = c + 1;
        const uint16_t slot = (uint16_t)((unsigned long)seq % MESH_FRAME_RING);
        if (seq <= 0 || (asked[slot >> 3] >> (slot & 7)) & 1) continue;
        asked[slot >> 3] |= (uint8_t)(1u << (slot & 7));
        taken++;
        bool have = false;
        {
            std::lock_guard<std::mutex> lk(s_meshFramesMtx);
            if (s_meshFrames && seq < s_meshFrameSeq) {
                const MeshFrameSlot &s = s_meshFrames[seq % MESH_FRAME_RING];
                if (s.seq == seq) {
                    strlcpy(txt, s.txt, sizeof(txt));
                    have = true;
                }
            }
        }
        if (have && meshEnqueue(String(txt))) sent++;
        else gone++;
    }
    Serial.printf("[MESH] Resending %u device frames, %u no longer held\n", (unsigned)sent, (unsigned)gone);
}

void snifferScanTask(void *pv)
{
    sentinel_kill();
    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" :
                 (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";

    int duration = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int*>(pv)));
    bool forever = (duration <= 0);

    Serial.printf("[SNIFFER] Starting device scan %s\n",
                  forever ? "(forever)" : String("for " + String(duration) + "s").c_str());
    memMark("sniffer task");

    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        if (apInfoQueue == nullptr) {
            apInfoQueue = xQueueCreateWithCaps(AP_INFO_QUEUE_LEN, sizeof(ApInfoEvent), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        }
        if (apInfoQueue) xQueueReset(apInfoQueue);
        g_apQueueDrops = 0;
        apCaptureEnabled = true;
        if (!radioStartSTA()) {
            Serial.println("[SNIFFER] Abort: WiFi radio start failed");
            apCaptureEnabled = false;
            radioStopSTA();
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Device scan failed - WiFi radio start error\n";
            }
            sendToSerial1(getNodeId() + ": DEVICE_SCAN_ACK:FAILED", true);
            scanning = false;
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
        memMark("sta radio");
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        radioStartBLE();
        vTaskDelay(pdMS_TO_TICKS(200));
        memMark("ble radio");
    }

    if (probeDetectionEnabled) {
        probeQueueCreate(16);
        if (probeRequestQueue) xQueueReset(probeRequestQueue);
        else Serial.println("[PROBE] queue alloc failed - probe capture inert");
        g_probeQueueDrops = 0;
    }

    uint32_t bleInterval = BLE_SCAN_INTERVAL;

    scanning = true;
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Sniffer scan - Mode: " + std::string(modeStr.c_str()) +
                                  " (IN PROGRESS)\nTarget Hits: 0\nStarting...\n";
    }
    uniqueMacs.clear();
    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        snifferDevices.clear();
        snifferDevices.setEvictHook(snifferEvictToDB, nullptr);
        snifferApSeen = snifferBleSeen = snifferMeshSent = 0;
    }
    Serial.printf("[SCANMEM] start internal=%u largest=%u psram=%u psram_largest=%u cache_free=%u cache=%u\n",
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM),
                  (unsigned)cacheHeapFreeBytes(), (unsigned)cacheHeapSize());
    const size_t kTopLive = 50, kTopFinal = 100;
    Hit *topHits = static_cast<Hit *>(heap_caps_malloc(kTopFinal * sizeof(Hit), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    bool *topTarget = static_cast<bool *>(heap_caps_malloc(kTopFinal * sizeof(bool), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    totalHits = 0;
    framesSeen = 0;
    bleFramesSeen = 0;
    lastScanStart = millis();
    lastScanSecs = duration;
    lastScanForever = forever;
    scanSetCountdown(duration, forever);

    unsigned long lastBLEScan = 0;
    unsigned long lastWiFiScan = 0;
    unsigned long lastMeshUpdate = 0;
    uint32_t lastDbCheckpoint = millis();
    const unsigned long MESH_DEVICE_SCAN_UPDATE_INTERVAL = 3000;
    unsigned long lastTotalPrint = 0;
    size_t lastTotalAp = SIZE_MAX, lastTotalBle = SIZE_MAX, lastTotalUniq = SIZE_MAX;
    int lastTotalHits = -1;
    // Fire first in-progress results write on first loop iteration so the UI
    // moves off the "Scan starting..." placeholder within ~1 tick.
    unsigned long nextResultsUpdate = millis();
    size_t lastWrittenHitCount = SIZE_MAX;

    if (!getMeshSessionDedup()) meshDedupClear();

    const bool fleetFrames = g_deviceScanFleetFrames.exchange(false);
    meshFramesReset();
    String meshBatch;
    std::vector<String> meshBatchMacs;
    std::vector<uint64_t> meshBatchKeys;
    unsigned long meshBatchStart = 0;
    const unsigned long MESH_BATCH_HOLD_MS = 10000;
    const String meshNode = getNodeId();
    const size_t meshHead = meshNode.length() + 2 + 2 + 5;
    auto flushMeshBatch = [&]() {
        if (meshBatch.length() == 0) return;
        uint16_t seq = 0;
        String frame;
        if (fleetFrames) {
            char head[24];
            seq = meshFrameNextSeq();
            fleetdev::frameHead(meshNode.c_str(), seq, head, sizeof(head));
            frame = String(head) + "|" + meshBatch;
        } else {
            frame = meshBatch;
        }
        if (meshEnqueue(frame)) {
            if (fleetFrames) meshFrameKeep(seq, frame);
            {
                std::lock_guard<std::mutex> lock(snifferCacheMutex);
                for (uint64_t k : meshBatchKeys) {
                    auto *e = snifferDevices.find(k);
                    if (e && !(e->val.flags & SNIFF_MESH_SENT)) {
                        e->val.flags |= SNIFF_MESH_SENT;
                        snifferMeshSent++;
                    }
                }
            }
            for (const auto &m : meshBatchMacs) meshMarkMacSent(m);
        }
        meshBatch = "";
        meshBatchMacs.clear();
        meshBatchKeys.clear();
    };
    auto addMeshDeviceRow = [&](const Hit &h, const String &mac, uint64_t key) {
        for (uint64_t k : meshBatchKeys) if (k == key) return;
        const String name(h.name);
        const bool named = name.length() > 0 && name != (h.isBLE ? "Unknown" : "[Hidden]");
        if (!fleetFrames) {
            String row = "DEVICE:" + mac + (h.isBLE ? " B " : " W ") + String(h.rssi);
            if (!h.isBLE && h.ch > 0) row += " C" + String(h.ch);
            if (named) row += " N:" + meshRowName(name);
            const String firstFrame = meshNode + ": " + row;
            if (firstFrame.length() > (size_t)MAX_MESH_SIZE) return;
            String compact = mac;
            compact.replace(":", "");
            compact += row.substring(7 + mac.length());
            const String candidate = meshBatch.length() == 0 ? firstFrame : (meshBatch + "\n" + compact);
            const size_t meshCap = g_meshcoreTransport ? (size_t)meshcoreTextCap() : (size_t)MAX_MESH_SIZE;
            if (candidate.length() > meshCap) {
                flushMeshBatch();
                meshBatch = firstFrame;
            } else {
                meshBatch = candidate;
            }
            if (meshBatchMacs.empty()) meshBatchStart = millis();
            meshBatchMacs.push_back(mac);
            meshBatchKeys.push_back(key);
            return;
        }
        char tok[fleetdev::kRowMax + 1];
        const size_t tokLen = fleetdev::encodeRow(h.mac, h.isBLE, h.rssi, h.isBLE ? 0 : h.ch, named ? h.name : "",
                                                  tok, sizeof(tok));
        const size_t radioCap = g_meshcoreTransport ? (size_t)meshcoreTextCap() : (size_t)MAX_MESH_SIZE;
        const size_t meshCap = radioCap > fleet::kRelayOverhead ? radioCap - fleet::kRelayOverhead : 0;
        if (!tokLen || meshHead + 1 + tokLen > meshCap) return;
        if (meshBatch.length() && meshHead + meshBatch.length() + 1 + tokLen + 1 > meshCap) flushMeshBatch();
        if (meshBatch.length()) meshBatch += "|";
        meshBatch += tok;
        if (meshBatchMacs.empty()) meshBatchStart = millis();
        meshBatchMacs.push_back(mac);
        meshBatchKeys.push_back(key);
    };
    struct MeshRowSrc {
        uint64_t key = 0;
        Hit hit;
    };
    // Bounded pass from a rotating cursor; rows are built outside the table lock.
    size_t meshCursor = 0;
    auto queueUnsentRows = [&](size_t scanBudget, size_t rowBudget, uint32_t *skipped) -> size_t {
        MeshRowSrc picks[16];
        size_t done = 0;
        while (done < rowBudget) {
            size_t nPick = 0;
            {
                std::lock_guard<std::mutex> lock(snifferCacheMutex);
                const size_t n = snifferDevices.size();
                if (n == 0) break;
                if (meshCursor >= n) meshCursor = 0;
                size_t examined = 0;
                while (examined < n && examined < scanBudget && nPick < 16 && done + nPick < rowBudget) {
                    const auto &e = snifferDevices.at(meshCursor);
                    if (!(e.val.flags & SNIFF_MESH_SENT)) picks[nPick++] = {e.key, e.val.hit};
                    meshCursor = (meshCursor + 1) % n;
                    examined++;
                }
                scanBudget -= examined;
            }
            if (nPick == 0) break;
            for (size_t i = 0; i < nPick; i++) {
                const Hit &h = picks[i].hit;
                const String macStr = macFmt6(h.mac);
                if (!meshShouldSendMac(macStr)) {
                    if (skipped) (*skipped)++;
                    continue;
                }
                addMeshDeviceRow(h, macStr, picks[i].key);
                done++;
            }
            if (scanBudget == 0) break;
        }
        return done;
    };

    NimBLEScan *bleScan = pBLEScan;

    while ((forever && !stopRequested) ||
           (!forever && (int)(millis() - lastScanStart) < duration * 1000 && !stopRequested))
    {
        bleScan = pBLEScan;

        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) &&
            (lastWiFiScan == 0 || millis() - lastWiFiScan >= rfConfig.wifiScanInterval)) {
            lastWiFiScan = millis();

            if (stopRequested) break;
            Serial.println("[SNIFFER] Scanning WiFi networks (all channels)...");
            std::vector<uint8_t> sweepCh = g_sweepHopChannels ? channelsSnapshot() : std::vector<uint8_t>{0};
            for (uint8_t sweepChan : sweepCh) {
            if (hopTimer) esp_timer_stop(hopTimer);
#if AH_WEB_UI
            hopScanAbort();
#endif
            esp_wifi_set_promiscuous(false);
            WiFi.setScanTimeout(AH_SCAN_TIMEOUT_MS);
            WiFi.setScanActiveMinTime(AH_SCAN_ACTIVE_MIN_MS);
            int networksFound = WiFi.scanNetworks(false, true, false, rfConfig.wifiChannelTime, sweepChan);
            WiFi.setScanActiveMinTime(AH_SCAN_ACTIVE_MIN_DEFAULT_MS);
            esp_wifi_set_promiscuous(true);
            if (const uint8_t park = scanParkChannel()) esp_wifi_set_channel(park, WIFI_SECOND_CHAN_NONE);
            if (hopTimer) esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
            if (stopRequested) break;

            for (int i = 0; i < networksFound; i++) {
                const uint8_t *bssidBytes = WiFi.BSSID(i);
                if (!bssidBytes) continue;
                int32_t rssi = WiFi.RSSI(i);
                if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) continue;

                if (snifferTouch(bssidBytes, false, (int8_t)rssi, WiFi.channel(i))) continue;

                char bstr[18];
                snprintf(bstr, sizeof(bstr), "%02X:%02X:%02X:%02X:%02X:%02X",
                         bssidBytes[0], bssidBytes[1], bssidBytes[2], bssidBytes[3], bssidBytes[4], bssidBytes[5]);
                String bssid = bstr;
                String ssid = WiFi.SSID(i);
                if (ssid.length() == 0 || !ssidIsValid(ssid.c_str(), ssid.length())) ssid = "[Hidden]";

                {
                    Hit h;
                    memcpy(h.mac, bssidBytes, 6);
                    h.rssi = rssi;
                    h.ch = WiFi.channel(i);
                    h.auth = WiFi.encryptionType(i);
                    strncpy(h.name, ssid.c_str(), sizeof(h.name) - 1);
                    h.name[sizeof(h.name) - 1] = '\0';
                    h.isBLE = false;

                    if (!snifferAdd(h)) continue;

                    if (matchesMac(bssidBytes)) {
                        totalHits = totalHits + 1;
                    }

                    String logEntry = "WiFi AP: " + bssid + " SSID: " + ssid +
                                      " RSSI: " + String(rssi) + "dBm CH: " + String(WiFi.channel(i));

                    if (gpsValid)
                    {
                        if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                            logEntry += " GPS: " + String(gpsLat, 6) + "," + String(gpsLon, 6);
                            xSemaphoreGive(gpsMutex);
                        }
                    }

                    Serial.println("[SNIFFER] " + logEntry);
                    logToSD(logEntry);

                    if (matchesMac(bssidBytes)) {
                        sendMeshNotification(h);
                    }
                }
            }

            WiFi.scanDelete();
            Serial.printf("[SNIFFER] WiFi scan found %d networks\n", networksFound);
            }
            if (stopRequested) break;
            vTaskDelay(pdMS_TO_TICKS(10));
        }

        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) && apInfoQueue) {
            ApInfoEvent ae;
            UBaseType_t apDrained = 0;
            const UBaseType_t apWaiting = uxQueueMessagesWaiting(apInfoQueue);
            while (apDrained < apWaiting && xQueueReceive(apInfoQueue, &ae, 0) == pdTRUE) {
                apDrained++;
                if (!triangulationActive && ae.rssi < rfConfig.globalRssiThreshold) continue;
                if (snifferTouch(ae.bssid, false, ae.rssi, ae.channel)) continue;

                char bstr[18];
                snprintf(bstr, sizeof(bstr), "%02X:%02X:%02X:%02X:%02X:%02X",
                         ae.bssid[0], ae.bssid[1], ae.bssid[2], ae.bssid[3], ae.bssid[4], ae.bssid[5]);
                String bssid = bstr;
                String ssid = (ae.ssid[0] && ssidIsValid(ae.ssid, strlen(ae.ssid))) ? String(ae.ssid) : String("[Hidden]");

                {
                    Hit h;
                    memcpy(h.mac, ae.bssid, 6);
                    h.rssi = ae.rssi;
                    h.ch = ae.channel;
                    h.auth = ae.auth;
                    strncpy(h.name, ssid.c_str(), sizeof(h.name) - 1);
                    h.name[sizeof(h.name) - 1] = '\0';
                    h.isBLE = false;

                    if (!snifferAdd(h)) continue;

                    if (matchesMac(ae.bssid)) {
                        totalHits = totalHits + 1;
                    }

                    String logEntry = "WiFi AP: " + bssid + " SSID: " + ssid +
                                      " RSSI: " + String(ae.rssi) + "dBm CH: " + String(ae.channel);

                    if (gpsValid)
                    {
                        if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                            logEntry += " GPS: " + String(gpsLat, 6) + "," + String(gpsLon, 6);
                            xSemaphoreGive(gpsMutex);
                        }
                    }

                    Serial.println("[SNIFFER] " + logEntry);
                    logToSD(logEntry);

                    if (matchesMac(ae.bssid)) {
                        sendMeshNotification(h);
                    }
                }
            }
        }

        if (bleScan && (currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) &&
            (millis() - lastBLEScan >= bleInterval || lastBLEScan == 0))
        {
            lastBLEScan = millis();

            Serial.println("[SNIFFER] Scanning BLE devices...");
#if AH_WEB_UI && defined(ARDUINO_XIAO_ESP32C5)
            apServiceNow();
#endif

            {
                NimBLEScanResults scanResults = bleListen(rfConfig.bleScanDuration, 2 * rfConfig.bleScanDuration);
                if (stopRequested) break;
#if AH_WEB_UI && defined(ARDUINO_XIAO_ESP32C5)
                apServiceNow();
#endif

                for (int i = 0; i < scanResults.getCount(); i++)
                {
                    const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                    String macStr = device->getAddress().toString().c_str();
                    macStr.toUpperCase();
                    int8_t rssi = device->getRSSI();
                    if (rssi > -10) continue;

                    if (rssi < rfConfig.globalRssiThreshold) {
                        continue;
                    }

                    uint8_t bleMac[6];
                    if (!parseMac6(macStr, bleMac)) continue;
                    if (snifferTouch(bleMac, true, rssi, 0)) continue;

                    {
                        String name = device->haveName() ? String(device->getName().c_str()) : "";
                        String cleanName = "";
                        for (size_t j = 0; j < name.length(); j++)
                        {
                            char c = name[j];
                            if (c >= 32 && c <= 126)
                            {
                                cleanName += c;
                            }
                        }
                        if (cleanName.length() == 0)
                            cleanName = "";

                        const uint8_t *mac = bleMac;
                        {
                            Hit h;
                            memcpy(h.mac, mac, 6);
                            h.rssi = rssi;
                            h.ch = 0;
                            strncpy(h.name, cleanName.c_str(), sizeof(h.name) - 1);
                            h.name[sizeof(h.name) - 1] = '\0';
                            h.isBLE = true;
                            h.bleAddrType = device->getAddress().getType();
                            {
                                std::string mfr = device->getManufacturerData();
                                h.isApple = (mfr.size() >= 2 && (uint8_t)mfr[0] == 0x4C && (uint8_t)mfr[1] == 0x00);
                                if (bleClassifyEnabled) {
                                    std::vector<uint8_t> pl = device->getPayload();
                                    bleClassify(pl.data(), pl.size(), h.cls, sizeof(h.cls));
#if AH_SELFTEST
                                    String hex;
                                    for (uint8_t b : pl) { char x[3]; snprintf(x, sizeof(x), "%02X", b); hex += x; }
                                    Serial.printf("[ADV] %s %s %s\n", macStr.c_str(), hex.c_str(), h.cls[0] ? h.cls : "-");
#endif
                                }
                            }
                            if (!snifferAdd(h)) continue;

                            String logEntry = "BLE Device: " + macStr + " Name: " + cleanName +
                                            " RSSI: " + String(rssi) + "dBm";
                            if (h.cls[0]) logEntry += " Class: " + String(h.cls);

                            if (gpsValid)
                            {
                                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                                    logEntry += " GPS: " + String(gpsLat, 6) + "," + String(gpsLon, 6);
                                    xSemaphoreGive(gpsMutex);
                                }
                            }

                            Serial.println("[SNIFFER] " + logEntry);
                            logToSD(logEntry);

                            if (matchesMac(mac))
                            {
                                sendMeshNotification(h);
                                totalHits = totalHits + 1;
                            }
                        }
                    }
                }

                bleScan->clearResults();
                Serial.printf("[SNIFFER] BLE scan found %d devices\n", scanResults.getCount());
                {
                    static uint8_t bleScanMarks = 0;
                    if (bleScanMarks < 3) { bleScanMarks++; memMark("after ble scan"); }
                }
                vTaskDelay(pdMS_TO_TICKS(10));
            }
        }

        if (millis() - lastMeshUpdate >= MESH_DEVICE_SCAN_UPDATE_INTERVAL)
        {
            lastMeshUpdate = millis();
            queueUnsentRows(4096, 64, nullptr);
            if (!meshBatchMacs.empty() && millis() - meshBatchStart >= MESH_BATCH_HOLD_MS) flushMeshBatch();
        }

        deviceDBIdleSweep();

        if (millis() - lastDbCheckpoint >= 60000 && !stopRequested &&
            (forever || (int)(millis() - lastScanStart) < duration * 1000)) {
            lastDbCheckpoint = millis();
            snifferCheckpointToDB();
        }

        // Drain probeRequestQueue when captureProbes is enabled during device scan
        if (probeDetectionEnabled && probeRequestQueue) {
            ProbeRequestEvent pEvt;
            int pCount = 0;
            const UBaseType_t pWaiting = uxQueueMessagesWaiting(probeRequestQueue);
            while ((UBaseType_t)pCount < pWaiting && xQueueReceive(probeRequestQueue, &pEvt, 0) == pdTRUE) {
                pCount++;

                // Handle probe responses — map responding AP to device
                if (pEvt.isProbeResponse) {
                    char devMac[18];
                    snprintf(devMac, sizeof(devMac), "%02X:%02X:%02X:%02X:%02X:%02X",
                             pEvt.addr1[0], pEvt.addr1[1], pEvt.addr1[2],
                             pEvt.addr1[3], pEvt.addr1[4], pEvt.addr1[5]);
                    char respSsid[33] = {0};
                    extractSsidFromIE(pEvt.payload, pEvt.payloadLen, 36, respSsid, sizeof(respSsid));
                    std::lock_guard<std::mutex> lock(probeMutex);
                    auto pit = probeDevices.find(String(devMac));
                    if (pit != probeDevices.end()) {
                        ProbeDevice &pd = pit->second;
                        char apBssid[18];
                        snprintf(apBssid, sizeof(apBssid), "%02X:%02X:%02X:%02X:%02X:%02X",
                                 pEvt.addr3[0], pEvt.addr3[1], pEvt.addr3[2],
                                 pEvt.addr3[3], pEvt.addr3[4], pEvt.addr3[5]);
                        strncpy(pd.respondingAP, apBssid, 17);
                        pd.respondingAP[17] = '\0';
                        if (respSsid[0]) {
                            strncpy(pd.respondingSSID, respSsid, 32);
                            pd.respondingSSID[32] = '\0';
                            addProbeSsid(pd, respSsid);
                            probeNoteName(respSsid, true);
                        }
                    }
                    continue;
                }

                if (pEvt.dstMatch) {
                    if (!matchesMac(pEvt.mac)) continue;
                }

                char pmac[18];
                snprintf(pmac, sizeof(pmac), "%02X:%02X:%02X:%02X:%02X:%02X",
                         pEvt.mac[0], pEvt.mac[1], pEvt.mac[2],
                         pEvt.mac[3], pEvt.mac[4], pEvt.mac[5]);

                char pssid[33] = {0};
                bool pHasSsid = false;
                bool pWildcard = false;
                if (!pEvt.dstMatch) {
                    pHasSsid = extractSsidFromProbe(pEvt.payload, pEvt.payloadLen, pssid, sizeof(pssid), &pWildcard);
                }

                bool pRandomized = (pEvt.mac[0] & 0x02) && !(pEvt.mac[0] & 0x01);

                std::lock_guard<std::mutex> lock(probeMutex);
                if (pHasSsid) probeNoteName(pssid, false);

                auto pit = probeDevices.find(String(pmac));
                if (pit != probeDevices.end()) {
                    ProbeDevice &pd = pit->second;
                    pd.rssi = pEvt.rssi;
                    pd.lastSeen = millis();
                    pd.probeCount++;
                    if (pHasSsid) addProbeSsid(pd, pssid);
                    if (pWildcard) pd.wildcardCount++;
                } else {
                    probeMakeRoom();
                    ProbeDevice pd = {};
                    memcpy(pd.mac, pEvt.mac, 6);
                    pd.rssi = pEvt.rssi;
                    pd.rssiMin = pEvt.rssi;
                    pd.rssiMax = pEvt.rssi;
                    pd.channel = pEvt.channel;
                    pd.firstSeen = millis();
                    pd.lastSeen = millis();
                    pd.probeCount = 1;
                    pd.isRandomized = pRandomized;
                    pd.respondingAP[0] = '\0';
                    pd.respondingSSID[0] = '\0';
                    if (!pRandomized) {
                        const char *pvLocal = lookupOuiVendor(pEvt.mac);
                        if (pvLocal) strncpy(pd.vendor, pvLocal, sizeof(pd.vendor) - 1);
                    }
                    if (pHasSsid) addProbeSsid(pd, pssid);
                    if (pWildcard) pd.wildcardCount++;
                    probeDevices[String(pmac)] = pd;
                }
            }
        }

        const size_t devicesSeen = (size_t)snifferApSeen + snifferBleSeen;
        if ((int32_t)(millis() - nextResultsUpdate) >= 0 || devicesSeen != lastWrittenHitCount) {
            size_t nTargets = 0;
            const size_t nTop = (topHits && topTarget) ? snifferTop(topHits, topTarget, kTopLive, &nTargets) : 0;

            std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);

            std::string results = "Sniffer scan - Mode: " + std::string(modeStr.c_str()) + " (IN PROGRESS)\n";
            results += "Elapsed: " + std::to_string((millis() - lastScanStart) / 1000) + "s";
            if (!forever && duration > 0) {
                results += " / " + std::to_string(duration) + "s";
            }
            results += "\nWiFi APs: " + std::to_string(snifferApSeen) +
                      "\nBLE devices: " + std::to_string(snifferBleSeen) +
                      "\nUnique devices: " + std::to_string(uniqueMacs.inserted()) +
                      "\nTarget Hits: " + std::to_string(totalHits) + "\n\n";

            for (size_t ti = 0; ti < nTop; ti++) {
                const Hit &hit = topHits[ti];
                const bool isTarget = ti < nTargets;
                results += std::string(hit.isBLE ? "BLE " : "WiFi");
                char macStr[18];
                snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                         hit.mac[0], hit.mac[1], hit.mac[2], hit.mac[3], hit.mac[4], hit.mac[5]);
                results += " " + std::string(macStr);
                results += " RSSI=" + std::to_string(hit.rssi) + "dBm";
                results += fmtRange(hit.rssi, hit.isBLE);
                if (!hit.isBLE && hit.ch > 0) results += " CH=" + std::to_string(hit.ch);
                if (strlen(hit.name) > 0 && strcmp(hit.name, "Unknown") != 0 && strcmp(hit.name, "[Hidden]") != 0) {
                    results += " \"" + std::string(hit.name) + "\"";
                }
                results += fmtAuth(hit);
                if (isTarget) results += " TARGET";
                if (hit.isBLE && hit.isApple) results += " APPLE";
                if (hit.isBLE && hit.cls[0]) results += std::string(" C=") + hit.cls;
                if (hit.isBLE && hitRotates(hit)) results += " RAND";
                { const char *hv = (hit.isBLE && hit.bleAddrType) ? nullptr : lookupOuiVendor(hit.mac); if (hv) results += std::string(" V=") + hv; }
                results += "\n";
            }
            if (devicesSeen > nTop) {
                results += "... (" + std::to_string(devicesSeen - nTop) + " more)\n";
            }

            // Append probe intelligence if captureProbes enabled
            if (probeDetectionEnabled) {
                std::lock_guard<std::mutex> plock(probeMutex);
                if (!probeDevices.empty()) {
                    results += "\n--- Probe Intelligence (" + std::to_string(probeDevices.size()) + " probing devices) ---\n";
                    int pShown = 0;
                    for (const auto &pp : probeDevices) {
                        if (pShown++ >= 20) break;
                        const ProbeDevice &pd = pp.second;
                        results += std::string(pp.first.c_str());
                        if (pd.isRandomized) {
                            results += " Rand";
                        } else if (pd.vendor[0]) {
                            std::string v = sanitizeAsciiStd(pd.vendor, sizeof(pd.vendor));
                            if (!v.empty()) results += " " + v;
                        }
                        if (pd.name[0]) {
                            std::string n = sanitizeAsciiStd(pd.name, sizeof(pd.name));
                            if (!n.empty()) results += " NAME=\"" + n + "\"";
                        }
                        if (pd.ssidCount > 0) {
                            bool any = false;
                            for (uint8_t si = 0; si < pd.ssidCount; si++) {
                                std::string s = sanitizeAsciiStd(pd.ssids[si], 33);
                                if (s.empty()) continue;
                                if (!any) { results += " probes:"; any = true; }
                                else results += ",";
                                bool ghost = probeNameIsGhost(pd.ssids[si]);
                                results += (ghost ? "~\"" : "\"") + s + "\"";
                            }
                        }
                        if (pd.respondingSSID[0]) {
                            std::string rs = sanitizeAsciiStd(pd.respondingSSID, sizeof(pd.respondingSSID));
                            if (!rs.empty()) {
                                results += " AP=\"" + rs + "\"";
                                if (pd.respondingAP[0]) {
                                    std::string rap = sanitizeAsciiStd(pd.respondingAP, sizeof(pd.respondingAP));
                                    if (!rap.empty()) results += " APBSSID=" + rap;
                                }
                            }
                        }
                        results += " x" + std::to_string(pd.probeCount) + "\n";
                    }
                }
            }

            antihunter::lastResults = results;
            nextResultsUpdate = millis() + 1000;
            lastWrittenHitCount = devicesSeen;
        }

        {
            size_t nAp = snifferApSeen, nBle = snifferBleSeen, nUniq = uniqueMacs.inserted();
            int nHits = totalHits.load();
            bool changed = (nAp != lastTotalAp || nBle != lastTotalBle ||
                            nUniq != lastTotalUniq || nHits != lastTotalHits);
            if (changed || (millis() - lastTotalPrint) >= 5000) {
                size_t held, evicted, unstored, tableBytes;
                {
                    std::lock_guard<std::mutex> lock(snifferCacheMutex);
                    held = snifferDevices.size();
                    evicted = snifferDevices.evicted();
                    unstored = snifferDevices.allocFailures();
                    tableBytes = snifferDevices.bytesUsed();
                }
                Serial.printf("[SNIFFER] Total: WiFi APs=%u, BLE=%u, Unique=%u, Hits=%d held=%u evicted=%u unstored=%u qdrop=%u pqdrop=%u table=%uB psram_free=%u\n",
                              (unsigned)nAp, (unsigned)nBle, (unsigned)nUniq, nHits, (unsigned)held,
                              (unsigned)evicted, (unsigned)unstored, (unsigned)g_apQueueDrops.load(),
                              (unsigned)g_probeQueueDrops.load(),
                              (unsigned)tableBytes, (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
                lastTotalPrint = millis();
                lastTotalAp = nAp; lastTotalBle = nBle; lastTotalUniq = nUniq; lastTotalHits = nHits;
            }
        }


        vTaskDelay(pdMS_TO_TICKS(200));
    }

    if (bleScan && bleScan->isScanning())
    {
        bleScan->stop();
        delay(100);
        bleScan->clearResults();
    }

    // Save probe data to SD if captureProbes was enabled
    bool hadProbes = probeDetectionEnabled.load();
    if (hadProbes) {
        std::lock_guard<std::mutex> plock(probeMutex);
        mergeProbeDevicesToDB(probeDevices);
        saveProbeDB(true);
        Serial.printf("[SNIFFER] Saved %u probe devices to DB\n", probeDevices.size());
    }

    apCaptureEnabled = false;
    probeDetectionEnabled = false;
    scanning = false;
    lastScanEnd = millis();

    radioStopSTA();
#ifdef ARDUINO_XIAO_ESP32C5
    releaseProbeQueue();
#endif
    delay(500);

    // Write final results immediately so UI shows them while mesh TX runs
    {
        size_t nTargets = 0;
        const size_t nTop = (topHits && topTarget) ? snifferTop(topHits, topTarget, kTopFinal, &nTargets) : 0;
        const size_t devicesSeen = (size_t)snifferApSeen + snifferBleSeen;

        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);

        std::string results =
            "Sniffer scan - Mode: " + std::string(modeStr.c_str()) +
            " Duration: " + (forever ? std::string("Forever\n") : (std::to_string(duration) + "s\n")) +
            "WiFi Frames seen: " + std::to_string(framesSeen) + "\n" +
            "BLE Frames seen: " + std::to_string(bleFramesSeen) + "\n" +
            "Target Hits: " + std::to_string(totalHits) + "\n" +
            "Unique devices: " + std::to_string(uniqueMacs.inserted()) + "\n\n";

        for (size_t ti = 0; ti < nTop; ti++) {
            const Hit &hit = topHits[ti];
            const bool isTarget = ti < nTargets;

            results += (hit.isBLE ? "BLE  " : "WiFi ");
            results += macFmt6(hit.mac).c_str();
            results += " RSSI=" + std::to_string(hit.rssi) + "dBm";
            results += fmtRange(hit.rssi, hit.isBLE);

            if (!hit.isBLE && hit.ch > 0) {
                results += " CH=" + std::to_string(hit.ch);
            }

            if (strlen(hit.name) > 0 && strcmp(hit.name, "WiFi") != 0 && strcmp(hit.name, "Unknown") != 0) {
                results += " \"";
                results += hit.name;
                results += "\"";
            }

            // Add probe intelligence for target hits (what they're probing for)
            if (hadProbes) {
                char hitMacStr[18];
                snprintf(hitMacStr, sizeof(hitMacStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                         hit.mac[0], hit.mac[1], hit.mac[2], hit.mac[3], hit.mac[4], hit.mac[5]);
                std::lock_guard<std::mutex> plock(probeMutex);
                auto pit = probeDevices.find(String(hitMacStr));
                if (pit != probeDevices.end() && pit->second.ssidCount > 0) {
                    bool any = false;
                    for (uint8_t si = 0; si < pit->second.ssidCount; si++) {
                        std::string s = sanitizeAsciiStd(pit->second.ssids[si], 33);
                        if (s.empty()) continue;
                        if (!any) { results += " probes:"; any = true; }
                        else results += ",";
                        bool ghost = probeNameIsGhost(pit->second.ssids[si]);
                        results += (ghost ? "~\"" : "\"") + s + "\"";
                    }
                }
            }

            results += fmtAuth(hit);
                if (isTarget) results += " TARGET";
            if (hit.isBLE && hit.isApple) results += " APPLE";
            if (hit.isBLE && hit.cls[0]) results += std::string(" C=") + hit.cls;
            if (hit.isBLE && hitRotates(hit)) results += " RAND";
            { const char *hv = (hit.isBLE && hit.bleAddrType) ? nullptr : lookupOuiVendor(hit.mac); if (hv) results += std::string(" V=") + hv; }
            results += "\n";
        }

        if (devicesSeen > nTop) {
            results += "... (" + std::to_string(devicesSeen - nTop) + " more)\n";
        }

        // Append probe intelligence summary if captureProbes was enabled
        if (hadProbes) {
            std::lock_guard<std::mutex> plock(probeMutex);
            if (!probeDevices.empty()) {
                results += "\n--- Probe Intelligence (" + std::to_string(probeDevices.size()) + " probing devices) ---\n";
                size_t pShown = 0;
                for (const auto &pp : probeDevices) {
                    if (pShown++ >= PROBE_RESULTS_SHOW) {
                        results += "... (" + std::to_string(probeDevices.size() - PROBE_RESULTS_SHOW) + " more in the probe database)\n";
                        break;
                    }
                    const ProbeDevice &pd = pp.second;
                    results += std::string(pp.first.c_str());
                    if (pd.isRandomized) results += " Rand";
                    else if (pd.vendor[0]) {
                        std::string v = sanitizeAsciiStd(pd.vendor, sizeof(pd.vendor));
                        if (!v.empty()) results += " " + v;
                    }
                    if (pd.name[0]) {
                        std::string n = sanitizeAsciiStd(pd.name, sizeof(pd.name));
                        if (!n.empty()) results += " NAME=\"" + n + "\"";
                    }
                    if (pd.ssidCount > 0) {
                        bool any = false;
                        for (uint8_t si = 0; si < pd.ssidCount; si++) {
                            std::string s = sanitizeAsciiStd(pd.ssids[si], 33);
                            if (s.empty()) continue;
                            if (!any) { results += " probes:"; any = true; }
                            else results += ",";
                            bool ghost = probeNameIsGhost(pd.ssids[si]);
                            results += (ghost ? "~\"" : "\"") + s + "\"";
                        }
                    }
                    if (pd.respondingSSID[0]) {
                        std::string rs = sanitizeAsciiStd(pd.respondingSSID, sizeof(pd.respondingSSID));
                        if (!rs.empty()) {
                            results += " AP=\"" + rs + "\"";
                            if (pd.respondingAP[0]) {
                                std::string rap = sanitizeAsciiStd(pd.respondingAP, sizeof(pd.respondingAP));
                                if (!rap.empty()) results += " APBSSID=" + rap;
                            }
                        }
                    }
                    results += " x" + std::to_string(pd.probeCount) + "\n";
                }
            }
        }

        antihunter::lastResults = results;
    }
    if (hadProbes) {
        std::lock_guard<std::mutex> plock(probeMutex);
        probeDevices.clear();
        probeNames.clear();
    }

    {
        const uint32_t txBefore = snifferMeshSent;
        uint32_t skippedDevices = 0;
        uint32_t abandonedDevices = 0;
        size_t held = 0;
        {
            std::lock_guard<std::mutex> lock(snifferCacheMutex);
            held = snifferDevices.size();
            if (stopRequested) {
                for (size_t i = 0; i < held; i++)
                    if (!(snifferDevices.at(i).val.flags & SNIFF_MESH_SENT)) abandonedDevices++;
            }
        }
        if (!stopRequested) queueUnsentRows(held, SIZE_MAX, &skippedDevices);
        flushMeshBatch();

        if (abandonedDevices) {
            Serial.printf("[SNIFFER] Stop requested: %u device rows not enqueued\n", abandonedDevices);
        }

        if (!stopRequested) {
            const uint32_t totalTx = snifferMeshSent;
            const uint32_t enqueuedDevices = totalTx - txBefore;
            const uint32_t totalDevices = snifferApSeen + snifferBleSeen;
            String summary = getNodeId() + ": SCAN_DONE: W=" + String(snifferApSeen) +
                            " B=" + String(snifferBleSeen) +
                            " U=" + String(uniqueMacs.inserted()) +
                            " H=" + String(totalHits) +
                            " TX=" + String(totalTx) +
                            " DUP=" + String(skippedDevices);
            if (g_sdRecordsNotSaved.load()) summary += " NS=" + String(g_sdRecordsNotSaved.load());
            if (fleetFrames) summary += " F=" + String(meshFrameNextSeq() - 1);
            meshFrameKeepDone(summary);
            meshEnqueueDone(summary);
            Serial.printf("[SNIFFER] Scan complete: total %u/%u devices enqueued (%u from this final pass, %u dedup-skipped)\n",
                         totalTx, totalDevices, enqueuedDevices, skippedDevices);
        }
    }

    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        Serial.printf("[SCANMEM] task-exit internal=%u largest=%u ap=%u ble=%u uniq=%u held=%u evicted=%u table=%uB psram_free=%u\n",
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                      (unsigned)snifferApSeen, (unsigned)snifferBleSeen, (unsigned)uniqueMacs.inserted(),
                      (unsigned)snifferDevices.size(), (unsigned)snifferDevices.evicted(),
                      (unsigned)snifferDevices.bytesUsed(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    }

    s_snifferDropped.finish();
    DeviceDBHistory history;
    bool wholeHistory = false;
    size_t rows = 0;
    const auto mergeRows = [&history](size_t from, size_t to, bool live) {
        for (size_t i = from; i < to; i++) {
            const SniffDev &d = snifferDevices.at(i).val;
            if (history.wasLive(d.hit.mac) == live && !mergeHitToDeviceDB(d.hit, !(d.flags & SNIFF_DB_MERGED), history)) g_sdRecordsNotSaved++;
        }
    };
    {
        std::lock_guard<std::mutex> lock(snifferCacheMutex);
        snifferDevices.releaseIndex();
        rows = snifferDevices.size();
        wholeHistory = loadDeviceHistory(history, rows, [](size_t i) { return snifferDevices.at(i).val.hit.mac; });
    }
    for (size_t from = 0; wholeHistory && from < rows; from += PsramTable<SniffDev>::kBlockLen) {
        {
            std::lock_guard<std::mutex> lock(snifferCacheMutex);
            mergeRows(from, std::min(rows, from + (size_t)PsramTable<SniffDev>::kBlockLen), true);
        }
        vTaskDelay(1);
    }
    // Tail-first, one block at a time, so the device DB grows into the memory the scan table gives back.
    for (;;) {
        {
            std::lock_guard<std::mutex> lock(snifferCacheMutex);
            const size_t n = snifferDevices.size();
            if (n == 0) break;
            const size_t start = (n - 1) & ~(size_t)(PsramTable<SniffDev>::kBlockLen - 1);
            if (!wholeHistory) {
                loadDeviceHistory(history, n - start, [start](size_t i) { return snifferDevices.at(start + i).val.hit.mac; });
                mergeRows(start, n, true);
            }
            mergeRows(start, n, false);
            snifferDevices.popBack(n - start);
        }
        vTaskDelay(1);
    }
    saveDeviceDB();
    Serial.printf("[SNIFFER] Device database now holds %u devices\n", getDeviceDBSize());
    heap_caps_free(topHits);
    heap_caps_free(topTarget);
    meshBatchMacs.clear();
    meshBatchMacs.shrink_to_fit();
    meshBatchKeys.clear();
    meshBatchKeys.shrink_to_fit();
    meshBatch = String();
    if (g_sweepHopChannels) {
        g_sweepHopChannels = false;
        std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
        CHANNELS = g_preSplitChannels;
        rebuildActiveChannels();
    }
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static std::string buildDeauthResults(bool forever, int duration, uint32_t scanStart, uint32_t deauthTotal,
                                       uint32_t disassocTotal, const DeauthAgg& agg) {
    const uint32_t forgeHits = agg.forgeHits, bcastHits = agg.bcastHits;

    std::string results = scanning.load()
        ? ("Deauth Attack Detection Results (IN PROGRESS)\nElapsed: " + std::to_string((millis() - scanStart) / 1000) + "s\n")
        : "Deauth Attack Detection Results\n";
    results += "Duration: " + (forever ? std::string("Forever\n") : (std::to_string(duration) + "s\n"));
    results += "Deauth frames: " + std::to_string(deauthTotal) + "\n";
    results += "Disassoc frames: " + std::to_string(disassocTotal) + "\n";
    results += "Total attacks: " + std::to_string(agg.total) + "\n";
    results += "Targets attacked: " + std::to_string(agg.byDst.size()) + "\n";
    if (forgeHits) results += "tool fingerprint (reason=2 seq=FFF0): " + std::to_string(forgeHits) + "\n";
    if (bcastHits)    results += "Broadcast-dst deauths: " + std::to_string(bcastHits) + " (informational)\n";
    if (agg.untracked) results += "Frames counted but not itemized (memory): " + std::to_string(agg.untracked) + "\n";
    {
        uint32_t loneSrcs = 0;
        for (size_t i = 0; i < agg.srcUnicast.size(); i++)
            if (agg.srcUnicast.at(i).val == 1) loneSrcs++;
        if (loneSrcs > 0) {
            results += "EAPOL-capture-bait pattern (single targeted deauth, no follow-up): "
                       + std::to_string(loneSrcs) + " srcs\n";
        }
    }
    results += "\n";

    if (agg.byDst.size() == 0) {
        results += "No attacks detected.\n";
    } else {
        results += "Attack Targets:\n";
        results += "===============\n\n";

        std::vector<uint32_t> order;
        order.reserve(agg.byDst.size());
        for (size_t i = 0; i < agg.byDst.size(); i++) order.push_back((uint32_t)i);
        std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
            return agg.byDst.at(a).val.count > agg.byDst.at(b).val.count;
        });

        for (size_t n = 0; n < order.size() && n < 100; n++) {
            const auto& e = agg.byDst.at(order[n]);
            const DeauthDstAgg& stats = e.val;

            results += e.key == 0xFFFFFFFFFFFFULL ? std::string("[BROADCAST]")
                                                  : std::string(macFromKey(e.key).c_str());
            results += " Total=" + std::to_string(stats.count);
            results += " Broadcast=" + std::to_string(stats.broadcastCount);
            results += " Targeted=" + std::to_string(stats.targetedCount);
            results += " LastRSSI=" + std::to_string((int)stats.lastRssi) + "dBm CH=" + std::to_string((unsigned)stats.channel) + "\n";

            for (uint32_t s = 0; s < stats.srcUsed && s < 5; s++) {
                results += "    ← " + std::string(macFromKey(stats.topSrc[s].key).c_str()) + " (" + std::to_string(stats.topSrc[s].count) + "x)\n";
            }
            if (stats.distinctSrc > stats.srcUsed) {
                results += "    ... (" + std::to_string(stats.distinctSrc - stats.srcUsed) + " more attackers)\n";
            }
            results += "\n";
        }

        if (order.size() > 100) {
            results += "... (" + std::to_string(order.size() - 100) + " more targets)\n";
        }
    }

    return results;
}

void blueTeamTask(void *pv) {
    sentinel_yieldAndWait(1000);   // hand off radio; detect engine keeps ingesting our frames
    int duration = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int*>(pv)));
    bool forever = (duration <= 0);

    String startMsg = forever ?
                              String("[BLUE] Starting deauth detection (forever)\n")
                              : String("[BLUE] Starting deauth detection for " + String(duration) + "s\n");
    Serial.print(startMsg);
    
    { std::lock_guard<std::mutex> lock(deauthLogMutex); deauthAgg.clear(); }
    deauthCount = 0;
    disassocCount = 0;
    deauthDetectionEnabled = false;
    scanning = true;
    scanSetCountdown(duration, forever);

    std::map<uint64_t, std::pair<uint32_t, uint16_t>> floodWin;
    std::set<uint64_t> floodAlerted;

    if (deauthQueue) {
        QueueHandle_t oldQueue = deauthQueue;
        deauthQueue = nullptr;
        vQueueDeleteWithCaps(oldQueue);
    }

    deauthQueue = xQueueCreateWithCaps(256, sizeof(DeauthHit), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!deauthQueue) {
        Serial.println("[BLUE] FATAL: Queue creation failed");
        scanning = false;
        blueTeamTaskHandle = nullptr;
        scanSetCountdown(0, false);
        vTaskDelete(NULL);
        return;
    }
    deauthDetectionEnabled = true;

    // src->dst pairs already sent over mesh, and the first unsent frame of each other pair.
    using AttackKey = std::pair<uint64_t, uint64_t>;
    std::set<AttackKey, std::less<AttackKey>, PsramAllocator<AttackKey>> transmittedAttacks;
    std::map<AttackKey, DeauthHit, std::less<AttackKey>, PsramAllocator<std::pair<const AttackKey, DeauthHit>>> pendingMesh;
    // /deauth.jsonl lines are flushed in batches so a flood is not limited by one SD open per frame.
    std::vector<String, PsramAllocator<String>> jsonlBatch;
    uint32_t lastJsonlFlush = millis();
    auto flushJsonl = [&]() {
        if (!jsonlBatch.empty()) logEventsToSD("/deauth.jsonl", jsonlBatch.data(), jsonlBatch.size());
        jsonlBatch.clear();
        lastJsonlFlush = millis();
    };
    auto shortAttackMsg = [](const DeauthHit &e) {
        String m = getNodeId() + ": ATTACK: ";
        m += String(e.isDisassoc ? "DISASSOC" : "DEAUTH");
        m += " " + macFmt6(e.srcMac) + "->" + macFmt6(e.destMac);
        m += " R" + String(e.rssi) + " C" + String(e.channel);
        return m;
    };

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Deauth Attack Detection Results\nStarting...\n";
    }

    uint32_t scanStart = millis();
    uint32_t nextStatus = millis() + 5000;
    uint32_t lastCleanup = millis();
    uint32_t lastResultsUpdate = millis() + 1000;
    uint32_t lastWrittenDeauthTotal = UINT32_MAX;
    uint32_t lastResultsBuild = 0;
    uint32_t lastMeshUpdate = millis();
    const unsigned long MESH_DEAUTH_UPDATE_INTERVAL = 5000;
    DeauthHit hit;

    ScanMode prevScanMode = currentScanMode;
    currentScanMode = SCAN_WIFI;
    if (!radioStartSTA()) {
        Serial.println("[BLUE] Abort: WiFi radio start failed");
        radioStopSTA();
        currentScanMode = prevScanMode;
        deauthDetectionEnabled = false;
        {
            std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
            antihunter::lastResults = "Deauth detection failed - WiFi radio start error\n";
        }
        sendToSerial1(getNodeId() + ": DEAUTH_ACK:FAILED", true);
        scanSetCountdown(0, false);
        scanning = false;
        blueTeamTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    const int BATCH_LIMIT = 32;
    DeauthWindow<DEAUTH_TARGETED_WINDOW> targetWindow;
    uint32_t targetsUnstored = 0, lastUnstoredWarn = 0;

    while ((forever && !stopRequested) ||
           (!forever && (int)(millis() - scanStart) < duration * 1000 && !stopRequested)) {

        int processed = 0;

        while (processed++ < BATCH_LIMIT && xQueueReceive(deauthQueue, &hit, 0) == pdTRUE) {
            // our own SoftAP dropping clients (channel hop / idle) is not an attack
            if (detect_isSelfApMac(hit.srcMac)) continue;
            uint32_t now = millis();
            String dstMac = macFmt6(hit.destMac);

            const uint32_t targetHits = targetWindow.note(macKey(hit.destMac, false), now);

            // Reason-code arm dropped (1/2/6/7 are legit deauth causes; Sentinel does attribution).
            bool isAttack = hit.isBroadcast
                || (targetHits >= ah_detect::g_deauthTargetedThresh.load());

            if (!isAttack) continue;

            if (hit.isDisassoc) {
                disassocCount = disassocCount + 1;
            } else {
                deauthCount = deauthCount + 1;
            }

            {
                std::lock_guard<std::mutex> lock(deauthLogMutex);
                deauthAgg.add(hit);
            }

            // Feed detect.cpp for EAPOL-capture-bait correlation. Broadcast included:
            // Marauder's active-EAPOL deauth keeps the template's broadcast addr1.
            detect_witnessDeauth(hit.srcMac, hit.destMac, hit.rssi, hit.channel);

            // High-confidence flood detector: ≥20 deauths from same src in 10s.
            // (Cisco WLC default ~30; research recommends 20.)
            {
                uint64_t k = 0;
                for (int i = 0; i < 6; ++i) k = (k << 8) | hit.srcMac[i];
                auto it = floodWin.find(k);
                if (it == floodWin.end() || (now - it->second.first) > 10000) {
                    floodWin[k] = {now, 1};
                    floodAlerted.erase(k);
                } else {
                    if (it->second.second < 65535) it->second.second++;
                    if (it->second.second >= 20 && !floodAlerted.count(k)) {
                        floodAlerted.insert(k);
                        String s = macFmt6(hit.srcMac);
                        Serial.printf("[DETECT] DEAUTH_FLOOD src=%s count=%u in 10s\n",
                                      s.c_str(), it->second.second);
                        if (ah_detect::g_meshDeauth.load())
                        meshEnqueue(getNodeId() + ": DEAUTH_FLOOD:" + s + ":" +
                                    String(it->second.second) + ":" + String(hit.rssi));
                    }
                }
                // Bound map size — evict oldest if >64 srcs tracked.
                if (floodWin.size() > 64) {
                    uint32_t oldest = UINT32_MAX; uint64_t oldestK = 0;
                    for (const auto &kv : floodWin) if (kv.second.first < oldest) { oldest = kv.second.first; oldestK = kv.first; }
                    floodWin.erase(oldestK);
                    floodAlerted.erase(oldestK);
                }
            }

            String srcMac = macFmt6(hit.srcMac);
            const AttackKey attackKey{macKey(hit.srcMac, false), macKey(hit.destMac, false)};

            String alert = String(hit.isDisassoc ? "DISASSOC" : "DEAUTH");
            if (hit.isBroadcast) {
                alert += " [BROADCAST]";
            } else {
                alert += " [TARGETED]";
            }
            alert += " SRC:" + srcMac + " DST:" + dstMac;
            alert += " RSSI:" + String(hit.rssi) + "dBm CH:" + String(hit.channel);
            alert += " R:" + String(hit.reasonCode);

            Serial.println("[ALERT] " + alert);
            logToSD(alert);

            if (SafeSD::isAvailable()) {
                JsonDocument doc(AhJsonAllocator::get());
                doc["t"] = getEventTimestamp();
                doc["src"] = srcMac;
                doc["dst"] = dstMac;
                doc["bssid"] = macFmt6(hit.bssid);
                doc["rssi"] = hit.rssi;
                doc["ch"] = hit.channel;
                doc["reason"] = hit.reasonCode;
                doc["disassoc"] = hit.isDisassoc;
                doc["broadcast"] = hit.isBroadcast;
                doc["seq"] = hit.seqCtrl;
                doc["tool"] = hit.toolHint;  // bit0=tool bit1=tool-target bit2=tool-flood
                String line;
                serializeJson(doc, line);
                jsonlBatch.push_back(line);
                if (jsonlBatch.size() >= 64) flushJsonl();
            }

            if (transmittedAttacks.find(attackKey) == transmittedAttacks.end()) {
                bool sent = false;
                if (ah_detect::g_meshDeauth.load()) {
                    String meshAlert = getNodeId() + ": ATTACK: " + alert;
                    if (gpsValid) {
                        if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                            meshAlert += " GPS:" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                            xSemaphoreGive(gpsMutex);
                        }
                    }
                    sent = meshEnqueue(meshAlert);
                }
                if (sent) {
                    transmittedAttacks.insert(attackKey);
                    pendingMesh.erase(attackKey);
                } else if (heap_caps_get_free_size(MALLOC_CAP_SPIRAM) >= 512 * 1024) {
                    pendingMesh.emplace(attackKey, hit);
                }
            }
        }

        if (!jsonlBatch.empty() && millis() - lastJsonlFlush >= 1000) flushJsonl();

        if (millis() - lastMeshUpdate >= MESH_DEAUTH_UPDATE_INTERVAL) {
            lastMeshUpdate = millis();

            if (ah_detect::g_meshDeauth.load()) {
                for (auto it = pendingMesh.begin(); it != pendingMesh.end(); ) {
                    String attackMsg = shortAttackMsg(it->second);
                    if (attackMsg.length() <= MAX_MESH_SIZE && meshEnqueue(attackMsg)) {
                        transmittedAttacks.insert(it->first);
                        it = pendingMesh.erase(it);
                    } else {
                        ++it;
                    }
                }
            }
        }

        if ((int32_t)(millis() - nextStatus) >= 0) {
            size_t n;
            { std::lock_guard<std::mutex> lock(deauthLogMutex); n = deauthAgg.total; }
            Serial.printf("[BLUE] Deauth:%u Disassoc:%u Total:%u\n",
                         deauthCount.load(), disassocCount.load(), (unsigned)n);
            nextStatus += 5000;
        }

        uint32_t curDeauthTotal = deauthCount.load() + disassocCount.load();
        if ((int32_t)(millis() - lastResultsUpdate) >= 0 ||
            (curDeauthTotal != lastWrittenDeauthTotal && millis() - lastResultsBuild >= 2000)) {
            lastResultsBuild = millis();
            std::string results;
            {
                std::lock_guard<std::mutex> lock(deauthLogMutex);
                results = buildDeauthResults(forever, duration, scanStart, deauthCount, disassocCount, deauthAgg);
            }

            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = results;
            }

            lastResultsUpdate = millis() + 1000;
            lastWrittenDeauthTotal = curDeauthTotal;
        }

        if (millis() - lastCleanup > 60000) {
            lastCleanup = millis();
        }

        targetWindow.sweep(millis());
        if (targetWindow.unstored() != targetsUnstored && millis() - lastUnstoredWarn > 10000) {
            lastUnstoredWarn = millis();
            targetsUnstored = targetWindow.unstored();
            Serial.printf("[DEAUTH] WARNING: %u frames not counted per target - cache region full\n", (unsigned)targetsUnstored);
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    deauthDetectionEnabled = false;
    flushJsonl();

    uint32_t totalAttacks = 0;
    {
        std::string deauthRes;
        {
            std::lock_guard<std::mutex> lock(deauthLogMutex);
            deauthRes = buildDeauthResults(forever, duration, scanStart, deauthCount, disassocCount, deauthAgg);
            totalAttacks = deauthAgg.total;
        }
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = deauthRes;
    }

    scanSetCountdown(0, false);
    scanning = false;

    vTaskDelay(pdMS_TO_TICKS(200));

    radioStopSTA();

    vTaskDelay(pdMS_TO_TICKS(100));

    if (deauthQueue) {
        DeauthHit dummy;
        while (xQueueReceive(deauthQueue, &dummy, 0) == pdTRUE) {
        }
        vQueueDeleteWithCaps(deauthQueue);
        deauthQueue = nullptr;
    }

    vTaskDelay(pdMS_TO_TICKS(500));

    lastScanEnd = millis();

    if (totalAttacks > 0) Serial.printf("[BLUE] Logged %u deauth events to SD as they arrived\n", (unsigned)totalAttacks);

    if (!stopRequested) {
        uint32_t enqueued = 0;
        if (ah_detect::g_meshDeauth.load()) {
            for (auto it = pendingMesh.begin(); it != pendingMesh.end(); ) {
                String attackMsg = shortAttackMsg(it->second);
                if (attackMsg.length() <= MAX_MESH_SIZE && meshEnqueue(attackMsg)) {
                    transmittedAttacks.insert(it->first);
                    it = pendingMesh.erase(it);
                    enqueued++;
                } else {
                    ++it;
                }
            }
        }

        String summary = getNodeId() + ": DEAUTH_DONE: Total=" + String(deauthCount + disassocCount) +
                        " Deauth=" + String(deauthCount) +
                        " Disassoc=" + String(disassocCount) +
                        " TX=" + String(transmittedAttacks.size());
        meshEnqueueDone(summary, true);
        Serial.printf("[BLUE] Detection complete: enqueued %u (total %u attacks)\n",
                     enqueued, totalAttacks);
    }

    Serial.println("[BLUE] Deauth detection stopped cleanly");

    radioStopSTA();
    currentScanMode = prevScanMode;
    vTaskDelay(pdMS_TO_TICKS(200));

    floodWin.clear();
    floodAlerted.clear();
    transmittedAttacks.clear();
    pendingMesh.clear();
    targetWindow.clear();

    blueTeamTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static uint8_t extractChannelFromIE(const uint8_t *payload, uint16_t length, uint16_t ieStart = 24) {
    if (length < ieStart) return 0;

    const uint8_t *ie = payload + ieStart;
    uint16_t ieLen = length - ieStart;
    uint16_t offset = 0;
    uint8_t dsChan = 0;
    uint8_t htChan = 0;

    while (offset + 2 <= ieLen) {
        uint8_t tag = ie[offset];
        uint8_t len = ie[offset + 1];

        if (offset + 2 + len > ieLen) break;

        // Tag 3 = DS Parameter Set (2.4 GHz only) — 1 byte primary channel
        if (tag == 3 && len == 1) {
            dsChan = ie[offset + 2];
        }
        // Tag 61 = HT Operation IE (2.4/5 GHz) — byte 0 = primary channel
        else if (tag == 61 && len >= 1) {
            htChan = ie[offset + 2];
        }

        offset += 2 + len;
    }

    if (dsChan) return dsChan;
    if (htChan) return htChan;
    return 0;
}

static uint8_t extractAuthFromBeacon(const uint8_t *payload, uint16_t length) {
    if (length < 36) return 0xFF;
    const bool privacy = (payload[34] & 0x10) != 0;
    bool rsn = false, wpa = false, psk = false, sae = false, eap = false, owe = false;
    uint16_t offset = 36;
    while (offset + 2 <= length) {
        const uint8_t tag = payload[offset];
        const uint8_t len = payload[offset + 1];
        const uint8_t *d = payload + offset + 2;
        if (offset + 2 + len > length) break;
        if (tag == 48 && len >= 8) {
            rsn = true;
            uint16_t p = 6;
            const uint16_t pairCount = d[p] | (d[p + 1] << 8);
            p += 2 + 4 * pairCount;
            if (p + 2 <= len) {
                const uint16_t akmCount = d[p] | (d[p + 1] << 8);
                p += 2;
                for (uint16_t i = 0; i < akmCount && p + 4 <= len; i++, p += 4) {
                    if (d[p] != 0x00 || d[p + 1] != 0x0F || d[p + 2] != 0xAC) continue;
                    switch (d[p + 3]) {
                        case 1: case 5: case 12: eap = true; break;
                        case 2: case 6: psk = true; break;
                        case 8: case 24: sae = true; break;
                        case 18: owe = true; break;
                        default: break;
                    }
                }
            }
        } else if (tag == 221 && len >= 4 && d[0] == 0x00 && d[1] == 0x50 && d[2] == 0xF2 && d[3] == 0x01) {
            wpa = true;
        }
        offset += 2 + len;
    }
    if (!privacy && !rsn && !wpa) return WIFI_AUTH_OPEN;
    if (owe) return WIFI_AUTH_OWE;
    if (eap) return WIFI_AUTH_WPA2_ENTERPRISE;
    if (sae && psk) return WIFI_AUTH_WPA2_WPA3_PSK;
    if (sae) return WIFI_AUTH_WPA3_PSK;
    if (rsn && wpa) return WIFI_AUTH_WPA_WPA2_PSK;
    if (rsn) return WIFI_AUTH_WPA2_PSK;
    if (wpa) return WIFI_AUTH_WPA_PSK;
    return WIFI_AUTH_WEP;
}

// sig_len counts the checksum at the end of the frame.
static constexpr uint16_t kFcsBytes = 4;

void IRAM_ATTR sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!buf) return;

    const wifi_promiscuous_pkt_t *ppkt = static_cast<wifi_promiscuous_pkt_t *>(buf);

    // Jamming PHY-stat: feed EVERY packet (incl. CRC-fail / short error frames)
    // before any length/rssi gate, so PDR-vs-error accounting sees the failures.
    detect_onPhyStat(ppkt->rx_ctrl.rx_state, ppkt->rx_ctrl.rssi, ppkt->rx_ctrl.noise_floor, ppkt->rx_ctrl.channel);

    if (ppkt->rx_ctrl.sig_len < 24) {
        return;
    }

    framesSeen.fetch_add(1, std::memory_order_relaxed);

    if (ppkt->rx_ctrl.rx_state != 0) return;

#if AH_WEB_UI
    apJoinNoteFrame(ppkt->payload, ppkt->rx_ctrl.sig_len);
#endif

    int8_t rssiThreshold;
    portENTER_CRITICAL_ISR(&rfConfigMux);
    rssiThreshold = rfConfig.globalRssiThreshold;
    portEXIT_CRITICAL_ISR(&rfConfigMux);

    if (!triangulationActive && ppkt->rx_ctrl.rssi < rssiThreshold) {
        return;
    }

    if (droneDetectionEnabled && droneFrameQueue) {
        DroneFrameEvent droneEvt;
        uint16_t copyLen = ppkt->rx_ctrl.sig_len < sizeof(droneEvt.payload)
                           ? ppkt->rx_ctrl.sig_len
                           : static_cast<uint16_t>(sizeof(droneEvt.payload));
        memcpy(droneEvt.payload, ppkt->payload, copyLen);
        if (copyLen < sizeof(droneEvt.payload))
            memset(droneEvt.payload + copyLen, 0, sizeof(droneEvt.payload) - copyLen);
        droneEvt.len  = copyLen;
        droneEvt.rssi = ppkt->rx_ctrl.rssi;
        BaseType_t woken = pdFALSE;
        if (xQueueSendFromISR(droneFrameQueue, &droneEvt, &woken) != pdTRUE) queueDropNote(QDROP_DRONE_FRAME);
        if (woken) portYIELD_FROM_ISR();
    }

    if (apCaptureEnabled && apInfoQueue && ppkt->rx_ctrl.sig_len >= 36) {
        const uint8_t *p = ppkt->payload;
        uint16_t fc = (uint16_t)p[0] | ((uint16_t)p[1] << 8);
        uint8_t ftype = (fc >> 2) & 0x3;
        uint8_t stype = (fc >> 4) & 0xF;
        if (ftype == 0 && (stype == 8 || stype == 5)) {
            ApInfoEvent ae = {};
            memcpy(ae.bssid, p + 16, 6);
            ae.rssi = ppkt->rx_ctrl.rssi;
            uint8_t chIe = extractChannelFromIE(p, ppkt->rx_ctrl.sig_len, 36);
            ae.channel = (chIe >= 1 && chIe <= 14) ? chIe : ppkt->rx_ctrl.channel;
            extractSsidFromIE(p, ppkt->rx_ctrl.sig_len, 36, ae.ssid, sizeof(ae.ssid));
            ae.auth = extractAuthFromBeacon(p, ppkt->rx_ctrl.sig_len);
            BaseType_t woken = pdFALSE;
            if (xQueueSendFromISR(apInfoQueue, &ae, &woken) != pdTRUE) g_apQueueDrops.fetch_add(1, std::memory_order_relaxed);
            if (woken) portYIELD_FROM_ISR();
        }
    }

    if ((randomizationDetectionEnabled || probeDetectionEnabled) && ppkt->rx_ctrl.sig_len >= 24) {
        const uint8_t *payload = ppkt->payload;
        uint16_t fc = (uint16_t)payload[0] | ((uint16_t)payload[1] << 8);
        uint8_t ftype = (fc >> 2) & 0x3;
        uint8_t stype = (fc >> 4) & 0xF;

        if (ftype == 0 && (stype == 4 || stype == 8)) {
            const uint8_t *sa = payload + 10;
            // Beacons (stype 8) have 12-byte fixed body before IEs;
            // Probe requests (stype 4) have IEs right after MAC header
            uint16_t ieOffset = (stype == 8) ? 36 : 24;
            uint8_t actualChannel = extractChannelFromIE(payload, ppkt->rx_ctrl.sig_len, ieOffset);
            if (actualChannel == 0) {
                actualChannel = ppkt->rx_ctrl.channel;
            }

            if (randomizationDetectionEnabled && stype == 4) {
                processProbeRequest(sa, ppkt->rx_ctrl.rssi, actualChannel, ppkt->rx_ctrl.channel,
                                payload, ppkt->rx_ctrl.sig_len - kFcsBytes);
            }

            if (probeDetectionEnabled && probeRequestQueue && stype == 4) {
                // Only queue actual probe requests, not beacons
                ProbeRequestEvent probeEvt = {};
                memcpy(probeEvt.mac, sa, 6);
                probeEvt.rssi = ppkt->rx_ctrl.rssi;
                probeEvt.channel = actualChannel;
                probeEvt.payloadLen = ppkt->rx_ctrl.sig_len < sizeof(probeEvt.payload)
                                      ? ppkt->rx_ctrl.sig_len
                                      : static_cast<uint16_t>(sizeof(probeEvt.payload));
                memcpy(probeEvt.payload, payload, probeEvt.payloadLen);
                probeEvt.dstMatch = false;
                probeEvt.isProbeResponse = false;
                BaseType_t woken = pdFALSE;
                if (xQueueSendFromISR(probeRequestQueue, &probeEvt, &woken) != pdTRUE)
                    g_probeQueueDrops.fetch_add(1, std::memory_order_relaxed);
                if (woken) portYIELD_FROM_ISR();
            }
        }

        // Probe Response (stype 5): addr1=DA (client), addr2=SA (AP), addr3=BSSID
        // Captures which APs are responding to which devices and what SSID they serve
        // Rate-limited: only queue if queue <50% full to preserve capacity for probe requests
        else if (ftype == 0 && stype == 5 && probeDetectionEnabled && probeRequestQueue) {
            // Skip probe responses when queue is getting full — probe requests have priority
            UBaseType_t qFree = uxQueueSpacesAvailable(probeRequestQueue);
            if (qFree > 128) {
                const uint8_t *da = payload + 4;

                if (da[0] != 0xFF && !(da[0] & 0x01)) {
                    const uint8_t *sa = payload + 10;
                    const uint8_t *bssid = payload + 16;
                    ProbeRequestEvent respEvt = {};
                    memcpy(respEvt.mac, sa, 6);
                    memcpy(respEvt.addr1, da, 6);
                    memcpy(respEvt.addr3, bssid, 6);
                    respEvt.rssi = ppkt->rx_ctrl.rssi;
                    respEvt.channel = ppkt->rx_ctrl.channel;
                    respEvt.payloadLen = ppkt->rx_ctrl.sig_len < sizeof(respEvt.payload)
                                         ? ppkt->rx_ctrl.sig_len
                                         : static_cast<uint16_t>(sizeof(respEvt.payload));
                    memcpy(respEvt.payload, payload, respEvt.payloadLen);
                    respEvt.dstMatch = false;
                    respEvt.isProbeResponse = true;
                    BaseType_t woken = pdFALSE;
                    if (xQueueSendFromISR(probeRequestQueue, &respEvt, &woken) != pdTRUE)
                        g_probeQueueDrops.fetch_add(1, std::memory_order_relaxed);
                    if (woken) portYIELD_FROM_ISR();
                }
            }
        }

        else if (ftype == 0 && (stype == 11 || stype == 0 || stype == 2)) {
            const uint8_t *srcMac = payload + 10;
            if (isGlobalMAC(srcMac) && authFrameQueue) {
                AuthFrameEvent authEvt;
                memcpy(authEvt.mac, srcMac, 6);
                authEvt.rssi    = ppkt->rx_ctrl.rssi;
                authEvt.channel = ppkt->rx_ctrl.channel;
                authEvt.len = ppkt->rx_ctrl.sig_len < sizeof(authEvt.payload)
                              ? ppkt->rx_ctrl.sig_len
                              : static_cast<uint16_t>(sizeof(authEvt.payload));
                memcpy(authEvt.payload, payload, authEvt.len);
                BaseType_t woken = pdFALSE;
                if (xQueueSendFromISR(authFrameQueue, &authEvt, &woken) != pdTRUE) queueDropNote(QDROP_AUTH);
                if (woken) portYIELD_FROM_ISR();
            }
        }

        // Queue dst events only for subtypes NOT already captured above
        // Skip stype 4 (probe req), 5 (probe resp), 8 (beacon) — already handled
        // Only queue dst events when queue has plenty of room for probe requests
        if (probeDetectionEnabled && ftype == 0 && probeRequestQueue &&
            stype != 4 && stype != 5 && stype != 8) {
            UBaseType_t qFree2 = uxQueueSpacesAvailable(probeRequestQueue);
            if (qFree2 > 192) {
                const uint8_t *da = payload + 4;
                if (da[0] != 0xFF && !(da[0] & 0x01)) {
                    ProbeRequestEvent dstEvt = {};
                    memcpy(dstEvt.mac, da, 6);
                    dstEvt.rssi = ppkt->rx_ctrl.rssi;
                    dstEvt.channel = ppkt->rx_ctrl.channel;
                    dstEvt.payloadLen = 0;
                    dstEvt.dstMatch = true;
                    dstEvt.isProbeResponse = false;
                    BaseType_t woken = pdFALSE;
                    if (xQueueSendFromISR(probeRequestQueue, &dstEvt, &woken) != pdTRUE)
                        g_probeQueueDrops.fetch_add(1, std::memory_order_relaxed);
                    if (woken) portYIELD_FROM_ISR();
                }
            }
        }
    }

    detectDeauthFrame(ppkt);

    // Phase 1: attack-signature detectors (PMKID, evil-twin, SSID confusion,
    // SAE DoS, OWE abuse, FragAttacks PN reuse). Enqueues to detect task,
    // ISR-safe (xQueueSendFromISR inside).
    detect_onWifiFrame(ppkt->payload, ppkt->rx_ctrl.sig_len,
                       ppkt->rx_ctrl.rssi, ppkt->rx_ctrl.channel);

    const uint8_t *p = ppkt->payload;
    uint16_t fc = u16(p);
    uint8_t ftype = (fc >> 2) & 0x3;
    uint8_t tods = (fc >> 8) & 0x1;
    uint8_t fromds = (fc >> 9) & 0x1;

    const uint8_t *a2 = p + 10, *a3 = p + 16;
    uint8_t cand1[6], cand2[6];
    bool c1 = false, c2 = false;

    if (ftype == 0)
    {
        if (!isZeroOrBroadcast(a2))
        {
            memcpy(cand1, a2, 6);
            c1 = true;
        }
        if (!isZeroOrBroadcast(a3))
        {
            memcpy(cand2, a3, 6);
            c2 = true;
        }
    }
    else if (ftype == 2)
    {
        if (!tods && !fromds)
        {
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand2, a3, 6);
                c2 = true;
            }
        }
        else if (tods && !fromds)
        {
            const uint8_t *a1 = p + 4;
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a1))
            {
                memcpy(cand2, a1, 6);
                c2 = true;
            }
        }
        else if (!tods && fromds)
        {
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand1, a3, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand2, a2, 6);
                c2 = true;
            }
        }
        else
        {
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand2, a3, 6);
                c2 = true;
            }
        }
    }
    else
    {
        return;
    }

    bool c1Match = false;
    if (c1) {
        if (triangulationActive) {
            c1Match = (triangulationTargetMatches(cand1));
        } else {
            c1Match = matchesMacISR(cand1);
        }
    }
    if (c1Match)
    {
        Hit h;
        memcpy(h.mac, cand1, 6);
        h.rssi = ppkt->rx_ctrl.rssi;
        h.ch = ppkt->rx_ctrl.channel;
        strncpy(h.name, "WiFi", sizeof(h.name) - 1);
        h.name[sizeof(h.name) - 1] = '\0';
        h.isBLE = false;

        BaseType_t w = false;
        if (macQueue)
        {
            if (xQueueSendFromISR(macQueue, &h, &w) != pdTRUE) queueDropNote(QDROP_MAC);
            if (w)
                portYIELD_FROM_ISR();
        }
    }
    
    bool c2Match = false;
    if (c2) {
        if (triangulationActive) {
            c2Match = (triangulationTargetMatches(cand2));
        } else {
            c2Match = matchesMacISR(cand2);
        }
    }
    if (c2Match)
    {
        Hit h;
        memcpy(h.mac, cand2, 6);
        h.rssi = ppkt->rx_ctrl.rssi;
        h.ch = ppkt->rx_ctrl.channel;
        strncpy(h.name, "WiFi", sizeof(h.name) - 1);
        h.name[sizeof(h.name) - 1] = '\0';
        h.isBLE = false;

        BaseType_t w = false;
        if (macQueue)
        {
            if (xQueueSendFromISR(macQueue, &h, &w) != pdTRUE) queueDropNote(QDROP_MAC);
            if (w)
                portYIELD_FROM_ISR();
        }
    }
}

static volatile bool bleInitDone = false;
static volatile bool bleInitFailed = false;
static std::atomic<bool> bleInitStarted{false};

static void bleInitTask(void *pv) {
    Serial.printf("[BLE_INIT] core=%d heap=%u largest=%u\n",
                  xPortGetCoreID(),
                  (unsigned)ESP.getFreeHeap(),
                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
    if (!BLEDevice::init("")) {
        Serial.println("[BLE_INIT] BLEDevice::init failed (controller alloc) - BLE unavailable");
        bleInitFailed = true;
        bleInitDone = true;
        vTaskDelete(NULL);
        return;
    }
    pBLEScan = BLEDevice::getScan();
    if (!pBLEScan) {
        Serial.println("[BLE_INIT] getScan() returned NULL");
        bleInitFailed = true;
        bleInitDone = true;
        vTaskDelete(NULL);
        return;
    }
    static MyBLEScanCallbacks bleScanCallbacks;
    pBLEScan->setScanCallbacks(&bleScanCallbacks, true);
    pBLEScan->setActiveScan(true);
    pBLEScan->setDuplicateFilter(false);
    pBLEScan->setMaxResults(BLE_SCAN_RESULTS_UNLIMITED);
    bleApplyScanPhy();
    Serial.printf("[BLE_INIT] ready (heap=%u psram=%u)\n",
                  (unsigned)ESP.getFreeHeap(),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    bleInitDone = true;
    vTaskDelete(NULL);
}

#ifndef AH_SELFTEST
#define AH_SELFTEST 0
#endif
#if AH_SELFTEST
void selftestInjectDevices(uint32_t count, uint32_t start) {
    uint32_t sentAp = 0, dropAp = 0, sentProbe = 0, dropProbe = 0;
    Serial.printf("[SELFTEST] inject start count=%u from=%u apQ=%d probeQ=%d\n",
                  (unsigned)count, (unsigned)start, apInfoQueue ? 1 : 0, probeRequestQueue ? 1 : 0);
    for (uint32_t i = start; i < start + count && !stopRequested; i++) {
        if (apInfoQueue) {
            ApInfoEvent ae = {};
            ae.bssid[0] = 0x02; ae.bssid[1] = 0xAB;
            ae.bssid[2] = (uint8_t)(i >> 24); ae.bssid[3] = (uint8_t)(i >> 16);
            ae.bssid[4] = (uint8_t)(i >> 8);  ae.bssid[5] = (uint8_t)i;
            ae.rssi = (int8_t)(-30 - (i % 60));
            ae.channel = (uint8_t)(1 + (i % 11));
            snprintf(ae.ssid, sizeof(ae.ssid), "AHTEST_%lu", (unsigned long)(i % 4096));
            if (xQueueSend(apInfoQueue, &ae, 0) == pdTRUE) sentAp++; else dropAp++;
        }
        if (probeRequestQueue) {
            ProbeRequestEvent pe = {};
            pe.ms = millis();
            bool randomized = (i & 1);
            pe.mac[0] = randomized ? 0x06 : 0x04; pe.mac[1] = 0xCD;
            pe.mac[2] = (uint8_t)(i >> 24); pe.mac[3] = (uint8_t)(i >> 16);
            pe.mac[4] = (uint8_t)(i >> 8);  pe.mac[5] = (uint8_t)i;
            pe.rssi = (int8_t)(-35 - (i % 55));
            pe.channel = pe.heardOn = (uint8_t)(1 + (i % 11));
            pe.dstMatch = false;
            pe.isProbeResponse = false;
            char nm[24];
            int nl = snprintf(nm, sizeof(nm), "net_%lu", (unsigned long)(i % 2048));
            if (nl > 20) nl = 20;
            bool wildcard = (i % 8 == 0);
            uint8_t ssidLen = wildcard ? 0 : (uint8_t)nl;
            pe.payload[24] = 0x00;
            pe.payload[25] = ssidLen;
            for (uint8_t k = 0; k < ssidLen; k++) pe.payload[26 + k] = (uint8_t)nm[k];
            pe.payloadLen = (uint16_t)(26 + ssidLen);
            if (xQueueSend(probeRequestQueue, &pe, pdMS_TO_TICKS(200)) == pdTRUE) sentProbe++; else dropProbe++;
        }
        if ((i & 0x1F) == 0x1F) vTaskDelay(1);
    }
    Serial.printf("[SELFTEST] inject done ap=%u/%u probe=%u/%u internal=%u psram=%u integrity=%s\n",
                  (unsigned)sentAp, (unsigned)(sentAp + dropAp),
                  (unsigned)sentProbe, (unsigned)(sentProbe + dropProbe),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                  heap_caps_check_integrity_all(true) ? "OK" : "CORRUPT");
}

static void selftestBleAdvTask(void *pv) {
    const uint32_t packed = (uint32_t)reinterpret_cast<uintptr_t>(pv);
    const bool coded = packed >> 31;
    const bool rid = (packed >> 30) & 1;
    const uint32_t count = (packed >> 12) & 0x3FFFF;
    const uint32_t periodMs = packed & 0xFFF;
    if (!BLEDevice::isInitialized() && !BLEDevice::init("")) {
        Serial.println("[SELFTEST] bleadv: BLE init failed");
        vTaskDelete(NULL);
        return;
    }
    NimBLEExtAdvertising *adv = BLEDevice::getAdvertising();
    const uint8_t phy = coded ? BLE_HCI_LE_PHY_CODED : BLE_HCI_LE_PHY_1M;
    uint32_t sent = 0;
    Serial.printf("[SELFTEST] bleadv start count=%u period=%ums phy=%s rid=%d\n", (unsigned)count, (unsigned)periodMs,
                  coded ? "coded" : "1m", rid ? 1 : 0);
    for (uint32_t i = 0; i < count && !stopRequested; i++) {
        adv->stop(0);
        uint8_t a[6];
        a[0] = 0xC2 | (uint8_t)((i >> 24) & 0x3C); a[1] = 0x1F; a[2] = 0x5E;
        a[3] = (uint8_t)(i >> 16); a[4] = (uint8_t)(i >> 8); a[5] = (uint8_t)i;
        NimBLEExtAdvertisement data(phy, phy);
        data.setLegacyAdvertising(!coded);
        data.setAddress(NimBLEAddress(a, BLE_ADDR_RANDOM));
        data.setMinInterval(32);
        data.setMaxInterval(48);
        if (rid) {
            uint8_t sd[27] = {0x0D, (uint8_t)i, 0x02, 0x12};
            snprintf(reinterpret_cast<char *>(sd + 4), 21, "AHTEST%06lu", (unsigned long)i);
            data.setServiceData(NimBLEUUID((uint16_t)0xFFFA), sd, sizeof(sd));
        } else {
            char nm[20];
            snprintf(nm, sizeof(nm), "AHTEST_%lu", (unsigned long)i);
            data.setName(nm);
        }
        if (!adv->setInstanceData(0, data)) { Serial.printf("[SELFTEST] bleadv config failed at %u\n", (unsigned)i); break; }
        if (adv->start(0)) sent++;
        vTaskDelay(pdMS_TO_TICKS(periodMs ? periodMs : 200));
    }
    adv->stop(0);
    Serial.printf("[SELFTEST] bleadv done advertised=%u internal=%u\n", (unsigned)sent,
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    vTaskDelete(NULL);
}

void selftestBlePhy(uint8_t mask) {
    if (!pBLEScan || mask < 1 || mask > 3) {
        Serial.println("[SELFTEST] blephy needs 1 (1M), 2 (coded) or 3 (both) after BLE init");
        return;
    }
    pBLEScan->setPhy(static_cast<NimBLEScan::Phy>(mask));
    Serial.printf("[SELFTEST] blephy %u\n", (unsigned)mask);
}

void selftestBleAdvertise(uint32_t count, uint32_t periodMs, bool coded, bool rid) {
    if (count > 0x3FFFF) count = 0x3FFFF;
    if (periodMs > 0xFFF) periodMs = 0xFFF;
    const uint32_t packed = (coded ? 0x80000000u : 0u) | (rid ? 0x40000000u : 0u) | (count << 12) | periodMs;
    ahCreateTask(selftestBleAdvTask, "bleadv", 6144, reinterpret_cast<void *>(static_cast<uintptr_t>(packed)), 1, NULL, 0);
}

// Feeds synthetic deauth records into deauthQueue, the same entry point the sniffer uses. Nothing is transmitted.
static void selftestDeauthFloodTask(void *pv) {
    const uint32_t n = (uint32_t)reinterpret_cast<uintptr_t>(pv);
    uint32_t queued = 0;
    for (uint32_t i = 0; i < n && deauthQueue && !stopRequested; i++) {
        DeauthHit h{};
        const uint8_t src[6] = {0x02, 0x5E, 0x1F, 0x00, (uint8_t)(i >> 8), (uint8_t)i};
        const uint32_t t = i % 300;
        const uint8_t dst[6] = {0x02, 0x7A, 0x00, 0x00, (uint8_t)(t >> 8), (uint8_t)t};
        memcpy(h.srcMac, src, 6);
        memcpy(h.destMac, dst, 6);
        memcpy(h.bssid, src, 6);
        h.rssi = -60;
        h.channel = 6;
        h.reasonCode = 7;
        h.timestamp = millis();
        h.isBroadcast = true;
        if (xQueueSend(deauthQueue, &h, pdMS_TO_TICKS(100)) == pdTRUE) queued++;
        if ((i & 15) == 15) vTaskDelay(pdMS_TO_TICKS(10));
    }
    Serial.printf("[SELFTEST] deauthflood queued=%u of %u\n", (unsigned)queued, (unsigned)n);
    vTaskDelete(NULL);
}

void selftestDeauthFlood(uint32_t n) {
    if (!deauthQueue) {
        Serial.println("[SELFTEST] deauthflood needs a running deauth scan");
        return;
    }
    ahCreateTask(selftestDeauthFloodTask, "stdeauth", 3072, reinterpret_cast<void *>(static_cast<uintptr_t>(n)), 1, NULL, 0);
}
#endif

void radioReleaseBLE() {
    std::lock_guard<std::recursive_mutex> lk(g_bleLifeMtx);
    g_sentinelBle.store(false);
    if (!bleInitDone && !bleInitStarted.load()) return;
    if (pBLEScan) {
        if (pBLEScan->isScanning()) pBLEScan->stop();
        pBLEScan->clearResults();
        pBLEScan = nullptr;
    }
    BLEDevice::deinit(true);
    bleInitDone = false;
    bleInitFailed = false;
    bleInitStarted.store(false);
    Serial.printf("[BLE_INIT] released, internal=%u largest=%u\n",
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
}

void initBLEOnce() {
    if (bleInitDone) return;
    if (!bleInitStarted.exchange(true)) {
        TaskHandle_t h = nullptr;
        BaseType_t r = xTaskCreatePinnedToCore(
            bleInitTask, "ble_init", 8192, nullptr, 5, &h, 0);
        if (r != pdPASS) {
            Serial.println("[BLE_INIT] task create failed");
            bleInitFailed = true;
            bleInitDone = true;
            return;
        }
    }
    uint32_t waitStart = millis();
    while (!bleInitDone && (millis() - waitStart) < 8000) {
        vTaskDelay(pdMS_TO_TICKS(50));
    }
    if (!bleInitDone) {
        Serial.println("[BLE_INIT] not ready after 8s, init still running");
    }
}

void radioStartBLE()
{
    (void)radioStartBLEChecked();
}

bool sentinelBleTick(bool want)
{
    std::lock_guard<std::recursive_mutex> lk(g_bleLifeMtx);
    if (!want || scanning.load()) {
        if (!g_sentinelBle.exchange(false)) return false;
        if (pBLEScan) {
            if (pBLEScan->isScanning()) pBLEScan->stop();
            pBLEScan->setMaxResults(BLE_SCAN_RESULTS_UNLIMITED);
            pBLEScan->clearResults();
        }
        Serial.println("[SENTINEL] BLE listen off");
        if (!scanning.load()) radioReleaseBLE();
        return false;
    }
    if (!g_sentinelBle.load()) {
        initBLEOnce();
        if (!pBLEScan || bleInitFailed || pBLEScan->isScanning()) return false;
        pBLEScan->setMaxResults(0);
        pBLEScan->setInterval(1000);
        pBLEScan->setWindow(100);
        g_sentinelBle.store(true);
        Serial.println("[SENTINEL] BLE listen on (Meshtastic/MeshCore)");
    }
    if (!pBLEScan) return false;
    if (!pBLEScan->isScanning()) pBLEScan->start(30000, false);
    return true;
}

bool radioStartBLEChecked()
{
    std::lock_guard<std::recursive_mutex> lk(g_bleLifeMtx);
    if (g_sentinelBle.exchange(false) && pBLEScan) {
        if (pBLEScan->isScanning()) pBLEScan->stop();
        pBLEScan->setMaxResults(BLE_SCAN_RESULTS_UNLIMITED);
        pBLEScan->clearResults();
        Serial.println("[SENTINEL] BLE listen handed to scan");
    }
    initBLEOnce();
    if (!pBLEScan || bleInitFailed) {
        Serial.println("[RADIO] BLE not available");
        return false;
    }
    if (pBLEScan->isScanning()) {
        return true;
    }
    uint16_t interval = rfConfig.bleScanInterval / 10, window = interval - 10;
#if AH_WEB_UI
    if (apStaysJoinable()) {
        interval = AP_BLE_SCAN_INTERVAL_MS;
        window = bleLongRange.load() ? AP_BLE_SCAN_WINDOW_MS / 2 : AP_BLE_SCAN_WINDOW_MS;
    }
#endif
    pBLEScan->setInterval(interval);
    pBLEScan->setWindow(window);
    if (!pBLEScan->start(0, false)) {
        Serial.println("[RADIO] BLE scan start returned false");
        return false;
    }
    return true;
}

NimBLEScanResults bleListen(uint32_t ms, uint32_t joinableMs)
{
    if (pBLEScan->isScanning()) pBLEScan->stop();
#if AH_WEB_UI
    if (apStaysJoinable()) {
        const uint32_t ends = g_curScanEndMs;
        int32_t left = joinableMs;
        if (ends) left = std::min<int32_t>(left, std::max<int32_t>(ms, ends - millis()));
        bleStepRuns.store(true);
        pBLEScan->clearResults();
        pBLEScan->setInterval(AP_BLE_SCAN_INTERVAL_MS);
        pBLEScan->setWindow(AP_BLE_SCAN_WINDOW_MS);
        while (left >= AP_BLE_SCAN_INTERVAL_MS && !stopRequested) {
            const bool longRangeOn = bleLongRange.load();
            const bool longRangePart = longRangeOn && esp_random() % AP_BLE_PARTS_PER_LONG_RANGE == 0;
            const int32_t part = longRangeOn ? std::min<int32_t>(left, AP_BLE_PART_MS) : left;
            pBLEScan->setPhy(longRangePart ? NimBLEScan::SCAN_CODED : NimBLEScan::SCAN_1M);
            pBLEScan->getResults(part, true);
            left -= part;
        }
        bleStepRuns.store(false);
        bleApplyScanPhy();
        return pBLEScan->getResults();
    }
#endif
    return pBLEScan->getResults(ms, false);
}

// Mutex for macQueue access - prevents race conditions during cleanup
static SemaphoreHandle_t macQueueMutex = nullptr;

void initMacQueueMutex() {
    if (macQueueMutex == nullptr) {
        macQueueMutex = xSemaphoreCreateMutex();
    }
}

// Safe queue send with mutex protection
bool safeMacQueueSend(const Hit* hit, TickType_t timeout) {
    if (macQueueMutex == nullptr || macQueue == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    bool result = false;
    if (macQueue != nullptr) {
        result = (xQueueSend(macQueue, hit, timeout) == pdTRUE);
    }
    xSemaphoreGive(macQueueMutex);
    return result;
}

// Safe queue receive with mutex protection
bool safeMacQueueReceive(Hit* hit, TickType_t timeout) {
    if (macQueueMutex == nullptr || macQueue == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    bool result = false;
    if (macQueue != nullptr) {
        result = (xQueueReceive(macQueue, hit, timeout) == pdTRUE);
    }
    xSemaphoreGive(macQueueMutex);
    return result;
}

// Safe queue delete with mutex protection
void safeMacQueueDelete() {
    if (macQueueMutex == nullptr) return;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        if (macQueue != nullptr) {
            vQueueDeleteWithCaps(macQueue);
            macQueue = nullptr;
        }
        xSemaphoreGive(macQueueMutex);
    }
}

#ifdef ARDUINO_XIAO_ESP32C5
static QueueHandle_t macQueueAlloc(size_t depth) {
    StaticQueue_t *qb = static_cast<StaticQueue_t *>(heap_caps_malloc(sizeof(StaticQueue_t), AH_ISR_QUEUE_CAPS));
    uint8_t *qs = static_cast<uint8_t *>(heap_caps_malloc(depth * sizeof(Hit), MALLOC_CAP_RTCRAM));
    if (qb && qs) {
        QueueHandle_t q = xQueueCreateStatic(depth, sizeof(Hit), qs, qb);
        if (q) return q;
    }
    heap_caps_free(qb);
    heap_caps_free(qs);
    return xQueueCreateWithCaps(depth, sizeof(Hit), AH_ISR_QUEUE_CAPS);
}
#endif

// Safe queue create with mutex protection
bool safeMacQueueCreate(size_t queueSize) {
    initMacQueueMutex();
    if (macQueueMutex == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        if (macQueue != nullptr) {
            vQueueDeleteWithCaps(macQueue);
            macQueue = nullptr;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
#ifdef ARDUINO_XIAO_ESP32C5
        for (size_t depth = queueSize; depth >= 64; depth /= 2) {
            macQueue = macQueueAlloc(depth);
            if (macQueue) {
                if (depth < queueSize)
                    Serial.printf("[SCAN] macQueue depth %u (%u would need %u B, largest free %u)\n",
                                  (unsigned)depth, (unsigned)queueSize,
                                  (unsigned)(queueSize * sizeof(Hit)),
                                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT));
                break;
            }
        }
#else
        macQueue = xQueueCreateWithCaps(queueSize, sizeof(Hit), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#endif
        xSemaphoreGive(macQueueMutex);
        return (macQueue != nullptr);
    }
    return false;
}

bool radioStopSTA() {
    Serial.println("[RADIO] Stopping STA mode");
    bool ok = true;

    // Stop promiscuous mode first (if active)
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    vTaskDelay(pdMS_TO_TICKS(100));

    // Stop channel hopping timer
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        vTaskDelay(pdMS_TO_TICKS(50));
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    if (pBLEScan && pBLEScan->isScanning()) {
        pBLEScan->stop();
        vTaskDelay(pdMS_TO_TICKS(100));
        pBLEScan->clearResults();
    }

#if AH_WEB_UI
    esp_wifi_set_channel(AP_CHANNEL, WIFI_SECOND_CHAN_NONE);
    vTaskDelay(pdMS_TO_TICKS(50));
#else
    ok = ahRadioExec([] { return WiFi.mode(WIFI_MODE_STA); });
    if (!ok) Serial.println("[RADIO] STA stop: WiFi mode change failed");
    vTaskDelay(pdMS_TO_TICKS(200));
#endif

    Serial.println("[RADIO] STA mode stopped");
    return ok;
}

// Start promiscuous/sniffer mode (for snifferScanTask)
bool radioStartSTA() {
    Serial.println("[RADIO] Starting STA mode (promiscuous)");

    // Use AP_STA mode
    if (!ahRadioExec([] { return WiFi.mode(AH_WEB_UI ? WIFI_AP_STA : WIFI_MODE_STA); })) {
        Serial.println("[RADIO] STA start failed: WiFi mode change failed");
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(100));

    // Configure STA for scanning while keeping AP alive
#ifndef ARDUINO_XIAO_ESP32C5
    wifi_country_t ctry = {.schan = 1, .nchan = 14, .max_tx_power = 78, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    memcpy(ctry.cc, COUNTRY, 2);
    ctry.cc[2] = 0;
    esp_wifi_set_country(&ctry);
#else
    if (!applyBandMode()) {
        Serial.println("[RADIO] STA start failed: band mode not applied");
        return false;
    }
#endif
#if AH_WEB_UI
    radioApplyHomeDwell();
#endif

    if (currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) {
        radioStartBLE();
    }

    // Start promiscuous on STA interface
    wifi_promiscuous_filter_t filter = {};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
    esp_wifi_set_promiscuous(true);

    if (hopTimer) {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }
    {
        std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
        if (CHANNELS.empty()) CHANNELS = DEFAULT_CHANNELS;
        rebuildActiveChannels();
    }
    esp_wifi_set_channel(scanParkChannel(), WIFI_SECOND_CHAN_NONE);

    const esp_timer_create_args_t targs = {
        .callback = &hopTimerCb,
        .arg = nullptr,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "hop"
    };
    esp_timer_create(&targs, &hopTimer);
    esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
    return true;
}

#if AH_FPV
static wifi_country_t s_fpvHomeCountry;

#if AH_WEB_UI
static void IRAM_ATTR fpvJoinCb(void *buf, wifi_promiscuous_pkt_type_t)
{
    const wifi_promiscuous_pkt_t *pkt = static_cast<wifi_promiscuous_pkt_t *>(buf);
    if (pkt->rx_ctrl.rx_state == 0) apJoinNoteFrame(pkt->payload, pkt->rx_ctrl.sig_len);
}
#endif

static bool fpvOpenBand() {
    if (esp_wifi_get_country(&s_fpvHomeCountry) != ESP_OK) return false;
    wifi_country_t c = s_fpvHomeCountry;
    c.policy = WIFI_COUNTRY_POLICY_MANUAL;
    c.wifi_5g_channel_mask |= WIFI_CHANNEL_132 | WIFI_CHANNEL_136 | WIFI_CHANNEL_140 | WIFI_CHANNEL_144 |
                              WIFI_CHANNEL_149 | WIFI_CHANNEL_153 | WIFI_CHANNEL_157 | WIFI_CHANNEL_161 |
                              WIFI_CHANNEL_165 | WIFI_CHANNEL_169 | WIFI_CHANNEL_173 | WIFI_CHANNEL_177;
    const esp_err_t band = esp_wifi_set_band_mode(WIFI_BAND_MODE_AUTO);
    const esp_err_t country = esp_wifi_set_country(&c);
    if (band == ESP_OK && country == ESP_OK) return true;
    Serial.printf("[RADIO] FPV band=%s country=%s\n", esp_err_to_name(band), esp_err_to_name(country));
    return false;
}

bool radioStartFpv() {
    Serial.println("[RADIO] Starting FPV receive");
    s_fpvHomeCountry = {};
    if (!ahRadioExec([] { return WiFi.mode(AH_WEB_UI ? WIFI_AP_STA : WIFI_MODE_STA); })) return false;
    if (!applyBandMode() || !ahRadioExec(fpvOpenBand)) return false;
#if AH_WEB_UI
    wifi_promiscuous_filter_t filter = {};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT | WIFI_PROMIS_FILTER_MASK_DATA;
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&fpvJoinCb);
    esp_wifi_set_promiscuous(true);
#endif
    return true;
}

void radioStopFpv() {
    esp_wifi_scan_stop();
    if (s_fpvHomeCountry.cc[0] && !ahRadioExec([] { return esp_wifi_set_country(&s_fpvHomeCountry) == ESP_OK; }))
        Serial.println("[RADIO] FPV stop: country not restored");
    applyBandMode();
    radioStopSTA();
}
#endif

// Start list scan mode - NO promiscuous mode, uses WiFi.scanNetworks()
// This avoids IPC task stack overflow by not running promiscuous + scanNetworks together
bool radioStartListScan() {
    Serial.println("[RADIO] Starting list scan mode (non-promiscuous)");

    // Ensure promiscuous mode is OFF - critical to avoid IPC stack overflow
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    vTaskDelay(pdMS_TO_TICKS(50));

    // Stop any existing channel hopping
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }

    // Use AP_STA mode
    if (!ahRadioExec([] { return WiFi.mode(AH_WEB_UI ? WIFI_AP_STA : WIFI_MODE_STA); })) {
        Serial.println("[RADIO] List scan start failed: WiFi mode change failed");
        return false;
    }
    vTaskDelay(pdMS_TO_TICKS(100));

    // Configure country for scanning
#ifndef ARDUINO_XIAO_ESP32C5
    wifi_country_t ctry = {.schan = 1, .nchan = 14, .max_tx_power = 78, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    memcpy(ctry.cc, COUNTRY, 2);
    ctry.cc[2] = 0;
    esp_wifi_set_country(&ctry);
#else
    if (!applyBandMode()) {
        Serial.println("[RADIO] List scan start failed: band mode not applied");
        return false;
    }
#endif
    rebuildActiveChannels();
#if AH_WEB_UI
    radioApplyHomeDwell();
#endif

    Serial.println("[RADIO] List scan mode ready (WiFi.scanNetworks will be used)");
    return true;
}

// Stop list scan mode
bool radioStopListScan() {
    Serial.println("[RADIO] Stopping list scan mode");

    // Clean up any pending scan
    esp_wifi_scan_stop();
    WiFi.scanDelete();
    vTaskDelay(pdMS_TO_TICKS(50));

    if (pBLEScan && pBLEScan->isScanning()) {
        pBLEScan->stop();
        vTaskDelay(pdMS_TO_TICKS(100));
        pBLEScan->clearResults();
    }

    const bool ok = ahRadioExec([] { return WiFi.mode(AH_WEB_UI ? WIFI_AP_STA : WIFI_MODE_STA); });
    if (!ok) Serial.println("[RADIO] List scan stop: WiFi mode change failed");
    vTaskDelay(pdMS_TO_TICKS(100));

    Serial.println("[RADIO] List scan mode stopped");
    return ok;
}

static StaticQueue_t s_probeQueueCb;
static uint8_t *s_probeQueueBuf = nullptr;

QueueHandle_t probeQueueCreate(size_t minDepth) {
    for (size_t depth = AH_PROBE_QUEUE_LEN; !probeRequestQueue && depth >= minDepth; depth /= 2) {
        const size_t bytes = depth * sizeof(ProbeRequestEvent);
        uint8_t *buf = static_cast<uint8_t *>(cacheHeapAlloc(bytes));
        if (!buf) buf = static_cast<uint8_t *>(heap_caps_malloc(bytes, AH_ISR_QUEUE_CAPS));
        if (!buf) continue;
        QueueHandle_t q = xQueueCreateStatic(depth, sizeof(ProbeRequestEvent), buf, &s_probeQueueCb);
        if (!q) {
            cacheHeapRelease(buf);
            continue;
        }
        s_probeQueueBuf = buf;
        probeRequestQueue = q;
    }
    return probeRequestQueue;
}

#ifdef ARDUINO_XIAO_ESP32C5
void releaseProbeQueue() {
    QueueHandle_t q = probeRequestQueue;
    if (!q) return;
    probeRequestQueue = nullptr;
    vQueueDelete(q);
    cacheHeapRelease(s_probeQueueBuf);
    s_probeQueueBuf = nullptr;
}

void releaseAuthFrameQueue() {
    QueueHandle_t q = authFrameQueue;
    if (q) { authFrameQueue = nullptr; vQueueDeleteWithCaps(q); }
}
#endif

void initializeScanner()
{
#ifdef ARDUINO_XIAO_ESP32C5
    WiFi.setScanTimeout(5000);
#endif
    Serial.println("Loading targets...");
    String txt = prefsGetString("maclist", "");
    loadTargetsList(txt);
    Serial.printf("Loaded %u targets\n", (unsigned)getTargetCount());

    Serial.println("Loading allowlist...");
    String wtxt = prefsGetString("allowlist", "");
    saveAllowlist(wtxt);
    Serial.printf("Loaded %d allowlist entries\n", allowlist.size());

    loadProbeDB();
    Serial.printf("Loaded %u probe devices from DB\n", getProbeDBSize());

    loadDeviceDB();
    Serial.printf("Loaded %u discovered devices from DB\n", getDeviceDBSize());

#ifndef ARDUINO_XIAO_ESP32C5
    if (!probeRequestQueue) {
        if (probeQueueCreate(32)) {
            Serial.printf("[INIT] probeRequestQueue PSRAM (%u entries, internal:%u psram:%u)\n",
                          (unsigned)(uxQueueSpacesAvailable(probeRequestQueue) + uxQueueMessagesWaiting(probeRequestQueue)),
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
        } else {
            Serial.println("[INIT] probeRequestQueue alloc failed at boot");
        }
    }
    if (!authFrameQueue) {
        authFrameQueue = xQueueCreateWithCaps(64, sizeof(AuthFrameEvent), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (authFrameQueue) {
            Serial.printf("[INIT] authFrameQueue PSRAM (64 entries, internal:%u psram:%u)\n",
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
        } else {
            Serial.println("[INIT] authFrameQueue alloc failed at boot");
        }
    }
#endif
    if (!bleAdvQueue) {
        bleAdvQueue = xQueueCreateWithCaps(128, sizeof(BleAdvEvent), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (bleAdvQueue) {
            Serial.printf("[INIT] bleAdvQueue PSRAM (128 entries, internal:%u psram:%u)\n",
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                          (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
        } else {
            Serial.println("[INIT] bleAdvQueue alloc failed at boot");
        }
    }
}

static void resetTriAccumulator(const uint8_t* mac) {
    triTargetChannel.store(0);
    triTargetRadio.store(0);
    std::lock_guard<std::mutex> lock(triAccumMutex);
    memcpy(triAccum.targetMac, mac, 6);

    triAccum.wifiHitCount = 0;
    triAccum.wifiMaxRssi = -128;
    triAccum.wifiMinRssi = 0;
    triAccum.wifiRssiSum = 0.0f;

    triAccum.bleHitCount = 0;
    triAccum.bleMaxRssi = -128;
    triAccum.bleMinRssi = 0;
    triAccum.bleRssiSum = 0.0f;

    triAccum.lat = 0.0f;
    triAccum.lon = 0.0f;
    triAccum.hdop = 99.9f;
    triAccum.gpsSamples = 0;
    triAccum.bestHdop = 99.9f;
    triAccum.gpsRejects = 0;
    triAccum.hasGPS = false;
    triAccum.lastSendTime = 0;
    triAccum.lastSendSeq = 0;
}

void triangulationResetAccumulator() {
    uint8_t target[6];
    triangulationGetTarget(target);
    resetTriAccumulator(target);
}

static std::atomic<bool> triSelfDirty(false);

static void triUpsertSelfNode(const String& nodeId) {
    if (!triangulationActive.load() || nodeId.length() == 0) return;
    if (!triSelfDirty.exchange(false)) return;
    int hits = 0; int8_t rssi = 0; bool isBle = false;
    float lat = 0, lon = 0, hdop = 99.9f; bool hasGps = false;
    {
        std::lock_guard<std::mutex> lock(triAccumMutex);
        if (triAccum.wifiHitCount == 0 && triAccum.bleHitCount == 0) return;
        if (triAccum.wifiHitCount >= triAccum.bleHitCount) {
            hits = triAccum.wifiHitCount;
            rssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
            isBle = false;
        } else {
            hits = triAccum.bleHitCount;
            rssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
            isBle = true;
        }
        lat = triAccum.lat; lon = triAccum.lon; hdop = triAccum.hdop; hasGps = triAccum.hasGPS;
    }
    std::lock_guard<std::mutex> lock(triangulationMutex);
    auto it = std::find_if(triangulationNodes.begin(), triangulationNodes.end(),
        [&](const TriangulationNode& n) { return n.nodeId == nodeId; });
    if (it == triangulationNodes.end()) {
        if (triangulationNodes.size() >= MAX_TRIANGULATION_NODES) return;
        TriangulationNode n;
        n.nodeId = nodeId;
        initNodeKalmanFilter(n);
        triangulationNodes.push_back(n);
        it = triangulationNodes.end() - 1;
    }
    it->hitCount = hits;
    it->isBLE = isBle;
    updateNodeRSSI(*it, rssi);
    if (hasGps) { it->lat = lat; it->lon = lon; it->hdop = hdop; it->hasGPS = true; }
    nodeUpdateDistance(*it);
    it->lastUpdate = millis();
}

static void sendTriAccumulatedData(const String& nodeId) {
    std::lock_guard<std::mutex> lock(triAccumMutex);

    if (triAccum.wifiHitCount == 0 && triAccum.bleHitCount == 0) return;

    if (!triangulationActive) {
        triAccum.wifiHitCount = 0;
        triAccum.wifiRssiSum = 0.0f;
        triAccum.bleHitCount = 0;
        triAccum.bleRssiSum = 0.0f;
        return;
    }

    // Fix for dual-radio devices showing as two types
    if (triAccum.wifiHitCount > 0 && triAccum.bleHitCount > 0) {
        String macStr = macFmt6(triAccum.targetMac);
        Serial.printf("[TRI-MIXED] WARNING: Device %s has BOTH WiFi (%d) and BLE (%d) hits!\n",
                     macStr.c_str(), triAccum.wifiHitCount, triAccum.bleHitCount);

        if (triAccum.wifiHitCount >= triAccum.bleHitCount) {
            Serial.printf("[TRI-MIXED] Keeping WiFi, clearing BLE hits\n");
            triAccum.bleHitCount = 0;
            triAccum.bleRssiSum = 0.0f;
            triAccum.bleMaxRssi = -128;
            triAccum.bleMinRssi = 0;
        } else {
            Serial.printf("[TRI-MIXED] Keeping BLE, clearing WiFi hits\n");
            triAccum.wifiHitCount = 0;
            triAccum.wifiRssiSum = 0.0f;
            triAccum.wifiMaxRssi = -128;
            triAccum.wifiMinRssi = 0;
        }
    }

    reportingSchedule.addNode(nodeId);

    if (reportingSchedule.cycleStartMs == 0) {
        int64_t syncedUs = getCorrectedMicroseconds();
        uint32_t syncedMs = (uint32_t)(syncedUs / 1000LL);
        reportingSchedule.initializeCycle(syncedMs);
    }

    uint32_t now = millis();
    uint32_t minGap = reportingSchedule.selfGapMs();
    if (triAccum.lastSendTime != 0 && (uint32_t)(now - triAccum.lastSendTime) < minGap) return;

    if (triAccum.lastSendTime != 0 && reportingSchedule.nodeCount() > 1 &&
        reportingSchedule.peerSeq() == triAccum.lastSendSeq) {
        if (!reportingSchedule.lapElapsed(now)) {
            static uint32_t lastHoldLog = 0;
            if (now - lastHoldLog > 5000) {
                Serial.printf("[TRI-TURN] %s holding - no peer report received since my last send\n", nodeId.c_str());
                lastHoldLog = now;
            }
            return;
        }
        Serial.printf("[TRI-TURN] %s re-seeding ring - full lap with no peer report\n", nodeId.c_str());
    }

    String waitingOn;
    if (!reportingSchedule.isMyTurn(nodeId, now, waitingOn)) {
        static uint32_t lastLog = 0;
        if (waitingOn.length() && now - lastLog > 2000) {
            Serial.printf("[TRI-TURN] %s waiting for %s\n", nodeId.c_str(), waitingOn.c_str());
            lastLog = now;
        }
        return;
    }

    String macStr = macFmt6(triAccum.targetMac);
    bool sentAny = false;

    if (triAccum.wifiHitCount > 0) {
        int8_t wifiAvgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
        String wifiMsg = nodeId + ": T_D: " + macStr +
                         " RSSI:" + String(wifiAvgRssi) +
                         " Hits=" + String(triAccum.wifiHitCount) +
                         " Type:WiFi";
        if (triAccum.hasGPS) {
            wifiMsg += " GPS=" + String(triAccum.lat, 6) + "," + String(triAccum.lon, 6) +
                       " HDOP=" + String(triAccum.hdop, 1);
        }
        if (sendToSerial1(wifiMsg, true)) {
            sentAny = true;
            reportingSchedule.markReportReceived(nodeId, false);
            Serial.printf("[TRI-SLOT] %s: WiFi sent (%d hits)\n", nodeId.c_str(), triAccum.wifiHitCount);
            delay(150);
        } else {
            Serial.printf("[TRI-SLOT] %s: WiFi DROPPED by rate limiter\n", nodeId.c_str());
        }
    }

    if (triAccum.bleHitCount > 0) {
        int8_t bleAvgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
        String bleMsg = nodeId + ": T_D: " + macStr +
                        " RSSI:" + String(bleAvgRssi) +
                        " Hits=" + String(triAccum.bleHitCount) +
                        " Type:BLE";
        if (triAccum.hasGPS) {
            bleMsg += " GPS=" + String(triAccum.lat, 6) + "," + String(triAccum.lon, 6) +
                      " HDOP=" + String(triAccum.hdop, 1);
        }
        if (sendToSerial1(bleMsg, true)) {
            sentAny = true;
            reportingSchedule.markReportReceived(nodeId, false);
            Serial.printf("[TRI-SLOT] %s: BLE sent (%d hits)\n", nodeId.c_str(), triAccum.bleHitCount);
            delay(150);
        } else {
            Serial.printf("[TRI-SLOT] %s: BLE DROPPED by rate limiter\n", nodeId.c_str());
        }
    }

    if (sentAny) {
        triAccum.lastSendTime = millis();
        triAccum.lastSendSeq = reportingSchedule.peerSeq();
        triSelfDirty.store(true);
        delay(150);
    }
}

// Scan tasks
static String triModeStr(const String& selected) {
    if (triangulationActive.load()) {
        uint8_t r = triTargetRadio.load();
        if (r == 1) return String("BLE");
        if (r == 2) return String("WiFi");
    }
    return selected;
}

static const uint8_t FOX_SLOTS = 12;
static const uint32_t FOX_WINDOW_MS = 60000;
static const uint8_t FOX_MIN_SAMPLES = 6;
static const uint32_t FOX_MIN_SPAN_MS = 15000;
static const float FOX_MIN_CHANGE_DB = 6.0f;
static const float FOX_MIN_T = 3.0f;

struct FoxTrack {
    uint32_t ms[FOX_SLOTS] = {};
    int8_t rssi[FOX_SLOTS] = {};
    uint8_t head = 0;
    uint8_t count = 0;
};

struct TargetRow {
    Hit hit;
    FoxTrack fox;
    bool sent = false;
};

static void foxUpdate(FoxTrack &t, int8_t rssi) {
    t.ms[t.head] = millis();
    t.rssi[t.head] = rssi;
    t.head = (t.head + 1) % FOX_SLOTS;
    if (t.count < FOX_SLOTS) t.count++;
}

static std::string foxToken(const FoxTrack &t) {
    uint32_t now = millis();
    float xs[FOX_SLOTS], ys[FOX_SLOTS];
    uint8_t n = 0;
    uint32_t oldest = 0;
    for (uint8_t i = 0; i < t.count; i++) {
        uint32_t age = now - t.ms[i];
        if (age > FOX_WINDOW_MS) continue;
        xs[n] = -(float)age / 1000.0f;
        ys[n] = t.rssi[i];
        if (age > oldest) oldest = age;
        n++;
    }
    if (n < FOX_MIN_SAMPLES || oldest < FOX_MIN_SPAN_MS) return " TREND=WAIT";
    float mx = 0, my = 0;
    for (uint8_t i = 0; i < n; i++) { mx += xs[i]; my += ys[i]; }
    mx /= n; my /= n;
    float sxx = 0, sxy = 0;
    for (uint8_t i = 0; i < n; i++) { sxx += (xs[i] - mx) * (xs[i] - mx); sxy += (xs[i] - mx) * (ys[i] - my); }
    float slope = sxy / sxx;
    float sse = 0;
    for (uint8_t i = 0; i < n; i++) { float r = ys[i] - (my + slope * (xs[i] - mx)); sse += r * r; }
    float se = sqrtf((sse / (n - 2)) / sxx);
    float tstat = se > 0 ? slope / se : (slope != 0 ? 1e6f : 0);
    float change = slope * (oldest / 1000.0f);
    const char *s = "STEADY";
    if (fabsf(tstat) >= FOX_MIN_T && fabsf(change) >= FOX_MIN_CHANGE_DB) s = change > 0 ? "CLOSING" : "OPENING";
    char b[40];
    snprintf(b, sizeof(b), " TREND=%s(%+.1f)", s, change);
    return b;
}

void listScanTask(void *pv) {
    sentinel_kill();
    const bool triMode = listScanTriMode.load();
    int secs = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int*>(pv)));
    bool forever = (secs <= 0);

    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" :
                     (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Target scan starting...\nMode: " + std::string(triModeStr(modeStr).c_str()) + "\n";
    }

    Serial.printf("[SCAN] List scan %s (%s)...\n",
                  forever ? "(forever)" : String(String("for ") + secs + " seconds").c_str(),
                  modeStr.c_str());

    // Use safe queue creation with mutex protection
    if (!safeMacQueueCreate(AH_SCAN_MAC_QUEUE_LEN)) {
        Serial.println("[SCAN] ERROR: Failed to create macQueue");
        scanning = false;
        scanSetCountdown(0, false);
        workerTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }

    uniqueMacs.clear();
    totalHits = 0;
    // One row per target MAC, kept at its best RSSI; the cache region sets the limit.
    PsramTable<TargetRow> targetRows;
    DroppedHits dropped;
    targetRows.setEvictHook([](const PsramTable<TargetRow>::Entry &e, void *ctx) { static_cast<DroppedHits *>(ctx)->add(e.val.hit); }, &dropped);
    uint32_t targetsSent = 0;
    const auto strongest = [&targetRows](size_t k) {
        return topRanked(targetRows.size(), k, [&targetRows](uint32_t a, uint32_t b) {
            return targetRows.at(a).val.hit.rssi > targetRows.at(b).val.hit.rssi;
        });
    };
    framesSeen = 0;
    bleFramesSeen = 0;
    scanning = true;
    sentinel_yieldAndWait(1500);
    // Note: lastResults already set to "Target scan starting..." above (line ~2197)
    // Do NOT clear it here — that creates a race where tick() sees "None yet."
    lastScanStart = millis();
    lastScanSecs = secs;
    lastScanForever = forever;
    scanSetCountdown(secs, forever);

    // Register initiator at scan start
    if (triangulationInitiator) {
        String myNodeId = getNodeId();
        if (myNodeId.length() == 0) {
            myNodeId = "NODE_" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);
        }

        {
            std::lock_guard<std::mutex> lock(triangulationMutex);
            const bool selfNodeExists = std::any_of(triangulationNodes.begin(), triangulationNodes.end(),
                [&](const auto& node) { return node.nodeId == myNodeId; });
            if (selfNodeExists) {
                Serial.printf("[TRIANGULATE] Initiator already registered: %s\n", myNodeId.c_str());
            }

            if (!selfNodeExists && triangulationNodes.size() < MAX_TRIANGULATION_NODES) {
                TriangulationNode selfNode;
                selfNode.nodeId = myNodeId;
                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                    selfNode.lat = gpsValid ? gpsLat : 0.0;
                    selfNode.lon = gpsValid ? gpsLon : 0.0;
                    xSemaphoreGive(gpsMutex);
                } else {
                    selfNode.lat = 0.0;
                    selfNode.lon = 0.0;
                }
                selfNode.hdop = gpsValid ? gpsHdop() : 99.9f;
                selfNode.rssi = -128;
                selfNode.hitCount = 0;
                selfNode.hasGPS = gpsValid;
                selfNode.isBLE = false;
                selfNode.lastUpdate = millis();
                initNodeKalmanFilter(selfNode);
                triangulationNodes.push_back(selfNode);

                Serial.printf("[TRIANGULATE] Initiator registered: %s\n", myNodeId.c_str());
            }
        }
    }

    vTaskDelay(pdMS_TO_TICKS(200));

    // Use list scan mode (non-promiscuous) to avoid IPC stack overflow
    if (!listScanRadioStart()) {
        Serial.printf("[SCAN] Abort: WiFi radio start failed (%s)\n", triMode ? "triangulation" : "list scan");
        if (triMode) {
            stopRequested = true;
        } else {
            listScanRadioStop();
            safeMacQueueDelete();
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = "Target scan failed - WiFi radio start error\n";
            }
            sendToSerial1(getNodeId() + ": SCAN_ACK:FAILED", true);
            scanning = false;
            scanSetCountdown(0, false);
            workerTaskHandle = nullptr;
            vTaskDelete(nullptr);
            return;
        }
    }

    std::map<String, uint32_t> localDeviceLastSeen;
    const uint32_t LOCAL_DEDUPE_WINDOW = 3000;
    uint32_t lastBLEScan = 0;
    uint32_t lastWiFiScan = 0;
    Hit h;

    uint32_t nextTriResultsUpdate = millis() + 2000;
    uint32_t lastListProgressUpdate = millis() + 1000;
    size_t lastWrittenHitCount = SIZE_MAX;
    uint32_t lastBLEScanTri = 0;
    uint32_t nextTriReportCheck = 0;

    while ((forever && !stopRequested) ||
           (!forever && (int)(millis() - lastScanStart) < secs * 1000 && !stopRequested)) {

        if (localDeviceLastSeen.size() > 512) {
            uint32_t nowSweep = millis();
            for (auto it = localDeviceLastSeen.begin(); it != localDeviceLastSeen.end(); ) {
                if (nowSweep - it->second >= LOCAL_DEDUPE_WINDOW) it = localDeviceLastSeen.erase(it);
                else ++it;
            }
        }

        if (!listScanWifiStep(localDeviceLastSeen, LOCAL_DEDUPE_WINDOW, lastWiFiScan, triMode)) break;

        if ((currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) && pBLEScan &&
            !(triangulationActive.load() && triTargetRadio.load() == 2) &&
            (millis() - lastBLEScan >= rfConfig.bleScanInterval || lastBLEScan == 0)) {
            lastBLEScan = millis();
            NimBLEScanResults scanResults = bleListen(500, triangulationActive.load() ? 500 : 1000);
            if (stopRequested) break;
            for (int i = 0; i < scanResults.getCount(); i++) {
                const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                String macStrOrig = device->getAddress().toString().c_str();
                String macStr = macStrOrig;
                macStr.toUpperCase();
                String name = device->haveName() ? printableName(device->getName().c_str()) : "";
                int8_t rssi = device->getRSSI();
                if (rssi > -10) continue;
                // Skip RSSI threshold during triangulation - we want ALL measurements
                if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) {
                    continue;
                }
                uint32_t now = millis();
                bool shouldProcess = (localDeviceLastSeen.find(macStr) == localDeviceLastSeen.end() ||
                                      (now - localDeviceLastSeen[macStr] >= LOCAL_DEDUPE_WINDOW));

                if (!shouldProcess) continue;

                uint8_t mac[6];
                bool isMatch;
                if (triangulationActive) {
                    char triIdentSnap[sizeof(triangulationTargetIdentity)];
                    triangulationIdentitySnap(triIdentSnap);
                    if (strlen(triIdentSnap) > 0) {
                        isMatch = parseMac6(macStrOrig, mac) &&
                                matchesIdentityMac(triIdentSnap, mac);
                    } else {
                        isMatch = parseMac6(macStrOrig, mac) && 
                                (triangulationTargetMatches(mac));
                    }
                } else {
                    isMatch = parseMac6(macStrOrig, mac) && matchesMac(mac);
                    if (!isMatch && name.length() > 0 && name != "Unknown") {
                        isMatch = matchesSsid(name.c_str());
                    }
                }

                { uint8_t um[6]; if (parseMac6(macStr, um)) uniqueNote(um, true); }

                if (isMatch) {
                    Hit bh;
                    memcpy(bh.mac, mac, 6);
                    bh.rssi = rssi;
                    bh.ch = 0;
                    strncpy(bh.name, name.c_str(), sizeof(bh.name) - 1);
                    bh.name[sizeof(bh.name) - 1] = '\0';
                    bh.isBLE = true;
                    bh.bleAddrType = device->getAddress().getType();
                    if (bleClassifyEnabled) {
                        std::vector<uint8_t> pl = device->getPayload();
                        bleClassify(pl.data(), pl.size(), bh.cls, sizeof(bh.cls));
                    }
                    if (!safeMacQueueSend(&bh, pdMS_TO_TICKS(10))) {
                        Serial.printf("[SCAN] Queue full/unavailable for target %s\n", macStrOrig.c_str());
                    }
                } else {
                    localDeviceLastSeen[macStr] = now;
                }
            }
            pBLEScan->clearResults();
            bleFramesSeen += scanResults.getCount();
        }

        while (safeMacQueueReceive(&h, 0)) {
            String macStrOrig = macFmt6(h.mac);
            String macStr = macStrOrig;
            macStr.toUpperCase();
            uint32_t now = millis();

            if (isAllowlisted(h.mac)) {
                continue;
            }

            if (localDeviceLastSeen.find(macStr) != localDeviceLastSeen.end()) {
                if (now - localDeviceLastSeen[macStr] < LOCAL_DEDUPE_WINDOW) continue;
            }

            localDeviceLastSeen[macStr] = now;
            uniqueNote(h.mac, h.isBLE);
            bool newTarget = false;
            auto *slot = targetRows.upsert(macKey(h.mac, false), now, &newTarget);
            TargetRow unstored;
            TargetRow &row = slot ? slot->val : unstored;
            if (newTarget) totalHits = totalHits + 1;
            if (newTarget || h.rssi > row.hit.rssi) row.hit = h;
            foxUpdate(row.fox, h.rssi);

            String logEntry = String(h.isBLE ? "BLE" : "WiFi") + " " + macStrOrig +
                              " RSSI=" + String(h.rssi) + "dBm";
            if (!h.isBLE && h.ch > 0) logEntry += " CH=" + String(h.ch);
            if (strlen(h.name) > 0 && strcmp(h.name, "WiFi") != 0 && strcmp(h.name, "Unknown") != 0) {
                logEntry += " Name=" + String(h.name);
            }
            if (h.cls[0]) logEntry += " Class=" + String(h.cls);
            logEntry += foxToken(row.fox).c_str();
            if (gpsValid) {
                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                    logEntry += " GPS=" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                    xSemaphoreGive(gpsMutex);
                }
            }

            Serial.printf("[HIT] %s\n", logEntry.c_str());
            logToSD(logEntry);
            if (sendMeshNotification(h) && !row.sent) {
                row.sent = true;
                targetsSent++;
            }

            if (triangulationActive) {
                String myNodeId = getNodeId();
                if (myNodeId.length() == 0) {
                    myNodeId = "NODE_" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);
                }

                bool needsReset = false;
                {
                    std::lock_guard<std::mutex> lock(triAccumMutex);
                    needsReset = (!triangulationTargetMatches(triAccum.targetMac));
                }

                if (needsReset) {
                    sendTriAccumulatedData(myNodeId);
                    triUpsertSelfNode(myNodeId);
                    uint8_t triTgt[6];
                    triangulationGetTarget(triTgt);
                    resetTriAccumulator(triTgt);
                }

                if (triangulationTargetMatches(h.mac)) {
                    {
                        std::lock_guard<std::mutex> lock(triAccumMutex);

                        String macStrTri = macFmt6(h.mac);
                        Serial.printf("[TRI-HIT] MAC=%s Type=%s RSSI=%d CH=%d Name=%s\n",
                                     macStrTri.c_str(), h.isBLE ? "BLE" : "WiFi",
                                     h.rssi, h.ch, h.name);

                        if (h.isBLE && triAccum.wifiHitCount > 0 && triAccum.bleHitCount == 0) {
                            Serial.printf("[TRI-CONFLICT] WARNING: Device %s switching from WiFi to BLE! Ignoring BLE detection.\n",
                                         macStrTri.c_str());
                            goto skip_accumulation;
                        }
                        if (!h.isBLE && triAccum.bleHitCount > 0 && triAccum.wifiHitCount == 0) {
                            Serial.printf("[TRI-CONFLICT] WARNING: Device %s switching from BLE to WiFi! Ignoring WiFi detection.\n",
                                         macStrTri.c_str());
                            goto skip_accumulation;
                        }

                        if (!h.isBLE && h.ch >= 1 && h.ch <= 14 && triTargetChannel.load() != h.ch) {
                            triTargetChannel.store(h.ch);
                            Serial.printf("[TRI-CH] Target on channel %u - locking scan to it\n", h.ch);
                        }
                        if (triTargetRadio.load() == 0) {
                            triTargetRadio.store(h.isBLE ? 1 : 2);
                            Serial.printf("[TRI-RADIO] Target is %s - narrowing scan\n", h.isBLE ? "BLE" : "WiFi");
                        }

                        if (h.isBLE) {
                            triAccum.bleHitCount++;
                            triAccum.bleRssiSum += (float)h.rssi;
                            if (h.rssi > triAccum.bleMaxRssi) triAccum.bleMaxRssi = h.rssi;
                            if (h.rssi < triAccum.bleMinRssi || triAccum.bleMinRssi == 0) triAccum.bleMinRssi = h.rssi;
                        } else {
                            triAccum.wifiHitCount++;
                            triAccum.wifiRssiSum += (float)h.rssi;
                            if (h.rssi > triAccum.wifiMaxRssi) triAccum.wifiMaxRssi = h.rssi;
                            if (h.rssi < triAccum.wifiMinRssi || triAccum.wifiMinRssi == 0) triAccum.wifiMinRssi = h.rssi;
                        }

                        if (gpsValid) {
                            float sLat = 0.0f, sLon = 0.0f; bool got = false;
                            if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                                sLat = gpsLat; sLon = gpsLon; got = true;
                                xSemaphoreGive(gpsMutex);
                            }
                            float sHdop = gpsHdop();
                            if (got && sHdop > 0.0f) {
                                if (!triAccum.hasGPS || triAccum.gpsSamples == 0) {
                                    triAccum.lat = sLat; triAccum.lon = sLon;
                                    triAccum.gpsSamples = 1;
                                    triAccum.bestHdop = sHdop;
                                    triAccum.gpsRejects = 0;
                                    triAccum.hdop = sHdop;
                                } else {
                                    bool bad = false;
                                    if (triAccum.gpsSamples >= GPS_MIN_SAMPLES_TO_JUDGE) {
                                        if (sHdop > triAccum.bestHdop * GPS_HDOP_REJECT_RATIO) bad = true;
                                        float dm = haversineDistance(triAccum.lat, triAccum.lon, sLat, sLon);
                                        if (dm > GPS_JUMP_REJECT_M) bad = true;
                                    }
                                    if (bad) {
                                        if (++triAccum.gpsRejects >= GPS_REJECT_RESET_COUNT) {
                                            triAccum.lat = sLat; triAccum.lon = sLon;
                                            triAccum.gpsSamples = 1;
                                            triAccum.bestHdop = sHdop;
                                            triAccum.gpsRejects = 0;
                                            triAccum.hdop = sHdop;
                                        }
                                    } else {
                                        triAccum.gpsRejects = 0;
                                        if (triAccum.gpsSamples < 65535) triAccum.gpsSamples++;
                                        float k = 1.0f / (float)triAccum.gpsSamples;
                                        triAccum.lat += (sLat - triAccum.lat) * k;
                                        triAccum.lon += (sLon - triAccum.lon) * k;
                                        if (sHdop < triAccum.bestHdop) triAccum.bestHdop = sHdop;
                                        triAccum.hdop = triAccum.bestHdop;
                                    }
                                }
                                triAccum.hasGPS = true;
                            }
                        }

                        skip_accumulation:;
                    }

                    if (triangulationInitiator) {
                        String myNodeIdLocal = getNodeId();
                        if (myNodeIdLocal.length() == 0) {
                            myNodeIdLocal = "NODE_" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);
                        }

                        int8_t avgRssi;
                        int triHitCount;
                        bool isBLE;
                        float triLat, triLon, triHdop;
                        bool hasGPS;

                        {
                            std::lock_guard<std::mutex> lock(triAccumMutex);
                            if (triAccum.wifiHitCount > 0) {
                                avgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
                                triHitCount = triAccum.wifiHitCount;
                                isBLE = false;
                            } else if (triAccum.bleHitCount > 0) {
                                avgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
                                triHitCount = triAccum.bleHitCount;
                                isBLE = true;
                            } else {
                                continue;
                            }

                            triLat = triAccum.lat;
                            triLon = triAccum.lon;
                            triHdop = triAccum.hdop;
                            hasGPS = triAccum.hasGPS;
                        }

                        {
                            std::lock_guard<std::mutex> lock(triangulationMutex);
                            auto selfNodeIt = std::find_if(triangulationNodes.begin(), triangulationNodes.end(),
                                [&](const auto& n) { return n.nodeId == myNodeIdLocal; });
                            bool selfNodeFound = (selfNodeIt != triangulationNodes.end());
                            if (selfNodeFound) {
                                auto &node = *selfNodeIt;
                                updateNodeRSSI(node, avgRssi);
                                node.hitCount = triHitCount;
                                node.isBLE = isBLE;
                                if (hasGPS) {
                                    node.lat = triLat;
                                    node.lon = triLon;
                                    node.hdop = triHdop;
                                    node.hasGPS = true;
                                }
                                node.distanceEstimate = rssiToDistance(node, !node.isBLE);
                                node.lastUpdate = millis();
                            }

                            if (!selfNodeFound && triangulationNodes.size() < MAX_TRIANGULATION_NODES) {
                                TriangulationNode selfNode;
                                selfNode.nodeId = myNodeIdLocal;
                                selfNode.lat = hasGPS ? triLat : 0.0f;
                                selfNode.lon = hasGPS ? triLon : 0.0f;
                                selfNode.hdop = hasGPS ? triHdop : 99.9f;
                                selfNode.rssi = avgRssi;
                                selfNode.hitCount = triHitCount;
                                selfNode.hasGPS = hasGPS;
                                selfNode.isBLE = isBLE;
                                selfNode.lastUpdate = millis();

                                initNodeKalmanFilter(selfNode);
                                updateNodeRSSI(selfNode, avgRssi);
                                selfNode.distanceEstimate = rssiToDistance(selfNode, !selfNode.isBLE);

                                triangulationNodes.push_back(selfNode);

                                Serial.printf("[TRIANGULATE SELF] Added: hits=%d avgRSSI=%d Type=%s dist=%.1fm GPS=%s\n",
                                            triHitCount, avgRssi,
                                            selfNode.isBLE ? "BLE" : "WiFi",
                                            selfNode.distanceEstimate,
                                            hasGPS ? "YES" : "NO");
                            }
                        }
                    }
                }
            }
        }

        // Dynamic update to results (only while running, stop when stopRequested is set)
        if (triangulationActive && !stopRequested && ((int32_t)(millis() - nextTriResultsUpdate) >= 0 || targetRows.inserted() != lastWrittenHitCount)) {
            Serial.println("[SCAN] Updating IN PROGRESS triangulation results");
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                std::lock_guard<std::mutex> triLock(triangulationMutex);  // Lock order: lastResultsMutex first

                uint32_t elapsedSec = (millis() - triangulationStart) / 1000;
                uint32_t remainingSec = (elapsedSec < triangulationDuration) ? (triangulationDuration - elapsedSec) : 0;

                std::string results = "TRIANGULATING: Scanning... " + std::to_string(elapsedSec) + "s elapsed, " +
                                      std::to_string(remainingSec) + "s remaining\n\n";
                results += "=== Triangulation Results (IN PROGRESS) ===\n";
                results += "Target MAC: " + std::string(triangulationTargetStr().c_str()) + "\n";
                results += "Duration: " + std::to_string(triangulationDuration) + "s\n";
                results += "Elapsed: " + std::to_string(elapsedSec) + "s\n";
                results += "Reporting Nodes: " + std::to_string(triangulationNodes.size()) + "\n";

                std::vector<TriangulationNode> liveGps;
                for (const auto& n : triangulationNodes) if (n.hasGPS) liveGps.push_back(n);
                if (liveGps.size() >= 3) {
                    float lat = 0, lon = 0, conf = 0, sig = 0;
                    if (performWeightedTrilateration(liveGps, lat, lon, conf, sig) && conf > 0.0f) {
                        char buf[128];
                        snprintf(buf, sizeof(buf), "Estimate: %.6f,%.6f CONF=%.1f%% UNC=%.1fm\n",
                                 lat, lon, conf * 100.0f, sig);
                        results += buf;
                    }
                }
                results += "\n--- Node Reports ---\n";

                for (const auto& node : triangulationNodes) {
                    results += std::string(node.nodeId.c_str()) + ": ";
                    results += "RSSI=" + std::to_string((int)node.filteredRssi) + "dBm ";
                    results += "Hits=" + std::to_string(node.hitCount) + " ";
                    results += "Signal=" + std::to_string((int)(node.signalQuality * 100.0)) + "% ";
                    results += "Type=" + std::string(node.isBLE ? "BLE" : "WiFi");
                    if (node.hasGPS) {
                        results += " GPS=" + std::to_string(node.lat) + "," + std::to_string(node.lon);
                        results += " HDOP=" + std::to_string(node.hdop);
                    } else {
                        results += " GPS=NO";
                    }
                    results += "\n";
                }

                results += "\n=== End Triangulation ===\n";
                antihunter::lastResults = results;
                Serial.printf("[SCAN] IN PROGRESS results stored (%d chars)\n", results.length());
            }
            nextTriResultsUpdate = millis() + 2000;
            lastWrittenHitCount = targetRows.inserted();
        }

        if (triangulationActive && !stopRequested) {
            if ((int32_t)(millis() - nextTriReportCheck) >= 0) {
                String myNodeId = getNodeId();
                if (myNodeId.length() == 0) {
                    myNodeId = "NODE_" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);
                }
                sendTriAccumulatedData(myNodeId);
                triUpsertSelfNode(myNodeId);
                nextTriReportCheck = millis() + 250;
            }
        }

        if ((currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) && pBLEScan) {
            if (millis() - lastBLEScanTri >= 3000) {
                bleListen(1000, triangulationActive.load() ? 1000 : 2000);
                pBLEScan->clearResults();
                lastBLEScanTri = millis();
            }
        }

        if (!triangulationActive && ((int32_t)(millis() - lastListProgressUpdate) >= 0 || targetRows.inserted() != lastWrittenHitCount)) {
            std::string pr = "Target scan - Mode: " + std::string(modeStr.c_str()) + " (IN PROGRESS)\nElapsed: ";
            pr += std::to_string((millis() - lastScanStart) / 1000) + "s";
            if (!forever && secs > 0) pr += " / " + std::to_string(secs) + "s";
            pr += "\nTarget Hits: " + std::to_string(totalHits.load());
            pr += "\nUnique devices: " + std::to_string(uniqueMacs.inserted());
            pr += "\nWiFi frames: " + std::to_string(framesSeen.load());
            pr += "\nBLE frames: " + std::to_string(bleFramesSeen.load()) + "\n\n";

            for (uint32_t i : strongest(50)) {
                const TargetRow &row = targetRows.at(i).val;
                const Hit &sh = row.hit;
                char mb[18];
                snprintf(mb, sizeof(mb), "%02X:%02X:%02X:%02X:%02X:%02X",
                         sh.mac[0], sh.mac[1], sh.mac[2], sh.mac[3], sh.mac[4], sh.mac[5]);
                pr += std::string(sh.isBLE ? "BLE " : "WiFi") + " " + mb;
                pr += " RSSI=" + std::to_string(sh.rssi) + "dBm";
                pr += fmtRange(sh.rssi, sh.isBLE);
                if (!sh.isBLE && sh.ch > 0) pr += " CH=" + std::to_string(sh.ch);
                if (strlen(sh.name) > 0 && strcmp(sh.name, "Unknown") != 0 && strcmp(sh.name, "WiFi") != 0)
                    pr += " \"" + std::string(sh.name) + "\"";
                pr += fmtAuth(sh) + " TARGET";
                if (sh.isBLE && sh.cls[0]) pr += std::string(" C=") + sh.cls;
                pr += foxToken(row.fox);
                if (sh.isBLE && hitRotates(sh)) pr += " RAND";
                { const char *hv = (sh.isBLE && sh.bleAddrType) ? nullptr : lookupOuiVendor(sh.mac); if (hv) pr += std::string(" V=") + hv; }
                pr += "\n";
            }
            if (targetRows.inserted() > 50) pr += "... (" + std::to_string(targetRows.inserted() - 50) + " more)\n";

            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = pr;
            }
            lastListProgressUpdate = millis() + 2000;
            lastWrittenHitCount = targetRows.inserted();
        }

        vTaskDelay(pdMS_TO_TICKS(150));
    }
    // Build final results BEFORE setting scanning=false to prevent race
    // where tick() sees scanning=false but final results aren't written yet
    std::string results =
        "List scan - Mode: " + std::string(modeStr.c_str()) +
        " Duration: " + (forever ? std::string("Forever\n") : (std::to_string(secs) + "s\n")) +
        "WiFi Frames seen: " + std::to_string(framesSeen) + "\n" +
        "BLE Frames seen: " + std::to_string(bleFramesSeen) + "\n" +
        "Unique devices: " + std::to_string(uniqueMacs.inserted()) + "\n" +
        "Target Hits: " + std::to_string(totalHits) + "\n\n";

    if (targetRows.size() == 0) {
        results += "No targets detected.\n";
    } else {
        const std::vector<uint32_t> shown = strongest(200);
        for (uint32_t i : shown) {
            const TargetRow &row = targetRows.at(i).val;
            const Hit &e = row.hit;
            results += std::string(e.isBLE ? "BLE " : "WiFi");
            String macOut = macFmt6(e.mac);
            results += " " + std::string(macOut.c_str());
            results += " RSSI=" + std::to_string(e.rssi) + "dBm";
            results += fmtRange(e.rssi, e.isBLE);
            if (!e.isBLE && e.ch > 0) results += " CH=" + std::to_string(e.ch);
            if (strlen(e.name) > 0 && strcmp(e.name, "WiFi") != 0 && strcmp(e.name, "Unknown") != 0) {
                results += " \"" + std::string(e.name) + "\"";
            }
            results += fmtAuth(e) + " TARGET";
            if (e.isBLE && e.cls[0]) results += std::string(" C=") + e.cls;
            results += foxToken(row.fox);
            if (e.isBLE && hitRotates(e)) results += " RAND";
            { const char *hv = (e.isBLE && e.bleAddrType) ? nullptr : lookupOuiVendor(e.mac); if (hv) results += std::string(" V=") + hv; }
            results += "\n";
        }
        if (targetRows.inserted() > shown.size()) {
            results += "... (" + std::to_string(targetRows.inserted() - shown.size()) + " more)\n";
        }
    }

    const size_t targetCount = targetRows.size();
    if (targetCount || dropped.n) {
        dropped.save();
        mergeHitsToDeviceDB(targetCount, [&targetRows](size_t i) -> const Hit & { return targetRows.at(i).val.hit; });
        saveDeviceDB();
    }
    dropped.finish();

    // Write final results while still scanning so tick() picks them up
    if (!triangulationActive) {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);

        bool hasTriangulation = (antihunter::lastResults.find("=== Triangulation Results ===") != std::string::npos);

        size_t triNodeCount;
        { std::lock_guard<std::mutex> tl(triangulationMutex); triNodeCount = triangulationNodes.size(); }

        if (hasTriangulation) {
            antihunter::lastResults.insert(0, "\n\n");
            antihunter::lastResults.insert(0, results.data(), results.size());
        } else if (triNodeCount > 0) {
            antihunter::lastResults.append("\n\n=== List Scan Results ===\n");
            antihunter::lastResults.append(results.data(), results.size());
        } else {
            antihunter::lastResults = results;
        }

        Serial.printf("[SCAN] List results stored: %d chars\n", results.length());
    } else {
        Serial.println("[SCAN] Skipping list results - triangulation active (stopTriangulation() owns final results)");
    }

    // NOW set scanning=false after results are written
    if (triangulationActive) {
        if (triangulationInitiator) {
            Serial.println("[SCAN INITIATOR] Scan complete, calling stopTriangulation()");
            stopRequested = true;
            vTaskDelay(pdMS_TO_TICKS(500));
            stopTriangulation();
            scanning = false;
            lastScanEnd = millis();
        } else {
            Serial.println("[SCAN CHILD] Scan complete, waiting for STOP command");
            uint32_t waitStart = millis();
            const uint32_t STOP_WAIT_TIMEOUT = 30000;

            while (!stopRequested && (millis() - waitStart < STOP_WAIT_TIMEOUT)) {
                vTaskDelay(pdMS_TO_TICKS(100));
            }

            if (stopRequested) {
                Serial.println("[SCAN CHILD] Received STOP command, exiting scan task");
            } else {
                Serial.println("[SCAN CHILD] STOP timeout, exiting anyway");
                stopRequested = true;
                triangulationActive = false;
            }
            scanning = false;
            lastScanEnd = millis();
        }
    } else {
        scanning = false;
        lastScanEnd = millis();
    }

    if (!stopRequested) {
        uint32_t totalTargets = targetRows.inserted();
        uint32_t finalTransmitted = targetsSent;
        uint32_t finalRemaining = totalTargets > finalTransmitted ? totalTargets - finalTransmitted : 0;
        
        String summary = getNodeId() + ": LIST_SCAN_DONE: Hits=" + String(totalHits) +
                        " Unique=" + String(uniqueMacs.inserted()) +
                        " Targets=" + String(totalTargets) +
                        " TX=" + String(finalTransmitted) +
                        " PEND=" + String(finalRemaining);
        
        meshEnqueueDone(summary);
        Serial.println("[SCAN] List scan summary enqueued");

        if (finalRemaining > 0) {
            Serial.printf("[SCAN] WARNING: %d targets not transmitted\n", finalRemaining);
        }
    }

    listScanRadioStop();
    vTaskDelay(pdMS_TO_TICKS(500));

    safeMacQueueDelete();

    targetRows.clear();
    localDeviceLastSeen.clear();

    vTaskDelay(pdMS_TO_TICKS(100));
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

// Allowlist

static bool parseAllowlistEntry(const String &ln, Allowlist &out)
{
    String t;
    for (size_t i = 0; i < ln.length(); ++i)
    {
        char c = ln[i];
        if (isxdigit(static_cast<int>(c)))
            t += static_cast<char>(toupper(c));
    }
    if (t.length() == 12)
    {
        for (int i = 0; i < 6; i++)
        {
            out.bytes[i] = static_cast<uint8_t>(strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16));
        }
        out.len = 6;
        return true;
    }
    if (t.length() == 6)
    {
        for (int i = 0; i < 3; i++)
        {
            out.bytes[i] = static_cast<uint8_t>(strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16));
        }
        out.len = 3;
        return true;
    }
    return false;
}

void saveAllowlist(const String &txt)
{
    prefs.putString("allowlist", txt);
    std::lock_guard<std::mutex> lock(allowlistMutex);
    allowlist.clear();
    int start = 0;
    while (start < txt.length())
    {
        int nl = txt.indexOf('\n', start);
        if (nl < 0) nl = txt.length();
        String ln = txt.substring(start, nl);
        ln.trim();
        if (ln.length() > 0)
        {
            Allowlist w;
            if (parseAllowlistEntry(ln, w))
            {
                allowlist.push_back(w);
            }
        }
        start = nl + 1;
    }
}

bool isAllowlisted(const uint8_t *mac)
{
    std::lock_guard<std::mutex> lock(allowlistMutex);
    return std::any_of(allowlist.begin(), allowlist.end(),
        [mac](const Allowlist &w) {
            if (w.len == 6) return memcmp(w.bytes, mac, 6) == 0;
            if (w.len == 3) return memcmp(w.bytes, mac, 3) == 0;
            return false;
        });
}