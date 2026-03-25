#include "scanner.h"
#include "radar.h"
#include "baseline.h"
#include "traffic_baseline.h"
#include "hardware.h"
#include <NimBLEDevice.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <ArduinoJson.h>
#include <atomic>
#include <map>
#include <algorithm>

std::vector<DetectionEvent> detectionEvents;
SemaphoreHandle_t           detectionEventsMutex;
AsyncWebSocket              scanWs("/scanws");

// Written by wirelessScanTask after each broadcast; read by classifyTarget() in radar.cpp.
std::atomic<bool> lastEventHadCandidates{false};

// Cross-detection target persistence tracker.
struct TargetTrack {
    int      id;
    int      seenCount;
    uint32_t firstT;
    uint32_t lastT;
    float    peakScore;
};
static std::map<String, TargetTrack> targetTracks;
static int      nextTrackId    = 1;
static const uint32_t TRACK_EXPIRE_MS = 300000;  // 5 min
static const int      MAX_TRACKS      = 20;

// Per-device RSSI ring buffer for RSSI trend detection
static const int RSSI_RING = 8;
struct RssiHistory {
    int  buf[RSSI_RING] = {};
    int  head  = 0;
    int  count = 0;
    void push(int v) {
        buf[head] = v;
        head = (head + 1) % RSSI_RING;
        if (count < RSSI_RING) count++;
    }
    // Linear regression slope (dBm/sample); positive = signal strengthening
    float slope() const {
        if (count < 2) return 0.0f;
        float sumX = 0, sumY = 0, sumXY = 0, sumX2 = 0;
        for (int i = 0; i < count; i++) {
            int idx = (head - count + i + RSSI_RING) % RSSI_RING;
            float x = (float)i, y = (float)buf[idx];
            sumX += x; sumY += y; sumXY += x * y; sumX2 += x * x;
        }
        float denom = (float)count * sumX2 - sumX * sumX;
        if (fabsf(denom) < 1e-6f) return 0.0f;
        return ((float)count * sumXY - sumX * sumY) / denom;
    }
};
static std::map<String, RssiHistory> rssiHistories;

// Composite scoring against radar motion vector.
// Weights: direction(0.40) moving(0.20) slope(0.20) rssi-quality(0.10) persistence(0.15)
static float scoreCandidate(const ScanCandidate &c, int radarDir,
                             float radarSnr, float radarSpeedMps) {
    float score = 0.0f;
    if (radarDir != 0 && c.direction == radarDir) score += 0.40f;
    else if (radarDir == 0 || c.direction == 0)   score += 0.20f;
    if (c.isMoving) score += 0.20f;
    score += 0.20f * fminf(fabsf(c.rssiSlope) / 3.0f, 1.0f);
    score += 0.10f * fmaxf(0.0f, fminf(1.0f, (c.rssi + 100.0f) / 70.0f));
    // Persistence: already-tracked target gets a bonus
    if (c.tid > 0) score += 0.15f;
    // SNR confidence: scale by radar signal quality (0.5 floor)
    const float snrFactor = isnan(radarSnr) ? 0.5f : fmaxf(0.5f, radarSnr / 255.0f);
    score *= snrFactor;
    (void)radarSpeedMps;  // reserved for future speed-slope correlation
    return fminf(score, 1.0f);
}

static void broadcastScanEvent(const DetectionEvent &ev) {
    DynamicJsonDocument doc(4096);
    doc["t"]     = ev.t_ms;
    doc["dist"]  = ev.radarDistM;
    doc["spd"]   = ev.radarSpeedMps;
    doc["ang"]   = ev.radarAngleDeg;
    doc["dir"]   = ev.radarDirection;
    doc["alarm"] = ev.alarm;
    doc["cls"]   = static_cast<uint8_t>(ev.targetClass);
    JsonArray arr = doc.createNestedArray("candidates");
    for (auto &c : ev.candidates) {
        JsonObject o = arr.createNestedObject();
        o["mac"]   = c.mac;
        o["name"]  = c.name;
        o["rssi"]  = c.rssi;
        o["ch"]    = c.channel;
        o["score"] = c.score;
        o["wifi"]  = c.isWifi;
        o["mov"]   = c.isMoving;
        o["dir"]   = c.direction;
        o["tid"]   = c.tid;
    }
    String msg;
    serializeJson(doc, msg);
    scanWs.textAll(msg);
}

// Persist a detection event to SD as a JSONL line.
// Called only when the RAM buffer overflows, so SD holds the older history.
// No size cap enforced — file grows until SD is full.
static void appendEventToSD(const DetectionEvent &ev) {
    fs::File f = SafeSD::open("/detlog.jsonl", FILE_APPEND);
    if (!f) return;
    DynamicJsonDocument doc(4096);
    doc["t"]     = ev.t_ms;
    doc["dist"]  = ev.radarDistM;
    doc["spd"]   = ev.radarSpeedMps;
    doc["ang"]   = ev.radarAngleDeg;
    doc["dir"]   = ev.radarDirection;
    doc["alarm"] = ev.alarm;
    doc["cls"]   = static_cast<uint8_t>(ev.targetClass);
    JsonArray devs = doc.createNestedArray("devs");
    for (auto &c : ev.candidates) {
        JsonObject o = devs.createNestedObject();
        o["mac"]   = c.mac;
        o["name"]  = c.name;
        o["rssi"]  = c.rssi;
        o["ch"]    = c.channel;
        o["wifi"]  = c.isWifi;
        o["score"] = c.score;
    }
    serializeJson(doc, f);
    f.print('\n');
    f.close();
}

static void populateCandidate(ScanCandidate &c, const String &mac, int rssi) {
    if (rssiHistories.size() >= 64) rssiHistories.clear();
    rssiHistories[mac].push(rssi);
    c.mac       = mac;
    c.rssi      = rssi;
    c.rssiSlope = rssiHistories[mac].slope();
    const int   cnt = rssiHistories[mac].count;
    c.isMoving  = cnt >= 4 && fabsf(c.rssiSlope) > 3.0f;
    c.direction = (cnt >= 4 && c.rssiSlope >  3.0f) ?  1 :
                  (cnt >= 4 && c.rssiSlope < -3.0f) ? -1 : 0;
}

static void doWifiScan(std::vector<ScanCandidate> &out, bool triggered) {
    auto addResults = [&](int ch) {
        int n = WiFi.scanComplete();
        for (int i = 0; i < n; i++) {
            ScanCandidate c;
            populateCandidate(c, WiFi.BSSIDstr(i), WiFi.RSSI(i));
            c.name    = WiFi.SSID(i);
            c.channel = ch;
            c.isWifi  = true;
            out.push_back(c);
        }
        WiFi.scanDelete();
    };

#if defined(ARDUINO_XIAO_ESP32C5)
    // Triggered scans use only the 3 non-overlapping 2.4 GHz channels for speed.
    // Ambient learning scans all 13 channels for a complete baseline picture.
    static const int CHANS_24_ALL[]     = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    static const int CHANS_24_QUICK[]   = {1,6,11};
    static const int CHANS_5[]          = {36,40,44,48,149,153,157,161,165};
    uint8_t apCh; wifi_second_chan_t apSec;
    esp_wifi_get_channel(&apCh, &apSec);
    auto scanCh = [&](int ch, uint32_t dwellMs, uint32_t recoverMs) {
        WiFi.scanNetworks(false, true, false, dwellMs, (uint8_t)ch);
        esp_wifi_set_channel(apCh, WIFI_SECOND_CHAN_NONE);
        vTaskDelay(pdMS_TO_TICKS(recoverMs));
        addResults(ch);
    };
    if (triggered) {
        for (int ch : CHANS_24_QUICK) scanCh(ch, 110, 30);
        for (int ch : CHANS_5)        scanCh(ch, 110, 100);
    } else {
        // Ambient baseline: quick channels only + 100ms recovery to keep AP stable.
        for (int ch : CHANS_24_QUICK) scanCh(ch, 80, 120);
    }
#else
    WiFi.scanNetworks(false, true);
    int n = WiFi.scanComplete();
    for (int i = 0; i < n; i++) {
        ScanCandidate c;
        populateCandidate(c, WiFi.BSSIDstr(i), WiFi.RSSI(i));
        c.name    = WiFi.SSID(i);
        c.channel = WiFi.channel(i);
        c.isWifi  = true;
        out.push_back(c);
    }
    WiFi.scanDelete();
#endif
}

static void doBleScan(std::vector<ScanCandidate> &out) {
    NimBLEScan *pScan = NimBLEDevice::getScan();
    pScan->setActiveScan(true);   // request names in scan responses
    pScan->setInterval(16);   // 10ms — 0.625ms units
    pScan->setWindow(16);     // 10ms — 100% duty cycle
    const uint32_t t0 = millis();
    NimBLEScanResults results = pScan->getResults(800, false);
    // Serial.printf("[BLE] scan done in %ums, found %d\n", millis()-t0, results.getCount());
    for (int i = 0; i < results.getCount(); i++) {
        const NimBLEAdvertisedDevice* dev = results.getDevice(i);
        String mac = String(dev->getAddress().toString().c_str());
        ScanCandidate c;
        populateCandidate(c, mac, dev->getRSSI());
        c.name    = dev->haveName() ? String(dev->getName().c_str()) : "";
        c.channel = 0;
        c.isWifi  = false;
        out.push_back(c);
    }
    pScan->clearResults();
}

static void wirelessScanTask(void *param) {
    for (;;) {
        xSemaphoreTake(scanTriggerSemaphore, portMAX_DELAY);

        // Snapshot radar vector at trigger moment
        RadarSample snap;
        if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
            snap = latestSample;
            xSemaphoreGive(latestSampleMutex);
        }

        std::vector<ScanCandidate> candidates;
        doBleScan(candidates);
        const int bleRaw = candidates.size();
        doWifiScan(candidates, true);
        const int wifiRaw = (int)candidates.size() - bleRaw;
        xSemaphoreTake(scanStopSemaphore, 0);  // drain any stop that arrived during scans

        // Dedup by MAC — BLE and WiFi scans may surface the same device
        std::sort(candidates.begin(), candidates.end(),
            [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac < b.mac; });
        candidates.erase(std::unique(candidates.begin(), candidates.end(),
            [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac == b.mac; }),
            candidates.end());

        // Show only new arrivals — devices not yet established as ambient
        std::vector<ScanCandidate> filtered;
        for (auto &c : candidates) {
            if (!isKnownBaseline(c.mac, c.rssi))
                filtered.push_back(c);
        }
        Serial.printf("[SCAN] BLE=%d WiFi=%d raw  filtered=%d\n",
                      bleRaw, wifiRaw, (int)filtered.size());
        baselineFeedScan((int)candidates.size(), bleRaw, wifiRaw);

        // Update target persistence tracks; assign tid before scoring
        const uint32_t now_ms = millis();
        for (auto &c : filtered) {
            auto it = targetTracks.find(c.mac);
            if (it != targetTracks.end()) {
                it->second.seenCount++;
                it->second.lastT     = now_ms;
                it->second.peakScore = fmaxf(it->second.peakScore, c.score);
                c.tid = (it->second.seenCount >= 2) ? it->second.id : 0;
            } else {
                if ((int)targetTracks.size() >= MAX_TRACKS) {
                    // Evict least recently seen
                    auto oldest = targetTracks.begin();
                    for (auto jt = targetTracks.begin(); jt != targetTracks.end(); ++jt)
                        if (jt->second.lastT < oldest->second.lastT) oldest = jt;
                    targetTracks.erase(oldest);
                }
                TargetTrack tr;
                tr.id        = nextTrackId++;
                tr.seenCount = 1;
                tr.firstT    = tr.lastT = now_ms;
                tr.peakScore = 0.0f;
                targetTracks[c.mac] = tr;
                c.tid = 0;
            }
        }
        // Expire stale tracks
        for (auto it = targetTracks.begin(); it != targetTracks.end(); ) {
            if (now_ms - it->second.lastT > TRACK_EXPIRE_MS) it = targetTracks.erase(it);
            else ++it;
        }

        // Score and sort descending (tid already set, contributes to score)
        for (auto &c : filtered)
            c.score = scoreCandidate(c, snap.direction, snap.snr, snap.speed_mps);
        std::sort(filtered.begin(), filtered.end(),
            [](const ScanCandidate &a, const ScanCandidate &b) {
                return a.score > b.score;
            });
        if (filtered.size() > 10) filtered.resize(10);

        lastEventHadCandidates.store(!filtered.empty());

        // Refresh targetClass from latest radar frame at scan-end so the log
        // entry matches what the callout currently shows.
        TargetClass currentClass = snap.targetClass;
        if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
            currentClass = latestSample.targetClass;
            xSemaphoreGive(latestSampleMutex);
        }

        DetectionEvent ev;
        ev.t_ms           = millis();
        ev.candidates     = filtered;
        ev.radarDistM     = snap.distance_m;
        ev.radarSpeedMps  = snap.speed_mps;
        ev.radarAngleDeg  = snap.angle_deg;
        ev.radarDirection = snap.direction;
        ev.radarSnr       = snap.snr;
        ev.alarm          = snap.alarm;
        ev.targetClass    = currentClass;

        if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            detectionEvents.push_back(ev);
            if (detectionEvents.size() > 10) {
                // Evicted event goes to SD so historical data isn't lost
                appendEventToSD(detectionEvents.front());
                detectionEvents.erase(detectionEvents.begin());
            }
            xSemaphoreGive(detectionEventsMutex);
        }

        broadcastScanEvent(ev);
    }
}

// Runs at low priority during IDLE to build the ambient baseline.
// Any device consistently present when the radar is quiet gets learned here,
// so triggered scans only surface genuine new arrivals.
static void ambientLearnTask(void *param) {
    static const uint32_t FIRST_DELAY_MS   = 20000;  // build baseline fast on boot
    static const uint32_t IDLE_INTERVAL_MS = 60000;
    vTaskDelay(pdMS_TO_TICKS(FIRST_DELAY_MS));
    for (;;) {
        if (radarState == RadarState::IDLE) {
            std::vector<ScanCandidate> ambient;
            doBleScan(ambient);
            if (radarState == RadarState::IDLE) {
                doWifiScan(ambient, false);
                if (radarState == RadarState::IDLE) {
                    // Dedup by MAC before updating baseline — same device can appear
                    // in both BLE and WiFi results, no need to process it twice.
                    std::sort(ambient.begin(), ambient.end(),
                        [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac < b.mac; });
                    ambient.erase(std::unique(ambient.begin(), ambient.end(),
                        [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac == b.mac; }),
                        ambient.end());
                    for (auto &c : ambient)
                        updateBaseline(c.mac, c.rssi);
                }
            }
        }
        vTaskDelay(pdMS_TO_TICKS(IDLE_INTERVAL_MS));
    }
}

void initializeScanner() {
    if (!detectionEventsMutex) detectionEventsMutex = xSemaphoreCreateMutex();
    NimBLEDevice::init("");
    xTaskCreatePinnedToCore(wirelessScanTask, "wifiScan", 8192, nullptr, 4, nullptr, 0);
    xTaskCreatePinnedToCore(ambientLearnTask, "ambientLearn", 6144, nullptr, 2, nullptr, 0);
}
