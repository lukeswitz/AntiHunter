// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "scanner.h"
#include "radar.h"
#include "network.h"
#include "baseline.h"
#include "traffic_baseline.h"
#include "hardware.h"
#include <NimBLEDevice.h>
#include "ble_enrich.h"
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

// True while a triggered scan is mid-flight — gates the manual /api/scan button.
std::atomic<bool> scanRunning{false};
std::atomic<int>      scanRssiFloor{-95};
std::atomic<uint32_t> bleDwellMs{2000};

// Serializes esp_wifi_scan: concurrent triggered+ambient scans make one return empty (WiFi=0).
static SemaphoreHandle_t wifiScanMutex = nullptr;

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
    // R² of the linear fit — 1.0 = perfect line (real motion), 0 = pure noise.
    // Discriminates a clean RSSI trend from variance-dominated jitter (WiFi APs).
    float rSquared() const {
        if (count < 3) return 0.0f;
        float sumX = 0, sumY = 0, sumXY = 0, sumX2 = 0, sumY2 = 0;
        for (int i = 0; i < count; i++) {
            int idx = (head - count + i + RSSI_RING) % RSSI_RING;
            float x = (float)i, y = (float)buf[idx];
            sumX += x; sumY += y; sumXY += x * y; sumX2 += x * x; sumY2 += y * y;
        }
        float n = (float)count;
        float denomX = n * sumX2 - sumX * sumX;
        float denomY = n * sumY2 - sumY * sumY;
        if (denomX < 1e-6f || denomY < 1e-6f) return 0.0f;
        float r = (n * sumXY - sumX * sumY) / sqrtf(denomX * denomY);
        return r * r;
    }
};
static std::map<String, RssiHistory> rssiHistories;

// Geometry-expected RSSI slope: path-loss derivative ~ radial velocity / distance; sign = approach/recede.
static float expectedRssiSlope(float speed_mps, float distance_m, int dir) {
    if (isnan(speed_mps) || isnan(distance_m) || distance_m < 0.5f) return 0.0f;
    const float K = 6.0f;
    float mag = K * speed_mps / fmaxf(distance_m, 1.0f);
    return (dir >= 0 ? 1.0f : -1.0f) * mag;
}

// Confidence a device is the radar target: dominated by RSSI slope that clears the
// noise floor AND tracks the radar's approach/recede direction. Flat-RSSI infra
// (routers) stays near zero — noise or strong-but-static signal cannot score high.
static const float RSSI_NOISE_BLE  = 2.5f;   // dBm/sample
static const float RSSI_NOISE_WIFI = 4.0f;   // dBm/sample; WiFi RSSI floor is ~3-5dB from multipath+load
static const float R2_MOTION_THRESH = 0.5f;  // linear-fit quality must clear this to claim motion

// Vehicle infotainment SSID prefixes — substring match, case-insensitive.
static const char *VEHICLE_WIFI_PREFIXES[] = {
    "Tesla", "BMW", "MERCEDES", "Ford SYNC", "MyChevrolet", "MyBuick", "MyGMC",
    "GMC", "OnStar", "Audi MMI", "VW_", "Subaru", "Honda", "Toyota", "Nissan",
    "MyAcura", "Lexus", "Hyundai", "Kia", "Mazda", "ConnectedDrive", "CarPlay",
};
static bool isVehicleSsid(const String &ssid) {
    if (ssid.length() == 0) return false;
    for (const char *p : VEHICLE_WIFI_PREFIXES) {
        size_t plen = strlen(p);
        if (ssid.length() < plen) continue;
        if (strncasecmp(ssid.c_str(), p, plen) == 0) return true;
    }
    return false;
}

// Phone-class detection for BLE manuf labels — covers Apple Continuity, Google FastPair, Samsung phone.
static ClassHint classifyBle(const String &manuf, const String &name) {
    if (manuf.startsWith("iPhone-") || manuf.startsWith("Apple-Act") || manuf == "iPhone-Nearby"
        || manuf == "Handoff" || manuf == "AirDrop" || manuf == "HomeKit"
        || manuf == "Hey-Siri" || manuf == "Nearby-Action") return ClassHint::PhoneApple;
    if (manuf == "FastPair" || manuf == "Google-Nearby"
        || manuf.startsWith("Samsung") || manuf.startsWith("SwiftPair")
        || manuf == "MS-Account" || manuf == "Continuum") return ClassHint::PhoneGeneric;
    (void)name;
    return ClassHint::None;
}
static float scoreCandidate(ScanCandidate &c, int radarDir, float radarSnr,
                            float radarSpeedMps, float radarDistM, float radarAngleDeg) {
    const float noiseFloor = c.isWifi ? RSSI_NOISE_WIFI : RSSI_NOISE_BLE;
    const float expMag     = fabsf(expectedRssiSlope(radarSpeedMps, radarDistM, radarDir));
    const float signedS    = (radarDir >= 0) ? c.rssiSlope : -c.rssiSlope;  // +ve = tracks radar
    // Motion gate — slope clears per-type noise floor AND linear fit explains data (R² > thresh).
    // R² gate kills variance-dominated jitter (WiFi APs that produce high slope by accident).
    const bool moving = signedS > noiseFloor && c.rssiR2 > R2_MOTION_THRESH;

    c.isMoving  = moving;
    c.direction = (fabsf(c.rssiSlope) > noiseFloor && c.rssiR2 > R2_MOTION_THRESH)
                  ? (c.rssiSlope > 0.0f ? 1 : -1) : 0;

    // BLE proximity prior: every modern device broadcasts BLE, so a close-strong BLE device
    // (-50..-70 dBm) is a viable target even without a clean RSSI slope. WiFi gets no such prior —
    // most WiFi-emitting things are infra, so static WiFi ranks via slope-fragment only.
    const float prox = fmaxf(0.0f, fminf(1.0f, (c.rssi + 100.0f) / 70.0f));

    float score;
    if (moving) {
        score = 0.55f * fminf((signedS - noiseFloor) / 6.0f, 1.0f);
        if (expMag > noiseFloor) {
            float trk = 1.0f - fminf(fabsf(fabsf(c.rssiSlope) - expMag) / (expMag + 1.0f), 1.0f);
            score += 0.20f * trk;
        }
        if (c.tid > 0) score += 0.15f;
        score += 0.10f * prox;
    } else if (c.isWifi) {
        score = 0.08f * fminf(fabsf(c.rssiSlope) / noiseFloor, 1.0f);
    } else {
        score = 0.30f * prox + 0.08f * fminf(fabsf(c.rssiSlope) / noiseFloor, 1.0f);
    }
    const float snrFactor = isnan(radarSnr) ? 0.5f : fmaxf(0.5f, radarSnr / 255.0f);
    score *= snrFactor;
    // Class priority — moving Apple/phone wins top of CAND; static phone still beats other static;
    // vehicle WiFi gets bumped above generic WiFi but below phone-class.
    switch (c.classHint) {
        case ClassHint::PhoneApple:   score += moving ? 0.25f : 0.15f * prox; break;
        case ClassHint::PhoneGeneric: score += moving ? 0.18f : 0.10f * prox; break;
        case ClassHint::VehicleWifi:  score += moving ? 0.12f : 0.06f * prox; break;
        case ClassHint::None: default: break;
    }
    (void)radarAngleDeg;
    return fminf(score, 1.0f);
}

static void broadcastScanEvent(const DetectionEvent &ev) {
    StaticJsonDocument<4096> doc;
    doc["t"]     = ev.t_ms;
    doc["dist"]  = ev.radarDistM;
    doc["spd"]   = ev.radarSpeedMps;
    doc["ang"]   = ev.radarAngleDeg;
    doc["dir"]   = ev.radarDirection;
    doc["alarm"] = ev.alarm;
    doc["cls"]   = static_cast<uint8_t>(ev.targetClass);
    addEventFix(doc, ev);
    JsonArray arr = doc.createNestedArray("candidates");
    for (auto &c : ev.candidates) {
        JsonObject o = arr.createNestedObject();
        o["mac"]   = c.mac;
        o["name"]  = c.name;
        if (c.manuf.length()) o["manuf"] = c.manuf;
        o["rssi"]  = c.rssi;
        o["ch"]    = c.channel;
        o["score"] = c.score;
        o["wifi"]  = c.isWifi;
        o["mov"]   = c.isMoving;
        o["dir"]   = c.direction;
        o["tid"]   = c.tid;
    }
    char buf[3072];
    size_t len = serializeJson(doc, buf, sizeof(buf));
    scanWs.textAll(buf, len);
}

// Persist a detection event to SD as a JSONL line.
// Called only when the RAM buffer overflows, so SD holds the older history.
static constexpr uint32_t DETLOG_MAX_BYTES = 524288;
static void appendEventToSD(const DetectionEvent &ev) {
    if (!SafeSD::isAvailable()) { Serial.println("[SD] detlog skip — SD unavailable"); return; }
    SDLock lk;
    if (!lk.ok()) { Serial.println("[SD] detlog skip — lock timeout"); return; }

    {
        fs::File chk = SD.open("/detlog.jsonl", FILE_READ);
        if (chk) {
            size_t sz = chk.size();
            chk.close();
            if (sz >= DETLOG_MAX_BYTES) {
                if (SD.exists("/detlog.jsonl.1")) SD.remove("/detlog.jsonl.1");
                SD.rename("/detlog.jsonl", "/detlog.jsonl.1");
                Serial.printf("[SD] detlog rotated at %u bytes\n", (unsigned)sz);
            }
        }
    }

    fs::File f = SD.open("/detlog.jsonl", FILE_APPEND);
    if (!f) { Serial.println("[SD] detlog open FAILED"); return; }
    StaticJsonDocument<1536> doc;
    doc["t"]     = ev.t_ms;
    doc["dist"]  = ev.radarDistM;
    doc["spd"]   = ev.radarSpeedMps;
    doc["ang"]   = ev.radarAngleDeg;
    doc["dir"]   = ev.radarDirection;
    doc["alarm"] = ev.alarm;
    doc["cls"]   = static_cast<uint8_t>(ev.targetClass);
    addEventFix(doc, ev);
    JsonArray devs = doc.createNestedArray("devs");
    for (auto &c : ev.candidates) {
        JsonObject o = devs.createNestedObject();
        o["mac"]   = c.mac;
        o["name"]  = c.name;
        if (c.manuf.length()) o["manuf"] = c.manuf;
        o["rssi"]  = c.rssi;
        o["ch"]    = c.channel;
        o["wifi"]  = c.isWifi;
        o["score"] = c.score;
    }
    size_t n = serializeJson(doc, f);
    f.print('\n');
    f.flush();
    size_t total = f.size();
    f.close();
    if (n == 0) Serial.println("[SD] detlog write FAILED");
    else        Serial.printf("[SD] detlog append bytes=%u total=%u\n", (unsigned)n, (unsigned)total);
}

static void populateCandidate(ScanCandidate &c, const String &mac, int rssi) {
    if (rssiHistories.size() >= 32) rssiHistories.clear();
    rssiHistories[mac].push(rssi);
    c.mac       = mac;
    c.rssi      = rssi;
    c.rssiSlope = rssiHistories[mac].slope();
    c.rssiR2    = rssiHistories[mac].rSquared();
    // Provisional flags; scoreCandidate re-applies the real motion gate (R² + per-type noise).
    const int cnt = rssiHistories[mac].count;
    c.isMoving  = cnt >= 4 && fabsf(c.rssiSlope) > 3.0f && c.rssiR2 > 0.5f;
    c.direction = c.isMoving ? (c.rssiSlope > 0.0f ? 1 : -1) : 0;
}

static void doWifiScan(std::vector<ScanCandidate> &out, bool triggered) {
#if defined(ARDUINO_XIAO_ESP32C5)
    wifi_scan_config_t cfg = {};
    cfg.scan_type             = WIFI_SCAN_TYPE_PASSIVE;
    cfg.scan_time.passive     = triggered ? 120 : 100;
    cfg.show_hidden           = true;
    // Single radio: return to AP home channel ~1 beacon between channels so the AP survives the sweep.
    cfg.home_chan_dwell_time  = 110;
    cfg.channel_bitmap.ghz_2_channels =
        WIFI_CHANNEL_1 | WIFI_CHANNEL_2 | WIFI_CHANNEL_3 | WIFI_CHANNEL_4 | WIFI_CHANNEL_5 |
        WIFI_CHANNEL_6 | WIFI_CHANNEL_7 | WIFI_CHANNEL_8 | WIFI_CHANNEL_9 | WIFI_CHANNEL_10 |
        WIFI_CHANNEL_11 | WIFI_CHANNEL_12 | WIFI_CHANNEL_13;
    cfg.channel_bitmap.ghz_5_channels =
        WIFI_CHANNEL_36 | WIFI_CHANNEL_40 | WIFI_CHANNEL_44 | WIFI_CHANNEL_48 |
        WIFI_CHANNEL_149 | WIFI_CHANNEL_153 | WIFI_CHANNEL_157 | WIFI_CHANNEL_161 | WIFI_CHANNEL_165;

    // AP+BLE coex can reject scan_start or return an empty sweep; retry once after clearing state.
    uint16_t n = 0;
    for (int attempt = 0; attempt < 2; attempt++) {
        esp_err_t err = esp_wifi_scan_start(&cfg, true);
        if (err != ESP_OK) {
            esp_wifi_scan_stop();
            if (attempt == 0) { vTaskDelay(pdMS_TO_TICKS(150)); continue; }
            Serial.printf("[SCAN] wifi scan_start failed: 0x%x\n", err);
            return;
        }
        esp_wifi_scan_get_ap_num(&n);
        if (n > 0) break;
        if (attempt == 0) vTaskDelay(pdMS_TO_TICKS(150));
    }
    if (n == 0) return;
    if (n > 40) n = 40;
    wifi_ap_record_t *recs = (wifi_ap_record_t *)calloc(n, sizeof(wifi_ap_record_t));
    if (!recs) { esp_wifi_scan_get_ap_records(&n, nullptr); return; }
    uint16_t got = n;
    if (esp_wifi_scan_get_ap_records(&got, recs) == ESP_OK) {
        for (int i = 0; i < got; i++) {
            if (recs[i].rssi < scanRssiFloor.load()) continue;
            char mac[18];
            snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
                     recs[i].bssid[0], recs[i].bssid[1], recs[i].bssid[2],
                     recs[i].bssid[3], recs[i].bssid[4], recs[i].bssid[5]);
            ScanCandidate c;
            populateCandidate(c, String(mac), recs[i].rssi);
            c.name      = String((const char *)recs[i].ssid);
            c.channel   = recs[i].primary;
            c.isWifi    = true;
            c.classHint = isVehicleSsid(c.name) ? ClassHint::VehicleWifi : ClassHint::None;
            out.push_back(c);
        }
    }
    free(recs);
#else
    (void)triggered;
    WiFi.scanNetworks(false, true);
    int n = WiFi.scanComplete();
    for (int i = 0; i < n; i++) {
        ScanCandidate c;
        populateCandidate(c, WiFi.BSSIDstr(i), WiFi.RSSI(i));
        c.name      = WiFi.SSID(i);
        c.channel   = WiFi.channel(i);
        c.isWifi    = true;
        c.classHint = isVehicleSsid(c.name) ? ClassHint::VehicleWifi : ClassHint::None;
        out.push_back(c);
    }
    WiFi.scanDelete();
#endif
}

// Raw advert from the NimBLE callback; promoted to a candidate in the caller task.
struct BleHit { String mac; int rssi = 0; ble_enrich::Hit en; };
struct BleCollector : public NimBLEScanCallbacks {
    std::vector<BleHit> hits;
    static constexpr size_t MAX_HITS = 80;
    void onResult(const NimBLEAdvertisedDevice* dev) override {
        String mac = String(dev->getAddress().toString().c_str());
        int rssi = dev->getRSSI();
        // Inline dedupe — duplicate filter off (setDuplicateFilter(0)) lets us SEE multi-advert
        // devices but storing them all burns heap. Keep one row per MAC, strongest RSSI seen.
        for (auto &h : hits) {
            if (h.mac == mac) {
                if (rssi > h.rssi) h.rssi = rssi;
                if (h.en.localName.length() == 0) ble_enrich::capture(dev, h.en);
                return;
            }
        }
        if (hits.size() >= MAX_HITS) return;
        BleHit h;
        h.mac  = std::move(mac);
        h.rssi = rssi;
        ble_enrich::capture(dev, h.en);
        hits.push_back(std::move(h));
    }
};

static void doBleScan(std::vector<ScanCandidate> &out) {
    NimBLEScan *pScan = NimBLEDevice::getScan();
    static BleCollector cb;
    cb.hits.clear();   // cb is static; the collector owns the vector across calls
    // Callback mode (maxResults=0): device freed right after onResult, so the C5 result-store can't accumulate.
    pScan->setScanCallbacks(&cb, false);
    pScan->setMaxResults(0);
    pScan->setActiveScan(true);
    pScan->setInterval(16);
    pScan->setWindow(16);
    pScan->setDuplicateFilter(0);
    // Default 2000ms covers Apple Watch (~1s advert), iPhone Continuity locked (~1.28s), and most BLE peripherals.
    pScan->getResults(bleDwellMs.load(), false);
    pScan->clearResults();
    Serial.printf("[BLE] scan1 hits=%u\n", (unsigned)cb.hits.size());
    if (cb.hits.empty()) {
        vTaskDelay(pdMS_TO_TICKS(200));
        pScan->getResults(600, false);
        pScan->clearResults();
        Serial.printf("[BLE] scan2 hits=%u\n", (unsigned)cb.hits.size());
    }
    // Raw hit log — see what NimBLE actually caught before baseline/dedup pipeline.
    for (auto &h : cb.hits) {
        const char *nm = h.en.localName.length() ? h.en.localName.c_str() : "";
        Serial.printf("[BLE] hit %s rssi=%d co=0x%04X \"%s\"\n",
                      h.mac.c_str(), h.rssi, (unsigned)(h.en.company & 0xFFFF), nm);
    }
    for (auto &h : cb.hits) {
        // Suppress own device: HLK radar broadcasts its own name into BLE
        if (h.en.localName.startsWith("HLK-LD2451")) continue;
        if (h.rssi < scanRssiFloor.load()) continue;
        ScanCandidate c;
        populateCandidate(c, h.mac, h.rssi);
        c.name      = h.en.localName;
        c.manuf     = ble_enrich::label(h.en);
        if (c.name.length() && c.manuf == c.name) c.manuf = "";
        c.channel   = 0;
        c.isWifi    = false;
        c.classHint = classifyBle(c.manuf, c.name);
        out.push_back(c);
    }
}

static void wirelessScanTask(void *param) {
    Serial.println("[scan] task started, waiting trigger");
    for (;;) {
        xSemaphoreTake(scanTriggerSemaphore, portMAX_DELAY);
        Serial.println("[scan] trigger taken");
        scanRunning.store(true);

        // Snapshot radar vector at trigger moment
        RadarSample snap;
        if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
            snap = latestSample;
            xSemaphoreGive(latestSampleMutex);
        }

        std::vector<ScanCandidate> candidates;
        const uint32_t heap0 = ESP.getFreeHeap();
        // BLE first on clean PHY — captures more advert cycles before WiFi sweep takes over the radio.
        Serial.println("[scan] ble begin");
        doBleScan(candidates);
        const uint32_t heap1 = ESP.getFreeHeap();
        const int bleRaw = (int)candidates.size();
        Serial.printf("[scan] ble done n=%d\n", bleRaw);
        Serial.println("[scan] wifi begin");
        xSemaphoreTake(wifiScanMutex, portMAX_DELAY);
        doWifiScan(candidates, true);
        xSemaphoreGive(wifiScanMutex);
        const uint32_t heap2 = ESP.getFreeHeap();
        const int wifiRaw = (int)candidates.size() - bleRaw;
        Serial.printf("[scan] wifi done n=%d\n", wifiRaw);
        Serial.printf("[HEAPΔ] pre=%u wifi=%+d ble=%+d  rssiHist=%u tracks=%u\n",
                      heap0, (int32_t)heap1 - (int32_t)heap0,
                      (int32_t)heap2 - (int32_t)heap1,
                      (unsigned)rssiHistories.size(),
                      (unsigned)targetTracks.size());
        xSemaphoreTake(scanStopSemaphore, 0);  // drain any stop that arrived during scans

        // Dedup by MAC — BLE and WiFi scans may surface the same device
        std::sort(candidates.begin(), candidates.end(),
            [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac < b.mac; });
        candidates.erase(std::unique(candidates.begin(), candidates.end(),
            [](const ScanCandidate &a, const ScanCandidate &b){ return a.mac == b.mac; }),
            candidates.end());

        // Show only new arrivals — devices not yet established as ambient
        std::vector<ScanCandidate> filtered;
        for (const auto &c : candidates) {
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
            c.score = scoreCandidate(c, snap.direction, snap.snr, snap.speed_mps,
                                     snap.distance_m, snap.angle_deg);
        auto byScore = [](const ScanCandidate &a, const ScanCandidate &b) { return a.score > b.score; };
        std::sort(filtered.begin(), filtered.end(), byScore);

        // True new-arrival totals (reported on mesh) captured before the list cap.
        int wifiTotal = 0, bleTotal = 0, movingTotal = 0;
        for (const auto &c : filtered) {
            (c.isWifi ? wifiTotal : bleTotal)++;
            if (c.isMoving) movingTotal++;
        }

        // Keep all movers (the targets); cap static per-type so BLE always survives
        // alongside WiFi instead of being squeezed out by higher-RSSI-jitter WiFi APs.
        {
            static const size_t STATIC_KEEP_PER_TYPE = 5;
            std::vector<ScanCandidate> moving, staticWifi, staticBle;
            for (const auto &c : filtered) {
                if (c.isMoving)   moving.push_back(c);
                else if (c.isWifi) staticWifi.push_back(c);
                else               staticBle.push_back(c);
            }
            if (staticWifi.size() > STATIC_KEEP_PER_TYPE) staticWifi.resize(STATIC_KEEP_PER_TYPE);
            if (staticBle.size()  > STATIC_KEEP_PER_TYPE) staticBle.resize(STATIC_KEEP_PER_TYPE);
            filtered.clear();
            filtered.insert(filtered.end(), moving.begin(),     moving.end());
            filtered.insert(filtered.end(), staticWifi.begin(), staticWifi.end());
            filtered.insert(filtered.end(), staticBle.begin(),  staticBle.end());
            std::sort(filtered.begin(), filtered.end(), byScore);
        }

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
        ev.wifiTotal      = wifiTotal;
        ev.bleTotal       = bleTotal;
        ev.movingTotal    = movingTotal;
        ev.hasNodeFix     = radarNodeFix(ev.nodeLat, ev.nodeLon);
        RadarFix tfix;
        if (radarTargetFix(snap, tfix)) {
            ev.hasTgtFix  = true;
            ev.tgtLat     = tfix.lat;
            ev.tgtLon     = tfix.lon;
            ev.tgtBearing = tfix.bearing;
        }

        // During baseline LEARNING the scan still samples (baselineFeedScan above),
        // but its output is suppressed — no live-UI candidates, no mesh CANDs.
        if (gTrafficBaseline.state != BaselineState::LEARNING) {
            broadcastScanEvent(ev);
            sendRadarScanResult(ev, radarTriggerT.load());
        }

        appendEventToSD(ev);

        static const size_t EVENT_STORE_KEEP = 8;
        if (ev.candidates.size() > EVENT_STORE_KEEP)
            ev.candidates.resize(EVENT_STORE_KEEP);
        if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            detectionEvents.push_back(std::move(ev));
            if (detectionEvents.size() > 5)
                detectionEvents.erase(detectionEvents.begin());
            xSemaphoreGive(detectionEventsMutex);
        }
        scanRunning.store(false);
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
            // WiFi-only ambient scan — BLE excluded here because NimBLE scan
            // results are not fully freed on C5 (HCI buffer leak), causing heap
            // to exhaust over ~15 min and killing AsyncTCP connection allocation.
            // BLE candidates are still captured in wirelessScanTask on radar trigger.
            std::vector<ScanCandidate> ambient;
            xSemaphoreTake(wifiScanMutex, portMAX_DELAY);
            doWifiScan(ambient, false);
            xSemaphoreGive(wifiScanMutex);
            if (radarState == RadarState::IDLE) {
                for (const auto &c : ambient)
                    updateBaseline(c.mac, c.rssi);
            }
        }
        vTaskDelay(pdMS_TO_TICKS(IDLE_INTERVAL_MS));
    }
}

void initializeScanner() {
    if (!detectionEventsMutex) detectionEventsMutex = xSemaphoreCreateMutex();
    if (!wifiScanMutex)        wifiScanMutex        = xSemaphoreCreateMutex();
    scanRssiFloor.store(prefs.getInt("rssiFloor", -95));
    bleDwellMs.store(prefs.getUInt("bleDwell", 2000));
    initializeTrafficBaseline();
    NimBLEDevice::init("");
    xTaskCreatePinnedToCore(wirelessScanTask, "wifiScan", 16384, nullptr, 4, nullptr, 0);
    xTaskCreatePinnedToCore(ambientLearnTask, "ambientLearn", 6144, nullptr, 2, nullptr, 0);
}
