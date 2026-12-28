// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "baseline.h"
#include "scanner.h"
#include "hardware.h"
#if AH_WEB_UI
#include "web_api.h"
#endif
#include "ah_network.h"
#include "main.h"
#include "detect.h"
#include "ble_class.h"
#include "cache_shed.h"
#include "psram_table.h"
#include "triangulation.h"
#include <algorithm>
#include <deque>
#include <iterator>
#include "ah_json.h"
#include <SD.h>
#include <WiFi.h>
#include <NimBLEAddress.h>
#include <NimBLEDevice.h>
#include <NimBLEAdvertisedDevice.h>
#include <NimBLEScan.h>
#include <Preferences.h>
#include "meshcore_link.h"

// External deps
extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern Preferences prefs;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern std::atomic<bool> scanning;
extern std::atomic<uint32_t> framesSeen;
extern std::atomic<uint32_t> bleFramesSeen;
extern QueueHandle_t macQueue;
extern TaskHandle_t workerTaskHandle;
extern bool sdAvailable;
extern bool meshEnabled;
extern float gpsLat, gpsLon;
extern std::atomic<bool> gpsValid;
extern NimBLEScan *pBLEScan;
extern String getNodeId();
extern void logToSD(const String &msg);
extern bool radioStopListScan();
extern bool radioStartListScan();
extern bool radioStopSTA();
extern bool isAllowlisted(const uint8_t *mac);

// Pack a 6-byte MAC into a uint64 key (avoids per-device internal-heap String buffers)
static inline uint64_t blKey(const uint8_t *m) {
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) v = (v << 8) | m[i];
    return v;
}

static inline void blUnkey(uint64_t v, uint8_t *m) {
    for (int i = 5; i >= 0; i--) { m[i] = (uint8_t)(v & 0xFF); v >>= 8; }
}

static PsramMap<uint64_t, BaselineTag> baselineTags;
static PsramTable<uint8_t> baselineRunKeys;
static constexpr size_t DEVICE_HISTORY_MAX = 2048;
static uint32_t baselineRunWifi = 0;
static uint32_t baselineRunBle = 0;
static uint32_t baselineMarkerMs = 0;
static const uint8_t SLICE_A = 0x01;
static const uint8_t SLICE_B = 0x02;

static bool baselineResultsDirty = false;
static constexpr uint32_t BASELINE_RESULTS_MS = AH_WEB_UI ? 2000 : 10000;

bool baselineSetMarker() {
    if (!baselineDetectionEnabled) return false;
    uint32_t sinceStart;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        baselineMarkerMs = millis();
        if (baselineMarkerMs == 0) baselineMarkerMs = 1;
        for (auto &e : baselineTags) e.second.slices &= SLICE_A;
        sinceStart = (baselineMarkerMs - baselineStartTime) / 1000;
    }
    baselineResultsDirty = true;
    Serial.printf("[BASELINE] Watching for changes from %us into the scan\n", sinceStart);
    logToSD("[BASELINE] Watching for changes from " + String(sinceStart) + "s into the scan");
    return true;
}

static void baselineTagDevice(const Hit &h) {
    uint64_t k = blKey(h.mac);
    std::lock_guard<std::mutex> lock(baselineMutex);
    if (baselineCache.find(k) == baselineCache.end()) return;
    BaselineTag &t = baselineTags[k];
    if (h.cls[0]) {
        strncpy(t.cls, h.cls, sizeof(t.cls) - 1);
        t.cls[sizeof(t.cls) - 1] = '\0';
    }
    if (baselineMarkerMs == 0) { t.slices |= SLICE_A; t.rssiA = h.rssi; }
    else { t.slices |= SLICE_B; t.rssiB = h.rssi; }
}

static void appendTagTokens(String &out, const char *cls) {
    if (cls && cls[0]) out += " C=" + String(cls);
}

static void fillAnomalyTag(AnomalyHit &hit, const char *cls) {
    if (cls && cls[0]) {
        strncpy(hit.cls, cls, sizeof(hit.cls) - 1);
        hit.cls[sizeof(hit.cls) - 1] = '\0';
    }
}

static void baselineReportWatch() {
    uint32_t onlyA = 0, onlyB = 0, both = 0, moved = 0, markerSecs;
    String lines;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        if (baselineMarkerMs == 0) return;
        markerSecs = (baselineMarkerMs - baselineStartTime) / 1000;
        for (const auto &e : baselineTags) {
            const BaselineTag &t = e.second;
            auto dIt = baselineCache.find(e.first);
            if (dIt == baselineCache.end()) continue;
            const BaselineDevice &dev = dIt->second;
            const char *kind = nullptr;
            int delta = 0;
            if (t.slices == SLICE_A) { onlyA++; kind = "SLICE-GONE"; }
            else if (t.slices == SLICE_B) { onlyB++; kind = "SLICE-NEW"; }
            else if (t.slices == (SLICE_A | SLICE_B)) {
                both++;
                delta = (int)t.rssiB - (int)t.rssiA;
                if (abs(delta) >= significantRssiChange) { moved++; kind = "SLICE-MOVED"; }
            }
            if (!kind) continue;
            lines += String(kind) + " " + String(dev.isBLE ? "BLE " : "WiFi") + " " + macFmt6(dev.mac);
            if (t.slices & SLICE_A) lines += " A:" + String(t.rssiA) + "dBm";
            if (t.slices & SLICE_B) lines += " B:" + String(t.rssiB) + "dBm";
            if (kind[6] == 'M') lines += " Delta:" + String(delta > 0 ? "+" : "") + String(delta);
            if (strlen(dev.name) > 0 && strcmp(dev.name, "Unknown") != 0 && strcmp(dev.name, "WiFi") != 0) {
                lines += " \"" + String(dev.name) + "\"";
            }
            if (t.cls[0]) lines += " C=" + String(t.cls);
            lines += "\n";
        }
    }
    Serial.printf("[BASELINE] === SLICE A/B === Marker: %us after start\n", markerSecs);
    Serial.printf("[BASELINE] Only before: %u, Only after: %u, Both: %u\n", onlyA, onlyB, both);
    Serial.print(lines);
    meshEnqueue(getNodeId() + ": BASELINE_WATCH: New=" + String(onlyB) + " Gone=" + String(onlyA) +
                " Moved=" + String(moved) + " Both=" + String(both));
}

// RAM SD Cache
PsramMap<uint64_t, bool> sdLookupCache;
std::list<uint64_t, PsramAllocator<uint64_t>> sdLookupLRU;
const uint32_t SD_LOOKUP_CACHE_SIZE = 200;

// Scan intervals from scanner
extern uint32_t WIFI_SCAN_INTERVAL;
extern uint32_t BLE_SCAN_INTERVAL;

// Baseline detection state variables
std::mutex baselineMutex;
static std::recursive_mutex baselineSDMutex;
BaselineStats baselineStats;
bool baselineDetectionEnabled = false;
bool baselineEstablished = false;
uint32_t baselineStartTime = 0;
uint32_t baselineDuration = 300000;
PsramMap<uint64_t, BaselineDevice> baselineCache;

struct LRUNode {
    uint64_t key;
    uint32_t lastSeen;
};
std::list<LRUNode, PsramAllocator<LRUNode>> lruList;
PsramMap<uint64_t, std::list<LRUNode, PsramAllocator<LRUNode>>::iterator> lruMap;

static void blRequeueUnsaved(const BaselineDevice &d) {
    std::lock_guard<std::mutex> lock(baselineMutex);
    const uint64_t key = blKey(d.mac);
    if (baselineCache.find(key) != baselineCache.end()) return;
    BaselineDevice &slot = baselineCache[key];
    slot = d;
    slot.dirtyFlag = true;
    lruList.push_front(LRUNode{key, d.lastSeen});
    lruMap[key] = lruList.begin();
}

uint32_t totalDevicesOnSD = 0;
uint32_t lastSDFlush = 0;
bool sdBaselineInitialized = false;
std::vector<AnomalyHit> anomalyLog;
uint32_t anomalyCount = 0;
uint32_t baselineDeviceCount = 0;
int8_t baselineRssiThreshold = -60;


uint32_t baselineRamCacheSize = 400;
static unsigned long lastBaselineAnomalyMeshSend = 0;
const unsigned long BASELINE_ANOMALY_MESH_INTERVAL = 5000;
const uint32_t MIN_FLUSH_INTERVAL = 60000;
const uint32_t MIN_DIRTY_COUNT = 50;

static std::atomic<bool> s_blTrilat{false};
static std::atomic<uint16_t> s_blTrilatSecs{60};
static std::mutex s_blTriMutex;
static std::deque<uint64_t> s_blTriQueue;
static constexpr size_t BL_TRI_QUEUE_MAX = 16;
static std::atomic<bool> s_blTriYield{false};
static std::atomic<bool> s_blResumeNext{false};
static bool s_blResumePending = false;
static bool s_blResumeForever = false;
static int s_blResumeSecs = 0;

const uint32_t MESH_SLOT_CYCLE_MS = 15000;
const uint32_t MESH_NUM_SLOTS = 5;
const uint32_t MESH_SLOT_DURATION_MS = MESH_SLOT_CYCLE_MS / MESH_NUM_SLOTS;
static uint32_t meshCycleStartTime = 0;

static uint8_t getNodeSlot() {
    String nodeId = getNodeId();
    uint32_t hash = 0;
    for (size_t i = 0; i < nodeId.length(); i++) {
        hash = hash * 31 + nodeId.charAt(i);
    }
    return hash % MESH_NUM_SLOTS;
}

static bool isMyMeshSlot() {
    if (meshCycleStartTime == 0) {
        meshCycleStartTime = millis();
    }
    uint32_t elapsed = millis() - meshCycleStartTime;
    uint32_t positionInCycle = elapsed % MESH_SLOT_CYCLE_MS;
    uint8_t currentSlot = positionInCycle / MESH_SLOT_DURATION_MS;
    return currentSlot == getNodeSlot();
}


// ============ Baseline Detection Implementation ============

// Baseline Scanner 
int8_t getBaselineRssiThreshold() {
    return baselineRssiThreshold;
}

void setBaselineRssiThreshold(int8_t threshold) {
    if (threshold >= -100 && threshold <= -30) {
        baselineRssiThreshold = threshold;
        prefs.putInt("blRssi", threshold);
        Serial.printf("[BASELINE] RSSI threshold set to %d dBm\n", threshold);
    }
}

void resetBaselineDetection() {
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        baselineCache.clear();
        baselineTags.clear();
        baselineMarkerMs = 0;
        anomalyLog.clear();
        lruList.clear();
        lruMap.clear();
        anomalyCount = 0;
        baselineDeviceCount = 0;
        baselineRunKeys.clear();
        baselineRunWifi = 0;
        baselineRunBle = 0;
        baselineEstablished = false;
        totalDevicesOnSD = 0;

        baselineStats.wifiDevices = 0;
        baselineStats.bleDevices = 0;
        baselineStats.totalDevices = 0;
        baselineStats.wifiHits = 0;
        baselineStats.bleHits = 0;
    }

    // Clear SD storage
      if (SafeSD::isAvailable()) {
        if (SafeSD::exists("/baseline_data.bin")) {
            SafeSD::remove("/baseline_data.bin");
            Serial.println("[BASELINE] Removed SD data file");
        }
        if (SafeSD::exists("/baseline_stats.json")) {
            SafeSD::remove("/baseline_stats.json");
            Serial.println("[BASELINE] Removed SD stats file");
        }
        SafeSD::remove("/baseline_stats.json.bak");
        SafeSD::remove("/baseline_data.v1");
        SafeSD::remove("/baseline_data.bad");
    }
    
    sdBaselineInitialized = false;
    initializeBaselineSD();
    
    Serial.println("[BASELINE] Reset complete");
}

void updateBaselineDevice(const uint8_t *mac, int8_t rssi, const char *name, bool isBLE, uint8_t channel) {
    // Discard implausible RSSI (NimBLE glitch values like -8 dBm)
    if (rssi > -10) {
        return;
    }
    uint64_t macKey = blKey(mac);
    uint32_t now = millis();

    // Phase 2.2: feed device into local Bloom filter for mesh baseline gossip.
    // ieHash defaults to 0 here; randomization.cpp feeds the proper IE-hash
    // via its own detect_addLocalBaseline call when it has the IE set.
    detect_addLocalBaseline(mac, 0);

    BaselineDevice evictDevice;
    bool haveEvictDevice = false;

    // A device evicted from the RAM cache keeps its record on SD; restore it instead of counting it again.
    BaselineDevice restored;
    bool haveRestored = false;
    {
        bool cached;
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            cached = baselineCache.find(macKey) != baselineCache.end();
        }
        if (!cached && sdAvailable && sdBaselineInitialized) haveRestored = readBaselineDeviceFromSD(mac, restored);
    }

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        bool isNew = false;
        baselineRunKeys.upsert(macKey, millis(), &isNew);
        if (isNew) {
            baselineDeviceCount++;
            if (isBLE) baselineRunBle++;
            else baselineRunWifi++;
        }
        if (baselineCache.find(macKey) == baselineCache.end()) {
            uint32_t effectiveLimit = (sdAvailable && sdBaselineInitialized) ?
                                        baselineRamCacheSize : 1500;

            if (baselineCache.size() >= effectiveLimit) {
                if (sdAvailable && sdBaselineInitialized) {
                    if (!lruList.empty()) {
                        const auto& oldest = lruList.front();
                        uint64_t evictKey = oldest.key;

                        const auto& oldestDevice = baselineCache[evictKey];
                        if (oldestDevice.dirtyFlag) {
                            evictDevice = oldestDevice;
                            haveEvictDevice = true;
                        }

                        baselineCache.erase(evictKey);
                        baselineTags.erase(evictKey);
                        lruMap.erase(evictKey);
                        lruList.pop_front();
                    }
                } else {
                    if (baselineCache.size() % 100 == 0) {
                        Serial.printf("[BASELINE] No SD - RAM limit reached: %d devices (heap: %u)\n",
                                    baselineCache.size(), ESP.getFreeHeap());
                    }
                    g_sdRecordsNotSaved++;
                    return;
                }
            }

            BaselineDevice dev;
            if (haveRestored) {
                dev = restored;
                dev.avgRssi = (int64_t(dev.avgRssi) * int64_t(dev.hitCount) + rssi) / int64_t(dev.hitCount + 1);
                if (rssi < dev.minRssi) dev.minRssi = rssi;
                if (rssi > dev.maxRssi) dev.maxRssi = rssi;
                dev.lastSeen = now;
                if (dev.hitCount < UINT32_MAX) dev.hitCount++;
                dev.dirtyFlag = true;
            } else {
                memcpy(dev.mac, mac, 6);
                dev.avgRssi = rssi;
                dev.minRssi = rssi;
                dev.maxRssi = rssi;
                dev.firstSeen = now;
                dev.lastSeen = now;
                strncpy(dev.name, name, sizeof(dev.name) - 1);
                dev.name[sizeof(dev.name) - 1] = '\0';
                dev.isBLE = isBLE;
                dev.channel = channel;
                dev.hitCount = 1;
                dev.checksum = 0;
                dev.dirtyFlag = true;
            }

            baselineCache[macKey] = dev;

            LRUNode node;
            node.key = macKey;
            node.lastSeen = now;
            lruList.push_back(node);
            lruMap[macKey] = --lruList.end();

            baselineResultsDirty = true;
        } else {
            BaselineDevice &dev = baselineCache[macKey];
            bool durableChange = false;
            dev.avgRssi = (int64_t(dev.avgRssi) * int64_t(dev.hitCount) + rssi) / int64_t(dev.hitCount + 1);
            if (rssi < dev.minRssi) { dev.minRssi = rssi; durableChange = true; }
            if (rssi > dev.maxRssi) { dev.maxRssi = rssi; durableChange = true; }
            dev.lastSeen = now;
            if (dev.hitCount < UINT32_MAX) dev.hitCount++;
            baselineResultsDirty = true;

            auto lruIt = lruMap.find(macKey);
            if (lruIt != lruMap.end()) {
                lruList.erase(lruIt->second);
                LRUNode node;
                node.key = macKey;
                node.lastSeen = now;
                lruList.push_back(node);
                lruMap[macKey] = --lruList.end();
            }

            if (strlen(name) > 0 && strcmp(name, "Unknown") != 0 && strcmp(name, "WiFi") != 0) {
                if (strncmp(dev.name, name, sizeof(dev.name) - 1) != 0) {
                    strncpy(dev.name, name, sizeof(dev.name) - 1);
                    dev.name[sizeof(dev.name) - 1] = '\0';
                    durableChange = true;
                }
            }

            if (durableChange) dev.dirtyFlag = true;
        }
    }

    if (haveEvictDevice) {
        if (writeBaselineDeviceToSD(evictDevice)) {
            g_sdRecordsMoved++;
        } else {
            blRequeueUnsaved(evictDevice);
            static uint32_t evictSaveFailed = 0;
            static uint32_t lastEvictFailLog = 0;
            evictSaveFailed++;
            if (now - lastEvictFailLog >= 30000) {
                lastEvictFailLog = now;
                Serial.printf("[BASELINE_SD] %u device writes failed; kept in memory for the next save\n",
                              (unsigned)evictSaveFailed);
            }
        }
    }

    if (sdAvailable && sdBaselineInitialized && millis() - lastSDFlush >= BASELINE_SD_FLUSH_INTERVAL) {
        flushBaselineCacheToSD();
        lastSDFlush = millis();
    }
}

static void appendCacheDeviceLines(String& out) {
    out.reserve(out.length() + baselineCache.size() * 90);
    for (const auto &entry : baselineCache) {
        const BaselineDevice &dev = entry.second;
        out += String(dev.isBLE ? "BLE  " : "WiFi ") + macFmt6(dev.mac);
        out += " Avg:" + String(dev.avgRssi) + "dBm";
        out += " Min:" + String(dev.minRssi) + "dBm";
        out += " Max:" + String(dev.maxRssi) + "dBm";
        out += " Hits:" + String(dev.hitCount);
        if (!dev.isBLE && dev.channel > 0) {
            out += " CH:" + String(dev.channel);
        }
        if (strlen(dev.name) > 0 && strcmp(dev.name, "Unknown") != 0 && strcmp(dev.name, "WiFi") != 0) {
            out += " \"" + String(dev.name) + "\"";
        }
        {
            auto tIt = baselineTags.find(entry.first);
            if (tIt != baselineTags.end()) appendTagTokens(out, tIt->second.cls);
        }
        { const char *dv = lookupOuiVendor(dev.mac); if (dv) out += " V=" + String(dv); }
        out += "\n";
    }
}

String getBaselineResults() {
    String results;
    std::lock_guard<std::mutex> lock(baselineMutex);

    if (baselineEstablished) {
        results.reserve(256 + baselineCache.size() * 90 + anomalyLog.size() * 80);
        results += "Baseline Detection Results\n";
        results += "Total devices in baseline: " + String(baselineDeviceCount) + "\n";
        results += "WiFi devices: " + String(baselineStats.wifiDevices) + "\n";
        results += "BLE devices: " + String(baselineStats.bleDevices) + "\n";
        results += "RSSI threshold: " + String(baselineRssiThreshold) + " dBm\n\n";

        results += "=== BASELINE DEVICES (Cached in RAM) ===\n";
        appendCacheDeviceLines(results);

        results += "\n=== ANOMALIES DETECTED ===\n";
        results += "Total anomalies: " + String(anomalyCount) + "\n\n";

        for (const auto &anomaly : anomalyLog) {
            results += String(anomaly.isBLE ? "BLE  " : "WiFi ") + macFmt6(anomaly.mac);
            results += " RSSI:" + String(anomaly.rssi) + "dBm";
            if (!anomaly.isBLE && anomaly.channel > 0) {
                results += " CH:" + String(anomaly.channel);
            }
            if (strlen(anomaly.name) > 0 && strcmp(anomaly.name, "Unknown") != 0) {
                results += " \"" + String(anomaly.name) + "\"";
            }
            results += " - " + anomaly.reason;
            appendTagTokens(results, anomaly.cls);
            { const char *av = lookupOuiVendor(anomaly.mac); if (av) results += " V=" + String(av); }
            results += "\n";
        }
    } else {
        results.reserve(128 + baselineCache.size() * 90);
        results += "Baseline not yet established\n";
        results += "Devices detected so far: " + String(baselineDeviceCount) + "\n";
        if (baselineStartTime > 0) {
            uint32_t elapsed = (millis() - baselineStartTime) / 1000;
            uint32_t total = baselineDuration / 1000;
            results += "Elapsed: " + String(elapsed) + "s / " + String(total) + "s\n";
        }

        results += "\n=== BASELINE DEVICES (Cached in RAM) ===\n";
        appendCacheDeviceLines(results);
    }

    if (baselineMarkerMs != 0) {
        uint32_t onlyA = 0, onlyB = 0, both = 0;
        String lines;
        for (const auto &e : baselineTags) {
            const BaselineTag &t = e.second;
            auto dIt = baselineCache.find(e.first);
            if (dIt == baselineCache.end()) continue;
            const BaselineDevice &dev = dIt->second;
            const char *kind = nullptr;
            int delta = 0;
            if (t.slices == SLICE_A) { onlyA++; kind = "SLICE-GONE"; }
            else if (t.slices == SLICE_B) { onlyB++; kind = "SLICE-NEW"; }
            else if (t.slices == (SLICE_A | SLICE_B)) {
                both++;
                delta = (int)t.rssiB - (int)t.rssiA;
                if (abs(delta) >= significantRssiChange) kind = "SLICE-MOVED";
            }
            if (!kind) continue;
            lines += String(kind) + " " + String(dev.isBLE ? "BLE " : "WiFi") + " " + macFmt6(dev.mac);
            if (t.slices & SLICE_A) lines += " A:" + String(t.rssiA) + "dBm";
            if (t.slices & SLICE_B) lines += " B:" + String(t.rssiB) + "dBm";
            if (kind[6] == 'M') lines += " Delta:" + String(delta > 0 ? "+" : "") + String(delta);
            if (strlen(dev.name) > 0 && strcmp(dev.name, "Unknown") != 0 && strcmp(dev.name, "WiFi") != 0) {
                lines += " \"" + String(dev.name) + "\"";
            }
            appendTagTokens(lines, t.cls);
            { const char *sv = lookupOuiVendor(dev.mac); if (sv) lines += " V=" + String(sv); }
            lines += "\n";
        }
        results += "\n=== SLICE A/B ===\n";
        results += "Marker: " + String((baselineMarkerMs - baselineStartTime) / 1000) + "s after start (RAM-cached devices)\n";
        results += "Only before: " + String(onlyA) + "\n";
        results += "Only after: " + String(onlyB) + "\n";
        results += "Both: " + String(both) + "\n";
        results += lines;
    }

    return results;
}

void updateBaselineStats() {
    std::lock_guard<std::mutex> lock(baselineMutex);
    baselineStats.wifiDevices = baselineRunWifi;
    baselineStats.bleDevices = baselineRunBle;
    baselineStats.totalDevices = baselineDeviceCount;
    baselineStats.wifiHits = framesSeen;
    baselineStats.bleHits = bleFramesSeen;
}

#if AH_WEB_UI
uint32_t baselineSavedCount() {
    std::lock_guard<std::mutex> lock(baselineMutex);
    return (sdAvailable && sdBaselineInitialized) ? totalDevicesOnSD : (uint32_t)baselineCache.size();
}
#endif

uint32_t calculateOptimalCacheSize() {
    uint32_t freeHeap = ESP.getFreeHeap();
    if (freeHeap < 30000) return 100;
    if (freeHeap < 50000) return 200;
    if (freeHeap < 100000) return 300;
    return 400;
}

static bool baselineDetectPhase = false;

static void baselineConsumeHit(const Hit &h) {
    if (isAllowlisted(h.mac)) return;
    if (baselineDetectPhase && baselineEstablished) {
        checkForAnomalies(h.mac, h.rssi, h.name, h.isBLE, h.ch, h.cls);
    }
    updateBaselineDevice(h.mac, h.rssi, h.name, h.isBLE, h.ch);
    baselineTagDevice(h);
}

static void baselinePushHit(const Hit &h) {
    if (safeMacQueueSend(&h, 0)) return;
    Hit q;
    while (safeMacQueueReceive(&q, 0)) baselineConsumeHit(q);
    baselineConsumeHit(h);
}

static void baselineHarvestWifiPassive() {
    if (!apInfoQueue) return;
    ApInfoEvent ae;
    UBaseType_t drained = 0;
    const UBaseType_t waiting = uxQueueMessagesWaiting(apInfoQueue);
    while (drained < waiting && xQueueReceive(apInfoQueue, &ae, 0) == pdTRUE) {
        drained++;
        String ssid = printableName(ae.ssid);
        if (ssid.length() == 0) ssid = "[Hidden]";

        Hit wh;
        memcpy(wh.mac, ae.bssid, 6);
        wh.rssi = ae.rssi;
        wh.ch = ae.channel;
        strncpy(wh.name, ssid.c_str(), sizeof(wh.name) - 1);
        wh.name[sizeof(wh.name) - 1] = '\0';
        wh.isBLE = false;

        baselinePushHit(wh);
        framesSeen.fetch_add(1, std::memory_order_relaxed);
    }
}

static void baselineHarvestWifiAsync(uint32_t &lastWiFiScan) {
    int wifiScan = WiFi.scanComplete();
    if (wifiScan == WIFI_SCAN_FAILED) {
        if (millis() - lastWiFiScan >= WIFI_SCAN_INTERVAL) {
            lastWiFiScan = millis();
            WiFi.scanNetworks(true, false, false, rfConfig.wifiChannelTime, nextActiveScanChannel());
        }
        return;
    }
    if (wifiScan < 0) return;
    for (int i = 0; i < wifiScan && !stopRequested; i++) {
        uint8_t bssidBytes[6];
        WiFi.BSSID(i, bssidBytes);
        if (!(bssidBytes[0] | bssidBytes[1] | bssidBytes[2] |
              bssidBytes[3] | bssidBytes[4] | bssidBytes[5])) continue;
        String ssid = printableName(WiFi.SSID(i).c_str());
        int32_t rssi = WiFi.RSSI(i);
        uint8_t channel = WiFi.channel(i);

        if (ssid.length() == 0) ssid = "[Hidden]";

        Hit wh;
        memcpy(wh.mac, bssidBytes, 6);
        wh.rssi = rssi;
        wh.ch = channel;
        strncpy(wh.name, ssid.c_str(), sizeof(wh.name) - 1);
        wh.name[sizeof(wh.name) - 1] = '\0';
        wh.isBLE = false;

        baselinePushHit(wh);
        framesSeen.fetch_add(1, std::memory_order_relaxed);
    }
    WiFi.scanDelete();
}

static uint32_t baselineSendDeviceRows() {
    size_t runDevices;
    uint32_t missing;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        runDevices = baselineRunKeys.size();
        missing = baselineRunKeys.evicted();
    }
    const String node = getNodeId();
    const size_t cap = g_meshcoreTransport ? (size_t)meshcoreTextCap() : (size_t)MAX_MESH_SIZE;
    String batch;
    uint32_t batchRows = 0, sent = 0, dropped = 0, frames = 0, oversize = 0;
    auto flush = [&]() {
        if (!batchRows) return;
        const uint32_t t0 = millis();
        bool ok;
        while (!(ok = meshEnqueue(batch)) && !stopRequested && millis() - t0 < 30000) vTaskDelay(pdMS_TO_TICKS(500));
        if (ok) {
            sent += batchRows;
            frames++;
        } else {
            dropped += batchRows;
        }
        batch = "";
        batchRows = 0;
    };
    for (size_t i = 0; i < runDevices; i++) {
        if (stopRequested) break;
        BaselineDevice d;
        bool have = false;
        uint64_t key;
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            if (i >= baselineRunKeys.size()) break;
            key = baselineRunKeys.at(i).key;
            auto it = baselineCache.find(key);
            if (it != baselineCache.end()) {
                d = it->second;
                have = true;
            }
        }
        if (!have && sdAvailable && sdBaselineInitialized) {
            uint8_t m[6];
            blUnkey(key, m);
            have = readBaselineDeviceFromSD(m, d);
        }
        if (!have) {
            missing++;
            continue;
        }
        char nameBuf[sizeof(d.name) + 1];
        memcpy(nameBuf, d.name, sizeof(d.name));
        nameBuf[sizeof(d.name)] = '\0';
        const String name(nameBuf);
        const bool named = name.length() > 0 && name != (d.isBLE ? "Unknown" : "[Hidden]");
        const String mac = macFmt6(d.mac);
        String row = "DEVICE:" + mac + (d.isBLE ? " B " : " W ") + String((int)d.avgRssi);
        if (!d.isBLE && d.channel > 0) row += " C" + String((int)d.channel);
        if (named) row += " N:" + meshRowName(name);
        const String first = node + ": " + row;
        if (first.length() > cap) {
            oversize++;
            continue;
        }
        String compact = mac;
        compact.replace(":", "");
        compact += row.substring(7 + mac.length());
        if (batchRows && batch.length() + 1 + compact.length() > cap) flush();
        if (batchRows) {
            batch += "\n" + compact;
        } else {
            batch = first;
        }
        batchRows++;
    }
    flush();
    Serial.printf("[BASELINE] Device rows enqueued: %u in %u frames (run devices %u)\n",
                  (unsigned)sent, (unsigned)frames, (unsigned)runDevices);
    if (dropped || missing || oversize) {
        Serial.printf("[BASELINE] Device rows not enqueued: %u (queue %u, not found %u, too long %u)\n",
                      (unsigned)(dropped + missing + oversize), (unsigned)dropped, (unsigned)missing, (unsigned)oversize);
    }
    return sent;
}

void baselineDetectionTask(void *pv) {
    sentinel_kill();
    int duration = static_cast<int>(reinterpret_cast<intptr_t>(static_cast<int*>(pv)));
    bool forever = (duration <= 0);
    scanSetCountdown(duration, forever);
    const bool resume = s_blResumeNext.exchange(false) && baselineEstablished;

    if (!sdBaselineInitialized) {
        if (initializeBaselineSD()) {
            loadBaselineFromSD();
            if (baselineDeviceCount > 0) {
                Serial.printf("[BASELINE] Resuming with %d devices from SD\n", baselineDeviceCount);
                baselineEstablished = true;
            }
        }
    }
    
    Serial.printf("[BASELINE] Starting detection - Threshold: %d dBm\n", baselineRssiThreshold);
    Serial.printf("[BASELINE] RAM cache: %u devices, %u devices on SD\n", baselineRamCacheSize, (unsigned)totalDevicesOnSD);
    if (resume) {
        Serial.printf("[BASELINE] Resuming monitoring with the learned baseline (%d devices)\n", baselineDeviceCount);
    } else {
        Serial.printf("[BASELINE] Phase 1: Establishing baseline for %d seconds\n", baselineDuration / 1000);
    }

    baselineDetectionEnabled = true;
    // Always re-enter Phase 1 on a new run — keep the cache but clear transient state
    if (!resume) {
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            baselineEstablished = false;
            anomalyLog.clear();
            anomalyCount = 0;
            baselineRunKeys.clear();
            baselineDeviceCount = 0;
            baselineRunWifi = 0;
            baselineRunBle = 0;
            baselineMarkerMs = 0;
            for (auto &e : baselineTags) e.second.slices = 0;
        }
        deviceHistory.clear();
        baselineStartTime = millis();
    }
    currentScanMode = SCAN_BOTH;

    if (!safeMacQueueCreate(AH_SCAN_MAC_QUEUE_LEN)) {
        Serial.println("[BASELINE] FATAL: macQueue creation failed");
        scanning = false;
        workerTaskHandle = nullptr;
        scanSetCountdown(0, false);
        vTaskDelete(NULL);
        return;
    }

    PsramTable<uint8_t> transmittedAnomalies;
    if (resume) {
        std::lock_guard<std::mutex> lock(baselineMutex);
        bool isNew;
        for (const auto &a : anomalyLog) transmittedAnomalies.upsert(blKey(a.mac), millis(), &isNew);
    }

    framesSeen = 0;
    bleFramesSeen = 0;
    scanning = true;
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Baseline not yet established\nStarting...\n";
    }

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        if (!resume) {
            baselineStats = BaselineStats();
            baselineStats.phase1Complete = false;
            baselineStats.totalDuration = baselineDuration;
        }
        baselineStats.isScanning = true;
    }

    if (apInfoQueue == nullptr) {
        apInfoQueue = xQueueCreateWithCaps(AP_INFO_QUEUE_LEN, sizeof(ApInfoEvent), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    if (apInfoQueue) xQueueReset(apInfoQueue);
    g_apQueueDrops = 0;
    apCaptureEnabled = true;
    ScanMode savedBaselineMode = currentScanMode;
    currentScanMode = SCAN_WIFI;
    const bool radioOk = radioStartSTA();
    currentScanMode = savedBaselineMode;
    if (!radioOk) {
        Serial.println("[BASELINE] Abort: WiFi radio start failed");
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            baselineStats.isScanning = false;
        }
        scanning = false;
        updateBaselineStats();
        apCaptureEnabled = false;
        radioStopSTA();
        safeMacQueueDelete();
        sdLookupCache.clear();
        sdLookupLRU.clear();
        transmittedAnomalies.clear();
        baselineDetectionEnabled = false;
        {
            std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
            antihunter::lastResults = "Baseline detection failed - WiFi radio start error\n";
        }
        sendToSerial1(getNodeId() + ": BASELINE_ACK:FAILED", true);
        scanSetCountdown(0, false);
        workerTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }
    vTaskDelay(pdMS_TO_TICKS(200));

    if (!pBLEScan) initBLEOnce();
    
    if (pBLEScan && !pBLEScan->isScanning()) {
        pBLEScan->setActiveScan(true);
        // 30% BLE duty (was ~99%) leaves the shared radio airtime for the AP
        pBLEScan->setInterval(160);
        pBLEScan->setWindow(48);
        pBLEScan->setDuplicateFilter(false);
        pBLEScan->setMaxResults(BLE_SCAN_RESULTS_UNLIMITED);
        pBLEScan->start(0, false);
    }

    uint32_t phaseStart = millis();
    uint32_t nextStatus = millis() + 5000;
    uint32_t nextStatsUpdate = millis() + 1000;
    uint32_t nextResultsUpdate = millis() + BASELINE_RESULTS_MS;
    uint32_t nextCacheSizeCheck = millis() + 30000;
    uint32_t lastCleanup = millis();
    uint32_t lastWiFiScan = 0;
    uint32_t lastBLEScan = 0;
    uint32_t lastMeshUpdate = 0;
    const uint32_t MESH_DEVICE_UPDATE_INTERVAL = 5000;
    
    Hit h;
    
    baselineDetectPhase = false;
    if (!resume) {
        Serial.printf("[BASELINE] Phase 1 starting at %u ms, will run until %u ms\n",
                      phaseStart, phaseStart + baselineDuration);
    }

    // Write initial results immediately so web UI shows scan is active
    {
        String initialResults = getBaselineResults();
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = initialResults.c_str();
    }

    const uint32_t learnMs = resume ? 0 : baselineDuration;
    while (millis() - phaseStart < learnMs && !stopRequested) {
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            baselineStats.elapsedTime = millis() - phaseStart;
        }

        if ((int32_t)(millis() - nextStatsUpdate) >= 0) {
            updateBaselineStats();
            nextStatsUpdate += 1000;
        }

        if ((int32_t)(millis() - nextResultsUpdate) >= 0) {
            nextResultsUpdate += BASELINE_RESULTS_MS;
            // Always update during Phase 1 — UI needs to show establishment progress
            String phase1Results = getBaselineResults();
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = phase1Results.c_str();
            }
            baselineResultsDirty = false;
        }

        if ((int32_t)(millis() - nextStatus) >= 0) {
            Serial.printf("[BASELINE] Establishing... Devices:%d WiFi:%u BLE:%u Heap:%u\n",
                        baselineDeviceCount, framesSeen.load(), bleFramesSeen.load(), ESP.getFreeHeap());
            nextStatus += 5000;
        }

        if ((int32_t)(millis() - nextCacheSizeCheck) >= 0) {
            uint32_t newLimit = calculateOptimalCacheSize();
            std::vector<BaselineDevice> evictedDirty;
            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                if (newLimit < baselineRamCacheSize && baselineCache.size() > newLimit) {
                    while (baselineCache.size() > newLimit && !lruList.empty()) {
                        const auto& oldest = lruList.front();
                        uint64_t oldestKey = oldest.key;
                        const auto& oldestDevice = baselineCache[oldestKey];
                        if (oldestDevice.dirtyFlag) {
                            evictedDirty.push_back(oldestDevice);
                        }
                        baselineCache.erase(oldestKey);
                        baselineTags.erase(oldestKey);
                        lruMap.erase(oldestKey);
                        lruList.pop_front();
                    }
                }
                baselineRamCacheSize = newLimit;
            }
            uint32_t notSaved = 0;
            for (size_t ei = 0; ei < evictedDirty.size(); ei++) {
                if (writeBaselineDeviceToSD(evictedDirty[ei])) g_sdRecordsMoved++;
                else { notSaved++; blRequeueUnsaved(evictedDirty[ei]); }
                if ((ei & 15) == 15) {
                    vTaskDelay(pdMS_TO_TICKS(0));
                }
            }
            if (notSaved)
                Serial.printf("[BASELINE_SD] %u device writes failed; kept in memory for the next save\n",
                              (unsigned)notSaved);
            nextCacheSizeCheck += 30000;
        }

        if (stopRequested) {
            break;
        }

        baselineHarvestWifiPassive();
#if AH_WEB_UI
        if (apScanSuppressUntilMs == 0 || (int32_t)(millis() - apScanSuppressUntilMs) >= 0)
#endif
            baselineHarvestWifiAsync(lastWiFiScan);

        if (stopRequested) {
            break;
        }

        if (pBLEScan && (millis() - lastBLEScan >= rfConfig.bleScanInterval)) {
            lastBLEScan = millis();
            
            if (!pBLEScan->isScanning()) {
                pBLEScan->start(0, false);
                vTaskDelay(pdMS_TO_TICKS(100));
            }

            if (stopRequested) {
                break;
            }
            
            bool bleStopped = pBLEScan->stop();
            NimBLEScanResults scanResults = bleStopped ? pBLEScan->getResults() : NimBLEScanResults();
            
            for (int i = 0; i < scanResults.getCount() && !stopRequested; i++) {
                const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                String macStr = device->getAddress().toString().c_str();
                String name = device->haveName() ? printableName(device->getName().c_str()) : "";
                int8_t rssi = device->getRSSI();
                if (rssi > -10) continue;

                uint8_t mac[6];
                if (parseMac6(macStr, mac)) {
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

                    baselinePushHit(bh);
                    bleFramesSeen.fetch_add(1, std::memory_order_relaxed);
                }  else {
                    Serial.printf("[BASELINE] Failed to parse BLE MAC: %s\n", macStr.c_str());
                }
            }
            if (bleStopped) {
                pBLEScan->clearResults();
                pBLEScan->start(0, false);
            }
        }
        
        while (safeMacQueueReceive(&h, 0) && !stopRequested) {
            if (isAllowlisted(h.mac)) {
                continue;
            }
            updateBaselineDevice(h.mac, h.rssi, h.name, h.isBLE, h.ch);
            baselineTagDevice(h);
        }

        if (millis() - lastCleanup >= BASELINE_CLEANUP_INTERVAL) {
            cleanupBaselineMemory();
            lastCleanup = millis();

            uint32_t dirtyCount;
            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                dirtyCount = std::count_if(baselineCache.begin(), baselineCache.end(),
                    [](const std::pair<const uint64_t, BaselineDevice>& entry) { return entry.second.dirtyFlag; });
            }

            if ((millis() - lastSDFlush > MIN_FLUSH_INTERVAL && dirtyCount > 0) || dirtyCount >= MIN_DIRTY_COUNT) {
                flushBaselineCacheToSD();
                lastSDFlush = millis();
            }
        }

        vTaskDelay(pdMS_TO_TICKS(50));
    }

    if (stopRequested) {
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            baselineStats.isScanning = false;
        }
        scanning = false;
        updateBaselineStats();

        apCaptureEnabled = false;
        radioStopSTA();
        vTaskDelay(pdMS_TO_TICKS(200));

        safeMacQueueDelete();

        sdLookupCache.clear();
        sdLookupLRU.clear();
        {
            std::lock_guard<std::mutex> lk(s_blTriMutex);
            s_blTriQueue.clear();
        }

        baselineDetectionEnabled = false;
        workerTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        baselineEstablished = true;
        baselineStats.phase1Complete = true;
    }
    updateBaselineStats();
    
    Serial.printf("[BASELINE] Baseline established with %d devices\n", baselineDeviceCount);
    Serial.printf("[BASELINE] Phase 2: Monitoring for anomalies (threshold: %d dBm)\n", baselineRssiThreshold);

    phaseStart = millis();
    nextStatus = millis() + 5000;
    nextStatsUpdate = millis() + 1000;
    nextResultsUpdate = millis() + BASELINE_RESULTS_MS;
    lastCleanup = millis();
    lastWiFiScan = 0;
    lastBLEScan = 0;
    lastMeshUpdate = 0;

    baselineDetectPhase = true;
    Serial.printf("[BASELINE] Phase 2 starting at %u ms, target duration: %u ms\n",
                phaseStart, (forever ? UINT32_MAX : (uint32_t)duration * 1000));

    while ((forever && !stopRequested) ||
        (!forever && (int)(millis() - phaseStart) < duration * 1000 && !stopRequested)) {

        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            baselineStats.elapsedTime = (millis() - phaseStart);
        }

        if ((int32_t)(millis() - nextStatsUpdate) >= 0) {
            updateBaselineStats();
            nextStatsUpdate += 1000;
        }

        if ((int32_t)(millis() - nextStatus) >= 0) {
            Serial.printf("[BASELINE] Monitoring... Baseline:%d Anomalies:%d Heap:%u\n",
                        baselineDeviceCount, anomalyCount, ESP.getFreeHeap());
            nextStatus += 5000;
        }

        if (stopRequested) {
            break;
        }

        baselineHarvestWifiPassive();
#if AH_WEB_UI
        if (apScanSuppressUntilMs == 0 || (int32_t)(millis() - apScanSuppressUntilMs) >= 0)
#endif
            baselineHarvestWifiAsync(lastWiFiScan);

        if (stopRequested) {
            break;
        }

        if (pBLEScan && (millis() - lastBLEScan >= rfConfig.bleScanInterval)) {
            lastBLEScan = millis();

            if (!pBLEScan->isScanning()) {
                pBLEScan->start(0, false);
                vTaskDelay(pdMS_TO_TICKS(100));
            }

            if (stopRequested) {
                break;
            }

            bool bleStopped = pBLEScan->stop();
            NimBLEScanResults scanResults = bleStopped ? pBLEScan->getResults() : NimBLEScanResults();

            for (int i = 0; i < scanResults.getCount() && !stopRequested; i++) {
                const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                String macStr = device->getAddress().toString().c_str();
                String name = device->haveName() ? printableName(device->getName().c_str()) : "";
                int8_t rssi = device->getRSSI();
                if (rssi > -10) continue;

                uint8_t mac[6];
                if (parseMac6(macStr, mac)) {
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

                    baselinePushHit(bh);
                    bleFramesSeen.fetch_add(1, std::memory_order_relaxed);
                } else {
                    Serial.printf("[BASELINE] Failed to parse BLE MAC: %s\n", macStr.c_str());
                }
            }
            if (bleStopped) {
                pBLEScan->clearResults();
                pBLEScan->start(0, false);
            }
        }

        while (safeMacQueueReceive(&h, 0) && !stopRequested) {
            if (isAllowlisted(h.mac)) {
                continue;
            }

            if (baselineEstablished) {
                checkForAnomalies(h.mac, h.rssi, h.name, h.isBLE, h.ch, h.cls);
            }

            updateBaselineDevice(h.mac, h.rssi, h.name, h.isBLE, h.ch);
            baselineTagDevice(h);
        }

        if ((int32_t)(millis() - nextResultsUpdate) >= 0) {
            nextResultsUpdate = millis() + BASELINE_RESULTS_MS;
            if (baselineResultsDirty) {
                String resultStr = getBaselineResults();
                {
                    std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                    antihunter::lastResults = resultStr.c_str();
                }
                baselineResultsDirty = false;
            }
        }

        if (millis() - lastMeshUpdate >= MESH_DEVICE_UPDATE_INTERVAL) {
            lastMeshUpdate = millis();

            // Mesh TX during monitoring carries anomalies only (not the full baseline)
            std::vector<AnomalyHit> anomalySnapshot;
            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                anomalySnapshot = anomalyLog;
            }

            for (const auto& anomaly : anomalySnapshot) {
                String macStr = macFmt6(anomaly.mac);

                if (!transmittedAnomalies.find(blKey(anomaly.mac))) {
                    String anomalyMsg = getNodeId() + ": ANOMALY: " + String(anomaly.isBLE ? "BLE " : "WiFi ") + macStr;
                    anomalyMsg += " RSSI:" + String(anomaly.rssi);
                    anomalyMsg += " " + anomaly.reason;

                    if (strlen(anomaly.name) > 0 && strcmp(anomaly.name, "Unknown") != 0) {
                        anomalyMsg += " N:" + String(anomaly.name).substring(0, 20);
                    }
                    if (anomaly.cls[0] && anomalyMsg.length() + 3 + strlen(anomaly.cls) <= MAX_MESH_SIZE) {
                        anomalyMsg += " C=" + String(anomaly.cls);
                    }

                    if (anomalyMsg.length() <= MAX_MESH_SIZE) {
                        if (meshEnqueue(anomalyMsg)) {
                            bool isNew;
                            transmittedAnomalies.upsert(blKey(anomaly.mac), millis(), &isNew);
                        }
                    }
                }
            }
        }

        if (millis() - lastCleanup >= BASELINE_CLEANUP_INTERVAL) {
            cleanupBaselineMemory();
            lastCleanup = millis();

            uint32_t dirtyCount;
            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                dirtyCount = std::count_if(baselineCache.begin(), baselineCache.end(),
                    [](const std::pair<const uint64_t, BaselineDevice>& entry) { return entry.second.dirtyFlag; });
            }

            if ((millis() - lastSDFlush > MIN_FLUSH_INTERVAL && dirtyCount > 0) || dirtyCount >= MIN_DIRTY_COUNT) {
                flushBaselineCacheToSD();
                lastSDFlush = millis();
            }
        }

        vTaskDelay(pdMS_TO_TICKS(50));
    }

    Serial.printf("[BASELINE] Phase 2 loop exited: forever=%s, stopRequested=%s, elapsed=%ums, duration=%d\n",
                forever ? "true" : "false", stopRequested.load() ? "true" : "false",
                (millis() - phaseStart), duration);

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        baselineStats.isScanning = false;
    }
    updateBaselineStats();

    {
        String finalResults = getBaselineResults();
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = finalResults.c_str();
    }
    
    uint32_t finalHeap = ESP.getFreeHeap();
    Serial.printf("[BASELINE] Memory status: Baseline=%d devices, Anomalies=%d, Free heap=%u bytes\n",
                 baselineDeviceCount, anomalyCount, finalHeap);
    
    apCaptureEnabled = false;
    radioStopSTA();
    vTaskDelay(pdMS_TO_TICKS(200));

    if (sdBaselineInitialized) {
        flushBaselineCacheToSD();
        Serial.printf("[BASELINE] Final flush: %d total devices\n", baselineDeviceCount);
    }

    bool pausedForHunt;
    {
        std::lock_guard<std::mutex> lk(s_blTriMutex);
        pausedForHunt = s_blTriYield.exchange(false);
        const int left = forever ? 0 : duration - (int)((millis() - phaseStart) / 1000);
        if (pausedForHunt && (forever || left > 0)) {
            s_blResumePending = true;
            s_blResumeForever = forever;
            s_blResumeSecs = forever ? 0 : left;
            Serial.printf("[BASELINE] Paused for triangulation; monitoring resumes after it (%s%s)\n",
                          forever ? "forever" : String(left).c_str(), forever ? "" : "s left");
        } else if (!pausedForHunt) {
            s_blTriQueue.clear();
        }
    }
    if (!pausedForHunt) baselineReportWatch();

    if (!stopRequested) {
        uint32_t snapDeviceCount;
        uint32_t snapAnomalyCount;
        uint32_t snapWifiDevices;
        uint32_t snapBleDevices;
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            snapDeviceCount = baselineDeviceCount;
            snapAnomalyCount = anomalyCount;
            snapWifiDevices = baselineStats.wifiDevices;
            snapBleDevices = baselineStats.bleDevices;
        }

        uint32_t finalTransmitted = transmittedAnomalies.inserted();
        uint32_t finalRemaining = snapAnomalyCount > finalTransmitted ? snapAnomalyCount - finalTransmitted : 0;
        const uint32_t devRows = baselineSendDeviceRows();

        String summary = getNodeId() + ": BASELINE_DONE: Devices=" + String(snapDeviceCount) +
                        " Anomalies=" + String(snapAnomalyCount) +
                        " WiFi=" + String(snapWifiDevices) +
                        " BLE=" + String(snapBleDevices) +
                        " TX=" + String(finalTransmitted) +
                        " PEND=" + String(finalRemaining) +
                        " DEV=" + String(devRows);
        meshEnqueueDone(summary);
        Serial.println("[BASELINE] Detection complete summary enqueued");
    }
    if (!pausedForHunt) {
        std::lock_guard<std::mutex> lock(baselineMutex);
        baselineRunKeys.clear();
    }

    safeMacQueueDelete();

    sdLookupCache.clear();
    sdLookupLRU.clear();
    transmittedAnomalies.clear();

    scanning = false;
    baselineDetectionEnabled = false;
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

void cleanupBaselineMemory() {
    uint32_t now = millis();
    
    // Mark disappeared devices
    for (auto& entry : deviceHistory) {
        DeviceHistory &hist = entry.second;
        
        if (hist.wasPresent && (now - hist.lastSeen > deviceAbsenceThreshold)) {
            if (hist.disappearedAt == 0) {
                hist.disappearedAt = now;
                uint8_t dmac[6]; blUnkey(entry.first, dmac);
                String dmacStr = macFmt6(dmac);
                Serial.printf("[BASELINE] Device disappeared: %s (absent %us)\n",
                            dmacStr.c_str(), (now - hist.lastSeen) / 1000);
                sendToSerial1(getNodeId() + ": DEVICE_DISAPPEARED: " + dmacStr +
                              " absent:" + String((now - hist.lastSeen) / 1000) + "s", true);
            }
        }
    }
    
    uint32_t histFreeInt = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    size_t histCap = histFreeInt > 100000 ? 1000 :
                     histFreeInt > 60000  ? 500  :
                     histFreeInt > 35000  ? 250  :
                     histFreeInt > 20000  ? 100  : 50;
    if (deviceHistory.size() > histCap) {
        std::vector<uint64_t> toRemove;
        for (const auto& entry : deviceHistory) {
            if (entry.second.disappearedAt > 0 &&
                (now - entry.second.disappearedAt > reappearanceAlertWindow)) {
                toRemove.push_back(entry.first);
            }
        }
        for (const auto& key : toRemove) {
            deviceHistory.erase(key);
        }
        if (deviceHistory.size() > histCap) {
            std::vector<std::pair<uint32_t, uint64_t>> ages;
            ages.reserve(deviceHistory.size());
            std::transform(deviceHistory.begin(), deviceHistory.end(), std::back_inserter(ages),
                [](const auto& entry) { return std::make_pair(entry.second.lastSeen, entry.first); });
            std::sort(ages.begin(), ages.end());
            size_t toCut = deviceHistory.size() - histCap;
            for (size_t i = 0; i < toCut; ++i) deviceHistory.erase(ages[i].second);
        }
    }

    size_t cacheSizeSnapshot;
    size_t anomalySizeSnapshot;
    std::vector<BaselineDevice> staleDirty;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        if (baselineEstablished) {
            std::vector<uint64_t> toRemove;
            for (const auto& entry : baselineCache) {
                if (now - entry.second.lastSeen > BASELINE_DEVICE_TIMEOUT) {
                    toRemove.push_back(entry.first);
                    if (entry.second.dirtyFlag) staleDirty.push_back(entry.second);
                }
            }

            for (const auto& key : toRemove) {
                auto lruIt = lruMap.find(key);
                if (lruIt != lruMap.end()) {
                    lruList.erase(lruIt->second);
                    lruMap.erase(lruIt);
                }
                baselineCache.erase(key);
                baselineTags.erase(key);
            }

            if (!toRemove.empty()) {
                Serial.printf("[BASELINE] Removed %d stale devices from cache\n", toRemove.size());
            }
        }

        if (anomalyLog.size() > BASELINE_MAX_ANOMALIES) {
            size_t toErase = anomalyLog.size() - BASELINE_MAX_ANOMALIES;
            anomalyLog.erase(anomalyLog.begin(), anomalyLog.begin() + toErase);
        }

        cacheSizeSnapshot = baselineCache.size();
        anomalySizeSnapshot = anomalyLog.size();
    }

    if (sdAvailable && sdBaselineInitialized) {
        for (size_t i = 0; i < staleDirty.size(); i++) {
            if (!writeBaselineDeviceToSD(staleDirty[i])) blRequeueUnsaved(staleDirty[i]);
            if ((i & 15) == 15) vTaskDelay(pdMS_TO_TICKS(0));
        }
    }

    Serial.printf("[BASELINE] Cache: %d devices, History: %d tracked, Anomalies: %d, Heap: %u\n",
                 cacheSizeSnapshot, deviceHistory.size(), anomalySizeSnapshot, ESP.getFreeHeap());
}

// Baseline SD 
uint8_t calculateDeviceChecksum(BaselineDevice& device) {
    device.checksum = 0;
    uint8_t sum = 0;
    const uint8_t* ptr = reinterpret_cast<const uint8_t*>(&device);
    for (size_t i = 0; i < sizeof(BaselineDevice) - 1; i++) {
        sum ^= ptr[i];
    }
    device.checksum = sum;
    return sum;
}

// /baseline_data.bin v2: a 512-byte header sector, then a fixed hash table of 512-byte buckets (8 devices each) with overflow buckets chained at the end; no RAM index, no device limit.
static const char *BL_DATA = "/baseline_data.bin";
static const char *BL_DATA_V1 = "/baseline_data.v1";
static const char *BL_DATA_BAD = "/baseline_data.bad";
static const uint32_t BL_MAGIC = 0xBA5EBA11;
static const uint16_t BL_VERSION = 2;
static const uint32_t BL_SECTOR = 512;
static const uint32_t BL_SLOTS = 8;
static const uint32_t BL_BUCKETS = 8192;
static const uint32_t BL_MAX_HOPS = 1u << 20;

struct BlHeader {
    uint32_t magic;
    uint16_t version;
    uint32_t deviceCount;
    uint32_t buckets;
    uint8_t pad[BL_SECTOR - 14];
} __attribute__((packed));

struct BlBucket {
    uint32_t next;
    BaselineDevice slot[BL_SLOTS];
    uint8_t pad[BL_SECTOR - 4 - BL_SLOTS * sizeof(BaselineDevice)];
} __attribute__((packed));

static_assert(sizeof(BlHeader) == BL_SECTOR, "baseline header must be one sector");
static_assert(sizeof(BlBucket) == BL_SECTOR, "baseline bucket must be one sector");

static BlBucket s_blBucket;
static BlBucket s_blOverflow;

static uint32_t blHome(uint64_t key) {
    key ^= key >> 33;
    key *= 0xff51afd7ed558ccdULL;
    key ^= key >> 33;
    return (uint32_t)(key % BL_BUCKETS);
}

static bool blReadBucket(File &f, uint32_t idx, BlBucket &b) {
    f.seek((size_t)(idx + 1) * BL_SECTOR);
    return SafeSD::read(f, reinterpret_cast<uint8_t *>(&b), BL_SECTOR) == BL_SECTOR;
}

static bool blWriteBucket(File &f, uint32_t idx, const BlBucket &b) {
    f.seek((size_t)(idx + 1) * BL_SECTOR);
    return SafeSD::write(f, reinterpret_cast<const uint8_t *>(&b), BL_SECTOR) == BL_SECTOR;
}

static bool blWriteCount(File &f, uint32_t count) {
    f.seek(offsetof(BlHeader, deviceCount));
    return SafeSD::write(f, reinterpret_cast<const uint8_t *>(&count), sizeof(count)) == sizeof(count);
}

// Caller holds baselineSDMutex. Finds mac in its bucket chain.
static bool blFind(File &f, const uint8_t *mac, BaselineDevice &dev) {
    uint32_t idx = blHome(blKey(mac));
    for (uint32_t hops = 0; hops < BL_MAX_HOPS; hops++) {
        if (!blReadBucket(f, idx, s_blBucket)) return false;
        for (uint32_t s = 0; s < BL_SLOTS; s++) {
            const BaselineDevice &d = s_blBucket.slot[s];
            if (d.hitCount == 0 || memcmp(d.mac, mac, 6) != 0) continue;
            dev = d;
            const uint8_t stored = dev.checksum;
            if (calculateDeviceChecksum(dev) != stored) {
                Serial.println("[BASELINE_SD] Checksum fail");
                return false;
            }
            return true;
        }
        if (!s_blBucket.next) return false;
        idx = s_blBucket.next;
    }
    return false;
}

// Caller holds baselineSDMutex; f is open "r+". Updates the device in place or stores it in the first free slot of its chain, chaining a new bucket when the chain is full.
static bool blUpsert(File &f, const BaselineDevice &device, bool &added) {
    BaselineDevice dev = device;
    calculateDeviceChecksum(dev);
    added = false;
    uint32_t idx = blHome(blKey(dev.mac));
    uint32_t freeIdx = UINT32_MAX, freeSlot = 0, last = idx;
    for (uint32_t hops = 0; hops < BL_MAX_HOPS; hops++) {
        if (!blReadBucket(f, idx, s_blBucket)) return false;
        for (uint32_t s = 0; s < BL_SLOTS; s++) {
            const BaselineDevice &d = s_blBucket.slot[s];
            if (d.hitCount == 0) {
                if (freeIdx == UINT32_MAX) { freeIdx = idx; freeSlot = s; }
                continue;
            }
            if (memcmp(d.mac, dev.mac, 6) != 0) continue;
            s_blBucket.slot[s] = dev;
            return blWriteBucket(f, idx, s_blBucket);
        }
        last = idx;
        if (!s_blBucket.next) break;
        idx = s_blBucket.next;
    }
    if (freeIdx != UINT32_MAX) {
        if (!blReadBucket(f, freeIdx, s_blBucket)) return false;
        s_blBucket.slot[freeSlot] = dev;
        added = blWriteBucket(f, freeIdx, s_blBucket);
        return added;
    }
    const uint32_t newIdx = (uint32_t)(f.size() / BL_SECTOR) - 1;
    memset(&s_blOverflow, 0, sizeof(s_blOverflow));
    s_blOverflow.slot[0] = dev;
    if (!blWriteBucket(f, newIdx, s_blOverflow)) return false;
    if (!blReadBucket(f, last, s_blBucket)) return false;
    s_blBucket.next = newIdx;
    added = blWriteBucket(f, last, s_blBucket);
    return added;
}

static bool blCreateFile() {
    File f = SafeSD::open(BL_DATA, FILE_WRITE);
    if (!f) return false;
    const size_t chunk = 32 * 1024;
    uint8_t *zero = static_cast<uint8_t *>(heap_caps_calloc(chunk, 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!zero) { f.close(); SafeSD::remove(BL_DATA); return false; }
    BlHeader h = {};
    h.magic = BL_MAGIC;
    h.version = BL_VERSION;
    h.buckets = BL_BUCKETS;
    bool ok = SafeSD::write(f, reinterpret_cast<const uint8_t *>(&h), sizeof(h)) == sizeof(h);
    for (size_t left = (size_t)BL_BUCKETS * BL_SECTOR; ok && left > 0;) {
        const size_t n = left < chunk ? left : chunk;
        ok = SafeSD::write(f, zero, n) == n;
        left -= n;
        vTaskDelay(1);
    }
    heap_caps_free(zero);
    f.close();
    if (!ok) SafeSD::remove(BL_DATA);
    return ok;
}

// Moves a version 1 (append-only) baseline file into the bucket table once.
static void blMigrateV1() {
    File in = SafeSD::open(BL_DATA_V1, FILE_READ);
    File out = SafeSD::open(BL_DATA, "r+");
    if (!in || !out) {
        if (in) in.close();
        if (out) out.close();
        Serial.println("[BASELINE_SD] Could not open files to convert the old baseline; it is kept in /baseline_data.v1");
        return;
    }
    uint32_t count = 0;
    out.seek(offsetof(BlHeader, deviceCount));
    if (SafeSD::read(out, reinterpret_cast<uint8_t *>(&count), sizeof(count)) != sizeof(count)) {
        in.close();
        out.close();
        Serial.println("[BASELINE_SD] Could not read the new baseline header; the old baseline is kept in /baseline_data.v1");
        return;
    }
    in.seek(10);
    BaselineDevice rec;
    uint32_t moved = 0, failed = 0;
    while (in.available() >= (int)sizeof(BaselineDevice)) {
        if (SafeSD::read(in, reinterpret_cast<uint8_t *>(&rec), sizeof(rec)) != sizeof(rec)) break;
        const uint8_t stored = rec.checksum;
        if (calculateDeviceChecksum(rec) != stored || rec.hitCount == 0) continue;
        rec.dirtyFlag = false;
        bool added = false;
        if (!blUpsert(out, rec, added)) { failed++; continue; }
        if (added) moved++;
        if ((moved & 0x3F) == 0) vTaskDelay(1);
    }
    const bool readAll = in.available() < (int)sizeof(BaselineDevice);
    in.close();
    if (!blWriteCount(out, count + moved)) failed++;
    out.close();
    if (!readAll) failed++;
    if (failed == 0) SafeSD::remove(BL_DATA_V1);
    Serial.printf("[BASELINE_SD] Converted %u devices to the new baseline format%s\n", (unsigned)moved,
                  failed ? " (some could not be written; the old file is kept)" : "");
}

bool initializeBaselineSD() {
     if (!SafeSD::isAvailable()) {
        Serial.println("[BASELINE_SD] SD card not available");
        return false;
    }
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);

    BlHeader h = {};
    if (SafeSD::exists(BL_DATA)) {
        File f = SafeSD::open(BL_DATA, FILE_READ);
        if (f) {
            SafeSD::read(f, reinterpret_cast<uint8_t *>(&h), 10);
            f.close();
        }
    }
    const bool exists = SafeSD::exists(BL_DATA);
    if (exists && h.magic == BL_MAGIC && h.version == 1) {
        SafeSD::rename(BL_DATA, BL_DATA_V1);
    } else if (exists && (h.magic != BL_MAGIC || h.version != BL_VERSION)) {
        String bad = BL_DATA_BAD;
        for (int i = 1; SafeSD::exists(bad.c_str()) && i < 100; i++) bad = String(BL_DATA_BAD) + i;
        SafeSD::rename(BL_DATA, bad.c_str());
        Serial.printf("[BASELINE_SD] Unknown baseline file kept as %s; starting a new one\n", bad.c_str());
    }
    if (!SafeSD::exists(BL_DATA)) {
        Serial.printf("[BASELINE_SD] Creating baseline data file (%u KB)\n", (unsigned)((BL_BUCKETS + 1) * BL_SECTOR / 1024));
        if (!blCreateFile()) {
            Serial.println("[BASELINE_SD] Failed to create data file");
            return false;
        }
        Serial.println("[BASELINE_SD] Data file created");
    }
    if (SafeSD::exists(BL_DATA_V1)) blMigrateV1();
    {
        File hf = SafeSD::open(BL_DATA, FILE_READ);
        BlHeader hh = {};
        if (hf && SafeSD::read(hf, reinterpret_cast<uint8_t *>(&hh), 14) == 14 && hh.magic == BL_MAGIC)
            totalDevicesOnSD = hh.deviceCount;
        if (hf) hf.close();
        Serial.printf("[BASELINE_SD] %u devices on SD\n", (unsigned)totalDevicesOnSD);
    }

    if (!SafeSD::exists("/baseline_stats.json")) {
        Serial.println("[BASELINE_SD] Creating stats file");
         File statsFile = SafeSD::open("/baseline_stats.json", FILE_WRITE);
        if (!statsFile) {
            Serial.println("[BASELINE_SD] Failed to create stats file");
            return false;
        }
        
        SdWriter sw(statsFile);
        sw.print("{\"totalDevices\":0,\"wifiDevices\":0,\"bleDevices\":0,\"established\":false,\"rssiThreshold\":");
        sw.print(baselineRssiThreshold);
        sw.print(",\"createdAt\":");
        sw.print(millis());
        sw.println("}");
        statsFile.close();
    }
    
    sdBaselineInitialized = true;
    Serial.println("[BASELINE_SD] Initialized");
    return true;
}

bool writeBaselineDeviceToSD(const BaselineDevice& device) {
    if (!SafeSD::isAvailable() || !sdBaselineInitialized) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);
    File dataFile = SafeSD::open(BL_DATA, "r+");
    if (!dataFile) {
        Serial.println("[BASELINE_SD] Failed to open for update");
        return false;
    }
    bool added = false;
    const bool ok = blUpsert(dataFile, device, added);
    if (ok && added) {
        totalDevicesOnSD++;
        if (!blWriteCount(dataFile, totalDevicesOnSD))
            Serial.println("[BASELINE_SD] WARNING: header count write incomplete");
    }
    dataFile.close();
    return ok;
}

bool readBaselineDeviceFromSD(const uint8_t* mac, BaselineDevice& device) {
    if (!SafeSD::isAvailable() || !sdBaselineInitialized) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);
    File dataFile = SafeSD::open(BL_DATA, FILE_READ);
    if (!dataFile) {
        return false;
    }
    const bool found = blFind(dataFile, mac, device);
    dataFile.close();
    return found;
}

bool flushBaselineCacheToSD() {
    if (!SafeSD::isAvailable() || !sdBaselineInitialized) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);

    std::vector<std::pair<uint64_t, BaselineDevice>> dirty;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        if (baselineCache.empty()) {
            return false;
        }
        for (auto& entry : baselineCache) {
            if (entry.second.dirtyFlag) dirty.push_back({entry.first, entry.second});
        }
    }

    const uint32_t total = dirty.size();
    if (total == 0) {
        return true;
    }

    uint32_t flushed = 0;
    std::vector<uint64_t> cleanedKeys;
    cleanedKeys.reserve(total);

    File dataFile = SafeSD::open(BL_DATA, "r+");
    if (dataFile) {
        uint32_t added = 0;
        for (size_t i = 0; i < dirty.size(); i++) {
            bool isNew = false;
            if (blUpsert(dataFile, dirty[i].second, isNew)) {
                cleanedKeys.push_back(dirty[i].first);
                flushed++;
                if (isNew) added++;
            }
            if ((i & 15) == 15) {
                vTaskDelay(pdMS_TO_TICKS(0));
            }
        }
        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            totalDevicesOnSD += added;
        }
        if (added && !blWriteCount(dataFile, totalDevicesOnSD))
            Serial.println("[BASELINE_SD] WARNING: header count write incomplete");
        dataFile.close();
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    if (flushed < total)
        Serial.printf("[BASELINE_SD] %u devices could not be written to SD; they stay in memory and are retried\n",
                      (unsigned)(total - flushed));

    if (!cleanedKeys.empty()) {
        std::lock_guard<std::mutex> lock(baselineMutex);
        for (const auto& key : cleanedKeys) {
            auto it = baselineCache.find(key);
            if (it != baselineCache.end()) {
                it->second.dirtyFlag = false;
            }
        }
    }

    Serial.printf("[BASELINE_SD] Flushed %d devices. Total unique on SD: %d\n", flushed, totalDevicesOnSD);
    saveBaselineStatsToSD();

    return true;
}

void loadBaselineFromSD() {
    if (!SafeSD::isAvailable() || !sdBaselineInitialized) {
        return;
    }
    std::lock_guard<std::recursive_mutex> sdLock(baselineSDMutex);

    File dataFile = SafeSD::open(BL_DATA, FILE_READ);
    if (!dataFile) {
        Serial.println("[BASELINE_SD] No baseline file");
        return;
    }

    BlHeader h = {};
    SafeSD::read(dataFile, reinterpret_cast<uint8_t *>(&h), sizeof(h));
    if (h.magic != BL_MAGIC || h.version != BL_VERSION) {
        Serial.println("[BASELINE_SD] Invalid header");
        dataFile.close();
        return;
    }

    Serial.printf("[BASELINE_SD] Loading %u devices\n", (unsigned)h.deviceCount);

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        totalDevicesOnSD = h.deviceCount;
        baselineDeviceCount = h.deviceCount;
    }

    if (h.deviceCount > 0) {
        const uint32_t toLoad = min(h.deviceCount, baselineRamCacheSize);
        const uint32_t buckets = (uint32_t)(dataFile.size() / BL_SECTOR) - 1;
        uint32_t loaded = 0;
        std::lock_guard<std::mutex> lock(baselineMutex);
        for (uint32_t b = 0; b < buckets && loaded < toLoad; b++) {
            if (!blReadBucket(dataFile, b, s_blBucket)) break;
            for (uint32_t s = 0; s < BL_SLOTS && loaded < toLoad; s++) {
                BaselineDevice rec = s_blBucket.slot[s];
                if (rec.hitCount == 0) continue;
                const uint8_t storedChecksum = rec.checksum;
                if (calculateDeviceChecksum(rec) != storedChecksum) continue;
                rec.dirtyFlag = false;
                const uint64_t recKey = blKey(rec.mac);
                baselineCache[recKey] = rec;
                LRUNode node;
                node.key = recKey;
                node.lastSeen = rec.lastSeen;
                lruList.push_back(node);
                lruMap[recKey] = --lruList.end();
                loaded++;
            }
            if ((b & 0x3F) == 0x3F) vTaskDelay(1);
        }
        Serial.printf("[BASELINE_SD] Loaded %u devices into cache\n", (unsigned)loaded);
    }

    dataFile.close();
    loadBaselineStatsFromSD();
}

void saveBaselineStatsToSD() {
     if (!SafeSD::isAvailable()) {
        return;
    }

    uint32_t snapDeviceCount;
    uint32_t snapWifiDevices;
    uint32_t snapBleDevices;
    bool snapEstablished;
    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        snapDeviceCount = baselineDeviceCount;
        snapWifiDevices = baselineStats.wifiDevices;
        snapBleDevices = baselineStats.bleDevices;
        snapEstablished = baselineEstablished;
    }

    File statsFile = SafeSD::open("/baseline_stats.json.tmp", FILE_WRITE);
    if (!statsFile) {
        return;
    }

    SdWriter sw2(statsFile);
    sw2.print("{\"totalDevices\":");
    sw2.print(snapDeviceCount);
    sw2.print(",\"wifiDevices\":");
    sw2.print(snapWifiDevices);
    sw2.print(",\"bleDevices\":");
    sw2.print(snapBleDevices);
    sw2.print(",\"established\":");
    sw2.print(snapEstablished ? "true" : "false");
    sw2.print(",\"rssiThreshold\":");
    sw2.print(baselineRssiThreshold);
    sw2.print(",\"lastUpdate\":");
    sw2.print(millis());
    sw2.println("}");

    statsFile.close();
    if (!sw2.ok()) {
        SafeSD::remove("/baseline_stats.json.tmp");
        return;
    }
    sdCommitStaged("/baseline_stats.json.tmp", "/baseline_stats.json", "/baseline_stats.json.bak", sw2.bytes());
}

void loadBaselineStatsFromSD() {
    if (!SafeSD::isAvailable()) {
        return;
    }
    
    File statsFile = SafeSD::open("/baseline_stats.json", FILE_READ);
    if (!statsFile) {
        return;
    }
    
    const String json = statsFile.readString();
    statsFile.close();
    
    JsonDocument doc(AhJsonAllocator::get());
    const DeserializationError error = deserializeJson(doc, json);
    
    if (!error) {
        baselineDeviceCount = doc["totalDevices"].as<int>();
        baselineStats.wifiDevices = doc["wifiDevices"].as<int>();
        baselineStats.bleDevices = doc["bleDevices"].as<int>();
        baselineEstablished = doc["established"].as<bool>();
        baselineRssiThreshold = doc["rssiThreshold"] | -60;
        
        Serial.printf("[BASELINE_SD] Stats loaded: total=%d\n", baselineDeviceCount);
    }
}

uint32_t getBaselineRamCacheSize() {
    return baselineRamCacheSize;
}

void setBaselineRamCacheSize(uint32_t size) {
    if (size >= 200 && size <= 500) {
        baselineRamCacheSize = size;
        prefs.putUInt("baselineRamSize", size);
        Serial.printf("[BASELINE] RAM cache size set to %u\n", size);
    }
}

uint32_t getDeviceAbsenceThreshold() {
    return deviceAbsenceThreshold;
}

void setDeviceAbsenceThreshold(uint32_t ms) {
    if (ms >= 30000 && ms <= 600000) {  // 30s - 10min
        deviceAbsenceThreshold = ms;
        prefs.putUInt("absenceThresh", ms);
        Serial.printf("[BASELINE] Absence threshold set to %u ms\n", ms);
    }
}

uint32_t getReappearanceAlertWindow() {
    return reappearanceAlertWindow;
}

void setReappearanceAlertWindow(uint32_t ms) {
    if (ms >= 60000 && ms <= 1800000) {  // 1min - 30min
        reappearanceAlertWindow = ms;
        prefs.putUInt("reappearWin", ms);
        Serial.printf("[BASELINE] Reappearance window set to %u ms\n", ms);
    }
}

int8_t getSignificantRssiChange() {
    return significantRssiChange;
}

void setSignificantRssiChange(int8_t dBm) {
    if (dBm >= 5 && dBm <= 50) {
        significantRssiChange = dBm;
        prefs.putInt("rssiChange", dBm);
        Serial.printf("[BASELINE] RSSI change threshold set to %d dBm\n", dBm);
    }
}

bool getBaselineTrilat() {
    return s_blTrilat.load();
}

void setBaselineTrilat(bool on) {
    s_blTrilat.store(on);
    prefs.putBool("blTrilat", on);
    if (!on) {
        std::lock_guard<std::mutex> lk(s_blTriMutex);
        s_blTriQueue.clear();
    }
    Serial.printf("[BASELINE] Triangulate new devices: %s (%us)\n", on ? "ON" : "OFF", (unsigned)s_blTrilatSecs.load());
}

uint16_t getBaselineTrilatSecs() {
    return s_blTrilatSecs.load();
}

void setBaselineTrilatSecs(uint32_t secs) {
    if (secs < 10) secs = 10;
    if (secs > 3600) secs = 3600;
    s_blTrilatSecs.store((uint16_t)secs);
    prefs.putUShort("blTrilatS", (uint16_t)secs);
}

static void baselineTrilatQueue(const uint8_t *mac) {
    if (!s_blTrilat.load()) return;
    const uint64_t k = blKey(mac);
    std::lock_guard<std::mutex> lk(s_blTriMutex);
    if (std::find(s_blTriQueue.begin(), s_blTriQueue.end(), k) != s_blTriQueue.end()) return;
    if (s_blTriQueue.size() >= BL_TRI_QUEUE_MAX) {
        Serial.printf("[BASELINE] Triangulation queue full (%u), %s not queued\n",
                      (unsigned)BL_TRI_QUEUE_MAX, macFmt6(mac).c_str());
        return;
    }
    s_blTriQueue.push_back(k);
    Serial.printf("[BASELINE] %s queued for triangulation (%u waiting)\n",
                  macFmt6(mac).c_str(), (unsigned)s_blTriQueue.size());
}

void baselineTrilatYieldForHunt() {
    if (!s_blTrilat.load()) return;
    if (!workerTaskHandle || !baselineDetectionEnabled || !baselineDetectPhase) return;
    s_blTriYield.store(true);
}

void baselineTrilatCancel() {
    std::lock_guard<std::mutex> lk(s_blTriMutex);
    s_blTriYield.store(false);
    const bool had = s_blResumePending || !s_blTriQueue.empty();
    s_blResumePending = false;
    s_blTriQueue.clear();
    if (had) Serial.println("[BASELINE] Stop: queued triangulations and the monitoring resume canceled");
}

static bool baselineStartResume(int secs, bool forever) {
    s_blResumeNext.store(true);
    stopRequested = false;
    scanning = true;
    if (ahCreateTask(baselineDetectionTask, "baseline", 12288,
                     reinterpret_cast<void *>(static_cast<intptr_t>(forever ? 0 : secs)),
                     1, &workerTaskHandle, 1, true) != pdPASS) {
        scanning = false;
        workerTaskHandle = nullptr;
        s_blResumeNext.store(false);
        return false;
    }
    return true;
}

void baselineTrilatPump() {
    const bool triBusy = triangulationBusy();
    const bool busy = scanning.load() || workerTaskHandle || blueTeamTaskHandle || triBusy;
    if (busy) {
        if (!s_blTrilat.load() || s_blTriYield.load() || !workerTaskHandle || !baselineDetectionEnabled ||
            !baselineDetectPhase || triBusy) {
            return;
        }
        bool queued;
        {
            std::lock_guard<std::mutex> lk(s_blTriMutex);
            queued = !s_blTriQueue.empty();
        }
        if (queued) {
            Serial.println("[BASELINE] New device to triangulate; pausing monitoring");
            s_blTriYield.store(true);
            stopRequested = true;
        }
        return;
    }

    uint64_t next = 0;
    bool haveNext = false;
    bool forever = false;
    int secs = 0;
    {
        std::lock_guard<std::mutex> lk(s_blTriMutex);
        if (!s_blResumePending) return;
        if (s_blTrilat.load() && !s_blTriQueue.empty()) {
            next = s_blTriQueue.front();
            haveNext = true;
        } else {
            forever = s_blResumeForever;
            secs = s_blResumeSecs;
        }
    }

    if (haveNext) {
        if (triangulationRestartWaitMs() > 0) return;
        {
            std::lock_guard<std::mutex> lk(s_blTriMutex);
            if (!s_blTriQueue.empty() && s_blTriQueue.front() == next) s_blTriQueue.pop_front();
        }
        uint8_t mac[6];
        blUnkey(next, mac);
        const String macS = macFmt6(mac);
        const uint16_t huntSecs = s_blTrilatSecs.load();
        String err;
        if (!startTriangulation(macS, huntSecs, &err)) {
            Serial.printf("[BASELINE] Triangulation of %s not started: %s\n", macS.c_str(), err.c_str());
            return;
        }
        sendToSerial1(getNodeId() + ": ANOMALY-TRILAT: " + macS + " " + String(huntSecs) + "s", true);
        return;
    }

    {
        std::lock_guard<std::mutex> lk(s_blTriMutex);
        s_blResumePending = false;
    }
    if (baselineStartResume(secs, forever)) {
        Serial.printf("[BASELINE] Monitoring resumed after triangulation (%s%s)\n",
                      forever ? "forever" : String(secs).c_str(), forever ? "" : "s left");
    } else {
        Serial.println("[BASELINE] Monitoring resume failed: task create");
    }
}

// RAM SD Caching

void addToSDCache(uint64_t mac, bool found) {
    if (sdLookupCache.size() >= SD_LOOKUP_CACHE_SIZE) {
        if (!sdLookupLRU.empty()) {
            uint64_t oldest = sdLookupLRU.front();
            sdLookupLRU.pop_front();
            sdLookupCache.erase(oldest);
        }
    }

    sdLookupCache[mac] = found;
    sdLookupLRU.push_back(mac);
}

bool checkSDCache(uint64_t mac, bool& found) {
    auto it = sdLookupCache.find(mac);
    if (it != sdLookupCache.end()) {
        found = it->second;
        
        sdLookupLRU.remove(mac);
        sdLookupLRU.push_back(mac);
        
        return true;
    }
    return false;
}

bool isDeviceInBaseline(const uint8_t *mac) {
    uint64_t macKey = blKey(mac);

    {
        std::lock_guard<std::mutex> lock(baselineMutex);
        if (baselineCache.find(macKey) != baselineCache.end()) {
            return true;
        }
    }

    bool found;
    if (checkSDCache(macKey, found)) {
        return found;
    }

    BaselineDevice dev;
    bool inSD = readBaselineDeviceFromSD(mac, dev);
    addToSDCache(macKey, inSD);

    return inSD;
}

void checkForAnomalies(const uint8_t *mac, int8_t rssi, const char *name, bool isBLE, uint8_t channel, const char *cls) {
    if (rssi < baselineRssiThreshold) {
        return;
    }
    // Discard implausible RSSI values (BLE/WiFi glitches)
    // -10 dBm is stronger than physically possible at any realistic distance
    if (rssi > -10) {
        return;
    }
    
    String macStr = macFmt6(mac);
    uint64_t hk = blKey(mac);
    uint32_t now = millis();

    if (deviceHistory.find(hk) == deviceHistory.end()) {
        bool inBaseline = isDeviceInBaseline(mac);
        if (deviceHistory.size() >= DEVICE_HISTORY_MAX) {
            shedOldestEighth(deviceHistory, now, [](const DeviceHistory &d) { return d.lastSeen; },
                             [](const DeviceHistoryMapPsram::value_type &) {});
        }
        deviceHistory[hk] = {rssi, now, 0, inBaseline, 0, now, 0};
    }

    DeviceHistory &history = deviceHistory[hk];
    
    if (!history.wasPresent) {
        if (now - history.firstSeenAt > 60000) {
            history.firstSeenAt = now;
            history.sightings = 1;
        } else {
            history.sightings++;
        }
        history.lastRssi = rssi;
        history.lastSeen = now;
        if (history.sightings < 2) {
            return;
        }
        history.wasPresent = true;

        AnomalyHit hit;
        memcpy(hit.mac, mac, 6);
        hit.rssi = rssi;
        hit.channel = channel;
        strncpy(hit.name, name, sizeof(hit.name) - 1);
        hit.name[sizeof(hit.name) - 1] = '\0';
        hit.isBLE = isBLE;
        hit.timestamp = now;
        hit.reason = "New device (not in baseline)";
        fillAnomalyTag(hit, cls);

        {
            std::lock_guard<std::mutex> lock(baselineMutex);
            if (anomalyLog.size() >= BASELINE_MAX_ANOMALIES) anomalyLog.erase(anomalyLog.begin());
            anomalyLog.push_back(hit);
            anomalyCount++;
        }
        baselineResultsDirty = true;

        String alert = "[ANOMALY] NEW: " + macStr;
        alert += " RSSI:" + String(rssi) + "dBm";
        alert += " Type:" + String(isBLE ? "BLE" : "WiFi");
        if (strlen(name) > 0 && strcmp(name, "Unknown") != 0) {
            alert += " Name:" + String(name);
        }
        if (cls && cls[0]) alert += " Class:" + String(cls);
        if (gpsValid) {
            if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                alert += " GPS:" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                xSemaphoreGive(gpsMutex);
            }
        }

        Serial.println(alert);
        logToSD(alert);
        baselineTrilatQueue(mac);

        if ((!meshEnabled || isMyMeshSlot()) && millis() - lastBaselineAnomalyMeshSend > BASELINE_ANOMALY_MESH_INTERVAL) {
            lastBaselineAnomalyMeshSend = millis();
            String meshAlert = getNodeId() + ": ANOMALY-NEW: " + String(isBLE ? "BLE " : "WiFi ") + macStr;
            meshAlert += " RSSI:" + String(rssi);
            if (strlen(name) > 0 && strcmp(name, "Unknown") != 0) {
                meshAlert += " Name:" + String(name);
            }
            meshEnqueue(meshAlert);
        }

        return;
    }

    if (history.disappearedAt > 0) {
        uint32_t absentTime = now - history.disappearedAt;
        if (absentTime <= reappearanceAlertWindow) {
            AnomalyHit hit;
            memcpy(hit.mac, mac, 6);
            hit.rssi = rssi;
            hit.channel = channel;
            strncpy(hit.name, name, sizeof(hit.name) - 1);
            hit.name[sizeof(hit.name) - 1] = '\0';
            hit.isBLE = isBLE;
            hit.timestamp = now;
            hit.reason = "Device returned after " + String(absentTime / 1000) + "s absence";
            fillAnomalyTag(hit, cls);

            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                if (anomalyLog.size() >= BASELINE_MAX_ANOMALIES) anomalyLog.erase(anomalyLog.begin());
                anomalyLog.push_back(hit);
                anomalyCount++;
            }
            baselineResultsDirty = true;

            String alert = "[ANOMALY] RETURNED: " + macStr;
            alert += " was absent " + String(absentTime / 1000) + "s";
            alert += " RSSI:" + String(rssi) + "dBm";
            if (strlen(name) > 0 && strcmp(name, "Unknown") != 0) {
                alert += " Name:" + String(name);
            }

            Serial.println(alert);
            logToSD(alert);

            if ((!meshEnabled || isMyMeshSlot()) && millis() - lastBaselineAnomalyMeshSend > BASELINE_ANOMALY_MESH_INTERVAL) {
                lastBaselineAnomalyMeshSend = millis();
                String meshAlert = getNodeId() + ": ANOMALY-RETURN: " + String(isBLE ? "BLE " : "WiFi ") + macStr;
                meshAlert += " RSSI:" + String(rssi) + "dBm";
                if (strlen(name) > 0 && strcmp(name, "Unknown") != 0) {
                    meshAlert += " Name:" + String(name);
                }
                meshEnqueue(meshAlert);
            }
        }

        history.disappearedAt = 0;
    }

    if (abs(rssi - history.lastRssi) >= significantRssiChange) {
        history.significantChanges++;

        if (history.significantChanges >= 3) {
            AnomalyHit hit;
            memcpy(hit.mac, mac, 6);
            hit.rssi = rssi;
            hit.channel = channel;
            strncpy(hit.name, name, sizeof(hit.name) - 1);
            hit.name[sizeof(hit.name) - 1] = '\0';
            hit.isBLE = isBLE;
            hit.timestamp = now;
            hit.reason = "Significant RSSI change: " + String(history.lastRssi) + " -> " + String(rssi) + " dBm";
            fillAnomalyTag(hit, cls);

            {
                std::lock_guard<std::mutex> lock(baselineMutex);
                if (anomalyLog.size() >= BASELINE_MAX_ANOMALIES) anomalyLog.erase(anomalyLog.begin());
                anomalyLog.push_back(hit);
                anomalyCount++;
            }
            baselineResultsDirty = true;

            String alert = "[ANOMALY] RSSI-CHANGE: " + macStr;
            alert += " " + String(history.lastRssi) + "dBm -> " + String(rssi) + "dBm";

            Serial.println(alert);
            logToSD(alert);

            if ((!meshEnabled || isMyMeshSlot()) && millis() - lastBaselineAnomalyMeshSend > BASELINE_ANOMALY_MESH_INTERVAL) {
                lastBaselineAnomalyMeshSend = millis();
                int delta = abs(rssi - history.lastRssi);
                String meshAlert = getNodeId() + ": ANOMALY-RSSI: " + String(isBLE ? "BLE " : "WiFi ") + macStr;
                meshAlert += " Old:" + String(history.lastRssi) + "dBm";
                meshAlert += " New:" + String(rssi) + "dBm";
                meshAlert += " Delta:" + String(delta) + "dBm";
                meshEnqueue(meshAlert);
            }
            
            history.significantChanges = 0;
        }
    }
    
    history.lastRssi = rssi;
    history.lastSeen = now;
    history.wasPresent = true;
}

