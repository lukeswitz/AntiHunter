#include "scanner.h"
#include "radar.h"
#include "baseline.h"
#include "hardware.h"
#include <NimBLEDevice.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <ArduinoJson.h>
#include <map>
#include <algorithm>

std::vector<DetectionEvent> detectionEvents;
SemaphoreHandle_t           detectionEventsMutex;
AsyncWebSocket              scanWs("/scanws");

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

// Composite scoring against radar motion vector
// Weights: direction(0.40) moving(0.20) slope(0.20) rssi-quality(0.10) freshness(0.10)
static float scoreCandidate(const ScanCandidate &c, int radarDir) {
    float score = 0.0f;
    if (radarDir != 0 && c.direction == radarDir) score += 0.40f;
    else if (radarDir == 0 || c.direction == 0)   score += 0.20f;
    if (c.isMoving) score += 0.20f;
    score += 0.20f * fminf(fabsf(c.rssiSlope) / 3.0f, 1.0f);
    score += 0.10f * fmaxf(0.0f, fminf(1.0f, (c.rssi + 100.0f) / 70.0f));
    score += 0.10f;  // freshness — all results are from current scan window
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
    rssiHistories[mac].push(rssi);
    c.mac       = mac;
    c.rssi      = rssi;
    c.rssiSlope = rssiHistories[mac].slope();
    c.isMoving  = fabsf(c.rssiSlope) > 0.5f;
    c.direction = c.rssiSlope > 0.5f ? 1 : (c.rssiSlope < -0.5f ? -1 : 0);
}

static void doWifiScan(std::vector<ScanCandidate> &out) {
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
    static const int CHANS_24[] = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    static const int CHANS_5[]  = {36,40,44,48,149,153,157,161,165};
    uint8_t apCh; wifi_second_chan_t apSec;
    esp_wifi_get_channel(&apCh, &apSec);
    auto scanCh = [&](int ch, uint32_t dwellMs, uint32_t recoverMs) {
        WiFi.scanNetworks(false, true, false, dwellMs, (uint8_t)ch);
        esp_wifi_set_channel(apCh, WIFI_SECOND_CHAN_NONE);
        vTaskDelay(pdMS_TO_TICKS(recoverMs));
        addResults(ch);
    };
    for (int ch : CHANS_24) scanCh(ch, 50, 30);
    for (int ch : CHANS_5)  scanCh(ch, 50, 100);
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
    pScan->setActiveScan(false);
    pScan->setInterval(97);
    pScan->setWindow(67);
    pScan->start(3, false);
    NimBLEScanResults results = pScan->getResults();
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
        doWifiScan(candidates);

        // Check for early stop (LINGER expired while WiFi scan ran)
        if (xSemaphoreTake(scanStopSemaphore, 0) != pdTRUE) {
            doBleScan(candidates);
            xSemaphoreTake(scanStopSemaphore, 0);  // drain if it arrived during BLE scan
        }

        // Filter known-good baseline devices
        std::vector<ScanCandidate> filtered;
        for (auto &c : candidates) {
            if (!isKnownBaseline(c.mac))
                filtered.push_back(c);
        }

        // Score and sort descending
        for (auto &c : filtered)
            c.score = scoreCandidate(c, snap.direction);
        std::sort(filtered.begin(), filtered.end(),
            [](const ScanCandidate &a, const ScanCandidate &b) {
                return a.score > b.score;
            });
        if (filtered.size() > 20) filtered.resize(20);

        // Update baseline with all observed devices (including baseline ones)
        for (auto &c : candidates)
            updateBaseline(c.mac, c.rssi);

        DetectionEvent ev;
        ev.t_ms           = millis();
        ev.candidates     = filtered;
        ev.radarDistM     = snap.distance_m;
        ev.radarSpeedMps  = snap.speed_mps;
        ev.radarAngleDeg  = snap.angle_deg;
        ev.radarDirection = snap.direction;
        ev.alarm          = snap.alarm;

        if (xSemaphoreTake(detectionEventsMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            detectionEvents.push_back(ev);
            if (detectionEvents.size() > 50) {
                // Evicted event goes to SD so historical data isn't lost
                appendEventToSD(detectionEvents.front());
                detectionEvents.erase(detectionEvents.begin());
            }
            xSemaphoreGive(detectionEventsMutex);
        }

        broadcastScanEvent(ev);
    }
}

void initializeScanner() {
    detectionEventsMutex = xSemaphoreCreateMutex();
    NimBLEDevice::init("");
    xTaskCreatePinnedToCore(wirelessScanTask, "wifiScan", 8192, nullptr, 4, nullptr, 0);
}
