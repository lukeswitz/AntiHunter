// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "triangulation.h"
#include "baseline.h"
#include "scanner.h"
#include "hardware.h"
#include "detect.h"
#include <math.h>
#include <atomic>
#include <algorithm>
#include <iterator>
#include <numeric>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <NimBLEAdvertisedDevice.h>

extern NimBLEScan *pBLEScan;
#include <TinyGPSPlus.h>
#include <esp_timer.h>

extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern TinyGPSPlus gps;
extern float gpsLat, gpsLon;
extern std::atomic<bool> gpsValid;
extern TriangulationAccumulator triAccum;
extern bool triangulationOrchestratorAssigned;

// Triang
TaskHandle_t calibrationTaskHandle = nullptr;
TaskHandle_t coordinatorSetupTaskHandle = nullptr;
static std::atomic<bool> triSetupAbort{false};
ClockDiscipline clockDiscipline = {0.0, 0, 0, false, 0, false};
static portMUX_TYPE s_triCfgMux = portMUX_INITIALIZER_UNLOCKED;
const size_t MAX_TRIANGULATION_NODES = 15;
const size_t MAX_SYNC_STATUS = 15;
const size_t MAX_ACK_INFO = 20;

std::map<String, uint32_t> nodePropagationDelays;
std::vector<NodeSyncStatus> nodeSyncStatus;
std::vector<TriangulationNode> triangulationNodes;
std::mutex triangulationMutex;
APFinalResult apFinalResult = {false, 0.0, 0.0, 0.0, 0.0, 0, ""};
String calculateTriangulation();
static std::atomic<uint64_t> g_triTarget{0};

static inline uint64_t triPack(const uint8_t *m) {
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) v |= (uint64_t)m[i] << (8 * i);
    return v;
}

void triangulationSetTarget(const uint8_t *mac) {
    g_triTarget.store(mac ? triPack(mac) : 0ULL, std::memory_order_relaxed);
}

void triangulationGetTarget(uint8_t *out) {
    const uint64_t v = g_triTarget.load(std::memory_order_relaxed);
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)((v >> (8 * i)) & 0xFF);
}

bool triangulationTargetMatches(const uint8_t *mac) {
    return g_triTarget.load(std::memory_order_relaxed) == triPack(mac);
}

bool triangulationTargetIsSet() {
    return g_triTarget.load(std::memory_order_relaxed) != 0ULL;
}

String triangulationTargetStr() {
    uint8_t cur[6];
    triangulationGetTarget(cur);
    return macFmt6(cur);
}

uint32_t triangulationStart = 0;
uint32_t triangulationDuration = 0;
std::atomic<bool> triangulationActive(false);
bool triangulationInitiator = false;
char triangulationTargetIdentity[10] = {0};
portMUX_TYPE s_triIdentMux = portMUX_INITIALIZER_UNLOCKED;
DynamicReportingSchedule reportingSchedule;
static size_t triLastChildCount = 0;
static String triLastFinalMsg;
static String triLastCompleteMsg;

bool triangulationLastResult(String &finalMsg, String &completeMsg) {
    std::lock_guard<std::mutex> lock(triangulationMutex);
    finalMsg = triLastFinalMsg;
    completeMsg = triLastCompleteMsg;
    return finalMsg.length() > 0 || completeMsg.length() > 0;
}

void triangulationClearLastResult() {
    std::lock_guard<std::mutex> lock(triangulationMutex);
    triLastFinalMsg = "";
    triLastCompleteMsg = "";
}

void triangulationNoteResult(const String &sender, const String &content) {
    int m = content.indexOf("MAC=");
    if (m < 0) return;
    int e = content.indexOf(' ', m + 4);
    uint8_t mac[6];
    if (!parseMac6(content.substring(m + 4, e < 0 ? content.length() : e), mac) || !triangulationTargetMatches(mac)) return;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        if (content.startsWith("T_F:")) triLastFinalMsg = sender + ": " + content;
        else triLastCompleteMsg = sender + ": " + content;
    }
    Serial.printf("[TRIANGULATE] Kept %s's %.3s for TRIANGULATE_RESULTS\n", sender.c_str(), content.c_str());
}
std::vector<TriangulateAckInfo> triangulateAcks;
std::vector<String> triangulateReportedNodes;
String triangulationCoordinator = "";
uint32_t ackCollectionStart = 0;
uint32_t stopSentTimestamp = 0;
bool waitingForFinalReports = false;
const uint32_t FINAL_REPORT_TIMEOUT_MS = 15000;
static volatile bool triStopCameFromMesh = false;
std::atomic<bool> triOperatorStop(false);
static uint32_t lastTriangulationStopTime = 0;
const uint32_t TRIANGULATION_DEBOUNCE_MS = 20000;


RFEnvironment currentRFEnvironment = RF_ENV_SUBURBAN;

// Path loss defaults calibrated for 6 dBi RX antenna, indoor
PathLossCalibration pathLoss = {
    -28.0,   // rssi0_wifi (dBm @ 1m, measured avg: -28.3)
    -47.0,   // rssi0_ble (dBm @ 1m, measured avg: -47.2)
    3.2,     // n_wifi (path loss exponent)
    3.0,     // n_ble (path loss exponent, research shows 2.0-4.0 indoors)
    false    // calibrated flag
};

static DistanceTuning distanceTuning = {
    1.0f,
    1.0f,
    false
};

void setDistanceTuning(float wifiMultiplier, float bleMultiplier, bool enabled) {
    portENTER_CRITICAL(&s_triCfgMux);
    distanceTuning.wifi_multiplier = wifiMultiplier;
    distanceTuning.ble_multiplier = bleMultiplier;
    distanceTuning.enabled = enabled;
    portEXIT_CRITICAL(&s_triCfgMux);
}

DistanceTuning getDistanceTuning() {
    portENTER_CRITICAL(&s_triCfgMux);
    const DistanceTuning t = distanceTuning;
    portEXIT_CRITICAL(&s_triCfgMux);
    return t;
}

extern std::atomic<bool> scanning;
extern Preferences prefs;
static float s_calDist = 0.0f;
static float s_calWifiRssi = NAN;
static float s_calBleRssi = NAN;

static void applyCalibration() {
    adaptivePathLoss.wifi_calibrated = false;
    adaptivePathLoss.ble_calibrated = false;
    if (s_calDist > 0.0f && !isnan(s_calWifiRssi)) {
        pathLoss.rssi0_wifi = s_calWifiRssi + 10.0f * pathLoss.n_wifi * log10f(s_calDist);
        adaptivePathLoss.rssi0_wifi = pathLoss.rssi0_wifi;
        adaptivePathLoss.wifi_calibrated = true;
    }
    if (s_calDist > 0.0f && !isnan(s_calBleRssi)) {
        pathLoss.rssi0_ble = s_calBleRssi + 10.0f * pathLoss.n_ble * log10f(s_calDist);
        adaptivePathLoss.rssi0_ble = pathLoss.rssi0_ble;
        adaptivePathLoss.ble_calibrated = true;
    }
    pathLoss.calibrated = adaptivePathLoss.wifi_calibrated || adaptivePathLoss.ble_calibrated;
}

void setRFEnvironment(RFEnvironment env) {
    if (env > RF_ENV_INDUSTRIAL) env = RF_ENV_SUBURBAN;
    portENTER_CRITICAL(&s_triCfgMux);
    currentRFEnvironment = env;
    const RFEnvironmentPreset& preset = RF_PRESETS[env];
    pathLoss.n_wifi = preset.n_wifi;
    pathLoss.n_ble = preset.n_ble;
    pathLoss.rssi0_wifi = preset.rssi0_wifi;
    pathLoss.rssi0_ble = preset.rssi0_ble;
    adaptivePathLoss.n_wifi = preset.n_wifi;
    adaptivePathLoss.n_ble = preset.n_ble;
    adaptivePathLoss.rssi0_wifi = preset.rssi0_wifi;
    adaptivePathLoss.rssi0_ble = preset.rssi0_ble;
    applyCalibration();
    portEXIT_CRITICAL(&s_triCfgMux);
    Serial.printf("[TRIANGULATE] RF environment set to %d (n_wifi=%.1f, n_ble=%.1f)\n",
                  env, preset.n_wifi, preset.n_ble);
}

// Helpers

float estimateRangeM(int8_t rssi, bool isWiFi) {
    if (rssi <= RSSI_SENSITIVITY_FLOOR || rssi >= 0) return -1.0f;
    portENTER_CRITICAL(&s_triCfgMux);
    float rssi0 = isWiFi ? adaptivePathLoss.rssi0_wifi : adaptivePathLoss.rssi0_ble;
    float n = isWiFi ? adaptivePathLoss.n_wifi : adaptivePathLoss.n_ble;
    bool tuned = distanceTuning.enabled;
    float mul = isWiFi ? distanceTuning.wifi_multiplier : distanceTuning.ble_multiplier;
    portEXIT_CRITICAL(&s_triCfgMux);
    float d = pow(10.0f, (rssi0 - (float)rssi) / (10.0f * n));
    if (tuned) d *= mul;
    return (d < 0.1f) ? 0.1f : d;
}

float estimateRangeSigmaM(int8_t rssi, bool isWiFi) {
    float d = estimateRangeM(rssi, isWiFi);
    if (d < 0.0f) return -1.0f;
    portENTER_CRITICAL(&s_triCfgMux);
    float n = isWiFi ? adaptivePathLoss.n_wifi : adaptivePathLoss.n_ble;
    float sigmaDb = RF_PRESETS[currentRFEnvironment].sigma_db;
    bool calib = pathLoss.calibrated;
    portEXIT_CRITICAL(&s_triCfgMux);
    if (!isWiFi) sigmaDb = sqrtf(sigmaDb * sigmaDb + BLE_TXPOWER_SIGMA_DB * BLE_TXPOWER_SIGMA_DB);
    if (!calib) sigmaDb = sqrtf(sigmaDb * sigmaDb + PATHLOSS_UNCALIBRATED_SIGMA_DB * PATHLOSS_UNCALIBRATED_SIGMA_DB);
    return d * (logf(10.0f) / (10.0f * n)) * sigmaDb;
}

bool rssiUsable(int8_t rssi) {
    return rssi > RSSI_SENSITIVITY_FLOOR && rssi < 0;
}

float rssiToDistance(const TriangulationNode &node, bool isWiFi) {
    portENTER_CRITICAL(&s_triCfgMux);
    float rssi0 = isWiFi ? adaptivePathLoss.rssi0_wifi : adaptivePathLoss.rssi0_ble;
    float n = isWiFi ? adaptivePathLoss.n_wifi : adaptivePathLoss.n_ble;
    bool tuned = distanceTuning.enabled;
    float mul = isWiFi ? distanceTuning.wifi_multiplier : distanceTuning.ble_multiplier;
    portEXIT_CRITICAL(&s_triCfgMux);

    float distance = pow(10.0f, (rssi0 - node.filteredRssi) / (10.0f * n));
    if (tuned) distance *= mul;

    if (distance < 0.1f) distance = 0.1f;
    return distance;
}

void nodeUpdateDistance(TriangulationNode &node) {
    bool primaryIsWiFi = !node.isBLE;
    float d1 = rssiToDistance(node, primaryIsWiFi);
    float s1 = rssiDistanceSigma(node, d1, primaryIsWiFi);

    if (!node.hasBLE || node.bleRssi >= 0 || !rssiUsable(node.bleRssi)) {
        node.distanceEstimate = d1;
        node.distanceSigma = s1;
        return;
    }

    TriangulationNode bleView = node;
    bleView.filteredRssi = (float)node.bleRssi;
    bleView.rssiHistory.clear();
    float d2 = rssiToDistance(bleView, false);
    float s2 = rssiDistanceSigma(bleView, d2, false);

    float w1 = 1.0f / (s1 * s1);
    float w2 = 1.0f / (s2 * s2);
    node.distanceEstimate = (d1 * w1 + d2 * w2) / (w1 + w2);
    node.distanceSigma = sqrtf(1.0f / (w1 + w2));
}

float rssiDistanceSigma(const TriangulationNode &node, float distance, bool isWiFi) {
    portENTER_CRITICAL(&s_triCfgMux);
    float n = isWiFi ? adaptivePathLoss.n_wifi : adaptivePathLoss.n_ble;
    float shadowDb = RF_PRESETS[currentRFEnvironment].sigma_db;
    portEXIT_CRITICAL(&s_triCfgMux);

    if (node.rssiHistory.size() >= 3) {
        float mean = std::accumulate(node.rssiHistory.begin(), node.rssiHistory.end(), 0.0f);
        mean /= node.rssiHistory.size();
        float variance = 0.0f;
        for (int8_t r : node.rssiHistory) {
            float d = (float)r - mean;
            variance += d * d;
        }
        variance /= node.rssiHistory.size();
        shadowDb = max(shadowDb, sqrtf(variance));
    }

    float sigmaDb = shadowDb;
    if (!isWiFi) {
        sigmaDb = sqrtf(shadowDb * shadowDb + BLE_TXPOWER_SIGMA_DB * BLE_TXPOWER_SIGMA_DB);
    }
    if (!pathLoss.calibrated) {
        sigmaDb = sqrtf(sigmaDb * sigmaDb + PATHLOSS_UNCALIBRATED_SIGMA_DB * PATHLOSS_UNCALIBRATED_SIGMA_DB);
    }

    float sigma = distance * (logf(10.0f) / (10.0f * n)) * sigmaDb;
    return max(0.5f, sigma);
}

float getAverageHDOP(const std::vector<TriangulationNode> &nodes) {
    if (nodes.empty()) return 99.9;
    
    float totalHDOP = 0.0;
    int validCount = 0;
    
    for (const auto& node : nodes) {
        if (node.hasGPS && node.hdop > 0.0 && node.hdop < 50.0) {
            totalHDOP += node.hdop;
            validCount++;
        }
    }
    
    if (validCount == 0) return 99.9;
    return totalHDOP / validCount;
}

float calculateGDOP(const std::vector<TriangulationNode> &nodes, double estLat, double estLon) {
    if (nodes.size() < 3) return 999.9f;

    double a = 0.0, b = 0.0, c = 0.0;
    int used = 0;

    for (const auto &node : nodes) {
        if (!node.hasGPS) continue;
        double east, north;
        geodeticToENU(node.lat, node.lon, estLat, estLon, east, north);
        double r = sqrt(east * east + north * north);
        if (r < 0.5) continue;
        double ux = east / r;
        double uy = north / r;
        a += ux * ux;
        b += ux * uy;
        c += uy * uy;
        used++;
    }

    if (used < 3) return 999.9f;

    double det = a * c - b * b;
    if (fabs(det) < 1e-9) return 999.9f;

    double trace = (a + c) / det;
    if (trace <= 0.0) return 999.9f;

    float gdop = (float)sqrt(trace);
    if (gdop > 999.9f) gdop = 999.9f;
    return gdop;
}

void initNodeKalmanFilter(TriangulationNode &node) {
    node.kalmanFilter.estimate = (float)node.rssi;
    node.kalmanFilter.errorCovariance = 10.0;
    node.kalmanFilter.processNoise = 0.5;
    node.kalmanFilter.measurementNoise = 4.0;
    node.kalmanFilter.initialized = true;
    node.filteredRssi = (float)node.rssi;
}

float kalmanFilterRSSI(TriangulationNode &node, int8_t measurement) {
    if (!node.kalmanFilter.initialized) {
        initNodeKalmanFilter(node);
        return (float)measurement;
    }
    
    if (node.rssiHistory.size() > 5) {
        float variance = 0.0;
        float mean = std::accumulate(node.rssiHistory.begin(), node.rssiHistory.end(), 0.0f);
        mean /= node.rssiHistory.size();

        for (int8_t rssi : node.rssiHistory) {
            float diff = rssi - mean;
            variance += diff * diff;
        }
        variance /= node.rssiHistory.size();
        
        node.kalmanFilter.measurementNoise = max(2.0f, variance);
    }
    
    float prediction = node.kalmanFilter.estimate;
    float predictionCovariance = node.kalmanFilter.errorCovariance + node.kalmanFilter.processNoise;
    float kalmanGain = predictionCovariance / (predictionCovariance + node.kalmanFilter.measurementNoise);
    float estimate = prediction + kalmanGain * ((float)measurement - prediction);
    float errorCovariance = (1.0 - kalmanGain) * predictionCovariance;
    
    node.kalmanFilter.estimate = estimate;
    node.kalmanFilter.errorCovariance = errorCovariance;
    
    return estimate;
}

float calculateSignalQuality(const TriangulationNode &node) {
    if (node.rssiHistory.size() < 3) {
        // Even with few samples, factor in hit count for initial quality estimate
        float hitFactor = min(1.0f, (float)node.hitCount / 15.0f);
        return 0.3f + (hitFactor * 0.2f);  // Range 0.3-0.5 based on hits
    }

    float variance = 0.0;
    float mean = std::accumulate(node.rssiHistory.begin(), node.rssiHistory.end(), 0.0f);
    mean /= node.rssiHistory.size();

    for (int8_t rssi : node.rssiHistory) {
        float diff = rssi - mean;
        variance += diff * diff;
    }
    variance /= node.rssiHistory.size();

    float stability = 1.0 / (1.0 + sqrt(variance));
    float strength = (node.filteredRssi + 100.0) / 100.0;
    strength = constrain(strength, 0.0, 1.0);

    // Hit count factor: more detections = higher confidence in this node's data
    // Saturates at ~15 hits (typical good detection count during scan)
    float hitFactor = min(1.0f, (float)node.hitCount / 15.0f);

    // Weight: 40% stability, 30% signal strength, 30% hit count
    // Node with strongest signal AND most hits gets highest weight
    return (stability * 0.4f + strength * 0.3f + hitFactor * 0.3f);
}

bool performWeightedTrilateration(const std::vector<TriangulationNode> &nodes,
                                   float &estLat, float &estLon, float &confidence,
                                   float &uncertaintyM) {
    struct Obs { double e, n, d, w; };
    std::vector<Obs> obs;
    obs.reserve(nodes.size());

    double refLat = 0.0, refLon = 0.0;
    int gpsCount = 0;
    for (const auto &node : nodes) {
        if (!node.hasGPS) continue;
        refLat += node.lat;
        refLon += node.lon;
        gpsCount++;
    }
    if (gpsCount < 3) return false;
    refLat /= gpsCount;
    refLon /= gpsCount;

    for (const auto &node : nodes) {
        if (!node.hasGPS) continue;
        if (node.distanceEstimate <= 0.0f) continue;
        double sigma = (node.distanceSigma > 0.0f) ? node.distanceSigma : 1.0;
        Obs o;
        geodeticToENU(node.lat, node.lon, refLat, refLon, o.e, o.n);
        o.d = node.distanceEstimate;
        o.w = 1.0 / (sigma * sigma);
        obs.push_back(o);
    }

    if (obs.size() < 3) return false;

    double x = 0.0, y = 0.0, wsum = 0.0;
    for (const auto &o : obs) {
        x += o.e * o.w;
        y += o.n * o.w;
        wsum += o.w;
    }
    if (wsum <= 0.0) return false;
    x /= wsum;
    y /= wsum;

    auto costAt = [&obs](double px, double py) {
        double c = 0.0;
        for (const auto &o : obs) {
            double dx = px - o.e;
            double dy = py - o.n;
            double r = sqrt(dx * dx + dy * dy);
            if (r < 1e-6) r = 1e-6;
            double residual = r - o.d;
            c += o.w * residual * residual;
        }
        return c;
    };

    double lambda = 1e-3;
    double cost = costAt(x, y);

    for (int iter = 0; iter < TRILATERATION_MAX_ITER; iter++) {
        double jtwj00 = 0.0, jtwj01 = 0.0, jtwj11 = 0.0;
        double jtwr0 = 0.0, jtwr1 = 0.0;

        for (const auto &o : obs) {
            double dx = x - o.e;
            double dy = y - o.n;
            double r = sqrt(dx * dx + dy * dy);
            if (r < 1e-6) r = 1e-6;
            double residual = r - o.d;
            double gx = dx / r;
            double gy = dy / r;

            jtwj00 += o.w * gx * gx;
            jtwj01 += o.w * gx * gy;
            jtwj11 += o.w * gy * gy;
            jtwr0 += o.w * gx * residual;
            jtwr1 += o.w * gy * residual;
        }

        bool stepped = false;
        double stepX = 0.0, stepY = 0.0;

        for (int attempt = 0; attempt < 12; attempt++) {
            double a = jtwj00 * (1.0 + lambda);
            double b = jtwj01;
            double c = jtwj11 * (1.0 + lambda);
            double det = a * c - b * b;
            if (fabs(det) < 1e-12) {
                lambda *= 10.0;
                if (lambda > 1e12) break;
                continue;
            }

            stepX = -(c * jtwr0 - b * jtwr1) / det;
            stepY = -(a * jtwr1 - b * jtwr0) / det;

            double trial = costAt(x + stepX, y + stepY);
            if (trial <= cost) {
                x += stepX;
                y += stepY;
                cost = trial;
                lambda = max(1e-7, lambda * 0.3);
                stepped = true;
                break;
            }
            lambda *= 10.0;
            if (lambda > 1e12) break;
        }

        if (!stepped) break;
        if (sqrt(stepX * stepX + stepY * stepY) < TRILATERATION_STEP_TOL_M) break;
    }

    if (!isfinite(x) || !isfinite(y)) return false;

    double jtwj00 = 0.0, jtwj01 = 0.0, jtwj11 = 0.0;
    double chi2 = 0.0;
    for (const auto &o : obs) {
        double dx = x - o.e;
        double dy = y - o.n;
        double r = sqrt(dx * dx + dy * dy);
        if (r < 1e-6) r = 1e-6;
        double residual = r - o.d;
        double gx = dx / r;
        double gy = dy / r;
        jtwj00 += o.w * gx * gx;
        jtwj01 += o.w * gx * gy;
        jtwj11 += o.w * gy * gy;
        chi2 += o.w * residual * residual;
    }

    double det = jtwj00 * jtwj11 - jtwj01 * jtwj01;
    if (fabs(det) < 1e-12) return false;

    int dof = (int)obs.size() - 2;
    double scale = (dof > 0) ? max(1.0, chi2 / dof) : 1.0;

    double c00 = scale * jtwj11 / det;
    double c11 = scale * jtwj00 / det;
    double c01 = -scale * jtwj01 / det;

    double tr = c00 + c11;
    double diff = sqrt(max(0.0, (c00 - c11) * (c00 - c11) / 4.0 + c01 * c01));
    double eigMax = tr / 2.0 + diff;
    uncertaintyM = (float)sqrt(max(0.0, eigMax));

    double outLat, outLon;
    enuToGeodetic(x, y, refLat, refLon, outLat, outLon);
    estLat = (float)outLat;
    estLon = (float)outLon;

    float rmsResidual = (dof > 0) ? (float)sqrt(chi2 / obs.size()) : 0.0f;
    float fitTerm = 1.0f / (1.0f + rmsResidual);
    float geomTerm = 1.0f / (1.0f + uncertaintyM / 10.0f);
    float countTerm = 1.0f - 1.0f / (float)obs.size();

    confidence = constrain(fitTerm * geomTerm * (0.5f + 0.5f * countTerm), 0.0f, 1.0f);
    return true;
}

void broadcastTimeSyncRequest() {
    if (!rtcAvailable) return;
    if (rtcMutex == NULL) return;
    
    if (xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    
    DateTime now = rtc.now();
    time_t currentTime = now.unixtime();
    
    xSemaphoreGive(rtcMutex);
    
    int64_t correctedMicros = getCorrectedMicroseconds();
    uint16_t subsecond = (correctedMicros % 1000000) / 10000;
    
    String syncMsg = getNodeId() + ": TIME_SYNC_REQ:" + 
                     String((unsigned long)currentTime) + ":" + 
                     String(subsecond) + ":" +
                     String((unsigned long)(correctedMicros & 0xFFFFFFFF));
    
    sendToSerial1(syncMsg, false);
    Serial.printf("[SYNC] Broadcast: %lu.%03u (drift-corrected)\n", currentTime, subsecond);
}

void updateNodeRSSI(TriangulationNode &node, int8_t newRssi) {
    node.rssi = newRssi;
    
    node.rssiRawWindow.push_back(newRssi);
    if (node.rssiRawWindow.size() > 5) {
        node.rssiRawWindow.erase(node.rssiRawWindow.begin());
    }
    
    if (node.rssiRawWindow.size() >= 5) {
        std::vector<int8_t> sorted = node.rssiRawWindow;
        std::sort(sorted.begin(), sorted.end());
        int8_t median = sorted[sorted.size() / 2];
        node.filteredRssi = kalmanFilterRSSI(node, median);
    } else {
        node.filteredRssi = kalmanFilterRSSI(node, newRssi);
    }
    
    node.rssiHistory.push_back(newRssi);
    if (node.rssiHistory.size() > RSSI_HISTORY_SIZE) {
        node.rssiHistory.erase(node.rssiHistory.begin());
    }
    
    node.signalQuality = calculateSignalQuality(node);
    node.lastUpdate = millis();
}

void handleTimeSyncResponse(const String &nodeId, time_t timestamp, uint32_t milliseconds) {
    if (!rtcAvailable) return;
    
    if (xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    DateTime now = rtc.now();
    time_t localTime = now.unixtime();
    xSemaphoreGive(rtcMutex);
    
    uint32_t rttUs = (uint32_t)(getCorrectedMicroseconds() & 0xFFFFFFFF) - milliseconds;
    uint32_t oneWayUs = (rttUs < 120000000u) ? rttUs / 2 : 0;
    int32_t timeOffset = (int32_t)(localTime - timestamp) - (int32_t)((oneWayUs + 500000u) / 1000000u);
    uint32_t offMs = (uint32_t)(abs(timeOffset)) * 1000u;

    {
        std::lock_guard<std::mutex> lock(triangulationMutex);

        auto syncIt = std::find_if(nodeSyncStatus.begin(), nodeSyncStatus.end(),
            [&](const auto& s) { return s.nodeId == nodeId; });
        const bool found = (syncIt != nodeSyncStatus.end());
        const bool tracked = found || nodeSyncStatus.size() < MAX_SYNC_STATUS;
        if (oneWayUs > 0 && tracked) nodePropagationDelays[nodeId] = oneWayUs;
        if (found) {
            syncIt->rtcTimestamp = timestamp;
            syncIt->millisOffset = offMs;
            syncIt->synced = (abs(timeOffset) == 0);
            syncIt->lastSyncCheck = millis();
        }

        if (!found && nodeSyncStatus.size() < MAX_SYNC_STATUS) {
            NodeSyncStatus newSync;
            newSync.nodeId = nodeId;
            newSync.rtcTimestamp = timestamp;
            newSync.millisOffset = offMs;
            newSync.synced = (abs(timeOffset) == 0);
            newSync.lastSyncCheck = millis();
            nodeSyncStatus.push_back(newSync);
        }
    }

    Serial.printf("[SYNC] Node %s: offset=%lds rtt_oneway=%luus synced=%d\n",
                  nodeId.c_str(), (long)timeOffset, (unsigned long)oneWayUs,
                  (int)(abs(timeOffset) == 0));
}

bool verifyNodeSynchronization(uint32_t maxOffsetMs) {
    if (!triangulationActive) return true;
    
    uint32_t now = millis();
    int syncedCount = 0;
    int totalCount = 0;
    
    for (const auto &sync : nodeSyncStatus) {
        if (now - sync.lastSyncCheck < SYNC_CHECK_INTERVAL) {
            totalCount++;
            if (sync.synced && sync.millisOffset <= maxOffsetMs) {
                syncedCount++;
            }
        }
    }
    
    return (totalCount == 0) || (syncedCount >= (totalCount * 2 / 3));
}

// Traingulation actions

// Unwind initiator/session state when setup is aborted before the scan worker runs.
// Setup already broadcast TRIANGULATE_START, so tell child nodes to stop too.
static void triAbortCleanup(const char *reason) {
    if (triangulationInitiator && !triStopCameFromMesh) {
        sendMeshCommand("@ALL TRIANGULATE_STOP");
        Serial.println("[TRIANGULATE] Abort - STOP broadcast to child nodes");
    }
    triSetupAbort.store(false);
    triOperatorStop.store(false);
    coordinatorSetupTaskHandle = nullptr;
    triangulationActive = false;
    triangulationInitiator = false;
    triangulationDuration = 0;
    waitingForFinalReports = false;
    stopSentTimestamp = 0;
    triangulationOrchestratorAssigned = false;
    triStopCameFromMesh = false;
    listScanTriMode = false;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        triangulateAcks.clear();
        triangulateReportedNodes.clear();
        triangulationNodes.clear();
        nodeSyncStatus.clear();
        nodePropagationDelays.clear();
    }
    reportingSchedule.reset();
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Triangulation stopped.";
    }
    lastTriangulationStopTime = millis();
    Serial.printf("[TRIANGULATE] %s\n", reason);
}

// Task that handles ACK collection and cycle start (runs async to avoid blocking web handler)
void coordinatorSetupTask(const void *parameter) {
    int duration = static_cast<int>(reinterpret_cast<intptr_t>(parameter));

    // Wait for child nodes to ACK - give mesh time to relay responses
    triSetupAbort.store(false);
    Serial.println("[TRIANGULATE] Waiting for child node ACKs...");
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "TRIANGULATING: Waiting for mesh nodes to respond...";
    }
    {
        uint32_t ackWaitStart = millis();
        const std::vector<String> known = detect_meshPeerIds();
        size_t expected = known.size() > triLastChildCount ? known.size() : triLastChildCount;
        while ((uint32_t)(millis() - ackWaitStart) < 15000) {
            if (triSetupAbort.load()) break;
            size_t have;
            bool allKnown;
            {
                std::lock_guard<std::mutex> lock(triangulationMutex);
                have = triangulateAcks.size();
                allKnown = std::all_of(known.begin(), known.end(), [](const String &id) {
                    return std::any_of(triangulateAcks.begin(), triangulateAcks.end(),
                                       [&id](const TriangulateAckInfo &a) { return a.nodeId == id; });
                });
            }
            if (expected > 0 && have >= expected && allKnown) {
                Serial.printf("[TRIANGULATE] All %u known nodes ACKed in %ums - starting early\n",
                              (unsigned)have, (unsigned)(millis() - ackWaitStart));
                break;
            }
            vTaskDelay(pdMS_TO_TICKS(200));
        }
    }
    if (triSetupAbort.load()) { triAbortCleanup("Setup aborted by stop"); vTaskDelete(NULL); }

    // Count total nodes: coordinator + ACK'd children
    int ackedChildren;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        ackedChildren = (int)triangulateAcks.size();
    }
    int totalNodes = 1 + ackedChildren;  // 1 = coordinator
    if ((size_t)ackedChildren > triLastChildCount) triLastChildCount = (size_t)ackedChildren;
    Serial.printf("[TRIANGULATE] ACK collection complete: %d child nodes responded (%d total)\n",
                  ackedChildren, totalNodes);

    // Additional buffer before next broadcast
    vTaskDelay(pdMS_TO_TICKS(1000));

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = ("TRIANGULATING: " + String(totalNodes) + " nodes ready, starting scan...").c_str();
    }

    // Broadcast synchronized cycle start time + node list for slot coordination
    int64_t cycleStartUs = getCorrectedMicroseconds();
    uint32_t cycleStartMs = (uint32_t)(cycleStartUs / 1000LL);

    // Build comma-separated list of node IDs (sorted for consistent slot assignment)
    // Include coordinator itself
    std::vector<String> nodeList;
    String coordinatorId = getNodeId();
    if (coordinatorId.length() > 0) {
        nodeList.push_back(coordinatorId);
    }
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        std::transform(triangulateAcks.begin(), triangulateAcks.end(),
                       std::back_inserter(nodeList),
                       [](const TriangulateAckInfo& ack) { return ack.nodeId; });
    }
    std::sort(nodeList.begin(), nodeList.end());

    // Rebuild coordinator's own reporting schedule with all nodes
    reportingSchedule.reset();
    for (const auto& node : nodeList) {
        reportingSchedule.addNode(node);
    }
    reportingSchedule.cycleStartMs = cycleStartMs;

    String nodeListStr = "";
    for (size_t i = 0; i < nodeList.size(); i++) {
        if (i > 0) nodeListStr += ",";
        nodeListStr += nodeList[i];
    }

    String cycleCmd = "@ALL TRI_CYCLE_START:" + String(cycleStartMs) + ":" + nodeListStr;
    sendMeshCommand(cycleCmd);
    Serial.printf("[TRIANGULATE] Cycle start broadcast: %u ms, %d nodes: %s\n",
                  cycleStartMs, nodeList.size(), nodeListStr.c_str());

    vTaskDelay(pdMS_TO_TICKS(500));
    if (triSetupAbort.load()) { triAbortCleanup("Setup aborted by stop"); vTaskDelete(NULL); }

    if (!workerTaskHandle) {
        listScanTriMode = true;
        if (ahCreateTask(listScanTask, "triangulate", 8192,
                reinterpret_cast<void *>(static_cast<intptr_t>(duration)), 1, &workerTaskHandle, 1, true) != pdPASS) {
            workerTaskHandle = nullptr;
            triAbortCleanup("scan task create failed - aborting setup");
            vTaskDelete(NULL);
        }
    }

    // Set active flag AFTER task is created to prevent UI race condition
    triangulationActive = true;
    triangulationResetAccumulator();

    Serial.println("[TRIANGULATE] Mesh sync initiated, scanning active");

    // Clean up - task deletes itself
    coordinatorSetupTaskHandle = nullptr;
    vTaskDelete(NULL);
}

extern std::atomic<bool> triStopInProgress;

bool triangulationBusy() {
    return triangulationActive.load() || coordinatorSetupTaskHandle != nullptr || triangulationInitiator ||
           triStopInProgress.load();
}

uint32_t triangulationRestartWaitMs() {
    if (lastTriangulationStopTime == 0) return 0;
    const uint32_t since = millis() - lastTriangulationStopTime;
    return since < TRIANGULATION_DEBOUNCE_MS ? TRIANGULATION_DEBOUNCE_MS - since : 0;
}

bool startTriangulation(const String &targetMac, int duration, String *err) {
    // Debounce check: prevent rapid restarts
    uint32_t timeSinceLastStop = millis() - lastTriangulationStopTime;
    if (lastTriangulationStopTime > 0 && timeSinceLastStop < TRIANGULATION_DEBOUNCE_MS) {
        uint32_t remainingWait = (TRIANGULATION_DEBOUNCE_MS - timeSinceLastStop) / 1000;
        Serial.printf("[TRIANGULATE] DEBOUNCE: Must wait %us before starting again (last stopped %us ago)\n",
                     remainingWait, timeSinceLastStop / 1000);
        if (err) *err = "Triangulation not started: wait " + String(remainingWait) + "s after the previous run";
        return false;
    }

    if (targetMac.length() == 0) {
        Serial.println("[TRIANGULATE] No target MAC supplied");
        if (err) *err = "Triangulation not started: no target MAC entered";
        return false;
    }

    bool isIdentityId = false;

    if (targetMac.startsWith("T-") && targetMac.length() >= 6 && targetMac.length() <= 9) {
        bool validId = true;
        for (size_t i = 2; i < targetMac.length(); i++) {
            if (!isdigit(targetMac[i])) {
                validId = false;
                break;
            }
        }

        if (validId) {
            isIdentityId = true;
            portENTER_CRITICAL(&s_triIdentMux);
            strncpy(triangulationTargetIdentity, targetMac.c_str(), sizeof(triangulationTargetIdentity) - 1);
            triangulationTargetIdentity[sizeof(triangulationTargetIdentity) - 1] = '\0';
            portEXIT_CRITICAL(&s_triIdentMux);
            triangulationSetTarget(nullptr);
            Serial.printf("[TRIANGULATE] Target is identity ID: %s\n", targetMac.c_str());
        }
    }

    if (!isIdentityId) {
        uint8_t macBytes[6];
        if (!parseMac6(targetMac, macBytes)) {
            Serial.printf("[TRIANGULATE] Invalid MAC format: %s\n", targetMac.c_str());
            if (err) *err = "Triangulation not started: invalid target \"" + targetMac +
                            "\" - use AA:BB:CC:DD:EE:FF or a T-<digits> identity";
            return false;
        }
        triangulationSetTarget(macBytes);
        portENTER_CRITICAL(&s_triIdentMux);
        memset(triangulationTargetIdentity, 0, sizeof(triangulationTargetIdentity));
        portEXIT_CRITICAL(&s_triIdentMux);
    }

    // // Force stop any existing triangulation first
    // if (triangulationActive) {
    //     Serial.println("[TRIANGULATE] Already active, forcing full stop first...");
    //     stopTriangulation();
    //     vTaskDelay(pdMS_TO_TICKS(2000)); // Wait for complete cleanup

    //     // After stop, re-check debounce since stop updates the timestamp
    //     uint32_t timeSinceStop = millis() - lastTriangulationStopTime;
    //     if (timeSinceStop < TRIANGULATION_DEBOUNCE_MS) {
    //         uint32_t remainingWait = (TRIANGULATION_DEBOUNCE_MS - timeSinceStop) / 1000;
    //         Serial.printf("[TRIANGULATE] DEBOUNCE: Must wait %us after forced stop before starting again\n", remainingWait);
    //         return;
    //     }
    // }

    if (workerTaskHandle) {
        Serial.println("[TRIANGULATE] WARNING: Worker task still exists, stopping...");
        baselineTrilatYieldForHunt();
        stopRequested = true;

        uint32_t taskStopWait = millis();
        while (workerTaskHandle != nullptr && (millis() - taskStopWait) < 3000) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }

        if (workerTaskHandle != nullptr) {
            Serial.println("[TRIANGULATE] ERROR: Worker task still running after 3s, aborting start");
            if (err) *err = "Triangulation not started: previous scan task still running";
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(500));
    }
    
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "TRIANGULATING: Synchronizing time with mesh nodes...";
    }

    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        triangulationNodes.clear();
        triangulateAcks.clear();  // Clear ACK list for new triangulation
        triangulationNodes.reserve(10);
        nodeSyncStatus.clear();
        nodeSyncStatus.reserve(10);
        triLastFinalMsg = "";
        triLastCompleteMsg = "";
    }
    triangulationStart = millis();
    triangulationDuration = duration;
    currentScanMode = SCAN_BOTH;
    stopRequested = false;
    triOperatorStop.store(false);
    triangulationInitiator = true;
    triStopCameFromMesh = false;
    reportingSchedule.reset();

    // Clear wait tracking for new session
    triangulateReportedNodes.clear();
    waitingForFinalReports = false;
    stopSentTimestamp = 0;
    ackCollectionStart = millis();

    Serial.printf("[TRIANGULATE] Initiator started for %s (%ds)\n", targetMac.c_str(), duration);

    broadcastTimeSyncRequest();
    vTaskDelay(pdMS_TO_TICKS(2000));

    String myNodeId = getNodeId();
    String cmd = "@ALL TRIANGULATE_START:" + targetMac + ":" + String(duration) + ":" + myNodeId + ":" + String(currentRFEnvironment);
    const DistanceTuning tune = getDistanceTuning();
    if (tune.enabled) {
        cmd += ":" + String(tune.wifi_multiplier, 2) + ":" + String(tune.ble_multiplier, 2);
    }
    sendMeshCommand(cmd);

    Serial.printf("[TRIANGULATE] Broadcast sent to mesh nodes (initiator: %s)\n", myNodeId.c_str());

    // Create async task to collect ACKs and start scanning (avoids blocking web handler)
    if (!coordinatorSetupTaskHandle) {
        if (ahCreateTask(reinterpret_cast<TaskFunction_t>(coordinatorSetupTask), "triCoordSetup", 4096,
                reinterpret_cast<void *>(static_cast<intptr_t>(duration)), 2, &coordinatorSetupTaskHandle, 1) != pdPASS) {
            coordinatorSetupTaskHandle = nullptr;
            Serial.println("[TRIANGULATE] Coordinator setup task create failed");
            if (err) *err = "Triangulation not started: coordinator task could not be created";
            return false;
        }
        Serial.println("[TRIANGULATE] Coordinator setup task created (async ACK collection)");
    }
    return true;
}

uint32_t calculateAdaptiveTimeout(uint32_t baseTimeoutMs, float perNodeFactor) {
    // Calculate adaptive timeout based on node count and measured mesh latency
    uint32_t timeout = baseTimeoutMs;

    // Factor in number of nodes (more nodes = more potential for delays)
    uint32_t nodeCount;
    uint32_t maxPropDelay = 0;
    uint32_t delayCount = 0;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        nodeCount = (uint32_t)triangulateAcks.size();

        for (const auto& pair : nodePropagationDelays) {
            uint32_t delay = pair.second;
            if (delay < 1000000) {
                if (delay > maxPropDelay) {
                    maxPropDelay = delay;
                }
                delayCount++;
            }
        }
    }
    if (nodeCount > 0) {
        timeout += (uint32_t)(nodeCount * perNodeFactor);
    }

    if (delayCount > 0) {
        uint32_t latencyMargin = (maxPropDelay / 1000) * 3;
        timeout += latencyMargin;

        Serial.printf("[ADAPTIVE_TIMEOUT] Base=%ums, Nodes=%u (+%.0fms), MaxProp=%uus (+%ums), Total=%ums\n",
                     baseTimeoutMs, nodeCount, nodeCount * perNodeFactor,
                     maxPropDelay, latencyMargin, timeout);
    } else {
        Serial.printf("[ADAPTIVE_TIMEOUT] Base=%ums, Nodes=%u (+%.0fms), No latency data, Total=%ums\n",
                     baseTimeoutMs, nodeCount, nodeCount * perNodeFactor, timeout);
    }

    return timeout;
}

void markTriangulationStopFromMesh() {
    triStopCameFromMesh = true;
}

std::atomic<bool> triStopInProgress(false);

void triangulationAbortSetup() {
    if (coordinatorSetupTaskHandle == nullptr) return;
    triSetupAbort.store(true);
    Serial.println("[TRIANGULATE] Stop during setup - signaling coordinator abort");
}

void stopTriangulation() {
    if (coordinatorSetupTaskHandle != nullptr) {
        triSetupAbort.store(true);
        Serial.println("[TRIANGULATE] Stop during setup - signaling coordinator abort");
    }
    if (!triangulationActive) {
        Serial.println("[TRIANGULATE] Not active, nothing to stop");
        return;
    }

    bool expected = false;
    if (!triStopInProgress.compare_exchange_strong(expected, true)) {
        Serial.println("[TRIANGULATE] Stop already in progress - ignoring re-entry");
        return;
    }
    struct StopFlagGuard {
        ~StopFlagGuard() { triStopInProgress.store(false); }
    } stopFlagGuard;

    Serial.println("[TRIANGULATE] Stop requested, beginning cleanup...");

    if (triangulationInitiator && !triStopCameFromMesh) {
        String stopCmd = "@ALL TRIANGULATE_STOP";
        sendMeshCommand(stopCmd);
        stopSentTimestamp = millis();
        waitingForFinalReports = true;
        {
            std::lock_guard<std::mutex> lock(triangulationMutex);
            for (auto &ack : triangulateAcks) {
                ack.reportReceived = false;
                ack.reportTimestamp = 0;
                ack.stopAcked = false;
            }
            Serial.printf("[TRIANGULATE] Stop broadcast sent to all child nodes (%d ACK'd), reset report flags\n", triangulateAcks.size());
        }

        {
            std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
            std::lock_guard<std::mutex> triLock(triangulationMutex);
            antihunter::lastResults = ("TRIANGULATING: Scan complete, collecting final reports from " +
                                      String(triangulateAcks.size()) + " nodes...").c_str();
        }

        Serial.println("[TRIANGULATE] Waiting for late ACKs and initial T_D reports...");
        {
            uint32_t w = millis();
            while ((uint32_t)(millis() - w) < 10000) {
                if (triOperatorStop.load()) { Serial.println("[TRIANGULATE] Operator stop - skipping late-ACK wait"); break; }
                size_t total = 0, reported = 0;
                {
                    std::lock_guard<std::mutex> lock(triangulationMutex);
                    total = triangulateAcks.size();
                    reported = (size_t)std::count_if(triangulateAcks.begin(), triangulateAcks.end(),
                        [](const TriangulateAckInfo &a) { return a.reportReceived; });
                }
                if (total > 0 && reported >= total) break;
                if (reported > 0 && (uint32_t)(millis() - w) >= 4000) break;
                vTaskDelay(pdMS_TO_TICKS(250));
            }
            Serial.printf("[TRIANGULATE] Late-ACK wait finished after %ums\n", (unsigned)(millis() - w));
        }

        int initialNodeCount = 0;
        {
            std::lock_guard<std::mutex> lock(triangulationMutex);
            initialNodeCount = triangulateAcks.size();
        }
        Serial.printf("[TRIANGULATE] After initial wait: %d nodes in tracking\n", initialNodeCount);
        if (initialNodeCount > 0) {
            Serial.printf("[TRIANGULATE] Waiting for reports from %d nodes...\n", initialNodeCount);
            uint32_t waitStart = millis();
            const uint32_t REPORT_TIMEOUT = calculateAdaptiveTimeout(8000, 2000.0f);  // Increased from 3000/1000 for mesh reliability
            const uint32_t CHECK_INTERVAL = 100;

            int lastNodeCount = initialNodeCount;
            uint32_t lastNewNodeTime = millis();
            uint32_t lastUIUpdate = 0;
            int lastReportedCount = -1;
            uint32_t lastReportLog = 0;

            uint32_t firstWait = REPORT_TIMEOUT;
            if (firstWait < REPORT_FIRST_MIN_MS) firstWait = REPORT_FIRST_MIN_MS;
            uint32_t deadline = waitStart + firstWait;
            uint32_t hardStop = waitStart + REPORT_HARD_CEILING_MS;
            int lastProgress = -1;

            while (millis() < hardStop) {
                if (triOperatorStop.load()) { Serial.println("[TRIANGULATE] Operator stop - ending report collection"); break; }
                int reportedCount = 0;
                int totalAcked = 0;
                int finishedCount = 0;
                {
                    std::lock_guard<std::mutex> lock(triangulationMutex);
                    totalAcked = triangulateAcks.size();
                    reportedCount = std::count_if(triangulateAcks.begin(), triangulateAcks.end(),
                        [](const TriangulateAckInfo &ack) { return ack.reportReceived; });
                    finishedCount = std::count_if(triangulateAcks.begin(), triangulateAcks.end(),
                        [](const TriangulateAckInfo &ack) { return ack.reportReceived && ack.stopAcked; });
                }
                if (totalAcked > 0 && finishedCount >= totalAcked) {
                    Serial.printf("[TRIANGULATE] All %d nodes finished their reports after %ums\n",
                                  finishedCount, (unsigned)(millis() - waitStart));
                    break;
                }
                if (millis() >= deadline && reportedCount >= totalAcked) break;

                // Reports still arriving means the mesh is slow, not finished - keep listening.
                if (reportedCount > lastProgress) {
                    lastProgress = reportedCount;
                    uint32_t extended = millis() + REPORT_PROGRESS_GRACE_MS;
                    if (extended > deadline) {
                        deadline = extended;
                        Serial.printf("[TRIANGULATE] Report %d/%d arrived - extending wait\n",
                                      reportedCount, totalAcked);
                    }
                }

                // Check if new nodes were discovered (late T_D from nodes whose ACK was lost)
                if (totalAcked > lastNodeCount) {
                    Serial.printf("[TRIANGULATE] New node discovered! Now have %d nodes (was %d)\n",
                                 totalAcked, lastNodeCount);
                    lastNodeCount = totalAcked;
                    lastNewNodeTime = millis();
                }

                if (reportedCount != lastReportedCount || millis() - lastReportLog > 2000) {
                    Serial.printf("[TRIANGULATE] Reports: %d/%d (%.0f%%)\n",
                                 reportedCount, totalAcked, (reportedCount * 100.0f) / totalAcked);
                    lastReportedCount = reportedCount;
                    lastReportLog = millis();
                }

                // Update UI with collection progress (every ~1s to avoid excessive updates)
                if (millis() - lastUIUpdate > 1000) {
                    std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                    antihunter::lastResults = ("TRIANGULATING: Collecting reports... " +
                                              String(reportedCount) + "/" + String(totalAcked + 1) + " nodes").c_str();
                    lastUIUpdate = millis();
                }

                // All nodes reported - but wait a bit longer if we recently discovered new nodes
                // This gives time for more late T_Ds to arrive
                if (reportedCount >= totalAcked) {
                    uint32_t timeSinceNewNode = millis() - lastNewNodeTime;
                    if (timeSinceNewNode < 3000) {
                        Serial.printf("[TRIANGULATE] All %d nodes reported, but waiting %ums more for potential late nodes\n",
                                     reportedCount, 3000 - timeSinceNewNode);
                        vTaskDelay(pdMS_TO_TICKS(CHECK_INTERVAL));
                        continue;
                    }
                    Serial.printf("[TRIANGULATE] All %d nodes reported! Proceeding...\n", reportedCount);
                    break;
                }

                // Check if we're making progress
                uint32_t elapsed = millis() - waitStart;
                if (elapsed > 2000 && reportedCount == 0) {
                    Serial.println("[TRIANGULATE] INFO: No reports yet after 2s");
                }

                // Yield more aggressively to prevent watchdog issues
                vTaskDelay(pdMS_TO_TICKS(CHECK_INTERVAL));
            }

            // Final status
            int finalReported = 0;
            std::vector<TriangulateAckInfo> acksCopy;
            {
                std::lock_guard<std::mutex> lock(triangulationMutex);
                acksCopy = triangulateAcks;
            }
            for (const auto &ack : acksCopy) {
                if (ack.reportReceived) {
                    finalReported++;
                } else {
                    Serial.printf("[TRIANGULATE] WARNING: Node %s did not report\n", ack.nodeId.c_str());
                }
            }

            Serial.printf("[TRIANGULATE] Wait complete: %d/%d nodes reported\n",
                         finalReported, acksCopy.size());

            // Grace period to process any final in-flight T_D messages (e.g., BLE after WiFi)
            Serial.println("[TRIANGULATE] Grace period for final T_D messages...");
            vTaskDelay(pdMS_TO_TICKS(2000));
        } else {
            Serial.println("[TRIANGULATE] No ACKs received - no child nodes participated");
            vTaskDelay(pdMS_TO_TICKS(700));
        }
    }

    uint32_t elapsedMs = millis() - triangulationStart;
    uint32_t elapsedSec = elapsedMs / 1000;

    size_t reportedNodeCount;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        reportedNodeCount = triangulationNodes.size();
    }
    Serial.printf("[TRIANGULATE] Stopping after %us (%u nodes reported)\n", elapsedSec, reportedNodeCount);

    bool hasData = false;
    int8_t avgRssi = 0;
    int localTotalHits = 0;
    bool isBLE = false;
    bool hasBLE = false;
    int8_t bleRssi = 0;
    float lat = 0.0f, lon = 0.0f, localHdop = 0.0f;
    bool hasGPS = false;

    {
        std::lock_guard<std::mutex> lock(triAccumMutex);
        hasData = triangulationInitiator && (triAccum.wifiHitCount > 0 || triAccum.bleHitCount > 0);
        if (hasData) {
            if (triAccum.wifiHitCount > 0) {
                avgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
                localTotalHits = triAccum.wifiHitCount;
                isBLE = false;
            } else {
                avgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
                localTotalHits = triAccum.bleHitCount;
                isBLE = true;
            }
            if (triAccum.wifiHitCount > 0 && triAccum.bleHitCount > 0) {
                hasBLE = true;
                bleRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
                localTotalHits += triAccum.bleHitCount;
            }
            lat = triAccum.lat;
            lon = triAccum.lon;
            localHdop = triAccum.hdop;
            hasGPS = triAccum.hasGPS;
        }
    }

    if (hasData) {
        String myNodeId = getNodeId();
        if (myNodeId.length() == 0) {
            myNodeId = "NODE_" + String(static_cast<uint32_t>(ESP.getEfuseMac()), HEX);
        }

        {
            std::lock_guard<std::mutex> lock(triangulationMutex);
            auto selfNodeIt = std::find_if(triangulationNodes.begin(), triangulationNodes.end(),
                [&](const auto& n) { return n.nodeId == myNodeId; });
            const bool selfNodeExists = (selfNodeIt != triangulationNodes.end());
            if (selfNodeExists) {
                selfNodeIt->hitCount = localTotalHits;
                updateNodeRSSI(*selfNodeIt, avgRssi);
                selfNodeIt->isBLE = isBLE;
                selfNodeIt->hasBLE = hasBLE;
                selfNodeIt->bleRssi = bleRssi;
                if (hasGPS) {
                    selfNodeIt->lat = lat;
                    selfNodeIt->lon = lon;
                    selfNodeIt->hdop = localHdop;
                    selfNodeIt->hasGPS = true;
                }
                nodeUpdateDistance(*selfNodeIt);
                selfNodeIt->lastUpdate = millis();
                Serial.printf("[TRIANGULATE] Self node updated: %d hits, RSSI=%d, GPS=%s\n",
                             localTotalHits, avgRssi, hasGPS ? "YES" : "NO");
            }

            if (!selfNodeExists && triangulationNodes.size() < MAX_TRIANGULATION_NODES) {
                TriangulationNode selfNode;
                selfNode.nodeId = myNodeId;
                selfNode.lat = lat;
                selfNode.lon = lon;
                selfNode.hdop = localHdop;
                selfNode.gpsSamples = 1;
                selfNode.rssi = avgRssi;
                selfNode.hitCount = localTotalHits;
                selfNode.hasGPS = hasGPS;
                selfNode.isBLE = isBLE;
                selfNode.hasBLE = hasBLE;
                selfNode.bleRssi = bleRssi;
                selfNode.lastUpdate = millis();

                initNodeKalmanFilter(selfNode);
                updateNodeRSSI(selfNode, avgRssi);
                nodeUpdateDistance(selfNode);

                triangulationNodes.push_back(selfNode);
                Serial.printf("[TRIANGULATE] Added coordinator self-detection: %d hits, RSSI=%d, type=%s\n",
                             localTotalHits, avgRssi, isBLE ? "BLE" : "WiFi");
            }
        }
    }

    Serial.println("[TRIANGULATE] Stopping scan task...");
    stopRequested = true;
    vTaskDelay(pdMS_TO_TICKS(500));

    if (workerTaskHandle != nullptr) {
        uint32_t taskStopWait = millis();

        // Wait for task to set workerTaskHandle = nullptr before deleting itself
        // Do NOT call eTaskGetState() - the handle becomes invalid after vTaskDelete
        // and calling it on a deleted task is undefined behavior (crash risk)
        while (workerTaskHandle != nullptr && (millis() - taskStopWait) < 3000) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }
        if (workerTaskHandle == nullptr) {
            Serial.println("[TRIANGULATE] Worker task exited cleanly");
        } else {
            Serial.println("[TRIANGULATE] WARNING: Worker task didn't exit within 3s, will exit on its own");
        }
    }

    vTaskDelay(pdMS_TO_TICKS(500));

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "TRIANGULATING: Calculating target position...";
    }

    Serial.println("[TRIANGULATE] Calculating final results...");
    String results = calculateTriangulation();
    Serial.printf("[TRIANGULATE] Final results calculated: %d chars\n", results.length());
    Serial.printf("[TRIANGULATE] Results preview: %.100s...\n", results.c_str());

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = results.c_str();
        Serial.printf("[TRIANGULATE] Final results stored in lastResults (%d chars)\n", antihunter::lastResults.length());
    }
    
    if (sdAvailable) {
        String logEntry = getFormattedTimestamp() + " TRIANGULATION_COMPLETE\n";
        logEntry += results;
        logEntry += "\n---\n";
        logToSD(logEntry);
    }

    String targetMacStr = triangulationTargetStr();

    std::vector<TriangulationNode> nodesSnapshot;
    float maxOffsetMs = 0;
    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        nodesSnapshot = triangulationNodes;
        auto maxSyncIt = std::max_element(nodeSyncStatus.begin(), nodeSyncStatus.end(),
            [](const NodeSyncStatus& a, const NodeSyncStatus& b) {
                return a.millisOffset < b.millisOffset;
            });
        maxOffsetMs = (maxSyncIt != nodeSyncStatus.end()) ? maxSyncIt->millisOffset : 0;
    }

    std::vector<TriangulationNode> gpsNodes;
    for (const auto& node : nodesSnapshot) {
        Serial.printf("[TRIANGULATE] Node %s: hits=%d RSSI=%d GPS=%s\n",
                      node.nodeId.c_str(), node.hitCount, node.rssi,
                      node.hasGPS ? "YES" : "NO");
        if (node.hasGPS) {
            gpsNodes.push_back(node);
        }
    }

    String resultMsg = getNodeId() + ": T_C: MAC=" + targetMacStr +
                " Nodes=" + String(gpsNodes.size());

    Serial.printf("[TRIANGULATE] Total nodes: %u, GPS nodes: %u, Coordinator: %s\n",
                  nodesSnapshot.size(), gpsNodes.size(),
                  triangulationInitiator ? "YES" : "NO");

    String anchorWarning;
    if (gpsNodes.size() >= 3) {
        std::vector<float> lats, lons;
        for (const auto &n : gpsNodes) { lats.push_back(n.lat); lons.push_back(n.lon); }
        std::sort(lats.begin(), lats.end());
        std::sort(lons.begin(), lons.end());
        float medLat = lats[lats.size() / 2];
        float medLon = lons[lons.size() / 2];
        std::vector<float> dists;
        for (const auto &n : gpsNodes) dists.push_back(haversineDistance(medLat, medLon, n.lat, n.lon));
        std::vector<float> sortedD = dists;
        std::sort(sortedD.begin(), sortedD.end());
        float medDist = sortedD[sortedD.size() / 2];
        float cutoff = medDist * 4.0f + ANCHOR_OUTLIER_FLOOR_M;
        for (size_t i = 0; i < gpsNodes.size(); ) {
            if (dists[i] > cutoff) {
                if (gpsNodes.size() > 3) {
                    Serial.printf("[TRIANGULATE] Dropping anchor %s - %.0fm from the other nodes (cutoff %.0fm)\n",
                                  gpsNodes[i].nodeId.c_str(), dists[i], cutoff);
                    gpsNodes.erase(gpsNodes.begin() + i);
                    dists.erase(dists.begin() + i);
                    continue;
                }
                Serial.printf("[TRIANGULATE] WARNING: anchor %s is %.0fm from the other nodes "
                              "(HDOP %.1f) - position unreliable, results will be degraded\n",
                              gpsNodes[i].nodeId.c_str(), dists[i], gpsNodes[i].hdop);
                anchorWarning = gpsNodes[i].nodeId + " is " + String((int)dists[i]) +
                                "m from the other nodes - its GPS is unreliable";
            }
            i++;
        }
    }

    if (gpsNodes.size() >= 3) {
        float estLat = 0.0, estLon = 0.0, confidence = 0.0, solverSigma = 0.0;
        Serial.println("[TRIANGULATE] Sufficient GPS nodes, attempting trilateration...");
        bool trilaterationSuccess = performWeightedTrilateration(gpsNodes, estLat, estLon, confidence, solverSigma);
        Serial.printf("[TRIANGULATE] Trilateration %s (confidence=%.1f%%)\n",
                      trilaterationSuccess ? "SUCCESS" : "FAILED", confidence * 100.0);

        if (trilaterationSuccess && confidence > 0.0) {
            resultMsg += " GPS=" + String(estLat, 6) + "," + String(estLon, 6);
            resultMsg += " CONF=" + String(confidence * 100.0, 1);

            String mapsUrl = "https://www.google.com/maps?q=" +
                           String(estLat, 6) + "," + String(estLon, 6);
            resultMsg += " URL=" + mapsUrl;

            if (triangulationInitiator) {
                String myNodeId = getNodeId();
                if (myNodeId.length() == 0) myNodeId = "COORDINATOR";

                float avgDistance = 0.0;
                int validDistances = 0;
                for (const auto& node : gpsNodes) {
                    if (node.distanceEstimate > 0) {
                        avgDistance += node.distanceEstimate;
                        validDistances++;
                    }
                }
                if (validDistances > 0) avgDistance /= validDistances;

                float avgHDOP = getAverageHDOP(gpsNodes);

                float gpsPositionError = avgHDOP * 2.5;
                float syncError = (maxOffsetMs / 1000.0) * avgDistance * 0.3;
                float calibError = pathLoss.calibrated ? 0.0 : (avgDistance * 0.15);

                float uncertainty = sqrt(
                    gpsPositionError * gpsPositionError +
                    solverSigma * solverSigma +
                    syncError * syncError +
                    calibError * calibError
                );
                float cep = uncertainty * 0.59;
                if (cep > TRI_UNC_MAX_M) cep = TRI_UNC_MAX_M;

                {
                std::lock_guard<std::mutex> lk(triangulationMutex);
                apFinalResult.hasResult = true;
                apFinalResult.latitude = estLat;
                apFinalResult.longitude = estLon;
                apFinalResult.confidence = confidence;
                apFinalResult.uncertainty = cep;
                apFinalResult.timestamp = millis();
                apFinalResult.coordinatorNodeId = myNodeId;
                }

                String finalMsg = myNodeId + ": T_F: MAC=" + targetMacStr +
                                " GPS=" + String(estLat, 6) + "," + String(estLon, 6) +
                                " CONF=" + String(confidence * 100.0, 1) +
                                " UNC=" + String(cep, 1);
                { std::lock_guard<std::mutex> lock(triangulationMutex); triLastFinalMsg = finalMsg; }
                sendToSerial1(finalMsg, true);
                Serial.printf("[TRIANGULATE] Initiator sent final result: %s\n", finalMsg.c_str());

                vTaskDelay(pdMS_TO_TICKS(2000));
            }
        } else {
            if (triangulationInitiator) {
                Serial.println("[TRIANGULATE] Trilateration failed - T_F not sent");
            }
        }
    } else {
        if (triangulationInitiator) {
            Serial.printf("[TRIANGULATE] Insufficient GPS nodes (%u < 3) - T_F not sent\n", gpsNodes.size());
        }
    }

    rateLimiter.flush();
    Serial.println("[TRIANGULATE] Rate limiter flushed for final results");
    String myNodeId = getNodeId();
    int selfHits = 0;
    int8_t selfBestRSSI = -128;
    auto selfIt = std::find_if(nodesSnapshot.begin(), nodesSnapshot.end(),
        [&](const auto& n) { return n.nodeId == myNodeId; });
    const bool selfDetected = (selfIt != nodesSnapshot.end());
    if (selfDetected) {
        selfHits = selfIt->hitCount;
        selfBestRSSI = selfIt->rssi;
    }

    if (selfDetected && selfHits > 0) {
        String dataMsg = myNodeId + ": T_D: " + triangulationTargetStr() +
                        " Hits=" + String(selfHits) +
                        " RSSI:" + String(selfBestRSSI);

        if (gpsValid) {
            const float hdopNow = gpsHdop();
            if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                dataMsg += " GPS=" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                xSemaphoreGive(gpsMutex);
            }
            dataMsg += " HDOP=" + String(hdopNow, 1);
        }

        sendToSerial1(dataMsg, true);
        Serial.printf("[TRIANGULATE] Sent self-detection data: %s\n", dataMsg.c_str());
        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    vTaskDelay(pdMS_TO_TICKS(1000));

    if (triangulationInitiator) {
        { std::lock_guard<std::mutex> lock(triangulationMutex); triLastCompleteMsg = resultMsg; }
        bool sent = sendToSerial1(resultMsg, true);
        Serial.printf("[TRIANGULATE] Initiator sent T_C: %s\n", sent ? "SUCCESS" : "FAILED");
        vTaskDelay(pdMS_TO_TICKS(1000));
    }

    triangulationActive = false;
    triangulationInitiator = false;
    triangulationDuration = 0;

    {
        std::lock_guard<std::mutex> lock(triAccumMutex);
        triAccum = {};
    }

    {
        std::lock_guard<std::mutex> lk(triangulationMutex);
        apFinalResult.hasResult = false;
        apFinalResult.latitude = 0.0;
        apFinalResult.longitude = 0.0;
        apFinalResult.confidence = 0.0;
        apFinalResult.uncertainty = 0.0;
        apFinalResult.timestamp = 0;
        apFinalResult.coordinatorNodeId = "";
    }

    triangulationOrchestratorAssigned = false;
    triStopCameFromMesh = false;
    triOperatorStop.store(false);

    {
        std::lock_guard<std::mutex> lock(triangulationMutex);
        triangulateAcks.clear();
        triangulateReportedNodes.clear();
        triangulationNodes.clear();
        nodeSyncStatus.clear();
        nodePropagationDelays.clear();
    }

    lastTriangulationStopTime = millis();

    Serial.println("[TRIANGULATE] Stopped, results generated, buffers cleared");
}

float haversineDistance(float lat1, float lon1, float lat2, float lon2) {
    const double R = 6371000.0;
    double dLat = (lat2 - lat1) * M_PI / 180.0;
    double dLon = (lon2 - lon1) * M_PI / 180.0;
    double a = sin(dLat / 2) * sin(dLat / 2) +
               cos(static_cast<double>(lat1) * M_PI / 180.0) * cos(static_cast<double>(lat2) * M_PI / 180.0) *
               sin(dLon / 2) * sin(dLon / 2);
    return static_cast<float>(R * 2.0 * atan2(sqrt(a), sqrt(1.0 - a)));
}

void geodeticToENU(double lat, double lon, double refLat, double refLon, double &east, double &north) {
    const double R = 6371000.0;
    double dLat = (lat - refLat) * M_PI / 180.0;
    double dLon = (lon - refLon) * M_PI / 180.0;
    east = R * dLon * cos(refLat * M_PI / 180.0);
    north = R * dLat;
}

void enuToGeodetic(double east, double north, double refLat, double refLon, double &lat, double &lon) {
    const double R = 6371000.0;
    lat = refLat + (north / R) * 180.0 / M_PI;
    double cosRef = cos(refLat * M_PI / 180.0);
    if (fabs(cosRef) < 1e-9) cosRef = (cosRef < 0.0) ? -1e-9 : 1e-9;
    lon = refLon + (east / (R * cosRef)) * 180.0 / M_PI;
}

String calculateTriangulation() {
    std::lock_guard<std::mutex> lock(triangulationMutex);
    if (!triangulationActive) {
        return "Triangulation not active\n";
    }

    uint32_t elapsed = (millis() - triangulationStart) / 1000;
    
    String results = "\n=== Triangulation Results ===\n";
    results += "Target MAC: " + triangulationTargetStr() + "\n";
    results += "Duration: " + String(triangulationDuration) + "s\n";
    results += "Elapsed: " + String(elapsed) + "s\n";
    results += "Reporting Nodes: " + String(triangulationNodes.size()) + "\n";

    // Check clock sync status
    bool syncVerified = verifyNodeSynchronization(10);
    results += "Peer link: " + String(syncVerified ? "OK" : "degraded") + "\n";

    ClockDiscipline cdSnap;
    const APFinalResult frSnap = apFinalResult;
    portENTER_CRITICAL(&s_triCfgMux);
    cdSnap = clockDiscipline;
    portEXIT_CRITICAL(&s_triCfgMux);

    if (cdSnap.offsetCalibrated) {
        results += "Clock Quality:\n";
        results += "  Drift: " + String(cdSnap.driftRate * 1e6, 2) + " ppm\n";
        results += "  Converged: " + String(cdSnap.converged ? "YES" : "NO") + "\n";
        results += "  Disciplines: " + String(cdSnap.disciplineCount) + "\n";
    }

    // Add quick maps link at top if we have a final position
    if (frSnap.hasResult) {
        String quickMapsUrl = "https://www.google.com/maps?q=" +
                            String(frSnap.latitude, 6) + "," +
                            String(frSnap.longitude, 6);
        results += "Maps Link: " + quickMapsUrl + "\n";
    }
    results += "\n";

    // Display AP/Coordinator Final Result prominently if available
    if (frSnap.hasResult) {
        uint32_t age = (millis() - frSnap.timestamp) / 1000;
        results += "╔════════════════════════════════════════════════╗\n";
        results += "║       COORDINATOR FINAL RESULT                 ║\n";
        results += "╚════════════════════════════════════════════════╝\n";
        results += "Coordinator Node: " + frSnap.coordinatorNodeId + "\n";
        results += "Final Position:\n";
        results += "  Latitude:  " + String(frSnap.latitude, 6) + "\n";
        results += "  Longitude: " + String(frSnap.longitude, 6) + "\n";
        results += "  Confidence: " + String(frSnap.confidence * 100.0, 1) + "%\n";
        results += "  Uncertainty: ±" + String(frSnap.uncertainty, 1) + "m\n";

        String mapsUrl = "https://www.google.com/maps?q=" +
                        String(frSnap.latitude, 6) + "," +
                        String(frSnap.longitude, 6);
        results += "  Maps: " + mapsUrl + "\n";
        results += "  Age: " + String(age) + "s\n";
        results += "════════════════════════════════════════════════\n\n";
    }
    
    // NO NODES RESPONDING :(
    if (triangulationNodes.empty()) {
        results += "--- No Mesh Nodes Responding ---\n\n";
        results += "\n=== End Triangulation ===\n";
        return results;
    }

    // Always show Node Reports section - regardless of GPS status
    results += "--- Node Reports ---\n";
    std::vector<TriangulationNode> gpsNodes;
    int gpsNodeCount = 0;
    for (const auto& node : triangulationNodes) {
        results += node.nodeId + ": ";
        results += "Filtered=" + String(node.filteredRssi, 1) + "dBm ";
        results += "Hits=" + String(node.hitCount) + " ";
        results += "Signal=" + String(node.signalQuality * 100.0, 1) + "% ";
        results += "Type=" + String(node.isBLE ? "BLE" : "WiFi") + " "; 

        if (node.hasGPS) {
            results += "GPS=" + String(node.lat, 6) + "," + String(node.lon, 6) + " ";
            results += "Dist=" + String(node.distanceEstimate, 1) + "m";

            if (node.hdop > 0.0 && node.hdop < 20.0) {
                results += " HDOP=" + String(node.hdop, 1);
            } else {
                results += "GPS rejected: " + node.nodeId + "  (HDOP=" + String(node.hdop, 1) + " too high)\n";
            }

            gpsNodes.push_back(node);
        } else {
            results += "GPS=NO";
        }
        results += "\n";

        if (node.hasGPS) {
            gpsNodeCount++;
        }
    }
    results += "\n";

    // Check GPS node status and show warnings if needed
    if (gpsNodeCount == 0) {
        results += "--- TRIANGULATION IMPOSSIBLE ---\n\n";
        results += String(triangulationNodes.size()) + " node(s) reporting, but none have GPS\n\n";
        results += "Cannot triangulate without position data.\n";
        results += "Triangulation requires GPS coordinates from nodes.\n\n";
        results += "\n=== End Triangulation ===\n";
        return results;
    }

    // Show status message when we don't have enough GPS nodes, but continue processing
    if (gpsNodeCount < 3) {
        results += "--- Insufficient GPS Nodes ---\n\n";
        results += "GPS nodes: " + String(gpsNodeCount) + "/3 required\n";
        results += "Total nodes: " + String(triangulationNodes.size()) + "\n\n";

        if (gpsNodeCount == 2) {
            results += "Have 2 GPS nodes - can show GPS-RSSI validation but need 1 more for triangulation.\n\n";
        } else if (gpsNodeCount == 1) {
            results += "Have 1 GPS node - need 2 more for triangulation.\n\n";
        }

        if (gpsNodeCount >= 1) {
            results += "Current GPS nodes:\n";
            for (const auto& node : gpsNodes) {
                results += "  • " + node.nodeId + " @ ";
                results += String(node.lat, 6) + "," + String(node.lon, 6) + "\n";
            }
            results += "\n";
        }

        results += "Non-GPS nodes:\n";
        std::for_each(triangulationNodes.begin(), triangulationNodes.end(),
            [&](const auto& node) {
                if (!node.hasGPS) {
                    results += "  • " + node.nodeId + " (enable GPS)\n";
                }
            });
        results += "\n";

        // If we have < 2 GPS nodes, can't even do GPS-RSSI validation, so return here
        if (gpsNodeCount < 2) {
            results += "\n=== End Triangulation ===\n";
            return results;
        }
    }

    // GPS RSSI validation - show even with 2 GPS nodes
    if (gpsNodes.size() >= 2) {
        results += "--- GPS-RSSI Distance Validation ---\n";
        
        float totalError = 0.0;
        int validationCount = 0;
        
        for (size_t i = 0; i < gpsNodes.size(); i++) {
            for (size_t j = i + 1; j < gpsNodes.size(); j++) {
                float gpsDistance = haversineDistance(
                    gpsNodes[i].lat, gpsNodes[i].lon,
                    gpsNodes[j].lat, gpsNodes[j].lon
                );
                
                float rssiDist1 = gpsNodes[i].distanceEstimate;
                float rssiDist2 = gpsNodes[j].distanceEstimate;
                
                results += gpsNodes[i].nodeId + " <-> " + gpsNodes[j].nodeId + ": ";
                results += "GPS=" + String(gpsDistance, 1) + "m ";
                results += "RSSI=" + String(rssiDist1, 1) + "m/" + String(rssiDist2, 1) + "m";
                
                float minExpected = gpsDistance * 0.5;
                float maxExpected = gpsDistance * 2.0;
                float sumRssi = rssiDist1 + rssiDist2;
                
                if (sumRssi >= minExpected && sumRssi <= maxExpected) {
                    results += " ✓\n";
                    validationCount++;
                } else {
                    float error = abs(sumRssi - gpsDistance) / gpsDistance * 100.0;
                    totalError += error;
                    results += " ✗ (error: " + String(error, 0) + "%)\n";
                    validationCount++;
                }
            }
        }
        
        if (validationCount > 0) {
            float avgError = totalError / validationCount;
            results += "Avg error: " + String(avgError, 1) + "% ";
            
            if (avgError < 25.0) {
                results += "(GOOD)\n";
            } else if (avgError < 50.0) {
                results += "(FAIR - consider calibration)\n";
            } else {
                results += "(POOR - calibration needed)\n";
                results += "Run: POST /triangulate/calibrate?mac=<target>&distance=<meters>\n";
            }
        }
        results += "\n";
    }

    // If we only have 2 GPS nodes, we can show GPS-RSSI validation but can't triangulate
    if (gpsNodeCount < 3) {
        results += "Need 1 more GPS node for full triangulation.\n\n";
        results += "\n=== End Triangulation ===\n";
        return results;
    }

    // WE HAVE 3+ GPS NODES - DO TRIANGULATION!
    results += "--- Weighted GPS Trilateration ---\n";
    results += "Using " + String(gpsNodes.size()) + " GPS-equipped nodes\n";
    
    float avgHDOP = getAverageHDOP(gpsNodes);
    results += "Average HDOP: " + String(avgHDOP, 1);
    if (avgHDOP < 2.0) {
        results += " (EXCELLENT)\n\n";
    } else if (avgHDOP < 5.0) {
        results += " (GOOD)\n\n";
    } else if (avgHDOP < 10.0) {
        results += " (MODERATE)\n\n";
    } else {
        results += " (POOR)\n\n";
    }
    
    float estLat = 0.0f, estLon = 0.0f, confidence = 0.0f, solverSigma = 0.0f;
    bool hasRSSI = performWeightedTrilateration(gpsNodes, estLat, estLon, confidence, solverSigma);

    if (hasRSSI) {
        results += "ESTIMATED POSITION (RSSI):\n";
        results += "  Latitude:  " + String(estLat, 6) + "\n";
        results += "  Longitude: " + String(estLon, 6) + "\n";
        results += "  Confidence: " + String(confidence * 100.0, 1) + "%\n";
        results += "  Uncertainty (1-sigma): ±" + String(solverSigma, 1) + "m\n";
        results += "  GDOP: " + String(calculateGDOP(gpsNodes, estLat, estLon), 2) + "\n";
        results += "  Method: Weighted NLLS (Levenberg-Marquardt) + Kalman filtering\n";


        if (gpsNodes.size() >= 1) {
            results += "\n  Position validation:\n";
            for (const auto& node : gpsNodes) {
                float gpsDistToNode = haversineDistance(estLat, estLon, node.lat, node.lon);
                float rssiDist = node.distanceEstimate;
                float error = abs(gpsDistToNode - rssiDist);
                float errorPercent = (error / rssiDist) * 100.0;
                results += "    " + node.nodeId + ": GPS=" + String(gpsDistToNode, 1) +
                        "m RSSI=" + String(rssiDist, 1) + "m ";
                if (errorPercent < 25.0) {
                    results += "✓\n";
                } else {
                    results += "✗ (" + String(errorPercent, 0) + "% error)\n";
                }
            }
        }
        
        const float UERE = 4.0;
        float gpsPositionError = avgHDOP * UERE;
        
        float totalRssiError = 0.0;
        float avgDistance = 0.0;
        float worstSignalQuality = 1.0;
        
        for (const auto &node : gpsNodes) {
            avgDistance += node.distanceEstimate;
            if (node.signalQuality < worstSignalQuality) {
                worstSignalQuality = node.signalQuality;
            }
            float nodeRssiError = node.distanceEstimate * (0.25 + (1.0 - node.signalQuality) * 0.30);
            if (node.isBLE) nodeRssiError *= 1.2;
            totalRssiError += nodeRssiError * nodeRssiError;
        }
        avgDistance /= gpsNodes.size();
        float rssiDistanceError = sqrt(totalRssiError / gpsNodes.size());
        
        float geometricError = 0.0;
        if (gpsNodes.size() == 3) {
            float x1 = gpsNodes[0].lat, y1 = gpsNodes[0].lon;
            float x2 = gpsNodes[1].lat, y2 = gpsNodes[1].lon;
            float x3 = gpsNodes[2].lat, y3 = gpsNodes[2].lon;
            float area = abs((x1*(y2-y3) + x2*(y3-y1) + x3*(y1-y2)) / 2.0);
            float areaMeters = area * 111000.0 * 111000.0;
            
            if (areaMeters < 100.0) geometricError = avgDistance * 0.5;
            else if (areaMeters < 500.0) geometricError = avgDistance * 0.25;
            else if (areaMeters < 1000.0) geometricError = avgDistance * 0.15;
            else geometricError = avgDistance * 0.05;
        } else {
            geometricError = avgDistance * 0.10 / sqrt(gpsNodes.size() - 2);
        }
        
        auto localMaxIt = std::max_element(nodeSyncStatus.begin(), nodeSyncStatus.end(),
            [](const NodeSyncStatus& a, const NodeSyncStatus& b) {
                return a.millisOffset < b.millisOffset;
            });
        float localMaxOffsetMs = (localMaxIt != nodeSyncStatus.end()) ? localMaxIt->millisOffset : 0;
        float syncError = (localMaxOffsetMs / 1000.0) * avgDistance * 0.3;
        float calibError = pathLoss.calibrated ? 0.0 : (avgDistance * 0.15);
        
        float uncertainty = sqrt(
            gpsPositionError * gpsPositionError +
            rssiDistanceError * rssiDistanceError +
            geometricError * geometricError +
            syncError * syncError +
            calibError * calibError
        );
        
        float cep = uncertainty * 0.59;
        
        results += "  Uncertainty: ±" + String(cep, 1) + "m\n";
        results += "  Uncertainty (95%): ±" + String(uncertainty, 1) + "m\n";
        results += "  Error budget: GPS=" + String(gpsPositionError, 1) + "m RSSI=" + 
                String(rssiDistanceError, 1) + "m Geom=" + String(geometricError, 1) + "m\n";
        results += "  Peer link: " + String(syncVerified ? "OK" : "degraded") + "\n";
        results += "  GPS Quality: " + String(avgHDOP < 2.0 ? "Excellent" :
                                            (avgHDOP < 5.0 ? "Good" : 
                                            (avgHDOP < 10.0 ? "Moderate" : "Poor"))) + "\n\n";
        
        String mapsUrl = "https://www.google.com/maps?q=" + String(estLat, 6) + "," + String(estLon, 6);
        results += "  Maps: " + mapsUrl + "\n";
    } else {
        results += "TRILATERATION FAILED\n";
        results += "Reason: Poor geometry or signal quality\n";
        results += "Average HDOP: " + String(avgHDOP, 1) + " (>10.0 = poor)\n\n";
        results += "Suggestions:\n";
        results += "  • Reposition nodes (120 degree separation ideal)\n";
        results += "  • Improve with more runtime\n";
        results += "  • Add more GPS nodes\n";
    }

    results += "\n=== End Triangulation ===\n";
    return results;

}


void disciplineRTCFromGPS() {
    if (!rtcAvailable || !gpsValid) return;
    if (!gps.date.isValid() || !gps.time.isValid()) return;
    if (triangulationActive) return;
    if (!gpsDateMatchesTime()) return;

    if (rtcMutex == nullptr) return;
    if (xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    
    DateTime rtcTime = rtc.now();
    time_t rtcEpoch = rtcTime.unixtime();
    
    xSemaphoreGive(rtcMutex);
    
    int year = gps.date.year();
    int month = gps.date.month();
    int day = gps.date.day();
    int hour = gps.time.hour();
    int minute = gps.time.minute();
    int second = gps.time.second();
    int centisecond = gps.time.centisecond();  // 0-99, 10ms precision

    if (year < 2020 || year > 2050) return;
    if (month < 1 || month > 12) return;
    if (day < 1 || day > 31) return;
    if (hour > 23 || minute > 59 || second > 59) return;

    DateTime gpsUtcTime(year, month, day, hour, minute, second);
    updateLocalTZFromGPS();
    time_t gpsEpoch = gpsUtcTime.unixtime();
    DateTime gpsTime(gpsEpoch);

    // GPS time with centisecond precision (10ms)
    int64_t gpsEpochMicros = ((int64_t)gpsEpoch * 1000000LL) + (centisecond * 10000);

    int32_t offset = (int32_t)(gpsEpoch - rtcEpoch);

    if (abs(offset) > 2) {
        if (xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            rtc.adjust(gpsTime);
            xSemaphoreGive(rtcMutex);

            // Recalibrate boot-to-epoch offset with centisecond precision
            int64_t bootMicros = esp_timer_get_time();
            portENTER_CRITICAL(&s_triCfgMux);
            clockDiscipline.bootToEpochOffsetMicros = gpsEpochMicros - (int64_t)bootMicros;
            clockDiscipline.offsetCalibrated = true;
            clockDiscipline.disciplineCount = 0;
            clockDiscipline.converged = false;
            portEXIT_CRITICAL(&s_triCfgMux);

            Serial.printf("[DISCIPLINE] Large correction: %ds, offset calibrated (cs=%d)\n", offset, centisecond);
        }
    } else if (!clockDiscipline.offsetCalibrated) {
        // Calibrate offset on first GPS sync with centisecond precision
        int64_t bootMicros = esp_timer_get_time();
        portENTER_CRITICAL(&s_triCfgMux);
        clockDiscipline.bootToEpochOffsetMicros = gpsEpochMicros - (int64_t)bootMicros;
        clockDiscipline.offsetCalibrated = true;
        portEXIT_CRITICAL(&s_triCfgMux);
        Serial.printf("[DISCIPLINE] Boot-to-epoch offset calibrated (cs=%d)\n", centisecond);
    } else if (abs(offset) <= 1) {
        // Small drift - update offset without adjusting RTC
        int64_t bootMicros = esp_timer_get_time();
        portENTER_CRITICAL(&s_triCfgMux);
        clockDiscipline.bootToEpochOffsetMicros = gpsEpochMicros - (int64_t)bootMicros;

        if (clockDiscipline.lastDiscipline > 0) {
            uint32_t elapsed = millis() - clockDiscipline.lastDiscipline;

            if (abs(offset) == 1) {
                clockDiscipline.driftRate = (float)offset / (elapsed / 1000.0);
                clockDiscipline.disciplineCount++;

                if (clockDiscipline.disciplineCount >= 3) {
                    clockDiscipline.converged = true;
                }
            } else {
                clockDiscipline.disciplineCount++;
            }
        }
        clockDiscipline.lastDiscipline = millis();
        portEXIT_CRITICAL(&s_triCfgMux);
    }
}

int64_t getCorrectedMicroseconds() {
    portENTER_CRITICAL(&s_triCfgMux);
    ClockDiscipline cd = clockDiscipline;
    portEXIT_CRITICAL(&s_triCfgMux);

    // Get Unix timestamp with microsecond precision for timing synchronization
    if (!rtcAvailable || rtcMutex == nullptr || !cd.offsetCalibrated) {
        // Fallback to boot-relative microseconds if no RTC or not calibrated
        int64_t currentMicros = esp_timer_get_time();
        if (cd.converged && cd.lastDiscipline > 0) {
            uint32_t elapsedMs = millis() - cd.lastDiscipline;
            int64_t correction = (int64_t)(cd.driftRate * elapsedMs * 1000.0);
            return (int64_t)currentMicros - correction;
        }
        return (int64_t)currentMicros;
    }

    // Use calibrated boot-to-epoch offset to convert micros() to Unix timestamp
    int64_t bootMicros = esp_timer_get_time();
    int64_t unixTimestampMicros = (int64_t)bootMicros + cd.bootToEpochOffsetMicros;

    // Apply drift correction if converged
    if (cd.converged && cd.lastDiscipline > 0) {
        uint32_t elapsedMs = millis() - cd.lastDiscipline;
        int64_t correction = (int64_t)(cd.driftRate * elapsedMs * 1000.0);
        unixTimestampMicros -= correction;
    }

    return unixTimestampMicros;
}

struct CalibParams {
    uint8_t macBytes[6];
    float distance;
};

static bool calibMeanRssi(const std::vector<int8_t> &samples, float &mean) {
    if (samples.size() < 10) return false;
    mean = std::accumulate(samples.begin(), samples.end(), 0.0f) / samples.size();
    return true;
}

static void calibrationTask(void *parameter) {
    CalibParams* params = static_cast<CalibParams*>(parameter);
    uint8_t macBytes[6];
    memcpy(macBytes, params->macBytes, 6);
    float knownDistance = params->distance;
    delete params;

    Serial.printf("[CALIB] Collecting Wi-Fi and BLE samples for 30 s, target at %.1f m\n", knownDistance);

    std::vector<int8_t> wifiSamples;
    std::vector<int8_t> bleSamples;

    if (!pBLEScan) initBLEOnce();
    NimBLEScan* pScan = pBLEScan;
    if (pScan) {
        pScan->setActiveScan(true);
        pScan->setInterval(100);
        pScan->setWindow(99);
    }

    radioStartListScan();

    uint8_t wifiChannel = 0;
    bool firstPass = true;
    bool bleSeen = false;
    uint32_t startTime = millis();
    while (millis() - startTime < 30000 && !stopRequested.load()) {
        if (firstPass || wifiChannel) {
            WiFi.setScanTimeout(wifiChannel ? AH_SCAN_TIMEOUT_MS : AH_SWEEP_TIMEOUT_MS);
            int n = WiFi.scanNetworks(false, false, false, rfConfig.wifiChannelTime, wifiChannel);
            for (int i = 0; i < n; i++) {
                if (memcmp(WiFi.BSSID(i), macBytes, 6) != 0) continue;
                wifiSamples.push_back((int8_t)WiFi.RSSI(i));
                if (wifiChannel == 0) wifiChannel = (uint8_t)WiFi.channel(i);
            }
            WiFi.scanDelete();
        }

        if (pScan && (firstPass || !wifiChannel || bleSeen)) {
            NimBLEScanResults results = pScan->getResults(1000, false);
            for (int i = 0; i < results.getCount(); i++) {
                const NimBLEAdvertisedDevice* device = results.getDevice(i);
                uint8_t deviceMac[6];
                if (!parseMac6(String(device->getAddress().toString().c_str()), deviceMac)) continue;
                if (memcmp(deviceMac, macBytes, 6) != 0) continue;
                bleSeen = true;
                int8_t rssi = device->getRSSI();
                if (rssi <= -10) bleSamples.push_back(rssi);
            }
            pScan->clearResults();
        }
        firstPass = false;
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    radioStopListScan();

    String result;
    if (stopRequested.load()) {
        result = "STOPPED";
        Serial.println("[CALIB] Stopped before completion, calibration unchanged");
    } else {
        float wifiMean = NAN, bleMean = NAN;
        bool wifiOk = calibMeanRssi(wifiSamples, wifiMean);
        bool bleOk = calibMeanRssi(bleSamples, bleMean);
        Serial.printf("[CALIB] Samples: Wi-Fi %u, BLE %u (need 10)\n",
                      (unsigned)wifiSamples.size(), (unsigned)bleSamples.size());
        if (wifiOk || bleOk) {
            const float newWifi = wifiOk ? wifiMean : NAN;
            const float newBle = bleOk ? bleMean : NAN;
            prefs.putFloat("calDist", knownDistance);
            prefs.putFloat("calWifi", newWifi);
            prefs.putFloat("calBle", newBle);
            portENTER_CRITICAL(&s_triCfgMux);
            s_calDist = knownDistance;
            s_calWifiRssi = newWifi;
            s_calBleRssi = newBle;
            applyCalibration();
            const float r0Wifi = pathLoss.rssi0_wifi;
            const float r0Ble = pathLoss.rssi0_ble;
            portEXIT_CRITICAL(&s_triCfgMux);
            saveConfiguration();
            result = "WIFI=" + (wifiOk ? String(r0Wifi, 1) : String("NONE")) +
                     ":BLE=" + (bleOk ? String(r0Ble, 1) : String("NONE"));
            Serial.printf("[CALIB] Calibrated: %s (RSSI0 dBm at 1 m)\n", result.c_str());
        } else {
            result = "FAILED";
            Serial.println("[CALIB] Not enough samples, calibration unchanged");
        }
    }
    sendToSerial1(getNodeId() + ": CALIBRATE_DONE:" + result, true);

    scanning = false;
    calibrationTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

bool calibratePathLoss(const String &targetMac, float knownDistance, String *err) {
    uint8_t macBytes[6];
    if (!parseMac6(targetMac, macBytes) || !(knownDistance >= 0.5f && knownDistance <= 100.0f)) {
        if (err) *err = "INVALID";
        return false;
    }
    if (calibrationTaskHandle || scanning.load() || workerTaskHandle || blueTeamTaskHandle || triangulationActive.load()) {
        if (err) *err = "BUSY";
        return false;
    }

    CalibParams* params = new CalibParams();
    memcpy(params->macBytes, macBytes, 6);
    params->distance = knownDistance;

    stopRequested = false;
    scanning = true;
    if (ahCreateTask(calibrationTask, "calibrate", 8192, static_cast<void*>(params), 1,
                     &calibrationTaskHandle, 1) != pdPASS) {
        scanning = false;
        delete params;
        if (err) *err = "FAILED";
        return false;
    }
    return true;
}

void calibrationReset() {
    portENTER_CRITICAL(&s_triCfgMux);
    s_calDist = 0.0f;
    s_calWifiRssi = NAN;
    s_calBleRssi = NAN;
    portEXIT_CRITICAL(&s_triCfgMux);
    for (const char *k : {"calDist", "calWifi", "calBle"}) {
        if (prefs.isKey(k)) prefs.remove(k);
    }
    setRFEnvironment(currentRFEnvironment);
    saveConfiguration();
}

void calibrationLoad() {
    const float dist = prefsGetFloat("calDist", 0.0f);
    const float wifi = prefsGetFloat("calWifi", NAN);
    const float ble = prefsGetFloat("calBle", NAN);
    portENTER_CRITICAL(&s_triCfgMux);
    s_calDist = dist;
    s_calWifiRssi = wifi;
    s_calBleRssi = ble;
    applyCalibration();
    const bool calibrated = pathLoss.calibrated;
    const bool wifiCal = adaptivePathLoss.wifi_calibrated;
    const bool bleCal = adaptivePathLoss.ble_calibrated;
    const float r0Wifi = pathLoss.rssi0_wifi;
    const float r0Ble = pathLoss.rssi0_ble;
    portEXIT_CRITICAL(&s_triCfgMux);
    if (calibrated) {
        Serial.printf("[CALIB] Loaded calibration: %.1f m, RSSI0 Wi-Fi %s, BLE %s\n", dist,
                      wifiCal ? String(r0Wifi, 1).c_str() : "none",
                      bleCal ? String(r0Ble, 1).c_str() : "none");
    }
}

// cppcheck-suppress unusedFunction // called from triangulation_web.cpp in the full tree
void calibrationSnapshot(float &dist, float &wifiRssi, float &bleRssi, float &rssi0Wifi, float &rssi0Ble) {
    portENTER_CRITICAL(&s_triCfgMux);
    dist = s_calDist;
    wifiRssi = s_calWifiRssi;
    bleRssi = s_calBleRssi;
    rssi0Wifi = pathLoss.rssi0_wifi;
    rssi0Ble = pathLoss.rssi0_ble;
    portEXIT_CRITICAL(&s_triCfgMux);
}

void processMeshTimeSyncWithDelay(const String &senderId, const String &message, uint32_t rxMicros) {
    (void)rxMicros;
    int firstColon = message.indexOf(':', 14);
    if (firstColon < 0) return;
    int secondColon = message.indexOf(':', firstColon + 1);
    if (secondColon < 0) return;

    time_t senderTime = strtoul(message.substring(14, firstColon).c_str(), nullptr, 10);
    uint32_t senderStamp = strtoul(message.substring(secondColon + 1).c_str(), nullptr, 10);

    if (xSemaphoreTake(rtcMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    DateTime now = rtc.now();
    time_t myTime = now.unixtime();
    xSemaphoreGive(rtcMutex);

    int64_t myMicros = getCorrectedMicroseconds();
    uint16_t mySubsec = (myMicros % 1000000) / 10000;

    Serial.printf("[SYNC] %s: req offset=%lds\n", senderId.c_str(), (long)(myTime - senderTime));

    String response = getNodeId() + ": TIME_SYNC_RESP:" +
                    String((unsigned long)myTime) + ":" +
                    String(mySubsec) + ":" +
                    String((unsigned long)senderStamp);

    sendToSerial1(response, false);
}


// Adaptive path loss calibrated for 6 dBi RX antenna, indoor environment default
AdaptivePathLoss adaptivePathLoss = {
    -27.0,                             // rssi0_wifi (dBm @ 1m, 6dBi antenna)
    -67.0,                             // rssi0_ble (dBm @ 1m, most devices TX 0 to -8dBm)
    3.2,                               // n_wifi (indoor path loss exponent)
    3.0,                               // n_ble (indoor path loss exponent, research: 2.0-4.0)
    false,                             // wifi_calibrated
    false,                             // ble_calibrated
    0                                  // lastUpdate
};

#if defined(AH_SELFTEST) && AH_SELFTEST
void selftestTriState() {
    std::lock_guard<std::mutex> lock(triangulationMutex);
    Serial.printf("[SELFTEST] tri sync=%u propdelay=%u active=%d waiting=%d rtc=%d us32=%lu\n", (unsigned)nodeSyncStatus.size(),
                  (unsigned)nodePropagationDelays.size(), triangulationActive.load() ? 1 : 0,
                  waitingForFinalReports ? 1 : 0, rtcAvailable ? 1 : 0,
                  (unsigned long)(getCorrectedMicroseconds() & 0xFFFFFFFF));
}
#endif

