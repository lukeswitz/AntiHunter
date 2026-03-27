#include "radar.h"
#include "scanner.h"
#include "hardware.h"
#include "network.h"
#include "traffic_baseline.h"
#include <ArduinoJson.h>
#include <Preferences.h>
#include <atomic>

// UART2 does not exist on ESP32-C5 (only UART0 + UART1 + LP_UART).
// On C5 we borrow UART1 from GPS for radar; on S3 UART2 is free.
#ifdef ARDUINO_XIAO_ESP32C5
HardwareSerial RadarSerial(1);
#else
HardwareSerial RadarSerial(2);
#endif
HLK_LD2451     sensor(&RadarSerial);

RadarSample              latestSample;
SemaphoreHandle_t        latestSampleMutex;

RadarState               radarState = RadarState::IDLE;
SemaphoreHandle_t        scanTriggerSemaphore;
SemaphoreHandle_t        scanStopSemaphore;

static const size_t      RADAR_LOG_SIZE = 128;
std::vector<RadarLogRow> radarLog(RADAR_LOG_SIZE);
size_t                   radarLogHead    = 0;
bool                     radarLogWrapped = false;

RadarStats               radarStats      = {};
SemaphoreHandle_t        radarStatsMutex;

float    kdist              = 1.0f;
float    alarmDistM         = 50.0f;
float    alarmSpeedMps      = 5.0f;
float    alarmAngleDeg      = 90.0f;   // half-angle threshold; 90.0 = any angle triggers
uint8_t  filterTargetClass  = 0;        // 0=any, 1=PERSON only, 2=VEHICLE only

std::atomic<uint32_t> radarTriggerT{0};  // set at IDLE->TRIGGERED; read by scanner.cpp for CAND correlation

AsyncWebSocket radarWs("/ws");

static const uint32_t LINGER_MS = 3000;
static uint32_t       lingerStart = 0;

// ---- Stateful multi-factor target classifier ----
static const int   CLS_HIST   = 12;
static const float VOTE_DECAY = 0.75f;
static const int   CLS_COUNT  = 3;   // indices match TargetClass enum values

static float spdHist[CLS_HIST];
static float angHist[CLS_HIST];
static int   clsHistHead  = 0;
static int   clsHistCount = 0;
static float classVotes[CLS_COUNT];

static void resetClassifier() {
    clsHistHead  = 0;
    clsHistCount = 0;
    memset(classVotes, 0, sizeof(classVotes));
}

static void pushHistory(float spdKmh, float angDeg) {
    spdHist[clsHistHead] = spdKmh;
    angHist[clsHistHead] = angDeg;
    clsHistHead = (clsHistHead + 1) % CLS_HIST;
    if (clsHistCount < CLS_HIST) clsHistCount++;
}

static float histVariance(const float *buf, int head, int count) {
    if (count < 2) return 0.0f;
    float sum = 0.0f, sum2 = 0.0f;
    for (int i = 0; i < count; i++) {
        float v = buf[(head - count + i + CLS_HIST) % CLS_HIST];
        sum += v; sum2 += v * v;
    }
    const float mean = sum / count;
    return sum2 / count - mean * mean;
}

static TargetClass classifyTarget(const RadarSample &s) {
    const float kmh = s.speed_mps * 3.6f;
    const float snr = isnan(s.snr) ? 0.0f : s.snr;

    // Noise gate: SNR < 3 or max-uint8 speed (255 km/h) = corrupt frame
    if (snr < 3.0f || kmh >= 254.0f) return TargetClass::UNKNOWN;

    pushHistory(kmh, isnan(s.angle_deg) ? 0.0f : s.angle_deg);

    // Variance over history detects gait oscillation vs steady cruise
    const float spdVar    = histVariance(spdHist, clsHistHead, clsHistCount);
    const float angVar    = histVariance(angHist, clsHistHead, clsHistCount);
    const float spdVarN   = fminf(spdVar / 25.0f, 1.0f);  // 5 km/h std -> 1.0
    const float angVarN   = fminf(angVar / 25.0f, 1.0f);
    const float stability = 1.0f - spdVarN;

    // Per-class speed evidence (0-1)
    float ev[CLS_COUNT] = {};
    // PERSON: peak 0-8 km/h, rolls off to 0 at 20 km/h
    ev[(int)TargetClass::PERSON]  = (kmh <=  8.0f) ? 1.0f :
                                    (kmh <= 20.0f)  ? (20.0f - kmh) / 12.0f : 0.0f;
    // VEHICLE: ramps in above 15 km/h
    ev[(int)TargetClass::VEHICLE] = (kmh >= 15.0f) ? fminf(1.0f, (kmh - 15.0f) / 30.0f) : 0.0f;

    // Variance modifiers (meaningful once we have history)
    if (clsHistCount >= 4) {
        ev[(int)TargetClass::PERSON]  *= 1.0f + spdVarN * 0.6f + angVarN * 0.6f;
        ev[(int)TargetClass::VEHICLE] *= 1.0f + stability * 0.5f;
    }

    // Distance modifiers
    if (!isnan(s.distance_m)) {
        if (s.distance_m < 5.0f) ev[(int)TargetClass::VEHICLE] *= 0.3f;
    }

    // SNR confidence: high-SNR readings carry more weight
    const float snrConf = fminf(snr / 8.0f, 1.0f);
    for (int i = 0; i < CLS_COUNT; i++) ev[i] *= snrConf;

    // Decay votes and accumulate evidence (sticky state — single spike cannot flip class)
    for (int i = 0; i < CLS_COUNT; i++)
        classVotes[i] = classVotes[i] * VOTE_DECAY + ev[i];

    // Winner = argmax (skip UNKNOWN=0)
    int   best  = (int)TargetClass::UNKNOWN;
    float bestV = 0.0f;
    for (int i = 1; i < CLS_COUNT; i++) {
        if (classVotes[i] > bestV) { bestV = classVotes[i]; best = i; }
    }
    return static_cast<TargetClass>(best);
}

static RadarSample buildSample(const LD2451::vehicleTarget_t &t) {
    RadarSample s;
    s.t_ms       = millis();
    s.distance_m = (float)t.distance * kdist;   // uint8_t metres * 1.0f
    s.speed_mps  = t.speed / 3.6f;              // km/h -> m/s
    s.angle_deg  = (float)t.angle;              // already -0x80 adjusted by library
    s.snr        = (float)t.snr;
    s.direction  = (t.direction == 1) ? 1 : -1; // 1=towards, 0=away->-1
    s.alarm      = (s.direction == 1 &&
                    s.distance_m <= alarmDistM &&
                    s.speed_mps  >= alarmSpeedMps &&
                    fabsf(s.angle_deg) <= alarmAngleDeg);
    return s;
}

void radarLogPush(const RadarSample &s) {
    RadarLogRow row;
    row.t_ms  = s.t_ms;
    row.d     = s.distance_m;
    row.v     = s.speed_mps;
    row.a     = s.angle_deg;
    row.snr   = s.snr;
    row.dir   = s.direction;
    row.alarm = s.alarm;
    radarLog[radarLogHead] = row;
    if (++radarLogHead >= RADAR_LOG_SIZE) {
        radarLogHead    = 0;
        radarLogWrapped = true;
    }
}

void broadcastRadarSample(const RadarSample &s) {
    StaticJsonDocument<256> doc;
    doc["t"]     = s.t_ms;
    doc["d"]     = s.distance_m;
    doc["v"]     = s.speed_mps;
    doc["a"]     = s.angle_deg;
    doc["snr"]   = s.snr;
    doc["dir"]   = s.direction;
    doc["alarm"] = s.alarm;
    doc["cls"]   = static_cast<uint8_t>(s.targetClass);
    doc["state"] = (radarState == RadarState::TRIGGERED) ? "triggered" :
                   (radarState == RadarState::LINGER)    ? "linger"    : "idle";
    String msg;
    serializeJson(doc, msg);
    radarWs.textAll(msg);
}

String getRadarDiagLine() {
    RadarSample s;
    if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        s = latestSample;
        xSemaphoreGive(latestSampleMutex);
    }
    const char *st = (radarState == RadarState::TRIGGERED) ? "TRIGGERED" :
                     (radarState == RadarState::LINGER)    ? "LINGER"    : "IDLE";
    char buf[128];
    snprintf(buf, sizeof(buf),
        "Radar: %s d=%.0fm v=%.1fm/s a=%.0fdeg dir=%s alarm=%s",
        st,
        isnan(s.distance_m) ? 0.0f : s.distance_m,
        isnan(s.speed_mps)  ? 0.0f : s.speed_mps,
        isnan(s.angle_deg)  ? 0.0f : s.angle_deg,
        s.direction > 0 ? "towards" : "away",
        s.alarm ? "YES" : "no");
    return String(buf);
}

static void radarBridgeTask(void *param) {
    for (;;) {
        bool hasTargets = sensor.waitForDetection(100);

        if (!hasTargets) {
            baselineTick();
            if (radarState == RadarState::TRIGGERED) {
                radarState = RadarState::LINGER;
                lingerStart = millis();
            } else if (radarState == RadarState::LINGER) {
                if (millis() - lingerStart >= LINGER_MS) {
                    radarState = RadarState::IDLE;
                    xSemaphoreGive(scanStopSemaphore);
                    resetClassifier();
                    // Signal UI to clear the live display — task normally only
                    // broadcasts when hasTargets, so send one d=0 idle message.
                    RadarSample cleared = {};
                    cleared.t_ms = millis();
                    broadcastRadarSample(cleared);
                }
            }
            continue;
        }

        auto raw = sensor.getTargets();  // clears internal buffer
        if (raw.empty()) continue;
        Serial.printf("[RADAR] %u target(s)\n", (unsigned)raw.size());
        for (auto &t : raw) {
            Serial.printf("  dist=%um spd=%ukm/h angle=%ddeg dir=%s snr=%u\n",
                (unsigned)t.distance,
                (unsigned)t.speed,
                (int)(t.angle),
                t.direction == 1 ? "towards" : "away",
                (unsigned)t.snr);
        }

        bool newTrigger = false;
        if (radarState == RadarState::IDLE) {
            radarState = RadarState::TRIGGERED;
            xSemaphoreGive(scanTriggerSemaphore);
            newTrigger = true;  // feed baseline once per trigger window after best is built
        } else if (radarState == RadarState::LINGER) {
            radarState = RadarState::TRIGGERED;
        }

        RadarSample best;
        best.distance_m = INFINITY;
        bool gotAlarm = false;

        for (auto &t : raw) {
            if (t.snr == 0) continue;
            RadarSample s = buildSample(t);
            if (s.speed_mps > 30.0f) continue;  // > 108 km/h is sensor noise
            radarLogPush(s);
            if (s.alarm) gotAlarm = true;
            if (s.direction == 1 && s.distance_m < best.distance_m) {
                best = s;
            } else if (!isfinite(best.distance_m)) {
                best = s;
            }
        }
        if (!isfinite(best.distance_m)) continue;  // all targets were SNR=0 noise
        best.alarm       = gotAlarm;
        best.targetClass = classifyTarget(best);
        // Suppress alarm if target class doesn't match the configured filter
        if (filterTargetClass != 0 &&
            best.targetClass != static_cast<TargetClass>(filterTargetClass))
            best.alarm = false;
        if (newTrigger) {
            radarTriggerT.store(best.t_ms);
            baselineFeedRadar(best);  // once per trigger window
        }

        if (xSemaphoreTake(latestSampleMutex, pdMS_TO_TICKS(10)) == pdTRUE) {
            latestSample = best;
            xSemaphoreGive(latestSampleMutex);
        }

        if (xSemaphoreTake(radarStatsMutex, pdMS_TO_TICKS(10)) == pdTRUE) {
            radarStats.totalDetections++;
            if (best.alarm) {
                radarStats.alarmCount++;
                radarStats.lastAlarmMs = best.t_ms;
            }
            if (best.speed_mps > radarStats.maxSpeedMps)
                radarStats.maxSpeedMps = best.speed_mps;
            if (best.distance_m < radarStats.minDistM || radarStats.minDistM == 0)
                radarStats.minDistM = best.distance_m;
            xSemaphoreGive(radarStatsMutex);
        }

        broadcastRadarSample(best);
        if (newTrigger) sendRadarDetect(best);
    }
}

void initializeRadar() {
    extern Preferences prefs;

    if (!latestSampleMutex)    latestSampleMutex    = xSemaphoreCreateMutex();
    if (!radarStatsMutex)      radarStatsMutex      = xSemaphoreCreateMutex();
    if (!scanTriggerSemaphore) scanTriggerSemaphore = xSemaphoreCreateBinary();
    if (!scanStopSemaphore)    scanStopSemaphore    = xSemaphoreCreateBinary();

    kdist              = prefs.getFloat("rKdist",     1.0f);
    alarmDistM         = prefs.getFloat("rAlarmDist", 50.0f);
    alarmSpeedMps      = prefs.getFloat("rAlarmSpd",   5.0f);
    alarmAngleDeg      = prefs.getFloat("rAlarmAng",  90.0f);
    filterTargetClass  = prefs.getUChar("rFilterCls",  0);

    // C5: no UART2 — UART1 borrowed from GPS (GPS.end() releases it).
    // GPIO5 (MTDO, A4 back-pad) = sensor TX → our RX
    // GPIO4 (MTCK, A3 back-pad) = sensor RX → our TX
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    {
        extern HardwareSerial GPS;
        GPS.end();
    }
#endif
    // Passive raw dump: hold object in front of sensor.
    // Find the pin where bytes flow — structure means correct baud.
    // No header matching. Just count and display raw bytes.
    const int candidates[][2] = {{12,11},{11,12},{5,4},{4,5}};
    for (auto &pins : candidates) {
        int rx = pins[0], tx = pins[1];
        RadarSerial.end();
        delay(50);
        RadarSerial.begin(115200, SERIAL_8N1, rx, tx);
        delay(500);  // 500ms passive window
        uint8_t buf[64];
        int n = 0;
        while (RadarSerial.available() && n < 64) buf[n++] = RadarSerial.read();
        Serial.printf("[RADAR RAW] RX=GPIO%d: %d bytes  ", rx, n);
        for (int i = 0; i < n; i++) Serial.printf("%02X ", buf[i]);
        if (n == 0) Serial.print("(none)");
        Serial.println();
    }

    Serial.printf("[RADAR] Starting sensor RX=GPIO%d TX=GPIO%d @ 115200\n",
                  RADAR_RX_PIN, RADAR_TX_PIN);
    RadarSerial.end();
    delay(50);
    RadarSerial.setRxBufferSize(1024);  // sensor emits continuous data; default 256 overflows during scans
    sensor.begin(115200, SERIAL_8N1, RADAR_RX_PIN, RADAR_TX_PIN);

    // Wait for library's initParamsTask to finish reading sensor config
    vTaskDelay(pdMS_TO_TICKS(500));

    sensor.setDetectionParameters(
        prefs.getUChar("rMaxDist",  80),
        prefs.getUChar("rDir",       2),   // 2 = both directions
        prefs.getUChar("rMinSpd",    5),   // km/h
        prefs.getUChar("rDelay",     1));

    sensor.setSensitivityParameters(
        prefs.getUChar("rTrigger",   1),
        prefs.getUChar("rSnr",       4));

#if defined(CONFIG_IDF_TARGET_ESP32C5)
    xTaskCreatePinnedToCore(radarBridgeTask, "radarBridge", 4096, nullptr, 5, nullptr, 0);
#else
    xTaskCreatePinnedToCore(radarBridgeTask, "radarBridge", 4096, nullptr, 5, nullptr, 1);
#endif
}
