#include "radar.h"
#include "scanner.h"
#include "hardware.h"
#include <ArduinoJson.h>
#include <Preferences.h>
#include <atomic>

// Stubs to satisfy linker — network.cpp + scanner.cpp still reference these
// (added post-aa435b7). Safe defaults; reverted radar code ignores them.
std::atomic<uint32_t> radarTriggerT{0};
float    alarmAngleDeg      = 90.0f;
uint8_t  filterTargetClass  = 0;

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

static const size_t      RADAR_LOG_SIZE = 512;
std::vector<RadarLogRow> radarLog(RADAR_LOG_SIZE);
size_t                   radarLogHead    = 0;
bool                     radarLogWrapped = false;

RadarStats               radarStats      = {};
SemaphoreHandle_t        radarStatsMutex;

float kdist         = 1.0f;
float alarmDistM    = 50.0f;
float alarmSpeedMps = 5.0f;

AsyncWebSocket radarWs("/ws");

static const uint32_t LINGER_MS = 3000;
static uint32_t       lingerStart = 0;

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
                    s.speed_mps  >= alarmSpeedMps);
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
            if (radarState == RadarState::TRIGGERED) {
                radarState = RadarState::LINGER;
                lingerStart = millis();
            } else if (radarState == RadarState::LINGER) {
                if (millis() - lingerStart >= LINGER_MS) {
                    radarState = RadarState::IDLE;
                    xSemaphoreGive(scanStopSemaphore);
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

        if (radarState == RadarState::IDLE) {
            radarState = RadarState::TRIGGERED;
            xSemaphoreGive(scanTriggerSemaphore);
        } else if (radarState == RadarState::LINGER) {
            radarState = RadarState::TRIGGERED;
        }

        RadarSample best;
        best.distance_m = INFINITY;
        bool gotAlarm = false;

        for (auto &t : raw) {
            RadarSample s = buildSample(t);
            radarLogPush(s);
            if (s.alarm) gotAlarm = true;
            if (s.direction == 1 && s.distance_m < best.distance_m) {
                best = s;
            } else if (!isfinite(best.distance_m)) {
                best = s;
            }
        }
        best.alarm = gotAlarm;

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
    }
}

void initializeRadar() {
    extern Preferences prefs;

    latestSampleMutex    = xSemaphoreCreateMutex();
    radarStatsMutex      = xSemaphoreCreateMutex();
    scanTriggerSemaphore = xSemaphoreCreateBinary();
    scanStopSemaphore    = xSemaphoreCreateBinary();

    kdist         = prefs.getFloat("rKdist",     1.0f);
    alarmDistM    = prefs.getFloat("rAlarmDist", 50.0f);
    alarmSpeedMps = prefs.getFloat("rAlarmSpd",   5.0f);

    // C5: no UART2 — UART1 borrowed from GPS (GPS.end() releases it).
    // GPIO5 (MTDO, A4 back-pad) = sensor TX → our RX
    // GPIO4 (MTCK, A3 back-pad) = sensor RX → our TX
#if defined(CONFIG_IDF_TARGET_ESP32C5)
    {
        extern HardwareSerial GPS;
        GPS.end();
    }
#endif
    // Pins confirmed: sensor TX -> GPIO12 (idle frame F4F3F2F1 00 00 F8F7F6F5 captured).
    // Direct init at hardware.h defaults (RX=GPIO12, TX=GPIO11, 115200).
    Serial.printf("[RADAR] Starting sensor RX=GPIO%d TX=GPIO%d @ 115200\n",
                  RADAR_RX_PIN, RADAR_TX_PIN);
    RadarSerial.end();
    delay(50);
    RadarSerial.setRxBufferSize(1024);
    // Library-driven init. WiFi-AP-only mode (network.cpp) keeps GPIO12 clean.
    sensor.begin(115200, SERIAL_8N1, RADAR_RX_PIN, RADAR_TX_PIN);

    vTaskDelay(pdMS_TO_TICKS(500));

    sensor.setDetectionParameters(
        prefs.getUChar("rMaxDist",  80),
        prefs.getUChar("rDir",       2),
        prefs.getUChar("rMinSpd",    5),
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

// Stale closing brace removed by edit; original duplicate skipped.
namespace { struct _radarInitGuard {}; }
static void _radar_unused() {
    {
        uint8_t buf[256];
        int n = 0;
        while (RadarSerial.available() && n < (int)sizeof(buf)) buf[n++] = RadarSerial.read();
        int hdrs = 0;
        for (int i = 0; i + 3 < n; i++) {
            uint32_t w = (uint32_t)buf[i]<<24 | (uint32_t)buf[i+1]<<16 | (uint32_t)buf[i+2]<<8 | buf[i+3];
            if (w == 0xF4F3F2F1) hdrs++;
        }
        Serial.printf("[RADAR] post-begin sniff: %d bytes, %d target hdrs  hex:", n, hdrs);
        for (int i = 0; i < n && i < 64; i++) Serial.printf(" %02X", buf[i]);
        if (n > 64) Serial.print(" ...");
        Serial.println();
    }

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
