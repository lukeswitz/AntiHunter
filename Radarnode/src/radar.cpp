// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "radar.h"
#include "tri.h"
#include "traffic_baseline.h"
#include "scanner.h"
#include "hardware.h"
#include <ArduinoJson.h>
#include <Preferences.h>
#include <atomic>

void sendRadarDetect(const RadarSample &s);

std::atomic<uint32_t> radarTriggerT{0};
// Alarm gates set by RADAR_CONFIG / POST /api/radar/config; applied in alarmFor().
float    alarmAngleDeg      = 90.0f;  // |angle| beyond this does not alarm
float    radarHeadingDeg    = -1.0f;
uint8_t  filterTargetClass  = 0;      // 0 = any class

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

std::atomic<bool>     rfEnrichEnabled{true};
std::atomic<uint32_t> rfCooldownMs{15000};
std::atomic<uint32_t> radarLingerMs{3000};

std::atomic<uint8_t>  alarmDirMode{2};
std::atomic<uint8_t>  radarApplyState{static_cast<uint8_t>(RadarApplyState::IDLE)};
std::atomic<uint32_t> radarApplyAtMs{0};

static RadarSensorCfg    pendingSensorCfg = {};
static SemaphoreHandle_t radarCfgSem   = nullptr;
static SemaphoreHandle_t radarCfgMutex = nullptr;

static uint32_t       lingerStart = 0;
static const int      RADAR_DEBOUNCE_FRAMES = 1;

static const int   CLS_HIST   = 12;
static const float VOTE_DECAY = 0.75f;
static const int   CLS_COUNT  = 3;
static const int   MAX_TGT    = 3;
static float spdHist[MAX_TGT][CLS_HIST];
static float angHist[MAX_TGT][CLS_HIST];
static int   clsHistHead[MAX_TGT]  = {0};
static int   clsHistCount[MAX_TGT] = {0};
static float classVotes[MAX_TGT][CLS_COUNT];

static void pushHistory(int slot, float spdKmh, float angDeg) {
    spdHist[slot][clsHistHead[slot]] = spdKmh;
    angHist[slot][clsHistHead[slot]] = angDeg;
    clsHistHead[slot] = (clsHistHead[slot] + 1) % CLS_HIST;
    if (clsHistCount[slot] < CLS_HIST) clsHistCount[slot]++;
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

static TargetClass classifyTarget(const RadarSample &s, int slot) {
    const float kmh = s.speed_mps * 3.6f;
    const float snr = isnan(s.snr) ? 0.0f : s.snr;
    if (snr < 3.0f || kmh >= 254.0f) return TargetClass::UNKNOWN;
    pushHistory(slot, kmh, isnan(s.angle_deg) ? 0.0f : s.angle_deg);
    const float spdVar    = histVariance(spdHist[slot], clsHistHead[slot], clsHistCount[slot]);
    const float angVar    = histVariance(angHist[slot], clsHistHead[slot], clsHistCount[slot]);
    const float spdVarN   = fminf(spdVar / 25.0f, 1.0f);
    const float angVarN   = fminf(angVar / 25.0f, 1.0f);
    const float stability = 1.0f - spdVarN;
    float ev[CLS_COUNT] = {};
    ev[(int)TargetClass::PERSON]  = (kmh <= 8.0f) ? 1.0f :
                                    (kmh <= 20.0f) ? (20.0f - kmh) / 12.0f : 0.0f;
    ev[(int)TargetClass::VEHICLE] = (kmh >= 15.0f) ? fminf(1.0f, (kmh - 15.0f) / 30.0f) : 0.0f;
    if (clsHistCount[slot] >= 4) {
        ev[(int)TargetClass::PERSON]  *= 1.0f + spdVarN * 0.6f + angVarN * 0.6f;
        ev[(int)TargetClass::VEHICLE] *= 1.0f + stability * 0.5f;
    }
    if (!isnan(s.distance_m) && s.distance_m < 5.0f) ev[(int)TargetClass::VEHICLE] *= 0.3f;
    const float snrConf = fminf(snr / 8.0f, 1.0f);
    for (int i = 0; i < CLS_COUNT; i++) ev[i] *= snrConf;
    for (int i = 0; i < CLS_COUNT; i++)
        classVotes[slot][i] = classVotes[slot][i] * VOTE_DECAY + ev[i];
    int   best  = (int)TargetClass::UNKNOWN;
    float bestV = 0.0f;
    for (int i = 1; i < CLS_COUNT; i++) {
        if (classVotes[slot][i] > bestV) { bestV = classVotes[slot][i]; best = i; }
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
    return s;
}

// Honours the configured sensor direction so an away-only or both-directions
// setup can still raise alarms; approach-only keeps the original behaviour.
static bool dirAllowed(int dir) {
    switch (alarmDirMode.load()) {
        case 0:  return dir == -1;
        case 1:  return dir == 1;
        default: return true;
    }
}

// Evaluated after classifyTarget so the class filter sees the voted class.
static bool alarmFor(const RadarSample &s) {
    if (!dirAllowed(s.direction)) return false;
    if (!(s.distance_m <= alarmDistM)) return false;
    if (!(s.speed_mps  >= alarmSpeedMps)) return false;
    if (isfinite(s.angle_deg) && fabsf(s.angle_deg) > alarmAngleDeg) return false;
    if (filterTargetClass != 0 && (uint8_t)s.targetClass != filterTargetClass) return false;
    return true;
}

bool radarNodeFix(double &lat, double &lon) {
    if (triNodePos(lat, lon)) return true;
    bool ok = false;
    if (gpsMutex && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        if (gpsValid) { lat = gpsLat; lon = gpsLon; ok = true; }
        xSemaphoreGive(gpsMutex);
    }
    return ok;
}

bool radarTargetFix(const RadarSample &s, RadarFix &out) {
    if (radarHeadingDeg < 0.0f) return false;
    if (!isfinite(s.distance_m) || !isfinite(s.angle_deg)) return false;
    double nlat, nlon;
    if (!radarNodeFix(nlat, nlon)) return false;

    const double brg = fmod((double)radarHeadingDeg + (double)s.angle_deg + 360.0, 360.0);
    const double ad  = (double)s.distance_m / 6371000.0;
    const double b   = brg  * DEG_TO_RAD;
    const double la1 = nlat * DEG_TO_RAD;
    const double lo1 = nlon * DEG_TO_RAD;
    const double la2 = asin(sin(la1) * cos(ad) + cos(la1) * sin(ad) * cos(b));
    const double lo2 = lo1 + atan2(sin(b) * sin(ad) * cos(la1),
                                   cos(ad) - sin(la1) * sin(la2));
    out.lat     = la2 * RAD_TO_DEG;
    out.lon     = fmod(lo2 * RAD_TO_DEG + 540.0, 360.0) - 180.0;
    out.bearing = (float)brg;
    return true;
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

void broadcastRadarSamples(const RadarSample &best, const RadarSample *t, int n) {
    StaticJsonDocument<768> doc;
    doc["t"]     = best.t_ms;
    doc["d"]     = best.distance_m;
    doc["v"]     = best.speed_mps;
    doc["a"]     = best.angle_deg;
    doc["snr"]   = best.snr;
    doc["dir"]   = best.direction;
    doc["alarm"] = best.alarm;
    doc["cls"]   = static_cast<uint8_t>(best.targetClass);
    doc["state"] = (radarState == RadarState::TRIGGERED) ? "triggered" :
                   (radarState == RadarState::LINGER)    ? "linger"    : "idle";
    doc["hdg"] = radarHeadingDeg;
    double nlat, nlon;
    if (radarNodeFix(nlat, nlon)) {
        doc["nlat"] = nlat;
        doc["nlon"] = nlon;
    }
    RadarFix fix;
    if (radarTargetFix(best, fix)) {
        doc["tlat"] = fix.lat;
        doc["tlon"] = fix.lon;
        doc["brg"]  = fix.bearing;
    }
    JsonArray arr = doc.createNestedArray("tgts");
    for (int i = 0; i < n; i++) {
        JsonObject o = arr.createNestedObject();
        o["d"]     = t[i].distance_m;
        o["v"]     = t[i].speed_mps;
        o["a"]     = t[i].angle_deg;
        o["dir"]   = t[i].direction;
        o["alarm"] = t[i].alarm;
        o["cls"]   = static_cast<uint8_t>(t[i].targetClass);
    }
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

RadarSensorCfg radarSensorCfgFromPrefs() {
    RadarSensorCfg c;
    c.maxDist = prefs.getUChar("rMaxDist", 80);
    c.dir     = prefs.getUChar("rDir",      2);
    c.minSpd  = prefs.getUChar("rMinSpd",   1);
    c.delay   = prefs.getUChar("rDelay",    1);
    c.trigger = prefs.getUChar("rTrigger",  1);
    c.snr     = prefs.getUChar("rSnr",      4);
    return c;
}

String radarFirmwareString() {
    return sensor.getFirmwareVersion();
}

static bool applySensorConfig(const RadarSensorCfg &c) {
    alarmDirMode.store(c.dir);
    bool ok = sensor.setDetectionParameters(c.maxDist, c.dir, c.minSpd, c.delay);
    ok = sensor.setSensitivityParameters(c.trigger, c.snr) && ok;
    sensor.readDetectionParameters();
    sensor.readSensitivityParameters();
    radarApplyState.store(static_cast<uint8_t>(ok ? RadarApplyState::OK : RadarApplyState::FAILED));
    radarApplyAtMs.store(millis());
    return ok;
}

bool radarQueueSensorConfig(const RadarSensorCfg &cfg) {
    if (!radarCfgSem || !radarCfgMutex) return false;
    if (xSemaphoreTake(radarCfgMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    pendingSensorCfg = cfg;
    xSemaphoreGive(radarCfgMutex);
    alarmDirMode.store(cfg.dir);
    radarApplyState.store(static_cast<uint8_t>(RadarApplyState::PENDING));
    xSemaphoreGive(radarCfgSem);
    return true;
}

// Sensor programming blocks on ACK round-trips, so it runs here instead of on
// the AsyncTCP task that serves POST /api/radar/config.
static void radarConfigTask(void *param) {
    for (;;) {
        xSemaphoreTake(radarCfgSem, portMAX_DELAY);
        RadarSensorCfg c;
        if (xSemaphoreTake(radarCfgMutex, portMAX_DELAY) != pdTRUE) continue;
        c = pendingSensorCfg;
        xSemaphoreGive(radarCfgMutex);
        bool ok = applySensorConfig(c);
        Serial.printf("[RADAR] config apply %s dist=%dm dir=%d spd=%dkm/h delay=%ds trig=%d snr=%d\n",
                      ok ? "OK" : "FAILED", c.maxDist, c.dir, c.minSpd, c.delay, c.trigger, c.snr);
    }
}

static void radarBridgeTask(void *param) {
    static int      consecHits   = 0;
    static uint32_t lastScanTrig = 0;
    for (;;) {
        // if (millis() - lastBeat >= 1500) {
        //     lastBeat = millis();
        //     const char *st = (radarState == RadarState::TRIGGERED) ? "TRIG" :
        //                      (radarState == RadarState::LINGER) ? "LINGER" : "IDLE";
        //     Serial.printf("[RADAR] hb rx=%lu frames=%lu bad=%lu tgtFrames=%lu state=%s\n",
        //                   (unsigned long)sensor.rxBytes, (unsigned long)sensor.framesOk,
        //                   (unsigned long)sensor.framesBad, (unsigned long)sensor.tgtFrames, st);
        // }
        bool hasTargets = sensor.waitForDetection(100);
        if (!hasTargets) {
            consecHits = 0;
            if (radarState == RadarState::TRIGGERED) {
                radarState = RadarState::LINGER;
                lingerStart = millis();
            } else if (radarState == RadarState::LINGER) {
                if (millis() - lingerStart >= radarLingerMs.load()) {
                    radarState = RadarState::IDLE;
                    xSemaphoreGive(scanStopSemaphore);
                }
            }
            continue;
        }

        auto raw = sensor.getTargets();  // clears internal buffer
        if (raw.empty()) continue;
        consecHits++;
        if (radarState == RadarState::IDLE && consecHits < RADAR_DEBOUNCE_FRAMES) continue;
        Serial.printf("[RADAR] %u target(s)\n", (unsigned)raw.size());
        for (auto &t : raw) {
            Serial.printf("  dist=%um spd=%ukm/h angle=%ddeg dir=%s snr=%u\n",
                (unsigned)t.distance,
                (unsigned)t.speed,
                (int)(t.angle),
                t.direction == 1 ? "towards" : "away",
                (unsigned)t.snr);
        }

        bool newEvent = false;
        if (radarState == RadarState::IDLE) {
            radarState = RadarState::TRIGGERED;
            uint32_t dt = millis() - lastScanTrig;
            uint32_t cd = rfCooldownMs.load();
            if (!rfEnrichEnabled.load()) {
                Serial.println("[trig] rf enrichment off");
            } else if (dt > cd) {
                Serial.printf("[trig] give dt=%lums\n", (unsigned long)dt);
                radarTriggerT.store(millis());
                xSemaphoreGive(scanTriggerSemaphore);
                lastScanTrig = millis();
            } else {
                Serial.printf("[trig] cooldown dt=%lums (<%lums)\n", (unsigned long)dt, (unsigned long)cd);
            }
            newEvent = true;
        } else if (radarState == RadarState::LINGER) {
            radarState = RadarState::TRIGGERED;
        }

        RadarSample samples[MAX_TGT];
        int nT = 0;
        RadarSample best;
        best.distance_m = INFINITY;
        bool gotAlarm = false;

        for (const auto &t : raw) {
            if (nT >= MAX_TGT) break;
            RadarSample s = buildSample(t);
            s.targetClass = classifyTarget(s, nT);
            s.alarm       = alarmFor(s);
            radarLogPush(s);
            baselineFeedRadar(s);
            if (s.alarm) gotAlarm = true;
            if (dirAllowed(s.direction) && s.distance_m < best.distance_m) {
                best = s;
            } else if (!isfinite(best.distance_m)) {
                best = s;
            }
            samples[nT++] = s;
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

        if (newEvent) for (int i = 0; i < nT; i++) sendRadarDetect(samples[i]);
        broadcastRadarSamples(best, samples, nT);
    }
}

void initializeRadar() {

    latestSampleMutex    = xSemaphoreCreateMutex();
    radarStatsMutex      = xSemaphoreCreateMutex();
    scanTriggerSemaphore = xSemaphoreCreateBinary();
    scanStopSemaphore    = xSemaphoreCreateBinary();
    radarCfgMutex        = xSemaphoreCreateMutex();
    radarCfgSem          = xSemaphoreCreateBinary();

    kdist         = prefs.getFloat("rKdist",     1.0f);
    alarmDistM    = prefs.getFloat("rAlarmDist", 50.0f);
    alarmSpeedMps = prefs.getFloat("rAlarmSpd",   5.0f);
    alarmAngleDeg = prefs.getFloat("rAlarmAng",  90.0f);
    radarHeadingDeg = prefs.getFloat("rHeading", -1.0f);
    filterTargetClass = prefs.getUChar("rFilterCls", 0);
    rfEnrichEnabled.store(prefs.getBool("rfEnrich", true));
    rfCooldownMs.store(prefs.getUInt("rfCooldown", 15) * 1000);
    radarLingerMs.store(prefs.getUInt("rLinger", 3) * 1000);

    Serial.printf("[RADAR] Starting sensor RX=GPIO%d TX=GPIO%d @ 115200\n",
                  RADAR_RX_PIN, RADAR_TX_PIN);
    RadarSerial.end();
    delay(50);
    RadarSerial.setRxBufferSize(1024);
    sensor.begin(115200, SERIAL_8N1, RADAR_RX_PIN, RADAR_TX_PIN);

    vTaskDelay(pdMS_TO_TICKS(800));

    // Sensor keeps external power across ESP reboots, so it can stay wedged in config
    // mode from a prior session. Unwedge it, then factory-reset to a known streaming state.
    sensor.endConfiguration();
    vTaskDelay(pdMS_TO_TICKS(150));
    bool rst = sensor.resetToFactory();
    Serial.printf("[RADAR] recovery: resetToFactory=%d (waiting for sensor reboot)\n", rst);
    vTaskDelay(pdMS_TO_TICKS(1800));

    sensor.readFirmwareVersion();
    Serial.printf("[RADAR] sensor firmware %s\n", radarFirmwareString().c_str());

    // The factory reset above wipes the sensor, so the saved parameters have to be
    // written back or every reboot silently drops the operator's configuration.
    const RadarSensorCfg saved = radarSensorCfgFromPrefs();
    bool applied = applySensorConfig(saved);
    Serial.printf("[RADAR] restore saved config %s -> maxDist=%dm dir=%d minSpd=%dkm/h delay=%ds trig=%d snr=%d\n",
                  applied ? "OK" : "FAILED",
                  sensor.configParameters.maxdistance, sensor.configParameters.direction,
                  sensor.configParameters.minspeed,    sensor.configParameters.delaytime,
                  sensor.configParameters.triggertimes, sensor.configParameters.snrthreshold);

    xTaskCreatePinnedToCore(radarConfigTask, "radarCfg", 4096, nullptr, 4, nullptr, 0);

#if defined(CONFIG_IDF_TARGET_ESP32C5)
    xTaskCreatePinnedToCore(radarBridgeTask, "radarBridge", 4096, nullptr, 5, nullptr, 0);
#else
    xTaskCreatePinnedToCore(radarBridgeTask, "radarBridge", 4096, nullptr, 5, nullptr, 1);
#endif
}
