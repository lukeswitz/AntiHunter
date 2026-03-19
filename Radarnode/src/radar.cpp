// HLK-LD2451 radar decode — ported from sample firmware, split into module
#include "radar.h"
#include "hardware.h"
#include "network.h"
#include <ArduinoJson.h>
#include <algorithm>

// ── Hardware serial instance ────────────────────────────────────────────────
// UART2 on both platforms: S3 remapped to GPIO3/6, C5 LP_UART on GPIO5/4
HardwareSerial RadarSerial(2);

// ── Globals ─────────────────────────────────────────────────────────────────
RadarSample            latestSample;
AsyncWebSocket         radarWs("/ws");
std::vector<RadarLogRow> radarLog;
size_t                 radarLogHead    = 0;
bool                   radarLogWrapped = false;

int       radarBaudCandidates[] = {115200, 57600, 38400, 19200, 9600};
const int NUM_RADAR_BAUDS = 5;
volatile int  radarBaudIdx    = 0;
bool          autoBaudEnabled = true;
float         kdist           = 1.0f / 450.0f;
float         alarmDistM      = 20.0f;   // send to mesh if distance <= this
float         alarmSpeedMps   = 1.0f;    // send to mesh if speed >= this

static unsigned long lastAlarmSendMs = 0;

static char   rxBuf[512];
static size_t rxLen = 0;

static unsigned long lastRadarFrameMs = 0;
static unsigned long lastBaudSwitchMs = 0;

// ── Target ring buffer ───────────────────────────────────────────────────────
static std::vector<RadarTarget> targets;
static const size_t   TARGET_MAX    = 5;
static const uint32_t TARGET_TTL_MS = 300;

static void pruneTargets() {
    uint32_t now = millis();
    std::vector<RadarTarget> tmp;
    tmp.reserve(TARGET_MAX);
    for (auto &t : targets) {
        if (now - t.t_ms <= TARGET_TTL_MS) tmp.push_back(t);
    }
    if (tmp.size() > TARGET_MAX) {
        std::sort(tmp.begin(), tmp.end(), [](const RadarTarget &a, const RadarTarget &b) {
            return a.t_ms > b.t_ms;
        });
        tmp.resize(TARGET_MAX);
    }
    targets.swap(tmp);
}

static void pushTarget(const RadarSample &s) {
    RadarTarget t{s.t_ms, s.distance_m, s.speed_mps, s.angle_deg, s.direction, s.alarm};
    targets.push_back(t);
    pruneTargets();
}

// ── Helpers ──────────────────────────────────────────────────────────────────
String toHex(const uint8_t *d, size_t n) {
    static const char *h = "0123456789ABCDEF";
    String s; s.reserve(n * 3);
    for (size_t i = 0; i < n; i++) {
        s += h[d[i] >> 4]; s += h[d[i] & 0xF];
        if (i + 1 < n) s += ' ';
    }
    return s;
}

bool withinRadarSpec(const RadarSample &s) {
    if (!isnan(s.angle_deg) && (s.angle_deg < -RADAR_HALF_FOV || s.angle_deg > RADAR_HALF_FOV))
        return false;
    if (!isnan(s.distance_m) && (s.distance_m < 0 || s.distance_m > RADAR_MAX_DIST_M))
        return false;
    return true;
}

bool withinAlarmThreshold(const RadarSample &s) {
    if (!s.alarm) return false;
    if (!isnan(s.distance_m) && s.distance_m > alarmDistM)    return false;
    if (!isnan(s.speed_mps)  && s.speed_mps  < alarmSpeedMps) return false;
    return true;
}

// ── ASCII line parser (JSON / key=value / CSV) ────────────────────────────
bool parseAsciiLine(const String &line, RadarSample &out) {
    String s = line; s.trim();
    if (s.length() < 3) return false;

    if (s.startsWith("{") && s.endsWith("}")) {
        DynamicJsonDocument doc(512);
        if (deserializeJson(doc, s)) return false;
        if (doc["alarm"].is<bool>())  out.alarm      = doc["alarm"];
        if (doc["ALARM"].is<bool>())  out.alarm      = doc["ALARM"];
        if (doc["d"].is<float>())     out.distance_m = doc["d"];
        if (doc["dist"].is<float>())  out.distance_m = doc["dist"];
        if (doc["v"].is<float>())     out.speed_mps  = doc["v"];
        if (doc["spd"].is<float>())   out.speed_mps  = doc["spd"];
        if (doc["a"].is<float>())     out.angle_deg  = doc["a"];
        if (doc["ang"].is<float>())   out.angle_deg  = doc["ang"];
        if (doc["dir"].is<int>())     out.direction  = (int)doc["dir"];
        return true;
    }

    if (s.indexOf('=') >= 0) {
        out.alarm = s.indexOf("ALARM=1") >= 0 || s.indexOf("alarm=1") >= 0;
        auto getF = [&](const char *key) -> float {
            int k = s.indexOf(key);
            if (k < 0) return NAN;
            int eq = s.indexOf('=', k);
            if (eq < 0) return NAN;
            int end = s.indexOf(',', eq + 1);
            String val = (end < 0) ? s.substring(eq + 1) : s.substring(eq + 1, end);
            return val.toFloat();
        };
        float d = getF("dist"); if (!isnan(d)) out.distance_m = d;
        float v = getF("spd");  if (!isnan(v)) out.speed_mps  = v;
        float a = getF("ang");  if (!isnan(a)) out.angle_deg  = a;
        int kd = s.indexOf("dir="); if (kd >= 0) out.direction = s.substring(kd + 4).toInt();
        return true;
    }

    int c1 = s.indexOf(','), c2 = s.indexOf(',', c1 + 1), c3 = s.indexOf(',', c2 + 1);
    if (c1 > 0 && c2 > c1 && c3 > c2) {
        out.distance_m = s.substring(0, c1).toFloat();
        out.speed_mps  = s.substring(c1 + 1, c2).toFloat();
        out.angle_deg  = s.substring(c2 + 1, c3).toFloat();
        out.direction  = s.substring(c3 + 1).toInt();
        return true;
    }
    return false;
}

// ── Binary frame decoder (F4 F3 F2 F1 … F8 F7 F6 F5) ─────────────────────
bool decodeFrame(const uint8_t *data, size_t n, RadarSample &out) {
    if (n < 12) return false;
    for (size_t i = 0; i + 12 <= n; ++i) {
        if (data[i]==0xF4 && data[i+1]==0xF3 && data[i+2]==0xF2 && data[i+3]==0xF1) {
            uint16_t len = data[i+4] | (uint16_t(data[i+5]) << 8);
            size_t pStart = i + 6;
            size_t pEnd   = pStart + len;
            if (pEnd + 4 > n) continue;
            if (data[pEnd]!=0xF8 || data[pEnd+1]!=0xF7 ||
                data[pEnd+2]!=0xF6 || data[pEnd+3]!=0xF5) continue;

            if (len == 0) {
                out.rawHex = toHex(&data[i], (pEnd + 4) - i);
                return true;
            }
            if (len >= 7) {
                const uint8_t *p = &data[pStart];
                if (p[0] == 0x01) {
                    int dir = (p[1] == 0x01) ? 1 : (p[1] == 0x00 ? -1 : 0);
                    uint16_t dist_raw = uint16_t(p[2]) | (uint16_t(p[3]) << 8);
                    out.direction  = dir;
                    out.distance_m = dist_raw * kdist;
                    out.speed_mps  = (float)p[4];
                    out.angle_deg  = (float)(int8_t)p[5];
                    out.alarm      = (dir != 0);
                    out.rawHex     = "";
                    return true;
                }
            }
            out.rawHex = toHex(&data[i], (pEnd + 4) - i);
            return true;
        }
    }
    return false;
}

// ── WebSocket broadcast ──────────────────────────────────────────────────────
void broadcastRadarSample() {
    if (radarWs.count() == 0) return;
    DynamicJsonDocument doc(2048);
    doc["t"]         = latestSample.t_ms;
    doc["alarm"]     = latestSample.alarm;
    if (!isnan(latestSample.distance_m)) doc["distance_m"] = latestSample.distance_m;
    if (!isnan(latestSample.speed_mps))  doc["speed_mps"]  = latestSample.speed_mps;
    if (!isnan(latestSample.angle_deg))  doc["angle_deg"]  = latestSample.angle_deg;
    doc["direction"] = latestSample.direction;
    if (latestSample.rawHex.length()) doc["rawHex"] = latestSample.rawHex;

    pruneTargets();
    JsonArray arr = doc.createNestedArray("targets");
    for (auto &t : targets) {
        JsonObject o = arr.createNestedObject();
        if (!isnan(t.distance_m)) o["distance_m"] = t.distance_m;
        if (!isnan(t.speed_mps))  o["speed_mps"]  = t.speed_mps;
        if (!isnan(t.angle_deg))  o["angle_deg"]  = t.angle_deg;
        o["direction"] = t.direction;
        o["alarm"]     = t.alarm;
    }
    String json; serializeJson(doc, json);
    radarWs.textAll(json);
}

// ── Log push ─────────────────────────────────────────────────────────────────
void radarLogPush(const RadarSample &s) {
    const size_t CAP = 4096;
    if (radarLog.size() < CAP) radarLog.resize(CAP);
    RadarLogRow r{s.t_ms, s.distance_m, s.speed_mps, s.angle_deg, s.direction, s.alarm};
    radarLog[radarLogHead] = r;
    radarLogHead = (radarLogHead + 1) % CAP;
    if (radarLogHead == 0) radarLogWrapped = true;

    // Persist to SD (logToSD handles unavailability + buffered flush)
    const char *dirStr = (r.dir > 0) ? "APP" : (r.dir < 0 ? "REC" : "---");
    char sdRow[100];
    snprintf(sdRow, sizeof(sdRow),
             "RADAR t=%lu d=%.2f v=%.2f a=%.1f dir=%s alarm=%s",
             (unsigned long)r.t_ms, isnan(r.d)?0.f:r.d, isnan(r.v)?0.f:r.v,
             isnan(r.a)?0.f:r.a, dirStr, r.alarm ? "YES" : "no");
    logToSD(String(sdRow));
}

// ── Auto-baud tick ────────────────────────────────────────────────────────────
void autoBaudTick() {
    if (!autoBaudEnabled) return;
    unsigned long now = millis();
    if (now - lastRadarFrameMs > 3000 && now - lastBaudSwitchMs > 3000) {
        radarBaudIdx = (radarBaudIdx + 1) % NUM_RADAR_BAUDS;
        RadarSerial.updateBaudRate(radarBaudCandidates[radarBaudIdx]);
        Serial.printf("[RADAR] Auto-baud: trying %d\n", radarBaudCandidates[radarBaudIdx]);
        lastBaudSwitchMs = now;
    }
}

// ── Byte-level ingest (called from loop()) ───────────────────────────────────
void processRadarByte(uint8_t b) {
    if (b == '\n' || rxLen >= sizeof(rxBuf) - 1) {
        rxBuf[rxLen] = '\0';
        String line = String(rxBuf);
        rxLen = 0;
        RadarSample s;
        bool got = false;
        if (line.length() > 0 && parseAsciiLine(line, s)) {
            got = true;
        } else {
            const uint8_t *p = (const uint8_t *)line.c_str();
            if (line.length() > 0 && decodeFrame(p, line.length(), s)) got = true;
        }
        if (got && withinRadarSpec(s)) {
            lastRadarFrameMs = millis();
            autoBaudEnabled  = true;
            s.t_ms           = millis();
            latestSample     = s;
            pushTarget(s);
            broadcastRadarSample();
            radarLogPush(s);
            // Threshold-based mesh alarm (2 s debounce)
            if (withinAlarmThreshold(s) && millis() - lastAlarmSendMs > 2000) {
                lastAlarmSendMs = millis();
                const char *dir = s.direction > 0 ? "APP" : "REC";
                char buf[128];
                snprintf(buf, sizeof(buf),
                         ": RADAR d=%.1fm v=%.1fm/s a=%.1fdeg dir=%s alarm=YES",
                         isnan(s.distance_m)?0.f:s.distance_m,
                         isnan(s.speed_mps) ?0.f:s.speed_mps,
                         isnan(s.angle_deg) ?0.f:s.angle_deg, dir);
                String full = getNodeId() + String(buf);
                sendToMeshSerial(full, false);
                broadcastToLog("[MESH TX] " + full);
            }
        } else if (line.length() > 0) {
            latestSample.rawHex = line;
            latestSample.t_ms   = millis();
            broadcastRadarSample();
        }
    } else {
        rxBuf[rxLen++] = b;
    }
}

// ── Diagnostics helper ────────────────────────────────────────────────────────
String getRadarDiagLine() {
    float d = isnan(latestSample.distance_m) ? 0.0f : latestSample.distance_m;
    float v = isnan(latestSample.speed_mps)  ? 0.0f : latestSample.speed_mps;
    float a = isnan(latestSample.angle_deg)  ? 0.0f : latestSample.angle_deg;
    const char *dir = latestSample.direction > 0 ? "APP" : (latestSample.direction < 0 ? "REC" : "---");
    char buf[80];
    snprintf(buf, sizeof(buf), "Radar: d=%.1fm v=%.1fm/s a=%.1fdeg dir=%s alarm=%s",
             d, v, a, dir, latestSample.alarm ? "YES" : "no");
    return String(buf);
}

// ── Init ──────────────────────────────────────────────────────────────────────
void initializeRadar() {
    radarLog.clear();
    radarLog.reserve(4096);
    kdist         = prefs.getFloat("kdist",     1.0f / 450.0f);
    alarmDistM    = prefs.getFloat("alarmDist", 20.0f);
    alarmSpeedMps = prefs.getFloat("alarmSpd",  1.0f);
    RadarSerial.begin(radarBaudCandidates[radarBaudIdx], SERIAL_8N1, RADAR_RX_PIN, RADAR_TX_PIN);
    Serial.printf("[RADAR] UART2 on RX:%d TX:%d @ %dbaud\n",
                  RADAR_RX_PIN, RADAR_TX_PIN, radarBaudCandidates[radarBaudIdx]);
}
