// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "tri.h"
#include "hardware.h"
#include <ArduinoJson.h>
#include <math.h>

static std::vector<TriReport> triReports;
static SemaphoreHandle_t      triMutex   = nullptr;
static uint32_t               triWindow  = TRI_WINDOW_MS_DEF;
static bool                   triOn      = true;
static NodePosAvg             nodePos;
static SemaphoreHandle_t      nodePosMutex = nullptr;

void geodeticToENU(double lat, double lon, double refLat, double refLon, double &e, double &n) {
    const double R = 6371000.0;
    e = R * ((lon - refLon) * M_PI / 180.0) * cos(refLat * M_PI / 180.0);
    n = R * ((lat - refLat) * M_PI / 180.0);
}

void enuToGeodetic(double e, double n, double refLat, double refLon, double &lat, double &lon) {
    const double R = 6371000.0;
    lat = refLat + (n / R) * 180.0 / M_PI;
    double cosRef = cos(refLat * M_PI / 180.0);
    if (fabs(cosRef) < 1e-9) cosRef = (cosRef < 0.0) ? -1e-9 : 1e-9;
    lon = refLon + (e / (R * cosRef)) * 180.0 / M_PI;
}

float triHaversineM(double lat1, double lon1, double lat2, double lon2) {
    const double R = 6371000.0;
    double dLat = (lat2 - lat1) * M_PI / 180.0;
    double dLon = (lon2 - lon1) * M_PI / 180.0;
    double a = sin(dLat / 2) * sin(dLat / 2) +
               cos(lat1 * M_PI / 180.0) * cos(lat2 * M_PI / 180.0) *
               sin(dLon / 2) * sin(dLon / 2);
    return (float)(R * 2.0 * atan2(sqrt(a), sqrt(1.0 - a)));
}

bool triTrilaterate(const std::vector<TriReport> &reports, TriFix &out) {
    struct Obs { double e, n, d, w; };
    std::vector<Obs> obs;
    obs.reserve(reports.size());

    double refLat = 0.0, refLon = 0.0;
    int gpsCount = 0;
    for (const auto &r : reports) {
        if (!r.hasNodePos) continue;
        refLat += r.nodeLat;
        refLon += r.nodeLon;
        gpsCount++;
    }
    if (gpsCount < 3) return false;
    refLat /= gpsCount;
    refLon /= gpsCount;

    for (const auto &r : reports) {
        if (!r.hasNodePos) continue;
        if (!isfinite(r.distM) || r.distM <= 0.0f) continue;
        Obs o;
        geodeticToENU(r.nodeLat, r.nodeLon, refLat, refLon, o.e, o.n);
        o.d = r.distM;
        o.w = 1.0 / ((double)TRI_RANGE_SIGMA_M * TRI_RANGE_SIGMA_M);
        obs.push_back(o);
    }
    if (obs.size() < 3) return false;

    double x = 0.0, y = 0.0, wsum = 0.0;
    for (const auto &o : obs) { x += o.e * o.w; y += o.n * o.w; wsum += o.w; }
    if (wsum <= 0.0) return false;
    x /= wsum;
    y /= wsum;

    auto costAt = [&obs](double px, double py) {
        double c = 0.0;
        for (const auto &o : obs) {
            double dx = px - o.e, dy = py - o.n;
            double r = sqrt(dx * dx + dy * dy);
            if (r < 1e-6) r = 1e-6;
            double residual = r - o.d;
            c += o.w * residual * residual;
        }
        return c;
    };

    double lambda = 1e-3;
    double cost = costAt(x, y);

    for (int iter = 0; iter < TRI_MAX_ITER; iter++) {
        double j00 = 0.0, j01 = 0.0, j11 = 0.0, r0 = 0.0, r1 = 0.0;
        for (const auto &o : obs) {
            double dx = x - o.e, dy = y - o.n;
            double r = sqrt(dx * dx + dy * dy);
            if (r < 1e-6) r = 1e-6;
            double residual = r - o.d;
            double gx = dx / r, gy = dy / r;
            j00 += o.w * gx * gx;
            j01 += o.w * gx * gy;
            j11 += o.w * gy * gy;
            r0  += o.w * gx * residual;
            r1  += o.w * gy * residual;
        }

        bool stepped = false;
        double stepX = 0.0, stepY = 0.0;
        for (int attempt = 0; attempt < 12; attempt++) {
            double a = j00 * (1.0 + lambda), b = j01, c = j11 * (1.0 + lambda);
            double det = a * c - b * b;
            if (fabs(det) < 1e-12) {
                lambda *= 10.0;
                if (lambda > 1e12) break;
                continue;
            }
            stepX = -(c * r0 - b * r1) / det;
            stepY = -(a * r1 - b * r0) / det;
            double trial = costAt(x + stepX, y + stepY);
            if (trial <= cost) {
                x += stepX; y += stepY; cost = trial;
                lambda = fmax(1e-7, lambda * 0.3);
                stepped = true;
                break;
            }
            lambda *= 10.0;
            if (lambda > 1e12) break;
        }
        if (!stepped) break;
        if (sqrt(stepX * stepX + stepY * stepY) < TRI_STEP_TOL_M) break;
    }

    if (!isfinite(x) || !isfinite(y)) return false;

    double j00 = 0.0, j01 = 0.0, j11 = 0.0, chi2 = 0.0;
    for (const auto &o : obs) {
        double dx = x - o.e, dy = y - o.n;
        double r = sqrt(dx * dx + dy * dy);
        if (r < 1e-6) r = 1e-6;
        double residual = r - o.d;
        double gx = dx / r, gy = dy / r;
        j00 += o.w * gx * gx;
        j01 += o.w * gx * gy;
        j11 += o.w * gy * gy;
        chi2 += o.w * residual * residual;
    }
    double det = j00 * j11 - j01 * j01;
    if (fabs(det) < 1e-12) return false;

    int dof = (int)obs.size() - 2;
    double scale = (dof > 0) ? fmax(1.0, chi2 / dof) : 1.0;
    double c00 = scale * j11 / det;
    double c11 = scale * j00 / det;
    double c01 = -scale * j01 / det;
    double tr = c00 + c11;
    double diff = sqrt(fmax(0.0, (c00 - c11) * (c00 - c11) / 4.0 + c01 * c01));
    out.uncertaintyM = (float)sqrt(fmax(0.0, tr / 2.0 + diff));

    enuToGeodetic(x, y, refLat, refLon, out.lat, out.lon);

    float rms      = (dof > 0) ? (float)sqrt(chi2 / obs.size()) : 0.0f;
    float fitTerm  = 1.0f / (1.0f + rms);
    float geomTerm = 1.0f / (1.0f + out.uncertaintyM / 10.0f);
    float cntTerm  = 1.0f - 1.0f / (float)obs.size();
    out.confidence = constrain(fitTerm * geomTerm * (0.5f + 0.5f * cntTerm), 0.0f, 1.0f);
    out.nodeCount  = (uint8_t)obs.size();
    out.method     = "trilat";
    out.ok         = true;
    return true;
}

void triInit() {
    if (!triMutex)     triMutex     = xSemaphoreCreateMutex();
    if (!nodePosMutex) nodePosMutex = xSemaphoreCreateMutex();
    triWindow = prefs.getUInt("triWin", TRI_WINDOW_MS_DEF);
    triOn     = prefs.getBool("triOn", true);
}

void triFeedGPS(double lat, double lon, float hdop) {
    if (!nodePosMutex || !(hdop > 0.0f)) return;
    if (xSemaphoreTake(nodePosMutex, pdMS_TO_TICKS(20)) != pdTRUE) return;

    if (!nodePos.valid || nodePos.samples == 0) {
        nodePos.lat = lat; nodePos.lon = lon;
        nodePos.samples = 1;
        nodePos.bestHdop = hdop;
        nodePos.hdop = hdop;
        nodePos.rejects = 0;
        nodePos.valid = true;
    } else {
        bool bad = false;
        if (nodePos.samples >= GPS_MIN_SAMPLES_TO_JUDGE) {
            if (hdop > nodePos.bestHdop * GPS_HDOP_REJECT_RATIO) bad = true;
            if (triHaversineM(nodePos.lat, nodePos.lon, lat, lon) > GPS_JUMP_REJECT_M) bad = true;
        }
        if (bad) {
            if (++nodePos.rejects >= GPS_REJECT_RESET_COUNT) {
                nodePos.lat = lat; nodePos.lon = lon;
                nodePos.samples = 1;
                nodePos.bestHdop = hdop;
                nodePos.hdop = hdop;
                nodePos.rejects = 0;
            }
        } else {
            nodePos.rejects = 0;
            if (nodePos.samples < 65535) nodePos.samples++;
            double k = 1.0 / (double)nodePos.samples;
            nodePos.lat += (lat - nodePos.lat) * k;
            nodePos.lon += (lon - nodePos.lon) * k;
            if (hdop < nodePos.bestHdop) nodePos.bestHdop = hdop;
            nodePos.hdop = nodePos.bestHdop;
        }
    }
    xSemaphoreGive(nodePosMutex);
}

bool triNodePos(double &lat, double &lon) {
    bool ok = false;
    if (nodePosMutex && xSemaphoreTake(nodePosMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        if (nodePos.valid) { lat = nodePos.lat; lon = nodePos.lon; ok = true; }
        xSemaphoreGive(nodePosMutex);
    }
    return ok;
}

NodePosAvg triNodePosStats() {
    NodePosAvg copy;
    if (nodePosMutex && xSemaphoreTake(nodePosMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        copy = nodePos;
        xSemaphoreGive(nodePosMutex);
    }
    return copy;
}

void triResetNodePos() {
    if (nodePosMutex && xSemaphoreTake(nodePosMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
        nodePos = NodePosAvg();
        xSemaphoreGive(nodePosMutex);
    }
}

void triSetWindowMs(uint32_t ms) {
    if (ms < 500)   ms = 500;
    if (ms > 30000) ms = 30000;
    triWindow = ms;
    prefs.putUInt("triWin", ms);
}

uint32_t triWindowMs() { return triWindow; }

void triSetEnabled(bool on) {
    triOn = on;
    prefs.putBool("triOn", on);
}

bool triEnabled() { return triOn; }

static void triPruneLocked(uint32_t now) {
    for (size_t i = 0; i < triReports.size();) {
        if ((uint32_t)(now - triReports[i].rxMs) > triWindow) triReports.erase(triReports.begin() + i);
        else i++;
    }
}

void triIngest(const TriReport &r) {
    if (!triOn || !triMutex) return;
    if (xSemaphoreTake(triMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    uint32_t now = millis();
    triPruneLocked(now);
    bool replaced = false;
    for (auto &e : triReports) {
        if (e.nodeId != r.nodeId) continue;
        uint16_t n = (e.samples < 65535) ? e.samples + 1 : e.samples;
        float k = 1.0f / (float)n;
        if (isfinite(e.distM) && isfinite(r.distM)) e.distM += (r.distM - e.distM) * k;
        else if (isfinite(r.distM))                 e.distM  = r.distM;
        if (e.hasTgtFix && r.hasTgtFix) {
            e.tgtLat += (r.tgtLat - e.tgtLat) * k;
            e.tgtLon += (r.tgtLon - e.tgtLon) * k;
        } else if (r.hasTgtFix) {
            e.tgtLat = r.tgtLat; e.tgtLon = r.tgtLon; e.hasTgtFix = true;
        }
        if (r.hasNodePos) { e.nodeLat = r.nodeLat; e.nodeLon = r.nodeLon; e.hasNodePos = true; }
        if (isfinite(r.bearingDeg)) e.bearingDeg = r.bearingDeg;
        e.samples = n;
        e.rxMs    = r.rxMs;
        replaced  = true;
        break;
    }
    if (!replaced) {
        if (triReports.size() >= TRI_MAX_REPORTS) triReports.erase(triReports.begin());
        triReports.push_back(r);
    }
    xSemaphoreGive(triMutex);
}

bool triSolve(TriFix &out) {
    out = TriFix();
    if (!triOn || !triMutex) return false;
    if (xSemaphoreTake(triMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    triPruneLocked(millis());
    std::vector<TriReport> snap = triReports;
    xSemaphoreGive(triMutex);

    if (snap.empty()) return false;

    if (triTrilaterate(snap, out)) return true;

    double sLat = 0.0, sLon = 0.0;
    int n = 0;
    for (const auto &r : snap) {
        if (!r.hasTgtFix) continue;
        sLat += r.tgtLat; sLon += r.tgtLon; n++;
    }
    if (n == 0) return false;
    out.lat       = sLat / n;
    out.lon       = sLon / n;
    out.nodeCount = (uint8_t)n;
    out.ok        = true;

    if (n == 1) {
        out.method       = "single";
        out.uncertaintyM = NAN;
        out.confidence   = 0.35f;
        return true;
    }
    out.method = "mean";
    float worst = 0.0f;
    for (const auto &r : snap) {
        if (!r.hasTgtFix) continue;
        float d = triHaversineM(out.lat, out.lon, r.tgtLat, r.tgtLon);
        if (d > worst) worst = d;
    }
    out.uncertaintyM = worst;
    out.confidence   = constrain(0.5f / (1.0f + worst / 10.0f) + 0.25f, 0.0f, 1.0f);
    return true;
}

String triJson() {
    StaticJsonDocument<1536> doc;
    doc["enabled"] = triOn;
    doc["window"]  = triWindow;

    NodePosAvg np = triNodePosStats();
    JsonObject self = doc.createNestedObject("node");
    self["fixed"] = np.valid;
    self["n"]     = np.samples;
    if (np.valid) {
        self["lat"]  = np.lat;
        self["lon"]  = np.lon;
        self["hdop"] = np.hdop;
    }

    TriFix f;
    if (triSolve(f) && f.ok) {
        JsonObject fx = doc.createNestedObject("fix");
        fx["lat"]    = f.lat;
        fx["lon"]    = f.lon;
        fx["method"] = f.method;
        fx["nodes"]  = f.nodeCount;
        fx["conf"]   = f.confidence;
        if (isfinite(f.uncertaintyM)) fx["unc"] = f.uncertaintyM;
    }

    JsonArray arr = doc.createNestedArray("reports");
    if (triMutex && xSemaphoreTake(triMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
        uint32_t now = millis();
        triPruneLocked(now);
        for (const auto &r : triReports) {
            JsonObject o = arr.createNestedObject();
            o["id"]   = r.nodeId;
            o["self"] = r.self;
            o["age"]  = (uint32_t)(now - r.rxMs);
            o["n"]    = r.samples;
            if (isfinite(r.distM))      o["d"]   = r.distM;
            if (isfinite(r.bearingDeg)) o["brg"] = r.bearingDeg;
            if (r.hasNodePos) { o["nlat"] = r.nodeLat; o["nlon"] = r.nodeLon; }
            if (r.hasTgtFix)  { o["tlat"] = r.tgtLat;  o["tlon"] = r.tgtLon; }
        }
        xSemaphoreGive(triMutex);
    }
    String out;
    serializeJson(doc, out);
    return out;
}
