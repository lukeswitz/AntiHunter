// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "traffic_baseline.h"
#include <ArduinoJson.h>

TrafficBaseline   gTrafficBaseline;
SemaphoreHandle_t trafficBaselineMutex;

void initializeTrafficBaseline() {
    if (!trafficBaselineMutex) trafficBaselineMutex = xSemaphoreCreateMutex();
}

void baselineStart(uint32_t durationSecs) {
    if (xSemaphoreTake(trafficBaselineMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    gTrafficBaseline              = TrafficBaseline{};
    gTrafficBaseline.learnDuration = durationSecs * 1000;
    gTrafficBaseline.learnStart    = millis();
    gTrafficBaseline.state         = BaselineState::LEARNING;
    xSemaphoreGive(trafficBaselineMutex);
    Serial.printf("[TRAFFIC] Baseline learning started: %us\n", durationSecs);
}

void baselineStop() {
    if (xSemaphoreTake(trafficBaselineMutex, pdMS_TO_TICKS(100)) != pdTRUE) return;
    gTrafficBaseline.state = BaselineState::IDLE;
    xSemaphoreGive(trafficBaselineMutex);
    Serial.println("[TRAFFIC] Baseline stopped");
}

static void finalize() {
    if (gTrafficBaseline.state != BaselineState::LEARNING) return;
    const float mins = fmaxf(0.01f, (millis() - gTrafficBaseline.learnStart) / 60000.0f);
    gTrafficBaseline.radarDetPerMin = (float)gTrafficBaseline.lrnEvents / mins;
    if (gTrafficBaseline.lrnScanCnt > 0) {
        gTrafficBaseline.devAvgUnique = gTrafficBaseline.lrnUniqueSum / gTrafficBaseline.lrnScanCnt;
        gTrafficBaseline.devAvgBle    = gTrafficBaseline.lrnBleSum    / gTrafficBaseline.lrnScanCnt;
        gTrafficBaseline.devAvgWifi   = gTrafficBaseline.lrnWifiSum   / gTrafficBaseline.lrnScanCnt;
    }
    gTrafficBaseline.state = BaselineState::ESTABLISHED;
    Serial.printf("[TRAFFIC] Established: %.2f det/min  %.1f dev/scan\n",
                  gTrafficBaseline.radarDetPerMin, gTrafficBaseline.devAvgUnique);
}

void baselineTick() {
    if (gTrafficBaseline.state != BaselineState::LEARNING) return;
    if (millis() - gTrafficBaseline.learnStart < gTrafficBaseline.learnDuration) return;
    if (xSemaphoreTake(trafficBaselineMutex, pdMS_TO_TICKS(50)) != pdTRUE) return;
    if (gTrafficBaseline.state == BaselineState::LEARNING)  // re-check under lock
        finalize();
    xSemaphoreGive(trafficBaselineMutex);
}

void baselineFeedRadar(const RadarSample &s) {
    if (xSemaphoreTake(trafficBaselineMutex, pdMS_TO_TICKS(10)) != pdTRUE) return;

    gTrafficBaseline.evtRing[gTrafficBaseline.evtHead] = s.t_ms;
    gTrafficBaseline.evtHead = (gTrafficBaseline.evtHead + 1) % 60;
    if (gTrafficBaseline.evtCount < 60) gTrafficBaseline.evtCount++;

    if (gTrafficBaseline.state == BaselineState::LEARNING) {
        if (millis() - gTrafficBaseline.learnStart >= gTrafficBaseline.learnDuration) {
            finalize();
        } else {
            gTrafficBaseline.lrnEvents++;
            const float kmh = s.speed_mps * 3.6f;
            const int   bin = (kmh < 10.0f) ? 0 : (kmh < 30.0f) ? 1 : 2;
            gTrafficBaseline.lrnSpdCnt[bin]++;
            const int ci = (int)s.targetClass;
            if (ci >= 0 && ci < 4) gTrafficBaseline.lrnClsCnt[ci]++;
        }
    }

    xSemaphoreGive(trafficBaselineMutex);
}

void baselineFeedScan(int unique, int ble, int wifi) {
    if (xSemaphoreTake(trafficBaselineMutex, pdMS_TO_TICKS(10)) != pdTRUE) return;

    gTrafficBaseline.lastScanUnique = (float)unique;
    gTrafficBaseline.lastScanBle    = (float)ble;
    gTrafficBaseline.lastScanWifi   = (float)wifi;

    if (gTrafficBaseline.state == BaselineState::LEARNING) {
        gTrafficBaseline.lrnScanCnt++;
        gTrafficBaseline.lrnUniqueSum += unique;
        gTrafficBaseline.lrnBleSum    += ble;
        gTrafficBaseline.lrnWifiSum   += wifi;
    }

    xSemaphoreGive(trafficBaselineMutex);
}

float baselinePhysicalRatio() {
    if (gTrafficBaseline.state != BaselineState::ESTABLISHED) return NAN;
    if (gTrafficBaseline.radarDetPerMin < 0.01f) return 0.0f;
    const uint32_t now = millis();
    int recent = 0;
    // Walk ring backwards — entries are oldest-first so newest is just before evtHead
    for (int i = 0; i < gTrafficBaseline.evtCount; i++) {
        const int idx = (gTrafficBaseline.evtHead - 1 - i + 60) % 60;
        if (now - gTrafficBaseline.evtRing[idx] <= 60000) recent++;
    }
    return (float)recent / gTrafficBaseline.radarDetPerMin;
}

float baselineDeviceRatio() {
    if (gTrafficBaseline.state != BaselineState::ESTABLISHED) return NAN;
    if (gTrafficBaseline.devAvgUnique < 0.1f) return NAN;
    return gTrafficBaseline.lastScanUnique / gTrafficBaseline.devAvgUnique;
}

String baselineStatusJson() {
    StaticJsonDocument<256> doc;
    const BaselineState st = gTrafficBaseline.state;
    doc["state"] = st == BaselineState::IDLE        ? "idle"        :
                   st == BaselineState::LEARNING    ? "learning"    : "established";

    if (st == BaselineState::LEARNING) {
        uint32_t el = millis() - gTrafficBaseline.learnStart;
        if (el > gTrafficBaseline.learnDuration) el = gTrafficBaseline.learnDuration;
        doc["elapsed"]  = el / 1000;
        doc["duration"] = gTrafficBaseline.learnDuration / 1000;
    }
    if (st == BaselineState::ESTABLISHED) {
        const float pr = baselinePhysicalRatio();
        const float dr = baselineDeviceRatio();
        if (!isnan(pr)) doc["physRatio"] = pr;
        if (!isnan(dr)) doc["devRatio"]  = dr;
        doc["detPerMin"]  = gTrafficBaseline.radarDetPerMin;
        doc["avgDevices"] = gTrafficBaseline.devAvgUnique;
    }
    String out;
    serializeJson(doc, out);
    return out;
}
