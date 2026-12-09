// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "triangulation.h"
#include "scanner.h"
#include <atomic>

extern std::atomic<bool> stopRequested;
extern TaskHandle_t calibrationTaskHandle;
extern TaskHandle_t coordinatorSetupTaskHandle;
extern std::atomic<bool> triOperatorStop;
extern std::atomic<bool> triStopInProgress;
extern float s_calDist;
extern float s_calWifiRssi;
extern float s_calBleRssi;

static TaskHandle_t triStopTaskHandle = nullptr;

static void triStopTask(void *pv) {
    (void)pv;
    stopTriangulation();
    triStopTaskHandle = nullptr;
    vTaskDelete(NULL);
}

// stopTriangulation() blocks 10s+ collecting reports - never run it on async_tcp or the mesh RX task
void requestTriangulationStop() {
    triOperatorStop.store(true);
    if (!triangulationActive && coordinatorSetupTaskHandle == nullptr) {
        stopTriangulation();
        return;
    }
    if (triStopTaskHandle != nullptr || triStopInProgress.load()) {
        Serial.println("[TRIANGULATE] Stop already running - escalating operator abort");
        return;
    }
    if (ahCreateTask(triStopTask, "triStop", 4096, nullptr, 2, &triStopTaskHandle, 1) != pdPASS) {
        triStopTaskHandle = nullptr;
        stopRequested = true;
        Serial.println("[TRIANGULATE] Stop task create failed - signalled scan task instead");
    }
}

String calibrationJson() {
    auto num = [](float v) { return isnan(v) ? String("null") : String(v, 1); };
    bool on = s_calDist > 0.0f;
    return String("{\"running\":") + (calibrationTaskHandle ? "true" : "false") +
           ",\"distance\":" + (on ? String(s_calDist, 1) : String("null")) +
           ",\"wifiRssi0\":" + (on && !isnan(s_calWifiRssi) ? num(pathLoss.rssi0_wifi) : String("null")) +
           ",\"bleRssi0\":" + (on && !isnan(s_calBleRssi) ? num(pathLoss.rssi0_ble) : String("null")) + "}";
}
