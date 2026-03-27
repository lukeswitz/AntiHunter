/* RADARNODE firmware — HLK-LD2451 radar + GPS + SD + vibration + mesh serial
 *
 * Node type: RADARNODE (complements DIGINODE WiFi/BLE scanner nodes)
 * Mesh role: sends RADAR detections + VIBRATION alerts; responds to TIME_SYNC
 *
 * UART allocation (S3):
 *   UART0 (MeshSerial) — mesh on GPIO4/5   (same as DIGINODE-S3)
 *   UART1 (GPS)        — GPS on GPIO44/43  (same as DIGINODE-S3)
 *   UART2 (RadarSerial)— radar on GPIO3/6  (freed RTC I2C pins)
 *
 * UART allocation (C5 new board):
 *   UART0 (MeshSerial) — mesh on GPIO7/23
 *   UART1 (GPS)        — GPS on GPIO12/11  (standard header, same as DIGINODE-C5)
 *   LP_UART (Radar)    — radar on MTCK(A3)/MTDO(A4) back pads (GPIO4/5)
 *   GPIO2 pad          — vibration sensor interrupt
 */

#include "main.h"
#include "hardware.h"
#include "radar.h"
#include "scanner.h"
#include "baseline.h"
#include "traffic_baseline.h"
#include "network.h"
#include <Arduino.h>

// Run mesh forward task on core 1 (Arduino loop() is on core 1 by default on
// dual-core; on single-core C5 it will run on core 0 — FreeRTOS handles this)
#define MESH_FWD_CORE 0

static unsigned long lastGPSUpdate    = 0;
static unsigned long lastDiscipline   = 0;
static unsigned long lastHeapLog      = 0;
static unsigned long lastHeartbeat    = 0;
static unsigned long lastClockRequest = 0;  // unused — no RTC on RADARNODE

// ── setup ─────────────────────────────────────────────────────────────────────
void setup() {
    delay(500);
    Serial.begin(115200);
    delay(300);
    Serial.println("\n=== RADARNODE Boot ===");

    initializeHardware();   // NVS, node ID

    extern SemaphoreHandle_t latestSampleMutex, radarStatsMutex;
    extern SemaphoreHandle_t scanTriggerSemaphore, scanStopSemaphore;
    extern SemaphoreHandle_t trafficBaselineMutex, detectionEventsMutex;
    latestSampleMutex    = xSemaphoreCreateMutex();
    radarStatsMutex      = xSemaphoreCreateMutex();
    scanTriggerSemaphore = xSemaphoreCreateBinary();
    scanStopSemaphore    = xSemaphoreCreateBinary();
    trafficBaselineMutex = xSemaphoreCreateMutex();
    detectionEventsMutex = xSemaphoreCreateMutex();

    initializeNetwork();    // mesh UART first — remaps UART0 TX off GPIO11 (radar TX pin)
                            // before SD init generates IDF log errors that corrupt the sensor
    initializeSD();         // SD card (optional)
    initializeGPS();        // GPS UART1
    initializeVibrationSensor();
    initializeRadar();      // radar UART2 — library owns UART, starts radarBridgeTask
    initializeBaseline();         // 200-device RAM LRU baseline
    initializeTrafficBaseline();  // radar rate + device count traffic baseline
    initializeScanner();    // WiFi+BLE scan task, triggered by radar state machine

    // Mesh forward: reads MESH_SERIAL, dispatches processMeshMessage()
    xTaskCreatePinnedToCore(uartForwardTask, "MeshFwd", 4096, NULL, 2, NULL, MESH_FWD_CORE);

    Serial.println("=== RADARNODE Boot complete ===");
    Serial.printf("Node: %s  AP: 192.168.4.1\n", getNodeId().c_str());

    lastClockRequest = millis();  // suppress initial sync request
}

// ── loop ──────────────────────────────────────────────────────────────────────
void loop() {
    while (GPS.available()) gps.encode(GPS.read());

    unsigned long now = millis();

    if (now - lastGPSUpdate > 1000) {
        updateGPSLocation();
        lastGPSUpdate = now;
    }

    if (now - lastDiscipline > 10000) {
        disciplineClockFromGPS();
        lastDiscipline = now;
    }

    checkAndSendVibrationAlert();
    baselineTick(); //-- TODO tick the baseline when needed only, 
    radarWs.cleanupClients();
    scanWs.cleanupClients();
    logWs.cleanupClients();

    // Periodic heartbeat to mesh (every 10 min)
    if (now - lastHeartbeat > 600000) {
        const char *radarSt = (radarState == RadarState::TRIGGERED) ? "TRIGGERED" :
                              (radarState == RadarState::LINGER)    ? "LINGER"    : "IDLE";
        uint32_t dets = 0, alms = 0;
        if (xSemaphoreTake(radarStatsMutex, pdMS_TO_TICKS(20)) == pdTRUE) {
            dets = radarStats.totalDetections;
            alms = radarStats.alarmCount;
            xSemaphoreGive(radarStatsMutex);
        }
        char hb[160];
        snprintf(hb, sizeof(hb),
            "%s: HEARTBEAT GPS:%s RADAR:%s DETS:%lu ALMS:%lu",
            getNodeId().c_str(),
            gpsValid ? "LOCKED" : "SEARCHING",
            radarSt,
            (unsigned long)dets,
            (unsigned long)alms);
        sendToMeshSerial(String(hb), false);
        lastHeartbeat = now;
    }

    if (now - lastHeapLog > 30000) {
        uint32_t heap = ESP.getFreeHeap();
        Serial.printf("[HEAP] %uB free\n", heap);
        if (heap < 30000) Serial.printf("[HEAP] WARNING: low heap\n");
        lastHeapLog = now;
    }

    vTaskDelay(pdMS_TO_TICKS(5));
}