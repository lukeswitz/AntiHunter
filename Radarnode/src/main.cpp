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
#include "network.h"
#include <Arduino.h>

// Run mesh forward task on core 1 (Arduino loop() is on core 1 by default on
// dual-core; on single-core C5 it will run on core 0 — FreeRTOS handles this)
#define MESH_FWD_CORE 0

static unsigned long lastGPSUpdate    = 0;
static unsigned long lastDiscipline   = 0;
static unsigned long lastHeapLog      = 0;
static unsigned long lastHeartbeat    = 0;
static unsigned long lastClockRequest = 0;

// ── setup ─────────────────────────────────────────────────────────────────────
void setup() {
    delay(500);
    Serial.begin(115200);
    delay(300);
    Serial.println("\n=== RADARNODE Boot ===");

    initializeHardware();   // NVS, node ID
    initializeSD();         // SD card (optional)
    initializeNetwork();    // mesh UART, WiFi AP, mDNS, HTTP, WS, BLE
    initializeGPS();        // GPS UART1
    initializeVibrationSensor();
    initializeRadar();      // radar UART2 — library owns UART, starts radarBridgeTask
    initializeBaseline();   // 200-device RAM LRU baseline
    initializeScanner();    // WiFi+BLE scan task, triggered by radar state machine

    // Mesh forward: reads MESH_SERIAL, dispatches processMeshMessage()
    xTaskCreatePinnedToCore(uartForwardTask, "MeshFwd", 4096, NULL, 2, NULL, MESH_FWD_CORE);

    Serial.println("=== RADARNODE Boot complete ===");
    Serial.printf("Node: %s  AP: 192.168.4.1\n", getNodeId().c_str());

    // Ask the mesh for current time on first boot
    lastClockRequest = millis();
    String req = getNodeId() + ": TIME_SYNC_REQ:0:0:" + String(micros()) + ":0";
    sendToMeshSerial(req, false);
}

// ── loop ──────────────────────────────────────────────────────────────────────
void loop() {
    // GPS drain + periodic fix validation / clock discipline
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
    radarWs.cleanupClients();
    scanWs.cleanupClients();
    logWs.cleanupClients();

    // Periodic heartbeat to mesh (every 10 min)
    if (now - lastHeartbeat > 600000) {
        String hb = getNodeId() + ": HEARTBEAT GPS:"
                  + String(gpsValid ? "LOCKED" : "SEARCHING")
                  + " RADAR:online";
        sendToMeshSerial(hb, false);
        lastHeartbeat = now;
    }

    // Request time sync if clock still unset after 60 s
    if (getClockEpoch() == 0 && now - lastClockRequest > 60000) {
        String req = getNodeId() + ": TIME_SYNC_REQ:0:0:" + String(micros()) + ":0";
        sendToMeshSerial(req, false);
        lastClockRequest = now;
    }

    if (now - lastHeapLog > 30000) {
        uint32_t heap = ESP.getFreeHeap();
        if (heap < 40000) Serial.printf("[HEAP] LOW: %uB free\n", heap);
        lastHeapLog = now;
    }

    vTaskDelay(pdMS_TO_TICKS(5));
}
