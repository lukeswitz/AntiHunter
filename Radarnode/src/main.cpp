/* RADARNODE firmware — HLK-LD2451 radar + GPS + SD + mesh serial
 *
 * Node type: RADARNODE (complements DIGINODE WiFi/BLE scanner nodes)
 * Mesh role: sends RADAR detections; responds to TIME_SYNC
 *
 * UART allocation (S3):
 *   UART0 (MeshSerial) — mesh on GPIO4/5   (same as DIGINODE-S3)
 *   UART1 (GPS)        — GPS on GPIO44/43  (same as DIGINODE-S3)
 *   UART2 (RadarSerial)— radar on GPIO3/6  (freed RTC I2C pins)
 *
 * UART allocation (C5 new board):
 *   UART0 (MeshSerial) — mesh on RX=GPIO12/TX=GPIO11 (native U0RXD/U0TXD)
 *   UART1 (RadarSerial)— radar/HLK on RX=GPIO7/TX=GPIO23
 *   I2C (GPS)          — u-blox DDC on D2/D5 (SDA=GPIO25, SCL=GPIO24); LP_UART pins are back-pad only
 */

#include "main.h"
#include "hardware.h"
#include "radar.h"
#include "scanner.h"
#include "baseline.h"
#include "network.h"
#include <Arduino.h>
#include <WiFi.h>
#include "esp_log.h"

static int meshSafeVprintf(const char *fmt, va_list ap) {
    char buf[256];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n > 0 && Serial) Serial.write((const uint8_t *)buf, n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1);
    return n;
}

// Run mesh forward task on core 1 (Arduino loop() is on core 1 by default on
// dual-core; on single-core C5 it will run on core 0 — FreeRTOS handles this)
#define MESH_FWD_CORE 0

static unsigned long lastGPSUpdate    = 0;
static unsigned long lastDiscipline   = 0;
static unsigned long lastHeapLog      = 0;
static unsigned long lastHeartbeat    = 0;
static unsigned long lastClockRequest = 0;  // todo strip

float temp_c = temperatureRead();
float temp_f = (temp_c * 9.0 / 5.0) + 32.0;

// ── diagnosticCheckup ────────────────────────────────────────────────────────
static void diagnosticCheckup() {
    Serial.println("\n[DIAG] Peripheral Validation:");

    bool meshOk = (MeshSerial.available() >= 0);
    Serial.printf("  Mesh:  %s (%d bytes in RX buffer)\n",
                  meshOk ? "OK" : "FAIL", MeshSerial.available());

    extern bool sdAvailable;
    bool sdOk = false;
    if (sdAvailable) {
        SDLock lk(1000);
        if (lk.ok()) {
            File root = SD.open("/");
            sdOk = (bool)root;
            if (root) root.close();
        }
    }
    Serial.printf("  SD:    %s (mounted: %s)\n",
                  sdOk ? "OK" : "FAIL", sdAvailable ? "yes" : "no");

    extern RadarState radarState;
    const char *radarStateName = (radarState == RadarState::TRIGGERED) ? "TRIGGERED" :
                                 (radarState == RadarState::LINGER)    ? "LINGER"    : "IDLE";
    Serial.printf("  Radar: %s\n", radarStateName);

    extern bool gpsValid;
    extern float gpsLat, gpsLon;
    Serial.printf("  GPS:   %s", gpsValid ? "LOCKED" : "SEARCHING");
    if (gpsValid) Serial.printf(" (%.4f, %.4f)", gpsLat, gpsLon);
    Serial.println();
    Serial.println();
}

// ── setup ─────────────────────────────────────────────────────────────────────
void setup() {
    delay(500);
    Serial.begin(115200);
    delay(300);
    esp_log_set_vprintf(meshSafeVprintf);
    Serial.println("\n=== RADARNODE Boot ===");

    initializeHardware();   // NVS, node ID
    initializeNetwork();    // mesh UART first — claims UART0 on RX=GPIO12/TX=GPIO11
                            // before SD init generates IDF log errors that corrupt the sensor
    initializeSD();         // SD card (optional)
    initializeGPS();        // GPS UART1
    initializeRadar();      // radar UART2 — library owns UART, starts radarBridgeTask
    initializeBaseline();   // 200-device RAM LRU baseline
    initializeScanner();    // WiFi+BLE scan task, triggered by radar state machine

    diagnosticCheckup();

    xTaskCreatePinnedToCore(uartForwardTask, "MeshFwd",   4096, NULL, 2, NULL, MESH_FWD_CORE);
    xTaskCreatePinnedToCore(meshDrainTask,   "MeshDrain", 4096, NULL, 2, NULL, MESH_FWD_CORE);

    startWebServer();  // after all mutexes (radar/detection/scanner) exist — prevents NULL-queue assert from polling clients

    Serial.println("=== RADARNODE Boot complete ===");
    Serial.printf("Node: %s  AP: 192.168.4.1\n", getNodeId().c_str());

    lastClockRequest = millis();  // suppress initial sync request
    
    String startupMsg = getNodeId() + ": STARTUP: System initialized";
    startupMsg += " GPS:";
    startupMsg += (gpsValid ? "LOCKED " : "SEARCHING ");
    startupMsg += "TEMP: " + String(temp_c, 1) + "C / " + String(temp_f, 1) + "F\n";
    sendToMeshSerial(startupMsg, false);
    

}

// ── loop ──────────────────────────────────────────────────────────────────────
void loop() {
    // GPS drain + periodic fix validation / clock discipline
    gpsDrain();

    if (Serial.available()) {
        int cmd = Serial.read();
        if (cmd == 's' || cmd == 'S') {
            Serial.printf("[DBG] manual scan trigger — heap=%u\n", ESP.getFreeHeap());
            xSemaphoreGive(scanTriggerSemaphore);
        } else if (cmd == 'd' || cmd == 'D') {
            diagnosticCheckup();
        }
    }

    unsigned long now = millis();

    if (now - lastGPSUpdate > 1000) {
        updateGPSLocation();
        lastGPSUpdate = now;
    }

    if (now - lastDiscipline > 10000) {
        disciplineClockFromGPS();
        lastDiscipline = now;
    }

    radarWs.cleanupClients();
    scanWs.cleanupClients();
    logWs.cleanupClients();

    // Periodic heartbeat to mesh (every 10 min)
    if (now - lastHeartbeat > 600000) {
        String hb = getNodeId() + ": HEARTBEAT GPS:"
                  + String(gpsValid ? "LOCKED" : "SEARCHING")
                  + "TEMP:" + String(temp_c, 1) + "C / " + String(temp_f, 1) + "F\n";
        sendToMeshSerial(hb, false);
        lastHeartbeat = now;
    }

    if (now - lastHeapLog > 30000) {
        uint32_t heap = ESP.getFreeHeap();
        if (heap < 40000) Serial.printf("[HEAP] LOW: %uB free\n", heap);
        lastHeapLog = now;
    }

    vTaskDelay(pdMS_TO_TICKS(5));
}
