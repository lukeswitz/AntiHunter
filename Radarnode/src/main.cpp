// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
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
 * C5: mesh UART0 GPIO7/23, radar UART1 GPIO25/24, GPS SoftwareSerial GPIO12/11
 */

#include "main.h"
#include "hardware.h"
#include "radar.h"
#include "scanner.h"
#include "baseline.h"
#include "traffic_baseline.h"
#include "network.h"
#include "tri.h"
#include <Arduino.h>
#include <WiFi.h>
#include "esp_log.h"
#include "esp_heap_caps.h"

#ifndef RN_EXTMEM_THRESHOLD
#define RN_EXTMEM_THRESHOLD 16
#endif

static int meshSafeVprintf(const char *fmt, va_list ap) {
    char buf[256];
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    if (n > 0 && Serial) Serial.write(reinterpret_cast<const uint8_t *>(buf), n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1);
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

    const char *radarStateName = (radarState == RadarState::TRIGGERED) ? "TRIGGERED" :
                                 (radarState == RadarState::LINGER)    ? "LINGER"    : "IDLE";
    Serial.printf("  Radar: %s\n", radarStateName);

    Serial.printf("  GPS:   %s", gpsValid ? "LOCKED" : "SEARCHING");
    if (gpsValid) Serial.printf(" (%.4f, %.4f)", gpsLat, gpsLon);
    Serial.println();
    Serial.println();
}

// ── setup ─────────────────────────────────────────────────────────────────────
// cppcheck-suppress unusedFunction // Arduino entry point, called by the framework
void setup() {
    delay(500);
    Serial.begin(115200);
    delay(300);
    esp_log_set_vprintf(meshSafeVprintf);
    Serial.println("\n=== RADARNODE " RADARNODE_VERSION " Boot ===");

#ifdef ARDUINO_XIAO_ESP32C5
    // C5 has 320KB HP SRAM and the image eats most of it; without this the 4096B ALWAYSINTERNAL default starves WiFi
    if (psramFound()) heap_caps_malloc_extmem_enable(RN_EXTMEM_THRESHOLD);
    Serial.printf("[MEM] C5: PSRAM heap routing on (>=%uB -> PSRAM; WiFi/LWIP + ISR queues internal). psram_free=%u internal_free=%u\n",
                  (unsigned)RN_EXTMEM_THRESHOLD,
                  (unsigned)ESP.getFreePsram(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
#else
    if (psramFound()) {
        heap_caps_malloc_extmem_enable(64);
        Serial.printf("[MEM] PSRAM heap routing on (>=64B -> PSRAM). psram_free=%u internal_free=%u\n",
                      (unsigned)ESP.getFreePsram(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    }
#endif

    initializeHardware();   // NVS, node ID
    triInit();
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
// cppcheck-suppress unusedFunction // Arduino entry point, called by the framework
void loop() {
    // GPS drain + periodic fix validation / clock discipline
    gpsDrain();

    // baselineFeedRadar() only finalizes on a radar sample; without this the
    // learn window never closes when the sensor is quiet
    baselineTick();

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
        uint32_t internalFree = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
        uint32_t internalBlk  = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        if (internalFree < 40000)
            Serial.printf("[HEAP] LOW: internal=%uB blk=%uB psram=%uB\n",
                          (unsigned)internalFree, (unsigned)internalBlk, (unsigned)ESP.getFreePsram());
        lastHeapLog = now;
    }

    vTaskDelay(pdMS_TO_TICKS(5));
}
