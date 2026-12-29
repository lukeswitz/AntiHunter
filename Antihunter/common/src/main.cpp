// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "main.h"
#include "mac_hex.h"
#include "triangulation.h"
#include "baseline.h"
#include "campaign.h"
#include <SPI.h>
#include <algorithm>
#include <Arduino.h>
#include <Preferences.h>
#include "ah_network.h"
#include "scanner.h"
#include "hardware.h"
#include "detect.h"
#include "meshcore_link.h"
#include "fleet_relay.h"
#include "cache_heap.h"
#include "csi.h"
#if AH_WEB_UI
#include "web_api.h"
#endif
#include <SD.h>
#include <TinyGPSPlus.h>
#include <HardwareSerial.h>
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_rom_sys.h"

#include "esp_mac.h"
#include "esp_random.h"
#include "bootloader_random.h"

#if defined(ARDUINO_XIAO_ESP32C5) && !defined(AH_NO_MAC_BOOT_RESET)
#include "esp_private/startup_internal.h"
#include "hal/modem_syscon_ll.h"
#include "hal/modem_lpcon_ll.h"
#include "soc/pcr_reg.h"

ESP_SYSTEM_INIT_FN(ah_mac_boot_reset, CORE, BIT(0), 2)
{
    modem_syscon_ll_reset_all(&MODEM_SYSCON);
    modem_lpcon_ll_reset_all(&MODEM_LPCON);
    SET_PERI_REG_MASK(PCR_MODEM_CONF_REG, PCR_MODEM_RST_EN);
    CLEAR_PERI_REG_MASK(PCR_MODEM_CONF_REG, PCR_MODEM_RST_EN);
    return ESP_OK;
}
#endif

#ifdef ARDUINO_XIAO_ESP32C5
#ifndef AH_EXTMEM_THRESHOLD
#define AH_EXTMEM_THRESHOLD 16
#endif
SET_LOOP_TASK_STACK_SIZE(5120);
void ahPsramBarrierInit(void);
#endif

Preferences prefs;
ScanMode currentScanMode = SCAN_WIFI;
std::vector<uint8_t> CHANNELS = DEFAULT_CHANNELS;
std::atomic<bool> stopRequested(false);

unsigned long lastRTCUpdate = 0;

TaskHandle_t workerTaskHandle = nullptr;
TaskHandle_t blueTeamTaskHandle = nullptr;
extern std::atomic<bool> scanning;

antihunter::ResultsText antihunter::lastResults;
std::mutex antihunter::lastResultsMutex;

static void meshRxProcessLine(const String &line, bool radioPrefixed) {
  if (line.length() == 0) return;
  if (!line.startsWith("[")) Serial.printf("[MESH RX] %s\n", meshRedactSecrets(line).c_str());
  fleetDevHeard(line);

  String toProcess, senderId;
  meshSplitSender(line, senderId, toProcess, radioPrefixed);

  mesh_observeInbound(senderId, toProcess);
  const bool viaRelay = fleetUnwrapReply(senderId, toProcess);
  meshFleetObserve(senderId, toProcess, !viaRelay);
  fleetObserveReply(senderId, toProcess, viaRelay);
  detect_fleetObserve(senderId, line);

  if (toProcess.startsWith("PMKID_HARVEST:") ||
             toProcess.startsWith("EVILTWIN:") ||
             toProcess.startsWith("SAE_DOS:") ||
             toProcess.startsWith("DEAUTH_FLOOD:") ||
             toProcess.startsWith("BEACON_FORGE:") ||
             toProcess.startsWith("PMKID_FORGE:") ||
             toProcess.startsWith("EAPOL_BAIT:") ||
             toProcess.startsWith("PROBE_FLOOD:") ||
             toProcess.startsWith("PROBE_FLOOD_BEHAVE:") ||
             toProcess.startsWith("ASSOC_SLEEP:") ||
             toProcess.startsWith("RECON:") ||
             toProcess.startsWith("RID_CLAIM:") ||
             toProcess.startsWith("RID_RX:") ||
             toProcess.startsWith("BLOOM:") ||
             toProcess.startsWith("FRAG:") ||
             toProcess.startsWith("IDHASH:") ||
             toProcess.startsWith("HSHK:") ||
             toProcess.startsWith("KRACK:") ||
             toProcess.startsWith("ATTACKER_HUNT:") ||
             toProcess.startsWith("PWNAGOTCHI:") ||
             toProcess.startsWith("RADIO_DETECTED:") ||
             toProcess.startsWith("JAMMING:") ||
             toProcess.startsWith("BEACON_FLOOD:") ||
             toProcess.startsWith("AUTH_FLOOD:") ||
             toProcess.startsWith("DEAUTH_FORGE:") ||
             toProcess.startsWith("DEAUTH_AP_TARGETED:") ||
             toProcess.startsWith("OWE_ABUSE:") ||
             toProcess.startsWith("PROBE_FLOOD_AP:") ||
             toProcess.startsWith("SSID_CONFUSION:") ||
             toProcess.startsWith("CSA_SPOOF:") ||
             toProcess.startsWith("QUIET_ABUSE:") ||
             toProcess.startsWith("MESH_FLOOD:") ||
             toProcess.startsWith("MESH_SPOOF_SELF:") ||
             toProcess.startsWith("JAMMING_BASELINE:") ||
             toProcess.startsWith("KARMA_CAND:") ||
             toProcess.startsWith("KARMA_CONFIRMED:") ||
             toProcess.startsWith("TOF_PING:") ||
             toProcess.startsWith("TOF_PONG:") ||
             toProcess.startsWith("FLEET_AP:") ||
             toProcess.startsWith("FLEET_RADIO:")) {
    detect_processMesh(senderId, toProcess);
  } else {
    processMeshMessage(line, true, radioPrefixed);
  }
}

static TaskHandle_t s_uartForwardTask = nullptr;

void uartForwardTask(void *parameter) {
  static String meshBuffer = "";
  static fleet::RxFrame rxFrame{3, {0}};

  for (;;) {
    String rxChunk = "";
    if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
      const size_t MAX_DRAIN_BYTES = 256;
      size_t drained = 0;
      while (Serial1.available() && drained < MAX_DRAIN_BYTES) {
        const char rc = (char)Serial1.read();
        if (g_meshcoreTransport) meshcoreFeedByte((uint8_t)rc);
        else {
          meshcoreSniffByte((uint8_t)rc);
          rxChunk += rc;
        }
        drained++;
      }
      xSemaphoreGive(serial1Mutex);
    }

    if (g_meshcoreTransport) {
      meshBuffer = "";
      String mcText;
      while (meshcoreNextText(mcText)) {
        int lineStart = 0;
        for (int k = 0; k <= (int)mcText.length(); k++) {
          if (k == (int)mcText.length() || mcText[k] == '\n' || mcText[k] == '\r') {
            if (k > lineStart) meshRxProcessLine(mcText.substring(lineStart, k), false);
            lineStart = k + 1;
          }
        }
      }
      meshcorePoll();
    }

    for (size_t i = 0; i < rxChunk.length(); i++) {
      char c = rxChunk[i];
#if defined(AH_USB_ECHO) && (AH_USB_ECHO)
      Serial.write(c);
#endif

      if (c == '\n' || c == '\r') {
        const char *radio = fleet::rxFrame(rxFrame, meshBuffer.c_str());
        meshRxProcessLine(radio ? String(radio) + meshBuffer : meshBuffer, true);
        meshBuffer = "";
      } else {
        meshBuffer += c;
        if (meshBuffer.length() > 1024) {
          meshBuffer = "";
        }
      }
    }
    meshcoreAutoTick();
    vTaskDelay(pdMS_TO_TICKS(2));
  }
}

String macFmt6(const uint8_t *m) {
    char b[18];
    snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X", 
             m[0], m[1], m[2], m[3], m[4], m[5]);
    return String(b);
}

bool parseMac6(const String &in, uint8_t out[6]) {
    return parseMacHex(in.c_str(), in.length(), out);
}

inline uint16_t u16(const uint8_t *p) { 
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8); 
}

bool isZeroOrBroadcast(const uint8_t *mac) {
    bool all0 = true, allF = true;
    for (int i = 0; i < 6; i++) {
        if (mac[i] != 0x00) all0 = false;
        if (mac[i] != 0xFF) allF = false;
    }
    return all0 || allF;
}

static bool isValidChannel(int ch) {
    if (ch >= 1 && ch <= 14) return true;
#ifdef ARDUINO_XIAO_ESP32C5
    switch (ch) {
        case 36: case 40: case 44: case 48:
        case 149: case 153: case 157: case 161: case 165:
            return true;
    }
#endif
    return false;
}

void parseChannelsCSV(const String &csv) {
    std::vector<uint8_t> next;
    if (csv.indexOf("..") >= 0) {
        int a = csv.substring(0, csv.indexOf("..")).toInt();
        int b = csv.substring(csv.indexOf("..") + 2).toInt();
        if (a < 1) a = 1;
        if (b > 255) b = 255;
        for (int ch = a; ch <= b; ch++) {
            if (isValidChannel(ch)) next.push_back((uint8_t)ch);
        }
    } else {
        int start = 0;
        while (start < csv.length()) {
            int comma = csv.indexOf(',', start);
            if (comma < 0) comma = csv.length();
            int ch = csv.substring(start, comma).toInt();
            if (isValidChannel(ch)) next.push_back((uint8_t)ch);
            start = comma + 1;
        }
    }
    if (next.empty()) next = DEFAULT_CHANNELS;
#if AH_WEB_UI
    const bool hasAp = std::any_of(next.begin(), next.end(),
        [](uint8_t ch) { return ch == (uint8_t)AP_CHANNEL; });
    if (!hasAp) next.push_back((uint8_t)AP_CHANNEL);
#endif
    String applied;
    {
        std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
        CHANNELS.swap(next);
        rebuildActiveChannels();
        for (size_t i = 0; i < CHANNELS.size(); ++i) {
            if (i) applied += ',';
            applied += String(CHANNELS[i]);
        }
    }
    Serial.printf("[CHANNELS] applied %s\n", applied.c_str());
}

void sendNodeIdUpdate() {
    float esp_temp = temperatureRead();
    String timestamp = getFormattedTimestamp();
    timestamp.replace(" ", "_");

    String nodeMsg = getNodeId() + ": Time:" + timestamp + " Temp:" + String(esp_temp, 1) + "C";

    if (gpsValid) {
        float mLat, mLon; gpsSnap(mLat, mLon);
        nodeMsg += " GPS:" + String(mLat, 6) + "," + String(mLon, 6);
    }

    if (!triangulationActive && hbEnabled) {
        Serial.println(nodeMsg);
        sendToSerial1(nodeMsg, true);
    }
}

static void randomizeRadioIdentity() {
    static const esp_mac_type_t kTypes[] = {ESP_MAC_BASE, ESP_MAC_WIFI_STA, ESP_MAC_WIFI_SOFTAP, ESP_MAC_BT};
    bootloader_random_enable();
    esp_fill_random(g_bootEntropy, sizeof(g_bootEntropy));
    for (esp_mac_type_t t : kTypes) {
        uint8_t mac[6];
        esp_fill_random(mac, sizeof(mac));
        mac[0] = (uint8_t)((mac[0] & 0xFE) | 0x02);
        esp_err_t err = esp_iface_mac_addr_set(mac, t);
        Serial.printf("[MAC] type=%d %02x:%02x:%02x:%02x:%02x:%02x (status: %d)\n", (int)t,
                      mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], err);
    }
    bootloader_random_disable();
}

void memMark(const char *what) {
    Serial.printf("[MEM] %-16s internal=%u largest=%u psram=%u tasks=%u\n", what,
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                  (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                  (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                  (unsigned)uxTaskGetNumberOfTasks());
}

// cppcheck-suppress unusedFunction // Arduino entry point, called by the framework
void setup() {
#if AH_SD_PROBE
    const int sdPins[4] = {SD_CS_PIN, SD_CLK_PIN, SD_MOSI_PIN, SD_MISO_PIN};
    int sdLevels[4];
    for (int i = 0; i < 4; i++) {
        gpio_input_enable((gpio_num_t)sdPins[i]);
        sdLevels[i] = gpio_get_level((gpio_num_t)sdPins[i]);
    }
#endif
    delay(1000);
    Serial.setRxBufferSize(4096);
    Serial.begin(115200);
    usbRecoverRx();
    delay(300);
#if AH_SD_PROBE
    Serial.printf("[SDPROBE] pins at first instruction: CS=%d SCK=%d MOSI=%d MISO=%d reset=%d\n", sdLevels[0], sdLevels[1],
                  sdLevels[2], sdLevels[3], (int)esp_reset_reason());
#endif

    Serial.println(AH_WEB_UI ? "\n=== Antihunter " AH_CHIP_TAG "[FULL] Boot ===" : "\n=== Antihunter " AH_CHIP_TAG "[Headless] Boot ===");
    Serial.printf("[BUILD] sha=%s epoch=%lu\n", AH_GIT_SHA, (unsigned long)AH_BUILD_EPOCH);
    randomizeRadioIdentity();
    recordBootReason();

#ifdef ARDUINO_XIAO_ESP32C5
    if (psramFound()) heap_caps_malloc_extmem_enable(AH_EXTMEM_THRESHOLD);
    ahPsramBarrierInit();
    Serial.printf("[MEM] C5: PSRAM heap routing on (>=%uB -> PSRAM; WiFi/LWIP + ISR queues internal). psram_free=%u internal_free=%u\n",
                  (unsigned)AH_EXTMEM_THRESHOLD,
                  (unsigned)ESP.getFreePsram(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
#else
    if (psramFound()) {
        heap_caps_malloc_extmem_enable(16);
        Serial.printf("[MEM] PSRAM heap routing on (>16B -> PSRAM). psram_free=%u internal_free=%u\n",
                      (unsigned)ESP.getFreePsram(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    }
#endif
    if (cacheHeapInit(AH_SYSTEM_PSRAM_BYTES))
        Serial.printf("[MEM] cache region %u bytes; %u bytes of PSRAM left for the system\n",
                      (unsigned)cacheHeapSize(), (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
    else
        Serial.println("[MEM] cache region not created; caches share the system PSRAM heap");
    antihunter::lastResults = "No scan data yet.";
    csiInit();

    delay(400);
    memMark("setup");
    initializeHardware();
    delay(10);
    memMark("hardware");
    initializeDroneDetector();
    delay(20);
    initializeSD();
    logBootRecord();
    if (!wasCleanBoot()) loadResultsSnapshot();
    memMark("sd+snapshot");

    if (waitForInitialConfig()) {
        delay(1000);
    }

    delay(500);
    loadConfiguration();
    meshcoreLoadPref();
    calibrationLoad();
    campaignInit();
    memMark("config");

    Serial.println("Waiting for mesh device stability...");
    delay(10000);

    initializeNetwork();
    ensureErasePSK();
    delay(500);
    memMark("network");
    initializeGPS();
    delay(1000);
    initializeRTC();
    fleetRelayInit();
    delay(500);
    memMark("gps+rtc");

    initializeVibrationSensor();
    delay(50);
    initializeScanner();
#if AH_WEB_UI
    deviceListCatalogStart();
#endif
    delay(50);
    memMark("scanner");
    initializeDetect();
    delay(50);
#ifdef ARDUINO_XIAO_ESP32C5
    initializeGpsPps(4);
#else
    initializeGpsPps(21);
#endif
    if (ahCreateResidentTask(detectTask, "DetectTask", 8192, NULL, 3, NULL, SCAN_CORE) != pdPASS)
        Serial.println("[BOOT] ERROR: DetectTask create failed - detection/sentinel inactive");
    memMark("detect+task");
    {
        uint8_t selfMac[6];
        esp_wifi_get_mac(WIFI_IF_AP, selfMac);
#if AH_WEB_UI
        webSetSelfApIdentity(selfMac);
#else
        detect_setSelfApIdentity(selfMac, nullptr);
        Serial.printf("[SENTINEL] self-filter mac=%02X:%02X:%02X:%02X:%02X:%02X\n",
                      selfMac[0],selfMac[1],selfMac[2],selfMac[3],selfMac[4],selfMac[5]);
#endif
    }
    if (prefs.getBool("sentBoot", false)) {
        sentinel_setUserEnabled(true);
        Serial.println("[SENTINEL] Boot-enable ON (persisted) — starting sentinel");
    } else {
        sentinel_setUserEnabled(false);
        Serial.println("[SENTINEL] OFF on boot (enable manually)");
    }

    if (ahCreateTask(uartForwardTask, "UARTForwardTask", 8192, NULL, 2, &s_uartForwardTask, SCAN_CORE) != pdPASS)
        Serial.println("[BOOT] ERROR: UARTForwardTask create failed - mesh RX bridge down");
    delay(120);
    memMark("boot complete");

#if AH_WEB_UI
    webBootBanner();
#else
    Serial.println("===== ANTIHUNTER DIGINODE " AH_CHIP_TAG "v1.0.5.2 BETA HEADLESS BOOT COMPLETE =====");
    Serial.printf("NODE ID: %s\n", getNodeId().c_str());
    Serial.println("RANDOMIZED MAC: (assigned when WiFi starts — sentinel/scan)");
#endif

    delay(2000);
}

// cppcheck-suppress unusedFunction // Arduino entry point, called by the framework
void loop() {
    static unsigned long lastSaveSend = 0;
    static unsigned long lastHbSend = 0;
    static unsigned long lastHeapCheck = 0;

    markUptimeAlive();

    if (g_channelsAmended.exchange(false)) saveConfiguration();

    processUSBToMesh();

    // Battery saver mode - minimal operations
    if (batterySaverEnabled) {

        sendBatterySaverHeartbeat();

        updateGPSLocation();
        
        checkAndSendVibrationAlert();

        // Tamper detection still active
        if (tamperEraseActive) {
            checkTamperTimeout();
        }

        if (millis() - lastSaveSend > 600000) {
            saveConfiguration();
            lastSaveSend = millis();
        }
        serviceDeferredSave();
#if AH_WEB_UI
        serviceSdRepair();
#endif
        saveResultsSnapshot();

        vTaskDelay(pdMS_TO_TICKS(500));
        return;
    }

    // Normal operation mode
    static bool s_bleUserWasBusy = false;
    bool bleUserNow = scanning.load() || workerTaskHandle || triangulationActive.load();
    if (s_bleUserWasBusy && !bleUserNow) {
        radioReleaseBLE();
    }
    s_bleUserWasBusy = bleUserNow;

    triangulationReleaseStale();
    baselineTrilatPump();
    static bool s_scanWasBusy = false;
    bool scanBusyNow = scanning.load() || workerTaskHandle || blueTeamTaskHandle || triangulationActive.load();
    if (s_scanWasBusy && !scanBusyNow) {
        sentinel_resumeAfterScan();
    }
    s_scanWasBusy = scanBusyNow;
    scheduleTick();
    fleetRelayTick();
    attack_responsePump();

    if (millis() - lastSaveSend > 600000 && !triangulationActive) {
        saveConfiguration();
        lastSaveSend = millis();
    }
    if (!triangulationActive) serviceDeferredSave();

    if (millis() - lastHbSend > hbInterval && !triangulationActive) {
        sendNodeIdUpdate();
        lastHbSend = millis();
    }

    if (millis() - lastRTCUpdate > 1000) {
        if (!triangulationActive) {
            updateRTCTime();
            disciplineRTCFromGPS();
        }
        updateGPSLocation();
        lastRTCUpdate = millis();
    }

    if (tamperEraseActive) {
        checkTamperTimeout();
    }

    checkAndSendVibrationAlert();
    serviceVibrationAutoScan();
#if AH_WEB_UI
    serviceSdRepair();
#endif
    saveResultsSnapshot();

    if (millis() - lastHeapCheck > 30000) {
        uint32_t freeHeap = ESP.getFreeHeap();
        char dbStack[64] = "";
#if AH_WEB_UI
        const int32_t dbFree = dbWorkerStackFree();
        const int32_t quickFree = sdQuickStackFree();
        char dbPart[32];
        char quickPart[32];
        if (dbFree < 0) snprintf(dbPart, sizeof(dbPart), "none");
        else snprintf(dbPart, sizeof(dbPart), "%u", (unsigned)dbFree);
        if (quickFree < 0) snprintf(quickPart, sizeof(quickPart), "none");
        else snprintf(quickPart, sizeof(quickPart), "%u", (unsigned)quickFree);
        snprintf(dbStack, sizeof(dbStack), " dbprepStackFree=%s sdquickStackFree=%s", dbPart, quickPart);
#endif
        Serial.printf("[HEAP] int=%u largest=%u minever=%u psram=%u tasks=%u meshRxStackFree=%u%s\n",
                      (unsigned)freeHeap,
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                      (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                      (unsigned)uxTaskGetNumberOfTasks(),
                      s_uartForwardTask ? (unsigned)uxTaskGetStackHighWaterMark(s_uartForwardTask) : 0u, dbStack);
        Serial.printf("[CACHE] region=%u free=%u minfree=%u system_psram=%u system_minever=%u\n",
                      (unsigned)cacheHeapSize(), (unsigned)cacheHeapFreeBytes(), (unsigned)cacheHeapMinFreeBytes(),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM), (unsigned)cacheHeapSystemMinFreeBytes());
        if (freeHeap < 25000) {
            Serial.printf("[HEAP] LOW: %u bytes free\n", freeHeap);
        }
        printQueueDrops();
        lastHeapCheck = millis();
    }

    vTaskDelay(pdMS_TO_TICKS(100));
}