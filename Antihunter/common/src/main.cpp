#include "main.h"
#include "triangulation.h"
#include "campaign.h"
#include <SPI.h>
#include <algorithm>
#include <Arduino.h>
#include <Preferences.h>
#include "ah_network.h"
#include "scanner.h"
#include "hardware.h"
#include "detect.h"
#include "cache_heap.h"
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

ESP_SYSTEM_INIT_FN(ah_mac_boot_reset, CORE, BIT(0), 2)
{
    modem_syscon_ll_reset_wifimac(&MODEM_SYSCON);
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

std::string antihunter::lastResults = "No scan data yet.";
std::mutex antihunter::lastResultsMutex;

static TaskHandle_t s_uartForwardTask = nullptr;

void uartForwardTask(void *parameter) {
  static String meshBuffer = "";

  for (;;) {
    String rxChunk = "";
    uint32_t lastRxMicros = 0;
    if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(10)) == pdTRUE) {
      const size_t MAX_DRAIN_BYTES = 256;
      size_t drained = 0;
      while (Serial1.available() && drained < MAX_DRAIN_BYTES) {
        rxChunk += (char)Serial1.read();
        lastRxMicros = micros();
        drained++;
      }
      xSemaphoreGive(serial1Mutex);
    }

    for (size_t i = 0; i < rxChunk.length(); i++) {
      char c = rxChunk[i];
#if defined(AH_USB_ECHO) && (AH_USB_ECHO)
      Serial.write(c);
#endif

      if (c == '\n' || c == '\r') {
        if (meshBuffer.length() > 0) {
          if (!meshBuffer.startsWith("[")) Serial.printf("[MESH RX] %s\n", meshRedactSecrets(meshBuffer).c_str());
          fleetDevHeard(meshBuffer);

          String toProcess, senderId;
          meshSplitSender(meshBuffer, senderId, toProcess);

          mesh_observeInbound(senderId, toProcess);
          const bool viaRelay = fleetUnwrapReply(senderId, toProcess);
          meshFleetObserve(senderId, toProcess, !viaRelay);
          fleetObserveReply(senderId, toProcess, viaRelay);
          detect_fleetObserve(senderId, meshBuffer);

          if (toProcess.startsWith("TIME_SYNC_REQ:")) {
            processMeshTimeSyncWithDelay(senderId, toProcess, lastRxMicros);
          } else {
            // Phase 1-3: detect-module mesh prefixes (sender required for quorum)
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
              processMeshMessage(meshBuffer);
            }
          }

          meshBuffer = "";
        }
      } else {
        meshBuffer += c;
        if (meshBuffer.length() > 1024) {
          meshBuffer = "";
        }
      }
    }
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
    String t;
    for (size_t i = 0; i < in.length(); ++i) {
        char c = in[i];
        if (isxdigit((int)c)) t += (char)toupper(c);
    }
    if (t.length() != 12) return false;
    for (int i = 0; i < 6; i++) {
        out[i] = (uint8_t)strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
    }
    return true;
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
    if (next.empty()) next = {1,2,3,4,5,6,7,8,9,10,11};
#if AH_WEB_UI
    const bool hasAp = std::any_of(next.begin(), next.end(),
        [](uint8_t ch) { return ch == (uint8_t)AP_CHANNEL; });
    if (!hasAp) next.push_back((uint8_t)AP_CHANNEL);
#endif
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    CHANNELS.swap(next);
    rebuildActiveChannels();
}

void sendNodeIdUpdate() {
    float esp_temp = temperatureRead();
    String timestamp = getFormattedTimestamp();
    timestamp.replace(" ", "_");

    String nodeMsg = getNodeId() + ": Time:" + timestamp + " Temp:" + String(esp_temp, 1) + "C";

    if (gpsValid) {
        nodeMsg += " GPS:" + String(gpsLat, 6) + "," + String(gpsLon, 6);
    }

    if (!triangulationActive && hbEnabled) {
        Serial.println(nodeMsg);
        sendToSerial1(nodeMsg, true);
    }
}

#if AH_WEB_UI
void randomizeMacAddress() {
    uint8_t newMACAddress[6];
    newMACAddress[0] = (random(0, 256) & 0xFE) | 0x02;
    for (int i = 1; i < 6; i++) {
        newMACAddress[i] = random(0, 256);
    }
    esp_err_t err = esp_wifi_set_mac(WIFI_IF_AP, newMACAddress);
    Serial.printf("[MAC] Randomized MAC: %02x:%02x:%02x:%02x:%02x:%02x (status: %d)\n",
                  newMACAddress[0], newMACAddress[1], newMACAddress[2],
                  newMACAddress[3], newMACAddress[4], newMACAddress[5], err);
}
#endif

static void randomizeRadioIdentity() {
    static const esp_mac_type_t kTypes[] = {ESP_MAC_BASE, ESP_MAC_WIFI_STA, ESP_MAC_WIFI_SOFTAP, ESP_MAC_BT};
    bootloader_random_enable();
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
    delay(50);
    memMark("scanner");
    initializeDetect();
    delay(50);
#ifdef ARDUINO_XIAO_ESP32C5
    initializeGpsPps(4);
#else
    initializeGpsPps(21);
#endif
    if (ahCreateResidentTask(detectTask, "DetectTask", 8192, NULL, 3, NULL, 1) != pdPASS)
        Serial.println("[BOOT] ERROR: DetectTask create failed - detection/sentinel inactive");
    memMark("detect+task");
    {
        uint8_t selfMac[6];
        esp_wifi_get_mac(WIFI_IF_AP, selfMac);
#if AH_WEB_UI
        String ssid = prefsGetString("apSsid", AP_SSID);
        if (ssid.length() == 0) ssid = AP_SSID;
        detect_setSelfApIdentity(selfMac, ssid.c_str());
        Serial.printf("[SENTINEL] self-filter mac=%02X:%02X:%02X:%02X:%02X:%02X ssid=%s\n",
                      selfMac[0],selfMac[1],selfMac[2],selfMac[3],selfMac[4],selfMac[5], ssid.c_str());
#else
        detect_setSelfApIdentity(selfMac, nullptr);
        Serial.printf("[SENTINEL] self-filter mac=%02X:%02X:%02X:%02X:%02X:%02X\n",
                      selfMac[0],selfMac[1],selfMac[2],selfMac[3],selfMac[4],selfMac[5]);
#endif
    }
#if AH_SENTINEL
    if (prefs.getBool("sentBoot", false)) {
        sentinel_setUserEnabled(true);
        Serial.println("[SENTINEL] Boot-enable ON (persisted) — starting sentinel");
    } else {
        sentinel_setUserEnabled(false);
        Serial.println("[SENTINEL] OFF on boot (enable manually)");
    }
#else
    sentinel_setUserEnabled(false);
    Serial.println("[SENTINEL] Not built into this firmware (stable channel)");
#endif

    if (ahCreateTask(uartForwardTask, "UARTForwardTask", 8192, NULL, 2, &s_uartForwardTask, 1) != pdPASS)
        Serial.println("[BOOT] ERROR: UARTForwardTask create failed - mesh RX bridge down");
    delay(120);
    memMark("boot complete");

#if AH_WEB_UI
    Serial.println("===== ANTIHUNTER DIGINODE " AH_CHIP_TAG "v1.0.5 STABLE BOOT COMPLETE =====");

    String currentSsid = prefsGetString("apSsid", AP_SSID);
    String currentPass = prefsGetString("apPass", AP_PASS);
    String currentNodeId = getNodeId();

    if (currentSsid.length() == 0) currentSsid = AP_SSID;
    if (currentPass.length() == 0) currentPass = AP_PASS;

    Serial.printf("NODE ID: %s\n", currentNodeId.c_str());
    Serial.printf("WEB UI: http://192.168.4.1/ (SSID: %s, PASS: %s)\n",
                  currentSsid.c_str(), currentPass.c_str());
    Serial.printf("RANDOMIZED MAC: %s\n", WiFi.softAPmacAddress().c_str());
#else
    Serial.println("===== ANTIHUNTER DIGINODE " AH_CHIP_TAG "v1.0.5 STABLE HEADLESS BOOT COMPLETE =====");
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
        Serial.printf("[HEAP] int=%u largest=%u minever=%u psram=%u tasks=%u meshRxStackFree=%u\n",
                      (unsigned)freeHeap,
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT),
                      (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
                      (unsigned)uxTaskGetNumberOfTasks(),
                      s_uartForwardTask ? (unsigned)uxTaskGetStackHighWaterMark(s_uartForwardTask) : 0u);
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