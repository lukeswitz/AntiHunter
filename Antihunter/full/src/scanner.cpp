#include <ArduinoJson.h>
#include <SD.h>
#include <WiFi.h>
#include <NimBLEAddress.h>
#include <NimBLEDevice.h>
#include <NimBLEAdvertisedDevice.h>
#include <NimBLEScan.h>
#include <algorithm>
#include "randomization.h"
#include <string>
#include <atomic>
#include <mutex>
#include "scanner.h"
#include "hardware.h"
#include "network.h"
#include "triangulation.h"
#include "baseline.h"
#include "main.h"

extern "C"
{
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "esp_timer.h"
#include "esp_coexist.h"
}

// RF handlers
void radioStartSTA();
void radioStopSTA();
void radioStartBLE();
void radioStopBLE();

extern Preferences prefs;
static std::vector<Target> targets;
QueueHandle_t macQueue = nullptr;
std::set<String> uniqueMacs;
std::map<String, uint32_t> deviceLastSeen;
const uint32_t DEDUPE_WINDOW = 30000;
std::vector<Hit> hitsLog;
static esp_timer_handle_t hopTimer = nullptr;
static uint32_t lastScanStart = 0, lastScanEnd = 0;
uint32_t lastScanSecs = 0;
bool lastScanForever = false;
static std::map<String, String> apCache;
static std::map<String, String> bleDeviceCache;

static portMUX_TYPE rfConfigMux = portMUX_INITIALIZER_UNLOCKED;

const size_t MAX_AP_CACHE = 200;
const size_t MAX_BLE_CACHE = 200;

// BLE 
NimBLEScan *pBLEScan;
static void sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type);

// Scan intervals
uint32_t WIFI_SCAN_INTERVAL = 4000;
uint32_t BLE_SCAN_INTERVAL = 2000;

// Scanner status variables
std::atomic<bool> scanning(false);
std::atomic<int> totalHits(0);
std::atomic<uint32_t> framesSeen(0);
std::atomic<uint32_t> bleFramesSeen(0);

std::map<String, DeviceHistory> deviceHistory;
uint32_t deviceAbsenceThreshold = 120000;
uint32_t reappearanceAlertWindow = 300000;
int8_t significantRssiChange = 20;

std::vector<Allowlist> allowlist;

// Scan config
RFScanConfig rfConfig = {
    .wifiChannelTime = 120,
    .wifiScanInterval = 6000,
    .bleScanInterval = 2000,
    .bleScanDuration = 3000,
    .preset = 1,
#if CONFIG_IDF_TARGET_ESP32C5
    .wifiChannels = "1,6,11,36,40,44,48,149,153,157,161,165",
#else
    .wifiChannels = "1..14",
#endif
    .globalRssiThreshold = -90
};

const uint32_t SCAN_MESH_SLOT_CYCLE_MS = 15000;
const uint32_t SCAN_MESH_NUM_SLOTS = 5;
const uint32_t SCAN_MESH_SLOT_DURATION_MS = SCAN_MESH_SLOT_CYCLE_MS / SCAN_MESH_NUM_SLOTS;
const uint32_t SLOT_GUARD_MS = 200;  // Guard time at slot boundaries
const uint32_t INTER_MESSAGE_DELAY_MS = 50;  // Minimum delay between mesh messages
static uint32_t scanMeshCycleStartTime = 0;

static uint8_t getScanNodeSlot() {
    String nodeId = getNodeId();
    uint32_t hash = 0;
    for (size_t i = 0; i < nodeId.length(); i++) {
        hash = hash * 31 + nodeId.charAt(i);
    }
    return hash % SCAN_MESH_NUM_SLOTS;
}

// Returns remaining milliseconds in current slot, or 0 if not in our slot
static uint32_t getTimeRemainingInSlot() {
    if (scanMeshCycleStartTime == 0) {
        scanMeshCycleStartTime = millis();
    }
    uint32_t elapsed = millis() - scanMeshCycleStartTime;
    uint32_t positionInCycle = elapsed % SCAN_MESH_SLOT_CYCLE_MS;
    uint8_t currentSlot = positionInCycle / SCAN_MESH_SLOT_DURATION_MS;

    if (currentSlot != getScanNodeSlot()) {
        return 0;  // Not our slot
    }

    uint32_t slotStart = currentSlot * SCAN_MESH_SLOT_DURATION_MS;
    uint32_t slotEnd = slotStart + SCAN_MESH_SLOT_DURATION_MS;
    uint32_t remaining = slotEnd - positionInCycle;
    return remaining;
}

static bool isMyScanMeshSlot() {
    if (scanMeshCycleStartTime == 0) {
        scanMeshCycleStartTime = millis();
    }
    uint32_t elapsed = millis() - scanMeshCycleStartTime;
    uint32_t positionInCycle = elapsed % SCAN_MESH_SLOT_CYCLE_MS;
    uint8_t currentSlot = positionInCycle / SCAN_MESH_SLOT_DURATION_MS;
    return currentSlot == getScanNodeSlot();
}

// Check if safe to send (in slot with sufficient guard time remaining)
static bool canSendInSlot() {
    uint32_t remaining = getTimeRemainingInSlot();
    return remaining > SLOT_GUARD_MS;
}

void setRFPreset(uint8_t preset) {
    switch(preset) {
        case 0:
            rfConfig.wifiChannelTime = 300;
            rfConfig.wifiScanInterval = 8000;
            rfConfig.bleScanInterval = 4000;
            rfConfig.bleScanDuration = 3000;
            rfConfig.globalRssiThreshold = -80;
            break;
        case 1:
            rfConfig.wifiChannelTime = 160;
            rfConfig.wifiScanInterval = 6000;
            rfConfig.bleScanInterval = 3000;
            rfConfig.bleScanDuration = 3000;
            rfConfig.globalRssiThreshold = -90;
            break;
        case 2:
            rfConfig.wifiChannelTime = 110;
            rfConfig.wifiScanInterval = 4000;
            rfConfig.bleScanInterval = 2000;
            rfConfig.bleScanDuration = 2000;
            rfConfig.globalRssiThreshold = -70;
            break;
        default:
            preset = 1;
            setRFPreset(1);
            return;
    }
    rfConfig.preset = preset;
    WIFI_SCAN_INTERVAL = rfConfig.wifiScanInterval;
    BLE_SCAN_INTERVAL = rfConfig.bleScanInterval;
    
    prefs.putUInt("rfPreset", preset);
    prefs.putInt("globalRSSI", rfConfig.globalRssiThreshold);
    
    Serial.printf("[RF] Preset %d: WiFi chan=%dms interval=%dms, BLE interval=%dms duration=%dms, RSSI threshold=%ddBm\n",
                 preset, rfConfig.wifiChannelTime, rfConfig.wifiScanInterval, 
                 rfConfig.bleScanInterval, rfConfig.bleScanDuration, rfConfig.globalRssiThreshold);
}

void setCustomRFConfig(uint32_t wifiChanTime, uint32_t wifiInterval, uint32_t bleInterval, uint32_t bleDuration, const String &channels, int8_t rssiThreshold) {
    rfConfig.wifiChannelTime = constrain(wifiChanTime, 50, 300);
    rfConfig.wifiScanInterval = constrain(wifiInterval, 1000, 10000);
    rfConfig.bleScanInterval = constrain(bleInterval, 1000, 10000);
    rfConfig.bleScanDuration = constrain(bleDuration, 1000, 5000);
    rfConfig.globalRssiThreshold = constrain(rssiThreshold, -128, -10);
    rfConfig.preset = 3;
    
    if (channels.length() > 0) {
        rfConfig.wifiChannels = channels;
        parseChannelsCSV(channels);
        prefs.putString("channels", channels);
    }
    
    WIFI_SCAN_INTERVAL = rfConfig.wifiScanInterval;
    BLE_SCAN_INTERVAL = rfConfig.bleScanInterval;
    
    prefs.putUInt("wifiChanTime", rfConfig.wifiChannelTime);
    prefs.putUInt("wifiInterval", rfConfig.wifiScanInterval);
    prefs.putUInt("bleInterval", rfConfig.bleScanInterval);
    prefs.putUInt("bleDuration", rfConfig.bleScanDuration);
    prefs.putInt("globalRSSI", rfConfig.globalRssiThreshold);
    prefs.putUInt("rfPreset", 3);
    
    Serial.printf("[RF] Custom config: WiFi chan=%dms interval=%dms, BLE interval=%dms duration=%dms, RSSI threshold=%ddBm%s\n",
                 rfConfig.wifiChannelTime, rfConfig.wifiScanInterval, 
                 rfConfig.bleScanInterval, rfConfig.bleScanDuration,
                 rfConfig.globalRssiThreshold,
                 channels.length() > 0 ? (", channels=" + channels).c_str() : "");
}

RFScanConfig getRFConfig() {
    return rfConfig;
}

int8_t getGlobalRssiThreshold() {
    return rfConfig.globalRssiThreshold;
}

void setGlobalRssiThreshold(int8_t threshold) {
    if (threshold >= -128 && threshold <= -10) {
        rfConfig.globalRssiThreshold = threshold;
        prefs.putInt("globalRSSI", threshold);
        Serial.printf("[RF] Global RSSI threshold set to %d dBm\n", threshold);
    }
}

void loadRFConfigFromPrefs() {
    uint8_t preset = prefs.getUInt("rfPreset", 1);
    if (preset < 3) {
        setRFPreset(preset);
    } else {
        uint32_t wct = prefs.getUInt("wifiChanTime", 120);
        uint32_t wsi = prefs.getUInt("wifiInterval", 5000);
        uint32_t bsi = prefs.getUInt("bleInterval", 2000);
        uint32_t bsd = prefs.getUInt("bleDuration", 3000);
        String channels = prefs.getString("channels", "1..14");
        int8_t rssiThreshold = prefs.getInt("globalRSSI", -90);
        setCustomRFConfig(wct, wsi, bsi, bsd, channels, rssiThreshold);
    }
    
    Serial.printf("[RF] Loaded config - Preset: %d, RSSI threshold: %d dBm\n", rfConfig.preset, rfConfig.globalRssiThreshold);
}

// Detection system variables
std::vector<DeauthHit> deauthLog;
std::atomic<uint32_t> deauthCount(0);
std::atomic<uint32_t> disassocCount(0);
bool deauthDetectionEnabled = false;
QueueHandle_t deauthQueue = nullptr;

// Deauth Detection
std::map<String, uint32_t> deauthSourceCounts;
std::map<String, uint32_t> deauthTargetCounts;
std::map<String, std::vector<uint32_t>> deauthTimings;

// Triangulation
TriangulationAccumulator triAccum = {0};
std::mutex triAccumMutex;
static const uint32_t TRI_SEND_INTERVAL = 2000;

// External declarations
extern Preferences prefs;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern std::vector<uint8_t> CHANNELS;
extern TaskHandle_t blueTeamTaskHandle;
extern String macFmt6(const uint8_t *m);
extern bool parseMac6(const String &in, uint8_t out[6]);
extern bool isZeroOrBroadcast(const uint8_t *mac);

// Helper functions 
inline uint16_t u16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

inline int clampi(int v, int lo, int hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static bool parseMacLike(const String &ln, Target &out)
{
    if (ln.startsWith("T-") && ln.length() >= 6 && ln.length() <= 9) {
        // T-#### format
        bool validId = true;
        for (size_t i = 2; i < ln.length(); i++) {
            if (!isdigit(ln[i])) {
                validId = false;
                break;
            }
        }
        
        if (validId) {
            memset(&out, 0, sizeof(out));
            strncpy(out.identityId, ln.c_str(), sizeof(out.identityId) - 1);
            out.identityId[sizeof(out.identityId) - 1] = '\0';
            out.len = 0;  // 0 indicates identity ID, not MAC
            return true;
        }
    }
    
    // MAC
    String t;
    for (size_t i = 0; i < ln.length(); ++i)
    {
        char c = ln[i];
        if (isxdigit((int)c))
            t += (char)toupper(c);
    }
    if (t.length() == 12)
    {
        for (int i = 0; i < 6; i++)
        {
            out.bytes[i] = (uint8_t)strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
        }
        out.len = 6;
        return true;
    }
    if (t.length() == 6)
    {
        for (int i = 0; i < 3; i++)
        {
            out.bytes[i] = (uint8_t)strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
        }
        out.len = 3;
        return true;
    }
    return false;
}

size_t getTargetCount()
{
    return targets.size();
}

bool matchesIdentityMac(const char* identityId, const uint8_t* mac)
{
    if (!identityId || strlen(identityId) == 0 || !mac) {
        return false;
    }

    extern std::map<String, DeviceIdentity> deviceIdentities;
    extern std::mutex randMutex;
    
    std::lock_guard<std::mutex> lock(randMutex);

    String idStr(identityId);
    auto it = deviceIdentities.find(idStr);
    if (it == deviceIdentities.end()) {
        return false;
    }
    
    const DeviceIdentity& identity = it->second;
    
    for (const auto& macAddr : identity.macs) {
        if (memcmp(macAddr.bytes.data(), mac, 6) == 0) {
            return true;
        }
    }
    
    return false;
}

String getTargetsList()
{
    String out;
    for (auto &t : targets)
    {
        if (t.len == 0 && strlen(t.identityId) > 0) {
            out += String(t.identityId);
        }
        else if (t.len == 6)
        {
            char b[18];
            snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X",
                     t.bytes[0], t.bytes[1], t.bytes[2], t.bytes[3], t.bytes[4], t.bytes[5]);
            out += b;
        }
        else
        {
            char b[9];
            snprintf(b, sizeof(b), "%02X:%02X:%02X", t.bytes[0], t.bytes[1], t.bytes[2]);
            out += b;
        }
        out += "\n";
    }
    return out;
}

void saveTargetsList(const String &txt)
{
    prefs.putString("maclist", txt);
    targets.clear();
    int start = 0;
    while (start < txt.length())
    {
        int nl = txt.indexOf('\n', start);
        if (nl < 0)
            nl = txt.length();
        String line = txt.substring(start, nl);
        line.trim();
        if (line.length())
        {
            Target t;
            if (parseMacLike(line, t))
            {
                targets.push_back(t);
            }
        }
        start = nl + 1;
    }
}

static inline bool matchesMac(const uint8_t *mac)
{
    for (auto &t : targets)
    {
        if (t.len == 0 && strlen(t.identityId) > 0) {
            if (matchesIdentityMac(t.identityId, mac)) {
                return true;
            }
        }
        else if (t.len == 6)
        {
            bool eq = true;
            for (int i = 0; i < 6; i++)
            {
                if (mac[i] != t.bytes[i])
                {
                    eq = false;
                    break;
                }
            }
            if (eq)
                return true;
        }
        else if (t.len == 3)
        {
            if (mac[0] == t.bytes[0] && mac[1] == t.bytes[1] && mac[2] == t.bytes[2])
            {
                return true;
            }
        }
    }
    return false;
}

static void hopTimerCb(void *)
{
    if (!hopTimer || CHANNELS.empty()) return;
    static size_t idx = 0;
#if CONFIG_IDF_TARGET_ESP32C5
    // C5 is Dual-Band Single Concurrent (DBSC) with one shared radio.
    // Problem: esp_wifi_set_promiscuous(true) prevents the SoftAP from sending
    // beacons, causing clients to disconnect — even on 2.4 GHz channels.
    // 5 GHz hops make it worse: manual esp_wifi_set_channel() to a 5G channel
    // while the SoftAP is configured on a 2.4G channel triggers
    // ESP_ERR_INVALID_ARG (IDFGH-17362, open as of IDF v5.5.2).
    //
    // Fix: use esp_wifi_scan_start() with channel_bitmap targeting CHANNELS.
    // In STA+AP coexistence mode the driver runs this as a background scan,
    // returning to the AP home channel every home_chan_dwell_time (30 ms min)
    // internally — beacon TX is maintained without application involvement and
    // there is no restore race. Both 2.4 GHz and 5 GHz channels are supported
    // via the bitmap; the driver handles band switching on the shared radio.
    static wifi_scan_config_t cfg  = {};
    cfg.scan_type                  = WIFI_SCAN_TYPE_PASSIVE;
    cfg.scan_time.passive          = 120;
    cfg.show_hidden                = true;
    cfg.home_chan_dwell_time        = 30;
    cfg.channel_bitmap.ghz_2g      = 0;
    cfg.channel_bitmap.ghz_5g      = 0;

    for (uint8_t ch : CHANNELS) {
        if (ch >= 1 && ch <= 14) {
            cfg.channel_bitmap.ghz_2g |= (1u << (ch - 1));
        } else if (ch >= 36) {
            cfg.channel_bitmap.ghz_5g |= (1u << ((ch - 36) / 4));
        }
    }

    esp_err_t err = esp_wifi_scan_start(&cfg, true);
    if (err == ESP_ERR_INVALID_STATE) {
        return;
    }
    esp_wifi_scan_stop();
#else
    idx = (idx + 1) % CHANNELS.size();
    esp_wifi_set_channel(CHANNELS[idx], WIFI_SECOND_CHAN_NONE);
#endif
}

// Deauth type
String getDeauthReasonText(uint16_t reasonCode) {
    switch (reasonCode) {
        case 1: return "Unspecified reason";
        case 2: return "Previous authentication no longer valid";
        case 6: return "Class 2 frame from non-authenticated station";
        case 7: return "Class 3 frame from non-associated station";
        default: return "Reason code " + String(reasonCode);
    }
}

static void IRAM_ATTR detectDeauthFrame(const wifi_promiscuous_pkt_t *ppkt) {
    if (!deauthDetectionEnabled) return;
    if (!ppkt || ppkt->rx_ctrl.sig_len < 28) return;
    
    const uint8_t *payload = ppkt->payload;
    
    uint8_t version = (payload[0] & 0x03);
    uint8_t type = (payload[0] >> 2) & 0x03;
    uint8_t subtype = (payload[0] >> 4) & 0x0F;
    
    if (type != 0 || version != 0) return;
    
    bool isDisassoc = (subtype == 0x0A);
    bool isDeauth = (subtype == 0x0C);
    
    if (!isDisassoc && !isDeauth) return;
    
    DeauthHit hit;
    memcpy(hit.destMac, payload + 4, 6);
    memcpy(hit.srcMac, payload + 10, 6);
    memcpy(hit.bssid, payload + 16, 6);
    hit.reasonCode = (payload[24] | (payload[25] << 8));

    hit.rssi = ppkt->rx_ctrl.rssi;
    hit.channel = ppkt->rx_ctrl.channel;
    hit.timestamp = millis();
    hit.isDisassoc = isDisassoc;
    hit.isBroadcast = (memcmp(hit.destMac, "\xFF\xFF\xFF\xFF\xFF\xFF", 6) == 0);
    hit.companyId = 0;
    
    bool isAttack = false;
    
    if (hit.isBroadcast) {
        isAttack = true;
    }
    
    static std::map<String, std::vector<uint32_t>> targetHistory;
    static uint32_t lastCleanupTime = 0;
    
    String destMacStr = macFmt6(hit.destMac);
    uint32_t now = millis();
    
    targetHistory[destMacStr].push_back(now);
    
    auto& times = targetHistory[destMacStr];
    times.erase(
        std::remove_if(times.begin(), times.end(),
            [now](uint32_t t) { return (now - t) > DEAUTH_TARGETED_WINDOW; }),
        times.end()
    );
    
    if (times.size() >= DEAUTH_TARGETED_THRESHOLD) {
        isAttack = true;
    }
    
    if (hit.reasonCode == 1 || hit.reasonCode == 2 || 
        hit.reasonCode == 6 || hit.reasonCode == 7) {
        isAttack = true;
    }
    
    if ((now - lastCleanupTime) > DEAUTH_CLEANUP_INTERVAL) {
        for (auto it = targetHistory.begin(); it != targetHistory.end(); ) {
            auto& vec = it->second;
            vec.erase(
                std::remove_if(vec.begin(), vec.end(),
                    [now](uint32_t t) { return (now - t) > DEAUTH_TARGETED_WINDOW; }),
                vec.end()
            );
            
            if (vec.empty()) {
                it = targetHistory.erase(it);
            } else {
                ++it;
            }
        }
        
        if (targetHistory.size() > DEAUTH_HISTORY_MAX_SIZE) {
            size_t toRemove = targetHistory.size() - DEAUTH_HISTORY_MAX_SIZE;
            auto it = targetHistory.begin();
            for (size_t i = 0; i < toRemove && it != targetHistory.end(); ++i) {
                it = targetHistory.erase(it);
            }
        }
        
        lastCleanupTime = now;
    }
    
    if (isAttack) {
        if (hit.isDisassoc) {
            disassocCount = disassocCount + 1;
        } else {
            deauthCount = deauthCount + 1;
        }
        
        if (deauthLog.size() < MAX_LOG_SIZE) {
            deauthLog.push_back(hit);
        }
        
        String alert = "[DEAUTH] ";
        alert += hit.isDisassoc ? "DISASSOC " : "DEAUTH ";
        alert += macFmt6(hit.srcMac) + " -> " + destMacStr;
        alert += " RSSI:" + String(hit.rssi) + " CH:" + String(hit.channel);
        alert += " | " + getDeauthReasonText(hit.reasonCode);
        
        if (hit.isBroadcast) {
            alert += " [BROADCAST ATTACK]";
        } else {
            alert += " [TARGETED x" + String(times.size()) + "]";
        }
        
        Serial.println(alert);
        logToSD(alert);
    }
}

// Main NimBLE callback
class MyBLEScanCallbacks : public NimBLEScanCallbacks {
    void onResult(const NimBLEAdvertisedDevice* advertisedDevice) {
        bleFramesSeen = bleFramesSeen + 1;

        int8_t rssi = advertisedDevice->getRSSI();
        if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) {
            return;
        }

        uint8_t mac[6];
        NimBLEAddress addr = advertisedDevice->getAddress();
        String macStr = addr.toString().c_str();
        if (!parseMac6(macStr, mac)) return;

        String deviceName = "Unknown";
        if (advertisedDevice->haveName()) {
            std::string nimbleName = advertisedDevice->getName();
            if (nimbleName.length() > 0) {
                deviceName = "";
                for (size_t i = 0; i < nimbleName.length() && i < 31; i++) {
                    uint8_t c = (uint8_t)nimbleName[i];
                    if (c >= 32 && c <= 126) {
                        deviceName += (char)c;
                    }
                }
                if (deviceName.length() == 0) {
                    deviceName = "Unknown";
                }
            }
        }

        bool isMatch = false;
        if (triangulationActive) {
            isMatch = (memcmp(mac, triangulationTarget, 6) == 0);
        } else {
            isMatch = matchesMac(mac);
        }
        
        if (isMatch) {
            Hit h;
            memcpy(h.mac, mac, 6);
            h.rssi = advertisedDevice->getRSSI();
            h.ch = 0;
            strncpy(h.name, deviceName.c_str(), sizeof(h.name) - 1);
            h.name[sizeof(h.name) - 1] = '\0';
            h.isBLE = true;

            if (macQueue) {
                if (xQueueSend(macQueue, &h, pdMS_TO_TICKS(10)) != pdTRUE) {
                    Serial.printf("[BLE] Queue full for %s\n", macStr.c_str());
                }
            }
        }
    }
};

void snifferScanTask(void *pv)
{
    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" : 
                 (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";

    int duration = (int)(intptr_t)pv;
    bool forever = (duration <= 0);

    Serial.printf("[SNIFFER] Starting device scan %s\n",
                  forever ? "(forever)" : String("for " + String(duration) + "s").c_str());

    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        radioStartSTA();
        vTaskDelay(pdMS_TO_TICKS(200));
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        radioStartBLE();
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    scanning = true;
    uniqueMacs.clear();
    hitsLog.clear();
    apCache.clear();
    bleDeviceCache.clear();
    totalHits = 0;
    framesSeen = 0;
    bleFramesSeen = 0;
    stopRequested = false;
    lastScanStart = millis();
    lastScanSecs = duration;
    lastScanForever = forever;

    int networksFound = 0;
    unsigned long lastBLEScan = 0;
    unsigned long lastWiFiScan = 0;
    unsigned long lastMeshUpdate = 0;
    const unsigned long BLE_SCAN_INTERVAL = 2000;
    // Match BLE interval in SCAN_BOTH so WiFi gets equal priority
    const unsigned long WIFI_SCAN_INTERVAL = (currentScanMode == SCAN_BOTH) ? 2000UL : 4000UL;
    const unsigned long MESH_DEVICE_SCAN_UPDATE_INTERVAL = 3000;
    unsigned long nextResultsUpdate = millis();

    auto writeInProgress = [&]() {
        std::lock_guard<std::mutex> lk(antihunter::lastResultsMutex);
        std::string results = "Sniffer scan - Mode: " + std::string(modeStr.c_str()) + " (IN PROGRESS)\n";
        results += "Elapsed: " + std::to_string((millis() - lastScanStart) / 1000) + "s";
        if (!forever && duration > 0) {
            results += " / " + std::to_string(duration) + "s";
        }
        results += "\nWiFi APs: " + std::to_string(apCache.size()) +
                  "\nBLE devices: " + std::to_string(bleDeviceCache.size()) +
                  "\nUnique devices: " + std::to_string(uniqueMacs.size()) +
                  "\nTarget Hits: " + std::to_string(totalHits) + "\n\n";
        std::vector<Hit> sortedHits = hitsLog;
        std::sort(sortedHits.begin(), sortedHits.end(),
                 [](const Hit& a, const Hit& b) { return a.rssi > b.rssi; });
        int shown = 0;
        for (const auto& hit : sortedHits) {
            if (shown++ >= 50) break;
            results += std::string(hit.isBLE ? "BLE " : "WiFi");
            char macStr[18];
            snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
                     hit.mac[0], hit.mac[1], hit.mac[2], hit.mac[3], hit.mac[4], hit.mac[5]);
            results += " " + std::string(macStr);
            results += " RSSI=" + std::to_string(hit.rssi) + "dBm";
            if (!hit.isBLE && hit.ch > 0) results += " CH=" + std::to_string(hit.ch);
            if (strlen(hit.name) > 0 && strcmp(hit.name, "Unknown") != 0 && strcmp(hit.name, "[Hidden]") != 0) {
                results += " \"";
                results += hit.name;
                results += "\"";
            }
            results += "\n";
        }
        if (hitsLog.size() > 50) {
            results += "... (" + std::to_string(hitsLog.size() - 50) + " more)\n";
        }
        antihunter::lastResults = results;
    };

    writeInProgress();
    nextResultsUpdate = millis() + 2000;

    std::set<String> transmittedDevices;

    NimBLEScan *bleScan = pBLEScan;

    while ((forever && !stopRequested) ||
           (!forever && (int)(millis() - lastScanStart) < duration * 1000 && !stopRequested))
    {
        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) &&
            (millis() - lastWiFiScan >= WIFI_SCAN_INTERVAL || lastWiFiScan == 0)) {
            lastWiFiScan = millis();

            Serial.println("[SNIFFER] Scanning WiFi networks...");
            if (hopTimer) esp_timer_stop(hopTimer);
            esp_wifi_set_promiscuous(false);
            vTaskDelay(pdMS_TO_TICKS(50));

            // Process one AP result from a scan pass
            auto addWiFiAP = [&](int i) {
                String bssid = WiFi.BSSIDstr(i);
                String ssid  = WiFi.SSID(i);
                int32_t rssi = WiFi.RSSI(i);
                uint8_t ch   = WiFi.channel(i);
                uint8_t *bssidBytes = WiFi.BSSID(i);

                if (rssi < rfConfig.globalRssiThreshold) return;
                if (ssid.length() == 0) ssid = "[Hidden]";
                if (apCache.find(bssid) != apCache.end()) return;

                if (apCache.size() < MAX_AP_CACHE) apCache[bssid] = ssid;
                uniqueMacs.insert(bssid);

                Hit h;
                memcpy(h.mac, bssidBytes, 6);
                h.rssi  = rssi;
                h.ch    = ch;
                strncpy(h.name, ssid.c_str(), sizeof(h.name) - 1);
                h.name[sizeof(h.name) - 1] = '\0';
                h.isBLE = false;
                if (hitsLog.size() < MAX_LOG_SIZE) hitsLog.push_back(h);

                if (matchesMac(h.mac)) totalHits = totalHits + 1;

                String logEntry = "WiFi AP: " + bssid + " SSID: " + ssid +
                                  " RSSI: " + String(rssi) + "dBm CH: " + String(ch);
                if (gpsValid) {
                    if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                        logEntry += " GPS: " + String(gpsLat, 6) + "," + String(gpsLon, 6);
                        xSemaphoreGive(gpsMutex);
                    }
                }
                Serial.println("[SNIFFER] " + logEntry);
                logToSD(logEntry);
                if (matchesMac(h.mac)) sendMeshNotification(h);
                // Update in-progress results after each AP (logToSD may block ~1s on SD
                // errors; fires immediately after it returns so the web server can
                // respond with fresh data on the next tick() poll).
                if ((int32_t)(millis() - nextResultsUpdate) >= 0) {
                    writeInProgress();
                    nextResultsUpdate = millis() + 2000;
                }
            };

#if CONFIG_IDF_TARGET_ESP32C5
            networksFound = 0;
            for (uint8_t scanCh : CHANNELS) {
                uint32_t dwell = (scanCh >= 36) ? 50u : (uint32_t)rfConfig.wifiChannelTime;
                int n = WiFi.scanNetworks(false, true, false, dwell, scanCh);
                for (int i = 0; i < n; i++) addWiFiAP(i);
                networksFound += (n > 0 ? n : 0);
                WiFi.scanDelete();

                wifi_config_t apCfg = {};
                esp_wifi_get_config(WIFI_IF_AP, &apCfg);
                uint8_t apCh = apCfg.ap.channel ? apCfg.ap.channel : AP_CHANNEL;
                esp_wifi_set_channel(apCh, WIFI_SECOND_CHAN_NONE);
                vTaskDelay(pdMS_TO_TICKS(scanCh >= 36 ? 100u : 30u));

                if (stopRequested) break;
                if ((int32_t)(millis() - nextResultsUpdate) >= 0) {
                    writeInProgress();
                    nextResultsUpdate = millis() + 2000;
                }
            }
#else
            networksFound = WiFi.scanNetworks(false, true, false, rfConfig.wifiChannelTime);
            for (int i = 0; i < networksFound; i++) addWiFiAP(i);
#endif

            if (!CHANNELS.empty()) esp_wifi_set_channel(CHANNELS[0], WIFI_SECOND_CHAN_NONE);
            esp_wifi_set_promiscuous(true);
            if (hopTimer) esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
            if (stopRequested) break;

            Serial.printf("[SNIFFER] WiFi scan found %d networks\n", networksFound);
            vTaskDelay(pdMS_TO_TICKS(10));
        }

        if (bleScan && (currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) &&
            (millis() - lastBLEScan >= BLE_SCAN_INTERVAL || lastBLEScan == 0))
        {
            lastBLEScan = millis();

            Serial.println("[SNIFFER] Scanning BLE devices...");

            if (bleScan)
            {
                NimBLEScanResults scanResults = bleScan->getResults(500, false);
                if (stopRequested) break;

                for (int i = 0; i < scanResults.getCount(); i++)
                {
                    const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                    String macStr = device->getAddress().toString().c_str();
                    macStr.toUpperCase();
                    int8_t rssi = device->getRSSI();

                    if (rssi < rfConfig.globalRssiThreshold) {
                        continue;
                    }

                    if (bleDeviceCache.find(macStr) == bleDeviceCache.end())
                    {
                        String name = device->haveName() ? String(device->getName().c_str()) : "Unknown";
                        String cleanName = "";
                        for (size_t j = 0; j < name.length(); j++)
                        {
                            char c = name[j];
                            if (c >= 32 && c <= 126)
                            {
                                cleanName += c;
                            }
                        }
                        if (cleanName.length() == 0)
                            cleanName = "Unknown";

                        if (bleDeviceCache.size() < MAX_BLE_CACHE) {
                            bleDeviceCache[macStr] = cleanName;
                        }
                        uniqueMacs.insert(macStr);
                        
                        uint8_t mac[6];
                        if (parseMac6(macStr, mac))
                        {
                            Hit h;
                            memcpy(h.mac, mac, 6);
                            h.rssi = device->getRSSI();
                            h.ch = 0;
                            strncpy(h.name, cleanName.c_str(), sizeof(h.name) - 1);
                            h.name[sizeof(h.name) - 1] = '\0';
                            h.isBLE = true;
                            if (hitsLog.size() < MAX_LOG_SIZE) {
                                hitsLog.push_back(h);
                            }

                            String logEntry = "BLE Device: " + macStr + " Name: " + cleanName +
                                            " RSSI: " + String(device->getRSSI()) + "dBm";

                            if (gpsValid)
                            {
                                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                                    logEntry += " GPS: " + String(gpsLat, 6) + "," + String(gpsLon, 6);
                                    xSemaphoreGive(gpsMutex);
                                }
                            }

                            Serial.println("[SNIFFER] " + logEntry);
                            logToSD(logEntry);

                            if (matchesMac(mac))
                            {
                                sendMeshNotification(h);
                                totalHits = totalHits + 1;
                            }
                        }
                    }
                }

                bleScan->clearResults();
                Serial.printf("[SNIFFER] BLE scan found %d devices\n", scanResults.getCount());
                vTaskDelay(pdMS_TO_TICKS(10));
            }
        }

        if (meshEnabled && millis() - lastMeshUpdate >= MESH_DEVICE_SCAN_UPDATE_INTERVAL && canSendInSlot())
        {
            lastMeshUpdate = millis();
            uint32_t sentThisCycle = 0;

            for (const auto& entry : apCache)
            {
                // Check we have enough time remaining in slot with guard margin
                if (!canSendInSlot()) break;
                String macStr = entry.first;
                String ssid = entry.second;

                if (transmittedDevices.find(macStr) == transmittedDevices.end())
                {
                    String deviceMsg = getNodeId() + ": DEVICE:" + macStr + " W ";

                    int8_t bestRssi = -128;
                    uint8_t bestCh = 0;
                    for (const auto& hit : hitsLog) {
                        String hitMac = macFmt6(hit.mac);
                        if (hitMac == macStr && hit.rssi > bestRssi) {
                            bestRssi = hit.rssi;
                            bestCh = hit.ch;
                        }
                    }

                    deviceMsg += String(bestRssi);
                    if (bestCh > 0) deviceMsg += " C" + String(bestCh);
                    if (ssid.length() > 0 && ssid != "[Hidden]") {
                        deviceMsg += " N:" + ssid.substring(0, 30);
                    }

                    if (deviceMsg.length() <= MAX_MESH_SIZE) {
                        if (sendToSerial1(deviceMsg, true)) {
                            transmittedDevices.insert(macStr);
                            sentThisCycle++;

                            // Refill tokens periodically to maintain throughput
                            if (sentThisCycle % 3 == 0) {
                                rateLimiter.refillTokens();
                            }
                        }
                    }
                }
            }

            for (const auto& entry : bleDeviceCache)
            {
                // Check we have enough time remaining in slot with guard margin
                if (!canSendInSlot()) break;
                String macStr = entry.first;
                String name = entry.second;

                if (transmittedDevices.find(macStr) == transmittedDevices.end())
                {
                    String deviceMsg = getNodeId() + ": DEVICE:" + macStr + " B ";

                    int8_t bestRssi = -128;
                    for (const auto& hit : hitsLog) {
                        String hitMac = macFmt6(hit.mac);
                        if (hitMac == macStr && hit.isBLE && hit.rssi > bestRssi) {
                            bestRssi = hit.rssi;
                        }
                    }

                    deviceMsg += String(bestRssi);
                    if (name.length() > 0 && name != "Unknown") {
                        deviceMsg += " N:" + name.substring(0, 30);
                    }

                    if (deviceMsg.length() <= MAX_MESH_SIZE) {
                        if (sendToSerial1(deviceMsg, true)) {
                            transmittedDevices.insert(macStr);
                            sentThisCycle++;

                            // Refill tokens periodically to maintain throughput
                            if (sentThisCycle % 3 == 0) {
                                rateLimiter.refillTokens();
                            }
                        }
                    }
                }
            }
        }

        if ((int32_t)(millis() - nextResultsUpdate) >= 0) {
            writeInProgress();
            nextResultsUpdate = millis() + 2000;
        }

        Serial.printf("[SNIFFER] Total: WiFi APs=%d, BLE=%d, Unique=%d, Hits=%d\n",
                      apCache.size(), bleDeviceCache.size(), uniqueMacs.size(), totalHits.load());

        vTaskDelay(pdMS_TO_TICKS(200));
    }

    if (bleScan)
    {
        bleScan->stop();
        delay(100);
        BLEDevice::deinit(false);
        delay(200);
    }
    
    scanning = false;
    lastScanEnd = millis();

    // Stop radio before mesh batch — scan data is in cache, radio not needed for UART mesh TX
    radioStopSTA();
    delay(500);

    if (meshEnabled)
    {
        uint32_t totalExpectedDevices = apCache.size() + bleDeviceCache.size();
        uint32_t devicesBeforeFinal = transmittedDevices.size();

        Serial.printf("[SNIFFER] Scan complete - transmitting final batch\n");
        Serial.printf("[SNIFFER] Already sent: %d/%d devices\n", devicesBeforeFinal, totalExpectedDevices);

        // Helper lambda to wait for our slot with guard time
        auto waitForSlot = []() {
            uint32_t waitStart = millis();
            while (!canSendInSlot() && (millis() - waitStart < SCAN_MESH_SLOT_CYCLE_MS)) {
                vTaskDelay(pdMS_TO_TICKS(50));
            }
            // Small delay after entering slot to let bus settle
            if (canSendInSlot()) {
                delay(100);
            }
        };

        // Wait for our slot before starting
        waitForSlot();
        rateLimiter.flush();

        for (const auto& entry : apCache)
        {
            // If slot time is running low, wait for next slot
            if (!canSendInSlot()) {
                Serial.println("[SNIFFER] Slot boundary - waiting for next slot");
                waitForSlot();
                rateLimiter.flush();
            }
            if (transmittedDevices.find(entry.first) == transmittedDevices.end())
            {
                String deviceMsg = getNodeId() + ": DEVICE:" + entry.first + " W ";
                int8_t bestRssi = -128;
                uint8_t bestCh = 0;
                for (const auto& hit : hitsLog) {
                    String hitMac = macFmt6(hit.mac);
                    if (hitMac == entry.first && hit.rssi > bestRssi) {
                        bestRssi = hit.rssi;
                        bestCh = hit.ch;
                    }
                }
                deviceMsg += String(bestRssi);
                if (bestCh > 0) deviceMsg += " C" + String(bestCh);
                if (entry.second.length() > 0 && entry.second != "[Hidden]") {
                    deviceMsg += " N:" + entry.second.substring(0, 30);
                }
                if (deviceMsg.length() <= MAX_MESH_SIZE) {
                    if (sendToSerial1(deviceMsg, true)) {
                        transmittedDevices.insert(entry.first);
                    }
                }
            }
        }

        for (const auto& entry : bleDeviceCache)
        {
            // If slot time is running low, wait for next slot
            if (!canSendInSlot()) {
                Serial.println("[SNIFFER] Slot boundary - waiting for next slot");
                waitForSlot();
                rateLimiter.flush();
            }
            if (transmittedDevices.find(entry.first) == transmittedDevices.end())
            {
                String deviceMsg = getNodeId() + ": DEVICE:" + entry.first + " B ";
                int8_t bestRssi = -128;
                for (const auto& hit : hitsLog) {
                    String hitMac = macFmt6(hit.mac);
                    if (hitMac == entry.first && hit.isBLE && hit.rssi > bestRssi) {
                        bestRssi = hit.rssi;
                    }
                }
                deviceMsg += String(bestRssi);
                if (entry.second.length() > 0 && entry.second != "Unknown") {
                    deviceMsg += " N:" + entry.second.substring(0, 30);
                }
                if (deviceMsg.length() <= MAX_MESH_SIZE) {
                    if (sendToSerial1(deviceMsg, true)) {
                        transmittedDevices.insert(entry.first);
                    }
                }
            }
        }

        if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            MESH_SERIAL.flush();
            xSemaphoreGive(serial1Mutex);
        }
        delay(100);

        uint32_t finalTransmitted = transmittedDevices.size();
        uint32_t finalRemaining = totalExpectedDevices - finalTransmitted;

        Serial.printf("[SNIFFER] Final transmission complete: %d/%d devices sent, %d pending\n",
                     finalTransmitted, totalExpectedDevices, finalRemaining);
    }

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        
        std::string results = 
            "Sniffer scan - Mode: " + std::string(modeStr.c_str()) +
            " Duration: " + (forever ? "Forever" : std::to_string(duration)) + "s\n" +
            "WiFi Frames seen: " + std::to_string(framesSeen) + "\n" +
            "BLE Frames seen: " + std::to_string(bleFramesSeen) + "\n" +
            "Total hits: " + std::to_string(totalHits) + "\n" +
            "Unique devices: " + std::to_string(uniqueMacs.size()) + "\n\n";
        
        std::vector<Hit> sortedHits = hitsLog;
        std::sort(sortedHits.begin(), sortedHits.end(), 
                [](const Hit& a, const Hit& b) { return a.rssi > b.rssi; });

        int shown = 0;
        for (const auto& hit : sortedHits) {
            if (shown++ >= 100) break;
            
            results += (hit.isBLE ? "BLE  " : "WiFi ");
            results += macFmt6(hit.mac).c_str();
            results += " RSSI=" + std::to_string(hit.rssi) + "dBm";
            
            if (!hit.isBLE && hit.ch > 0) {
                results += " CH=" + std::to_string(hit.ch);
            }
            
            if (strlen(hit.name) > 0 && strcmp(hit.name, "WiFi") != 0 && strcmp(hit.name, "Unknown") != 0) {
                results += " \"";
                results += hit.name;
                results += "\"";
            }
            
            results += "\n";
        }
        
        if (sortedHits.size() > 100) {
            results += "... (" + std::to_string(sortedHits.size() - 100) + " more)\n";
        }

        antihunter::lastResults = results;
    }
    
    if (meshEnabled && !stopRequested)
    {
        uint32_t totalExpectedDevices = apCache.size() + bleDeviceCache.size();
        uint32_t finalTransmitted = transmittedDevices.size();
        uint32_t finalRemaining = totalExpectedDevices - finalTransmitted;

        // Wait for our slot with guard time before sending summary
        uint32_t waitStart = millis();
        while (!canSendInSlot() && (millis() - waitStart < SCAN_MESH_SLOT_CYCLE_MS)) {
            vTaskDelay(pdMS_TO_TICKS(50));
        }

        String summary = getNodeId() + ": SCAN_DONE: W=" + String(apCache.size()) +
                        " B=" + String(bleDeviceCache.size()) +
                        " U=" + String(uniqueMacs.size()) +
                        " H=" + String(totalHits) +
                        " TX=" + String(finalTransmitted) +
                        " PEND=" + String(finalRemaining);

        sendToSerial1(summary, true);
        Serial.println("[SNIFFER] Scan complete summary transmitted");

        if (finalRemaining > 0) {
            Serial.printf("[SNIFFER] WARNING: %d devices not transmitted\n", finalRemaining);
        }
    }

    vTaskDelay(pdMS_TO_TICKS(100));
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

String getSnifferCache()
{
    static String cachedResult = "";
    static unsigned long lastCacheTime = 0;

    if (millis() - lastCacheTime < 5000 && cachedResult.length() > 0) {
        return cachedResult;
    }
    lastCacheTime = millis();

    String result = "=== Sniffer Cache ===\n\n";
    result += "WiFi APs: " + String(apCache.size()) + "\n";

    int apCount = 0;
    const int MAX_ENTRIES = 250;
    for (const auto &entry : apCache)
    {
        if (apCount++ >= MAX_ENTRIES) {
            result += "... (showing first " + String(MAX_ENTRIES) + " of " + String(apCache.size()) + ")\n";
            break;
        }
        result += entry.first + " : " + entry.second + "\n";
    }

    result += "\nBLE Devices: " + String(bleDeviceCache.size()) + "\n";

    int bleCount = 0;
    for (const auto &entry : bleDeviceCache)
    {
        if (bleCount++ >= MAX_ENTRIES) {
            result += "... (showing first " + String(MAX_ENTRIES) + " of " + String(bleDeviceCache.size()) + ")\n";
            break;
        }
        result += entry.first + " : " + entry.second + "\n";
    }

    cachedResult = result;
    return result;
}

std::string buildDeauthResults(bool forever, int duration, uint32_t deauthCount, 
                                uint32_t disassocCount, const std::vector<DeauthHit>& deauthLog) {
    std::map<String, DeauthStats> statsMap;
    
    for (const auto& h : deauthLog) {
        String dstMac = macFmt6(h.destMac);
        if (dstMac == "FF:FF:FF:FF:FF:FF") dstMac = "[BROADCAST]";
        
        if (statsMap.find(dstMac) == statsMap.end()) {
            DeauthStats stats;
            stats.srcMac = dstMac;
            stats.count = 0;
            stats.broadcastCount = 0;
            stats.targetedCount = 0;
            stats.lastRssi = -128;
            stats.channel = h.channel;
            statsMap[dstMac] = stats;
        }
        
        statsMap[dstMac].count++;
        if (h.isBroadcast) {
            statsMap[dstMac].broadcastCount++;
        } else {
            statsMap[dstMac].targetedCount++;
        }
        statsMap[dstMac].lastRssi = h.rssi;
    }
    
    std::string results = "Deauth Attack Detection Results\n";
    results += "Duration: " + (forever ? "Forever" : std::to_string(duration)) + "s\n";
    results += "Deauth frames: " + std::to_string(deauthCount) + "\n";
    results += "Disassoc frames: " + std::to_string(disassocCount) + "\n";
    results += "Total attacks: " + std::to_string(deauthLog.size()) + "\n";
    results += "Targets attacked: " + std::to_string(statsMap.size()) + "\n\n";
    
    if (statsMap.empty()) {
        results += "No attacks detected.\n";
    } else {
        results += "Attack Targets:\n";
        results += "===============\n\n";
        
        std::vector<std::pair<String, DeauthStats>> sorted(statsMap.begin(), statsMap.end());
        std::sort(sorted.begin(), sorted.end(),
            [](const std::pair<String, DeauthStats>& a, 
            const std::pair<String, DeauthStats>& b) { 
                return a.second.count > b.second.count; 
            });
        
        for (size_t i = 0; i < sorted.size() && i < 100; i++) {
            const auto& entry = sorted[i];
            const auto& stats = entry.second;
            
            results += std::string(entry.first.c_str());
            results += " Total=" + std::to_string(stats.count);
            results += " Broadcast=" + std::to_string(stats.broadcastCount);
            results += " Targeted=" + std::to_string(stats.targetedCount);
            results += " LastRSSI=" + std::to_string(stats.lastRssi) + "dBm CH=" + std::to_string(stats.channel) + "\n";
            
            int sourcesShown = 0;
            std::map<String, int> sourceCounts;
            for (const auto& h : deauthLog) {
                String dst = macFmt6(h.destMac);
                if (dst == "FF:FF:FF:FF:FF:FF") dst = "[BROADCAST]";
                if (dst == entry.first) {
                    String src = macFmt6(h.srcMac);
                    sourceCounts[src]++;
                }
            }
            
            for (const auto& source : sourceCounts) {
                if (sourcesShown++ >= 5) {
                    if (sourceCounts.size() > 5) {
                        results += "    ... (" + std::to_string(sourceCounts.size() - 5) + " more attackers)\n";
                    }
                    break;
                }
                results += "    ← " + std::string(source.first.c_str()) + " (" + std::to_string(source.second) + "x)\n";
            }
            results += "\n";
        }
        
        if (sorted.size() > 100) {
            results += "... (" + std::to_string(sorted.size() - 100) + " more targets)\n";
        }
    }
    
    return results;
}

void blueTeamTask(void *pv) {
    int duration = (int)(intptr_t)pv;
    bool forever = (duration <= 0);

    String startMsg = forever ?
                              String("[BLUE] Starting deauth detection (forever)\n")
                              : String("[BLUE] Starting deauth detection for " + String(duration) + "s\n");
    Serial.print(startMsg);
    
    deauthLog.clear();
    deauthCount = 0;
    disassocCount = 0;
    deauthDetectionEnabled = true;
    stopRequested = false;
    deauthSourceCounts.clear();
    deauthTargetCounts.clear();
    deauthTimings.clear();
    scanning = true;

    if (deauthQueue) {
        vQueueDelete(deauthQueue);
    }

    deauthQueue = xQueueCreate(256, sizeof(DeauthHit));
    if (!deauthQueue) {
        Serial.println("[BLUE] FATAL: Queue creation failed");
        scanning = false;
        vTaskDelete(NULL);
        return;
    }

    std::set<String> transmittedAttacks;
    
    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults.clear();
    }
    
    uint32_t scanStart = millis();
    uint32_t nextStatus = millis() + 5000;
    uint32_t lastCleanup = millis();
    uint32_t lastResultsUpdate = millis() + 2000;
    uint32_t lastMeshUpdate = millis();
    const unsigned long MESH_DEAUTH_UPDATE_INTERVAL = 5000;
    DeauthHit hit;

    radioStartSTA();
    vTaskDelay(pdMS_TO_TICKS(200));

    const int BATCH_LIMIT = 4;

    while ((forever && !stopRequested) || 
           (!forever && (int)(millis() - scanStart) < duration * 1000 && !stopRequested)) {
        
        int processed = 0;
        
        while (processed++ < BATCH_LIMIT && xQueueReceive(deauthQueue, &hit, 0) == pdTRUE) {
            if (deauthLog.size() < 2000) {
                deauthLog.push_back(hit);
            }
            
            String srcMac = macFmt6(hit.srcMac);
            String dstMac = macFmt6(hit.destMac);
            String attackKey = srcMac + "->" + dstMac;
            
            String alert = String(hit.isDisassoc ? "DISASSOC" : "DEAUTH");
            if (hit.isBroadcast) {
                alert += " [BROADCAST]";
            } else {
                alert += " [TARGETED]";
            }
            alert += " SRC:" + srcMac + " DST:" + dstMac;
            alert += " RSSI:" + String(hit.rssi) + "dBm CH:" + String(hit.channel);

            Serial.println("[ALERT] " + alert);
            logToSD(alert);

            if (meshEnabled && transmittedAttacks.find(attackKey) == transmittedAttacks.end()) {
                String meshAlert = getNodeId() + ": ATTACK: " + alert;
                if (gpsValid) {
                    if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                        meshAlert += " GPS:" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                        xSemaphoreGive(gpsMutex);
                    }
                }
                if (sendToSerial1(meshAlert, false)) {
                    transmittedAttacks.insert(attackKey);
                }
            }
        }
        
        if (meshEnabled && (millis() - lastMeshUpdate >= MESH_DEAUTH_UPDATE_INTERVAL)) {
            lastMeshUpdate = millis();
            
            int sentThisCycle = 0;
            for (const auto& entry : deauthLog) {
                String srcMac = macFmt6(entry.srcMac);
                String dstMac = macFmt6(entry.destMac);
                String attackKey = srcMac + "->" + dstMac;
                
                if (transmittedAttacks.find(attackKey) == transmittedAttacks.end()) {
                    String attackMsg = getNodeId() + ": ATTACK: ";
                    attackMsg += String(entry.isDisassoc ? "DISASSOC" : "DEAUTH");
                    attackMsg += " " + srcMac + "->" + dstMac;
                    attackMsg += " R" + String(entry.rssi) + " C" + String(entry.channel);
                    
                    if (attackMsg.length() <= MAX_MESH_SIZE && sendToSerial1(attackMsg, true)) {
                        transmittedAttacks.insert(attackKey);
                        sentThisCycle++;
                        
                        if (sentThisCycle % 2 == 0) {
                            delay(1000);
                            rateLimiter.refillTokens();
                        }
                    }
                }
            }
        }
        
        if ((int32_t)(millis() - nextStatus) >= 0) {
            Serial.printf("[BLUE] Deauth:%u Disassoc:%u Total:%u\n",
                         deauthCount.load(), disassocCount.load(), (unsigned)deauthLog.size());
            nextStatus += 5000;
        }
        
        if ((int32_t)(millis() - lastResultsUpdate) >= 0) {
            std::string results = buildDeauthResults(forever, duration, deauthCount, disassocCount, deauthLog);
            
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = results;
            }
            
            lastResultsUpdate = millis() + 2000;
        }
        
        if (millis() - lastCleanup > 60000) {
            if (deauthTimings.size() > 100) {
                std::map<String, std::vector<uint32_t>> newTimings;
                for (auto& entry : deauthTimings) {
                    if (entry.second.size() > 20) {
                        auto &vec = entry.second;
                        newTimings[entry.first] = std::vector<uint32_t>(vec.end() - 20, vec.end());
                    } else {
                        newTimings[entry.first] = entry.second;
                    }
                }
                deauthTimings = std::move(newTimings);
            }
            lastCleanup = millis();
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    deauthDetectionEnabled = false;
    scanning = false;

    vTaskDelay(pdMS_TO_TICKS(200));

    if (deauthQueue) {
        DeauthHit dummy;
        while (xQueueReceive(deauthQueue, &dummy, 0) == pdTRUE) {
        }
        vQueueDelete(deauthQueue);
        deauthQueue = nullptr;
    }

    vTaskDelay(pdMS_TO_TICKS(100));

    radioStopSTA();

    vTaskDelay(pdMS_TO_TICKS(500));

    lastScanEnd = millis();

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = buildDeauthResults(forever, duration, deauthCount, disassocCount, deauthLog);
    }

    if (meshEnabled && !stopRequested) {
        Serial.printf("[BLUE] Scan complete - transmitting final batch\n");
        rateLimiter.flush();
        delay(100);
        
        for (const auto& entry : deauthLog) {
            String srcMac = macFmt6(entry.srcMac);
            String dstMac = macFmt6(entry.destMac);
            String attackKey = srcMac + "->" + dstMac;
            
            if (transmittedAttacks.find(attackKey) == transmittedAttacks.end()) {
                String attackMsg = getNodeId() + ": ATTACK: ";
                attackMsg += String(entry.isDisassoc ? "DISASSOC" : "DEAUTH");
                attackMsg += " " + srcMac + "->" + dstMac;
                attackMsg += " R" + String(entry.rssi) + " C" + String(entry.channel);
                
                if (attackMsg.length() <= MAX_MESH_SIZE) {
                    if (sendToSerial1(attackMsg, true)) {
                        transmittedAttacks.insert(attackKey);
                    }
                }
            }
        }

        if (serial1Mutex != nullptr && xSemaphoreTake(serial1Mutex, pdMS_TO_TICKS(100)) == pdTRUE) {
            MESH_SERIAL.flush();
            xSemaphoreGive(serial1Mutex);
        }
        delay(100);

        uint32_t totalAttacks = deauthLog.size();
        uint32_t finalTransmitted = transmittedAttacks.size();
        uint32_t finalRemaining = totalAttacks - finalTransmitted;
        
        String summary = getNodeId() + ": DEAUTH_DONE: Total=" + String(deauthCount + disassocCount) +
                        " Deauth=" + String(deauthCount) +
                        " Disassoc=" + String(disassocCount) +
                        " TX=" + String(finalTransmitted) +
                        " PEND=" + String(finalRemaining);
        
        sendToSerial1(summary, true);
        Serial.printf("[BLUE] Detection complete: %d/%d attacks transmitted, %d pending\n",
                     finalTransmitted, totalAttacks, finalRemaining);
        
        if (finalRemaining > 0) {
            Serial.printf("[BLUE] WARNING: %d attacks not transmitted\n", finalRemaining);
        }
    }

    Serial.println("[BLUE] Deauth detection stopped cleanly");
    
    radioStopSTA();
    vTaskDelay(pdMS_TO_TICKS(200));

    blueTeamTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static uint8_t extractChannelFromIE(const uint8_t *payload, uint16_t length) {
    if (length < 24) return 0;
    
    const uint8_t *ie = payload + 24;
    uint16_t ieLen = length - 24;
    uint16_t offset = 0;
    
    while (offset + 2 <= ieLen) {
        uint8_t tag = ie[offset];
        uint8_t len = ie[offset + 1];
        
        if (offset + 2 + len > ieLen) break;
        
        if (tag == 3 && len == 1) {
            return ie[offset + 2];
        }
        
        offset += 2 + len;
    }
    
    return 0;
}

static void IRAM_ATTR sniffer_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!buf) return;

    const wifi_promiscuous_pkt_t *ppkt = (wifi_promiscuous_pkt_t *)buf;

    if (ppkt->rx_ctrl.sig_len < 24) {
        return;
    }

    int8_t rssiThreshold;
    portENTER_CRITICAL_ISR(&rfConfigMux);
    rssiThreshold = rfConfig.globalRssiThreshold;
    portEXIT_CRITICAL_ISR(&rfConfigMux);

    if (!triangulationActive && ppkt->rx_ctrl.rssi < rssiThreshold) {
        return;
    }

    if (droneDetectionEnabled) {
        processDronePacket(ppkt->payload, ppkt->rx_ctrl.sig_len, ppkt->rx_ctrl.rssi);
    }

    if (randomizationDetectionEnabled && ppkt->rx_ctrl.sig_len >= 24) {
        const uint8_t *payload = ppkt->payload;
        uint16_t fc = (uint16_t)payload[0] | ((uint16_t)payload[1] << 8);
        uint8_t ftype = (fc >> 2) & 0x3;
        uint8_t stype = (fc >> 4) & 0xF;
        
        // Probe requests
        if (ftype == 0 && (stype == 4 || stype == 8)) {
            const uint8_t *sa = payload + 10;
            uint8_t actualChannel = extractChannelFromIE(payload, ppkt->rx_ctrl.sig_len);
            if (actualChannel == 0) {
                actualChannel = ppkt->rx_ctrl.channel;
            }
            processProbeRequest(sa, ppkt->rx_ctrl.rssi, actualChannel,
                            payload, ppkt->rx_ctrl.sig_len);
        }
        
        // Authentication frames (subtype 11 = 0xB)
        else if (ftype == 0 && stype == 11) {
            const uint8_t *srcMac = payload + 10;
            if (isGlobalMAC(srcMac)) {
                correlateAuthFrameToRandomizedSession(srcMac, ppkt->rx_ctrl.rssi, 
                                                     ppkt->rx_ctrl.channel,
                                                     payload, ppkt->rx_ctrl.sig_len);
            }
        }
        
        // Association Request frames (subtype 0)
        else if (ftype == 0 && stype == 0) {
            const uint8_t *srcMac = payload + 10;
            if (isGlobalMAC(srcMac)) {
                correlateAuthFrameToRandomizedSession(srcMac, ppkt->rx_ctrl.rssi,
                                                     ppkt->rx_ctrl.channel, 
                                                     payload, ppkt->rx_ctrl.sig_len);
            }
        }
        
        // Reassociation Request frames (subtype 2)
        else if (ftype == 0 && stype == 2) {
            const uint8_t *srcMac = payload + 10;
            if (isGlobalMAC(srcMac)) {
                correlateAuthFrameToRandomizedSession(srcMac, ppkt->rx_ctrl.rssi,
                                                     ppkt->rx_ctrl.channel,
                                                     payload, ppkt->rx_ctrl.sig_len);
            }
        }
    }

    detectDeauthFrame(ppkt);
    framesSeen = framesSeen + 1;

    const uint8_t *p = ppkt->payload;
    uint16_t fc = u16(p);
    uint8_t ftype = (fc >> 2) & 0x3;
    uint8_t tods = (fc >> 8) & 0x1;
    uint8_t fromds = (fc >> 9) & 0x1;

    const uint8_t *a1 = p + 4, *a2 = p + 10, *a3 = p + 16, *a4 = p + 24;
    uint8_t cand1[6], cand2[6];
    bool c1 = false, c2 = false;

    if (ftype == 0)
    {
        if (!isZeroOrBroadcast(a2))
        {
            memcpy(cand1, a2, 6);
            c1 = true;
        }
        if (!isZeroOrBroadcast(a3))
        {
            memcpy(cand2, a3, 6);
            c2 = true;
        }
    }
    else if (ftype == 2)
    {
        if (!tods && !fromds)
        {
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand2, a3, 6);
                c2 = true;
            }
        }
        else if (tods && !fromds)
        {
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a1))
            {
                memcpy(cand2, a1, 6);
                c2 = true;
            }
        }
        else if (!tods && fromds)
        {
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand1, a3, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand2, a2, 6);
                c2 = true;
            }
        }
        else
        {
            if (!isZeroOrBroadcast(a2))
            {
                memcpy(cand1, a2, 6);
                c1 = true;
            }
            if (!isZeroOrBroadcast(a3))
            {
                memcpy(cand2, a3, 6);
                c2 = true;
            }
        }
    }
    else
    {
        return;
    }

    bool c1Match = false;
    if (c1) {
        if (triangulationActive) {
            c1Match = (memcmp(cand1, triangulationTarget, 6) == 0);
        } else {
            c1Match = matchesMac(cand1);
        }
    }
    if (c1Match)
    {
        Hit h;
        memcpy(h.mac, cand1, 6);
        h.rssi = ppkt->rx_ctrl.rssi;
        h.ch = ppkt->rx_ctrl.channel;
        strncpy(h.name, "WiFi", sizeof(h.name) - 1);
        h.name[sizeof(h.name) - 1] = '\0';
        h.isBLE = false;

        BaseType_t w = false;
        if (macQueue)
        {
            xQueueSendFromISR(macQueue, &h, &w);
            if (w)
                portYIELD_FROM_ISR();
        }
    }
    
    bool c2Match = false;
    if (c2) {
        if (triangulationActive) {
            c2Match = (memcmp(cand2, triangulationTarget, 6) == 0);
        } else {
            c2Match = matchesMac(cand2);
        }
    }
    if (c2Match)
    {
        Hit h;
        memcpy(h.mac, cand2, 6);
        h.rssi = ppkt->rx_ctrl.rssi;
        h.ch = ppkt->rx_ctrl.channel;
        strncpy(h.name, "WiFi", sizeof(h.name) - 1);
        h.name[sizeof(h.name) - 1] = '\0';
        h.isBLE = false;

        BaseType_t w = false;
        if (macQueue)
        {
            xQueueSendFromISR(macQueue, &h, &w);
            if (w)
                portYIELD_FROM_ISR();
        }
    }
}

// ---------- Radio common ----------
static void radioStartWiFi()
{
    // Clean initialization
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_err_t err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        Serial.printf("[RADIO] WiFi init error: %d\n", err);
        return;
    }

    WiFi.mode(WIFI_AP_STA);  // Keep AP alive during scanning - TODO investigate other ways
    delay(500);
    
    wifi_country_t ctry = {.schan = 1, .nchan = 14, .max_tx_power = 78, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    memcpy(ctry.cc, COUNTRY, 2);
    ctry.cc[2] = 0;
    esp_wifi_set_country(&ctry);
    
    err = esp_wifi_start();
    if (err != ESP_OK) {
        Serial.printf("[RADIO] WiFi start error: %d\n", err);
        return;
    }
    delay(300);

    wifi_promiscuous_filter_t filter = {};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
    esp_wifi_set_promiscuous(true);

#if CONFIG_IDF_TARGET_ESP32C5
    if (CHANNELS.empty()) CHANNELS = {1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165};
#else
    if (CHANNELS.empty()) CHANNELS = {1, 6, 11};
#endif
    esp_wifi_set_channel(CHANNELS[0], WIFI_SECOND_CHAN_NONE);
    
    // Setup channel hopping with cleanup check
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }
    
    const esp_timer_create_args_t targs = {
        .callback = &hopTimerCb, 
        .arg = nullptr, 
        .dispatch_method = ESP_TIMER_TASK, 
        .name = "hop"
    };
    esp_timer_create(&targs, &hopTimer);
    esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
}

static void radioStopWiFi()
{
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    if (hopTimer)
    {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }
    esp_wifi_stop();
    esp_wifi_deinit();
}

void radioStopBLE()
{
    if (pBLEScan)
    {
        pBLEScan->stop();
        vTaskDelay(pdMS_TO_TICKS(200));
        pBLEScan->clearResults();
        BLEDevice::deinit(true);
        pBLEScan = nullptr;
    }
}


void radioStartBLE()
{
    if (pBLEScan) {
        radioStopBLE();
        vTaskDelay(pdMS_TO_TICKS(100));
    }
    
    BLEDevice::init("");
    pBLEScan = BLEDevice::getScan();
    pBLEScan->setScanCallbacks(new MyBLEScanCallbacks(), true);
    pBLEScan->setActiveScan(true);
    pBLEScan->setInterval(rfConfig.bleScanInterval / 10);
    pBLEScan->setWindow((rfConfig.bleScanInterval / 10) - 10);
    pBLEScan->setDuplicateFilter(false);
    pBLEScan->start(0, false);
}


// Mutex for macQueue access - prevents race conditions during cleanup
static SemaphoreHandle_t macQueueMutex = nullptr;

void initMacQueueMutex() {
    if (macQueueMutex == nullptr) {
        macQueueMutex = xSemaphoreCreateMutex();
    }
}

// Safe queue send with mutex protection
bool safeMacQueueSend(const Hit* hit, TickType_t timeout) {
    if (macQueueMutex == nullptr || macQueue == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    bool result = false;
    if (macQueue != nullptr) {
        result = (xQueueSend(macQueue, hit, timeout) == pdTRUE);
    }
    xSemaphoreGive(macQueueMutex);
    return result;
}

// Safe queue receive with mutex protection
bool safeMacQueueReceive(Hit* hit, TickType_t timeout) {
    if (macQueueMutex == nullptr || macQueue == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(50)) != pdTRUE) return false;
    bool result = false;
    if (macQueue != nullptr) {
        result = (xQueueReceive(macQueue, hit, timeout) == pdTRUE);
    }
    xSemaphoreGive(macQueueMutex);
    return result;
}

// Safe queue delete with mutex protection
void safeMacQueueDelete() {
    if (macQueueMutex == nullptr) return;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        if (macQueue != nullptr) {
            vQueueDelete(macQueue);
            macQueue = nullptr;
        }
        xSemaphoreGive(macQueueMutex);
    }
}

// Safe queue create with mutex protection
bool safeMacQueueCreate(size_t queueSize) {
    initMacQueueMutex();
    if (macQueueMutex == nullptr) return false;
    if (xSemaphoreTake(macQueueMutex, pdMS_TO_TICKS(500)) == pdTRUE) {
        if (macQueue != nullptr) {
            vQueueDelete(macQueue);
            macQueue = nullptr;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
        macQueue = xQueueCreate(queueSize, sizeof(Hit));
        xSemaphoreGive(macQueueMutex);
        return (macQueue != nullptr);
    }
    return false;
}

#if CONFIG_IDF_TARGET_ESP32C5
void c5ScanNetworksByChannel(std::function<void(int)> callback) {
    for (uint8_t scanCh : CHANNELS) {
        if (stopRequested) break;
        uint32_t dwell = (scanCh >= 36) ? 50u : (uint32_t)rfConfig.wifiChannelTime;
        int n = WiFi.scanNetworks(false, true, false, dwell, scanCh);
        if (n > 0) callback(n);
        WiFi.scanDelete();

        wifi_config_t apCfg = {};
        esp_wifi_get_config(WIFI_IF_AP, &apCfg);
        uint8_t apCh = apCfg.ap.channel ? apCfg.ap.channel : AP_CHANNEL;
        esp_wifi_set_channel(apCh, WIFI_SECOND_CHAN_NONE);
        vTaskDelay(pdMS_TO_TICKS(scanCh >= 36 ? 100u : 30u));
    }
}

void c5Sweep5GHzPromiscuous(uint32_t dwellMs) {
    if (hopTimer) esp_timer_stop(hopTimer);

    wifi_config_t apCfg = {};
    esp_wifi_get_config(WIFI_IF_AP, &apCfg);
    uint8_t apCh = apCfg.ap.channel ? apCfg.ap.channel : AP_CHANNEL;

    for (uint8_t ch : CHANNELS) {
        if (ch < 36) continue;
        if (stopRequested) break;

        esp_wifi_set_promiscuous(false);
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
        esp_wifi_set_promiscuous(true);
        vTaskDelay(pdMS_TO_TICKS(dwellMs));

        esp_wifi_set_promiscuous(false);
        esp_wifi_set_channel(apCh, WIFI_SECOND_CHAN_NONE);
        vTaskDelay(pdMS_TO_TICKS(100));
    }

    // Restore 2.4 GHz promiscuous scanning
    for (uint8_t ch : CHANNELS) {
        if (ch < 36) {
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            break;
        }
    }
    esp_wifi_set_promiscuous(true);
    if (hopTimer) esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
}
#endif // CONFIG_IDF_TARGET_ESP32C5

void radioStopSTA() {
    Serial.println("[RADIO] Stopping STA mode");

    // Stop promiscuous mode first (if active)
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    vTaskDelay(pdMS_TO_TICKS(100));

    // Stop channel hopping timer
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        vTaskDelay(pdMS_TO_TICKS(50));
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    // Stop BLE if active - do this BEFORE WiFi mode change
    if (pBLEScan) {
        pBLEScan->stop();
        vTaskDelay(pdMS_TO_TICKS(200));
        BLEDevice::deinit(false);
        pBLEScan = nullptr;
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    // Reset WiFi to AP_STA mode
    WiFi.mode(WIFI_AP_STA);
    vTaskDelay(pdMS_TO_TICKS(200));

    Serial.println("[RADIO] STA mode stopped");
}

// Start promiscuous/sniffer mode (for snifferScanTask)
void radioStartSTA() {
    Serial.println("[RADIO] Starting STA mode (promiscuous)");

    // Use AP_STA mode
    WiFi.mode(WIFI_AP_STA);
    vTaskDelay(pdMS_TO_TICKS(100));

    // Configure STA for scanning while keeping AP alive
    wifi_country_t ctry = {.schan = 1, .nchan = 14, .max_tx_power = 78, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    memcpy(ctry.cc, COUNTRY, 2);
    ctry.cc[2] = 0;
    esp_wifi_set_country(&ctry);

    // Start promiscuous on STA interface
    wifi_promiscuous_filter_t filter = {};
    filter.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
    esp_wifi_set_promiscuous_filter(&filter);
    esp_wifi_set_promiscuous_rx_cb(&sniffer_cb);
    esp_wifi_set_promiscuous(true);

#if CONFIG_IDF_TARGET_ESP32C5
    if (CHANNELS.empty()) CHANNELS = {1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165};
#else
    if (CHANNELS.empty()) CHANNELS = {1, 6, 11};
#endif
    esp_wifi_set_channel(CHANNELS[0], WIFI_SECOND_CHAN_NONE);

    // Setup channel hopping
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }

    const esp_timer_create_args_t targs = {
        .callback = &hopTimerCb,
        .arg = nullptr,
        .dispatch_method = ESP_TIMER_TASK,
        .name = "hop"
    };
    esp_timer_create(&targs, &hopTimer);
    esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);

    // Start BLE if needed from a scan call
    if (currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) {
        radioStartBLE();
    }
}

// Start list scan mode - NO promiscuous mode, uses WiFi.scanNetworks()
// This avoids IPC task stack overflow by not running promiscuous + scanNetworks together
void radioStartListScan() {
    Serial.println("[RADIO] Starting list scan mode (non-promiscuous)");

    // Ensure promiscuous mode is OFF - critical to avoid IPC stack overflow 
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_promiscuous_rx_cb(NULL);
    vTaskDelay(pdMS_TO_TICKS(50));

    // Stop any existing channel hopping
    if (hopTimer) {
        esp_timer_stop(hopTimer);
        esp_timer_delete(hopTimer);
        hopTimer = nullptr;
    }

    // Use AP_STA mode
    WiFi.mode(WIFI_AP_STA);
    vTaskDelay(pdMS_TO_TICKS(100));

    // Configure country for scanning
    wifi_country_t ctry = {.schan = 1, .nchan = 14, .max_tx_power = 78, .policy = WIFI_COUNTRY_POLICY_MANUAL};
    memcpy(ctry.cc, COUNTRY, 2);
    ctry.cc[2] = 0;
    esp_wifi_set_country(&ctry);

    Serial.println("[RADIO] List scan mode ready (WiFi.scanNetworks will be used)");
}

// Stop list scan mode
void radioStopListScan() {
    Serial.println("[RADIO] Stopping list scan mode");

    // Clean up any pending scan
    WiFi.scanDelete();
    vTaskDelay(pdMS_TO_TICKS(50));

    // Stop BLE if active
    if (pBLEScan) {
        pBLEScan->stop();
        vTaskDelay(pdMS_TO_TICKS(200));
        BLEDevice::deinit(false);
        pBLEScan = nullptr;
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    // Reset WiFi to AP_STA mode
    WiFi.mode(WIFI_AP_STA);
    vTaskDelay(pdMS_TO_TICKS(100));

    Serial.println("[RADIO] List scan mode stopped");
}

void initializeScanner()
{
    Serial.println("Loading targets...");
    String txt = prefs.getString("maclist", "");
    saveTargetsList(txt);
    Serial.printf("Loaded %d targets\n", targets.size());
    
    Serial.println("Loading allowlist...");
    String wtxt = prefs.getString("allowlist", "");
    saveAllowlist(wtxt);
    Serial.printf("Loaded %d allowlist entries\n", allowlist.size());
}

static void resetTriAccumulator(const uint8_t* mac) {
    std::lock_guard<std::mutex> lock(triAccumMutex);
    memcpy(triAccum.targetMac, mac, 6);

    triAccum.wifiHitCount = 0;
    triAccum.wifiMaxRssi = -128;
    triAccum.wifiMinRssi = 0;
    triAccum.wifiRssiSum = 0.0f;

    triAccum.bleHitCount = 0;
    triAccum.bleMaxRssi = -128;
    triAccum.bleMinRssi = 0;
    triAccum.bleRssiSum = 0.0f;

    triAccum.lat = 0.0f;
    triAccum.lon = 0.0f;
    triAccum.hdop = 99.9f;
    triAccum.hasGPS = false;
    triAccum.lastSendTime = millis();
}
uint32_t hashString(const String& str) {
    uint32_t hash = 0;
    for (size_t i = 0; i < str.length(); i++) {
        hash = hash * 31 + str.charAt(i);
    }
    return hash;
}

static void sendTriAccumulatedData(const String& nodeId) {
    std::lock_guard<std::mutex> lock(triAccumMutex);

    if (triAccum.wifiHitCount == 0 && triAccum.bleHitCount == 0) return;

    if (!triangulationActive) {
        triAccum.wifiHitCount = 0;
        triAccum.wifiRssiSum = 0.0f;
        triAccum.bleHitCount = 0;
        triAccum.bleRssiSum = 0.0f;
        return;
    }

    // Fix for dual-radio devices showing as two types
    if (triAccum.wifiHitCount > 0 && triAccum.bleHitCount > 0) {
        String macStr = macFmt6(triAccum.targetMac);
        Serial.printf("[TRI-MIXED] WARNING: Device %s has BOTH WiFi (%d) and BLE (%d) hits!\n",
                     macStr.c_str(), triAccum.wifiHitCount, triAccum.bleHitCount);

        if (triAccum.wifiHitCount >= triAccum.bleHitCount) {
            Serial.printf("[TRI-MIXED] Keeping WiFi, clearing BLE hits\n");
            triAccum.bleHitCount = 0;
            triAccum.bleRssiSum = 0.0f;
            triAccum.bleMaxRssi = -128;
            triAccum.bleMinRssi = 0;
        } else {
            Serial.printf("[TRI-MIXED] Keeping BLE, clearing WiFi hits\n");
            triAccum.wifiHitCount = 0;
            triAccum.wifiRssiSum = 0.0f;
            triAccum.wifiMaxRssi = -128;
            triAccum.wifiMinRssi = 0;
        }
    }

    reportingSchedule.addNode(nodeId);

    if (reportingSchedule.cycleStartMs == 0) {
        // Use GPS-synchronized time instead of local millis() to ensure all nodes agree on slot boundaries
        int64_t syncedUs = getCorrectedMicroseconds();
        uint32_t syncedMs = (uint32_t)(syncedUs / 1000LL);
        reportingSchedule.initializeCycle(syncedMs);
        Serial.printf("[TRI-SLOT] Initialized cycle start at syncedMs=%u (from GPS-corrected time)\n", syncedMs);
    }

    // Use GPS-synchronized time for consistent slot checking across all nodes
    int64_t syncedUs = getCorrectedMicroseconds();
    uint32_t now = (uint32_t)(syncedUs / 1000LL);

    uint32_t nextSlot = 0;
    if (!reportingSchedule.isMySlotActive(nodeId, nextSlot, now)) {
        int32_t waitMs = (int32_t)(nextSlot - now);

        if (waitMs > 0 && waitMs < 60000) {
            static uint32_t lastLog = 0;
            if (millis() - lastLog > 2000) {
                Serial.printf("[TRI-WAIT] Node %s: waiting %dms for slot (next=%u, now=%u)\n",
                            nodeId.c_str(), waitMs, nextSlot, now);
                lastLog = millis();
            }
        }
        return;
    }
    
    String macStr = macFmt6(triAccum.targetMac);
    bool sentAny = false;
    
    if (triAccum.wifiHitCount > 0) {
        int8_t wifiAvgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
        String wifiMsg = nodeId + ": T_D: " + macStr +
                         " RSSI:" + String(wifiAvgRssi) +
                         " Hits=" + String(triAccum.wifiHitCount) +
                         " Type:WiFi";
        if (triAccum.hasGPS) {
            wifiMsg += " GPS=" + String(triAccum.lat, 6) + "," + String(triAccum.lon, 6) +
                       " HDOP=" + String(triAccum.hdop, 1);
        }
        if (sendToSerial1(wifiMsg, true)) {
            sentAny = true;
            reportingSchedule.markReportReceived(nodeId);
            Serial.printf("[TRI-SLOT] %s: WiFi sent (%d hits)\n", nodeId.c_str(), triAccum.wifiHitCount);
            delay(600);
        } else {
            Serial.printf("[TRI-SLOT] %s: WiFi DROPPED by rate limiter\n", nodeId.c_str());
        }
    }

    if (triAccum.bleHitCount > 0) {
        int8_t bleAvgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
        String bleMsg = nodeId + ": T_D: " + macStr +
                        " RSSI:" + String(bleAvgRssi) +
                        " Hits=" + String(triAccum.bleHitCount) +
                        " Type:BLE";
        if (triAccum.hasGPS) {
            bleMsg += " GPS=" + String(triAccum.lat, 6) + "," + String(triAccum.lon, 6) +
                      " HDOP=" + String(triAccum.hdop, 1);
        }
        if (sendToSerial1(bleMsg, true)) {
            sentAny = true;
            reportingSchedule.markReportReceived(nodeId);
            Serial.printf("[TRI-SLOT] %s: BLE sent (%d hits)\n", nodeId.c_str(), triAccum.bleHitCount);
            delay(600);
        } else {
            Serial.printf("[TRI-SLOT] %s: BLE DROPPED by rate limiter\n", nodeId.c_str());
        }
    }

    if (sentAny) {
        triAccum.lastSendTime = millis();
        delay(150);
    }
}

// Scan tasks
void listScanTask(void *pv) {
    int secs = (int)(intptr_t)pv;
    bool forever = (secs <= 0);

    String modeStr = (currentScanMode == SCAN_WIFI) ? "WiFi" :
                     (currentScanMode == SCAN_BLE) ? "BLE" : "WiFi+BLE";

    {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
        antihunter::lastResults = "Target scan starting...\nMode: " + std::string(modeStr.c_str()) + "\n";
    }

    Serial.printf("[SCAN] List scan %s (%s)...\n",
                  forever ? "(forever)" : String(String("for ") + secs + " seconds").c_str(),
                  modeStr.c_str());

    stopRequested = false;

    // Use safe queue creation with mutex protection
    if (!safeMacQueueCreate(512)) {
        Serial.println("[SCAN] ERROR: Failed to create macQueue");
        workerTaskHandle = nullptr;
        vTaskDelete(nullptr);
        return;
    }

    uniqueMacs.clear();
    hitsLog.clear();
    totalHits = 0;
    std::set<String> seenTargets;
    std::set<String> transmittedDevices;
    framesSeen = 0;
    bleFramesSeen = 0;
    scanning = true;
    lastScanStart = millis();
    lastScanSecs = secs;
    lastScanForever = forever;

    // Register initiator at scan start
    if (triangulationInitiator) {
        String myNodeId = getNodeId();
        if (myNodeId.length() == 0) {
            myNodeId = "NODE_" + String((uint32_t)ESP.getEfuseMac(), HEX);
        }

        {
            std::lock_guard<std::mutex> lock(triangulationMutex);
            bool selfNodeExists = false;
            for (auto& node : triangulationNodes) {
                if (node.nodeId == myNodeId) {
                    selfNodeExists = true;
                    Serial.printf("[TRIANGULATE] Initiator already registered: %s\n", myNodeId.c_str());
                    break;
                }
            }

            if (!selfNodeExists) {
                TriangulationNode selfNode;
                selfNode.nodeId = myNodeId;
                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                    selfNode.lat = gpsValid ? gpsLat : 0.0;
                    selfNode.lon = gpsValid ? gpsLon : 0.0;
                    xSemaphoreGive(gpsMutex);
                } else {
                    selfNode.lat = 0.0;
                    selfNode.lon = 0.0;
                }
                selfNode.hdop = gpsValid && gps.hdop.isValid() ? gps.hdop.hdop() : 99.9;
                selfNode.rssi = -128;
                selfNode.hitCount = 0;
                selfNode.hasGPS = gpsValid;
                selfNode.isBLE = false;
                selfNode.lastUpdate = millis();
                initNodeKalmanFilter(selfNode);
                triangulationNodes.push_back(selfNode);

                Serial.printf("[TRIANGULATE] Initiator registered: %s\n", myNodeId.c_str());
            }
        }
    }

    vTaskDelay(pdMS_TO_TICKS(200));

    // Use list scan mode (non-promiscuous) to avoid IPC stack overflow
    // WiFi.scanNetworks() and promiscuous mode cannot run together safely
    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        radioStartListScan();  // Non-promiscuous mode for WiFi.scanNetworks()
        vTaskDelay(pdMS_TO_TICKS(200));

        // Start BLE separately if needed (SCAN_BOTH mode)
        if (currentScanMode == SCAN_BOTH) {
            radioStartBLE();
            vTaskDelay(pdMS_TO_TICKS(200));
        }
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        radioStartBLE();
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    vTaskDelay(pdMS_TO_TICKS(100));

    uint32_t nextStatus = millis() + 1000;
    std::map<String, uint32_t> deviceLastSeen;
    const uint32_t DEDUPE_WINDOW = 3000;
    uint32_t lastWiFiScan = 0;
    uint32_t lastBLEScan = 0;
    Hit h;

    uint32_t nextTriResultsUpdate = millis() + 2000;
    uint32_t lastListProgressUpdate = millis() + 1000;

    while ((forever && !stopRequested) ||
           (!forever && (int)(millis() - lastScanStart) < secs * 1000 && !stopRequested)) {

        static uint32_t lastTimeSyncBroadcast = 0;
        if (triangulationActive && triangulationInitiator &&
            (millis() - lastTimeSyncBroadcast) > 30000) {
            broadcastTimeSyncRequest();
            lastTimeSyncBroadcast = millis();
        }

        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) &&
            (millis() - lastWiFiScan >= WIFI_SCAN_INTERVAL || lastWiFiScan == 0)) {
            lastWiFiScan = millis();
            int networksFound = WiFi.scanNetworks(false, true, false, rfConfig.wifiChannelTime);
            if (stopRequested) break;
            if (networksFound > 0) {
                for (int i = 0; i < networksFound; i++) {
                    String bssid = WiFi.BSSIDstr(i);
                    bssid.toUpperCase();
                    String ssid = WiFi.SSID(i);
                    int32_t rssi = WiFi.RSSI(i);
                    // Skip RSSI threshold during triangulation - we want ALL measurements
                    if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) {
                        continue;
                    }

                    uint8_t ch = WiFi.channel(i);
                    uint8_t *bssidBytes = WiFi.BSSID(i);

                    if (ssid.length() == 0) ssid = "[Hidden]";

                    uint32_t now = millis();
                    bool shouldProcess = (deviceLastSeen.find(bssid) == deviceLastSeen.end() ||
                                          (now - deviceLastSeen[bssid] >= DEDUPE_WINDOW));

                    if (!shouldProcess) continue;

                    String origBssid = WiFi.BSSIDstr(i);
                    uint8_t mac[6];
                    bool isMatch;
                    if (triangulationActive) {
                        if (strlen(triangulationTargetIdentity) > 0) {
                            isMatch = parseMac6(origBssid, mac) && 
                                    matchesIdentityMac(triangulationTargetIdentity, mac);
                        } else {
                            isMatch = parseMac6(origBssid, mac) && 
                                    (memcmp(mac, triangulationTarget, 6) == 0);
                        }
                    } else {
                        isMatch = parseMac6(origBssid, mac) && matchesMac(mac);
                    }

                    uniqueMacs.insert(bssid);

                    Hit wh;
                    memcpy(wh.mac, bssidBytes, 6);
                    wh.rssi = rssi;
                    wh.ch = ch;
                    strncpy(wh.name, ssid.c_str(), sizeof(wh.name) - 1);
                    wh.name[sizeof(wh.name) - 1] = '\0';
                    wh.isBLE = false;

                    if (isMatch) {
                        if (!safeMacQueueSend(&wh, pdMS_TO_TICKS(10))) {
                            Serial.printf("[SCAN] Queue full/unavailable for target %s\n", origBssid.c_str());
                        }
                    } else {
                        if (hitsLog.size() < MAX_LOG_SIZE) {
                            hitsLog.push_back(wh);
                        }
                        deviceLastSeen[bssid] = now;
                    }
                }
                WiFi.scanDelete();
            }
            framesSeen += networksFound;
        }

        extern void processUSBToMesh();
        processUSBToMesh();

        if ((currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) && pBLEScan &&
            (millis() - lastBLEScan >= rfConfig.bleScanInterval || lastBLEScan == 0)) {
            lastBLEScan = millis();
            NimBLEScanResults scanResults = pBLEScan->getResults(500, false);
            if (stopRequested) break;
            for (int i = 0; i < scanResults.getCount(); i++) {
                const NimBLEAdvertisedDevice* device = scanResults.getDevice(i);
                String macStrOrig = device->getAddress().toString().c_str();
                String macStr = macStrOrig;
                macStr.toUpperCase();
                String name = device->haveName() ? String(device->getName().c_str()) : "Unknown";
                int8_t rssi = device->getRSSI();
                // Skip RSSI threshold during triangulation - we want ALL measurements
                if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) {
                    continue;
                }
                uint32_t now = millis();
                bool shouldProcess = (deviceLastSeen.find(macStr) == deviceLastSeen.end() ||
                                      (now - deviceLastSeen[macStr] >= DEDUPE_WINDOW));

                if (!shouldProcess) continue;

                uint8_t mac[6];
                bool isMatch;
                if (triangulationActive) {
                    if (strlen(triangulationTargetIdentity) > 0) {
                        isMatch = parseMac6(macStrOrig, mac) && 
                                matchesIdentityMac(triangulationTargetIdentity, mac);
                    } else {
                        isMatch = parseMac6(macStrOrig, mac) && 
                                (memcmp(mac, triangulationTarget, 6) == 0);
                    }
                } else {
                    isMatch = parseMac6(macStrOrig, mac) && matchesMac(mac);
                }

                uniqueMacs.insert(macStr);

                if (isMatch) {
                    Hit bh;
                    memcpy(bh.mac, mac, 6);
                    bh.rssi = rssi;
                    bh.ch = 0;
                    strncpy(bh.name, name.c_str(), sizeof(bh.name) - 1);
                    bh.name[sizeof(bh.name) - 1] = '\0';
                    bh.isBLE = true;
                    if (!safeMacQueueSend(&bh, pdMS_TO_TICKS(10))) {
                        Serial.printf("[SCAN] Queue full/unavailable for target %s\n", macStrOrig.c_str());
                    }
                } else {
                    Hit bh;
                    if (parseMac6(macStrOrig, mac)) {
                        memcpy(bh.mac, mac, 6);
                        bh.rssi = rssi;
                        bh.ch = 0;
                        strncpy(bh.name, name.c_str(), sizeof(bh.name) - 1);
                        bh.name[sizeof(bh.name) - 1] = '\0';
                        bh.isBLE = true;
                        if (hitsLog.size() < MAX_LOG_SIZE) {
                            hitsLog.push_back(bh);
                        }
                        deviceLastSeen[macStr] = now;
                    }
                }
            }
            pBLEScan->clearResults();
            bleFramesSeen += scanResults.getCount();
        }

        while (safeMacQueueReceive(&h, 0)) {
            String macStrOrig = macFmt6(h.mac);
            String macStr = macStrOrig;
            macStr.toUpperCase();
            uint32_t now = millis();

            if (isAllowlisted(h.mac)) {
                continue;
            }

            if (deviceLastSeen.find(macStr) != deviceLastSeen.end()) {
                if (now - deviceLastSeen[macStr] < DEDUPE_WINDOW) continue;
            }

            deviceLastSeen[macStr] = now;
            uniqueMacs.insert(macStr);
            if (hitsLog.size() < MAX_LOG_SIZE) {
                hitsLog.push_back(h);
            }

            if (seenTargets.find(macStr) == seenTargets.end()) {
                seenTargets.insert(macStr);
                totalHits = totalHits + 1;
            }

            String logEntry = String(h.isBLE ? "BLE" : "WiFi") + " " + macStrOrig +
                              " RSSI=" + String(h.rssi) + "dBm";
            if (!h.isBLE && h.ch > 0) logEntry += " CH=" + String(h.ch);
            if (strlen(h.name) > 0 && strcmp(h.name, "WiFi") != 0 && strcmp(h.name, "Unknown") != 0) {
                logEntry += " Name=" + String(h.name);
            }
            if (gpsValid) {
                if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                    logEntry += " GPS=" + String(gpsLat, 6) + "," + String(gpsLon, 6);
                    xSemaphoreGive(gpsMutex);
                }
            }

            Serial.printf("[HIT] %s\n", logEntry.c_str());
            logToSD(logEntry);
            sendMeshNotification(h);

            if (triangulationActive) {
                String myNodeId = getNodeId();
                if (myNodeId.length() == 0) {
                    myNodeId = "NODE_" + String((uint32_t)ESP.getEfuseMac(), HEX);
                }

                bool needsReset = false;
                {
                    std::lock_guard<std::mutex> lock(triAccumMutex);
                    needsReset = (memcmp(triAccum.targetMac, triangulationTarget, 6) != 0);
                }

                if (needsReset) {
                    sendTriAccumulatedData(myNodeId);
                    resetTriAccumulator(triangulationTarget);
                }

                if (memcmp(h.mac, triangulationTarget, 6) == 0) {
                    {
                        std::lock_guard<std::mutex> lock(triAccumMutex);

                        String macStr = macFmt6(h.mac);
                        Serial.printf("[TRI-HIT] MAC=%s Type=%s RSSI=%d CH=%d Name=%s\n",
                                     macStr.c_str(), h.isBLE ? "BLE" : "WiFi",
                                     h.rssi, h.ch, h.name);

                        if (h.isBLE && triAccum.wifiHitCount > 0 && triAccum.bleHitCount == 0) {
                            Serial.printf("[TRI-CONFLICT] WARNING: Device %s switching from WiFi to BLE! Ignoring BLE detection.\n",
                                         macStr.c_str());
                            goto skip_accumulation;
                        }
                        if (!h.isBLE && triAccum.bleHitCount > 0 && triAccum.wifiHitCount == 0) {
                            Serial.printf("[TRI-CONFLICT] WARNING: Device %s switching from BLE to WiFi! Ignoring WiFi detection.\n",
                                         macStr.c_str());
                            goto skip_accumulation;
                        }

                        if (h.isBLE) {
                            triAccum.bleHitCount++;
                            triAccum.bleRssiSum += (float)h.rssi;
                            if (h.rssi > triAccum.bleMaxRssi) triAccum.bleMaxRssi = h.rssi;
                            if (h.rssi < triAccum.bleMinRssi || triAccum.bleMinRssi == 0) triAccum.bleMinRssi = h.rssi;
                        } else {
                            triAccum.wifiHitCount++;
                            triAccum.wifiRssiSum += (float)h.rssi;
                            if (h.rssi > triAccum.wifiMaxRssi) triAccum.wifiMaxRssi = h.rssi;
                            if (h.rssi < triAccum.wifiMinRssi || triAccum.wifiMinRssi == 0) triAccum.wifiMinRssi = h.rssi;
                        }

                        if (gpsValid) {
                            if (gpsMutex != nullptr && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                                triAccum.lat = gpsLat;
                                triAccum.lon = gpsLon;
                                xSemaphoreGive(gpsMutex);
                            } else {
                                triAccum.lat = 0.0;
                                triAccum.lon = 0.0;
                            }
                            triAccum.hdop = gps.hdop.isValid() ? gps.hdop.hdop() : 99.9f;
                            triAccum.hasGPS = true;
                        }

                        skip_accumulation:
                        (void)0;
                    }

                    if (triangulationInitiator) {
                        String myNodeId = getNodeId();
                        if (myNodeId.length() == 0) {
                            myNodeId = "NODE_" + String((uint32_t)ESP.getEfuseMac(), HEX);
                        }

                        int8_t avgRssi;
                        int totalHits;
                        bool isBLE;
                        float lat, lon, hdop;
                        bool hasGPS;

                        {
                            std::lock_guard<std::mutex> lock(triAccumMutex);
                            if (triAccum.wifiHitCount > 0) {
                                avgRssi = (int8_t)(triAccum.wifiRssiSum / triAccum.wifiHitCount);
                                totalHits = triAccum.wifiHitCount;
                                isBLE = false;
                            } else if (triAccum.bleHitCount > 0) {
                                avgRssi = (int8_t)(triAccum.bleRssiSum / triAccum.bleHitCount);
                                totalHits = triAccum.bleHitCount;
                                isBLE = true;
                            } else {
                                continue;
                            }

                            lat = triAccum.lat;
                            lon = triAccum.lon;
                            hdop = triAccum.hdop;
                            hasGPS = triAccum.hasGPS;
                        }

                        {
                            std::lock_guard<std::mutex> lock(triangulationMutex);
                            bool selfNodeFound = false;
                            for (auto &node : triangulationNodes) {
                                if (node.nodeId == myNodeId) {
                                    updateNodeRSSI(node, avgRssi);
                                    node.hitCount = totalHits;
                                    node.isBLE = isBLE;
                                    if (hasGPS) {
                                        node.lat = lat;
                                        node.lon = lon;
                                        node.hdop = hdop;
                                        node.hasGPS = true;
                                    }
                                    node.distanceEstimate = rssiToDistance(node, !node.isBLE);
                                    node.lastUpdate = millis();
                                    selfNodeFound = true;
                                    break;
                                }
                            }

                            if (!selfNodeFound) {
                                TriangulationNode selfNode;
                                selfNode.nodeId = myNodeId;
                                selfNode.lat = hasGPS ? lat : 0.0;
                                selfNode.lon = hasGPS ? lon : 0.0;
                                selfNode.hdop = hasGPS ? hdop : 99.9;
                                selfNode.rssi = avgRssi;
                                selfNode.hitCount = totalHits;
                                selfNode.hasGPS = hasGPS;
                                selfNode.isBLE = isBLE;
                                selfNode.lastUpdate = millis();

                                initNodeKalmanFilter(selfNode);
                                updateNodeRSSI(selfNode, avgRssi);
                                selfNode.distanceEstimate = rssiToDistance(selfNode, !selfNode.isBLE);

                                triangulationNodes.push_back(selfNode);

                                Serial.printf("[TRIANGULATE SELF] Added: hits=%d avgRSSI=%d Type=%s dist=%.1fm GPS=%s\n",
                                            totalHits, avgRssi,
                                            selfNode.isBLE ? "BLE" : "WiFi",
                                            selfNode.distanceEstimate,
                                            hasGPS ? "YES" : "NO");
                            }
                        }
                    }
                }
            }
        }

        // Dynamic update to results (only while running, stop when stopRequested is set)
        if (triangulationActive && !stopRequested && (int32_t)(millis() - nextTriResultsUpdate) >= 0) {
            Serial.println("[SCAN] Updating IN PROGRESS triangulation results");
            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                std::lock_guard<std::mutex> triLock(triangulationMutex);  // Lock order: lastResultsMutex first

                uint32_t elapsedSec = (millis() - triangulationStart) / 1000;
                uint32_t remainingSec = (elapsedSec < triangulationDuration) ? (triangulationDuration - elapsedSec) : 0;

                std::string results = "TRIANGULATING: Scanning... " + std::to_string(elapsedSec) + "s elapsed, " +
                                      std::to_string(remainingSec) + "s remaining\n\n";
                results += "=== Triangulation Results (IN PROGRESS) ===\n";
                results += "Target MAC: " + std::string(macFmt6(triangulationTarget).c_str()) + "\n";
                results += "Duration: " + std::to_string(triangulationDuration) + "s\n";
                results += "Elapsed: " + std::to_string(elapsedSec) + "s\n";
                results += "Reporting Nodes: " + std::to_string(triangulationNodes.size()) + "\n\n";
                results += "--- Node Reports ---\n";

                for (const auto& node : triangulationNodes) {
                    results += std::string(node.nodeId.c_str()) + ": ";
                    results += "RSSI=" + std::to_string((int)node.filteredRssi) + "dBm ";
                    results += "Hits=" + std::to_string(node.hitCount) + " ";
                    results += "Signal=" + std::to_string((int)(node.signalQuality * 100.0)) + "% ";
                    results += "Type=" + std::string(node.isBLE ? "BLE" : "WiFi");
                    if (node.hasGPS) {
                        results += " GPS=" + std::to_string(node.lat) + "," + std::to_string(node.lon);
                        results += " HDOP=" + std::to_string(node.hdop);
                    } else {
                        results += " GPS=NO";
                    }
                    results += "\n";
                }

                results += "\n=== End Triangulation ===\n";
                antihunter::lastResults = results;
                Serial.printf("[SCAN] IN PROGRESS results stored (%d chars)\n", results.length());
            }
            nextTriResultsUpdate = millis() + 2000;
        }

        if (triangulationActive && !stopRequested) {
            static uint32_t nextTriReportCheck = 0;
            // Check periodically - sendTriAccumulatedData has built-in 3s rate limiting
            if ((int32_t)(millis() - nextTriReportCheck) >= 0) {
                String myNodeId = getNodeId();
                if (myNodeId.length() == 0) {
                    myNodeId = "NODE_" + String((uint32_t)ESP.getEfuseMac(), HEX);
                }
                sendTriAccumulatedData(myNodeId);
                nextTriReportCheck = millis() + 1000;  // Check every second
            }
        }

        if ((currentScanMode == SCAN_BLE || currentScanMode == SCAN_BOTH) && pBLEScan) {
            static uint32_t lastBLEScan = 0;
            if (millis() - lastBLEScan >= 3000) {
                NimBLEScanResults scanResults = pBLEScan->getResults(1000, false);
                pBLEScan->clearResults();
                lastBLEScan = millis();
            }
        }

        if (!triangulationActive && (int32_t)(millis() - lastListProgressUpdate) >= 0) {
            std::string pr = "Target scan (IN PROGRESS)\nElapsed: ";
            pr += std::to_string((millis() - lastScanStart) / 1000) + "s";
            if (!forever && secs > 0) {
                int32_t rem = secs - (int32_t)((millis() - lastScanStart) / 1000);
                if (rem > 0) pr += " / " + std::to_string(secs) + "s (" + std::to_string(rem) + "s left)";
            }
            pr += "\nTarget hits: " + std::to_string(totalHits.load());
            pr += "\nWiFi frames: " + std::to_string(framesSeen.load());
            pr += "\nBLE frames: " + std::to_string(bleFramesSeen.load()) + "\n\n";

            std::vector<Hit> snap = hitsLog;
            std::sort(snap.begin(), snap.end(), [](const Hit& a, const Hit& b) { return a.rssi > b.rssi; });
            int shown = 0;
            for (const auto& sh : snap) {
                if (shown++ >= 50) break;
                char mb[18];
                snprintf(mb, sizeof(mb), "%02X:%02X:%02X:%02X:%02X:%02X",
                         sh.mac[0], sh.mac[1], sh.mac[2], sh.mac[3], sh.mac[4], sh.mac[5]);
                pr += std::string(sh.isBLE ? "BLE " : "WiFi") + " " + mb;
                pr += " RSSI=" + std::to_string(sh.rssi) + "dBm";
                if (!sh.isBLE && sh.ch > 0) pr += " CH=" + std::to_string(sh.ch);
                if (strlen(sh.name) > 0 && strcmp(sh.name, "Unknown") != 0 && strcmp(sh.name, "WiFi") != 0)
                    pr += " " + std::string(sh.name);
                pr += "\n";
            }
            if (snap.size() > 50) pr += "... (" + std::to_string(snap.size() - 50) + " more)\n";

            {
                std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);
                antihunter::lastResults = pr;
            }
            lastListProgressUpdate = millis() + 2000;
        }

        vTaskDelay(pdMS_TO_TICKS(150));
    }
    if (triangulationActive) {
        if (triangulationInitiator) {
            Serial.println("[SCAN INITIATOR] Scan complete, calling stopTriangulation()");
            stopRequested = true;
            vTaskDelay(pdMS_TO_TICKS(500));
            stopTriangulation();
            scanning = false;
            lastScanEnd = millis();
        } else {
            // Need to wait: coordinator_setup_delay + mesh_latency + buffer = ~25-30s
            Serial.println("[SCAN CHILD] Scan complete, waiting for STOP command");
            uint32_t waitStart = millis();
            uint32_t STOP_WAIT_TIMEOUT = 30000;
            uint32_t maxPropDelay = 0;
            {
                std::lock_guard<std::mutex> lock(propDelaysMutex);
                for (const auto& pair : nodePropagationDelays) {
                    if (pair.second < 1000000 && pair.second > maxPropDelay) {
                        maxPropDelay = pair.second;
                    }
                }
            }
            if (maxPropDelay > 0) {
                uint32_t latencyMargin = (maxPropDelay / 1000) * 5;
                STOP_WAIT_TIMEOUT += latencyMargin;
                Serial.printf("[SCAN CHILD] Timeout: %ums (+ %ums mesh latency)\n",
                             STOP_WAIT_TIMEOUT, latencyMargin);
            }

            // Wait for STOP command (which triggers final report send in network.cpp)
            while (!stopRequested && (millis() - waitStart < STOP_WAIT_TIMEOUT)) {
                vTaskDelay(pdMS_TO_TICKS(100));
            }

            if (stopRequested) {
                Serial.println("[SCAN CHILD] Received STOP command, exiting scan task");
            } else {
                Serial.println("[SCAN CHILD] STOP timeout, exiting anyway");
                stopRequested = true;
                triangulationActive = false;
            }
            scanning = false;
            lastScanEnd = millis();
        }
    } else {
        // Not triangulating, normal scan completion
        scanning = false;
        lastScanEnd = millis();
    }

    // Build list scan results
    std::string results =
        "List scan - Mode: " + std::string(modeStr.c_str()) +
        " Duration: " + (forever ? "Forever" : std::to_string(secs)) + "s\n" +
        "WiFi Frames seen: " + std::to_string(framesSeen) + "\n" +
        "BLE Frames seen: " + std::to_string(bleFramesSeen) + "\n" +
        "Target hits: " + std::to_string(totalHits) + "\n\n";

    std::map<String, Hit> hitsMap;
    for (const auto& targetMacStr : seenTargets) {
        Hit bestHit;
        int8_t bestRssi = -128;
        bool found = false;

        String targetMac = targetMacStr;
        for (const auto& hit : hitsLog) {
            String hitMacStrOrig = macFmt6(hit.mac);
            String hitMacStr = hitMacStrOrig;
            hitMacStr.toUpperCase();
            if (hitMacStr == targetMac && hit.rssi > bestRssi) {
                bestHit = hit;
                bestRssi = hit.rssi;
                found = true;
            }
        }

        if (found) {
            hitsMap[targetMac] = bestHit;
        }
    }

    if (hitsMap.empty()) {
        results += "No targets detected.\n";
    } else {
        // Sort hits by RSSI
        std::vector<Hit> sortedHits;
        for (const auto& entry : hitsMap) {
            sortedHits.push_back(entry.second);
        }
        std::sort(sortedHits.begin(), sortedHits.end(),
                  [](const Hit& a, const Hit& b) { return a.rssi > b.rssi; });

        int show = sortedHits.size();
        if (show > 200) show = 200;
        for (int i = 0; i < show; i++) {
            const auto &e = sortedHits[i];
            results += std::string(e.isBLE ? "BLE " : "WiFi");
            String macOut = macFmt6(e.mac);
            results += " " + std::string(macOut.c_str());
            results += " RSSI=" + std::to_string(e.rssi) + "dBm";
            if (!e.isBLE && e.ch > 0) results += " CH=" + std::to_string(e.ch);
            if (strlen(e.name) > 0 && strcmp(e.name, "WiFi") != 0 && strcmp(e.name, "Unknown") != 0) {
                results += " Name=" + std::string(e.name);
            }
            results += "\n";
        }
        if (static_cast<int>(sortedHits.size()) > show) {
            results += "... (" + std::to_string(sortedHits.size() - show) + " more)\n";
        }
    }

    if (!stopRequested) {
        std::lock_guard<std::mutex> lock(antihunter::lastResultsMutex);

        bool hasTriangulation = (antihunter::lastResults.find("=== Triangulation Results ===") != std::string::npos);

        if (hasTriangulation) {
            antihunter::lastResults = results + "\n\n" + antihunter::lastResults;
        } else if (triangulationNodes.size() > 0) {
            antihunter::lastResults = antihunter::lastResults + "\n\n=== List Scan Results ===\n" + results;
        } else {
            antihunter::lastResults = results;
        }

        Serial.printf("[SCAN] List results stored: %d chars\n", results.length());
    } else {
        Serial.println("[SCAN] Skipping list results - stopRequested (letting stopTriangulation() handle it)");
    }

    if (meshEnabled && !stopRequested) {
        uint32_t totalTargets = seenTargets.size();
        uint32_t finalTransmitted = transmittedDevices.size();
        uint32_t finalRemaining = totalTargets - finalTransmitted;
        
        String summary = getNodeId() + ": LIST_SCAN_DONE: Hits=" + String(totalHits) +
                        " Unique=" + String(uniqueMacs.size()) +
                        " Targets=" + String(totalTargets) +
                        " TX=" + String(finalTransmitted) +
                        " PEND=" + String(finalRemaining);
        
        sendToSerial1(summary, true);
        Serial.println("[SCAN] List scan summary transmitted");
        
        if (finalRemaining > 0) {
            Serial.printf("[SCAN] WARNING: %d targets not transmitted\n", finalRemaining);
        }
    }
    
    // Use list scan stop (handles BLE cleanup internally)
    radioStopListScan();
    vTaskDelay(pdMS_TO_TICKS(500));

    // Clean up macQueue using safe function to prevent race conditions
    safeMacQueueDelete();

    vTaskDelay(pdMS_TO_TICKS(100));
    workerTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

void cleanupMaps() {
    const size_t MAX_MAP_SIZE = 100;
    const size_t MAX_TIMING_SIZE = 50;
    const size_t MAX_LOG_SIZE = 500;
    const uint32_t EVICTION_AGE_MS = 30000;
    uint32_t now = millis();

    if (deauthSourceCounts.size() > MAX_MAP_SIZE) {
        std::vector<String> toRemove;
        for (const auto& entry : deauthSourceCounts) {
            if (entry.second < 2) {
                toRemove.push_back(entry.first);
            }
        }
        for (const auto& key : toRemove) {
            deauthSourceCounts.erase(key);
            deauthTargetCounts.erase(key);
            deauthTimings.erase(key);
        }
        for (auto it = deauthTimings.begin(); it != deauthTimings.end(); ) {
            auto& vec = it->second;
            vec.erase(std::remove_if(vec.begin(), vec.end(), [now](uint32_t t) { return now - t > EVICTION_AGE_MS; }), vec.end());
            if (vec.size() > MAX_TIMING_SIZE) {
                vec.erase(vec.begin(), vec.begin() + (vec.size() - MAX_TIMING_SIZE));  // Vector OK here
            }
            if (vec.empty()) {
                it = deauthTimings.erase(it);  // Safe erase with post-increment
            } else {
                ++it;
            }
        }
    }
    if (deauthQueue) xQueueReset(deauthQueue);  // Flush old hits

    // Clean deauth logs (vector - trim oldest)
    if (deauthLog.size() > MAX_LOG_SIZE) {
        deauthLog.erase(deauthLog.begin(), deauthLog.begin() + (deauthLog.size() - MAX_LOG_SIZE));
    }
}


// Allowlist

static bool parseAllowlistEntry(const String &ln, Allowlist &out)
{
    String t;
    for (size_t i = 0; i < ln.length(); ++i)
    {
        char c = ln[i];
        if (isxdigit((int)c))
            t += (char)toupper(c);
    }
    if (t.length() == 12)
    {
        for (int i = 0; i < 6; i++)
        {
            out.bytes[i] = (uint8_t)strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
        }
        out.len = 6;
        return true;
    }
    if (t.length() == 6)
    {
        for (int i = 0; i < 3; i++)
        {
            out.bytes[i] = (uint8_t)strtoul(t.substring(i * 2, i * 2 + 2).c_str(), nullptr, 16);
        }
        out.len = 3;
        return true;
    }
    return false;
}

size_t getAllowlistCount()
{
    return allowlist.size();
}

String getAllowlistText()
{
    String out;
    for (auto &w : allowlist)
    {
        if (w.len == 6)
        {
            char b[18];
            snprintf(b, sizeof(b), "%02X:%02X:%02X:%02X:%02X:%02X",
                     w.bytes[0], w.bytes[1], w.bytes[2], w.bytes[3], w.bytes[4], w.bytes[5]);
            out += b;
        }
        else
        {
            char b[9];
            snprintf(b, sizeof(b), "%02X:%02X:%02X", w.bytes[0], w.bytes[1], w.bytes[2]);
            out += b;
        }
        out += "\n";
    }
    return out;
}

void saveAllowlist(const String &txt)
{
    prefs.putString("allowlist", txt);
    allowlist.clear();
    int start = 0;
    while (start < txt.length())
    {
        int nl = txt.indexOf('\n', start);
        if (nl < 0) nl = txt.length();
        String ln = txt.substring(start, nl);
        ln.trim();
        if (ln.length() > 0)
        {
            Allowlist w;
            if (parseAllowlistEntry(ln, w))
            {
                allowlist.push_back(w);
            }
        }
        start = nl + 1;
    }
}

bool isAllowlisted(const uint8_t *mac)
{
    for (auto &w : allowlist)
    {
        if (w.len == 6)
        {
            if (memcmp(w.bytes, mac, 6) == 0) return true;
        }
        else if (w.len == 3)
        {
            if (memcmp(w.bytes, mac, 3) == 0) return true;
        }
    }
    return false;
}