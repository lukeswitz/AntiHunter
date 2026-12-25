// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <WiFi.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <atomic>
#include <map>
#include <mutex>
#include <vector>
#include "web_api.h"
#include "scanner.h"
#include "hardware.h"
#include "ah_network.h"
#include "triangulation.h"
#include "baseline.h"
#include "scanner_internal.h"
#include "psram_table.h"

extern "C"
{
#include "esp_wifi.h"
#include "esp_wifi_types.h"
}

extern bool parseMac6(const String &in, uint8_t out[6]);
extern String macFmt6(const uint8_t *m);
extern std::vector<Target> targets;
extern std::vector<Allowlist> allowlist;
extern std::mutex allowlistMutex;
extern PsramTable<SniffDev> snifferDevices;
extern std::mutex snifferCacheMutex;
extern uint32_t snifferApSeen;
extern uint32_t snifferBleSeen;
extern std::map<String, uint32_t, std::less<String>,
    PsramAllocator<std::pair<const String, uint32_t>>> g_meshSentMacs;
extern std::mutex g_meshSentMacsMutex;
extern uint32_t WIFI_SCAN_INTERVAL;
extern std::atomic<uint32_t> framesSeen;

bool scanStopping() {
    if (scanStopPending.load() && !scanBusy()) scanStopPending.store(false);
    return scanStopPending.load() && scanBusy();
}

uint32_t meshDedupCount() {
    std::lock_guard<std::mutex> lk(g_meshSentMacsMutex);
    return g_meshSentMacs.size();
}

String getTargetsList()
{
    String out;
    std::lock_guard<std::mutex> lock(randMutex);
    for (const auto &t : targets)
    {
        if (t.len == 255) {
            out += String(t.ssid);
        }
        else if (t.len == 0 && strlen(t.identityId) > 0) {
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

static volatile uint32_t g_hopScanEndsMs = 0;

static bool hopScanBusy()
{
    uint32_t ends = g_hopScanEndsMs;
    return ends != 0 && (int32_t)(millis() - ends) < 0;
}

void hopScanAbort()
{
    if (g_hopScanEndsMs == 0) return;
    g_hopScanEndsMs = 0;
    esp_wifi_scan_stop();
}

#ifdef ARDUINO_XIAO_ESP32C5
void apServiceNow()
{
    hopScanAbort();
    esp_wifi_set_channel(AP_CHANNEL, WIFI_SECOND_CHAN_NONE);
}
#endif

bool apHopHold()
{
    if (apJoinHoldEnter("scan hop")) {
        hopScanAbort();
        esp_wifi_set_channel(AP_CHANNEL, WIFI_SECOND_CHAN_NONE);
        return true;
    }
    return false;
}

bool apStaysJoinable()
{
    return apReachDuringScan && (WiFi.getMode() & WIFI_MODE_AP);
}

bool apHopScan(size_t &idx, bool apHasSta, bool triPin)
{
    if (apHasSta || (apStaysJoinable() && !triPin)) {
        if (hopScanBusy()) return true;
        if (bleStepRuns.load() || (pBLEScan && pBLEScan->isScanning())) return true;
        if (baselineDetectionEnabled) return true;
        const uint8_t ch = activeChannelNext(idx);
        if (!ch) return true;
        if (ch == (uint8_t)AP_CHANNEL) {
            esp_wifi_set_channel(AP_CHANNEL, WIFI_SECOND_CHAN_NONE);
            return true;
        }
        wifi_scan_config_t sc = {};
        sc.channel = ch;
        sc.show_hidden = true;
        sc.scan_type = WIFI_SCAN_TYPE_ACTIVE;
        sc.scan_time.active.min = 40;
        sc.scan_time.active.max = rfConfig.wifiChannelTime;
        sc.home_chan_dwell_time = apReachDuringScan ? AP_HOME_DWELL_MS : 30;
        sc.coex_background_scan = apReachDuringScan;
        if (esp_wifi_scan_start(&sc, false) == ESP_OK) {
            g_hopScanEndsMs = millis() + sc.scan_time.active.max + sc.home_chan_dwell_time;
        } else {
            g_hopScanEndsMs = 0;
        }
        return true;
    }
    return false;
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
    std::lock_guard<std::mutex> lock(snifferCacheMutex);
    const uint32_t MAX_ENTRIES = 250;
    for (int pass = 0; pass < 2; pass++) {
        const bool ble = (pass == 1);
        const uint32_t total = ble ? snifferBleSeen : snifferApSeen;
        result += ble ? "\nBLE Devices: " : "WiFi APs: ";
        result += String(total) + "\n";
        uint32_t shown = 0;
        for (size_t i = 0; i < snifferDevices.size(); i++) {
            const Hit &h = snifferDevices.at(i).val.hit;
            if (h.isBLE != ble) continue;
            if (shown++ >= MAX_ENTRIES) {
                result += "... (showing first " + String(MAX_ENTRIES) + " of " + String(total) + ")\n";
                break;
            }
            result += macFmt6(h.mac) + " : " + String(h.name) + "\n";
        }
    }

    cachedResult = result;
    return result;
}

void radioApplyHomeDwell() {
    if (apReachDuringScan) {
        wifi_scan_default_params_t p = {};
        p.home_chan_dwell_time = AP_HOME_DWELL_MS;
        esp_wifi_set_scan_parameters(&p);
    } else {
        esp_wifi_set_scan_parameters(nullptr);
    }
}

bool listScanRadioStart()
{
    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        if (currentScanMode == SCAN_BOTH) {
            radioStartBLE();
            vTaskDelay(pdMS_TO_TICKS(300));
        }
        if (!radioStartListScan()) return false;
        vTaskDelay(pdMS_TO_TICKS(200));
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        radioStartBLE();
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    vTaskDelay(pdMS_TO_TICKS(100));
    return true;
}

bool listScanWifiStep(std::map<String, uint32_t> &localDeviceLastSeen, uint32_t LOCAL_DEDUPE_WINDOW,
                      uint32_t &lastWiFiScan, bool)
{
        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) &&
            !(triangulationActive.load() && triTargetRadio.load() == 1) &&
            (millis() - lastWiFiScan >= WIFI_SCAN_INTERVAL || lastWiFiScan == 0) &&
            (apScanSuppressUntilMs == 0 || (int32_t)(millis() - apScanSuppressUntilMs) >= 0)) {
            lastWiFiScan = millis();
            const uint8_t triCh = triScanChannel();
            WiFi.setScanTimeout(triCh ? AH_SCAN_TIMEOUT_MS : AH_SWEEP_TIMEOUT_MS);
            int networksFound = WiFi.scanNetworks(false, true, false, rfConfig.wifiChannelTime, triCh);
            if (stopRequested) return false;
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
                    const uint8_t *bssidBytes = WiFi.BSSID(i);
                    if (!bssidBytes) continue;

                    if (ssid.length() == 0) ssid = "[Hidden]";

                    uint32_t now = millis();
                    bool shouldProcess = (localDeviceLastSeen.find(bssid) == localDeviceLastSeen.end() ||
                                          (now - localDeviceLastSeen[bssid] >= LOCAL_DEDUPE_WINDOW));

                    if (!shouldProcess) continue;

                    String origBssid = WiFi.BSSIDstr(i);
                    uint8_t mac[6];
                    bool isMatch;
                    if (triangulationActive) {
                        char triIdentSnap[sizeof(triangulationTargetIdentity)];
                        triangulationIdentitySnap(triIdentSnap);
                        if (strlen(triIdentSnap) > 0) {
                            isMatch = parseMac6(origBssid, mac) &&
                                    matchesIdentityMac(triIdentSnap, mac);
                        } else {
                            isMatch = parseMac6(origBssid, mac) &&
                                    (triangulationTargetMatches(mac));
                        }
                    } else {
                        isMatch = parseMac6(origBssid, mac) && matchesMac(mac);
                        if (!isMatch && ssid.length() > 0) {
                            isMatch = matchesSsid(ssid.c_str());
                        }
                    }

                    { uint8_t um[6]; if (parseMac6(bssid, um)) uniqueNote(um, false); }

                    Hit wh;
                    memcpy(wh.mac, bssidBytes, 6);
                    wh.rssi = rssi;
                    wh.ch = ch;
                    wh.auth = WiFi.encryptionType(i);
                    strncpy(wh.name, ssid.c_str(), sizeof(wh.name) - 1);
                    wh.name[sizeof(wh.name) - 1] = '\0';
                    wh.isBLE = false;

                    if (isMatch) {
                        if (!safeMacQueueSend(&wh, pdMS_TO_TICKS(10))) {
                            Serial.printf("[SCAN] Queue full/unavailable for target %s\n", origBssid.c_str());
                        }
                    } else {
                        localDeviceLastSeen[bssid] = now;
                    }
                }
                WiFi.scanDelete();
                framesSeen += networksFound;
            }
        }
        return true;
}

bool listScanRadioStop()
{
    return radioStopListScan();
}

String getAllowlistText()
{
    String out;
    std::lock_guard<std::mutex> lock(allowlistMutex);
    for (const auto &w : allowlist)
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
