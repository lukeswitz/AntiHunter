// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <WiFi.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <atomic>
#include <map>
#include <vector>
#include "scanner.h"
#include "hardware.h"
#include "ah_network.h"
#include "triangulation.h"
#include "scanner_internal.h"

extern "C"
{
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "esp_timer.h"
}

extern bool parseMac6(const String &in, uint8_t out[6]);
extern esp_timer_handle_t hopTimer;
extern uint32_t WIFI_SCAN_INTERVAL;
extern std::vector<uint8_t> CHANNELS;
extern std::atomic<uint32_t> framesSeen;

bool listScanRadioStart()
{
    if (currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) {
        if (apInfoQueue == nullptr) {
            apInfoQueue = xQueueCreateWithCaps(AP_INFO_QUEUE_LEN, sizeof(ApInfoEvent), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        }
        if (apInfoQueue) xQueueReset(apInfoQueue);
        g_apQueueDrops = 0;
        apCaptureEnabled = true;
        if (!radioStartSTA()) {
            apCaptureEnabled = false;
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
    } else if (currentScanMode == SCAN_BLE) {
        vTaskDelay(pdMS_TO_TICKS(100));
        radioStartBLE();
        vTaskDelay(pdMS_TO_TICKS(200));
    }
    return true;
}

bool listScanWifiStep(std::map<String, uint32_t> &localDeviceLastSeen, uint32_t LOCAL_DEDUPE_WINDOW,
                      uint32_t &lastWiFiScan, bool triMode)
{
        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) &&
            !(triangulationActive.load() && triTargetRadio.load() == 1) &&
            (millis() - lastWiFiScan >= WIFI_SCAN_INTERVAL || lastWiFiScan == 0)) {
            lastWiFiScan = millis();
            const uint8_t sweepCh = triScanChannel();
            if (hopTimer) esp_timer_stop(hopTimer);
            esp_wifi_set_promiscuous(false);
            WiFi.setScanTimeout(sweepCh ? AH_SCAN_TIMEOUT_MS : AH_SWEEP_TIMEOUT_MS);
            WiFi.setScanActiveMinTime(AH_SCAN_ACTIVE_MIN_MS);
            int networksFound = WiFi.scanNetworks(false, true, false, rfConfig.wifiChannelTime, sweepCh);
            WiFi.setScanActiveMinTime(AH_SCAN_ACTIVE_MIN_DEFAULT_MS);
            esp_wifi_set_promiscuous(true);
            {
                const std::vector<uint8_t> chans = channelsSnapshot();
                if (!chans.empty()) esp_wifi_set_channel(chans[0], WIFI_SECOND_CHAN_NONE);
            }
            if (hopTimer) esp_timer_start_periodic(hopTimer, rfConfig.wifiChannelTime * 1000);
            if (stopRequested) return false;
            for (int i = 0; i < networksFound; i++) {
                const uint8_t *bssidBytes = WiFi.BSSID(i);
                if (!bssidBytes) continue;
                int32_t rssi = WiFi.RSSI(i);
                if (!triangulationActive && rssi < rfConfig.globalRssiThreshold) continue;
                String apBssid = WiFi.BSSIDstr(i);
                apBssid.toUpperCase();
                String apSsid = WiFi.SSID(i);
                if (apSsid.length() == 0) apSsid = "[Hidden]";
                uint32_t nowAp = millis();
                if (localDeviceLastSeen.find(apBssid) != localDeviceLastSeen.end() &&
                    (nowAp - localDeviceLastSeen[apBssid] < LOCAL_DEDUPE_WINDOW)) continue;

                uint8_t apMac[6];
                bool apMatch;
                if (triMode) {
                    char triIdentSnap[sizeof(triangulationTargetIdentity)];
                    triangulationIdentitySnap(triIdentSnap);
                    if (strlen(triIdentSnap) > 0)
                        apMatch = parseMac6(apBssid, apMac) && matchesIdentityMac(triIdentSnap, apMac);
                    else
                        apMatch = parseMac6(apBssid, apMac) && (triangulationTargetMatches(apMac));
                } else {
                    apMatch = parseMac6(apBssid, apMac) && matchesMac(apMac);
                    if (!apMatch && apSsid.length() > 0) apMatch = matchesSsid(apSsid.c_str());
                }

                { uint8_t um[6]; if (parseMac6(apBssid, um)) uniqueNote(um, false); }

                Hit wh;
                memcpy(wh.mac, bssidBytes, 6);
                wh.rssi = rssi;
                wh.ch = WiFi.channel(i);
                wh.auth = WiFi.encryptionType(i);
                strncpy(wh.name, apSsid.c_str(), sizeof(wh.name) - 1);
                wh.name[sizeof(wh.name) - 1] = '\0';
                wh.isBLE = false;

                if (apMatch) {
                    if (!safeMacQueueSend(&wh, pdMS_TO_TICKS(10))) {
                        Serial.printf("[SCAN] Queue full/unavailable for target %s\n", apBssid.c_str());
                    }
                } else {
                    localDeviceLastSeen[apBssid] = nowAp;
                }
            }
            if (networksFound > 0) framesSeen += networksFound;
            WiFi.scanDelete();
            Serial.printf("[SCAN] WiFi scan found %d networks\n", networksFound);
        }

        if ((currentScanMode == SCAN_WIFI || currentScanMode == SCAN_BOTH) && apInfoQueue) {
            ApInfoEvent ae;
            UBaseType_t apDrained = 0;
            const UBaseType_t apWaiting = uxQueueMessagesWaiting(apInfoQueue);
            while (apDrained < apWaiting && xQueueReceive(apInfoQueue, &ae, 0) == pdTRUE) {
                apDrained++;
                bool isMatch;
                if (triMode) {
                    uint8_t tmac[6];
                    memcpy(tmac, ae.bssid, 6);
                    char triIdentSnap[sizeof(triangulationTargetIdentity)];
                    triangulationIdentitySnap(triIdentSnap);
                    if (strlen(triIdentSnap) > 0)
                        isMatch = matchesIdentityMac(triIdentSnap, tmac);
                    else
                        isMatch = (triangulationTargetMatches(tmac));
                } else {
                    isMatch = matchesMac(ae.bssid);
                    if (!isMatch && ae.ssid[0]) isMatch = matchesSsid(ae.ssid);
                }
                if (!isMatch) continue;
                Hit wh;
                memcpy(wh.mac, ae.bssid, 6);
                wh.rssi = ae.rssi;
                wh.ch = ae.channel;
                wh.auth = ae.auth;
                String ssid = ae.ssid[0] ? String(ae.ssid) : String("[Hidden]");
                strncpy(wh.name, ssid.c_str(), sizeof(wh.name) - 1);
                wh.name[sizeof(wh.name) - 1] = '\0';
                wh.isBLE = false;
                safeMacQueueSend(&wh, pdMS_TO_TICKS(10));
            }
        }
        return true;
}

bool listScanRadioStop()
{
    apCaptureEnabled = false;
    return radioStopSTA();
}
