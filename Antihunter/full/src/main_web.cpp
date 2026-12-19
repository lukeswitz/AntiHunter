// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "web_api.h"
#include "ah_network.h"
#include "hardware.h"
#include "detect.h"
#include "main.h"
#include <WiFi.h>
#include "esp_wifi.h"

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

void webSetSelfApIdentity(const uint8_t selfMac[6]) {
    String ssid = prefsGetString("apSsid", AP_SSID);
    if (ssid.length() == 0) ssid = AP_SSID;
    detect_setSelfApIdentity(selfMac, ssid.c_str());
    Serial.printf("[SENTINEL] self-filter mac=%02X:%02X:%02X:%02X:%02X:%02X ssid=%s\n",
                  selfMac[0],selfMac[1],selfMac[2],selfMac[3],selfMac[4],selfMac[5], ssid.c_str());
}

void webBootBanner() {
    Serial.println("===== ANTIHUNTER DIGINODE " AH_CHIP_TAG "v1.0.5.1 STABLE BOOT COMPLETE =====");

    String currentSsid = prefsGetString("apSsid", AP_SSID);
    String currentPass = prefsGetString("apPass", AP_PASS);
    String currentNodeId = getNodeId();

    if (currentSsid.length() == 0) currentSsid = AP_SSID;
    if (currentPass.length() == 0) currentPass = AP_PASS;

    Serial.printf("NODE ID: %s\n", currentNodeId.c_str());
    Serial.printf("WEB UI: http://192.168.4.1/ (SSID: %s, PASS: %s)\n",
                  currentSsid.c_str(), currentPass.c_str());
    Serial.printf("RANDOMIZED MAC: %s\n", WiFi.softAPmacAddress().c_str());
}
