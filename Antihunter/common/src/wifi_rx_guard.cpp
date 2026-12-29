// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <Arduino.h>
#include <esp_wifi.h>
#include <stdint.h>

extern "C" {

volatile uint32_t g_wifiShortRxDrops = 0;

#if CONFIG_IDF_TARGET_ESP32S3

struct WdevRxDesc {
    volatile uint32_t flags;
    uint8_t *buf;
    WdevRxDesc *next;
};

struct WdevCtrlHead {
    WdevRxDesc *first;
};

typedef void (*WdevRxFn)(WdevRxDesc *last, uint32_t count);

extern WdevCtrlHead wDevCtrl;
extern WdevRxFn *pp_wdev_funcs;
uint32_t wdev_csi_len_align(const uint8_t *buf);
void wDev_DiscardFrame(WdevRxDesc *last, uint32_t count);
void wDev_ProcessRxSucData(WdevRxDesc *last, uint32_t count);
esp_err_t __real_esp_wifi_init_internal(const wifi_init_config_t *config);

static const uint32_t WDEV_RX_HEADER_BYTES = 48;
static const size_t WDEV_RX_SLOT = 0x1f4 / sizeof(WdevRxFn);

static void wifiRxChecked(WdevRxDesc *last, uint32_t count) {
    const WdevRxDesc *first = wDevCtrl.first;
    const uint32_t received = (first->flags >> 12) & 0xFFF;
    if (received < WDEV_RX_HEADER_BYTES + (wdev_csi_len_align(first->buf) & 0xFFFF)) {
        __sync_fetch_and_add(&g_wifiShortRxDrops, 1u);
        wDev_DiscardFrame(last, count);
        return;
    }
    wDev_ProcessRxSucData(last, count);
}

esp_err_t __wrap_esp_wifi_init_internal(const wifi_init_config_t *config) {
    const esp_err_t r = __real_esp_wifi_init_internal(config);
    if (r != ESP_OK) return r;
    if (pp_wdev_funcs[WDEV_RX_SLOT] == &wDev_ProcessRxSucData) {
        pp_wdev_funcs[WDEV_RX_SLOT] = &wifiRxChecked;
    } else if (pp_wdev_funcs[WDEV_RX_SLOT] != &wifiRxChecked) {
        Serial.println("[WIFI] receive length check not installed: driver layout changed");
    }
    return r;
}

#endif

}
