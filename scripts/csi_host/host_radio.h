// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "host_env.h"
#include "WiFi.h"
struct Frame { uint64_t us; uint32_t ts; uint8_t mac[6]; int8_t rssi; uint8_t ch; bool fw; uint16_t len; int8_t buf[128]; };
struct MeshMsg { uint32_t ms; std::string text; };
struct Radio {
    uint64_t nowUs = 1000000;
    uint8_t ch = 6;
    bool csiOn = false;
    wifi_csi_cb_t cb = nullptr;
    wifi_csi_config_t cfg = {};
    esp_wifi_80211_tx_done_cb_t txDone = nullptr;
    std::function<void(const uint8_t *, int)> onTx;
    std::function<bool(Frame &)> src;
    std::multimap<uint64_t, std::function<void()>> at;
    std::vector<wifi_ap_record_t> aps;
    std::vector<MeshMsg> mesh;
    uint64_t delivered = 0;
    uint32_t ownId = 0;
    int mmss = 0;
    Frame pend = {};
    bool have = false;
    void deliver(Frame &f);
    void advance(uint64_t untilUs, HostQueue *wake);
};
extern Radio radio;
