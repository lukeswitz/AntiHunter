// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "host_radio.h"
#include "esp_random.h"
#include <Preferences.h>
HostSerial Serial;
HostWiFi WiFi;
Preferences prefs;
Radio radio;
std::atomic<bool> meshEnabled{true}, scanStopPending{false}, stopMeshDrain{false}, scanning{false}, stopRequested{false};
std::atomic<uint32_t> framesSeen{0};
TaskHandle_t workerTaskHandle = nullptr;
std::vector<uint8_t> CHANNELS{1, 6, 11};
bool apReachDuringScan = false;
extern "C" { volatile uint32_t g_memcpyBadLenRejects = 0, g_memcpyBadLenLast = 0, g_wifiShortRxDrops = 0; }
namespace antihunter { std::mutex lastResultsMutex; std::string lastResults; }
struct HostQueue { size_t cap, sz; std::deque<std::vector<uint8_t>> d; };

uint32_t millis() { return (uint32_t)(radio.nowUs / 1000); }
void Radio::deliver(Frame &f) {
    delivered++;
    if (!cb || !csiOn || f.ch != ch) return;
    wifi_csi_info_t i = {};
    i.rx_ctrl.rssi = f.rssi;
    i.rx_ctrl.channel = f.ch;
    i.rx_ctrl.timestamp = f.ts;
    i.rx_ctrl.cur_bb_format = RX_BB_FORMAT_11G;
    i.rx_ctrl.rx_channel_estimate_info_vld = 1;
    memcpy(i.mac, f.mac, 6);
    i.first_word_invalid = f.fw;
    i.buf = f.buf;
    i.len = f.len;
    cb(nullptr, &i);
}
void Radio::advance(uint64_t untilUs, HostQueue *wake) {
    for (;;) {
        uint64_t t = untilUs;
        if (!have && src) { have = src(pend); if (!have) src = nullptr; }
        const bool frameNext = have && pend.us <= t;
        if (frameNext) t = pend.us;
        auto a = at.begin();
        if (a != at.end() && a->first <= t) {
            if (a->first > nowUs) nowUs = a->first;
            auto fn = a->second;
            at.erase(a);
            fn();
            if (wake && !wake->d.empty()) return;
            continue;
        }
        if (t > nowUs) nowUs = t;
        if (!frameNext) return;
        Frame f = pend;
        have = false;
        deliver(f);
        if (wake && !wake->d.empty()) return;
    }
}
void vTaskDelay(TickType_t t) { radio.advance(radio.nowUs + (uint64_t)t * 1000, nullptr); }
void vTaskDelete(TaskHandle_t) { throw TaskEnd(); }
QueueHandle_t xQueueCreateWithCaps(unsigned n, size_t sz, int) { return new HostQueue{n, sz, {}}; }
void vQueueDeleteWithCaps(QueueHandle_t q) { delete q; }
BaseType_t xQueueReset(QueueHandle_t q) { q->d.clear(); return pdTRUE; }
BaseType_t xQueueReceive(QueueHandle_t q, void *out, TickType_t t) {
    if (q->d.empty() && t) radio.advance(radio.nowUs + (uint64_t)t * 1000, q);
    if (q->d.empty()) return pdFALSE;
    memcpy(out, q->d.front().data(), q->sz);
    q->d.pop_front();
    return pdTRUE;
}
BaseType_t xQueueSend(QueueHandle_t q, const void *in, TickType_t) {
    if (q->d.size() >= q->cap) return pdFALSE;
    const uint8_t *p = static_cast<const uint8_t *>(in);
    q->d.emplace_back(p, p + q->sz);
    return pdTRUE;
}
unsigned uxQueueMessagesWaiting(QueueHandle_t q) { return (unsigned)q->d.size(); }
void *heap_caps_malloc(size_t n, int) { return calloc(1, n); }
void *cacheHeapAlloc(size_t n) { return calloc(1, n); }
bool meshEnqueuePrio(const String &m, MeshPriority) { radio.mesh.push_back({millis(), m.s}); return true; }
String getNodeId() { return "NODE"; }
String getFormattedTimestamp() { return String((unsigned)millis()); }
void sentinel_kill() {}
bool sentinel_yieldAndWait(uint32_t) { return true; }
void scanSetCountdown(int, bool) {}
bool radioStopSTA() { return true; }
std::vector<uint8_t> channelsSnapshot() { return CHANNELS; }
String macFmt6(const uint8_t *m) { char b[18]; snprintf(b, sizeof b, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]); return b; }
void esp_fill_random(void *p, size_t n) { memset(p, 0x5A, n); }
const char *esp_err_to_name(esp_err_t e) { return e ? "ESP_FAIL" : "ESP_OK"; }
esp_err_t esp_wifi_register_80211_tx_cb(esp_wifi_80211_tx_done_cb_t cb) { radio.txDone = cb; return ESP_OK; }
esp_err_t esp_wifi_set_country(const wifi_country_t *) { return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *) { return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous_rx_cb(void (*)(void *, wifi_promiscuous_pkt_type_t)) { return ESP_OK; }
esp_err_t esp_wifi_set_promiscuous(bool) { return ESP_OK; }
esp_err_t esp_wifi_set_ps(int) { return ESP_OK; }
esp_err_t esp_wifi_set_bandwidth(wifi_interface_t, wifi_bandwidth_t) { return ESP_OK; }
esp_err_t esp_wifi_get_bandwidth(wifi_interface_t, wifi_bandwidth_t *b) { *b = WIFI_BW20; return ESP_OK; }
esp_err_t esp_wifi_set_bandwidths(wifi_interface_t, wifi_bandwidths_t *) { return ESP_OK; }
esp_err_t esp_wifi_get_bandwidths(wifi_interface_t, wifi_bandwidths_t *b) { *b = {WIFI_BW20, WIFI_BW20}; return ESP_OK; }
esp_err_t esp_wifi_set_channel(uint8_t c, wifi_second_chan_t) { radio.ch = c; return ESP_OK; }
esp_err_t esp_wifi_get_channel(uint8_t *c, wifi_second_chan_t *) { *c = radio.ch; return ESP_OK; }
esp_err_t esp_wifi_get_config(wifi_interface_t, wifi_config_t *c) { *c = {}; c->ap.channel = radio.ch; return ESP_OK; }
esp_err_t esp_wifi_set_config(wifi_interface_t, wifi_config_t *c) { radio.ch = c->ap.channel; return ESP_OK; }
esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void *) { radio.cb = cb; return ESP_OK; }
esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t *c) { radio.cfg = *c; return ESP_OK; }
esp_err_t esp_wifi_set_csi(bool on) { radio.csiOn = on; return ESP_OK; }
esp_err_t esp_wifi_get_mac(wifi_interface_t, uint8_t *m) { const uint8_t v[6] = {2, 0, 0, 0, 0, 0xEE}; memcpy(m, v, 6); return ESP_OK; }
esp_err_t esp_wifi_get_mode(wifi_mode_t *m) { *m = WIFI_MODE_APSTA; return ESP_OK; }
esp_err_t esp_wifi_config_80211_tx_rate(wifi_interface_t, int) { return ESP_OK; }
esp_err_t esp_wifi_80211_tx(wifi_interface_t, const void *p, int n, bool) { if (radio.onTx) radio.onTx(static_cast<const uint8_t *>(p), n); return ESP_OK; }
esp_err_t esp_wifi_ap_get_sta_list(wifi_sta_list_t *l) { l->num = 0; return ESP_OK; }
esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *, bool) { return ESP_OK; }
esp_err_t esp_wifi_scan_get_ap_num(uint16_t *n) { *n = (uint16_t)radio.aps.size(); return ESP_OK; }
esp_err_t esp_wifi_scan_get_ap_records(uint16_t *n, wifi_ap_record_t *r) { for (uint16_t i = 0; i < *n; i++) r[i] = radio.aps[i]; return ESP_OK; }
esp_err_t esp_wifi_clear_ap_list() { return ESP_OK; }
extern "C" void __real_hal_he_set_mmss_and_aid(int, int mmss, int aid, int) { if (mmss >= 0) radio.mmss = mmss; if (aid > 0) radio.ownId = (uint32_t)aid; }
extern "C" void __real_hal_vht_sta_set_aid(int aid) { radio.ownId = (uint32_t)aid; }
