// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL -1
const char *esp_err_to_name(esp_err_t e);
enum wifi_mode_t { WIFI_MODE_NULL, WIFI_MODE_STA, WIFI_MODE_AP, WIFI_MODE_APSTA };
#define WIFI_AP_STA WIFI_MODE_APSTA
enum wifi_interface_t { WIFI_IF_STA, WIFI_IF_AP };
enum wifi_second_chan_t { WIFI_SECOND_CHAN_NONE };
enum wifi_scan_type_t { WIFI_SCAN_TYPE_ACTIVE, WIFI_SCAN_TYPE_PASSIVE };
enum wifi_bandwidth_t { WIFI_BW20 = 1, WIFI_BW40 = 2 };
enum { WIFI_PHY_RATE_9M = 0x0F, WIFI_PHY_RATE_11M_S = 0x07, WIFI_PHY_RATE_6M = 0x0B };
enum { WIFI_COUNTRY_POLICY_MANUAL = 1, WIFI_PS_NONE = 0 };
enum { WIFI_PROMIS_FILTER_MASK_MGMT = 1, WIFI_PROMIS_FILTER_MASK_DATA = 2 };
enum { RX_BB_FORMAT_11B, RX_BB_FORMAT_11G, RX_BB_FORMAT_HT };
#define ESP_WIFI_MAX_CONN_NUM 15
struct wifi_bandwidths_t { wifi_bandwidth_t ghz_2g, ghz_5g; };
struct wifi_country_t { char cc[3]; uint8_t schan, nchan; int8_t max_tx_power; int policy; };
struct wifi_promiscuous_filter_t { uint32_t filter_mask; };
struct wifi_pkt_rx_ctrl_t {
    int rssi, channel;
    uint32_t timestamp;
    unsigned rx_state, sig_len, sig_mode, rate, cwb, secondary_channel;
    unsigned second, cur_bb_format, rx_channel_estimate_info_vld, rx_channel_estimate_len;
};
struct wifi_promiscuous_pkt_t { wifi_pkt_rx_ctrl_t rx_ctrl; uint8_t payload[1]; };
typedef int wifi_promiscuous_pkt_type_t;
struct wifi_csi_info_t {
    wifi_pkt_rx_ctrl_t rx_ctrl;
    uint8_t mac[6], dmac[6];
    bool first_word_invalid;
    int8_t *buf;
    uint16_t len;
    uint8_t *hdr, *payload;
    uint16_t payload_len, rx_seq;
};
struct wifi_csi_config_t {
    bool lltf_en, htltf_en, stbc_htltf2_en, ltf_merge_en, channel_filter_en, manu_scale, dump_ack_en;
    int shift, enable, acquire_csi_legacy, acquire_csi_force_lltf, acquire_csi_ht20, acquire_csi_ht40;
    int acquire_csi_vht, acquire_csi_su, acquire_csi_mu, acquire_csi_dcm, acquire_csi_beamformed;
    int acquire_csi_he_stbc_mode, val_scale_cfg, lltf_bit_mode;
};
typedef void (*wifi_csi_cb_t)(void *, wifi_csi_info_t *);
struct wifi_ap_config_t { uint8_t channel; uint8_t csa_count; };
struct wifi_config_t { wifi_ap_config_t ap; };
struct wifi_scan_config_t { bool show_hidden; wifi_scan_type_t scan_type; int home_chan_dwell_time; bool coex_background_scan; };
struct wifi_ap_record_t { uint8_t bssid[6]; uint8_t primary; int8_t rssi; };
struct wifi_sta_info_t { uint8_t mac[6]; };
struct wifi_sta_list_t { wifi_sta_info_t sta[ESP_WIFI_MAX_CONN_NUM]; int num; };
struct esp_80211_tx_info_t { uint8_t *des_addr, *src_addr; uint8_t *data; int data_len; };
typedef void (*esp_wifi_80211_tx_done_cb_t)(const esp_80211_tx_info_t *);
esp_err_t esp_wifi_register_80211_tx_cb(esp_wifi_80211_tx_done_cb_t cb);
esp_err_t esp_wifi_set_country(const wifi_country_t *);
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *);
esp_err_t esp_wifi_set_promiscuous_rx_cb(void (*)(void *, wifi_promiscuous_pkt_type_t));
esp_err_t esp_wifi_set_promiscuous(bool);
esp_err_t esp_wifi_set_ps(int);
esp_err_t esp_wifi_set_bandwidth(wifi_interface_t, wifi_bandwidth_t);
esp_err_t esp_wifi_get_bandwidth(wifi_interface_t, wifi_bandwidth_t *);
esp_err_t esp_wifi_set_bandwidths(wifi_interface_t, wifi_bandwidths_t *);
esp_err_t esp_wifi_get_bandwidths(wifi_interface_t, wifi_bandwidths_t *);
esp_err_t esp_wifi_set_channel(uint8_t, wifi_second_chan_t);
esp_err_t esp_wifi_get_channel(uint8_t *, wifi_second_chan_t *);
esp_err_t esp_wifi_get_config(wifi_interface_t, wifi_config_t *);
esp_err_t esp_wifi_set_config(wifi_interface_t, wifi_config_t *);
esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t, void *);
esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t *);
esp_err_t esp_wifi_set_csi(bool);
esp_err_t esp_wifi_get_mac(wifi_interface_t, uint8_t *);
esp_err_t esp_wifi_get_mode(wifi_mode_t *);
esp_err_t esp_wifi_config_80211_tx_rate(wifi_interface_t, int);
esp_err_t esp_wifi_80211_tx(wifi_interface_t, const void *, int, bool);
esp_err_t esp_wifi_ap_get_sta_list(wifi_sta_list_t *);
esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *, bool);
esp_err_t esp_wifi_scan_get_ap_num(uint16_t *);
esp_err_t esp_wifi_scan_get_ap_records(uint16_t *, wifi_ap_record_t *);
esp_err_t esp_wifi_clear_ap_list();
