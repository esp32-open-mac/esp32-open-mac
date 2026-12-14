/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __ESP_WIFI_H__
#define __ESP_WIFI_H__

#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_wifi_types.h"
#include "esp_wifi_crypto_types.h"
#include "esp_wifi_default.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ESP_ERR_WIFI_NOT_INIT          (ESP_ERR_WIFI_BASE + 1)
#define ESP_ERR_WIFI_NOT_STARTED       (ESP_ERR_WIFI_BASE + 2)
#define ESP_ERR_WIFI_NOT_STOPPED       (ESP_ERR_WIFI_BASE + 3)
#define ESP_ERR_WIFI_IF                (ESP_ERR_WIFI_BASE + 4)
#define ESP_ERR_WIFI_MODE              (ESP_ERR_WIFI_BASE + 5)
#define ESP_ERR_WIFI_STATE             (ESP_ERR_WIFI_BASE + 6)
#define ESP_ERR_WIFI_CONN              (ESP_ERR_WIFI_BASE + 7)
#define ESP_ERR_WIFI_NVS               (ESP_ERR_WIFI_BASE + 8)
#define ESP_ERR_WIFI_MAC               (ESP_ERR_WIFI_BASE + 9)
#define ESP_ERR_WIFI_SSID              (ESP_ERR_WIFI_BASE + 10)
#define ESP_ERR_WIFI_PASSWORD          (ESP_ERR_WIFI_BASE + 11)
#define ESP_ERR_WIFI_TIMEOUT           (ESP_ERR_WIFI_BASE + 12)
#define ESP_ERR_WIFI_WAKE_FAIL         (ESP_ERR_WIFI_BASE + 13)
#define ESP_ERR_WIFI_WOULD_BLOCK       (ESP_ERR_WIFI_BASE + 14)
#define ESP_ERR_WIFI_NOT_CONNECT       (ESP_ERR_WIFI_BASE + 15)

#define ESP_ERR_WIFI_POST              (ESP_ERR_WIFI_BASE + 18)
#define ESP_ERR_WIFI_INIT_STATE        (ESP_ERR_WIFI_BASE + 19)
#define ESP_ERR_WIFI_STOP_STATE        (ESP_ERR_WIFI_BASE + 20)
#define ESP_ERR_WIFI_NOT_ASSOC         (ESP_ERR_WIFI_BASE + 21)
#define ESP_ERR_WIFI_TX_DISALLOW       (ESP_ERR_WIFI_BASE + 22)

typedef struct wifi_osi_funcs_t {
    int reserved;
} wifi_osi_funcs_t;

typedef struct {
    wifi_osi_funcs_t   *osi_funcs;
    wpa_crypto_funcs_t  wpa_crypto_funcs;
    int                 static_rx_buf_num;
    int                 dynamic_rx_buf_num;
    int                 tx_buf_type;
    int                 static_tx_buf_num;
    int                 dynamic_tx_buf_num;
    int                 rx_mgmt_buf_type;
    int                 rx_mgmt_buf_num;
    int                 cache_tx_buf_num;
    int                 csi_enable;
    int                 ampdu_rx_enable;
    int                 ampdu_tx_enable;
    int                 amsdu_tx_enable;
    int                 nvs_enable;
    int                 nano_enable;
    int                 rx_ba_win;
    int                 wifi_task_core_id;
    int                 beacon_max_len;
    int                 mgmt_sbuf_num;
    uint64_t            feature_caps;
    bool                sta_disconnected_pm;
    int                 espnow_max_encrypt_num;
    int                 tx_hetb_queue_num;
    bool                dump_hesigb_enable;
    int                 magic;
} wifi_init_config_t;

#ifdef CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM
#define WIFI_STATIC_RX_BUFFER_NUM CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM
#else
#define WIFI_STATIC_RX_BUFFER_NUM 10
#endif

#ifdef CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM
#define WIFI_DYNAMIC_RX_BUFFER_NUM CONFIG_ESP_WIFI_DYNAMIC_RX_BUFFER_NUM
#else
#define WIFI_DYNAMIC_RX_BUFFER_NUM 32
#endif

#ifdef CONFIG_ESP_WIFI_TX_BUFFER_TYPE
#define WIFI_TX_BUFFER_TYPE CONFIG_ESP_WIFI_TX_BUFFER_TYPE
#else
#define WIFI_TX_BUFFER_TYPE 1
#endif

#ifdef CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM
#define WIFI_STATIC_TX_BUFFER_NUM CONFIG_ESP_WIFI_STATIC_TX_BUFFER_NUM
#else
#define WIFI_STATIC_TX_BUFFER_NUM 0
#endif

#ifdef CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM
#define WIFI_CACHE_TX_BUFFER_NUM CONFIG_ESP_WIFI_CACHE_TX_BUFFER_NUM
#else
#define WIFI_CACHE_TX_BUFFER_NUM 0
#endif

#ifdef CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM
#define WIFI_DYNAMIC_TX_BUFFER_NUM CONFIG_ESP_WIFI_DYNAMIC_TX_BUFFER_NUM
#else
#define WIFI_DYNAMIC_TX_BUFFER_NUM 32
#endif

#ifdef CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUF
#define WIFI_DYNAMIC_RX_MGMT_BUF CONFIG_ESP_WIFI_DYNAMIC_RX_MGMT_BUF
#else
#define WIFI_DYNAMIC_RX_MGMT_BUF 0
#endif

#ifdef CONFIG_ESP_WIFI_RX_MGMT_BUF_NUM_DEF
#define WIFI_RX_MGMT_BUF_NUM_DEF CONFIG_ESP_WIFI_RX_MGMT_BUF_NUM_DEF
#else
#define WIFI_RX_MGMT_BUF_NUM_DEF 5
#endif

#if CONFIG_ESP_WIFI_CSI_ENABLED
#define WIFI_CSI_ENABLED 1
#else
#define WIFI_CSI_ENABLED 0
#endif

#if CONFIG_ESP_WIFI_AMPDU_RX_ENABLED
#define WIFI_AMPDU_RX_ENABLED 1
#else
#define WIFI_AMPDU_RX_ENABLED 0
#endif

#if CONFIG_ESP_WIFI_AMPDU_TX_ENABLED
#define WIFI_AMPDU_TX_ENABLED 1
#else
#define WIFI_AMPDU_TX_ENABLED 0
#endif

#if CONFIG_ESP_WIFI_AMSDU_TX_ENABLED
#define WIFI_AMSDU_TX_ENABLED 1
#else
#define WIFI_AMSDU_TX_ENABLED 0
#endif

#if CONFIG_ESP_WIFI_NVS_ENABLED
#define WIFI_NVS_ENABLED 1
#else
#define WIFI_NVS_ENABLED 0
#endif

#if CONFIG_NEWLIB_NANO_FORMAT
#define WIFI_NANO_FORMAT_ENABLED 1
#else
#define WIFI_NANO_FORMAT_ENABLED 0
#endif

#ifdef CONFIG_ESP_WIFI_RX_BA_WIN
#define WIFI_DEFAULT_RX_BA_WIN CONFIG_ESP_WIFI_RX_BA_WIN
#else
#define WIFI_DEFAULT_RX_BA_WIN 6
#endif

#if CONFIG_ESP_WIFI_TASK_PINNED_TO_CORE_1
#define WIFI_TASK_CORE_ID 1
#else
#define WIFI_TASK_CORE_ID 0
#endif

#ifdef CONFIG_ESP_WIFI_SOFTAP_BEACON_MAX_LEN
#define WIFI_SOFTAP_BEACON_MAX_LEN CONFIG_ESP_WIFI_SOFTAP_BEACON_MAX_LEN
#else
#define WIFI_SOFTAP_BEACON_MAX_LEN 752
#endif

#ifdef CONFIG_ESP_WIFI_MGMT_SBUF_NUM
#define WIFI_MGMT_SBUF_NUM CONFIG_ESP_WIFI_MGMT_SBUF_NUM
#else
#define WIFI_MGMT_SBUF_NUM 32
#endif

#if CONFIG_ESP_WIFI_STA_DISCONNECTED_PM_ENABLE
#define WIFI_STA_DISCONNECTED_PM_ENABLED true
#else
#define WIFI_STA_DISCONNECTED_PM_ENABLED false
#endif

#ifdef CONFIG_ESP_WIFI_ESPNOW_MAX_ENCRYPT_NUM
#define WIFI_ESPNOW_MAX_ENCRYPT_NUM CONFIG_ESP_WIFI_ESPNOW_MAX_ENCRYPT_NUM
#else
#define WIFI_ESPNOW_MAX_ENCRYPT_NUM 7
#endif

#if CONFIG_ESP_WIFI_ENABLE_WPA3_SAE
#define WIFI_ENABLE_WPA3_SAE (1 << 0)
#else
#define WIFI_ENABLE_WPA3_SAE 0
#endif

#define CONFIG_FEATURE_WPA3_SAE_BIT (1 << 0)
#define WIFI_FEATURE_CAPS           (WIFI_ENABLE_WPA3_SAE)

extern const wpa_crypto_funcs_t g_wifi_default_wpa_crypto_funcs;
extern wifi_osi_funcs_t g_wifi_osi_funcs;

#define WIFI_INIT_CONFIG_MAGIC 0x1F2F3F4F

#define WIFI_INIT_CONFIG_DEFAULT() { \
    .osi_funcs = &g_wifi_osi_funcs, \
    .wpa_crypto_funcs = g_wifi_default_wpa_crypto_funcs, \
    .static_rx_buf_num = WIFI_STATIC_RX_BUFFER_NUM, \
    .dynamic_rx_buf_num = WIFI_DYNAMIC_RX_BUFFER_NUM, \
    .tx_buf_type = WIFI_TX_BUFFER_TYPE, \
    .static_tx_buf_num = WIFI_STATIC_TX_BUFFER_NUM, \
    .dynamic_tx_buf_num = WIFI_DYNAMIC_TX_BUFFER_NUM, \
    .rx_mgmt_buf_type = WIFI_DYNAMIC_RX_MGMT_BUF, \
    .rx_mgmt_buf_num = WIFI_RX_MGMT_BUF_NUM_DEF, \
    .cache_tx_buf_num = WIFI_CACHE_TX_BUFFER_NUM, \
    .csi_enable = WIFI_CSI_ENABLED, \
    .ampdu_rx_enable = WIFI_AMPDU_RX_ENABLED, \
    .ampdu_tx_enable = WIFI_AMPDU_TX_ENABLED, \
    .amsdu_tx_enable = WIFI_AMSDU_TX_ENABLED, \
    .nvs_enable = WIFI_NVS_ENABLED, \
    .nano_enable = WIFI_NANO_FORMAT_ENABLED, \
    .rx_ba_win = WIFI_DEFAULT_RX_BA_WIN, \
    .wifi_task_core_id = WIFI_TASK_CORE_ID, \
    .beacon_max_len = WIFI_SOFTAP_BEACON_MAX_LEN, \
    .mgmt_sbuf_num = WIFI_MGMT_SBUF_NUM, \
    .feature_caps = WIFI_FEATURE_CAPS, \
    .sta_disconnected_pm = WIFI_STA_DISCONNECTED_PM_ENABLED, \
    .espnow_max_encrypt_num = WIFI_ESPNOW_MAX_ENCRYPT_NUM, \
    .tx_hetb_queue_num = 1, \
    .dump_hesigb_enable = false, \
    .magic = WIFI_INIT_CONFIG_MAGIC \
}

esp_err_t esp_wifi_init(const wifi_init_config_t *config);
esp_err_t esp_wifi_deinit(void);
esp_err_t esp_wifi_set_storage(wifi_storage_t storage);
esp_err_t esp_wifi_restore(void);

esp_err_t esp_wifi_set_mode(wifi_mode_t mode);
esp_err_t esp_wifi_get_mode(wifi_mode_t *mode);
esp_err_t esp_wifi_set_config(wifi_interface_t interface, wifi_config_t *conf);
esp_err_t esp_wifi_get_config(wifi_interface_t interface, wifi_config_t *conf);

esp_err_t esp_wifi_start(void);
esp_err_t esp_wifi_stop(void);
esp_err_t esp_wifi_connect(void);
esp_err_t esp_wifi_disconnect(void);
esp_err_t esp_wifi_clear_fast_connect(void);
esp_err_t esp_wifi_deauth_sta(uint16_t aid);

esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *config, bool block);
esp_err_t esp_wifi_scan_stop(void);
esp_err_t esp_wifi_scan_get_ap_num(uint16_t *number);
esp_err_t esp_wifi_scan_get_ap_records(uint16_t *number, wifi_ap_record_t *ap_records);
esp_err_t esp_wifi_scan_get_ap_record(wifi_ap_record_t *ap_record);
esp_err_t esp_wifi_clear_ap_list(void);
esp_err_t esp_wifi_set_scan_parameters(const wifi_scan_default_params_t *config);
esp_err_t esp_wifi_get_scan_parameters(wifi_scan_default_params_t *config);

esp_err_t esp_wifi_sta_get_ap_info(wifi_ap_record_t *ap_info);
esp_err_t esp_wifi_sta_get_rssi(int *rssi);
esp_err_t esp_wifi_sta_get_aid(uint16_t *aid);
esp_err_t esp_wifi_sta_get_negotiated_phymode(wifi_phy_mode_t *phymode);

esp_err_t esp_wifi_ap_get_sta_list(wifi_sta_list_t *sta);
esp_err_t esp_wifi_ap_get_sta_aid(const uint8_t mac[6], uint16_t *aid);

esp_err_t esp_wifi_set_ps(wifi_ps_type_t type);
esp_err_t esp_wifi_get_ps(wifi_ps_type_t *type);

esp_err_t esp_wifi_set_protocol(wifi_interface_t ifx, uint8_t protocol_bitmap);
esp_err_t esp_wifi_get_protocol(wifi_interface_t ifx, uint8_t *protocol_bitmap);
esp_err_t esp_wifi_set_protocols(wifi_interface_t ifx, wifi_protocols_t *protocols);
esp_err_t esp_wifi_get_protocols(wifi_interface_t ifx, wifi_protocols_t *protocols);

esp_err_t esp_wifi_set_bandwidth(wifi_interface_t ifx, wifi_bandwidth_t bw);
esp_err_t esp_wifi_get_bandwidth(wifi_interface_t ifx, wifi_bandwidth_t *bw);
esp_err_t esp_wifi_set_bandwidths(wifi_interface_t ifx, wifi_bandwidths_t *bw);
esp_err_t esp_wifi_get_bandwidths(wifi_interface_t ifx, wifi_bandwidths_t *bw);

esp_err_t esp_wifi_set_channel(uint8_t primary, wifi_second_chan_t second);
esp_err_t esp_wifi_get_channel(uint8_t *primary, wifi_second_chan_t *second);

esp_err_t esp_wifi_set_country(const wifi_country_t *country);
esp_err_t esp_wifi_get_country(wifi_country_t *country);
esp_err_t esp_wifi_set_country_code(const char *country, bool ieee80211d_enabled);
esp_err_t esp_wifi_get_country_code(char *country);

esp_err_t esp_wifi_set_mac(wifi_interface_t ifx, const uint8_t mac[6]);
esp_err_t esp_wifi_get_mac(wifi_interface_t ifx, uint8_t mac[6]);

esp_err_t esp_wifi_set_max_tx_power(int8_t power);
esp_err_t esp_wifi_get_max_tx_power(int8_t *power);

esp_err_t esp_wifi_set_event_mask(uint32_t mask);
esp_err_t esp_wifi_get_event_mask(uint32_t *mask);

esp_err_t esp_wifi_set_inactive_time(wifi_interface_t ifx, uint16_t sec);
esp_err_t esp_wifi_get_inactive_time(wifi_interface_t ifx, uint16_t *sec);
int64_t esp_wifi_get_tsf_time(wifi_interface_t interface);

esp_err_t esp_wifi_set_band(wifi_band_t band);
esp_err_t esp_wifi_get_band(wifi_band_t *band);
esp_err_t esp_wifi_set_band_mode(wifi_band_mode_t band_mode);
esp_err_t esp_wifi_get_band_mode(wifi_band_mode_t *band_mode);

esp_err_t esp_wifi_set_rssi_threshold(int32_t rssi);
esp_err_t esp_wifi_config_11b_rate(wifi_interface_t ifx, bool disable);
esp_err_t esp_wifi_disable_pmf_config(wifi_interface_t ifx);

typedef void (*wifi_promiscuous_cb_t)(void *buf, wifi_promiscuous_pkt_type_t type);
esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb);
esp_err_t esp_wifi_set_promiscuous(bool en);
esp_err_t esp_wifi_get_promiscuous(bool *en);
esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *filter);
esp_err_t esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t *filter);
esp_err_t esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t *filter);
esp_err_t esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t *filter);

typedef void (*esp_vendor_ie_cb_t)(void *ctx, wifi_vendor_ie_type_t type, const uint8_t sa[6],
                                   const vendor_ie_data_t *vnd_ie, int rssi);
esp_err_t esp_wifi_set_vendor_ie(bool enable, wifi_vendor_ie_type_t type, wifi_vendor_ie_id_t idx, const void *vnd_ie);
esp_err_t esp_wifi_set_vendor_ie_cb(esp_vendor_ie_cb_t cb, void *ctx);

esp_err_t esp_wifi_80211_tx(wifi_interface_t ifx, const void *buffer, int len, bool en_sys_seq);

typedef void (*wifi_csi_cb_t)(void *ctx, wifi_csi_info_t *data);
esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t *config);
esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void *ctx);
esp_err_t esp_wifi_set_csi(bool en);

/* OpenMAC helper to switch into 802.11s Mesh mode and configure runtime parameters. */
esp_err_t openmac_wifi_set_mesh_mode(const char *mesh_id, const char *passphrase, bool is_root);

#ifdef __cplusplus
}
#endif

#endif /* __ESP_WIFI_H__ */
