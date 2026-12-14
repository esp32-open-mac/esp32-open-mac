/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_private/wifi.h"
#include "esp_timer.h"
#include "esp_wifi.h"

#include "80211_mac_interface.h"

static const char *TAG = "wifi_api";

#define OPENMAC_MAX_SCAN_RECORDS 16
#define OPENMAC_MAX_AP_CLIENTS   8

typedef struct {
    uint8_t  bssid[6];
    uint8_t  ssid[33];
    uint8_t  channel;
    uint8_t  second_chan;
    int8_t   rssi;
    uint32_t authmode;
    uint8_t  ht_capable;
    uint8_t  ht40_capable;
} rs_wifi_scan_record_t;

extern uint16_t rs_mac_get_scan_ap_num(void);
extern uint16_t rs_mac_get_scan_records(rs_wifi_scan_record_t *out_records, uint16_t max_count);
extern bool rs_mac_sta_get_ap_info(rs_wifi_scan_record_t *out_record);
extern bool rs_mac_sta_get_rssi(int8_t *out_rssi);
extern bool rs_mac_get_channel(uint8_t *out_primary, rs_chan_bw_t *out_bw);
extern uint8_t rs_mac_ap_get_sta_count(void);
extern bool rs_mac_ap_get_sta_mac(uint8_t idx, uint8_t out_mac[6], int8_t *out_rssi);

__attribute__((weak)) void openmac_ensure_hw_started(void) {
    /* Overridden by main/main.c when the standalone application task runs. */
}

__attribute__((weak)) esp_err_t openmac_csi_set_config(const wifi_csi_config_t *config) {
    (void)config;
    return ESP_ERR_NOT_SUPPORTED;
}

__attribute__((weak)) esp_err_t openmac_csi_register_cb(wifi_csi_cb_t cb, void *ctx) {
    (void)cb;
    (void)ctx;
    return ESP_ERR_NOT_SUPPORTED;
}

__attribute__((weak)) esp_err_t openmac_csi_set_enable(bool enable) {
    (void)enable;
    return ESP_ERR_NOT_SUPPORTED;
}

typedef struct {
    bool    in_use;
    uint8_t mac[6];
    uint8_t aid;
} ap_aid_entry_t;

typedef struct {
    bool                       defaults_loaded;
    bool                       initialized;
    bool                       started;
    bool                       promiscuous;
    wifi_mode_t                mode;
    wifi_storage_t             storage;
    wifi_ps_type_t             ps_type;
    wifi_country_t             country;
    wifi_bandwidth_t           sta_bw;
    wifi_bandwidth_t           ap_bw;
    uint8_t                    sta_protocol;
    uint8_t                    ap_protocol;
    uint32_t                   event_mask;
    int8_t                     max_tx_power;
    uint16_t                   sta_inactive_sec;
    uint16_t                   ap_inactive_sec;
    wifi_band_t                band;
    wifi_band_mode_t           band_mode;
    wifi_scan_default_params_t scan_params;
    wifi_promiscuous_filter_t  promis_filter;
    wifi_promiscuous_filter_t  promis_ctrl_filter;
    wifi_scan_method_t         sta_scan_method;
    wifi_auth_mode_t           sta_threshold_auth;
    int8_t                     sta_threshold_rssi;
    wifi_auth_mode_t           ap_authmode;
    uint8_t                    ap_dtim_period;
    rs_openmac_cfg_t           runtime_cfg;
    uint16_t                   sta_aid;
    uint16_t                   scan_cursor;
    bool                       scan_cleared;
    ap_aid_entry_t             ap_aids[OPENMAC_MAX_AP_CLIENTS];
    wifi_rxcb_t                rxcbs[WIFI_IF_MAX];
    wifi_netstack_buf_ref_cb_t buf_ref_cb;
    wifi_netstack_buf_free_cb_t buf_free_cb;
    bool                       macs_loaded;
} openmac_wifi_state_t;

static openmac_wifi_state_t s_wifi = {
    .defaults_loaded   = false,
    .initialized       = false,
    .started           = false,
    .promiscuous       = false,
    .mode              = WIFI_MODE_NULL,
    .storage           = WIFI_STORAGE_RAM,
    .ps_type           = WIFI_PS_MIN_MODEM,
    .country           = {.cc = "01", .schan = 1, .nchan = 11, .max_tx_power = 20, .policy = WIFI_COUNTRY_POLICY_AUTO},
    .sta_bw            = WIFI_BW_HT20,
    .ap_bw             = WIFI_BW_HT20,
    .sta_protocol      = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N,
    .ap_protocol       = WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G | WIFI_PROTOCOL_11N,
    .event_mask        = WIFI_EVENT_MASK_AP_PROBEREQRECVED,
    .max_tx_power      = 80,
    .sta_inactive_sec  = 6,
    .ap_inactive_sec   = 300,
    .band              = WIFI_BAND_2G,
    .band_mode         = WIFI_BAND_MODE_2G_ONLY,
    .scan_params       = WIFI_SCAN_PARAMS_DEFAULT_CONFIG(),
    .promis_filter     = {.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL},
    .promis_ctrl_filter = {.filter_mask = 0},
};

static portMUX_TYPE    s_wifi_mux = portMUX_INITIALIZER_UNLOCKED;
static SemaphoreHandle_t s_scan_done_sem = NULL;
static StaticSemaphore_t s_scan_done_sem_buf;

static void ensure_sem_created(void) {
    if (s_scan_done_sem == NULL) {
        SemaphoreHandle_t sem = xSemaphoreCreateBinaryStatic(&s_scan_done_sem_buf);
        portENTER_CRITICAL(&s_wifi_mux);
        if (s_scan_done_sem == NULL) {
            s_scan_done_sem = sem;
        }
        portEXIT_CRITICAL(&s_wifi_mux);
    }
}

static void ensure_macs_loaded(void) {
    if (s_wifi.macs_loaded) {
        return;
    }
    bool all_zero_1 = true;
    bool all_zero_2 = true;
    for (int i = 0; i < 6; i++) {
        if (iface_1_mac_addr[i] != 0) {
            all_zero_1 = false;
        }
        if (iface_2_mac_addr[i] != 0) {
            all_zero_2 = false;
        }
    }
    if (all_zero_1) {
        esp_read_mac(iface_1_mac_addr, ESP_MAC_WIFI_STA);
    }
    if (all_zero_2) {
        esp_read_mac(iface_2_mac_addr, ESP_MAC_WIFI_SOFTAP);
    }
    s_wifi.macs_loaded = true;
}

static void copy_cfg_str(uint8_t *dst, uint8_t *dst_len, size_t max_len, const char *src) {
    if (src == NULL || src[0] == '\0') {
        memset(dst, 0, max_len);
        *dst_len = 0;
        return;
    }
    size_t len = strlen(src);
    if (len > max_len) {
        len = max_len;
    }
    memset(dst, 0, max_len);
    memcpy(dst, src, len);
    *dst_len = (uint8_t)len;
}

static rs_chan_bw_t bw_to_rs(wifi_bandwidth_t bw, uint8_t ch) {
    if (bw == WIFI_BW_HT40) {
        return (ch <= 9U) ? RS_BW_40_ABOVE : RS_BW_40_BELOW;
    }
    return RS_BW_20;
}

static void sync_idf_configs_from_runtime_locked(void) {
    s_wifi.sta_threshold_rssi = -127;
    switch (s_wifi.runtime_cfg.sta_auth_mode) {
        case RS_AUTH_WPA2_PSK:
            s_wifi.sta_threshold_auth = WIFI_AUTH_WPA2_PSK;
            break;
        case RS_AUTH_WPA3_SAE:
            s_wifi.sta_threshold_auth = WIFI_AUTH_WPA3_PSK;
            break;
        case RS_AUTH_WPA2_WPA3_PSK:
            s_wifi.sta_threshold_auth = WIFI_AUTH_WPA2_WPA3_PSK;
            break;
        case RS_AUTH_OPEN:
        default:
            s_wifi.sta_threshold_auth = WIFI_AUTH_OPEN;
            break;
    }
    switch (s_wifi.runtime_cfg.ap_auth_mode) {
        case RS_AUTH_WPA2_PSK:
            s_wifi.ap_authmode = WIFI_AUTH_WPA2_PSK;
            break;
        case RS_AUTH_WPA3_SAE:
            s_wifi.ap_authmode = WIFI_AUTH_WPA3_PSK;
            break;
        case RS_AUTH_WPA2_WPA3_PSK:
            s_wifi.ap_authmode = WIFI_AUTH_WPA2_WPA3_PSK;
            break;
        case RS_AUTH_OPEN:
        default:
            s_wifi.ap_authmode = WIFI_AUTH_OPEN;
            break;
    }
    if (s_wifi.ap_dtim_period == 0) {
        s_wifi.ap_dtim_period = 1;
    }
}

static void load_kconfig_defaults_locked(void) {
    if (s_wifi.defaults_loaded) {
        return;
    }

    rs_openmac_cfg_t *c = &s_wifi.runtime_cfg;
    memset(c, 0, sizeof(*c));

#if CONFIG_OPENMAC_MODE_APSTA
    c->mode = RS_MODE_APSTA;
    s_wifi.mode = WIFI_MODE_APSTA;
#elif CONFIG_OPENMAC_MODE_AP
    c->mode = RS_MODE_AP;
    s_wifi.mode = WIFI_MODE_AP;
#elif CONFIG_OPENMAC_MODE_STA
    c->mode = RS_MODE_STA;
    s_wifi.mode = WIFI_MODE_STA;
#else
    c->mode = RS_MODE_MESH;
    s_wifi.mode = WIFI_MODE_STA;
#endif

#ifdef CONFIG_OPENMAC_MESH_CHANNEL
    c->channel = (uint8_t)CONFIG_OPENMAC_MESH_CHANNEL;
#else
    c->channel = 1;
#endif
    if (c->channel < 1 || c->channel > 13) {
        c->channel = 1;
    }

#if CONFIG_OPENMAC_HT_ENABLE
    c->ht_enabled = true;
#else
    c->ht_enabled = false;
#endif

#if CONFIG_OPENMAC_HT40_ENABLE
    c->bandwidth = (c->channel <= 9U) ? RS_BW_40_ABOVE : RS_BW_40_BELOW;
    s_wifi.sta_bw = WIFI_BW_HT40;
    s_wifi.ap_bw = WIFI_BW_HT40;
#else
    c->bandwidth = RS_BW_20;
    s_wifi.sta_bw = WIFI_BW_HT20;
    s_wifi.ap_bw = WIFI_BW_HT20;
#endif

#if defined(CONFIG_OPENMAC_AMPDU_ENABLE) && !CONFIG_OPENMAC_AMPDU_ENABLE
    c->ampdu_enabled = false;
#else
    c->ampdu_enabled = true;
#endif

#if defined(CONFIG_OPENMAC_HW_CRYPTO_ENABLE) && !CONFIG_OPENMAC_HW_CRYPTO_ENABLE
    c->hw_crypto_enabled = false;
#else
    c->hw_crypto_enabled = true;
#endif

#ifdef CONFIG_OPENMAC_STA_SSID
    copy_cfg_str(c->sta_ssid, &c->sta_ssid_len, sizeof(c->sta_ssid), CONFIG_OPENMAC_STA_SSID);
#endif
#ifdef CONFIG_OPENMAC_STA_PASSPHRASE
    copy_cfg_str(c->sta_passphrase, &c->sta_passphrase_len, sizeof(c->sta_passphrase), CONFIG_OPENMAC_STA_PASSPHRASE);
#endif
    if (c->sta_passphrase_len == 0) {
        c->sta_auth_mode = RS_AUTH_OPEN;
    } else {
#if CONFIG_OPENMAC_STA_AUTH_WPA3
        c->sta_auth_mode = RS_AUTH_WPA3_SAE;
#elif CONFIG_OPENMAC_STA_AUTH_WPA2
        c->sta_auth_mode = RS_AUTH_WPA2_PSK;
#elif CONFIG_OPENMAC_STA_AUTH_OPEN
        c->sta_auth_mode = RS_AUTH_OPEN;
#else
        c->sta_auth_mode = RS_AUTH_WPA2_WPA3_PSK;
#endif
    }
    c->sta_pmf_capable = true;
    c->sta_pmf_required = false;
#if CONFIG_OPENMAC_STA_AUTO_CONNECT
    c->sta_auto_connect = (c->sta_ssid_len > 0);
#else
    c->sta_auto_connect = false;
#endif

#ifdef CONFIG_OPENMAC_AP_SSID
    copy_cfg_str(c->ap_ssid, &c->ap_ssid_len, sizeof(c->ap_ssid), CONFIG_OPENMAC_AP_SSID);
#else
    copy_cfg_str(c->ap_ssid, &c->ap_ssid_len, sizeof(c->ap_ssid), "esp32-open-mac");
#endif
#ifdef CONFIG_OPENMAC_AP_PASSPHRASE
    copy_cfg_str(c->ap_passphrase, &c->ap_passphrase_len, sizeof(c->ap_passphrase), CONFIG_OPENMAC_AP_PASSPHRASE);
#endif
    if (c->ap_passphrase_len < 8) {
        c->ap_auth_mode = RS_AUTH_OPEN;
    } else {
#if CONFIG_OPENMAC_AP_AUTH_WPA2
        c->ap_auth_mode = RS_AUTH_WPA2_PSK;
#else
        c->ap_auth_mode = RS_AUTH_OPEN;
#endif
    }
    c->ap_beacon_interval_tu = 100;
    c->ap_max_connections = OPENMAC_MAX_AP_CLIENTS;
    c->ap_ssid_hidden = false;

#ifdef CONFIG_OPENMAC_MESH_ID
    copy_cfg_str(c->mesh_id, &c->mesh_id_len, sizeof(c->mesh_id), CONFIG_OPENMAC_MESH_ID);
#else
    copy_cfg_str(c->mesh_id, &c->mesh_id_len, sizeof(c->mesh_id), "openmac-mesh");
#endif
#ifdef CONFIG_OPENMAC_MESH_PASSPHRASE
    copy_cfg_str(c->mesh_passphrase, &c->mesh_passphrase_len, sizeof(c->mesh_passphrase), CONFIG_OPENMAC_MESH_PASSPHRASE);
#endif
#if defined(CONFIG_OPENMAC_MESH_SAE_ENABLE) && !CONFIG_OPENMAC_MESH_SAE_ENABLE
    c->mesh_sae_enable = false;
#else
    c->mesh_sae_enable = true;
#endif
#if defined(CONFIG_OPENMAC_MESH_H2E) && !CONFIG_OPENMAC_MESH_H2E
    c->mesh_h2e_enable = false;
#else
    c->mesh_h2e_enable = true;
#endif
#if defined(CONFIG_OPENMAC_MESH_PMF_ENABLE) && !CONFIG_OPENMAC_MESH_PMF_ENABLE
    c->mesh_pmf_enable = false;
#else
    c->mesh_pmf_enable = true;
#endif
#ifdef CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU
    c->mesh_beacon_interval_tu = (uint16_t)CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU;
#else
    c->mesh_beacon_interval_tu = 100;
#endif
#if CONFIG_OPENMAC_MESH_ROOT_MODE
    c->mesh_is_root = true;
#else
    c->mesh_is_root = false;
#endif

    sync_idf_configs_from_runtime_locked();
    s_wifi.defaults_loaded = true;
}

static void push_update_cfg(void) {
    rs_mac_cmd_t cmd = {
        .cmd = RS_MAC_CMD_UPDATE_CFG,
    };
    c_push_mac_command(&cmd);
}

static void convert_scan_record(const rs_wifi_scan_record_t *src, wifi_ap_record_t *dst) {
    memset(dst, 0, sizeof(*dst));
    memcpy(dst->bssid, src->bssid, 6);
    memcpy(dst->ssid, src->ssid, 33);
    dst->primary = src->channel;
    dst->second = (wifi_second_chan_t)src->second_chan;
    dst->rssi = src->rssi;
    dst->authmode = (wifi_auth_mode_t)src->authmode;
    if (dst->authmode == WIFI_AUTH_OPEN) {
        dst->pairwise_cipher = WIFI_CIPHER_TYPE_NONE;
        dst->group_cipher = WIFI_CIPHER_TYPE_NONE;
    } else {
        dst->pairwise_cipher = WIFI_CIPHER_TYPE_CCMP;
        dst->group_cipher = WIFI_CIPHER_TYPE_CCMP;
    }
    dst->ant = WIFI_ANT_ANT0;
    dst->phy_11b = 1;
    dst->phy_11g = 1;
    dst->phy_11n = src->ht_capable ? 1U : 0U;
    dst->bandwidth = src->ht40_capable ? WIFI_BW_HT40 : WIFI_BW_HT20;
    portENTER_CRITICAL(&s_wifi_mux);
    dst->country = s_wifi.country;
    portEXIT_CRITICAL(&s_wifi_mux);
}

static int cmp_scan_record_rssi_desc(const void *a, const void *b) {
    const rs_wifi_scan_record_t *ra = (const rs_wifi_scan_record_t *)a;
    const rs_wifi_scan_record_t *rb = (const rs_wifi_scan_record_t *)b;
    return (int)rb->rssi - (int)ra->rssi;
}

/* Weak override for 80211_mac_interface.c */
bool openmac_wifi_get_runtime_cfg(rs_openmac_cfg_t *out_cfg) {
    if (out_cfg == NULL) {
        return false;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    load_kconfig_defaults_locked();
    *out_cfg = s_wifi.runtime_cfg;
    portEXIT_CRITICAL(&s_wifi_mux);
    return true;
}

/* Weak override for 80211_mac_interface.c */
void openmac_wifi_post_event(int32_t event_id, const void *data, size_t len) {
    ensure_sem_created();

    portENTER_CRITICAL(&s_wifi_mux);
    if (event_id == WIFI_EVENT_SCAN_DONE) {
        s_wifi.scan_cursor = 0;
        s_wifi.scan_cleared = false;
    } else if (event_id == WIFI_EVENT_STA_CONNECTED && data != NULL && len >= sizeof(wifi_event_sta_connected_t)) {
        const wifi_event_sta_connected_t *ev = (const wifi_event_sta_connected_t *)data;
        s_wifi.sta_aid = ev->aid;
    } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
        s_wifi.sta_aid = 0;
    } else if (event_id == WIFI_EVENT_AP_STACONNECTED && data != NULL && len >= sizeof(wifi_event_ap_staconnected_t)) {
        const wifi_event_ap_staconnected_t *ev = (const wifi_event_ap_staconnected_t *)data;
        for (int i = 0; i < OPENMAC_MAX_AP_CLIENTS; i++) {
            if (!s_wifi.ap_aids[i].in_use || memcmp(s_wifi.ap_aids[i].mac, ev->mac, 6) == 0) {
                s_wifi.ap_aids[i].in_use = true;
                memcpy(s_wifi.ap_aids[i].mac, ev->mac, 6);
                s_wifi.ap_aids[i].aid = ev->aid;
                break;
            }
        }
    } else if (event_id == WIFI_EVENT_AP_STADISCONNECTED && data != NULL && len >= sizeof(wifi_event_ap_stadisconnected_t)) {
        const wifi_event_ap_stadisconnected_t *ev = (const wifi_event_ap_stadisconnected_t *)data;
        for (int i = 0; i < OPENMAC_MAX_AP_CLIENTS; i++) {
            if (s_wifi.ap_aids[i].in_use && memcmp(s_wifi.ap_aids[i].mac, ev->mac, 6) == 0) {
                s_wifi.ap_aids[i].in_use = false;
                break;
            }
        }
    } else if (event_id == WIFI_EVENT_AP_STOP) {
        memset(s_wifi.ap_aids, 0, sizeof(s_wifi.ap_aids));
    }
    uint32_t mask = s_wifi.event_mask;
    portEXIT_CRITICAL(&s_wifi_mux);

    if (event_id == WIFI_EVENT_SCAN_DONE && s_scan_done_sem != NULL) {
        xSemaphoreGive(s_scan_done_sem);
    }

    if (event_id == WIFI_EVENT_AP_PROBEREQRECVED && (mask & WIFI_EVENT_MASK_AP_PROBEREQRECVED) != 0U) {
        return;
    }

    esp_err_t err = esp_event_post(WIFI_EVENT, event_id, data, len, pdMS_TO_TICKS(50));
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGD(TAG, "esp_event_post(WIFI_EVENT, %ld) err=%d", (long)event_id, err);
    }
}

esp_err_t esp_wifi_init(const wifi_init_config_t *config) {
    if (config == NULL || config->magic != WIFI_INIT_CONFIG_MAGIC) {
        return ESP_ERR_INVALID_ARG;
    }
    ensure_sem_created();
    ensure_macs_loaded();

    portENTER_CRITICAL(&s_wifi_mux);
    load_kconfig_defaults_locked();
    s_wifi.initialized = true;
    portEXIT_CRITICAL(&s_wifi_mux);

    openmac_ensure_hw_started();

    esp_err_t err = esp_event_post(WIFI_EVENT, WIFI_EVENT_WIFI_READY, NULL, 0, pdMS_TO_TICKS(50));
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        ESP_LOGD(TAG, "WIFI_EVENT_WIFI_READY post returned %d", err);
    }
    return ESP_OK;
}

esp_err_t esp_wifi_deinit(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    bool was_started = s_wifi.started;
    portEXIT_CRITICAL(&s_wifi_mux);

    if (was_started) {
        esp_wifi_stop();
    }

    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.initialized = false;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_storage(wifi_storage_t storage) {
    if (storage != WIFI_STORAGE_FLASH && storage != WIFI_STORAGE_RAM) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.storage = storage;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_restore(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.defaults_loaded = false;
    load_kconfig_defaults_locked();
    portEXIT_CRITICAL(&s_wifi_mux);
    push_update_cfg();
    return ESP_OK;
}

esp_err_t esp_wifi_set_mode(wifi_mode_t mode) {
    rs_operating_mode_t rs_mode;
    switch (mode) {
        case WIFI_MODE_NULL:
            rs_mode = RS_MODE_STA;
            break;
        case WIFI_MODE_STA:
            rs_mode = RS_MODE_STA;
            break;
        case WIFI_MODE_AP:
            rs_mode = RS_MODE_AP;
            break;
        case WIFI_MODE_APSTA:
            rs_mode = RS_MODE_APSTA;
            break;
        default:
            return ESP_ERR_INVALID_ARG;
    }

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked();
    s_wifi.mode = mode;
    s_wifi.runtime_cfg.mode = rs_mode;
    portEXIT_CRITICAL(&s_wifi_mux);

    if (mode == WIFI_MODE_NULL) {
        esp_wifi_stop();
        return ESP_OK;
    }

    rs_mac_cmd_t cmd = {
        .cmd  = RS_MAC_CMD_SET_MODE,
        .mode = rs_mode,
    };
    c_push_mac_command(&cmd);
    return ESP_OK;
}

esp_err_t esp_wifi_get_mode(wifi_mode_t *mode) {
    if (mode == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *mode = s_wifi.mode;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t openmac_wifi_set_mesh_mode(const char *mesh_id, const char *passphrase, bool is_root) {
    portENTER_CRITICAL(&s_wifi_mux);
    load_kconfig_defaults_locked();
    s_wifi.mode = WIFI_MODE_STA;
    s_wifi.runtime_cfg.mode = RS_MODE_MESH;
    if (mesh_id != NULL) {
        copy_cfg_str(s_wifi.runtime_cfg.mesh_id, &s_wifi.runtime_cfg.mesh_id_len,
                     sizeof(s_wifi.runtime_cfg.mesh_id), mesh_id);
    }
    if (passphrase != NULL) {
        copy_cfg_str(s_wifi.runtime_cfg.mesh_passphrase, &s_wifi.runtime_cfg.mesh_passphrase_len,
                     sizeof(s_wifi.runtime_cfg.mesh_passphrase), passphrase);
        s_wifi.runtime_cfg.mesh_sae_enable = (passphrase[0] != '\0');
    }
    s_wifi.runtime_cfg.mesh_is_root = is_root;
    portEXIT_CRITICAL(&s_wifi_mux);

    push_update_cfg();
    return ESP_OK;
}

esp_err_t esp_wifi_set_config(wifi_interface_t interface, wifi_config_t *conf) {
    if (conf == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (interface != WIFI_IF_STA && interface != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked();

    if (interface == WIFI_IF_STA) {
        size_t slen = strnlen((const char *)conf->sta.ssid, 32);
        size_t plen = strnlen((const char *)conf->sta.password, 64);
        if (plen > 0 && plen < 8 && conf->sta.threshold.authmode >= WIFI_AUTH_WPA2_PSK) {
            portEXIT_CRITICAL(&s_wifi_mux);
            return ESP_ERR_WIFI_PASSWORD;
        }
        s_wifi.sta_scan_method = conf->sta.scan_method;
        s_wifi.sta_threshold_auth = conf->sta.threshold.authmode;
        s_wifi.sta_threshold_rssi = conf->sta.threshold.rssi;
        memset(s_wifi.runtime_cfg.sta_ssid, 0, sizeof(s_wifi.runtime_cfg.sta_ssid));
        memcpy(s_wifi.runtime_cfg.sta_ssid, conf->sta.ssid, slen);
        s_wifi.runtime_cfg.sta_ssid_len = (uint8_t)slen;

        memset(s_wifi.runtime_cfg.sta_passphrase, 0, sizeof(s_wifi.runtime_cfg.sta_passphrase));
        memcpy(s_wifi.runtime_cfg.sta_passphrase, conf->sta.password, plen);
        s_wifi.runtime_cfg.sta_passphrase_len = (uint8_t)plen;

        s_wifi.runtime_cfg.sta_bssid_set = conf->sta.bssid_set;
        memcpy(s_wifi.runtime_cfg.sta_bssid, conf->sta.bssid, 6);

        if (conf->sta.channel >= 1 && conf->sta.channel <= 13) {
            s_wifi.runtime_cfg.channel = conf->sta.channel;
        }

        if (plen == 0) {
            s_wifi.runtime_cfg.sta_auth_mode = RS_AUTH_OPEN;
        } else if (conf->sta.threshold.authmode == WIFI_AUTH_WPA3_PSK) {
            s_wifi.runtime_cfg.sta_auth_mode = RS_AUTH_WPA3_SAE;
        } else if (conf->sta.threshold.authmode == WIFI_AUTH_WPA2_PSK) {
            s_wifi.runtime_cfg.sta_auth_mode = RS_AUTH_WPA2_PSK;
        } else {
            s_wifi.runtime_cfg.sta_auth_mode = RS_AUTH_WPA2_WPA3_PSK;
        }
        s_wifi.runtime_cfg.sta_pmf_capable = true;
        s_wifi.runtime_cfg.sta_pmf_required = conf->sta.pmf_cfg.required;
    } else {
        size_t slen = conf->ap.ssid_len ? conf->ap.ssid_len : strnlen((const char *)conf->ap.ssid, 32);
        if (slen > 32) {
            slen = 32;
        }
        size_t plen = strnlen((const char *)conf->ap.password, 64);
        if (conf->ap.authmode != WIFI_AUTH_OPEN && plen > 0 && plen < 8) {
            portEXIT_CRITICAL(&s_wifi_mux);
            return ESP_ERR_WIFI_PASSWORD;
        }
        s_wifi.ap_authmode = conf->ap.authmode;
        s_wifi.ap_dtim_period = conf->ap.dtim_period ? conf->ap.dtim_period : 1;
        memset(s_wifi.runtime_cfg.ap_ssid, 0, sizeof(s_wifi.runtime_cfg.ap_ssid));
        memcpy(s_wifi.runtime_cfg.ap_ssid, conf->ap.ssid, slen);
        s_wifi.runtime_cfg.ap_ssid_len = (uint8_t)slen;

        memset(s_wifi.runtime_cfg.ap_passphrase, 0, sizeof(s_wifi.runtime_cfg.ap_passphrase));
        memcpy(s_wifi.runtime_cfg.ap_passphrase, conf->ap.password, plen);
        s_wifi.runtime_cfg.ap_passphrase_len = (uint8_t)plen;

        if (conf->ap.channel >= 1 && conf->ap.channel <= 13) {
            s_wifi.runtime_cfg.channel = conf->ap.channel;
        }

        if (conf->ap.authmode == WIFI_AUTH_OPEN || plen == 0) {
            s_wifi.runtime_cfg.ap_auth_mode = RS_AUTH_OPEN;
        } else if (conf->ap.authmode == WIFI_AUTH_WPA3_PSK) {
            s_wifi.runtime_cfg.ap_auth_mode = RS_AUTH_WPA3_SAE;
        } else if (conf->ap.authmode == WIFI_AUTH_WPA2_WPA3_PSK) {
            s_wifi.runtime_cfg.ap_auth_mode = RS_AUTH_WPA2_WPA3_PSK;
        } else {
            s_wifi.runtime_cfg.ap_auth_mode = RS_AUTH_WPA2_PSK;
        }

        s_wifi.runtime_cfg.ap_beacon_interval_tu = conf->ap.beacon_interval ? conf->ap.beacon_interval : 100;
        s_wifi.runtime_cfg.ap_max_connections = conf->ap.max_connection ? conf->ap.max_connection : OPENMAC_MAX_AP_CLIENTS;
        if (s_wifi.runtime_cfg.ap_max_connections > OPENMAC_MAX_AP_CLIENTS) {
            s_wifi.runtime_cfg.ap_max_connections = OPENMAC_MAX_AP_CLIENTS;
        }
        s_wifi.runtime_cfg.ap_ssid_hidden = (conf->ap.ssid_hidden != 0);
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    push_update_cfg();
    return ESP_OK;
}

esp_err_t esp_wifi_get_config(wifi_interface_t interface, wifi_config_t *conf) {
    if (conf == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (interface != WIFI_IF_STA && interface != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked();
    memset(conf, 0, sizeof(*conf));
    if (interface == WIFI_IF_STA) {
        memcpy(conf->sta.ssid, s_wifi.runtime_cfg.sta_ssid, s_wifi.runtime_cfg.sta_ssid_len);
        memcpy(conf->sta.password, s_wifi.runtime_cfg.sta_passphrase, s_wifi.runtime_cfg.sta_passphrase_len);
        conf->sta.scan_method = s_wifi.sta_scan_method;
        conf->sta.bssid_set = s_wifi.runtime_cfg.sta_bssid_set;
        memcpy(conf->sta.bssid, s_wifi.runtime_cfg.sta_bssid, 6);
        conf->sta.channel = s_wifi.runtime_cfg.channel;
        conf->sta.threshold.authmode = s_wifi.sta_threshold_auth;
        conf->sta.threshold.rssi = s_wifi.sta_threshold_rssi;
        conf->sta.pmf_cfg.capable = s_wifi.runtime_cfg.sta_pmf_capable;
        conf->sta.pmf_cfg.required = s_wifi.runtime_cfg.sta_pmf_required;
    } else {
        memcpy(conf->ap.ssid, s_wifi.runtime_cfg.ap_ssid, s_wifi.runtime_cfg.ap_ssid_len);
        conf->ap.ssid_len = s_wifi.runtime_cfg.ap_ssid_len;
        memcpy(conf->ap.password, s_wifi.runtime_cfg.ap_passphrase, s_wifi.runtime_cfg.ap_passphrase_len);
        conf->ap.channel = s_wifi.runtime_cfg.channel;
        conf->ap.authmode = s_wifi.ap_authmode;
        conf->ap.ssid_hidden = s_wifi.runtime_cfg.ap_ssid_hidden ? 1 : 0;
        conf->ap.max_connection = s_wifi.runtime_cfg.ap_max_connections;
        conf->ap.beacon_interval = s_wifi.runtime_cfg.ap_beacon_interval_tu;
        conf->ap.dtim_period = s_wifi.ap_dtim_period;
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_start(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_OK;
    }
    load_kconfig_defaults_locked();
    if (s_wifi.mode == WIFI_MODE_NULL) {
        s_wifi.mode = WIFI_MODE_STA;
        s_wifi.runtime_cfg.mode = RS_MODE_STA;
    }
    s_wifi.started = true;
    portEXIT_CRITICAL(&s_wifi_mux);

    push_update_cfg();
    rs_mac_cmd_t cmd = {
        .cmd = RS_MAC_CMD_START,
    };
    c_push_mac_command(&cmd);
    return ESP_OK;
}

esp_err_t esp_wifi_stop(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started && s_wifi.runtime_cfg.mode != RS_MODE_MESH) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_OK;
    }
    s_wifi.started = false;
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd = RS_MAC_CMD_STOP,
    };
    c_push_mac_command(&cmd);
    return ESP_OK;
}

esp_err_t esp_wifi_connect(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    if (s_wifi.mode != WIFI_MODE_STA && s_wifi.mode != WIFI_MODE_APSTA) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_MODE;
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd = RS_MAC_CMD_STA_CONNECT,
    };
    if (!c_push_mac_command(&cmd)) {
        return ESP_ERR_WIFI_POST;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_disconnect(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd         = RS_MAC_CMD_STA_DISCONNECT,
        .reason_code = WIFI_REASON_AUTH_LEAVE,
    };
    if (!c_push_mac_command(&cmd)) {
        return ESP_ERR_WIFI_POST;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_clear_fast_connect(void) {
    return ESP_OK;
}

esp_err_t esp_wifi_deauth_sta(uint16_t aid) {
    uint8_t target_mac[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    if (s_wifi.mode != WIFI_MODE_AP && s_wifi.mode != WIFI_MODE_APSTA) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_MODE;
    }
    if (aid != 0) {
        bool found = false;
        for (int i = 0; i < OPENMAC_MAX_AP_CLIENTS; i++) {
            if (s_wifi.ap_aids[i].in_use && s_wifi.ap_aids[i].aid == aid) {
                memcpy(target_mac, s_wifi.ap_aids[i].mac, 6);
                found = true;
                break;
            }
        }
        if (!found) {
            portEXIT_CRITICAL(&s_wifi_mux);
            return ESP_ERR_INVALID_ARG;
        }
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd         = RS_MAC_CMD_DEAUTH_STA,
        .reason_code = WIFI_REASON_UNSPECIFIED,
    };
    memcpy(cmd.mac, target_mac, 6);
    if (!c_push_mac_command(&cmd)) {
        return ESP_ERR_WIFI_POST;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_scan_start(const wifi_scan_config_t *config, bool block) {
    ensure_sem_created();

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    if (s_wifi.mode != WIFI_MODE_STA && s_wifi.mode != WIFI_MODE_APSTA) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_MODE;
    }
    s_wifi.scan_cursor = 0;
    s_wifi.scan_cleared = false;
    portEXIT_CRITICAL(&s_wifi_mux);

    if (s_scan_done_sem != NULL) {
        xSemaphoreTake(s_scan_done_sem, 0);
    }

    rs_mac_cmd_t cmd = {
        .cmd         = RS_MAC_CMD_SCAN_START,
        .channel     = (config != NULL) ? config->channel : 0,
        .active_scan = (config != NULL) ? (config->scan_type == WIFI_SCAN_TYPE_ACTIVE) : true,
    };
    if (!c_push_mac_command(&cmd)) {
        return ESP_ERR_WIFI_POST;
    }

    if (block && s_scan_done_sem != NULL) {
        if (xSemaphoreTake(s_scan_done_sem, pdMS_TO_TICKS(5000)) != pdTRUE) {
            return ESP_ERR_WIFI_TIMEOUT;
        }
    }
    return ESP_OK;
}

esp_err_t esp_wifi_scan_stop(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd = RS_MAC_CMD_SCAN_STOP,
    };
    c_push_mac_command(&cmd);
    return ESP_OK;
}

esp_err_t esp_wifi_scan_get_ap_num(uint16_t *number) {
    if (number == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    bool cleared = s_wifi.scan_cleared;
    portEXIT_CRITICAL(&s_wifi_mux);

    *number = cleared ? 0U : rs_mac_get_scan_ap_num();
    return ESP_OK;
}

esp_err_t esp_wifi_scan_get_ap_records(uint16_t *number, wifi_ap_record_t *ap_records) {
    if (number == NULL || ap_records == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    bool cleared = s_wifi.scan_cleared;
    portEXIT_CRITICAL(&s_wifi_mux);

    if (cleared || *number == 0U) {
        *number = 0U;
        return ESP_OK;
    }

    rs_wifi_scan_record_t raw[OPENMAC_MAX_SCAN_RECORDS];
    uint16_t total = rs_mac_get_scan_records(raw, OPENMAC_MAX_SCAN_RECORDS);
    if (total > 1U) {
        qsort(raw, total, sizeof(rs_wifi_scan_record_t), cmp_scan_record_rssi_desc);
    }

    uint16_t copy_n = (*number < total) ? *number : total;
    for (uint16_t i = 0; i < copy_n; i++) {
        convert_scan_record(&raw[i], &ap_records[i]);
    }
    *number = copy_n;

    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.scan_cursor = 0;
    s_wifi.scan_cleared = true;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_scan_get_ap_record(wifi_ap_record_t *ap_record) {
    if (ap_record == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    if (s_wifi.scan_cleared) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_FAIL;
    }
    uint16_t cursor = s_wifi.scan_cursor;
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_wifi_scan_record_t raw[OPENMAC_MAX_SCAN_RECORDS];
    uint16_t total = rs_mac_get_scan_records(raw, OPENMAC_MAX_SCAN_RECORDS);
    if (total > 1U) {
        qsort(raw, total, sizeof(rs_wifi_scan_record_t), cmp_scan_record_rssi_desc);
    }
    if (cursor >= total) {
        return ESP_FAIL;
    }
    convert_scan_record(&raw[cursor], ap_record);

    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.scan_cursor = cursor + 1U;
    if (s_wifi.scan_cursor >= total) {
        s_wifi.scan_cleared = true;
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_clear_ap_list(void) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (!s_wifi.started) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_STARTED;
    }
    s_wifi.scan_cursor = 0;
    s_wifi.scan_cleared = true;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_scan_parameters(const wifi_scan_default_params_t *config) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (config == NULL) {
        wifi_scan_default_params_t def = WIFI_SCAN_PARAMS_DEFAULT_CONFIG();
        s_wifi.scan_params = def;
    } else {
        s_wifi.scan_params = *config;
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_scan_parameters(wifi_scan_default_params_t *config) {
    if (config == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *config = s_wifi.scan_params;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_sta_get_ap_info(wifi_ap_record_t *ap_info) {
    if (ap_info == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    rs_wifi_scan_record_t rec;
    if (!rs_mac_sta_get_ap_info(&rec)) {
        return ESP_ERR_WIFI_NOT_CONNECT;
    }
    convert_scan_record(&rec, ap_info);
    return ESP_OK;
}

esp_err_t esp_wifi_sta_get_rssi(int *rssi) {
    if (rssi == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    int8_t val = -127;
    if (!rs_mac_sta_get_rssi(&val)) {
        return ESP_FAIL;
    }
    *rssi = (int)val;
    return ESP_OK;
}

esp_err_t esp_wifi_sta_get_aid(uint16_t *aid) {
    if (aid == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *aid = s_wifi.sta_aid;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_sta_get_negotiated_phymode(wifi_phy_mode_t *phymode) {
    if (phymode == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    rs_wifi_scan_record_t rec;
    if (!rs_mac_sta_get_ap_info(&rec)) {
        return ESP_ERR_WIFI_NOT_CONNECT;
    }
    if (rec.ht40_capable) {
        *phymode = WIFI_PHY_MODE_HT40;
    } else if (rec.ht_capable) {
        *phymode = WIFI_PHY_MODE_HT20;
    } else {
        *phymode = WIFI_PHY_MODE_11G;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_ap_get_sta_list(wifi_sta_list_t *sta) {
    if (sta == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    memset(sta, 0, sizeof(*sta));
    uint8_t cnt = rs_mac_ap_get_sta_count();
    if (cnt > ESP_WIFI_MAX_CONN_NUM) {
        cnt = ESP_WIFI_MAX_CONN_NUM;
    }
    int out_idx = 0;
    for (uint8_t i = 0; i < cnt; i++) {
        uint8_t mac[6] = {0};
        int8_t rssi = -90;
        if (rs_mac_ap_get_sta_mac(i, mac, &rssi)) {
            memcpy(sta->sta[out_idx].mac, mac, 6);
            sta->sta[out_idx].rssi = rssi;
            sta->sta[out_idx].phy_11b = 1;
            sta->sta[out_idx].phy_11g = 1;
            sta->sta[out_idx].phy_11n = 1;
            out_idx++;
        }
    }
    sta->num = out_idx;
    return ESP_OK;
}

esp_err_t esp_wifi_ap_get_sta_aid(const uint8_t mac[6], uint16_t *aid) {
    if (mac == NULL || aid == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    for (int i = 0; i < OPENMAC_MAX_AP_CLIENTS; i++) {
        if (s_wifi.ap_aids[i].in_use && memcmp(s_wifi.ap_aids[i].mac, mac, 6) == 0) {
            *aid = s_wifi.ap_aids[i].aid;
            portEXIT_CRITICAL(&s_wifi_mux);
            return ESP_OK;
        }
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_ERR_NOT_FOUND;
}

esp_err_t esp_wifi_set_ps(wifi_ps_type_t type) {
    if (type > WIFI_PS_MAX_MODEM) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.ps_type = type;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_ps(wifi_ps_type_t *type) {
    if (type == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *type = s_wifi.ps_type;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_protocol(wifi_interface_t ifx, uint8_t protocol_bitmap) {
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (ifx == WIFI_IF_STA) {
        s_wifi.sta_protocol = protocol_bitmap;
    } else {
        s_wifi.ap_protocol = protocol_bitmap;
    }
    s_wifi.runtime_cfg.ht_enabled = ((protocol_bitmap & WIFI_PROTOCOL_11N) != 0);
    portEXIT_CRITICAL(&s_wifi_mux);
    push_update_cfg();
    return ESP_OK;
}

esp_err_t esp_wifi_get_protocol(wifi_interface_t ifx, uint8_t *protocol_bitmap) {
    if (protocol_bitmap == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *protocol_bitmap = (ifx == WIFI_IF_STA) ? s_wifi.sta_protocol : s_wifi.ap_protocol;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_protocols(wifi_interface_t ifx, wifi_protocols_t *protocols) {
    if (protocols == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    return esp_wifi_set_protocol(ifx, (uint8_t)protocols->ghz_2g);
}

esp_err_t esp_wifi_get_protocols(wifi_interface_t ifx, wifi_protocols_t *protocols) {
    if (protocols == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t bm = 0;
    esp_err_t err = esp_wifi_get_protocol(ifx, &bm);
    if (err == ESP_OK) {
        protocols->ghz_2g = bm;
        protocols->ghz_5g = 0;
    }
    return err;
}

esp_err_t esp_wifi_set_bandwidth(wifi_interface_t ifx, wifi_bandwidth_t bw) {
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    if (bw != WIFI_BW_HT20 && bw != WIFI_BW_HT40) {
        return ESP_ERR_INVALID_ARG;
    }

    uint8_t ch;
    rs_chan_bw_t rs_bw;
    bool is_started;

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked();
    if (ifx == WIFI_IF_STA) {
        s_wifi.sta_bw = bw;
    } else {
        s_wifi.ap_bw = bw;
    }
    ch = s_wifi.runtime_cfg.channel;
    rs_bw = bw_to_rs(bw, ch);
    s_wifi.runtime_cfg.bandwidth = rs_bw;
    if (bw == WIFI_BW_HT40) {
        s_wifi.runtime_cfg.ht_enabled = true;
    }
    is_started = s_wifi.started;
    portEXIT_CRITICAL(&s_wifi_mux);

    push_update_cfg();
    if (is_started) {
        rs_mac_cmd_t cmd = {
            .cmd     = RS_MAC_CMD_SET_CHANNEL,
            .channel = ch,
            .bw      = rs_bw,
        };
        c_push_mac_command(&cmd);
    }
    return ESP_OK;
}

esp_err_t esp_wifi_get_bandwidth(wifi_interface_t ifx, wifi_bandwidth_t *bw) {
    if (bw == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *bw = (ifx == WIFI_IF_STA) ? s_wifi.sta_bw : s_wifi.ap_bw;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_bandwidths(wifi_interface_t ifx, wifi_bandwidths_t *bw) {
    if (bw == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    return esp_wifi_set_bandwidth(ifx, bw->ghz_2g);
}

esp_err_t esp_wifi_get_bandwidths(wifi_interface_t ifx, wifi_bandwidths_t *bw) {
    if (bw == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    wifi_bandwidth_t bw2g = WIFI_BW_HT20;
    esp_err_t err = esp_wifi_get_bandwidth(ifx, &bw2g);
    if (err == ESP_OK) {
        bw->ghz_2g = bw2g;
        bw->ghz_5g = WIFI_BW_HT20;
    }
    return err;
}

esp_err_t esp_wifi_set_channel(uint8_t primary, wifi_second_chan_t second) {
    if (primary < 1 || primary > 13) {
        return ESP_ERR_INVALID_ARG;
    }
    rs_chan_bw_t rs_bw = RS_BW_20;
    if (second == WIFI_SECOND_CHAN_ABOVE) {
        if (primary > 9) {
            return ESP_ERR_INVALID_ARG;
        }
        rs_bw = RS_BW_40_ABOVE;
    } else if (second == WIFI_SECOND_CHAN_BELOW) {
        if (primary < 5) {
            return ESP_ERR_INVALID_ARG;
        }
        rs_bw = RS_BW_40_BELOW;
    } else if (second != WIFI_SECOND_CHAN_NONE) {
        return ESP_ERR_INVALID_ARG;
    }

    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.runtime_cfg.channel = primary;
    s_wifi.runtime_cfg.bandwidth = rs_bw;
    portEXIT_CRITICAL(&s_wifi_mux);

    rs_mac_cmd_t cmd = {
        .cmd     = RS_MAC_CMD_SET_CHANNEL,
        .channel = primary,
        .bw      = rs_bw,
    };
    c_push_mac_command(&cmd);
    return ESP_OK;
}

esp_err_t esp_wifi_get_channel(uint8_t *primary, wifi_second_chan_t *second) {
    if (primary == NULL || second == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    portEXIT_CRITICAL(&s_wifi_mux);

    uint8_t ch = 1;
    rs_chan_bw_t bw = RS_BW_20;
    rs_mac_get_channel(&ch, &bw);
    *primary = ch;
    if (bw == RS_BW_40_ABOVE) {
        *second = WIFI_SECOND_CHAN_ABOVE;
    } else if (bw == RS_BW_40_BELOW) {
        *second = WIFI_SECOND_CHAN_BELOW;
    } else {
        *second = WIFI_SECOND_CHAN_NONE;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_set_country(const wifi_country_t *country) {
    if (country == NULL || country->schan < 1 || country->nchan == 0 ||
        (uint16_t)country->schan + (uint16_t)country->nchan - 1U > 14U) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.country = *country;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_country(wifi_country_t *country) {
    if (country == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *country = s_wifi.country;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_country_code(const char *country, bool ieee80211d_enabled) {
    if (country == NULL || country[0] == '\0' || country[1] == '\0') {
        return ESP_ERR_INVALID_ARG;
    }
    wifi_country_t cfg = {0};
    cfg.cc[0] = country[0];
    cfg.cc[1] = country[1];
    cfg.cc[2] = (country[2] == 'O' || country[2] == 'I' || country[2] == 'X') ? country[2] : ' ';
    cfg.schan = 1;
    if (memcmp(cfg.cc, "US", 2) == 0 || memcmp(cfg.cc, "CA", 2) == 0 || memcmp(cfg.cc, "01", 2) == 0) {
        cfg.nchan = 11;
    } else if (memcmp(cfg.cc, "JP", 2) == 0) {
        cfg.nchan = 14;
    } else {
        cfg.nchan = 13;
    }
    cfg.max_tx_power = 20;
    cfg.policy = ieee80211d_enabled ? WIFI_COUNTRY_POLICY_AUTO : WIFI_COUNTRY_POLICY_MANUAL;
    return esp_wifi_set_country(&cfg);
}

esp_err_t esp_wifi_get_country_code(char *country) {
    if (country == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    memcpy(country, s_wifi.country.cc, 3);
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_mac(wifi_interface_t ifx, const uint8_t mac[6]) {
    if (mac == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if ((mac[0] & 0x01U) != 0U) {
        return ESP_ERR_WIFI_MAC;
    }
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    if (ifx == WIFI_IF_STA) {
        memcpy(iface_1_mac_addr, mac, 6);
    } else {
        memcpy(iface_2_mac_addr, mac, 6);
    }
    s_wifi.macs_loaded = true;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_mac(wifi_interface_t ifx, uint8_t mac[6]) {
    if (mac == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    ensure_macs_loaded();
    if (ifx == WIFI_IF_STA) {
        memcpy(mac, iface_1_mac_addr, 6);
    } else {
        memcpy(mac, iface_2_mac_addr, 6);
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_max_tx_power(int8_t power) {
    if (power < 8 || power > 84) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.max_tx_power = power;
    s_wifi.country.max_tx_power = (int8_t)(power / 4);
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_max_tx_power(int8_t *power) {
    if (power == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *power = s_wifi.max_tx_power;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_event_mask(uint32_t mask) {
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    s_wifi.event_mask = mask;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_event_mask(uint32_t *mask) {
    if (mask == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (!s_wifi.initialized) {
        portEXIT_CRITICAL(&s_wifi_mux);
        return ESP_ERR_WIFI_NOT_INIT;
    }
    *mask = s_wifi.event_mask;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_inactive_time(wifi_interface_t ifx, uint16_t sec) {
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    if ((ifx == WIFI_IF_STA && sec < 3) || (ifx == WIFI_IF_AP && sec < 10)) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (ifx == WIFI_IF_STA) {
        s_wifi.sta_inactive_sec = sec;
    } else {
        s_wifi.ap_inactive_sec = sec;
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_inactive_time(wifi_interface_t ifx, uint16_t *sec) {
    if (sec == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *sec = (ifx == WIFI_IF_STA) ? s_wifi.sta_inactive_sec : s_wifi.ap_inactive_sec;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

int64_t esp_wifi_get_tsf_time(wifi_interface_t interface) {
    (void)interface;
    return esp_timer_get_time();
}

esp_err_t esp_wifi_set_band(wifi_band_t band) {
    if (band != WIFI_BAND_2G) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.band = band;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_band(wifi_band_t *band) {
    if (band == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *band = s_wifi.band;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_band_mode(wifi_band_mode_t band_mode) {
    if (band_mode != WIFI_BAND_MODE_2G_ONLY) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.band_mode = band_mode;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_band_mode(wifi_band_mode_t *band_mode) {
    if (band_mode == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *band_mode = s_wifi.band_mode;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_rssi_threshold(int32_t rssi) {
    if (rssi < -100 || rssi > 10) {
        return ESP_ERR_INVALID_ARG;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_config_11b_rate(wifi_interface_t ifx, bool disable) {
    (void)ifx;
    (void)disable;
    return ESP_OK;
}

esp_err_t esp_wifi_disable_pmf_config(wifi_interface_t ifx) {
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    if (ifx == WIFI_IF_STA) {
        s_wifi.runtime_cfg.sta_pmf_capable = false;
        s_wifi.runtime_cfg.sta_pmf_required = false;
    }
    portEXIT_CRITICAL(&s_wifi_mux);
    push_update_cfg();
    return ESP_OK;
}

esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb) {
    (void)cb;
    return ESP_OK;
}

esp_err_t esp_wifi_set_promiscuous(bool en) {
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.promiscuous = en;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_promiscuous(bool *en) {
    if (en == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *en = s_wifi.promiscuous;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_promiscuous_filter(const wifi_promiscuous_filter_t *filter) {
    if (filter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.promis_filter = *filter;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_promiscuous_filter(wifi_promiscuous_filter_t *filter) {
    if (filter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *filter = s_wifi.promis_filter;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_promiscuous_ctrl_filter(const wifi_promiscuous_filter_t *filter) {
    if (filter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.promis_ctrl_filter = *filter;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_get_promiscuous_ctrl_filter(wifi_promiscuous_filter_t *filter) {
    if (filter == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    *filter = s_wifi.promis_ctrl_filter;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_set_vendor_ie(bool enable, wifi_vendor_ie_type_t type, wifi_vendor_ie_id_t idx, const void *vnd_ie) {
    (void)enable;
    (void)type;
    (void)idx;
    (void)vnd_ie;
    return ESP_OK;
}

esp_err_t esp_wifi_set_vendor_ie_cb(esp_vendor_ie_cb_t cb, void *ctx) {
    (void)cb;
    (void)ctx;
    return ESP_OK;
}

esp_err_t esp_wifi_80211_tx(wifi_interface_t ifx, const void *buffer, int len, bool en_sys_seq) {
    (void)en_sys_seq;
    if (ifx != WIFI_IF_STA && ifx != WIFI_IF_AP) {
        return ESP_ERR_WIFI_IF;
    }
    if (buffer == NULL || len < 24 || len > 1500) {
        return ESP_ERR_INVALID_ARG;
    }
    rs_smart_frame_t *smart = rs_get_smart_frame((size_t)len);
    if (smart == NULL) {
        return ESP_ERR_NO_MEM;
    }
    memcpy(smart->payload, buffer, (size_t)len);
    smart->payload_length = (size_t)len;
    smart->rate = WIFI_PHY_RATE_6M;
    smart->flags = RS_TX_FLAG_NONE;
    smart->crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE;
    rs_tx_smart_frame(smart);
    return ESP_OK;
}

esp_err_t esp_wifi_set_csi_config(const wifi_csi_config_t *config) {
    if (config == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    return openmac_csi_set_config(config);
}

esp_err_t esp_wifi_set_csi_rx_cb(wifi_csi_cb_t cb, void *ctx) {
    return openmac_csi_register_cb(cb, ctx);
}

esp_err_t esp_wifi_set_csi(bool en) {
    return openmac_csi_set_enable(en);
}

/* Internal netif <-> Wi-Fi glue */

void esp_wifi_internal_free_rx_buffer(void *buffer) {
    if (buffer != NULL) {
        c_recycle_mac_rx_frame((uint8_t *)buffer);
    }
}

int esp_wifi_internal_tx(wifi_interface_t wifi_if, void *buffer, uint16_t len) {
    if (buffer == NULL || len == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    rs_mac_interface_type_t iface;
    if (wifi_if == WIFI_IF_STA) {
        portENTER_CRITICAL(&s_wifi_mux);
        iface = (s_wifi.runtime_cfg.mode == RS_MODE_MESH) ? MESH_1_MAC_INTERFACE_TYPE : STA_1_MAC_INTERFACE_TYPE;
        portEXIT_CRITICAL(&s_wifi_mux);
    } else if (wifi_if == WIFI_IF_AP) {
        iface = AP_2_MAC_INTERFACE_TYPE;
    } else {
        return ESP_ERR_WIFI_IF;
    }
    c_transmit_data_frame(iface, (uint8_t *)buffer, len);
    return ESP_OK;
}

esp_err_t esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf) {
    (void)netstack_buf;
    return esp_wifi_internal_tx(ifx, buffer, (uint16_t)len);
}

esp_err_t esp_wifi_internal_reg_netstack_buf_cb(wifi_netstack_buf_ref_cb_t ref,
                                                wifi_netstack_buf_free_cb_t free_cb) {
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.buf_ref_cb = ref;
    s_wifi.buf_free_cb = free_cb;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_internal_reg_rxcb(wifi_interface_t ifx, wifi_rxcb_t fn) {
    if (ifx >= WIFI_IF_MAX) {
        return ESP_ERR_WIFI_IF;
    }
    portENTER_CRITICAL(&s_wifi_mux);
    s_wifi.rxcbs[ifx] = fn;
    portEXIT_CRITICAL(&s_wifi_mux);
    return ESP_OK;
}

esp_err_t esp_wifi_internal_set_sta_ip(void) {
    return ESP_OK;
}

esp_err_t esp_wifi_internal_update_mac_time(uint32_t time_delta) {
    (void)time_delta;
    return ESP_OK;
}

esp_err_t esp_wifi_connect_internal(void) {
    return esp_wifi_connect();
}

/* Fallback delivery helper if main/mac.c is not managing the netif directly */
esp_err_t openmac_wifi_deliver_rx_internal(rs_mac_interface_type_t interface, void *buffer, size_t len) {
    wifi_interface_t ifx = (interface == AP_1_MAC_INTERFACE_TYPE || interface == AP_2_MAC_INTERFACE_TYPE)
                               ? WIFI_IF_AP
                               : WIFI_IF_STA;
    wifi_rxcb_t cb = NULL;
    portENTER_CRITICAL(&s_wifi_mux);
    cb = s_wifi.rxcbs[ifx];
    portEXIT_CRITICAL(&s_wifi_mux);

    if (cb != NULL) {
        return cb(buffer, (uint16_t)len, buffer);
    }
    c_recycle_mac_rx_frame((uint8_t *)buffer);
    return ESP_FAIL;
}

__attribute__((weak)) void openmac_netif_up(rs_mac_interface_type_t interface) {
    (void)interface;
}

__attribute__((weak)) void openmac_netif_down(rs_mac_interface_type_t interface) {
    (void)interface;
}

__attribute__((weak)) void openmac_netif_receive(rs_mac_interface_type_t interface, void *buffer, size_t len) {
    openmac_wifi_deliver_rx_internal(interface, buffer, len);
}
