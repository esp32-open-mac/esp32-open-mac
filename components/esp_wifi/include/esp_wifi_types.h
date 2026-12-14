/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "sdkconfig.h"
#include "esp_wifi_types_generic.h"

#ifdef __cplusplus
extern "C" {
#endif

#if CONFIG_IDF_TARGET_ESP32C2
#define ESP_WIFI_MAX_CONN_NUM (4)
#elif CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32C6 || CONFIG_IDF_TARGET_ESP32C5 || CONFIG_IDF_TARGET_ESP32C61
#define ESP_WIFI_MAX_CONN_NUM (10)
#else
#define ESP_WIFI_MAX_CONN_NUM (15)
#endif

typedef struct wifi_sta_list_t {
    wifi_sta_info_t sta[ESP_WIFI_MAX_CONN_NUM];
    int             num;
} wifi_sta_list_t;

typedef struct {
    signed rssi: 8;
    unsigned rate: 5;
    unsigned : 1;
    unsigned sig_mode: 2;
    unsigned : 16;
    unsigned mcs: 7;
    unsigned cwb: 1;
    unsigned : 16;
    unsigned smoothing: 1;
    unsigned not_sounding: 1;
    unsigned : 1;
    unsigned aggregation: 1;
    unsigned stbc: 2;
    unsigned fec_coding: 1;
    unsigned sgi: 1;
#if CONFIG_IDF_TARGET_ESP32
    signed noise_floor: 8;
#else
    unsigned : 8;
#endif
    unsigned ampdu_cnt: 8;
    unsigned channel: 4;
    unsigned secondary_channel: 4;
    unsigned : 8;
    unsigned timestamp: 32;
    unsigned : 32;
#if !CONFIG_IDF_TARGET_ESP32
#if CONFIG_IDF_TARGET_ESP32S2
    unsigned : 32;
#else
    signed noise_floor: 8;
    unsigned : 24;
    unsigned : 32;
#endif
#endif
    unsigned : 31;
    unsigned ant: 1;
#if !CONFIG_IDF_TARGET_ESP32
#if CONFIG_IDF_TARGET_ESP32S2
    signed noise_floor: 8;
    unsigned : 24;
#else
    unsigned : 32;
    unsigned : 32;
    unsigned : 32;
#endif
#endif
    unsigned sig_len: 12;
    unsigned : 12;
    unsigned rx_state: 8;
} wifi_pkt_rx_ctrl_t;

typedef struct {
    bool    lltf_en;
    bool    htltf_en;
    bool    stbc_htltf2_en;
    bool    ltf_merge_en;
    bool    channel_filter_en;
    bool    manu_scale;
    uint8_t shift;
    bool    dump_ack_en;
} wifi_csi_config_t;

typedef struct {
    wifi_pkt_rx_ctrl_t rx_ctrl;
    uint8_t            payload[0];
} wifi_promiscuous_pkt_t;

typedef struct wifi_csi_info_t {
    wifi_pkt_rx_ctrl_t rx_ctrl;
    uint8_t            mac[6];
    uint8_t            dmac[6];
    bool               first_word_invalid;
    int8_t            *buf;
    uint16_t           len;
    uint8_t           *hdr;
    uint8_t           *payload;
    uint16_t           payload_len;
    uint16_t           rx_seq;
} wifi_csi_info_t;

#ifdef __cplusplus
}
#endif
