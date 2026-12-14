/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "esp_netif_types.h"
#include "esp_wifi_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int                     num;
    esp_netif_pair_mac_ip_t sta[ESP_WIFI_MAX_CONN_NUM];
} wifi_sta_mac_ip_list_t;

esp_err_t esp_wifi_ap_get_sta_list_with_ip(const wifi_sta_list_t *wifi_sta_list,
                                           wifi_sta_mac_ip_list_t *wifi_sta_ip_mac_list);

#ifdef __cplusplus
}
#endif
