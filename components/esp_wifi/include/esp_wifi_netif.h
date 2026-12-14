/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_netif_types.h"
#include "esp_wifi_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_WIFI_IFS WIFI_IF_MAX

typedef struct wifi_netif_driver *wifi_netif_driver_t;

wifi_netif_driver_t esp_wifi_create_if_driver(wifi_interface_t wifi_if);
void esp_wifi_destroy_if_driver(wifi_netif_driver_t h);
esp_err_t esp_wifi_get_if_mac(wifi_netif_driver_t ifx, uint8_t mac[6]);
bool esp_wifi_is_if_ready_when_started(wifi_netif_driver_t ifx);
esp_err_t esp_wifi_register_if_rxcb(wifi_netif_driver_t ifx, esp_netif_receive_t fn, void *arg);

#ifdef __cplusplus
}
#endif
