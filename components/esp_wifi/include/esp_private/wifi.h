/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __ESP_WIFI_INTERNAL_H__
#define __ESP_WIFI_INTERNAL_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_wifi_types.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*wifi_netstack_buf_ref_cb_t)(void *netstack_buf);
typedef void (*wifi_netstack_buf_free_cb_t)(void *netstack_buf);
typedef esp_err_t (*wifi_rxcb_t)(void *buffer, uint16_t len, void *eb);
typedef esp_err_t (*wifi_mac_time_update_cb_t)(uint32_t time_delta);

typedef enum {
    WIFI_LOG_NONE = 0,
    WIFI_LOG_ERROR,
    WIFI_LOG_WARNING,
    WIFI_LOG_INFO,
    WIFI_LOG_DEBUG,
    WIFI_LOG_VERBOSE,
} wifi_log_level_t;

void esp_wifi_internal_free_rx_buffer(void *buffer);
int esp_wifi_internal_tx(wifi_interface_t wifi_if, void *buffer, uint16_t len);
esp_err_t esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf);
esp_err_t esp_wifi_internal_reg_netstack_buf_cb(wifi_netstack_buf_ref_cb_t ref,
                                                wifi_netstack_buf_free_cb_t free);
esp_err_t esp_wifi_internal_reg_rxcb(wifi_interface_t ifx, wifi_rxcb_t fn);
esp_err_t esp_wifi_internal_set_sta_ip(void);
esp_err_t esp_wifi_internal_update_mac_time(uint32_t time_delta);
esp_err_t esp_wifi_internal_set_log_level(wifi_log_level_t level);

void esp_wifi_power_domain_on(void);
void esp_wifi_power_domain_off(void);

esp_err_t esp_wifi_connect_internal(void);

#ifdef __cplusplus
}
#endif

#endif /* __ESP_WIFI_INTERNAL_H__ */
