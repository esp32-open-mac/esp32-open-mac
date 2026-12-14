/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdlib.h>
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_private/wifi.h"
#include "esp_wifi.h"
#include "esp_wifi_netif.h"

struct wifi_netif_driver {
    esp_netif_driver_base_t base;
    wifi_interface_t        wifi_if;
};

static const char *TAG = "wifi_netif";

static esp_netif_receive_t s_wifi_rxcbs[MAX_WIFI_IFS] = {NULL};
static esp_netif_t        *s_wifi_netifs[MAX_WIFI_IFS] = {NULL};

static esp_err_t wifi_sta_receive(void *buffer, uint16_t len, void *eb) {
    if (s_wifi_rxcbs[WIFI_IF_STA] && s_wifi_netifs[WIFI_IF_STA]) {
        return s_wifi_rxcbs[WIFI_IF_STA](s_wifi_netifs[WIFI_IF_STA], buffer, len, eb);
    }
    esp_wifi_internal_free_rx_buffer(buffer);
    return ESP_FAIL;
}

#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
static esp_err_t wifi_ap_receive(void *buffer, uint16_t len, void *eb) {
    if (s_wifi_rxcbs[WIFI_IF_AP] && s_wifi_netifs[WIFI_IF_AP]) {
        return s_wifi_rxcbs[WIFI_IF_AP](s_wifi_netifs[WIFI_IF_AP], buffer, len, eb);
    }
    esp_wifi_internal_free_rx_buffer(buffer);
    return ESP_FAIL;
}
#endif

static void wifi_free(void *h, void *buffer) {
    (void)h;
    if (buffer != NULL) {
        esp_wifi_internal_free_rx_buffer(buffer);
    }
}

static esp_err_t wifi_transmit(void *h, void *buffer, size_t len) {
    wifi_netif_driver_t driver = (wifi_netif_driver_t)h;
    if (driver == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    return esp_wifi_internal_tx(driver->wifi_if, buffer, (uint16_t)len);
}

static esp_err_t wifi_transmit_wrap(void *h, void *buffer, size_t len, void *netstack_buf) {
    (void)netstack_buf;
    return wifi_transmit(h, buffer, len);
}

static esp_err_t wifi_driver_start(esp_netif_t *esp_netif, void *args) {
    wifi_netif_driver_t driver = (wifi_netif_driver_t)args;
    driver->base.netif = esp_netif;
    esp_netif_driver_ifconfig_t driver_ifconfig = {
        .handle               = driver,
        .transmit             = wifi_transmit,
        .transmit_wrap        = wifi_transmit_wrap,
        .driver_free_rx_buffer = wifi_free,
    };
    return esp_netif_set_driver_config(esp_netif, &driver_ifconfig);
}

void esp_wifi_destroy_if_driver(wifi_netif_driver_t h) {
    if (h != NULL) {
        esp_wifi_internal_reg_rxcb(h->wifi_if, NULL);
        if (h->wifi_if < MAX_WIFI_IFS) {
            s_wifi_netifs[h->wifi_if] = NULL;
            s_wifi_rxcbs[h->wifi_if] = NULL;
        }
    }
    free(h);
}

wifi_netif_driver_t esp_wifi_create_if_driver(wifi_interface_t wifi_if) {
    if (wifi_if >= MAX_WIFI_IFS) {
        return NULL;
    }
    wifi_netif_driver_t driver = calloc(1, sizeof(struct wifi_netif_driver));
    if (driver == NULL) {
        ESP_LOGE(TAG, "no memory to allocate wifi_netif_driver");
        return NULL;
    }
    driver->wifi_if = wifi_if;
    driver->base.post_attach = wifi_driver_start;
    return driver;
}

esp_err_t esp_wifi_get_if_mac(wifi_netif_driver_t ifx, uint8_t mac[6]) {
    if (ifx == NULL || mac == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    return esp_wifi_get_mac(ifx->wifi_if, mac);
}

bool esp_wifi_is_if_ready_when_started(wifi_netif_driver_t ifx) {
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
    return (ifx != NULL && ifx->wifi_if == WIFI_IF_AP);
#else
    (void)ifx;
    return false;
#endif
}

esp_err_t esp_wifi_register_if_rxcb(wifi_netif_driver_t ifx, esp_netif_receive_t fn, void *arg) {
    if (ifx == NULL || fn == NULL || arg == NULL) {
        return ESP_ERR_INVALID_ARG;
    }
    if (ifx->base.netif != arg) {
        ESP_LOGE(TAG, "netif=%p does not match interface netif=%p", arg, ifx->base.netif);
        return ESP_ERR_INVALID_ARG;
    }
    wifi_interface_t wifi_interface = ifx->wifi_if;
    wifi_rxcb_t rxcb = NULL;

    switch (wifi_interface) {
        case WIFI_IF_STA:
            rxcb = wifi_sta_receive;
            break;
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
        case WIFI_IF_AP:
            rxcb = wifi_ap_receive;
            break;
#endif
        default:
            return ESP_ERR_NOT_SUPPORTED;
    }

    s_wifi_rxcbs[wifi_interface] = fn;
    s_wifi_netifs[wifi_interface] = ifx->base.netif;

    esp_err_t ret = esp_wifi_internal_reg_rxcb(wifi_interface, rxcb);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_internal_reg_rxcb(if=%d) failed: %d", (int)wifi_interface, ret);
        return ESP_ERR_INVALID_STATE;
    }
    return ESP_OK;
}
