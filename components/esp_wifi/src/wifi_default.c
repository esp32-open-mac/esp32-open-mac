/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_private/wifi.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_wifi_ap_get_sta_list.h"
#include "esp_wifi_netif.h"

static const char *TAG = "wifi_default";

static esp_netif_t *s_wifi_netifs[MAX_WIFI_IFS] = {NULL};
static bool         s_default_handlers_set = false;

static void wifi_start_netif(void *esp_netif, esp_event_base_t base, int32_t event_id, void *data) {
    uint8_t mac[6] = {0};
    wifi_netif_driver_t driver = esp_netif_get_io_driver(esp_netif);
    if (driver == NULL) {
        return;
    }
    if (esp_wifi_get_if_mac(driver, mac) != ESP_OK) {
        return;
    }
    if (esp_wifi_is_if_ready_when_started(driver)) {
        esp_wifi_register_if_rxcb(driver, esp_netif_receive, esp_netif);
    }
    esp_wifi_internal_reg_netstack_buf_cb(esp_netif_netstack_buf_ref, esp_netif_netstack_buf_free);
    esp_netif_set_mac(esp_netif, mac);
    esp_netif_action_start(esp_netif, base, event_id, data);
}

static void wifi_default_action_sta_start(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_STA] != NULL) {
        wifi_start_netif(s_wifi_netifs[WIFI_IF_STA], base, event_id, data);
    }
}

static void wifi_default_action_sta_stop(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_STA] != NULL) {
        esp_netif_action_stop(s_wifi_netifs[WIFI_IF_STA], base, event_id, data);
    }
}

static void wifi_default_action_sta_connected(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_STA] != NULL) {
        esp_netif_t *esp_netif = s_wifi_netifs[WIFI_IF_STA];
        wifi_netif_driver_t driver = esp_netif_get_io_driver(esp_netif);
        if (driver != NULL && !esp_wifi_is_if_ready_when_started(driver)) {
            esp_wifi_register_if_rxcb(driver, esp_netif_receive, esp_netif);
        }
        esp_netif_action_connected(esp_netif, base, event_id, data);
    }
}

static void wifi_default_action_sta_disconnected(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_STA] != NULL) {
        esp_netif_action_disconnected(s_wifi_netifs[WIFI_IF_STA], base, event_id, data);
    }
}

#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
static void wifi_default_action_ap_start(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_AP] != NULL) {
        wifi_start_netif(s_wifi_netifs[WIFI_IF_AP], base, event_id, data);
    }
}

static void wifi_default_action_ap_stop(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_AP] != NULL) {
        esp_netif_action_stop(s_wifi_netifs[WIFI_IF_AP], base, event_id, data);
    }
}
#endif

static void wifi_default_action_sta_got_ip(void *arg, esp_event_base_t base, int32_t event_id, void *data) {
    (void)arg;
    if (s_wifi_netifs[WIFI_IF_STA] != NULL) {
        esp_wifi_internal_set_sta_ip();
        esp_netif_action_got_ip(s_wifi_netifs[WIFI_IF_STA], base, event_id, data);
    }
}

static esp_err_t clear_default_wifi_handlers(void) {
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_STA_START, wifi_default_action_sta_start);
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_STA_STOP, wifi_default_action_sta_stop);
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_STA_CONNECTED, wifi_default_action_sta_connected);
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, wifi_default_action_sta_disconnected);
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_AP_START, wifi_default_action_ap_start);
    esp_event_handler_unregister(WIFI_EVENT, WIFI_EVENT_AP_STOP, wifi_default_action_ap_stop);
#endif
    esp_event_handler_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_default_action_sta_got_ip);
    esp_unregister_shutdown_handler((shutdown_handler_t)esp_wifi_stop);
    s_default_handlers_set = false;
    return ESP_OK;
}

static esp_err_t set_default_wifi_handlers(void) {
    if (s_default_handlers_set) {
        return ESP_OK;
    }
    esp_err_t err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_START, wifi_default_action_sta_start, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
    err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_STOP, wifi_default_action_sta_stop, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
    err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_CONNECTED, wifi_default_action_sta_connected, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
    err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, wifi_default_action_sta_disconnected, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
    err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_AP_START, wifi_default_action_ap_start, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
    err = esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_AP_STOP, wifi_default_action_ap_stop, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
#endif
    err = esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_default_action_sta_got_ip, NULL);
    if (err != ESP_OK) {
        goto fail;
    }
    err = esp_register_shutdown_handler((shutdown_handler_t)esp_wifi_stop);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        goto fail;
    }
    s_default_handlers_set = true;
    return ESP_OK;

fail:
    clear_default_wifi_handlers();
    return err;
}

esp_err_t esp_wifi_set_default_wifi_sta_handlers(void) {
    return set_default_wifi_handlers();
}

esp_err_t esp_wifi_set_default_wifi_ap_handlers(void) {
    return set_default_wifi_handlers();
}

esp_err_t esp_wifi_set_default_wifi_nan_handlers(void) {
    return set_default_wifi_handlers();
}

static esp_err_t disconnect_and_destroy(esp_netif_t *esp_netif) {
    wifi_netif_driver_t driver = esp_netif_get_io_driver(esp_netif);
    esp_netif_driver_ifconfig_t driver_ifconfig = {0};
    esp_err_t ret = esp_netif_set_driver_config(esp_netif, &driver_ifconfig);
    esp_wifi_destroy_if_driver(driver);
    return ret;
}

esp_err_t esp_wifi_clear_default_wifi_driver_and_handlers(void *esp_netif) {
    int i;
    for (i = 0; i < MAX_WIFI_IFS; ++i) {
        if (s_wifi_netifs[i] == esp_netif) {
            s_wifi_netifs[i] = NULL;
        }
    }
    for (i = 0; i < MAX_WIFI_IFS; ++i) {
        if (s_wifi_netifs[i] != NULL) {
            break;
        }
    }
    if (i == MAX_WIFI_IFS) {
        clear_default_wifi_handlers();
    }
    return disconnect_and_destroy((esp_netif_t *)esp_netif);
}

static esp_err_t esp_netif_attach_wifi(esp_netif_t *esp_netif, wifi_interface_t wifi_if) {
    if (esp_netif == NULL || (wifi_if != WIFI_IF_STA
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
                              && wifi_if != WIFI_IF_AP
#endif
                             )) {
        return ESP_ERR_INVALID_ARG;
    }
    s_wifi_netifs[wifi_if] = esp_netif;
    wifi_netif_driver_t driver = esp_wifi_create_if_driver(wifi_if);
    if (driver == NULL) {
        ESP_LOGE(TAG, "failed to create wifi interface driver");
        return ESP_FAIL;
    }
    return esp_netif_attach(esp_netif, driver);
}

esp_err_t esp_netif_attach_wifi_station(esp_netif_t *esp_netif) {
    return esp_netif_attach_wifi(esp_netif, WIFI_IF_STA);
}

#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
esp_err_t esp_netif_attach_wifi_ap(esp_netif_t *esp_netif) {
    return esp_netif_attach_wifi(esp_netif, WIFI_IF_AP);
}

esp_netif_t *esp_netif_create_default_wifi_ap(void) {
    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_WIFI_AP();
    esp_netif_t *netif = esp_netif_new(&cfg);
    assert(netif);
    ESP_ERROR_CHECK(esp_netif_attach_wifi_ap(netif));
    ESP_ERROR_CHECK(esp_wifi_set_default_wifi_ap_handlers());
    return netif;
}
#endif

esp_netif_t *esp_netif_create_default_wifi_sta(void) {
    esp_netif_config_t cfg = ESP_NETIF_DEFAULT_WIFI_STA();
    esp_netif_t *netif = esp_netif_new(&cfg);
    assert(netif);
    ESP_ERROR_CHECK(esp_netif_attach_wifi_station(netif));
    ESP_ERROR_CHECK(esp_wifi_set_default_wifi_sta_handlers());
    return netif;
}

esp_netif_t *esp_netif_create_default_wifi_nan(void) {
    return NULL;
}

esp_netif_t *esp_netif_create_default_wifi_mesh(void) {
    esp_netif_inherent_config_t base_cfg = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
    base_cfg.if_key = "OPENMAC_MESH";
    base_cfg.if_desc = "openmac_mesh";
    esp_netif_config_t cfg = {
        .base   = &base_cfg,
        .driver = NULL,
        .stack  = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
    };
    esp_netif_t *netif = esp_netif_new(&cfg);
    assert(netif);
    ESP_ERROR_CHECK(esp_netif_attach_wifi_station(netif));
    ESP_ERROR_CHECK(esp_wifi_set_default_wifi_sta_handlers());
    return netif;
}

void esp_netif_destroy_default_wifi(void *esp_netif) {
    if (esp_netif != NULL) {
        esp_wifi_clear_default_wifi_driver_and_handlers(esp_netif);
        esp_netif_destroy((esp_netif_t *)esp_netif);
    }
}

esp_netif_t *esp_netif_create_wifi(wifi_interface_t wifi_if,
                                   const esp_netif_inherent_config_t *esp_netif_config) {
    esp_netif_config_t cfg = {
        .base = esp_netif_config,
    };
    if (wifi_if == WIFI_IF_STA) {
        cfg.stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA;
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
    } else if (wifi_if == WIFI_IF_AP) {
        cfg.stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_AP;
#endif
    } else {
        return NULL;
    }

    esp_netif_t *netif = esp_netif_new(&cfg);
    assert(netif);
    esp_netif_attach_wifi(netif, wifi_if);
    return netif;
}

#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
esp_err_t esp_netif_create_default_wifi_mesh_netifs(esp_netif_t **p_netif_sta,
                                                    esp_netif_t **p_netif_ap) {
    esp_netif_inherent_config_t netif_cfg;
    memcpy(&netif_cfg, ESP_NETIF_BASE_DEFAULT_WIFI_AP, sizeof(netif_cfg));
    netif_cfg.flags &= ~ESP_NETIF_DHCP_SERVER;
    esp_netif_config_t cfg_ap = {
        .base  = &netif_cfg,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_AP,
    };
    esp_netif_t *netif_ap = esp_netif_new(&cfg_ap);
    assert(netif_ap);
    ESP_ERROR_CHECK(esp_netif_attach_wifi_ap(netif_ap));
    ESP_ERROR_CHECK(esp_wifi_set_default_wifi_ap_handlers());
#ifdef CONFIG_LWIP_DHCPS
    ESP_ERROR_CHECK(esp_netif_dhcps_stop(netif_ap));
#endif

    memcpy(&netif_cfg, ESP_NETIF_BASE_DEFAULT_WIFI_STA, sizeof(netif_cfg));
    netif_cfg.flags &= ~ESP_NETIF_DHCP_CLIENT;
    esp_netif_config_t cfg_sta = {
        .base  = &netif_cfg,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
    };
    esp_netif_t *netif_sta = esp_netif_new(&cfg_sta);
    assert(netif_sta);
    ESP_ERROR_CHECK(esp_netif_attach_wifi_station(netif_sta));
    ESP_ERROR_CHECK(esp_wifi_set_default_wifi_sta_handlers());
    ESP_ERROR_CHECK(esp_netif_dhcpc_stop(netif_sta));

    if (p_netif_sta != NULL) {
        *p_netif_sta = netif_sta;
    }
    if (p_netif_ap != NULL) {
        *p_netif_ap = netif_ap;
    }
    return ESP_OK;
}

esp_err_t esp_wifi_ap_get_sta_list_with_ip(const wifi_sta_list_t *wifi_sta_list,
                                           wifi_sta_mac_ip_list_t *wifi_sta_ip_mac_list) {
    if (wifi_sta_list == NULL || wifi_sta_ip_mac_list == NULL) {
        return ESP_ERR_ESP_NETIF_INVALID_PARAMS;
    }
    esp_netif_t *ap = esp_netif_get_handle_from_ifkey("WIFI_AP_DEF");
    if (ap == NULL) {
        return ESP_ERR_ESP_NETIF_IF_NOT_READY;
    }
    int num = wifi_sta_list->num;
    if (num > ESP_WIFI_MAX_CONN_NUM) {
        num = ESP_WIFI_MAX_CONN_NUM;
    }
    wifi_sta_ip_mac_list->num = num;
    for (int i = 0; i < num; i++) {
        memcpy(wifi_sta_ip_mac_list->sta[i].mac, wifi_sta_list->sta[i].mac, 6);
        memset(&wifi_sta_ip_mac_list->sta[i].ip, 0, sizeof(esp_ip4_addr_t));
    }
#ifdef CONFIG_LWIP_DHCPS
    return esp_netif_dhcps_get_clients_by_mac(ap, num, wifi_sta_ip_mac_list->sta);
#else
    return ESP_OK;
#endif
}
#endif
