#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_defaults.h"
#include "esp_wifi.h"
#include "lwip/inet.h"
#include "lwip/ip_addr.h"
#include "ping/ping_sock.h"

#include "coex.h"
#include "hardware.h"
#include "mac.h"
#include "ota_server.h"
#include "80211_mac_interface.h"

static const char *TAG = "mac";

extern esp_err_t openmac_wifi_deliver_rx_internal(rs_mac_interface_type_t interface, void *buffer, size_t len);

typedef struct openmac_netif_driver {
    esp_netif_driver_base_t base;
    rs_mac_interface_type_t interface_type;
    bool                    started;
} openmac_netif_driver_t;

#define OPENMAC_NETIF_SLOTS 3 /* 0 = STA_1, 1 = AP_2, 2 = MESH_1 */

static openmac_netif_driver_t *s_netif_drivers[OPENMAC_NETIF_SLOTS] = {NULL, NULL, NULL};
static esp_netif_t            *s_sta_netif = NULL;
static esp_netif_t            *s_ap_netif = NULL;
static esp_netif_t            *s_mesh_netif = NULL;
static esp_ping_handle_t       s_ping_hdl = NULL;
static bool                    s_macs_inited = false;
static bool                    s_netifs_started = false;

static int iface_to_slot(rs_mac_interface_type_t interface) {
    switch (interface) {
        case STA_1_MAC_INTERFACE_TYPE:
        case STA_2_MAC_INTERFACE_TYPE:
            return 0;
        case AP_1_MAC_INTERFACE_TYPE:
        case AP_2_MAC_INTERFACE_TYPE:
            return 1;
        case MESH_1_MAC_INTERFACE_TYPE:
            return 2;
        default:
            return -1;
    }
}

static void openmac_ping_on_success(esp_ping_handle_t hdl, void *args) {
    (void)args;
    uint16_t seqno = 0;
    uint8_t ttl = 0;
    uint32_t elapsed_time = 0;
    uint32_t recv_len = 0;
    ip_addr_t target_addr;
    memset(&target_addr, 0, sizeof(target_addr));

    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TTL, &ttl, sizeof(ttl));
    esp_ping_get_profile(hdl, ESP_PING_PROF_IPADDR, &target_addr, sizeof(target_addr));
    esp_ping_get_profile(hdl, ESP_PING_PROF_SIZE, &recv_len, sizeof(recv_len));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed_time, sizeof(elapsed_time));

    ESP_LOGI(TAG, "ping reply: %lu bytes from %s icmp_seq=%u ttl=%u time=%lu ms",
             (unsigned long)recv_len, ipaddr_ntoa(&target_addr),
             (unsigned)seqno, (unsigned)ttl, (unsigned long)elapsed_time);
}

static void openmac_ping_on_timeout(esp_ping_handle_t hdl, void *args) {
    (void)args;
    uint16_t seqno = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    ESP_LOGW(TAG, "ping timeout: icmp_seq=%u", (unsigned)seqno);
}

static void openmac_ping_on_end(esp_ping_handle_t hdl, void *args) {
    (void)args;
    uint32_t transmitted = 0;
    uint32_t received = 0;
    uint32_t total_time_ms = 0;

    esp_ping_get_profile(hdl, ESP_PING_PROF_REQUEST, &transmitted, sizeof(transmitted));
    esp_ping_get_profile(hdl, ESP_PING_PROF_REPLY, &received, sizeof(received));
    esp_ping_get_profile(hdl, ESP_PING_PROF_DURATION, &total_time_ms, sizeof(total_time_ms));

    ESP_LOGI(TAG, "ping summary: tx=%lu rx=%lu time=%lu ms",
             (unsigned long)transmitted, (unsigned long)received,
             (unsigned long)total_time_ms);
}

void openmac_ping_stop(void) {
    if (s_ping_hdl != NULL) {
        esp_ping_stop(s_ping_hdl);
        esp_ping_delete_session(s_ping_hdl);
        s_ping_hdl = NULL;
    }
}

esp_err_t openmac_ping_host(const char *target_ip, uint32_t count, uint32_t interval_ms) {
    if (target_ip == NULL || target_ip[0] == '\0') {
        return ESP_ERR_INVALID_ARG;
    }

    openmac_ping_stop();

    ip_addr_t target;
    memset(&target, 0, sizeof(target));
    if (ipaddr_aton(target_ip, &target) == 0) {
        ESP_LOGE(TAG, "invalid ping target: %s", target_ip);
        return ESP_ERR_INVALID_ARG;
    }

    esp_ping_config_t cfg = ESP_PING_DEFAULT_CONFIG();
    cfg.target_addr = target;
    cfg.count = count;
    cfg.interval_ms = (interval_ms >= 50U) ? interval_ms : 500U;
    cfg.timeout_ms = 2000;
    cfg.data_size = 64;
    cfg.task_stack_size = 4096;
    cfg.task_prio = 5;

    esp_netif_t *out_netif = NULL;
    if (s_netif_drivers[0] && s_netif_drivers[0]->started && esp_netif_is_netif_up(s_sta_netif)) {
        out_netif = s_sta_netif;
    } else if (s_netif_drivers[2] && s_netif_drivers[2]->started && esp_netif_is_netif_up(s_mesh_netif)) {
        out_netif = s_mesh_netif;
    }
    if (out_netif != NULL) {
        int idx = esp_netif_get_netif_impl_index(out_netif);
        if (idx > 0) {
            cfg.interface = (uint32_t)idx;
        }
    }

    esp_ping_callbacks_t cbs = {
        .cb_args         = NULL,
        .on_ping_success = openmac_ping_on_success,
        .on_ping_timeout = openmac_ping_on_timeout,
        .on_ping_end     = openmac_ping_on_end,
    };

    esp_err_t err = esp_ping_new_session(&cfg, &cbs, &s_ping_hdl);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ping_new_session failed: %s", esp_err_to_name(err));
        s_ping_hdl = NULL;
        return err;
    }
    err = esp_ping_start(s_ping_hdl);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ping_start failed: %s", esp_err_to_name(err));
        esp_ping_delete_session(s_ping_hdl);
        s_ping_hdl = NULL;
        return err;
    }
    ESP_LOGI(TAG, "started ping to %s (count=%lu, interval=%lu ms)",
             target_ip, (unsigned long)cfg.count, (unsigned long)cfg.interval_ms);
    return ESP_OK;
}

static void openmac_ip_event_handler(void *arg, esp_event_base_t event_base,
                                     int32_t event_id, void *event_data) {
    (void)arg;
    if (event_base != IP_EVENT) {
        return;
    }

    if (event_id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        if (event == NULL) {
            return;
        }
        const char *label = (event->esp_netif == s_mesh_netif) ? "mesh" : "sta";
        esp_netif_dns_info_t dns_info = {0};
        esp_netif_get_dns_info(event->esp_netif, ESP_NETIF_DNS_MAIN, &dns_info);
        ESP_LOGI(TAG, "%s got IP: " IPSTR " mask " IPSTR " gw " IPSTR " dns " IPSTR,
                 label,
                 IP2STR(&event->ip_info.ip),
                 IP2STR(&event->ip_info.netmask),
                 IP2STR(&event->ip_info.gw),
                 IP2STR(&dns_info.ip.u_addr.ip4));
        openmac_ota_notify_ip_up();
        if (event->esp_netif == s_mesh_netif && CONFIG_OPENMAC_MESH_PING_TARGET[0] != '\0') {
            openmac_ping_host(CONFIG_OPENMAC_MESH_PING_TARGET,
                              CONFIG_OPENMAC_MESH_PING_COUNT,
                              CONFIG_OPENMAC_MESH_PING_INTERVAL_MS);
        }
    } else if (event_id == IP_EVENT_STA_LOST_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        const char *label = (event != NULL && event->esp_netif == s_mesh_netif) ? "mesh" : "sta";
        ESP_LOGW(TAG, "%s lost IP", label);
        if (event == NULL || event->esp_netif == s_mesh_netif) {
            openmac_ping_stop();
        }
    } else if (event_id == IP_EVENT_AP_STAIPASSIGNED) {
        const ip_event_ap_staipassigned_t *event = (const ip_event_ap_staipassigned_t *)event_data;
        if (event != NULL) {
            ESP_LOGI(TAG, "AP DHCP assigned IP " IPSTR " to " MACSTR,
                     IP2STR(&event->ip), MAC2STR(event->mac));
        }
    }
}

static void openmac_wifi_event_handler(void *arg, esp_event_base_t event_base,
                                       int32_t event_id, void *event_data) {
    (void)arg;
    if (event_base != WIFI_EVENT) {
        return;
    }

    switch (event_id) {
        case WIFI_EVENT_STA_START:
            if (s_sta_netif != NULL && s_netif_drivers[0] != NULL) {
                openmac_netif_set_mesh_active(false);
                if (!s_netif_drivers[0]->started) {
                    esp_netif_action_start(s_sta_netif, event_base, event_id, event_data);
                    s_netif_drivers[0]->started = true;
                }
            }
            ESP_LOGI(TAG, "WIFI_EVENT_STA_START");
            break;
        case WIFI_EVENT_STA_STOP:
            if (s_sta_netif != NULL && s_netif_drivers[0] != NULL && s_netif_drivers[0]->started) {
                esp_netif_action_stop(s_sta_netif, event_base, event_id, event_data);
                s_netif_drivers[0]->started = false;
            }
            ESP_LOGI(TAG, "WIFI_EVENT_STA_STOP");
            break;
        case WIFI_EVENT_STA_CONNECTED:
            if (event_data != NULL) {
                const wifi_event_sta_connected_t *ev = (const wifi_event_sta_connected_t *)event_data;
                ESP_LOGI(TAG, "WIFI_EVENT_STA_CONNECTED bssid=" MACSTR " ch=%u aid=%u auth=%d",
                         MAC2STR(ev->bssid), (unsigned)ev->channel, (unsigned)ev->aid, (int)ev->authmode);
            }
            break;
        case WIFI_EVENT_STA_DISCONNECTED:
            if (event_data != NULL) {
                const wifi_event_sta_disconnected_t *ev = (const wifi_event_sta_disconnected_t *)event_data;
                ESP_LOGW(TAG, "WIFI_EVENT_STA_DISCONNECTED bssid=" MACSTR " reason=%u rssi=%d",
                         MAC2STR(ev->bssid), (unsigned)ev->reason, (int)ev->rssi);
            }
            break;
        case WIFI_EVENT_AP_START:
            openmac_netif_set_mesh_active(false);
            ESP_LOGI(TAG, "WIFI_EVENT_AP_START");
            break;
        case WIFI_EVENT_AP_STOP:
            ESP_LOGI(TAG, "WIFI_EVENT_AP_STOP");
            break;
        case WIFI_EVENT_AP_STACONNECTED:
            if (event_data != NULL) {
                const wifi_event_ap_staconnected_t *ev = (const wifi_event_ap_staconnected_t *)event_data;
                ESP_LOGI(TAG, "WIFI_EVENT_AP_STACONNECTED mac=" MACSTR " aid=%u",
                         MAC2STR(ev->mac), (unsigned)ev->aid);
            }
            break;
        case WIFI_EVENT_AP_STADISCONNECTED:
            if (event_data != NULL) {
                const wifi_event_ap_stadisconnected_t *ev = (const wifi_event_ap_stadisconnected_t *)event_data;
                ESP_LOGI(TAG, "WIFI_EVENT_AP_STADISCONNECTED mac=" MACSTR " aid=%u reason=%u",
                         MAC2STR(ev->mac), (unsigned)ev->aid, (unsigned)ev->reason);
            }
            break;
        case WIFI_EVENT_SCAN_DONE:
            if (event_data != NULL) {
                const wifi_event_sta_scan_done_t *ev = (const wifi_event_sta_scan_done_t *)event_data;
                ESP_LOGI(TAG, "WIFI_EVENT_SCAN_DONE status=%lu count=%u",
                         (unsigned long)ev->status, (unsigned)ev->number);
            }
            break;
        default:
            break;
    }
}

void openmac_init_mac_addresses(void) {
    if (s_macs_inited) {
        return;
    }
    ESP_ERROR_CHECK(esp_read_mac(iface_1_mac_addr, ESP_MAC_WIFI_STA));
    ESP_ERROR_CHECK(esp_read_mac(iface_2_mac_addr, ESP_MAC_WIFI_SOFTAP));
    s_macs_inited = true;
    ESP_LOGI(TAG, "eFuse MACs: iface_1=" MACSTR ", iface_2=" MACSTR,
             MAC2STR(iface_1_mac_addr), MAC2STR(iface_2_mac_addr));
}

static esp_err_t openmac_netif_transmit(void *h, void *buffer, size_t len) {
    openmac_netif_driver_t *driver = (openmac_netif_driver_t *)h;
    if (driver == NULL) {
        return ESP_FAIL;
    }
    int slot = iface_to_slot(driver->interface_type);
    if (slot >= 0 && s_netif_drivers[slot] == driver) {
        ESP_LOGD(TAG, "netif tx vif=%d len=%u", (int)driver->interface_type, (unsigned)len);
        c_transmit_data_frame(driver->interface_type, buffer, len);
        return ESP_OK;
    }
    ESP_LOGE(TAG, "netif_tx: unknown driver handle %p", h);
    return ESP_FAIL;
}

static esp_err_t openmac_netif_transmit_wrap(void *h, void *buffer, size_t len, void *netstack_buf) {
    (void)netstack_buf;
    return openmac_netif_transmit(h, buffer, len);
}

void openmac_netif_set_mesh_active(bool active) {
    if (s_mesh_netif == NULL || s_netif_drivers[2] == NULL) {
        return;
    }
    if (active && !s_netif_drivers[2]->started) {
        esp_netif_action_start(s_mesh_netif, NULL, 0, NULL);
        s_netif_drivers[2]->started = true;
    } else if (!active && s_netif_drivers[2]->started) {
        openmac_ping_stop();
        esp_netif_action_disconnected(s_mesh_netif, NULL, 0, NULL);
        esp_netif_action_stop(s_mesh_netif, NULL, 0, NULL);
        s_netif_drivers[2]->started = false;
    }
}

void openmac_netif_up(rs_mac_interface_type_t interface) {
    int slot = iface_to_slot(interface);
    if (slot < 0 || s_netif_drivers[slot] == NULL || s_netif_drivers[slot]->base.netif == NULL) {
        ESP_LOGW(TAG, "trying to bring up inactive vif %d", (int)interface);
        return;
    }

    openmac_netif_driver_t *drv = s_netif_drivers[slot];
    if (!drv->started) {
        esp_netif_action_start(drv->base.netif, NULL, 0, NULL);
        drv->started = true;
    }
    esp_netif_action_connected(drv->base.netif, NULL, 0, NULL);
    ESP_LOGI(TAG, "netif vif %d link up", (int)interface);

    if (interface == MESH_1_MAC_INTERFACE_TYPE) {
        openmac_coex_set_mesh_connected(true);
    }
}

void openmac_netif_down(rs_mac_interface_type_t interface) {
    int slot = iface_to_slot(interface);
    if (slot < 0 || s_netif_drivers[slot] == NULL || s_netif_drivers[slot]->base.netif == NULL) {
        return;
    }

    openmac_netif_driver_t *drv = s_netif_drivers[slot];
    if (interface == MESH_1_MAC_INTERFACE_TYPE) {
        openmac_ping_stop();
        openmac_coex_set_mesh_connected(false);
    }
    if (interface == AP_2_MAC_INTERFACE_TYPE || interface == AP_1_MAC_INTERFACE_TYPE) {
        if (drv->started) {
            esp_netif_action_stop(drv->base.netif, NULL, 0, NULL);
            drv->started = false;
        }
    } else {
        esp_netif_action_disconnected(drv->base.netif, NULL, 0, NULL);
    }
    ESP_LOGI(TAG, "netif vif %d link down", (int)interface);
}

void openmac_netif_receive(rs_mac_interface_type_t interface, void *buffer, size_t len) {
    assert(buffer != NULL);

    int slot = iface_to_slot(interface);
    if (slot >= 0 && s_netif_drivers[slot] != NULL && s_netif_drivers[slot]->started) {
        ESP_LOGD(TAG, "netif rx vif=%d len=%u", (int)interface, (unsigned)len);
        esp_netif_receive(s_netif_drivers[slot]->base.netif, buffer, len, buffer);
        return;
    }
    openmac_wifi_deliver_rx_internal(interface, buffer, len);
}

static void openmac_free(void *h, void *buffer) {
    (void)h;
    c_recycle_mac_rx_frame(buffer);
}

static esp_err_t openmac_driver_start(esp_netif_t *esp_netif, void *args) {
    openmac_netif_driver_t *driver = (openmac_netif_driver_t *)args;
    driver->base.netif = esp_netif;
    esp_netif_driver_ifconfig_t driver_ifconfig = {
        .handle               = driver,
        .transmit             = openmac_netif_transmit,
        .transmit_wrap        = openmac_netif_transmit_wrap,
        .driver_free_rx_buffer = openmac_free,
    };

    return esp_netif_set_driver_config(esp_netif, &driver_ifconfig);
}

static openmac_netif_driver_t *openmac_create_if_driver(rs_mac_interface_type_t iface) {
    openmac_netif_driver_t *driver = calloc(1, sizeof(struct openmac_netif_driver));
    if (driver == NULL) {
        ESP_LOGE(TAG, "no memory to create wifi interface handle");
        return NULL;
    }
    driver->interface_type = iface;
    driver->base.post_attach = openmac_driver_start;
    return driver;
}

esp_err_t openmac_netif_start(void) {
    if (s_netifs_started) {
        return ESP_OK;
    }

    char hostname[32];
    snprintf(hostname, sizeof(hostname), "esp32-openmac-%02x%02x",
             iface_1_mac_addr[4], iface_1_mac_addr[5]);

    /* 1. STA netif (slot 0) */
    if (esp_netif_get_handle_from_ifkey("WIFI_STA_DEF") == NULL) {
        esp_netif_inherent_config_t base_cfg_sta = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
        base_cfg_sta.if_desc = "openmac_sta";
        esp_netif_config_t cfg_sta = {
            .base   = &base_cfg_sta,
            .driver = NULL,
            .stack  = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
        };
        s_sta_netif = esp_netif_new(&cfg_sta);
        assert(s_sta_netif);

        openmac_netif_driver_t *sta_drv = openmac_create_if_driver(STA_1_MAC_INTERFACE_TYPE);
        if (sta_drv == NULL) {
            return ESP_ERR_NO_MEM;
        }
        s_netif_drivers[0] = sta_drv;
        ESP_ERROR_CHECK(esp_netif_attach(s_sta_netif, sta_drv));
        ESP_ERROR_CHECK(esp_netif_set_hostname(s_sta_netif, hostname));
        ESP_ERROR_CHECK(esp_netif_set_mac(s_sta_netif, iface_1_mac_addr));
    }

    /* 2. AP netif with DHCP server (slot 1) */
#ifdef CONFIG_ESP_WIFI_SOFTAP_SUPPORT
    if (esp_netif_get_handle_from_ifkey("WIFI_AP_DEF") == NULL) {
        esp_netif_inherent_config_t base_cfg_ap = ESP_NETIF_INHERENT_DEFAULT_WIFI_AP();
        base_cfg_ap.if_desc = "openmac_ap";
        esp_netif_config_t cfg_ap = {
            .base   = &base_cfg_ap,
            .driver = NULL,
            .stack  = ESP_NETIF_NETSTACK_DEFAULT_WIFI_AP,
        };
        s_ap_netif = esp_netif_new(&cfg_ap);
        assert(s_ap_netif);

        openmac_netif_driver_t *ap_drv = openmac_create_if_driver(AP_2_MAC_INTERFACE_TYPE);
        if (ap_drv == NULL) {
            return ESP_ERR_NO_MEM;
        }
        s_netif_drivers[1] = ap_drv;
        ESP_ERROR_CHECK(esp_netif_attach(s_ap_netif, ap_drv));
        ESP_ERROR_CHECK(esp_netif_set_hostname(s_ap_netif, "esp32-open-mac-ap"));
        ESP_ERROR_CHECK(esp_netif_set_mac(s_ap_netif, iface_2_mac_addr));
    }
#endif

    /* 3. Mesh netif (slot 2) */
    if (esp_netif_get_handle_from_ifkey("OPENMAC_MESH") == NULL) {
        esp_netif_inherent_config_t base_cfg_mesh = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
        base_cfg_mesh.if_key = "OPENMAC_MESH";
        base_cfg_mesh.if_desc = "openmac_mesh";
        esp_netif_config_t cfg_mesh = {
            .base   = &base_cfg_mesh,
            .driver = NULL,
            .stack  = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
        };
        s_mesh_netif = esp_netif_new(&cfg_mesh);
        assert(s_mesh_netif);

        openmac_netif_driver_t *mesh_drv = openmac_create_if_driver(MESH_1_MAC_INTERFACE_TYPE);
        if (mesh_drv == NULL) {
            return ESP_ERR_NO_MEM;
        }
        s_netif_drivers[2] = mesh_drv;
        ESP_ERROR_CHECK(esp_netif_attach(s_mesh_netif, mesh_drv));
        ESP_ERROR_CHECK(esp_netif_set_hostname(s_mesh_netif, hostname));
        ESP_ERROR_CHECK(esp_netif_set_mac(s_mesh_netif, iface_1_mac_addr));

#if CONFIG_OPENMAC_MESH_STATIC_IP
        esp_netif_dhcpc_stop(s_mesh_netif);
        esp_netif_ip_info_t ip_info = {0};
        ip_info.ip.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_IP);
        ip_info.netmask.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_NETMASK);
        ip_info.gw.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_GATEWAY);
        ESP_ERROR_CHECK(esp_netif_set_ip_info(s_mesh_netif, &ip_info));
        ESP_LOGI(TAG, "mesh netif static IP: %s (gw %s, mask %s)",
                 CONFIG_OPENMAC_MESH_IP, CONFIG_OPENMAC_MESH_GATEWAY, CONFIG_OPENMAC_MESH_NETMASK);
#else
        ESP_LOGI(TAG, "mesh netif using DHCP client");
#endif
    }

    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               &openmac_ip_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP,
                                               &openmac_ip_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_AP_STAIPASSIGNED,
                                               &openmac_ip_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                               &openmac_wifi_event_handler, NULL));

#if CONFIG_OPENMAC_MODE_MESH
    openmac_netif_set_mesh_active(true);
#endif
    s_netifs_started = true;
    return ESP_OK;
}

void openmac_netif_print_status(void) {
    esp_netif_ip_info_t ip = {0};
    if (s_mesh_netif && s_netif_drivers[2] && s_netif_drivers[2]->started) {
        esp_netif_get_ip_info(s_mesh_netif, &ip);
        printf("mesh netif: up=%d ip=" IPSTR " gw=" IPSTR "\n",
               (int)esp_netif_is_netif_up(s_mesh_netif), IP2STR(&ip.ip), IP2STR(&ip.gw));
    }
    if (s_sta_netif && s_netif_drivers[0] && s_netif_drivers[0]->started) {
        esp_netif_get_ip_info(s_sta_netif, &ip);
        printf("sta netif:  up=%d ip=" IPSTR " gw=" IPSTR "\n",
               (int)esp_netif_is_netif_up(s_sta_netif), IP2STR(&ip.ip), IP2STR(&ip.gw));
    }
    if (s_ap_netif && s_netif_drivers[1] && s_netif_drivers[1]->started) {
        esp_netif_get_ip_info(s_ap_netif, &ip);
        printf("ap netif:   up=%d ip=" IPSTR "\n",
               (int)esp_netif_is_netif_up(s_ap_netif), IP2STR(&ip.ip));
    }
}

esp_err_t openmac_mesh_set_dhcp(bool enable) {
    if (!s_mesh_netif) {
        return ESP_ERR_INVALID_STATE;
    }
    if (enable) {
        esp_netif_ip_info_t zero = {0};
        (void)esp_netif_dhcpc_stop(s_mesh_netif);
        (void)esp_netif_set_ip_info(s_mesh_netif, &zero);
        esp_err_t err = esp_netif_dhcpc_start(s_mesh_netif);
        if (err == ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED) {
            err = ESP_OK;
        }
        return err;
    }
    esp_err_t err = esp_netif_dhcpc_stop(s_mesh_netif);
    if (err == ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED) {
        err = ESP_OK;
    }
    return err;
}

esp_err_t openmac_mesh_set_static_ip(const char *ip_str, const char *mask_str, const char *gw_str) {
    if (!s_mesh_netif) {
        return ESP_ERR_INVALID_STATE;
    }
    if (!ip_str || !mask_str || !gw_str) {
        return ESP_ERR_INVALID_ARG;
    }
    ip4_addr_t ip = {0};
    ip4_addr_t mask = {0};
    ip4_addr_t gw = {0};
    if (!ip4addr_aton(ip_str, &ip) || !ip4addr_aton(mask_str, &mask) || !ip4addr_aton(gw_str, &gw)) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = esp_netif_dhcpc_stop(s_mesh_netif);
    if (err != ESP_OK && err != ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED) {
        return err;
    }
    esp_netif_ip_info_t ip_info = {0};
    ip_info.ip.addr = ip.addr;
    ip_info.netmask.addr = mask.addr;
    ip_info.gw.addr = gw.addr;
    return esp_netif_set_ip_info(s_mesh_netif, &ip_info);
}
