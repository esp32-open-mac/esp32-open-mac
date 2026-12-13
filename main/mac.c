#include <stdio.h>
#include <string.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_defaults.h"
#include "lwip/inet.h"
#include "lwip/ip_addr.h"
#include "ping/ping_sock.h"

#include "coex.h"
#include "hardware.h"
#include "mac.h"
#include "80211_mac_interface.h"

static const char *TAG = "mac";

typedef struct openmac_netif_driver {
    esp_netif_driver_base_t base;
    rs_mac_interface_type_t interface_type;
} openmac_netif_driver_t;

static openmac_netif_driver_t *active_interfaces[NUM_VIRTUAL_INTERFACES] = {0};

#if CONFIG_OPENMAC_MODE_MESH
static esp_netif_t *s_mesh_netif = NULL;
static esp_ping_handle_t s_ping_hdl = NULL;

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

    ESP_LOGI(TAG, "mesh ping reply: %lu bytes from %s icmp_seq=%u ttl=%u time=%lu ms",
             (unsigned long)recv_len, ipaddr_ntoa(&target_addr),
             (unsigned)seqno, (unsigned)ttl, (unsigned long)elapsed_time);
}

static void openmac_ping_on_timeout(esp_ping_handle_t hdl, void *args) {
    (void)args;
    uint16_t seqno = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    ESP_LOGW(TAG, "mesh ping timeout: icmp_seq=%u", (unsigned)seqno);
}

static void openmac_ping_on_end(esp_ping_handle_t hdl, void *args) {
    (void)args;
    uint32_t transmitted = 0;
    uint32_t received = 0;
    uint32_t total_time_ms = 0;

    esp_ping_get_profile(hdl, ESP_PING_PROF_REQUEST, &transmitted, sizeof(transmitted));
    esp_ping_get_profile(hdl, ESP_PING_PROF_REPLY, &received, sizeof(received));
    esp_ping_get_profile(hdl, ESP_PING_PROF_DURATION, &total_time_ms, sizeof(total_time_ms));

    ESP_LOGI(TAG, "mesh ping summary: tx=%lu rx=%lu time=%lu ms",
             (unsigned long)transmitted, (unsigned long)received,
             (unsigned long)total_time_ms);
}

static void openmac_ping_stop(void) {
    if (s_ping_hdl != NULL) {
        esp_ping_stop(s_ping_hdl);
        esp_ping_delete_session(s_ping_hdl);
        s_ping_hdl = NULL;
    }
}

static void openmac_ping_start(void) {
    if (CONFIG_OPENMAC_MESH_PING_TARGET[0] == '\0') {
        return;
    }

    openmac_ping_stop();

    ip_addr_t target;
    memset(&target, 0, sizeof(target));
    if (ipaddr_aton(CONFIG_OPENMAC_MESH_PING_TARGET, &target) == 0) {
        ESP_LOGE(TAG, "invalid mesh ping target: %s", CONFIG_OPENMAC_MESH_PING_TARGET);
        return;
    }

    esp_ping_config_t cfg = ESP_PING_DEFAULT_CONFIG();
    cfg.target_addr = target;
    cfg.count = CONFIG_OPENMAC_MESH_PING_COUNT;
    cfg.interval_ms = CONFIG_OPENMAC_MESH_PING_INTERVAL_MS;
    cfg.timeout_ms = 2000;
    cfg.data_size = 64;
    cfg.task_stack_size = 4096;
    cfg.task_prio = 5;

    if (s_mesh_netif != NULL) {
        int idx = esp_netif_get_netif_impl_index(s_mesh_netif);
        if (idx > 0) {
            cfg.interface = (uint32_t)idx;
        }
    }

    esp_ping_callbacks_t cbs = {
        .cb_args = NULL,
        .on_ping_success = openmac_ping_on_success,
        .on_ping_timeout = openmac_ping_on_timeout,
        .on_ping_end = openmac_ping_on_end,
    };

    esp_err_t err = esp_ping_new_session(&cfg, &cbs, &s_ping_hdl);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ping_new_session failed: %s", esp_err_to_name(err));
        s_ping_hdl = NULL;
        return;
    }
    err = esp_ping_start(s_ping_hdl);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ping_start failed: %s", esp_err_to_name(err));
        esp_ping_delete_session(s_ping_hdl);
        s_ping_hdl = NULL;
        return;
    }
    ESP_LOGI(TAG, "started mesh ping to %s (count=%d, interval=%d ms)",
             CONFIG_OPENMAC_MESH_PING_TARGET,
             CONFIG_OPENMAC_MESH_PING_COUNT,
             CONFIG_OPENMAC_MESH_PING_INTERVAL_MS);
}

static void openmac_mesh_ip_event_handler(void *arg, esp_event_base_t event_base,
                                          int32_t event_id, void *event_data) {
    (void)arg;
    if (event_base != IP_EVENT) {
        return;
    }
    if (event_id == IP_EVENT_STA_GOT_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        if (event == NULL || event->esp_netif != s_mesh_netif) {
            return;
        }
        esp_netif_dns_info_t dns_info = {0};
        esp_netif_get_dns_info(s_mesh_netif, ESP_NETIF_DNS_MAIN, &dns_info);
        ESP_LOGI(TAG, "mesh got IP: " IPSTR " mask " IPSTR " gw " IPSTR " dns " IPSTR,
                 IP2STR(&event->ip_info.ip),
                 IP2STR(&event->ip_info.netmask),
                 IP2STR(&event->ip_info.gw),
                 IP2STR(&dns_info.ip.u_addr.ip4));
        openmac_ping_start();
    } else if (event_id == IP_EVENT_STA_LOST_IP) {
        const ip_event_got_ip_t *event = (const ip_event_got_ip_t *)event_data;
        if (event != NULL && event->esp_netif != s_mesh_netif) {
            return;
        }
        ESP_LOGW(TAG, "mesh lost IP");
        openmac_ping_stop();
    }
}
#endif

void openmac_init_mac_addresses(void) {
    ESP_ERROR_CHECK(esp_read_mac(iface_1_mac_addr, ESP_MAC_WIFI_STA));
    ESP_ERROR_CHECK(esp_read_mac(iface_2_mac_addr, ESP_MAC_WIFI_SOFTAP));
    ESP_LOGI(TAG, "eFuse MACs: iface_1=" MACSTR ", iface_2=" MACSTR,
             MAC2STR(iface_1_mac_addr), MAC2STR(iface_2_mac_addr));
}

static esp_err_t openmac_netif_transmit(void *h, void *buffer, size_t len) {
    openmac_netif_driver_t *driver = (openmac_netif_driver_t *)h;

    for (int i = 0; i < NUM_VIRTUAL_INTERFACES; i++) {
        if (active_interfaces[i] != NULL && active_interfaces[i] == driver) {
            ESP_LOGD(TAG, "netif tx vif=%d len=%u", (int)driver->interface_type, (unsigned)len);
            c_transmit_data_frame(active_interfaces[i]->interface_type, buffer, len);
            return ESP_OK;
        }
    }
    ESP_LOGE(TAG, "netif_tx: failed to find vif for handle %p", h);
    return ESP_FAIL;
}

static esp_err_t openmac_netif_transmit_wrap(void *h, void *buffer, size_t len, void *netstack_buf) {
    (void)netstack_buf;
    return openmac_netif_transmit(h, buffer, len);
}

void openmac_netif_up(rs_mac_interface_type_t interface) {
    for (int i = 0; i < NUM_VIRTUAL_INTERFACES; i++) {
        if (active_interfaces[i] != NULL && active_interfaces[i]->interface_type == interface) {
            esp_netif_action_connected(active_interfaces[i]->base.netif, NULL, 0, NULL);
            ESP_LOGI(TAG, "netif vif %d link up", (int)interface);
#if CONFIG_OPENMAC_MODE_MESH
            if (interface == MESH_1_MAC_INTERFACE_TYPE) {
                openmac_coex_set_mesh_connected(true);
            }
#endif
            return;
        }
    }
    ESP_LOGE(TAG, "trying to bring up vif %d but not active", (int)interface);
}

void openmac_netif_down(rs_mac_interface_type_t interface) {
    for (int i = 0; i < NUM_VIRTUAL_INTERFACES; i++) {
        if (active_interfaces[i] != NULL && active_interfaces[i]->interface_type == interface) {
#if CONFIG_OPENMAC_MODE_MESH
            if (interface == MESH_1_MAC_INTERFACE_TYPE) {
                openmac_ping_stop();
                openmac_coex_set_mesh_connected(false);
            }
#endif
            esp_netif_action_disconnected(active_interfaces[i]->base.netif, NULL, 0, NULL);
            ESP_LOGI(TAG, "netif vif %d link down", (int)interface);
            return;
        }
    }
    ESP_LOGE(TAG, "trying to bring down vif %d but not active", (int)interface);
}

void openmac_netif_receive(rs_mac_interface_type_t interface, void *buffer, size_t len) {
    assert(buffer != NULL);

    for (int i = 0; i < NUM_VIRTUAL_INTERFACES; i++) {
        if (active_interfaces[i] != NULL && active_interfaces[i]->interface_type == interface) {
            ESP_LOGD(TAG, "netif rx vif=%d len=%u", (int)interface, (unsigned)len);
            esp_netif_receive(active_interfaces[i]->base.netif, buffer, len, buffer);
            return;
        }
    }
    ESP_LOGW(TAG, "received frame for inactive vif %d", (int)interface);
    c_recycle_mac_rx_frame(buffer);
}

static void openmac_free(void *h, void *buffer) {
    (void)h;
    c_recycle_mac_rx_frame(buffer);
}

static esp_err_t openmac_driver_start(esp_netif_t *esp_netif, void *args) {
    openmac_netif_driver_t *driver = (openmac_netif_driver_t *)args;
    driver->base.netif = esp_netif;
    esp_netif_driver_ifconfig_t driver_ifconfig = {
        .handle = driver,
        .transmit = openmac_netif_transmit,
        .transmit_wrap = openmac_netif_transmit_wrap,
        .driver_free_rx_buffer = openmac_free,
    };

    return esp_netif_set_driver_config(esp_netif, &driver_ifconfig);
}

static openmac_netif_driver_t *openmac_create_if_driver(void) {
    openmac_netif_driver_t *driver = calloc(1, sizeof(struct openmac_netif_driver));
    if (driver == NULL) {
        ESP_LOGE(TAG, "no memory to create wifi interface handle");
        return NULL;
    }
    driver->base.post_attach = openmac_driver_start;
    return driver;
}

esp_err_t openmac_netif_start(void) {
#if CONFIG_OPENMAC_MODE_MESH
    esp_netif_inherent_config_t base_cfg_mesh = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
    base_cfg_mesh.if_desc = "openmac_mesh";

    esp_netif_config_t cfg_mesh = {
        .base = &base_cfg_mesh,
        .driver = NULL,
        .stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
    };

    esp_netif_t *netif_mesh = esp_netif_new(&cfg_mesh);
    assert(netif_mesh);
    s_mesh_netif = netif_mesh;

    openmac_netif_driver_t *driver = openmac_create_if_driver();
    if (driver == NULL) {
        return ESP_FAIL;
    }

    driver->interface_type = MESH_1_MAC_INTERFACE_TYPE;
    active_interfaces[0] = driver;

    ESP_ERROR_CHECK(esp_netif_attach(netif_mesh, driver));
    char hostname[32];
    snprintf(hostname, sizeof(hostname), "esp32-openmac-%02x%02x",
             iface_1_mac_addr[4], iface_1_mac_addr[5]);
    ESP_ERROR_CHECK(esp_netif_set_hostname(netif_mesh, hostname));
    ESP_ERROR_CHECK(esp_netif_set_mac(netif_mesh, iface_1_mac_addr));

#if CONFIG_OPENMAC_MESH_STATIC_IP
    esp_netif_dhcpc_stop(netif_mesh);
    esp_netif_ip_info_t ip_info = {0};
    ip_info.ip.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_IP);
    ip_info.netmask.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_NETMASK);
    ip_info.gw.addr = ipaddr_addr(CONFIG_OPENMAC_MESH_GATEWAY);
    ESP_ERROR_CHECK(esp_netif_set_ip_info(netif_mesh, &ip_info));
    ESP_LOGI(TAG, "mesh netif static IP: %s (gw %s, mask %s)",
             CONFIG_OPENMAC_MESH_IP, CONFIG_OPENMAC_MESH_GATEWAY, CONFIG_OPENMAC_MESH_NETMASK);
#else
    ESP_LOGI(TAG, "mesh netif using DHCP client");
#endif

    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                               &openmac_mesh_ip_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP,
                                               &openmac_mesh_ip_event_handler, NULL));
    esp_netif_action_start(netif_mesh, NULL, 0, NULL);
#else
    { /* STA mode */
        esp_netif_inherent_config_t base_cfg_sta = ESP_NETIF_INHERENT_DEFAULT_WIFI_STA();
        base_cfg_sta.if_desc = "openmac_sta";

        esp_netif_config_t cfg_sta = {
            .base = &base_cfg_sta,
            .driver = NULL,
            .stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_STA,
        };

        esp_netif_t *netif_openmac_sta = esp_netif_new(&cfg_sta);
        assert(netif_openmac_sta);

        openmac_netif_driver_t *driver = openmac_create_if_driver();
        if (driver == NULL) {
            return ESP_FAIL;
        }

        driver->interface_type = STA_1_MAC_INTERFACE_TYPE;
        active_interfaces[0] = driver;

        ESP_ERROR_CHECK(esp_netif_attach(netif_openmac_sta, driver));
        ESP_ERROR_CHECK(esp_netif_set_hostname(netif_openmac_sta, "esp32-open-mac"));
        ESP_ERROR_CHECK(esp_netif_set_mac(netif_openmac_sta, iface_1_mac_addr));
        esp_netif_action_start(netif_openmac_sta, NULL, 0, NULL);
    }
    { /* AP mode */
        esp_netif_inherent_config_t base_cfg_ap = ESP_NETIF_INHERENT_DEFAULT_WIFI_AP();
        base_cfg_ap.if_desc = "openmac_ap";

        esp_netif_config_t cfg_ap = {
            .base = &base_cfg_ap,
            .driver = NULL,
            .stack = ESP_NETIF_NETSTACK_DEFAULT_WIFI_AP,
        };

        esp_netif_t *netif_openmac_ap = esp_netif_new(&cfg_ap);
        assert(netif_openmac_ap);

        openmac_netif_driver_t *driver = openmac_create_if_driver();
        if (driver == NULL) {
            return ESP_FAIL;
        }

        driver->interface_type = AP_2_MAC_INTERFACE_TYPE;
        active_interfaces[1] = driver;

        ESP_ERROR_CHECK(esp_netif_attach(netif_openmac_ap, driver));
        ESP_ERROR_CHECK(esp_netif_set_hostname(netif_openmac_ap, "esp32-open-mac-ap"));
        ESP_ERROR_CHECK(esp_netif_set_mac(netif_openmac_ap, iface_2_mac_addr));
        esp_netif_action_start(netif_openmac_ap, NULL, 0, NULL);
    }
#endif
    return ESP_OK;
}
