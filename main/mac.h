#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "80211_mac_interface.h"

void openmac_init_mac_addresses(void);
esp_err_t openmac_netif_start(void);
void openmac_netif_up(rs_mac_interface_type_t interface);
void openmac_netif_down(rs_mac_interface_type_t interface);
void openmac_netif_receive(rs_mac_interface_type_t interface, void *buffer, size_t len);
void openmac_netif_set_mesh_active(bool active);
esp_err_t openmac_ping_host(const char *target_ip, uint32_t count, uint32_t interval_ms);
void openmac_ping_stop(void);
void openmac_netif_print_status(void);
esp_err_t openmac_mesh_set_dhcp(bool enable);
esp_err_t openmac_mesh_set_static_ip(const char *ip_str, const char *mask_str, const char *gw_str);
