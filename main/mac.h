#pragma once

#include "esp_err.h"
#include "80211_mac_interface.h"

void openmac_init_mac_addresses(void);
esp_err_t openmac_netif_start(void);
void openmac_netif_up(rs_mac_interface_type_t interface);
void openmac_netif_down(rs_mac_interface_type_t interface);
void openmac_netif_receive(rs_mac_interface_type_t interface, void *buffer, size_t len);
