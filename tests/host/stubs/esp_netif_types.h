#pragma once

#include <stdint.h>
#include "esp_err.h"

typedef struct esp_netif_obj esp_netif_t;

typedef struct {
    int reserved;
} esp_netif_inherent_config_t;

typedef struct {
    uint8_t mac[6];
    struct {
        uint32_t addr;
    } ip;
} esp_netif_pair_mac_ip_t;

typedef esp_err_t (*esp_netif_receive_t)(esp_netif_t *esp_netif, void *buffer, size_t len, void *eb);
