/*
 * Minimal host-test stub for esp_phy_init.h
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "sdkconfig.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t params[128];
} esp_phy_init_data_t;

typedef enum {
    PHY_MODEM_WIFI       = 1,
    PHY_MODEM_BT         = 2,
    PHY_MODEM_IEEE802154 = 4,
    PHY_MODEM_MAX,
} esp_phy_modem_t;

typedef struct {
    uint8_t version[4];
    uint8_t mac[6];
    uint8_t opaque[1894];
} esp_phy_calibration_data_t;

typedef enum {
    PHY_RF_CAL_PARTIAL = 0x00000000,
    PHY_RF_CAL_NONE    = 0x00000001,
    PHY_RF_CAL_FULL    = 0x00000002,
} esp_phy_calibration_mode_t;

char *get_phy_version_str(void);
void phy_init_param_set(uint8_t param);
void phy_wifi_enable_set(uint8_t enable);

#ifdef __cplusplus
}
#endif
