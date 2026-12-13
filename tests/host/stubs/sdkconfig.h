/*
 * Minimal host-test stub for sdkconfig.h
 */
#pragma once

#define CONFIG_IDF_TARGET_ESP32S3 1
#define CONFIG_ESP_PHY_MAX_TX_POWER 20
#define CONFIG_ESP_PHY_ENABLE_USB 1
#define CONFIG_APP_NO_BLOBS 1

#ifdef PHY_S3_HOST_MMIO
#include <stdint.h>

uint32_t phy_host_reg_read(uintptr_t addr);
void phy_host_reg_write(uintptr_t addr, uint32_t val);

#define PHY_REG_READ(addr)       phy_host_reg_read((uintptr_t)(addr))
#define PHY_REG_WRITE(addr, val) phy_host_reg_write((uintptr_t)(addr), (uint32_t)(val))
#endif
