/*
 * Minimal host-test stub for sdkconfig.h
 */
#pragma once

#if !defined(CONFIG_IDF_TARGET_ESP32) && !defined(CONFIG_IDF_TARGET_ESP32S3)
#define CONFIG_IDF_TARGET_ESP32S3 1
#endif

#define CONFIG_ESP_PHY_MAX_TX_POWER 20
#define CONFIG_ESP_PHY_ENABLE_USB 1
#define CONFIG_APP_NO_BLOBS 1
#define CONFIG_LOG_DEFAULT_LEVEL 3
#define CONFIG_ESP_WIFI_ENABLE_WPA3_SAE 1
#define CONFIG_OPENMAC_HT_ENABLE 1
#define CONFIG_OPENMAC_AMPDU_ENABLE 1
#define CONFIG_OPENMAC_HW_CRYPTO_ENABLE 1
#define CONFIG_OPENMAC_MESH_CHANNEL 1
#define CONFIG_OPENMAC_MESH_ID "openmac-mesh"
#define CONFIG_OPENMAC_MESH_SAE_ENABLE 1
#define CONFIG_OPENMAC_MESH_H2E 1
#define CONFIG_OPENMAC_MESH_PMF_ENABLE 1

#if defined(PHY_S3_HOST_MMIO) || defined(PHY_ESP32_HOST_MMIO)
#include <stdint.h>

uint32_t phy_host_reg_read(uintptr_t addr);
void phy_host_reg_write(uintptr_t addr, uint32_t val);

#define PHY_REG_READ(addr)       phy_host_reg_read((uintptr_t)(addr))
#define PHY_REG_WRITE(addr, val) phy_host_reg_write((uintptr_t)(addr), (uint32_t)(val))
#endif

#ifdef OPENMAC_HW_HOST_MMIO
#include <stdint.h>

volatile uint32_t *openmac_host_mmio_ptr(uintptr_t addr);
#define _MMIO_ADDR(mem_addr)  openmac_host_mmio_ptr((uintptr_t)(mem_addr))
#define _MMIO_DWORD(mem_addr) (*openmac_host_mmio_ptr((uintptr_t)(mem_addr)))
#endif
