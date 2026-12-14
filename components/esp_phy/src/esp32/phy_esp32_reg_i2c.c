/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_private/phy_esp32_rom.h"

/* ==========================================================================
 * 1. Version & Debug Helpers
 * ========================================================================== */

static DRAM_ATTR char s_phy_esp32_version_str[40];

char *get_phy_version_str(void)
{
    snprintf(s_phy_esp32_version_str, sizeof(s_phy_esp32_version_str), "%u,%s,%s,%s",
             (unsigned int)(phy_get_rf_cal_version() & 0xffffu),
             "open-esp32", __DATE__, __TIME__);
    return s_phy_esp32_version_str;
}

uint16_t phy_get_vdd33(void)
{
    uint32_t crit = phy_enter_critical();
    uint16_t vdd = rom_phy_get_vdd33();
    phy_exit_critical(crit);
    g_phy_esp32_state.vdd33 = vdd;
    return vdd;
}

/* ==========================================================================
 * 2. Analogue I2C Bus Accessors (with critical-section protection)
 * ========================================================================== */

uint8_t phy_esp32_i2c_read(uint8_t block, uint8_t host_id, uint8_t reg)
{
    uint32_t crit = phy_enter_critical();
    phy_i2c_enter_critical();
    uint8_t val = rom_i2c_readReg(block, host_id, reg);
    phy_i2c_exit_critical();
    phy_exit_critical(crit);
    return val;
}

void phy_esp32_i2c_write(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t data)
{
    uint32_t crit = phy_enter_critical();
    phy_i2c_enter_critical();
    rom_i2c_writeReg(block, host_id, reg, data);
    phy_i2c_exit_critical();
    phy_exit_critical(crit);
}

uint8_t phy_esp32_i2c_read_mask(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t msb, uint8_t lsb)
{
    uint32_t crit = phy_enter_critical();
    phy_i2c_enter_critical();
    uint8_t val = rom_i2c_readReg_Mask(block, host_id, reg, msb, lsb);
    phy_i2c_exit_critical();
    phy_exit_critical(crit);
    return val;
}

void phy_esp32_i2c_write_mask(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t msb, uint8_t lsb, uint8_t data)
{
    uint32_t crit = phy_enter_critical();
    phy_i2c_enter_critical();
    rom_i2c_writeReg_Mask(block, host_id, reg, msb, lsb, data);
    phy_i2c_exit_critical();
    phy_exit_critical(crit);
}

/* ==========================================================================
 * 3. AGC, Wi-Fi BB Enable, Coex, Antenna, and Register Retention
 * ========================================================================== */

IRAM_ATTR void disable_wifi_agc(void)
{
    rom_phy_disable_agc();
}

IRAM_ATTR void enable_wifi_agc(void)
{
    rom_phy_enable_agc();
}

IRAM_ATTR void phy_wifi_enable_set(uint8_t enable)
{
    if (enable != 0u) {
        PHY_DPORT_SET_BITS(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x00000002u);
    } else {
        PHY_DPORT_CLR_BITS(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x00000002u);
    }
}

void coex_bt_high_prio(void)
{
#if CONFIG_BT_ENABLED
    /* When Bluetooth coexistence is enabled, raise BT baseband arbitration priority */
    PHY_DPORT_SET_BITS(PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG, 0x00000001u);
#endif
}

void phy_set_wifi_mode_only(bool wifi_only)
{
    g_phy_esp32_state.wifi_only = wifi_only;
}

void ant_dft_cfg(bool default_ant)
{
    PHY_REG_CLR_SET_BITS(PHY_ESP32_BB_AGC_ANT_CTRL, 0x00000800u,
                         ((uint32_t)(default_ant ? 1u : 0u)) << 11);
}

void ant_tx_cfg(uint8_t ant0)
{
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_TX0_CTRL, 0x00ffff00u,
                         ((uint32_t)ant0 << 8) | ((uint32_t)ant0 << 16));
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_TX1_CTRL, 0xff000000u, (uint32_t)ant0 << 24);
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_BT0_CTRL, 0x000000ffu, (uint32_t)ant0);
}

void ant_rx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1)
{
    PHY_REG_CLR_SET_BITS(PHY_ESP32_BB_AGC_ANT_CTRL, 0x0000000au,
                         (((uint32_t)(auto_en ? 1u : 0u)) << 1) |
                         (((uint32_t)(auto_en ? 1u : 0u)) << 3));
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_TX0_CTRL, 0xff000000u, (uint32_t)ant0 << 24);
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_TX1_CTRL, 0x00ffffffu,
                         (uint32_t)ant0 | ((uint32_t)ant1 << 8) | ((uint32_t)ant1 << 16));
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_BT0_CTRL, 0xffffff00u,
                         ((uint32_t)ant0 << 8) | ((uint32_t)ant0 << 16) | ((uint32_t)ant1 << 24));
    PHY_REG_CLR_SET_BITS(PHY_ESP32_FE_ANT_BT1_CTRL, 0x000000ffu, (uint32_t)ant1);
}

IRAM_ATTR uint8_t phy_dig_reg_backup(bool backup_en, uint32_t *mem_addr)
{
    static DRAM_ATTR const uint32_t dig_regs[PHY_ESP32_DIG_REG_COUNT] = {
        0x3ff5cd0cu, 0x3ff5cc0cu, 0x3ff5cd08u, 0x3ff5cd04u,
        0x3ff5c074u, 0x3ff5c11cu, 0x3ff460b0u, 0x3ff460b4u,
        0x3ff460b8u, 0x3ff460bcu, 0x3ff5c860u, 0x3ff5c87cu,
        0x3ff5c02cu, 0x3ff5c018u, 0x3ff5c01cu, 0x3ff5c010u,
        0x3ff5c014u, 0x3ff5c044u, 0x3ff5c108u, 0x3ff5c0ccu,
        0x3ff5c124u
    };

    if (mem_addr == NULL) {
        return 0u;
    }
    if (backup_en) {
        for (size_t i = 0; i < PHY_ESP32_DIG_REG_COUNT; i++) {
            mem_addr[i] = PHY_REG_READ(dig_regs[i]);
        }
    } else {
        for (size_t i = 0; i < PHY_ESP32_DIG_REG_COUNT; i++) {
            PHY_REG_WRITE(dig_regs[i], mem_addr[i]);
        }
    }
    return (uint8_t)PHY_ESP32_DIG_REG_COUNT;
}

IRAM_ATTR void phy_freq_mem_backup(bool backup_en, uint32_t *mem)
{
    if (mem == NULL) {
        return;
    }
    if (backup_en) {
        rom_rtc_mem_backup(1u, mem);
    } else {
        rom_rtc_mem_recovery(1u, mem);
    }
}

/* ==========================================================================
 * 4. ESP32 Front-End / Baseband Power & Register Bring-Up
 * ========================================================================== */

IRAM_ATTR void phy_esp32_fe_bb_init(void)
{
    /* Ensure BBPLL and APLL internal I2C buses are enabled */
    PHY_REG_CLR_BITS(PHY_ESP32_ANA_CONFIG_REG, PHY_ESP32_I2C_BBPLL_MASK | PHY_ESP32_I2C_APLL_MASK);

    /* Initialise PBUS sequence memory and baseband/RF front-end state */
    rom_set_pbus_mem();
    rom_chip_v7_rx_init();
    rom_chip_v7_tx_init();
    if (!g_phy_esp32_state.wifi_only) {
        rom_chip_v7_bt_init();
    }
    rom_tx_pwctrl_bg_init();
    rom_noise_floor_auto_set();
}

IRAM_ATTR void phy_esp32_xpd_rf(void)
{
    rom_phy_disable_agc();
    phy_wifi_enable_set(0u);
    rom_pbus_debugmode();
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_off();
    rom_pbus_workmode();
}
