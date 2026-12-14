/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_private/phy_esp32_rom.h"

/* ==========================================================================
 * Global ESP32 PHY State (resident in DRAM via linker.lf)
 * ========================================================================== */

static const uint8_t s_esp32_default_pwr_limit[14] = {
    80, 80, 80, 76, 76, 72, 76, 72, 72, 68, 74, 70, 70, 66
};

DRAM_ATTR phy_esp32_state_t g_phy_esp32_state = {
    .rom_funcs    = NULL,
    .cur_chan     = 1u,
    .cur_bw       = 0u,
    .xtal_freq    = 0u,
    .combo_module = 0u,
    .wifi_only    = false,
    .cal_done     = false,
    .rf_enabled   = false,
    .most_tpw     = 80,
    .freq_offset  = 0,
    .noisefloor   = -384,
    .vdd33        = 3300u,
    .tx_pwr_limit = { 80, 80, 80, 76, 76, 72, 76, 72, 72, 68, 74, 70, 70, 66 },
};

/* ==========================================================================
 * ROM Binding, Calibration Version, & Parameter Setup
 * ========================================================================== */

void phy_get_romfunc_addr(void)
{
    phy_esp32_rom_funcs_t *funcs = phy_get_romfuncs();
    g_phy_esp32_state.rom_funcs = funcs;
    if (rom_phyFuns == NULL) {
        rom_phyFuns = &g_phyFuns_instance;
    }
}

uint32_t phy_get_rf_cal_version(void)
{
    uint32_t ver = PHY_ESP32_CAL_DATA_VERSION;
    if (g_phy_esp32_state.wifi_only) {
        ver |= (1u << 16);
    }
    return ver;
}

void phy_init_param_set(uint8_t param)
{
    g_phy_esp32_state.combo_module = param & 1u;
}

int register_chipv7_phy_init_param(const esp_phy_init_data_t *init_data)
{
    if (init_data == NULL) {
        return -1;
    }

    g_phy_esp32_state.xtal_freq = init_data->params[1];
    for (size_t i = 0; i < 14u; i++) {
        uint8_t limit = init_data->params[2u + i];
        uint8_t max_lim = s_esp32_default_pwr_limit[i];
        g_phy_esp32_state.tx_pwr_limit[i] = (limit <= max_lim) ? limit : max_lim;
    }
    g_phy_esp32_state.most_tpw = (int8_t)g_phy_esp32_state.tx_pwr_limit[0];
    return 0;
}

/* ==========================================================================
 * Main ESP32 PHY Registration, Calibration, Wakeup, and Shutdown
 * ========================================================================== */

int register_chipv7_phy(const esp_phy_init_data_t *init_data,
                        esp_phy_calibration_data_t *cal_data,
                        esp_phy_calibration_mode_t cal_mode)
{
    phy_get_romfunc_addr();

    if (init_data != NULL) {
        (void)register_chipv7_phy_init_param(init_data);
    } else {
        memcpy(g_phy_esp32_state.tx_pwr_limit, s_esp32_default_pwr_limit,
               sizeof(g_phy_esp32_state.tx_pwr_limit));
    }

    uint32_t ver = phy_get_rf_cal_version();
    uint8_t check_fail = 0u;
    esp_phy_calibration_mode_t eff_mode = cal_mode;

    if (cal_data == NULL) {
        check_fail = 1u;
        eff_mode = PHY_RF_CAL_FULL;
    } else if (eff_mode != PHY_RF_CAL_FULL) {
        check_fail = phy_esp32_cal_data_verify_or_sign(true, cal_data, ver);
        if (check_fail != 0u) {
            eff_mode = PHY_RF_CAL_FULL;
        }
    }

    uint32_t crit = phy_enter_critical();

    rom_rfpll_reset();
    phy_esp32_fe_bb_init();

    if (eff_mode == PHY_RF_CAL_NONE) {
        phy_esp32_cal_data_restore(cal_data);
        phy_esp32_apply_cal_state();
    } else if (eff_mode == PHY_RF_CAL_PARTIAL) {
        phy_esp32_cal_data_restore(cal_data);
        phy_esp32_run_partial_cal();
    } else {
        phy_esp32_run_full_cal();
    }

    g_phy_esp32_state.rf_enabled = true;
    phy_wifi_enable_set(1u);

    phy_exit_critical(crit);

    /* Tune to a clean initial 2.4 GHz channel (11) with AGC active */
    chip_v7_set_chan_nomac(11u, 0u);

    if ((cal_data != NULL) && (eff_mode != PHY_RF_CAL_NONE)) {
        phy_esp32_cal_data_save(cal_data);
        (void)phy_esp32_cal_data_verify_or_sign(false, cal_data, ver);
    }

    return (int)check_fail;
}

IRAM_ATTR void phy_wakeup_init(void)
{
    uint32_t crit = phy_enter_critical();

    rom_rfpll_reset();
    phy_esp32_fe_bb_init();
    phy_esp32_apply_cal_state();
    g_phy_esp32_state.rf_enabled = true;
    phy_wifi_enable_set(1u);

    phy_exit_critical(crit);

    uint8_t ch = (g_phy_esp32_state.cur_chan >= 1u && g_phy_esp32_state.cur_chan <= 14u)
               ? g_phy_esp32_state.cur_chan : 11u;
    chip_v7_set_chan_nomac(ch, g_phy_esp32_state.cur_bw);
}

IRAM_ATTR void phy_close_rf(void)
{
    uint32_t crit = phy_enter_critical();

    phy_esp32_xpd_rf();
    g_phy_esp32_state.rf_enabled = false;

    phy_exit_critical(crit);
}
