/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stdint.h>

#include "esp_private/phy_esp32_rom.h"

/* ==========================================================================
 * Channel Selection, HT20/HT40 Bandwidth, & RFPLL Frequency Control
 * ========================================================================== */

static void apply_cbw_config(uint8_t bw)
{
    int8_t bw_signed = (int8_t)bw;
    uint8_t is_40m = (bw_signed != 0) ? 1u : 0u;

    rom_bb_bss_cbw40_dig(is_40m);
    rom_bb_bss_bw_40_en(is_40m);
    rom_cbw2040_cfg(is_40m);

    if (is_40m != 0u) {
        /* Enable 40 MHz central-bin tracking in baseband */
        rom_bb_rx_ht20_cen_bcov_en(0u);
        rom_bb_tx_ht20_cen(0u);
    } else {
        rom_bb_rx_ht20_cen_bcov_en(1u);
        rom_bb_tx_ht20_cen(1u);
    }
}

void chip_v7_set_chan_nomac(uint8_t channel, uint8_t bw)
{
    if ((channel < 1u) || (channel > 14u)) {
        return;
    }

    uint32_t crit = phy_enter_critical();

    g_phy_esp32_state.cur_chan = channel;
    g_phy_esp32_state.cur_bw = bw;

    disable_wifi_agc();

    /* Tune RFPLL to the requested 2.4 GHz channel and XTAL reference */
    rom_set_channel_freq((int8_t)channel, g_phy_esp32_state.xtal_freq,
                         g_phy_esp32_state.freq_offset);
    rom_wait_rfpll_cal_end();

    /* Configure HT20 / HT40 (primary above/below) baseband filter width */
    apply_cbw_config(bw);

    /* Apply channel-dependent TX capacitor bank and attenuation interpolation */
    rom_set_txcap_reg(g_phy_esp32_state.txcap_tbl, channel);
    rom_tx_atten_set_interp(channel, g_phy_esp32_state.xtal_freq);

    /* Configure spur cancellation for the selected channel and bandwidth */
    (void)rom_spur_coef_cfg(channel, (int8_t)bw, 0u, g_phy_esp32_state.xtal_freq, 0u, 0u, 0u);

    enable_wifi_agc();
    phy_exit_critical(crit);
}

void chip_v7_set_chan(uint8_t channel, uint8_t bw)
{
    chip_v7_set_chan_nomac(channel, bw);
}

void RFChannelSel(int8_t chan, int8_t bw)
{
    if (chan < 1) {
        return;
    }
    chip_v7_set_chan_nomac((uint8_t)chan, (uint8_t)bw);
}

int phy_change_channel(uint16_t freq, int8_t bw)
{
    uint8_t chan = rom_mhz2ieee(freq);
    if ((chan < 1u) || (chan > 14u)) {
        return -1;
    }
    chip_v7_set_chan_nomac(chan, (uint8_t)bw);
    return 0;
}

/* ==========================================================================
 * Background TX Power Control & Periodic PLL Tracking
 * ========================================================================== */

void tx_pwctrl_background(int a, int b)
{
    (void)a;
    (void)b;

    if (!g_phy_esp32_state.rf_enabled || !g_phy_esp32_state.cal_done) {
        return;
    }

    uint32_t crit = phy_enter_critical();

    /* Refresh VDD33 measurement and apply TX power backoff within limits */
    uint16_t vdd = rom_phy_get_vdd33();
    g_phy_esp32_state.vdd33 = vdd;

    int32_t corr = rom_get_pwctrl_correct((int32_t)vdd, 3300,
                                          (int32_t)g_phy_esp32_state.most_tpw, 0);
    int8_t backoff = (int8_t)rom_get_data_sat(corr, 12, -12);
    rom_target_power_add_backoff(g_phy_esp32_state.cur_chan, 0u, backoff);

    /* Refresh hardware noise floor baseline */
    g_phy_esp32_state.noisefloor = rom_phy_get_noisefloor();

    phy_exit_critical(crit);
}

void phy_param_track_tot(bool en_wifi, bool en_ble_154)
{
    (void)en_ble_154;

    if (!g_phy_esp32_state.rf_enabled) {
        return;
    }

    if (en_wifi) {
        tx_pwctrl_background(1, 0);
    }
}
