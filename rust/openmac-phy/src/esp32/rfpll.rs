//! ESP32 channel selection, HT20/HT40 bandwidth, RFPLL control, and TX power tracking.

use core::ffi::c_int;

use super::init::g_phy_esp32_state;
use super::reg_i2c::{disable_wifi_agc, enable_wifi_agc};
use super::rom;

/* ==========================================================================
 * Channel Selection, HT20/HT40 Bandwidth, & RFPLL Frequency Control
 * ========================================================================== */

unsafe fn apply_cbw_config(bw: u8) {
    let bw_signed = bw as i8;
    let is_40m: u8 = if bw_signed != 0 { 1 } else { 0 };

    let _ = rom::rom_bb_bss_cbw40_dig(is_40m);
    rom::rom_bb_bss_bw_40_en(is_40m);
    rom::rom_cbw2040_cfg(is_40m);

    if is_40m != 0 {
        // Enable 40 MHz central-bin tracking in baseband.
        rom::rom_bb_rx_ht20_cen_bcov_en(0);
        rom::rom_bb_tx_ht20_cen(0);
    } else {
        rom::rom_bb_rx_ht20_cen_bcov_en(1);
        rom::rom_bb_tx_ht20_cen(1);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan_nomac(channel: u8, bw: u8) {
    if !(1..=14).contains(&channel) {
        return;
    }

    let crit = rom::phy_enter_critical();
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);

    state.cur_chan = channel;
    state.cur_bw = bw;

    disable_wifi_agc();

    // Tune RFPLL to the requested 2.4 GHz channel and XTAL reference.
    rom::rom_set_channel_freq(channel as i8, state.xtal_freq, state.freq_offset);
    rom::rom_wait_rfpll_cal_end();

    // Configure HT20 / HT40 (primary above/below) baseband filter width.
    apply_cbw_config(bw);

    // Apply channel-dependent TX capacitor bank and attenuation interpolation.
    rom::rom_set_txcap_reg(state.txcap_tbl.as_ptr(), channel);
    rom::rom_tx_atten_set_interp(channel, state.xtal_freq);

    // Configure spur cancellation for the selected channel and bandwidth.
    let _ = rom::rom_spur_coef_cfg(channel, bw as i8, 0, state.xtal_freq, 0, 0, 0);

    enable_wifi_agc();
    rom::phy_exit_critical(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan(channel: u8, bw: u8) {
    chip_v7_set_chan_nomac(channel, bw);
}

#[allow(non_snake_case)]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn RFChannelSel(chan: i8, bw: i8) {
    if chan < 1 {
        return;
    }
    chip_v7_set_chan_nomac(chan as u8, bw as u8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_change_channel(freq: u16, bw: i8) -> c_int {
    let chan = rom::rom_mhz2ieee(freq);
    if !(1..=14).contains(&chan) {
        return -1;
    }
    chip_v7_set_chan_nomac(chan, bw as u8);
    0
}

/* ==========================================================================
 * Background TX Power Control & Periodic PLL Tracking
 * ========================================================================== */

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn tx_pwctrl_background(_a: c_int, _b: c_int) {
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);
    if !state.rf_enabled || !state.cal_done {
        return;
    }

    let crit = rom::phy_enter_critical();

    // Refresh VDD33 measurement and apply TX power backoff within limits.
    let vdd = rom::rom_phy_get_vdd33();
    state.vdd33 = vdd;

    let corr = rom::rom_get_pwctrl_correct(i32::from(vdd), 3300, i32::from(state.most_tpw), 0);
    let backoff = rom::rom_get_data_sat(corr, 12, -12) as i8;
    rom::rom_target_power_add_backoff(state.cur_chan, 0, backoff);

    // Refresh hardware noise floor baseline.
    state.noisefloor = rom::rom_phy_get_noisefloor();

    rom::phy_exit_critical(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_param_track_tot(en_wifi: bool, _en_ble_154: bool) {
    if !(*core::ptr::addr_of!(g_phy_esp32_state)).rf_enabled {
        return;
    }

    if en_wifi {
        tx_pwctrl_background(1, 0);
    }
}
