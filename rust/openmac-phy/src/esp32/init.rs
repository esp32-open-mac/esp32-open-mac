//! ESP32 PHY global state, ROM binding, registration, wakeup, and shutdown.

use core::ffi::c_int;

use crate::{
    EspPhyCalibrationData, EspPhyInitData, PHY_RF_CAL_FULL, PHY_RF_CAL_NONE, PHY_RF_CAL_PARTIAL,
};

use super::cal::{
    phy_esp32_apply_cal_state, phy_esp32_cal_data_restore, phy_esp32_cal_data_save,
    phy_esp32_cal_data_verify_or_sign, phy_esp32_run_full_cal, phy_esp32_run_partial_cal,
};
use super::reg_i2c::{phy_esp32_fe_bb_init, phy_esp32_xpd_rf, phy_wifi_enable_set};
use super::rfpll::chip_v7_set_chan_nomac;
use super::rom::{self, ESP32_DEFAULT_PWR_LIMIT, PHY_ESP32_CAL_DATA_VERSION, PhyEsp32State};

/* ==========================================================================
 * Global ESP32 PHY State (resident in DRAM)
 * ========================================================================== */

#[allow(non_upper_case_globals)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub static mut g_phy_esp32_state: PhyEsp32State = PhyEsp32State::DEFAULT;

/* ==========================================================================
 * ROM Binding, Calibration Version, & Parameter Setup
 * ========================================================================== */

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_romfunc_addr() {
    let funcs = rom::phy_get_romfuncs();
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).rom_funcs = funcs;
    if rom::rom_phyFuns.is_null() {
        rom::rom_phyFuns = core::ptr::addr_of_mut!(rom::g_phyFuns_instance);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_rf_cal_version() -> u32 {
    let mut ver = PHY_ESP32_CAL_DATA_VERSION;
    if (*core::ptr::addr_of!(g_phy_esp32_state)).wifi_only {
        ver |= 1 << 16;
    }
    ver
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_init_param_set(param: u8) {
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).combo_module = param & 1;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn register_chipv7_phy_init_param(
    init_data: *const EspPhyInitData,
) -> c_int {
    if init_data.is_null() {
        return -1;
    }

    let params = &(*init_data).params;
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);

    state.xtal_freq = params[1];
    for i in 0..14usize {
        let limit = params[2 + i];
        let max_lim = ESP32_DEFAULT_PWR_LIMIT[i];
        state.tx_pwr_limit[i] = if limit <= max_lim { limit } else { max_lim };
    }
    state.most_tpw = state.tx_pwr_limit[0] as i8;
    0
}

/* ==========================================================================
 * Main ESP32 PHY Registration, Calibration, Wakeup, and Shutdown
 * ========================================================================== */

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn register_chipv7_phy(
    init_data: *const EspPhyInitData,
    cal_data: *mut EspPhyCalibrationData,
    cal_mode: u32,
) -> c_int {
    phy_get_romfunc_addr();

    if !init_data.is_null() {
        let _ = register_chipv7_phy_init_param(init_data);
    } else {
        (*core::ptr::addr_of_mut!(g_phy_esp32_state)).tx_pwr_limit = ESP32_DEFAULT_PWR_LIMIT;
    }

    let ver = phy_get_rf_cal_version();
    let mut check_fail: u8 = 0;
    let mut eff_mode = cal_mode;

    if cal_data.is_null() {
        check_fail = 1;
        eff_mode = PHY_RF_CAL_FULL;
    } else if eff_mode != PHY_RF_CAL_FULL {
        check_fail = phy_esp32_cal_data_verify_or_sign(true, cal_data, ver);
        if check_fail != 0 {
            eff_mode = PHY_RF_CAL_FULL;
        }
    }

    let crit = rom::phy_enter_critical();

    rom::rom_rfpll_reset();
    phy_esp32_fe_bb_init();

    if eff_mode == PHY_RF_CAL_NONE {
        phy_esp32_cal_data_restore(cal_data);
        phy_esp32_apply_cal_state();
    } else if eff_mode == PHY_RF_CAL_PARTIAL {
        phy_esp32_cal_data_restore(cal_data);
        phy_esp32_run_partial_cal();
    } else {
        phy_esp32_run_full_cal();
    }

    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).rf_enabled = true;
    phy_wifi_enable_set(1);

    rom::phy_exit_critical(crit);

    // Tune to a clean initial 2.4 GHz channel (11) with AGC active.
    chip_v7_set_chan_nomac(11, 0);

    if !cal_data.is_null() && eff_mode != PHY_RF_CAL_NONE {
        phy_esp32_cal_data_save(cal_data);
        let _ = phy_esp32_cal_data_verify_or_sign(false, cal_data, ver);
    }

    c_int::from(check_fail)
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_wakeup_init() {
    let crit = rom::phy_enter_critical();

    rom::rom_rfpll_reset();
    phy_esp32_fe_bb_init();
    phy_esp32_apply_cal_state();
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).rf_enabled = true;
    phy_wifi_enable_set(1);

    rom::phy_exit_critical(crit);

    let state = &*core::ptr::addr_of!(g_phy_esp32_state);
    let ch = if (1..=14).contains(&state.cur_chan) {
        state.cur_chan
    } else {
        11
    };
    chip_v7_set_chan_nomac(ch, state.cur_bw);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_close_rf() {
    let crit = rom::phy_enter_critical();

    phy_esp32_xpd_rf();
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).rf_enabled = false;

    rom::phy_exit_critical(crit);
}
