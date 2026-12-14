//! ESP32 RF / baseband calibration routines and calibration data serialisation.

use core::ffi::c_void;
use core::mem::{offset_of, size_of};

use crate::EspPhyCalibrationData;

use super::init::g_phy_esp32_state;
use super::rom::{self, PHY_ESP32_CAL_MAGIC};

/* ==========================================================================
 * Calibration Data Serialisation Layout inside EspPhyCalibrationData
 * ========================================================================== */

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct PhyEsp32CalPayload {
    magic: u32,
    vdd33: u16,
    noisefloor: i16,
    freq_offset: i16,
    txcap_tbl: [u8; 9],
    tx_pwr_cal_out: [u8; 14],
    rxiq_mis: [i8; 2],
    txiq_mis: [i8; 2],
    txdc_cal: [i16; 4],
    pbus_dco_tbl: [u16; 16],
    rx_gain_mem: [u32; 32],
}

const PHY_ESP32_CAL_OPAQUE_OFFSET: usize = offset_of!(EspPhyCalibrationData, opaque);
const PHY_ESP32_CAL_CSUM_OFFSET: usize =
    PHY_ESP32_CAL_OPAQUE_OFFSET + size_of::<PhyEsp32CalPayload>();

#[inline]
fn read_le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}

#[inline]
fn write_le32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_le_bytes());
}

fn calc_cal_checksum(bytes: &[u8]) -> u32 {
    let mut sum: u32 = 0x5a5a_5a5a;
    for &b in bytes {
        sum = sum.rotate_left(5) ^ u32::from(b);
    }
    sum ^ 0xffff_ffff
}

/* ==========================================================================
 * Open-Source ESP32 RF / Baseband Calibration Routines (ROM-backed)
 * ========================================================================== */

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_run_full_cal() {
    let dco_init: [u16; 4] = [256, 256, 256, 256];
    let mut rxdc_buf: [u16; 4] = [1, 1, 1, 1];
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);

    rom::phy_set_pwdet_power(true);

    // Reset PBUS to clean work state and measure supply voltage.
    rom::rom_pbus_debugmode();
    rom::rom_pbus_set_dco(dco_init.as_ptr());
    rom::rom_pbus_xpd_tx_off();
    rom::rom_pbus_xpd_rx_off();
    rom::rom_pbus_workmode();

    state.vdd33 = rom::rom_phy_get_vdd33();

    // RX DC offset calibration.
    rom::rom_pbus_rx_dco_cal(4000, rxdc_buf.as_mut_ptr() as *mut c_void, 10, 0, 0);
    rom::rom_set_cal_rxdc(0, 0, 0);

    // TX DC offset & TX IQ imbalance calibration.
    rom::rom_txdc_cal_init(state.pbus_dco_tbl.as_mut_ptr(), 15, 32, 0);
    rom::rom_txdc_cal_v70(state.txdc_cal.as_mut_ptr());
    rom::rom_txiq_cover(0, 0, state.txiq_mis.as_mut_ptr());
    let _ = rom::rom_txiq_set_reg(state.txiq_mis[0], 0);
    let _ = rom::rom_txiq_set_reg(state.txiq_mis[1], 1);
    rom::rom_txcal_work_mode();

    // TX capacitor bank & power control calibration.
    rom::rom_rfcal_txcap(0, 0, 0, state.txcap_tbl.as_mut_ptr());
    rom::rom_set_txcap_reg(state.txcap_tbl.as_ptr(), state.cur_chan);
    rom::rom_en_pwdet();
    rom::rom_rfcal_pwrctrl(
        state.cur_chan,
        state.tx_pwr_limit.as_mut_ptr(),
        14,
        0,
        state.tx_pwr_cal_out.as_mut_ptr(),
        state.vdd33,
        state.most_tpw,
        0,
    );

    // RX IQ imbalance & noise floor calibration.
    rom::rom_rfcal_rxiq(0, 0, 0, state.rxiq_mis.as_mut_ptr(), 0);
    let _ = rom::rom_rxiq_set_reg(state.rxiq_mis[0], 0);
    let _ = rom::rom_rxiq_set_reg(state.rxiq_mis[1], 1);

    rom::rom_noise_floor_auto_set();
    state.noisefloor = rom::rom_check_noise_floor();
    let _ = rom::rom_set_noise_floor(state.noisefloor);

    rom::phy_set_pwdet_power(false);
    state.cal_done = true;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_run_partial_cal() {
    let mut rxdc_buf: [u16; 4] = [1, 1, 1, 1];
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);

    rom::phy_set_pwdet_power(true);

    state.vdd33 = rom::rom_phy_get_vdd33();
    rom::rom_pbus_rx_dco_cal(4000, rxdc_buf.as_mut_ptr() as *mut c_void, 10, 0, 0);
    rom::rom_set_txcap_reg(state.txcap_tbl.as_ptr(), state.cur_chan);

    rom::rom_noise_floor_auto_set();
    state.noisefloor = rom::rom_check_noise_floor();
    let _ = rom::rom_set_noise_floor(state.noisefloor);

    rom::phy_set_pwdet_power(false);
    state.cal_done = true;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_apply_cal_state() {
    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);

    let _ = rom::rom_txiq_set_reg(state.txiq_mis[0], 0);
    let _ = rom::rom_txiq_set_reg(state.txiq_mis[1], 1);
    let _ = rom::rom_rxiq_set_reg(state.rxiq_mis[0], 0);
    let _ = rom::rom_rxiq_set_reg(state.rxiq_mis[1], 1);
    rom::rom_set_txcap_reg(state.txcap_tbl.as_ptr(), state.cur_chan);
    let _ = rom::rom_set_noise_floor(state.noisefloor);
    state.cal_done = true;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_cal_data_verify_or_sign(
    verify: bool,
    cal_data: *mut EspPhyCalibrationData,
    version: u32,
) -> u8 {
    if cal_data.is_null() {
        return 1;
    }

    let raw = core::slice::from_raw_parts_mut(
        cal_data as *mut u8,
        size_of::<EspPhyCalibrationData>(),
    );

    if verify {
        let stored_ver = read_le32(&raw[..4]);
        if (stored_ver & !0x0001_0000) != (version & !0x0001_0000) {
            return 1;
        }
        let payload = core::ptr::read_unaligned(
            raw[PHY_ESP32_CAL_OPAQUE_OFFSET..].as_ptr() as *const PhyEsp32CalPayload,
        );
        let magic = payload.magic;
        if magic != PHY_ESP32_CAL_MAGIC {
            return 1;
        }
        let expected = calc_cal_checksum(&raw[..PHY_ESP32_CAL_CSUM_OFFSET]);
        let stored = read_le32(&raw[PHY_ESP32_CAL_CSUM_OFFSET..]);
        return u8::from(expected != stored);
    }

    write_le32(&mut raw[..4], version & !0x0001_0000);
    let csum = calc_cal_checksum(&raw[..PHY_ESP32_CAL_CSUM_OFFSET]);
    write_le32(&mut raw[PHY_ESP32_CAL_CSUM_OFFSET..], csum);
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_cal_data_save(cal_data: *mut EspPhyCalibrationData) {
    if cal_data.is_null() {
        return;
    }

    let state = &*core::ptr::addr_of!(g_phy_esp32_state);
    let payload = PhyEsp32CalPayload {
        magic: PHY_ESP32_CAL_MAGIC,
        vdd33: state.vdd33,
        noisefloor: state.noisefloor,
        freq_offset: state.freq_offset,
        txcap_tbl: state.txcap_tbl,
        tx_pwr_cal_out: state.tx_pwr_cal_out,
        rxiq_mis: state.rxiq_mis,
        txiq_mis: state.txiq_mis,
        txdc_cal: state.txdc_cal,
        pbus_dco_tbl: state.pbus_dco_tbl,
        rx_gain_mem: state.rx_gain_mem,
    };

    core::ptr::write_unaligned(
        (*cal_data).opaque.as_mut_ptr() as *mut PhyEsp32CalPayload,
        payload,
    );
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_cal_data_restore(cal_data: *const EspPhyCalibrationData) {
    if cal_data.is_null() {
        return;
    }

    let payload = core::ptr::read_unaligned(
        (*cal_data).opaque.as_ptr() as *const PhyEsp32CalPayload,
    );
    let magic = payload.magic;
    if magic != PHY_ESP32_CAL_MAGIC {
        return;
    }

    let state = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);
    state.vdd33 = payload.vdd33;
    state.noisefloor = payload.noisefloor;
    state.freq_offset = payload.freq_offset;
    state.txcap_tbl = payload.txcap_tbl;
    state.tx_pwr_cal_out = payload.tx_pwr_cal_out;
    state.rxiq_mis = payload.rxiq_mis;
    state.txiq_mis = payload.txiq_mis;
    state.txdc_cal = payload.txdc_cal;
    state.pbus_dco_tbl = payload.pbus_dco_tbl;
    state.rx_gain_mem = payload.rx_gain_mem;
}
