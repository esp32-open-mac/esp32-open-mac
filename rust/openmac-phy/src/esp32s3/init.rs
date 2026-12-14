//! ESP32-S3 PHY initialisation, ROM table binding, calibration backup/check,
//! wakeup/sleep lifecycle, and public PHY API wrappers (ported from `phy_s3_init.c`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_void;
use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, write32};

use crate::{EspPhyCalibrationData, EspPhyInitData};

use super::cal::{
    bt_tx_gain_init, get_temp_init, phy_2448m_spur_pwr, phy_check_rx_sat, phy_rx_table_init,
    pwdet_code_cal, ram_bt_get_tx_gain, ram_bt_set_tx_gain, ram_iq_est_enable, ram_read_sar2_code,
    ram_temp_to_power, ram_tsens_code_read, ram_tsens_temp_read, ram_wifi_get_tx_gain,
    ram_wifi_set_tx_gain, ram_wifi_tx_dig_gain, rc_cal, rfrx_sat_rst, set_rx_gain_table,
    spur_coef_cfg_new, tsens_read_init_new, tx_cap_init, tx_gain_set, tx_pwctrl_init,
    txdc_cal_init, txiq_cal_init,
};
use super::reg_i2c::{
    ant_btrx_cfg, ant_bttx_cfg, ant_wifirx_cfg, ant_wifitx_cfg, bias_reg_set, get_iq_value,
    i2c_bbpll_set, phy_get_i2c_data, phy_i2c_bbtop_wakeup, phy_i2c_init2, phy_wifi_enable_set,
    ram_chip_i2c_readReg, ram_chip_i2c_writeReg, ram_disable_wifi_agc, ram_enable_wifi_agc,
    ram_fe_i2c_reg_renew, ram_get_i2c_hostid, ram_i2c_master_reset, ram_phy_i2c_init1,
    ram_set_chan_cal_interp, ram_set_noise_floor, ram_set_pbus_reg, ram_set_txcap_reg, rx_11b_opt,
    set_pbus_mem, wifi_rifs_mode_en,
};
use super::rfpll_freq::{
    chip_v7_set_chan, chip_v7_set_chan_offset, freq_i2c_data_write, get_rf_freq_init,
    ram_bt_track_tx_power, ram_phy_dis_hw_set_freq, ram_phy_en_hw_set_freq, ram_pll_vol_cal,
    ram_tx_pwctrl_background, ram_txpwr_cal_track, ram_wifi_track_tx_power, ram_write_pll_cap,
    set_chan_freq_hw_init, set_chanfreq, txpwr_offset, wait_freq_set_busy,
};
use super::rom::{
    call_esp_phy_efuse_get_chip_ver_pkg, call_esp_phy_efuse_get_mac, call_phy_get_romfuncs,
    call_phy_set_pwdet_power, call_phy_set_tsens_power, call_rom_phy_param_addr,
    call_rom_rx_gain_force, param_fields, param_fields_mut, param_raw, param_raw_mut, rom,
    PhyParam, PhyRomFuncs,
};

// ==========================================================================
// Global PHY ROM table pointer, control buffer, and DRAM parameter block
// ==========================================================================

const fn build_phy_param_init() -> [u8; 0x2e4] {
    let mut raw = [0u8; 0x2e4];
    let defaults_68_f3: [u8; 0x8c] = [
        0x7f, 0x6f, 0x5f, 0x4f, 0x3f, 0x2f, 0x1f, 0x0f,
        0x0b, 0x07, 0x03, 0x02, 0x01, 0x00, 0x2b, 0x00,
        0x28, 0x00, 0x23, 0x00, 0x1d, 0x00, 0x16, 0x00,
        0x0d, 0x00, 0x00, 0x00, 0xe9, 0xff, 0xde, 0xff,
        0xd0, 0xff, 0xb8, 0xff, 0xb0, 0xff, 0xa4, 0xff,
        0x8c, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xd8, 0xff,
        0x5f, 0x00, 0xd8, 0xff, 0x55, 0x00, 0xed, 0xed,
        0xed, 0x25, 0x25, 0x25, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x9e, 0x01, 0x00, 0x3b, 0x2e, 0x1c, 0x00,
        0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfe, 0x00, 0x00,
    ];
    let mut i = 0;
    while i < defaults_68_f3.len() {
        raw[0x68 + i] = defaults_68_f3[i];
        i += 1;
    }
    raw[0x2dc] = 0x30;
    raw[0x2dd] = 0x24;
    raw[0x2de] = 0x17;
    raw[0x2df] = 0x06;
    raw
}

pub const PHY_PARAM_DEFAULT: PhyParam = PhyParam {
    raw: build_phy_param_init(),
};

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static mut g_phyFuns: *mut PhyRomFuncs = core::ptr::null_mut();

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static mut chip7_phy_init_ctrl: [u8; 42] = [0; 42];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static mut phy_param: PhyParam = PHY_PARAM_DEFAULT;

// ==========================================================================
// Internal helper tables (default TX power cap tables by chip package ver)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_PWR_LIMIT_DEFAULT: [u8; 14] = [82, 82, 80, 76, 76, 72, 76, 72, 72, 70, 74, 70, 70, 68];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_PWR_LIMIT_VER1: [u8; 14] = [80, 80, 76, 74, 74, 70, 74, 70, 70, 68, 72, 68, 68, 66];

#[inline(always)]
unsafe fn read_le16(p: *const u8) -> u16 {
    (*p.add(0) as u16) | ((*p.add(1) as u16) << 8)
}

#[inline(always)]
unsafe fn write_le16(p: *mut u8, v: u16) {
    *p.add(0) = (v & 0xff) as u8;
    *p.add(1) = ((v >> 8) & 0xff) as u8;
}

#[inline(always)]
unsafe fn write_le32(p: *mut u8, v: u32) {
    *p.add(0) = (v & 0xff) as u8;
    *p.add(1) = ((v >> 8) & 0xff) as u8;
    *p.add(2) = ((v >> 16) & 0xff) as u8;
    *p.add(3) = ((v >> 24) & 0xff) as u8;
}

// ==========================================================================
// IRAM PHY wakeup / sleep / register init routines (from phy_init.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_xpd_rf() {
    let f = rom();
    let state = (f.enter_critical_phy.unwrap())();
    (f.disable_agc.unwrap())();
    clear_bits32(0x6002_600c, 0x0000_0002);
    (f.pbus_debugmode.unwrap())();
    (f.pbus_force_test.unwrap())(1, 1, 0);
    (f.pbus_workmode.unwrap())();
    clear_bits32(0x6000_8034, !0x27ff_ffff);
    rmw32(0x6000_61c0, 0x0000_ffff, 0x0000_5555);
    (f.exit_critical_phy.unwrap())(state);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_reg_init() {
    let f = rom();
    let p = param_fields();
    (f.iq_corr_enable.unwrap())();
    (f.agc_reg_init.unwrap())(p.rx_gain_1f6, p.rx_gain_1f5);
    (f.wifi_agc_sat_gain.unwrap())(p.agc_sat_gain);
    (f.bb_reg_init.unwrap())();
    (f.bb_wdg_cfg.unwrap())();
    (f.tx_paon_set.unwrap())();
    (f.phy_set_bbfreq_init.unwrap())();
    (f.tx_pwctrl_bg_init.unwrap())();
    (f.noise_floor_auto_set.unwrap())();
    (f.phy_ant_init.unwrap())();
    (f.bt_filter_reg.unwrap())();
    (f.mac_enable_bb.unwrap())();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_phy_wakeup_init() {
    let f = rom();
    let p = param_fields_mut();
    let state = (f.enter_critical_phy.unwrap())();

    bias_reg_set(1);
    clear_bits32(0x6000_e130, 0x0002_0000);
    openmac_idf_sys::mmio::set_bits32(0x6000_e130, 0x0002_0000);
    (f.phy_dis_hw_set_freq.unwrap())();
    call_phy_set_tsens_power(true);
    rmw32(0x6000_6110, 0x0000_0300, 0x0000_0200);

    (f.i2c_writeReg.unwrap())(102, 0, 9, p.bbpll_reg9);
    (f.i2c_writeReg.unwrap())(102, 0, 10, p.bbpll_reg10);

    (f.set_pbus_reg.unwrap())();
    (f.fe_reg_init.unwrap())();
    (f.fe_i2c_reg_renew.unwrap())();
    (f.write_txrate_power_offset.unwrap())();
    (f.wifi_tx_dig_gain.unwrap())(p.wifi_tx_dig_gain.as_ptr());
    (f.bt_tx_dig_gain.unwrap())(p.bt_tx_dig_gain.as_ptr());
    (f.fe_txrx_reset.unwrap())();
    (f.tx_pwctrl_bg_init.unwrap())();
    (f.open_i2c_xpd.unwrap())();
    (f.phy_i2c_init1.unwrap())();
    (f.write_chan_freq.unwrap())(p.cur_chan);
    (f.phy_reg_init.unwrap())();
    rx_11b_opt(1);
    (f.set_chan_reg.unwrap())(0);
    wait_freq_set_busy();
    phy_i2c_bbtop_wakeup();
    clear_bits32(0x6000_6110, 0x0000_0200);

    (f.enable_agc.unwrap())();
    (f.phy_en_hw_set_freq.unwrap())();
    (f.phy_bbpll_cal.unwrap())(0);

    p.phy_wakeup_flag = 0;
    p.tsens_xpd_flag = 0;
    if p.combo_module != 0 {
        phy_wifi_enable_set(0);
    }

    (f.exit_critical_phy.unwrap())(state);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_phy_close_rf() {
    let f = rom();
    let p = param_fields_mut();
    if p.tsens_xpd_flag == 0 {
        let _ = (f.tsens_temp_read.unwrap())();
    }
    (f.phy_xpd_rf.unwrap())();
    bias_reg_set(0);
    (f.i2c_writeReg.unwrap())(103, 0, 2, 6);
    (f.phy_bbpll_cal.unwrap())(1);
    (f.phy_dis_hw_set_freq.unwrap())();
    p.phy_wakeup_flag = 1;
}

// ==========================================================================
// ROM Table Binding & Init Helpers (from phy_init.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_romfunc_addr() {
    let funcs = call_phy_get_romfuncs();
    g_phyFuns = funcs;

    let f = &mut *funcs;
    f.temp_to_power = Some(ram_temp_to_power);
    f.pll_vol_cal = Some(ram_pll_vol_cal);
    f.wifi_set_tx_gain = Some(ram_wifi_set_tx_gain);
    f.wifi_get_tx_gain = Some(ram_wifi_get_tx_gain);
    f.bt_get_tx_gain = Some(ram_bt_get_tx_gain);
    f.get_i2c_hostid = Some(ram_get_i2c_hostid);
    f.txpwr_cal_track = Some(ram_txpwr_cal_track);
    f.wifi_tx_dig_gain = Some(ram_wifi_tx_dig_gain);
    f.disable_wifi_agc = Some(ram_disable_wifi_agc);
    f.enable_wifi_agc = Some(ram_enable_wifi_agc);
    f.read_sar2_code = Some(ram_read_sar2_code);
    f.fe_i2c_reg_renew = Some(ram_fe_i2c_reg_renew);
    f.wrtie_pll_cap = Some(ram_write_pll_cap);
    f.bt_track_tx_power = Some(ram_bt_track_tx_power);
    f.wifi_track_tx_power = Some(ram_wifi_track_tx_power);
    f.tsens_code_read = Some(ram_tsens_code_read);
    f.tsens_temp_read = Some(ram_tsens_temp_read);
    f.set_pbus_reg = Some(ram_set_pbus_reg);
    f.phy_dis_hw_set_freq = Some(ram_phy_dis_hw_set_freq);
    f.phy_en_hw_set_freq = Some(ram_phy_en_hw_set_freq);
    f.set_noise_floor = Some(ram_set_noise_floor);
    f.bt_set_tx_gain = Some(ram_bt_set_tx_gain);
    f.chip_i2c_writeReg = Some(ram_chip_i2c_writeReg);
    f.chip_i2c_readReg = Some(ram_chip_i2c_readReg);
    f.phy_i2c_init1 = Some(ram_phy_i2c_init1);
    f.i2c_master_reset = Some(ram_i2c_master_reset);
    f.set_chan_cal_interp = Some(ram_set_chan_cal_interp);
    f.spur_coef_cfg = Some(spur_coef_cfg_new);
    f.set_txcap_reg = Some(ram_set_txcap_reg);
    f.iq_est_enable = Some(ram_iq_est_enable);

    call_rom_phy_param_addr(core::ptr::addr_of_mut!(phy_param) as *mut c_void);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_chip_version() {
    param_fields_mut().chip_ver_20d = call_esp_phy_efuse_get_chip_ver_pkg() as u8;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_txcap_data() {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_mac_addr(mac: *mut u8) {
    if mac.is_null() {
        return;
    }
    let mut efuse_mac = [0u8; 6];
    call_esp_phy_efuse_get_mac(efuse_mac.as_mut_ptr());
    *mac.add(0) = efuse_mac[5];
    *mac.add(1) = efuse_mac[4];
    *mac.add(2) = efuse_mac[3];
    *mac.add(3) = efuse_mac[2];
    *mac.add(4) = efuse_mac[1];
    *mac.add(5) = efuse_mac[0];
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_mac_data(dst: *mut u8, val: u32) {
    if dst.is_null() {
        return;
    }
    write_le32(dst, val);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pwr_limit_force(dst: *mut u8) {
    if dst.is_null() {
        return;
    }
    let tbl = if param_fields().chip_ver_20d == 1 {
        &S_PWR_LIMIT_VER1
    } else {
        &S_PWR_LIMIT_DEFAULT
    };
    core::ptr::copy_nonoverlapping(tbl.as_ptr(), dst.add(2), 14);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn register_chipv7_phy_init_param(init_data: *const EspPhyInitData) -> i32 {
    if init_data.is_null() {
        return -1;
    }

    let mut limit_buf = [0u8; 20];
    limit_buf[2..16].copy_from_slice(&S_PWR_LIMIT_DEFAULT);

    let params = &(*init_data).params;
    let p = param_fields_mut();
    p.init_param_f2 = params[0];
    p.xtal_freq = params[1];

    pwr_limit_force(limit_buf.as_mut_ptr());

    for i in 0..14usize {
        let val = params[2 + i];
        p.tx_pwr_limit[i] = val;
        if (val as i8 as i32) > (limit_buf[2 + i] as i32) {
            p.tx_pwr_limit[i] = limit_buf[2 + i];
        }
    }

    p.feature_104 = params[18];

    core::ptr::copy_nonoverlapping(
        params.as_ptr().add(19),
        core::ptr::addr_of_mut!(chip7_phy_init_ctrl) as *mut u8,
        42,
    );
    param_raw_mut()[0x105..0x105 + 9].copy_from_slice(&params[61..70]);

    p.spur_param_118 = ((params[70] as u16) << 8) | (params[71] as u16);
    p.spur_param_11a = params[72];
    p.spur_param_11c = (((params[73] as u16) & 0x7f) << 8) | (params[74] as u16);
    p.rfpll_flag_11e = params[75];
    p.rfpll_flag_11f = params[76];

    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rfcal_data_sub(cal_bytes: *mut u8, backup_en: u8) {
    if cal_bytes.is_null() {
        return;
    }
    let mut dst = cal_bytes.add(12);
    let raw = param_raw_mut();
    let mut off = 0usize;
    while off < raw.len() {
        if backup_en != 0 {
            let word = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
            write_le32(dst, word);
        } else {
            let word = (rom().phy_byte_to_word.unwrap())(dst);
            let bytes = word.to_le_bytes();
            raw[off..off + 4].copy_from_slice(&bytes);
        }
        dst = dst.add(4);
        off += 4;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rf_cal_data_recovery(cal_bytes: *const u8) {
    if cal_bytes.is_null() {
        return;
    }
    core::ptr::copy_nonoverlapping(
        cal_bytes.add(0x12c),
        param_raw_mut().as_mut_ptr().add(0x120),
        236,
    );
    let p = param_fields_mut();
    p.pwdet_ref_da = read_le16(cal_bytes.add(230));
    p.pwdet_ref_dc = read_le16(cal_bytes.add(232));
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rfcal_data_check_value(
    cal_bytes: *mut u8,
    cal_buf: *mut u8,
    check_en: u8,
) -> u16 {
    if cal_bytes.is_null() || cal_buf.is_null() {
        return if check_en != 0 { 1 } else { 0 };
    }
    let raw = param_raw();
    let p = param_fields();

    if check_en == 0 {
        rf_cal_data_recovery(cal_bytes);

        for i in 0..20usize {
            let off = 0x124 + i * 2;
            let v = u16::from_le_bytes([raw[off], raw[off + 1]]);
            write_le16(cal_buf.add(i * 2), v);
        }
        for i in 0..12usize {
            let off = 0x182 + i * 2;
            let v = u16::from_le_bytes([raw[off], raw[off + 1]]);
            write_le16(cal_buf.add(40 + i * 2), v);
        }
        for i in 0..6usize {
            write_le16(cal_buf.add(64 + i * 2), p.rx_cal_iq[i]);
        }
        write_le16(cal_buf.add(76), p.tx_cal_17e[1]);

        *cal_buf.add(78) = raw[0x172];
        *cal_buf.add(79) = raw[0x173];
        *cal_buf.add(80) = raw[0x174];
        *cal_buf.add(81) = raw[0x176];
        *cal_buf.add(82) = raw[0x177];
        *cal_buf.add(83) = raw[0x178];

        core::ptr::copy_nonoverlapping(p.txcap_tbl.as_ptr(), cal_buf.add(84), 9);
        return 0;
    }

    let mut mismatch_cnt = 0u16;
    let abs_fn = rom().abs_temp.unwrap();

    for blk in 0..5usize {
        let base = blk * 8;
        for j in 0..2usize {
            let saved = read_le16(cal_buf.add(base + j * 2));
            let off = 0x124 + base + j * 2;
            let cur = u16::from_le_bytes([raw[off], raw[off + 1]]);
            if abs_fn((saved as i32) - (cur as i32)) >= 5 {
                mismatch_cnt += 1;
            }
        }
    }

    for blk in 0..3usize {
        let base = blk * 8;
        for j in 0..2usize {
            let saved = read_le16(cal_buf.add(40 + base + j * 2));
            let off = 0x182 + base + j * 2;
            let cur = u16::from_le_bytes([raw[off], raw[off + 1]]);
            if abs_fn((saved as i32) - (cur as i32)) >= 5 {
                mismatch_cnt += 1;
            }
        }
    }

    for i in 0..2usize {
        let mut iq_saved = [0i8; 2];
        let mut iq_cur = [0i8; 2];
        get_iq_value(iq_saved.as_mut_ptr(), read_le16(cal_buf.add(64 + i * 2)), 0);
        get_iq_value(iq_cur.as_mut_ptr(), p.rx_cal_iq[i], 0);
        for k in 0..2usize {
            if abs_fn((iq_saved[k] as i32) - (iq_cur[k] as i32)) >= 5 {
                mismatch_cnt += 1;
            }
        }
    }

    for i in 0..4usize {
        let mut iq_saved = [0i8; 2];
        let mut iq_cur = [0i8; 2];
        get_iq_value(iq_saved.as_mut_ptr(), read_le16(cal_buf.add(68 + i * 2)), 1);
        get_iq_value(iq_cur.as_mut_ptr(), p.rx_cal_iq[2 + i], 1);
        for k in 0..2usize {
            if abs_fn((iq_saved[k] as i32) - (iq_cur[k] as i32)) >= 5 {
                mismatch_cnt += 1;
            }
        }
    }

    {
        let mut iq_saved = [0i8; 2];
        let mut iq_cur = [0i8; 2];
        get_iq_value(iq_saved.as_mut_ptr(), read_le16(cal_buf.add(76)), 0);
        get_iq_value(iq_cur.as_mut_ptr(), p.tx_cal_17e[1], 0);
        for k in 0..2usize {
            if abs_fn((iq_saved[k] as i32) - (iq_cur[k] as i32)) >= 5 {
                mismatch_cnt += 1;
            }
        }
    }

    for i in 0..3usize {
        let diff = (*cal_buf.add(78 + i) as i8 as i32) - (raw[0x172 + i] as i8 as i32);
        if abs_fn(diff) >= 5 {
            mismatch_cnt += 1;
        }
    }

    for i in 0..3usize {
        let diff = (*cal_buf.add(81 + i) as i8 as i32) - (raw[0x176 + i] as i8 as i32);
        if abs_fn(diff) >= 5 {
            mismatch_cnt += 1;
        }
    }

    for i in 0..9usize {
        let diff = (*cal_buf.add(84 + i) as i32) - (p.txcap_tbl[i] as i32);
        if abs_fn(diff) >= 5 {
            mismatch_cnt += 1;
        }
    }

    mismatch_cnt
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rf_cal_data_backup(cal_bytes: *mut u8) -> i32 {
    if cal_bytes.is_null() {
        return -1;
    }
    phy_rfcal_data_sub(cal_bytes, 1);
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rfcal_data_check(
    check_en: u8,
    cal_bytes: *mut u8,
    version: u32,
) -> u8 {
    if cal_bytes.is_null() || g_phyFuns.is_null() {
        return 1;
    }
    let Some(b2w) = (*g_phyFuns).phy_byte_to_word else {
        return 1;
    };

    phy_set_mac_data(cal_bytes, version);

    let mut sum = 0u32;
    let mut off = 0usize;
    while off < 0x2f0 {
        sum = sum.wrapping_add(b2w(cal_bytes.add(off)));
        off += 4;
    }

    let checksum = sum ^ 0xffff_ffff;
    let stored = b2w(cal_bytes.add(0x2f0));

    if check_en != 0 {
        return if checksum != stored { 1 } else { 0 };
    }

    write_le32(cal_bytes.add(0x2f0), checksum);
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rf_init() {
    let dco: [u16; 4] = [256, 256, 256, 256];
    let f = rom();

    get_chip_version();
    bias_reg_set(1);
    (f.open_i2c_xpd.unwrap())();
    i2c_bbpll_set();

    clear_bits32(0x6000_e130, 0x0002_0000);
    openmac_idf_sys::mmio::set_bits32(0x6000_e130, 0x0002_0000);

    (f.i2cmst_reg_init.unwrap())();
    (f.fe_reg_init.unwrap())();
    tsens_read_init_new();
    (f.tx_pwctrl_bg_init.unwrap())();
    (f.fe_i2c_reg_renew.unwrap())();

    clear_bits32(0x6000_6110, 0x0000_0300);

    (f.pbus_debugmode.unwrap())();
    (f.pbus_set_dco.unwrap())(dco.as_ptr());
    (f.pbus_xpd_tx_off.unwrap())();
    (f.pbus_xpd_rx_off.unwrap())();
    (f.pbus_workmode.unwrap())();

    phy_get_i2c_data();
    (f.phy_i2c_init1.unwrap())();
    rc_cal();
    phy_i2c_init2();
    set_chan_freq_hw_init(2, 4);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bb_init() {
    call_phy_set_pwdet_power(true);

    let p = param_fields_mut();
    if (p.phy_status_bits & 0x0001_0000) == 0 {
        set_pbus_mem();
        p.phy_status_bits |= 0x0001_0000;
    }

    tx_gain_set();

    if (p.phy_status_bits & 0x0008_0000) == 0 {
        txdc_cal_init(p.pbus_dco_tbl.as_mut_ptr(), 15, 32, 0);
        p.phy_status_bits |= 0x0008_0000;
    }

    pwdet_code_cal();
    tx_cap_init();
    freq_i2c_data_write();
    txpwr_offset();
    tx_pwctrl_init();
    txiq_cal_init();
    let f = rom();
    (f.write_txrate_power_offset.unwrap())();
    bt_tx_gain_init();
    let _ = (f.tsens_temp_read.unwrap())();
    phy_rx_table_init();
    rfrx_sat_rst(0);
    phy_check_rx_sat();
    set_rx_gain_table(0x985, 0);
    rfrx_sat_rst(1);
    (f.phy_reg_init.unwrap())();
    rx_11b_opt(1);

    phy_set_tx_seed(if p.signal_test_en != 0 { 76 } else { 37 });
    (f.enable_agc.unwrap())();
    phy_2448m_spur_pwr(0);

    p.noisefloor_164 = -384;
    p.rx_cal_1f8 = (-384i16) as u16;
    chip_v7_set_chan(11, 0);
    call_phy_set_pwdet_power(false);

    if p.combo_module != 0 {
        phy_wifi_enable_set(0);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn register_chipv7_phy(
    init_data: *const EspPhyInitData,
    cal_data: *mut EspPhyCalibrationData,
    cal_mode: u32,
) -> i32 {
    let mut default_init_data = EspPhyInitData { params: [0u8; 128] };
    let mut cal_check_buf = [0u8; 96];

    default_init_data.params[2..16].copy_from_slice(&S_PWR_LIMIT_DEFAULT);

    get_chip_version();
    pwr_limit_force(default_init_data.params.as_mut_ptr());
    phy_get_romfunc_addr();

    let f = rom();
    let mut mode = cal_mode as u8;
    (f.phy_dis_hw_set_freq.unwrap())();
    (f.i2c_master_reset.unwrap())();

    let p = param_fields_mut();
    if p.cal_flag_e5 == 0 {
        let src_init = if !init_data.is_null() {
            init_data
        } else {
            &default_init_data as *const EspPhyInitData
        };
        register_chipv7_phy_init_param(src_init);
    }

    let mut check_fail = 0u8;
    let cal_bytes = cal_data as *mut u8;

    if p.cal_flag_e5 == 0 {
        if cal_bytes.is_null() {
            check_fail = 1;
            mode = 2;
            p.phy_status_bits = 0;
        } else {
            let ver = phy_get_rf_cal_version();
            check_fail = phy_rfcal_data_check(1, cal_bytes, ver);

            if mode == 1 && check_fail != 0 {
                mode = 2;
            }

            if mode != 1 && check_fail == 0 {
                phy_rfcal_data_check_value(cal_bytes, cal_check_buf.as_mut_ptr(), 0);
                p.phy_status_bits = 0;
            } else if mode == 1 {
                rf_cal_data_recovery(cal_bytes);
                p.phy_status_bits &= 0xfffe_fddf;
            } else {
                p.phy_status_bits = 0;
            }
        }
    }

    let saved_status = p.phy_status_bits;

    rf_init();
    bb_init();

    get_temp_init(
        (((saved_status >> 5) & 1) ^ 1) as u8,
        (((saved_status >> 20) & 1) ^ 1) as u8,
    );

    if p.cal_flag_e5 == 0 && mode != 1 && !cal_bytes.is_null() {
        if check_fail == 0 {
            let diff_cnt = phy_rfcal_data_check_value(cal_bytes, cal_check_buf.as_mut_ptr(), 1);
            if diff_cnt != 0 {
                check_fail = 1;
            }
        }
        rf_cal_data_backup(cal_bytes);
        let ver = phy_get_rf_cal_version();
        phy_rfcal_data_check(0, cal_bytes, ver);
    }

    if p.cal_flag_e5 == 0 && p.rfpll_flag_11e != 0 {
        chip_v7_set_chan_offset(0);
    }

    (f.phy_bbpll_cal.unwrap())(0);
    write32(0x6001_cd0c, 23);
    let _ = (f.i2c_readReg.unwrap())(99, 1, 0);

    p.cal_flag_e5 = 1;
    (f.phy_en_hw_set_freq.unwrap())();

    check_fail as i32
}

// ==========================================================================
// Public & Internal PHY API Wrappers (from phy_api.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_wakeup_init() {
    ram_phy_wakeup_init();
    let p = param_fields_mut();
    if (p.phy_status_bits & (1 << 5)) == 0 {
        get_rf_freq_init();
        (rom().write_chan_freq.unwrap())(p.cur_chan);
        p.phy_status_bits |= 1 << 5;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_close_rf() {
    ram_phy_close_rf();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_xpd_tsens() {
    let p = param_fields_mut();
    if p.tsens_xpd_flag == 0 {
        call_phy_set_tsens_power(false);
    }
    p.tsens_xpd_flag = 1;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn RFChannelSel(chan: i8, bw: i8) {
    chip_v7_set_chan(chan as u8, bw as u8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_change_channel(freq: u16, bw: i8) -> i32 {
    set_chanfreq(freq, bw as u8);
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rx_rifs_en(en: u8) {
    wifi_rifs_mode_en(en != 0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_bbpll_en_usb(en: bool) {
    param_fields_mut().enable_usb = if en { 1 } else { 0 };
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_bt_power_track(en: u8) {
    param_fields_mut().bt_power_track_en = en;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_rf_cal_version() -> u32 {
    0x2c7
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn noise_check_loop(_a: u8, _b: u8) {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_pwctrl_background(a: i32, b: i32) {
    ram_tx_pwctrl_background(a as u8, b as u8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_force_rx_gain(en: u8, gain: u8) {
    call_rom_rx_gain_force(en, gain);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_rx_gain(arg: i8) -> u8 {
    let sat_fn = rom().get_data_sat.unwrap();
    let sat = sat_fn(arg as i32, 0, -100);
    let res = sat_fn((sat as i8 as i32) + 95, param_fields().rx_gain_1f6 as i32, 0);
    res as u8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rx_band_set(mode: u8, arg: u8) {
    let f = rom();
    let w = f.i2c_writeReg.unwrap();
    let raw167 = param_raw()[0x167];
    if mode == 0 {
        w(103, 0, 4, raw167);
        w(103, 0, 5, raw167);
        return;
    }

    let base = (raw167 as u32) + 8;
    let div = if arg < 19 { arg as u32 } else { 19u32 };
    let scaled = if div != 0 {
        ((base * 19) / div) as i32 - 8
    } else {
        -8
    };
    let reg_val = (f.get_data_sat.unwrap())(scaled as u16 as i32, 60, 2) as u8;
    w(103, 0, 4, reg_val);
    w(103, 0, 5, reg_val);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_param_set(val: u8) {
    param_fields_mut().analog_cal_2a5 = if val != 0 { 1 } else { 0 };
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_init_param_set(param: u8) {
    param_fields_mut().combo_module = param & 1;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_rfdata_num() -> u32 {
    0x2f4
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_tx_cfg(ant0: u8) {
    ant_wifitx_cfg(ant0, ant0);
    ant_bttx_cfg(ant0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_rx_cfg(auto_en: bool, ant0: u8, ant1: u8) {
    ant_wifirx_cfg(auto_en, ant0, ant1);
    ant_btrx_cfg(auto_en, ant0, ant1);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_wftx_ref_set(
    a0: u8,
    a1: u8,
    a2: u8,
    a3: u8,
    a4: u8,
    a5: u8,
    a6: u32,
    a7: u32,
    a8: u32,
) {
    let raw = param_raw_mut();
    raw[0x2c8] = a0;
    raw[0x2c9] = a1;
    raw[0x2ca] = a2;
    raw[0x2cb] = a3;
    raw[0x2cc] = a4;
    raw[0x2cd] = a5;
    raw[0x2ce] = (a6 & 0xff) as u8;
    raw[0x2cf] = ((a6 >> 8) & 0xff) as u8;
    raw[0x2d0] = ((a6 >> 16) & 0xff) as u8;
    raw[0x2d1] = (a7 & 0xff) as u8;
    raw[0x2d2] = ((a7 >> 8) & 0xff) as u8;
    raw[0x2d3] = ((a7 >> 16) & 0xff) as u8;
    raw[0x2d4] = (a8 & 0xff) as u8;
    raw[0x2d5] = ((a8 >> 8) & 0xff) as u8;
    raw[0x2d6] = ((a8 >> 16) & 0xff) as u8;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_tx_seed(seed: u8) {
    rmw32(0x6001_c400, 0x0000_007f, (seed & 0x7f) as u32);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_tx_seed() -> u8 {
    (read32(0x6001_c400) & 0x7f) as u8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_signal_test(en: u8) {
    param_fields_mut().signal_test_en = en;
}
