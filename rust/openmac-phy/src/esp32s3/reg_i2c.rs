//! ESP32-S3 PHY register, analog I2C master, PBUS, basic channel/interp,
//! feature/antenna, and debug helpers (ported from `phy_s3_reg_i2c.c`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_char;
use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};
use openmac_idf_sys::rtos::delay_us;

use super::cal::pbus_rx_dco_cal;
use super::init::phy_get_rf_cal_version;
use super::rom::{
    call_phy_i2c_enter_critical, call_phy_i2c_exit_critical, param_fields, param_fields_mut,
    param_raw, rom,
};

// ==========================================================================
// 1. Version & Debug Helpers (minimal open-source replacement of phy_debug.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static mut phy_version_str: [u8; 40] = [0; 40];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_phy_version_str() -> *mut c_char {
    let ver = phy_get_rf_cal_version();
    let dst = &mut *core::ptr::addr_of_mut!(phy_version_str);
    dst.fill(0);

    // Format "<ver>,open-s3,rust\0" without pulling in core::fmt machinery.
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    let mut v = ver;
    if v == 0 {
        digits[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < digits.len() {
            digits[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
    }

    let mut pos = 0usize;
    while n > 0 && pos < dst.len() - 1 {
        n -= 1;
        dst[pos] = digits[n];
        pos += 1;
    }

    let suffix = b",open-s3,rust";
    let mut i = 0usize;
    while i < suffix.len() && pos < dst.len() - 1 {
        dst[pos] = suffix[i];
        pos += 1;
        i += 1;
    }
    dst[pos] = 0;

    dst.as_mut_ptr() as *mut c_char
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_bias_ref_code() -> u16 {
    let f = rom();
    (f.i2c_writeReg_Mask.unwrap())(106, 0, 2, 1, 1, 1);
    (f.i2c_writeReg_Mask.unwrap())(106, 0, 7, 3, 2, 1);
    let ref_code = (f.get_sar2_vol.unwrap())(3);
    (f.i2c_writeReg_Mask.unwrap())(106, 0, 2, 1, 1, 0);
    (f.i2c_writeReg_Mask.unwrap())(106, 0, 7, 3, 2, 0);
    ref_code
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_vdd33() -> u16 {
    let f = rom();
    let bias_ref = get_bias_ref_code();
    (f.pbus_debugmode.unwrap())();
    (f.pbus_force_test.unwrap())(4, 1, 2);
    (f.i2c_writeReg_Mask.unwrap())(107, 0, 9, 7, 7, 1);

    let sar2_vol = (f.get_sar2_vol.unwrap())(3);
    let mut vdd33 = sar2_vol;
    if bias_ref != 0 {
        vdd33 = (((sar2_vol as u32) * 3840) / (bias_ref as u32)) as u16;
    }

    (f.i2c_writeReg_Mask.unwrap())(107, 0, 9, 7, 7, 0);
    (f.pbus_force_test.unwrap())(4, 1, 0);
    (f.pbus_workmode.unwrap())();
    vdd33
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_iq_value(iq: *mut i8, reg_val: u16, kind: u8) {
    let shifted = (reg_val >> 6) as u32;
    let val_i = if kind != 0 {
        let v = shifted & 0x3f;
        if v > 31 {
            (v as i32 - 64) as i8
        } else {
            v as i8
        }
    } else {
        let v = shifted & 0x1f;
        if v > 15 {
            (v as i32 - 32) as i8
        } else {
            v as i8
        }
    };
    *iq.add(0) = val_i;

    let q_raw = (reg_val & 0x3f) as u32;
    *iq.add(1) = if q_raw > 31 {
        (q_raw as i32 - 64) as i8
    } else {
        q_raw as i8
    };
}

// ==========================================================================
// 2. Register / AGC / Tone / Backup Control (from phy_reg.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rx_agc_reg_opt() {
    rmw32(0x6001_c1b0, !0xf01f_ffff, 0x0400_0000);
    let _ = read32(0x6001_c068);
    write32(0x6001_c068, 0x404);
    rmw32(0x6001_c05c, !0xfff8_0000, 0x4e20);
    rmw32(0x6001_c134, !0xffff_f000, 0xa60);
    rmw32(0x6001_c134, !0xf8ff_ffff, 0x0500_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rx_11b_opt(en: u8) {
    if en != 0 {
        set_bits32(0x6001_c044, 0x003f_0000);
        rmw32(0x6001_c044, !0xffff_c0ff, 0x0000_2100);
        rmw32(0x6001_c124, !0xffff_03ff, 0x0000_8400);
        rmw32(0x6001_c124, 0x0000_000f, 0x0000_0003);
        rmw32(0x6001_c804, !0xffff_0fff, 0x0000_9000);
        rmw32(0x6001_c104, 0x0000_01ff, 0x0000_01e2);
    } else {
        rmw32(0x6001_c044, !0xffc0_ffff, 0x003e_0000);
        rmw32(0x6001_c044, !0xffff_c0ff, 0x0000_1800);
        rmw32(0x6001_c124, !0xffff_03ff, 0x0000_6000);
        rmw32(0x6001_c124, 0x0000_000f, 0x0000_0004);
        rmw32(0x6001_c804, !0xffff_0fff, 0x0000_6000);
        rmw32(0x6001_c104, 0x0000_01ff, 0x0000_01c8);
    }
    set_bits32(0x6002_6010, 0x0002_0000);
    rx_agc_reg_opt();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_set_pbus_reg() {
    let p = param_fields();
    write32(0x6000_60e0, p.pbus_reg[0]);
    write32(0x6000_60e4, p.pbus_reg[1]);
    write32(0x6000_60e8, p.pbus_reg[2]);
    write32(0x6000_60ec, p.pbus_reg[3]);
    write32(0x6000_60f0, p.pbus_reg[4]);
    write32(0x6000_60f4, p.pbus_reg[5]);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_write_txrate_power_offset() {
    write32(0x6000_6180, 0x0000_0000);
    write32(0x6000_6184, 0x1111_1111);
    write32(0x6000_6188, 0x0000_0000);
    write32(0x6000_618c, 0x1111_1111);
    write32(0x6000_6190, 0x4444_5555);
    write32(0x6000_6194, 0x2222_3333);
    write32(0x6000_6198, 0x4444_5555);
    write32(0x6000_619c, 0x2222_3333);
    write32(0x6000_61a0, 0xa666_a666);
    write32(0x6000_61a4, 0xb777_b777);
    write32(0x6000_61a8, 0xc888_c888);
    write32(0x6000_61ac, 0xd999_d999);
    write32(0x6000_61b0, 0x7654_3210);
    write32(0x6000_61b4, 0xfedc_ba98);
    write32(0x6000_61b8, 0x7654_3210);
    write32(0x6000_61bc, 0xfedc_ba98);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_open_i2c_xpd() {
    set_bits32(0x6000_8034, 0xf800_0000);
    set_bits32(0x6000_8000, 0x0000_0080);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_set_tx_dig_gain(force_en: u8, gain: u16) {
    if force_en != 0 {
        clear_bits32(0x6000_6000, 0x0400_0000);
        rmw32(0x6000_6088, !0xffff_00ff, ((gain & 0xff) as u32) << 8);
    } else {
        set_bits32(0x6000_6000, 0x0400_0000);
        clear_bits32(0x6000_6088, !0xffff_00ff);
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
unsafe fn pack_le32_bytes(p: *const u8) -> u32 {
    (*p.add(0) as u32)
        | ((*p.add(1) as u32) << 8)
        | ((*p.add(2) as u32) << 16)
        | ((*p.add(3) as u32) << 24)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_bt_tx_dig_gain(gain: *const u8) {
    write32(0x6000_6014, pack_le32_bytes(gain.add(0)));
    write32(0x6000_6018, pack_le32_bytes(gain.add(4)));
    write32(0x6000_601c, pack_le32_bytes(gain.add(8)));
    write32(0x6000_6020, pack_le32_bytes(gain.add(12)));
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_wifi_agc_sat_gain(val: u32) {
    write32(0x6001_c064, val);
    write32(0x6001_c114, val);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_bt_filter_reg() {
    set_bits32(0x6001_104c, 0x0000_0010);
    set_bits32(0x6000_6100, 0x0040_0000);
    set_bits32(0x6000_6100, 0x0200_0000);
    rmw32(0x6000_6100, !0xfe7f_ffff, 0x0080_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_wifi_tx_dig_gain_reg(gain: *const u8) {
    write32(0x6000_6024, pack_le32_bytes(gain.add(0)));
    write32(0x6000_6028, pack_le32_bytes(gain.add(4)));
    write32(0x6000_602c, pack_le32_bytes(gain.add(8)));

    let g13 = *gain.add(13) as u32;
    let w3 = (*gain.add(12) as u32) | (g13 << 8) | (g13 << 16) | (g13 << 24);
    write32(0x6000_6030, w3);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_xpd_tsens() {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_freq_mem_backup(backup_en: u8, mut mem: *mut u32) {
    if mem.is_null() {
        return;
    }
    let base = read32(0x6000_e0c4) & 0xffff_fd00;
    let mut i = 0u32;
    while i < 85 {
        let idx = i * 3;
        write32(0x6000_e0c4, base | idx);
        if backup_en != 0 {
            *mem.add(0) = read32(0x6000_e0c0);
            write32(0x6000_e0c4, base | (idx + 1));
            *mem.add(1) = read32(0x6000_e0c0);
        } else {
            write32(0x6000_e148, *mem.add(0));
            write32(0x6000_e0c4, base | idx | 0x200);
            write32(0x6000_e0c4, base | idx);
            write32(0x6000_e0c4, base | (idx + 1));
            write32(0x6000_e148, *mem.add(1));
            write32(0x6000_e0c4, base | (idx + 1) | 0x200);
            write32(0x6000_e0c4, base | (idx + 1));
        }
        mem = mem.add(2);
        i += 1;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_ant_init() {
    clear_bits32(0x6001_c11c, !0xffff_e800);
    rmw32(0x6001_c030, !0xfffc_07ff, 0x0001_a000);
    rmw32(0x6001_c120, !0x00ff_00ff, 0x1e00_1e00);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static DIG_REGS: [u32; 21] = [
    0x6001_cd0c, 0x6001_cc0c, 0x6001_cd08, 0x6001_cd04,
    0x6001_c074, 0x6001_c11c, 0x6000_60b0, 0x6000_60b4,
    0x6000_60b8, 0x6000_60bc, 0x6001_c860, 0x6001_c87c,
    0x6001_c02c, 0x6001_c018, 0x6001_c01c, 0x6001_c010,
    0x6001_c014, 0x6001_c044, 0x6001_c108, 0x6001_c0cc,
    0x6001_c124,
];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_phy_dig_reg_backup(backup_en: u8, mem: *mut u32) -> u8 {
    if mem.is_null() {
        return 0;
    }
    if backup_en != 0 {
        for (i, &addr) in DIG_REGS.iter().enumerate() {
            *mem.add(i) = read32(addr);
        }
    } else {
        for (i, &addr) in DIG_REGS.iter().enumerate() {
            write32(addr, *mem.add(i));
        }
    }
    21
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_disable_wifi_agc() {
    rmw32(0x6001_c01c, !0xff00_ffff, 0x007f_0000);
    set_bits32(0x6001_c034, 0x0000_0080);
    set_bits32(0x6001_c080, 0x0000_0001);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_enable_wifi_agc() {
    clear_bits32(0x6001_c080, 0x0000_0001);
    rmw32(0x6001_c01c, !0xff00_ffff, 0x0020_0000);
    set_bits32(0x6001_c034, 0x0000_0080);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn btbb_wifi_bb_cfg2() {
    set_bits32(0x6002_6010, 0x000f_000b);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_fe_i2c_reg_renew() {
    rmw32(0x6000_e058, 0x0000_00ff, 100);
    rmw32(0x6000_e060, !0xffff_00ff, 0x0000_5000);
    set_bits32(0x6000_6000, 0x0400_0000);
    set_bits32(0x6000_6000, 0x0800_0000);
    rmw32(0x6000_e048, !0xfffe_000f, 0x0001_fe00);
    rmw32(0x6000_60fc, !0xffff_00ff, 0x0000_c800);
    btbb_wifi_bb_cfg2();
    (rom().i2c_writeReg.unwrap())(102, 0, 5, param_fields().bbpll_reg5_val);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_wifi_enable_set(enable: u8) {
    if enable != 0 {
        set_bits32(0x6002_600c, 0x0000_0002);
    } else {
        clear_bits32(0x6002_600c, 0x0000_0002);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_agc_reg_init(a: u8, b: u8) {
    let v = (a.wrapping_sub(3) as u32) & 0x7f;
    rmw32(0x6001_c13c, !0xfe03_ffff, v << 18);
    rmw32(0x6001_c094, 0x0000_01fc, v << 2);
    write32(0x6001_c0a4, ((b as u32) << 15) | 0x2346);
    rmw32(
        0x6001_c02c,
        !0x007f_80ff,
        0x3280_0000 | (((a as u32) << 8) & 0xcd00_7f00),
    );
    clear_bits32(0x6001_c02c, 0x0080_0000);
    rmw32(0x6001_c05c, !0xfff8_0000, 0x0000_0bb8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_bb_reg_init() {
    write32(0x6001_cc48, 0x1704_33af);
    set_bits32(0x6001_c400, 0x0000_6000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txiq_set_reg(val: i8, phase_en: u8) -> i8 {
    let mut v = val as i32;
    if phase_en != 0 {
        if v > 15 {
            v = 15;
        } else if v < -15 {
            v = -15;
        }
        rmw32(0x6000_607c, 0x0000_001f, (v as u32) & 0x1f);
    } else {
        if v > 31 {
            v = 31;
        } else if v < -31 {
            v = -31;
        }
        rmw32(0x6000_607c, !0xffff_f81f, ((v as u32) & 0x3f) << 5);
    }
    v as i8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rxiq_set_reg(val: i8, phase_en: u8) -> i8 {
    let mut v = val as i32;
    if phase_en != 0 {
        v /= 2;
        if v > 15 {
            v = 15;
        } else if v < -15 {
            v = -15;
        }
        rmw32(0x6000_607c, !0xffe0_ffff, ((v as u32) & 0x1f) << 16);
        (v * 2) as i8
    } else {
        if v > 31 {
            v = 31;
        } else if v < -31 {
            v = -31;
        }
        rmw32(0x6000_607c, !0xf81f_ffff, ((v as u32) & 0x3f) << 21);
        v as i8
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn start_tx_tone_step(
    en0: u8,
    freq0: i16,
    gain0: u8,
    en1: u8,
    freq1: i16,
    gain1: u8,
) {
    let bit29 = (read32(0x6000_6040) >> 29) & 1;

    if (en0 | en1) != 0 {
        clear_bits32(0x6000_6000, 0x0400_0000);
        set_bits32(0x6000_61e4, 0x0000_0400);
    } else {
        set_bits32(0x6000_6000, 0x0400_0000);
        clear_bits32(0x6000_61e4, 0x0000_0400);
    }

    let g0_neg = (((gain0 as i8).wrapping_neg() as u8) as u32) << 10;
    let g1_neg = (((gain1 as i8).wrapping_neg() as u8) as u32) << 10;
    let en0_bits = (en0 as u32) << 18;
    let en1_bits = (en1 as u32) << 18;

    if bit29 != 0 {
        rmw32(0x6000_6050, 0x0000_0003, (freq0 as i32 as u32) & 0x3);
        rmw32(0x6000_6050, 0x0000_000c, ((freq1 as i32 as u32) & 0x3) << 2);

        let w0 = (en0_bits | ((freq0 >> 2) as i32 as u32) | g0_neg) & 0x0fff_ffff;
        let w1 = (en1_bits | ((freq1 >> 2) as i32 as u32) | g1_neg) & 0x0fff_ffff;
        rmw32(0x6000_6040, 0x0fff_ffff, w0);
        rmw32(0x6000_6044, 0x0fff_ffff, w1);
    } else {
        let w0 = (en0_bits | (freq0 as i32 as u32) | g0_neg) & 0x0fff_ffff;
        let w1 = (en1_bits | (freq1 as i32 as u32) | g1_neg) & 0x0fff_ffff;
        rmw32(0x6000_6040, 0x0fff_ffff, w0);
        rmw32(0x6000_6044, 0x0fff_ffff, w1);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn start_tx_tone(
    en0: u8,
    freq0_khz: i16,
    gain0: u8,
    en1: u8,
    freq1_khz: i16,
    gain1: u8,
) {
    let (f0, f1) = if (read32(0x6000_6040) & (1 << 29)) != 0 {
        (
            ((((freq0_khz as i32) << 7) / 5) & 0xfff) as i16,
            ((((freq1_khz as i32) << 7) / 5) & 0xfff) as i16,
        )
    } else {
        (
            ((((freq0_khz as i32) << 5) / 5) & 0x3ff) as i16,
            ((((freq1_khz as i32) << 5) / 5) & 0x3ff) as i16,
        )
    };
    start_tx_tone_step(en0, f0, gain0, en1, f1, gain1);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn stop_tx_tone(mode: u8) {
    if mode == 1 {
        clear_bits32(0x6000_6040, 0x0004_0000);
    } else if mode == 2 {
        clear_bits32(0x6000_6044, 0x0004_0000);
        clear_bits32(0x6000_604c, 0x0004_0000);
    } else if mode == 3 {
        clear_bits32(0x6000_604c, 0x0004_0000);
    } else {
        clear_bits32(0x6000_6040, 0x0004_0000);
        clear_bits32(0x6000_6044, 0x0004_0000);
        clear_bits32(0x6000_604c, 0x0004_0000);
    }
    set_bits32(0x6000_6000, 0x0400_0000);
    clear_bits32(0x6000_61e4, 0x0000_0400);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn read_hw_noisefloor() -> i16 {
    let raw = read32(0x6001_c08c) & 0xfff;
    let signed_val = raw.wrapping_sub(0x1000) as i32;
    (signed_val >> 2) as i16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_check_noise_floor() -> i16 {
    clear_bits32(0x6001_c018, 0x0080_0000);
    set_bits32(0x6001_c018, 0x0200_0000);
    clear_bits32(0x6001_c018, 0x0200_0000);
    set_bits32(0x6001_c018, 0x0080_0000);

    let t0 = read32(0x6003_5000);
    let mut timeout = 0u8;
    while (read32(0x6001_c018) & (1 << 24)) == 0 {
        if read32(0x6003_5000).wrapping_sub(t0) > 10000 {
            timeout = 1;
            break;
        }
    }

    let raw = ((read32(0x6001_c050) & 0x3ff) as i32) - 1024;
    let mut nf = if raw < -351 {
        if raw < -400 { -400 } else { raw as i16 }
    } else {
        -352
    };
    if timeout != 0 {
        nf = nf.wrapping_neg();
    }
    nf
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_set_noise_floor(_nf: i16) -> u8 {
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_phy_bbpll_cal(en: u8) {
    rmw32(0x6000_e040, 0x0000_000c, if en != 0 { 0x8 } else { 0x4 });
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rx_sense_set(val: u8) {
    let shifted = (val as u32) << 23;
    rmw32(0x6001_c010, !0x007f_ffff, shifted);
    rmw32(0x6001_c014, !0x007f_ffff, shifted);
    rmw32(0x6001_c044, 0x0000_00ff, val as u32);
    if val == 0 {
        set_bits32(0x6001_c108, 0x0000_0200);
    } else {
        clear_bits32(0x6001_c108, 0x0000_0200);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_state_set(state: u8) {
    rmw32(0x6000_60b0, !0x3f3f_3f3f, 0x0040_4000);
    rmw32(0x6000_60b4, !0x3f3f_3f3f, (state as u32) << 30);
    rmw32(
        0x6000_60b8,
        !0x3f3f_3f3f,
        ((state as u32) << 6) & 0xc0c0_c0c0,
    );
    clear_bits32(0x6000_60bc, 0x0000_00c0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_close_pa(close: u8) {
    if close != 0 {
        rmw32(0x6000_6110, !0xffff_f3ff, 0x0000_0800);
        clear_bits32(0x6000_610c, 0x0000_0004);
        clear_bits32(0x6000_610c, 0x0000_0010);
    } else {
        set_bits32(0x6000_610c, 0x0000_0004);
        set_bits32(0x6000_610c, 0x0000_0010);
        clear_bits32(0x6000_6110, !0xffff_f3ff);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_fetx_delay() -> u16 {
    let v0 = read32(0x6000_6070);
    let v1 = read32(0x6000_6090);
    if (v0 & (1 << 30)) != 0 {
        return 0;
    }
    (v1 & 0x1ff) as u16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_fft_scale_force(en: u8, scale: u8) {
    rmw32(0x6001_cc00, !0xf00f_ffff, (scale as u32) << 20);
    clear_bits32(0x6001_cc00, 0x0008_0000);
    rmw32(
        0x6001_cc00,
        0x0008_0000,
        ((en as u32) << 19) & 0x0008_0000,
    );
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_freq_correct(en: u8, offset: i16) {
    if en != 0 {
        let step = ((offset as i32) * 2) / 5;
        rmw32(0x6001_d030, 0x0000_03ff, 250);
        rmw32(0x6000_6090, 0x0000_01ff, 250);
        clear_bits32(0x6000_6070, 0x4000_0000);
        rmw32(0x6000_6064, 0x000f_ffff, 0x000f_4240);
        rmw32(
            0x6000_6068,
            0x000f_ffff,
            (0x000f_4240i32.wrapping_add(step) as u32) & 0x000f_ffff,
        );

        let gain_code: u32 = if step > 100 {
            2
        } else if step < -100 {
            61
        } else {
            31
        };
        rmw32(0x6001_c850, !0xffff_81ff, gain_code << 9);
        rmw32(0x6001_c850, 0x0000_01ff, (step as u32) & 0x1ff);
        rmw32(0x6001_cc98, 0x0000_03ff, (step as u32) & 0x3ff);
    } else {
        clear_bits32(0x6001_d030, 0x0000_03ff);
        clear_bits32(0x6000_6090, 0x0000_01ff);
        set_bits32(0x6000_6070, 0x4000_0000);
        rmw32(0x6001_c850, !0xffff_81ff, 0x0000_3e00);
        clear_bits32(0x6001_c850, 0x0000_01ff);
        clear_bits32(0x6001_cc98, 0x0000_03ff);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn wifi_rifs_mode_en(en: bool) {
    rmw32(0x6001_c0f4, 0x0000_0001, if en { 1 } else { 0 });
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn force_txrx_off(mode: u8) {
    let mut val = read32(0x6000_6110) & 0xffff_f0ff;
    if mode != 0 {
        write32(0x6000_6110, val | 0x0000_0800);
        delay_us(1);
        val = (read32(0x6000_6110) & 0xffff_f0ff) | 0x0000_0a00;
    } else {
        write32(0x6000_6110, val | 0x0000_0200);
        delay_us(1);
        val = read32(0x6000_6110) & 0xffff_f0ff;
    }
    write32(0x6000_6110, val);
    delay_us(1);
}

// ==========================================================================
// 3. Analog I2C Master & Calibration Control (from phy_i2c.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_set_txcap_reg(txcap_tbl: *const u8, chan: u8) {
    let p = param_fields_mut();
    let override_en = p.txcap_override_en;
    let mut val = [0u8; 3];

    let band_idx = if chan < 4 {
        0usize
    } else if chan <= 8 {
        1usize
    } else {
        2usize
    };

    for i in 0..3usize {
        let tmp = if override_en != 0 {
            [
                p.txcap_override[i * 3],
                p.txcap_override[i * 3 + 1],
                p.txcap_override[i * 3 + 2],
            ]
        } else {
            [
                *txcap_tbl.add(i),
                *txcap_tbl.add(i + 3),
                *txcap_tbl.add(i + 6),
            ]
        };
        val[i] = tmp[band_idx];
    }

    let f = rom();
    (f.i2c_writeReg_Mask.unwrap())(107, 0, 1, 3, 0, val[0]);
    let reg2 = val[2].wrapping_shl(4) | val[1];
    (f.i2c_writeReg.unwrap())(107, 0, 2, reg2);

    p.i2c_data[0] = (p.i2c_data[0] & 0xf0) | val[0];
    p.i2c_data[1] = reg2;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_phy_i2c_init1() {
    let mst0_block: [u8; 10] = [107; 10];
    let mst0_addr: [u8; 10] = [1, 2, 3, 4, 5, 6, 7, 8, 10, 11];
    let mut mst0_data = [0u8; 10];
    let mst1_block: [u8; 10] = [98, 98, 98, 98, 98, 98, 99, 100, 100, 103];
    let mst1_addr: [u8; 10] = [3, 8, 10, 9, 4, 0, 1, 8, 4, 2];
    let mut mst1_data = [0u8; 10];

    call_phy_i2c_enter_critical();

    let p = param_fields();
    for i in 0..10usize {
        mst0_data[i] = p.i2c_data[i];
        mst1_data[i] = p.i2c_data[10 + i];
    }

    let f = rom();
    let mst0_mask = (f.get_i2c_mst0_mask.unwrap())(107);
    rmw32(0x6000_e048, !0xfffe_000f, mst0_mask & 0x0001_fff0);

    (f.i2c_paral_write_num.unwrap())(
        mst0_block.as_ptr(),
        mst0_addr.as_ptr(),
        mst0_data.as_ptr(),
        mst1_block.as_ptr(),
        mst1_addr.as_ptr(),
        mst1_data.as_ptr(),
        10,
        0,
    );

    rmw32(0x6000_e048, !0xfffe_000f, 0x0001_fe00);

    if (f.i2c_readReg_Mask.unwrap())(105, 0, 4, 3, 0) == 0 {
        (f.i2c_sar2_init_code.unwrap())(0x578);
    }

    call_phy_i2c_exit_critical();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_get_i2c_hostid(block: u8) -> u8 {
    let idx = block.wrapping_sub(98);
    let mut host_id = 0u8;
    if idx <= 9 && ((0x227u32 >> idx) & 1) != 0 {
        host_id = 1;
    }
    rmw32(0x6000_e048, !0xfffe_000f, 0x0001_fe00);
    host_id
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_chip_i2c_readReg(block: u8, _host_id: u8, reg_addr: u8) -> u8 {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    call_phy_i2c_enter_critical();
    let mask = (f.get_i2c_read_mask.unwrap())(block);
    let resolved_host = (f.get_i2c_hostid.unwrap())(block);
    let val = (f.chip_i2c_readReg_org.unwrap())(block, mask, resolved_host, reg_addr);
    call_phy_i2c_exit_critical();
    (f.exit_critical_phy.unwrap())(crit);
    val
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_chip_i2c_writeReg(block: u8, _host_id: u8, reg_addr: u8, data: u8) {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    call_phy_i2c_enter_critical();
    let resolved_host = (f.get_i2c_hostid.unwrap())(block);
    let reg_ptr = (0x1800_3800u32 + (resolved_host as u32)) << 2;
    let cmd = 0x0500_0000
        | ((data as u32) << 16)
        | ((reg_addr as u32) << 8)
        | (block as u32);
    write32(reg_ptr, cmd);
    while (read32(reg_ptr) & 0x0200_0000) != 0 {}
    call_phy_i2c_exit_critical();
    (f.exit_critical_phy.unwrap())(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_i2c_bbtop_wakeup() {
    let f = rom();
    let r4 = (f.i2c_readReg.unwrap())(103, 0, 4);
    let r6 = (f.i2c_readReg.unwrap())(103, 0, 6);
    if r4 == 16 && r6 == 16 {
        phy_i2c_init2();
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_i2c_sar2_init_code(code: u16) {
    let f = rom();
    (f.i2c_writeReg_Mask.unwrap())(105, 0, 4, 3, 0, (code >> 8) as u8);
    (f.i2c_writeReg.unwrap())(105, 0, 3, (code & 0xff) as u8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_i2c_init2() {
    let f = rom();
    let w = f.i2c_writeReg.unwrap();
    w(103, 0, 36, 72);
    w(103, 0, 40, 72);
    w(103, 0, 37, 8);
    w(103, 0, 41, 8);
    w(103, 0, 44, 136);
    w(103, 0, 48, 136);
    w(103, 0, 45, 136);
    w(103, 0, 49, 136);
    w(103, 0, 52, 17);
    w(103, 0, 53, 17);
    w(103, 0, 54, 0);
    w(103, 0, 55, 0);

    let raw = param_raw();
    let v103 = raw[0x167];
    let v109 = raw[0x16d];
    w(103, 0, 4, v103);
    w(103, 0, 5, v103);

    let tmp = (v109 as u16).wrapping_sub(10);
    let v29 = if tmp > 5 { tmp as u8 } else { 5 };

    w(103, 0, 12, raw[0x168]);
    w(103, 0, 13, raw[0x168]);
    w(103, 0, 6, raw[0x169]);
    w(103, 0, 7, raw[0x169]);
    w(103, 0, 14, raw[0x16a]);
    w(103, 0, 15, raw[0x16a]);
    w(103, 0, 20, raw[0x16b]);
    w(103, 0, 21, raw[0x16b]);
    w(103, 0, 28, raw[0x16d]);
    w(103, 0, 29, v29);
    w(103, 0, 22, raw[0x16c]);
    w(103, 0, 23, raw[0x16c]);
    w(103, 0, 30, raw[0x16e]);
    w(103, 0, 31, raw[0x16e]);
    w(103, 0, 56, 255);
    (f.i2c_writeReg_Mask.unwrap())(103, 0, 2, 3, 1, 2);

    w(98, 1, 0, 168);
    w(98, 1, 11, 72);
    w(98, 1, 2, 136);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_i2c_data() {
    let p = param_fields_mut();
    let ver = p.chip_ver_20d;
    p.i2c_data[0] = 27;
    p.i2c_data[1] = 119;
    p.i2c_data[2] = if ver == 1 { 7 } else { 8 };
    p.i2c_data[3] = if ver == 1 { 148 } else { 164 };
    p.i2c_data[4] = 10;
    p.i2c_data[5] = 8;
    p.i2c_data[6] = 95;
    p.i2c_data[7] = 10;
    p.i2c_data[8] = 116;
    p.i2c_data[9] = 5;
    p.i2c_data[10] = 127;
    p.i2c_data[11] = 0;
    p.i2c_data[12] = 0xf0;
    p.i2c_data[13] = 2;
    p.i2c_data[14] = 63;
    p.i2c_data[15] = 0xa8;
    p.i2c_data[16] = 0xf3;
    p.i2c_data[17] = 0x94;
    p.i2c_data[18] = 68;
    p.i2c_data[19] = 38;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn i2c_bbpll_set() {
    let f = rom();
    let p = param_fields_mut();
    (f.i2c_writeReg_Mask.unwrap())(102, 0, 9, 3, 2, 3);
    (f.i2c_writeReg_Mask.unwrap())(102, 0, 9, 5, 4, 2);
    (f.i2c_writeReg_Mask.unwrap())(102, 0, 10, 1, 0, 1);

    p.bbpll_reg9 = (f.i2c_readReg.unwrap())(102, 0, 9);
    p.bbpll_reg10 = (f.i2c_readReg.unwrap())(102, 0, 10);

    if p.enable_usb == 0 {
        (f.i2c_writeReg_Mask.unwrap())(102, 0, 5, 7, 7, 0);
    }
    p.bbpll_reg5_val = (f.i2c_readReg.unwrap())(102, 0, 5);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn bias_reg_set(en: u8) {
    let f = rom();
    let w = f.i2c_writeReg.unwrap();
    if en != 0 {
        w(106, 0, 0, 252);
        let v = if param_fields().chip_ver_20d == 1 {
            127
        } else {
            124
        };
        w(106, 0, 1, v);
    } else {
        w(106, 0, 0, 119);
        w(106, 0, 1, 119);
    }
}

// ==========================================================================
// 4. PBUS Control (from phy_pbus.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_pbus_force_mode(en: u8) {
    if en != 0 {
        clear_bits32(0x6000_610c, 0x0800_0000);
        set_bits32(0x6000_6104, 0x0000_0001);
    } else {
        clear_bits32(0x6000_6104, 0x0000_0001);
        set_bits32(0x6000_610c, 0x0800_0000);
        if (read32(0x6002_600c) & 0x0000_0002) != 0 {
            delay_us(1);
            rmw32(0x6001_c02c, 0xff00_0000, 0x3200_0000);
            set_bits32(0x6001_c02c, 0x0080_0000);
            delay_us(2);
            clear_bits32(0x6001_c02c, 0x0080_0000);
        }
    }
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static DCO_INIT_ONES: [u16; 4] = [1, 1, 1, 1];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_pbus_xpd_tx_on(a: u16, b: u16) {
    let dco = DCO_INIT_ONES;
    let f = rom();
    (f.pbus_set_dco.unwrap())(dco.as_ptr());
    let ft = f.pbus_force_test.unwrap();
    ft(0, 1, 1);
    ft(1, 1, 124);
    ft(1, 2, b);
    ft(4, 1, 127);
    ft(5, 1, a);
    ft(4, 2, 0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txcal_debuge_mode() {
    let p = param_fields();
    let idx = p.txcal_pbus_idx as usize;
    let p1 = p.txcal_pbus_param[idx];
    let p2 = p.txcal_pbus_gain[idx];

    let f = rom();
    (f.set_txclk_en.unwrap())(1);
    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_tx_on.unwrap())(p1 as u16, p2);
    let tx_idx = (f.txbbgain_to_index.unwrap())(p2) as usize;
    (f.pbus_set_dco.unwrap())(p.pbus_dco_tbl.as_ptr().add(tx_idx * 4));
    (f.en_pwdet.unwrap())();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txcal_work_mode() {
    stop_tx_tone(1);
    let f = rom();
    (f.set_txclk_en.unwrap())(0);
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn save_pbus_reg() {
    let p = param_fields_mut();
    p.pbus_reg[0] = read32(0x6000_60e0);
    p.pbus_reg[1] = read32(0x6000_60e4);
    p.pbus_reg[2] = read32(0x6000_60e8);
    p.pbus_reg[3] = read32(0x6000_60ec);
    p.pbus_reg[4] = read32(0x6000_60f0);
    p.pbus_reg[5] = read32(0x6000_60f4);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_TX_ON: [u32; 4] = [0x0007_09ff, 0x0017_13ff, 0x00f5_0000, 0x00f6_0000];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_TX_ON_17: [u32; 4] = [0x0007_09ff, 0x0017_17ff, 0x00f5_0000, 0x00f6_0000];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_OFF_3: [u32; 3] = [0x0004_01ff, 0x0018_01ff, 0x0014_01ff];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_RX_ON: [u32; 8] = [
    0x0004_03ff, 0x0014_f9ff, 0x0018_01ff, 0x0048_01ff,
    0x00f0_0000, 0x00f1_0000, 0x00f2_0000, 0x00f4_0000,
];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_RX_ON_4831: [u32; 8] = [
    0x0004_03ff, 0x0014_f9ff, 0x0018_01ff, 0x0048_31ff,
    0x00f0_0000, 0x00f1_0000, 0x00f2_0000, 0x00f4_0000,
];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_TX_OFF_F9: [u32; 3] = [0x0014_f9ff, 0x0044_ffff, 0x00f3_0000];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_TX_OFF_FD: [u32; 3] = [0x0014_fdff, 0x0044_ffff, 0x00f3_0000];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static SEQ_BT_OFF: [u32; 2] = [0x0044_01ff, 0x0054_01ff];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_pbus_mem() {
    let segs: [(u32, u8, &[u32]); 12] = [
        (0x6000_60e0, 0, &SEQ_TX_ON),
        (0x6000_60e0, 16, &SEQ_OFF_3),
        (0x6000_60e4, 0, &SEQ_RX_ON),
        (0x6000_60e4, 16, &SEQ_OFF_3),
        (0x6000_60e8, 0, &SEQ_TX_OFF_F9),
        (0x6000_60e8, 16, &SEQ_BT_OFF),
        (0x6000_60ec, 0, &SEQ_TX_ON_17),
        (0x6000_60ec, 16, &SEQ_OFF_3),
        (0x6000_60f0, 0, &SEQ_RX_ON_4831),
        (0x6000_60f0, 16, &SEQ_OFF_3),
        (0x6000_60f4, 0, &SEQ_TX_OFF_FD),
        (0x6000_60f4, 16, &SEQ_BT_OFF),
    ];

    let mut idx = 0u32;
    for &(reg, shift, words) in &segs {
        let start = idx;
        let len = words.len() as u32;
        idx += len;
        let packed = ((((idx - 1) << 8) | start) & 0xffff) << shift;
        let mask = 0xffffu32 << shift;
        rmw32(reg, mask, packed);

        for (w, &word) in words.iter().enumerate() {
            let mem_addr = (0x200 + start + (w as u32)) & 0x3ff;
            write32(0x6000_60cc, word);
            rmw32(0x6000_60c8, !0xfffc_00ff, mem_addr << 8);
            clear_bits32(0x6000_60c8, !0xfffc_ffff);
        }
    }

    save_pbus_reg();
}

// ==========================================================================
// 5. Basic Channel / Interpolation / I2C Reset Helpers (from phy_basic.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_i2c_master_reset() {
    call_phy_i2c_enter_critical();
    if (read32(0x6000_e000) & (1 << 25)) != 0 {
        write32(0x6000_e000, 0x0400_0000);
        while (read32(0x6000_e000) & 0x0200_0000) != 0 {}
    }
    if (read32(0x6000_e004) & (1 << 25)) != 0 {
        write32(0x6000_e004, 0x0400_0000);
        while (read32(0x6000_e004) & 0x0200_0000) != 0 {}
    }
    call_phy_i2c_exit_critical();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rom_set_chan_reg(cbw40: u8) {
    let f = rom();
    let p = param_fields();
    (f.bb_bss_cbw40.unwrap())(p.cur_bw as i8);

    let arg_stack = p.spur_param_11a;
    (f.spur_coef_cfg.unwrap())(
        p.cur_chan,
        p.cur_bw as i8,
        0,
        p.xtal_freq,
        p.spur_param_11c,
        p.spur_param_118,
        arg_stack,
    );

    (f.set_rx_comp.unwrap())(
        p.cur_chan,
        p.chan_reg_b6.as_ptr(),
        p.chan_reg_b9.as_ptr(),
        p.chan_reg_bc,
    );

    (f.set_noise_floor.unwrap())(p.noisefloor_164);

    if cbw40 != 0 {
        (f.set_txcap_reg.unwrap())(p.txcap_tbl.as_ptr(), p.cur_chan);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_set_chan_cal_interp(tbl: *const i8, chan: u8) -> i8 {
    let idx = chan.wrapping_sub(1);
    if idx < 6 {
        let v0 = *tbl.add(0) as i32;
        let v1 = *tbl.add(1) as i32;
        return (v0 + (((v1 - v0) * (idx as i32)) / 5)) as i8;
    }
    if idx <= 10 {
        let v1 = *tbl.add(1) as i32;
        let v2 = *tbl.add(2) as i32;
        return (v1 + (((v2 - v1) * ((idx as i32) - 5)) / 5)) as i8;
    }
    (*tbl.add(2)).wrapping_add(2)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chan14_mic_cfg(mode: u8) {
    if mode == 1 {
        rmw32(0x6001_c400, !0xffff_9fff, 0x0000_2000);
        phy_set_most_tpw(param_fields().chan14_mic_pwr);
    } else {
        set_bits32(0x6001_c400, 0x0000_6000);
        phy_set_most_tpw(param_fields().most_tpw);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chan14_mic_enable(disable: u8, val: u8) {
    let p = param_fields_mut();
    p.chan14_mic_dis = disable;
    if disable == 0 {
        chan14_mic_cfg(0);
    } else {
        let mut pwr = val as i8;
        if pwr > 48 {
            pwr = 48;
        }
        p.chan14_mic_pwr = pwr;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_adc_rand(en: u8) {
    let dco = DCO_INIT_ONES;
    let f = rom();
    if en != 0 {
        (f.set_rxclk_en.unwrap())(1);
        (f.set_txclk_en.unwrap())(1);
        set_bits32(0x6000_8034, 0xf800_0000);
        set_bits32(0x6000_6110, 0x0100_0000);
        (f.pbus_debugmode.unwrap())();
        (f.pbus_set_dco.unwrap())(dco.as_ptr());
        (f.pbus_xpd_rx_on.unwrap())(0);
        (f.pbus_force_test.unwrap())(0, 1, 0);
        let mut dummy_buf: [u16; 4] = [1, 1, 1, 1];
        pbus_rx_dco_cal(4000, dummy_buf.as_mut_ptr() as *mut core::ffi::c_void, 10, 0, 0);
    } else {
        (f.pbus_xpd_rx_off.unwrap())();
        (f.pbus_workmode.unwrap())();
        (f.set_rxclk_en.unwrap())(en);
        (f.set_txclk_en.unwrap())(en);
    }
}

// ==========================================================================
// 6. Feature / Antenna / Backup APIs (from phy_feature.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_freq_mem_backup(backup_en: bool, mem: *mut u32) {
    if mem.is_null() {
        return;
    }
    rom_phy_freq_mem_backup(if backup_en { 1 } else { 0 }, mem);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_dig_reg_backup(backup_en: bool, mem_addr: *mut u32) -> u8 {
    if mem_addr.is_null() {
        return 0;
    }
    rom_phy_dig_reg_backup(if backup_en { 1 } else { 0 }, mem_addr)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_most_tpw(max_tpw: i8) {
    let p = param_fields_mut();
    p.most_tpw = max_tpw;
    (rom().wifi_set_tx_gain.unwrap())(p.cur_chan, 0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_11p_set(en: u8, bw_5m: u8) {
    let p = param_fields_mut();
    p.phy_11p_en = en;
    p.phy_11p_bw5m = bw_5m;

    let w = rom().i2c_writeReg.unwrap();
    if en != 0 {
        let div = if bw_5m != 0 { 50u32 } else { 100u32 };
        let clk_sel = if bw_5m != 0 { 5u32 } else { 4u32 };
        rmw32(0x6002_600c, 0x0000_001c, clk_sel << 2);
        clear_bits32(0x6001_c030, 0x0000_0020);

        let a = (p.rsvd_166[0] as u32) + 56;
        let num = a * 103;
        let mut val = (num / div).wrapping_sub(8);
        if val > 63 {
            val = 63;
        }
        let r = val as u8;
        w(103, 0, 4, r);
        w(103, 0, 5, r);
        w(103, 0, 12, r);
        w(103, 0, 13, r);
        w(103, 0, 6, r);
        w(103, 0, 7, r);
        w(103, 0, 14, r);
        w(103, 0, 15, r);
    } else {
        clear_bits32(0x6002_600c, 0x0000_001c);
        set_bits32(0x6001_c030, 0x0000_0020);

        let raw = param_raw();
        let v103 = raw[0x167];
        let v104 = raw[0x168];
        w(103, 0, 4, v103);
        w(103, 0, 5, v103);
        w(103, 0, 12, v103);
        w(103, 0, 13, v103);
        w(103, 0, 6, v104);
        w(103, 0, 7, v104);
        w(103, 0, 14, v104);
        w(103, 0, 15, v104);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_dft_cfg(default_ant: bool) {
    rmw32(
        0x6001_c11c,
        0x0000_0800,
        (if default_ant { 1u32 } else { 0u32 }) << 11,
    );
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_wifitx_cfg(ant0: u8, ant1: u8) {
    rmw32(0x6000_60b0, !0xffff_00ff, (ant0 as u32) << 8);
    rmw32(0x6000_60b0, !0xff00_ffff, (ant1 as u32) << 16);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_wifirx_cfg(auto_en: bool, ant0: u8, ant1: u8) {
    rmw32(
        0x6001_c11c,
        0x0000_0002,
        (if auto_en { 1u32 } else { 0u32 }) << 1,
    );
    rmw32(0x6000_60b0, !0x00ff_ffff, (ant0 as u32) << 24);
    rmw32(0x6000_60b4, 0x0000_00ff, ant0 as u32);
    rmw32(0x6000_60b4, !0xffff_00ff, (ant1 as u32) << 8);
    rmw32(0x6000_60b4, !0xff00_ffff, (ant1 as u32) << 16);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_bttx_cfg(ant0: u8) {
    rmw32(0x6000_60b4, !0x00ff_ffff, (ant0 as u32) << 24);
    rmw32(0x6000_60b8, 0x0000_00ff, ant0 as u32);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ant_btrx_cfg(auto_en: bool, ant0: u8, ant1: u8) {
    rmw32(
        0x6001_c11c,
        0x0000_0008,
        (if auto_en { 1u32 } else { 0u32 }) << 3,
    );
    rmw32(0x6000_60b8, !0xffff_00ff, (ant0 as u32) << 8);
    rmw32(0x6000_60b8, !0xff00_ffff, (ant0 as u32) << 16);
    rmw32(0x6000_60b8, !0x00ff_ffff, (ant1 as u32) << 24);
    rmw32(0x6000_60bc, 0x0000_00ff, ant1 as u32);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_wifi_mode_only(_wifi_only: bool) {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_init_flag() {
    param_fields_mut().phy_status_bits &= !(1 << 5);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_noise_floor() -> i16 {
    let raw = read32(0x6001_c050) & 0x3ff;
    raw.wrapping_sub(1024) as i16
}
