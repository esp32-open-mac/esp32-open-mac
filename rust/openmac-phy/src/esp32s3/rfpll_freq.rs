//! ESP32-S3 hardware frequency memory, RFPLL synthesis/calibration, channel
//! switching, and temperature/TX-power tracking (ported from `phy_s3_rfpll_freq.c`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};
use openmac_idf_sys::rtos::delay_us;

use super::cal::{get_sar_sig_ref, ram_temp_to_power, wr_rx_gain_mem};
use super::reg_i2c::{
    chan14_mic_cfg, force_txrx_off, get_bias_ref_code, phy_11p_set, phy_freq_correct, phy_get_vdd33,
};
use super::rom::{
    call_phy_enter_critical, call_phy_exit_critical, param_fields, param_fields_mut, rom,
};
use crate::__phy_s3_printf;

// ==========================================================================
// 1. Hardware Frequency Memory & Sequencer Control (from phy_hw_freq.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn wait_freq_set_busy() {
    while (read32(0x6000_e168) as i32) < 0 {}
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_phy_en_hw_set_freq() {
    clear_bits32(0x6000_e0c4, 0x0200_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_phy_dis_hw_set_freq() {
    set_bits32(0x6000_e0c4, 0x0200_0000);
    delay_us(2);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn wr_rf_freq_mem(chan: u8, data: *const u32) {
    let base = chan.wrapping_mul(3);
    for i in 0..3u8 {
        let addr = base.wrapping_add(i);
        rmw32(0x6000_e0c4, 0x0000_00ff, addr as u32);
        write32(0x6000_e148, *data.add(i as usize));
        set_bits32(0x6000_e0c4, 0x0000_0200);
        clear_bits32(0x6000_e0c4, 0x0000_0200);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn write_freq_mem_all(data: *const u32) {
    let pf = param_fields_mut();
    if (pf.phy_status_bits & 0x30) != 0x20 {
        return;
    }

    let b2w = rom().phy_byte_to_word.unwrap();
    let mut p = data as *const u8;
    for chan in 0..85u8 {
        let mem = [b2w(p), b2w(p.add(4)), 0u32];
        wr_rf_freq_mem(chan, mem.as_ptr());
        p = p.add(8);
    }

    pf.phy_status_bits |= 0x10;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn freq_i2c_write_set(
    wr_en: *const u8,
    block: *const u8,
    reg_addr: *const u8,
    idx0: *const u8,
    data0: *const u8,
    idx1: *const u8,
    data1: *const u8,
    mut count: u8,
    flag: *const u8,
) {
    if count > 20 {
        count = 20;
    }

    rmw32(0x6000_e0c4, 0x0000_7c00, ((count & 0x1f) as u32) << 10);

    let mut flag_mask = 0u32;
    for k in 0..count {
        if *flag.add(k as usize) == 1 {
            flag_mask = flag_mask.wrapping_add(1u32 << k);
        }
    }
    write32(0x6000_e164, flag_mask);

    for k in 0..count {
        let reg_idx = k >> 3;
        let mut shift = ((k & 7) as u32) << 2;
        let val4 = (*wr_en.add(k as usize) & 0x0f) as u32;
        let addr = if reg_idx == 0 {
            shift = (k as u32) << 2;
            0x6000_e100u32
        } else if reg_idx == 1 {
            0x6000_e104u32
        } else {
            0x6000_e108u32
        };
        rmw32(addr, 0x0fu32 << shift, val4 << shift);
    }

    for k in 0..count {
        let pair = ((*reg_addr.add(k as usize) as u32) << 8) | (*block.add(k as usize) as u32);
        let word_idx = (k as u32) >> 1;
        let mut shift = ((k & 1) as u32) << 4;
        let addr = if word_idx == 0 {
            shift = (k as u32) << 4;
            0x6000_e0d8u32
        } else if word_idx <= 7 {
            0x6000_e0d8u32 + (word_idx << 2)
        } else if word_idx == 8 {
            0x6000_e10cu32
        } else {
            0x6000_e110u32
        };
        rmw32(addr, 0xffffu32 << shift, pair << shift);
    }

    for k in 0..count {
        let i1 = *idx1.add(k as usize);
        let i0 = *idx0.add(k as usize);
        let bit1 = ((i1 as u32) >> 4) & 1;
        let bit0 = ((i0 as u32) >> 4) & 1;
        rmw32(0x6000_e128, 1u32 << k, bit1 << k);
        rmw32(0x6000_e12c, 1u32 << k, bit0 << k);

        let reg_idx = k >> 3;
        let v1 = (i1 & 0x0f) as u32;
        let v0 = (i0 & 0x0f) as u32;
        if reg_idx == 0 {
            let shift = (k as u32) << 2;
            rmw32(0x6000_e0d0, 0x0fu32 << shift, v1 << shift);
            rmw32(0x6000_e11c, 0x0fu32 << shift, v0 << shift);
        } else if reg_idx == 1 {
            let shift = ((k & 7) as u32) << 2;
            rmw32(0x6000_e0d4, 0x0fu32 << shift, v1 << shift);
            rmw32(0x6000_e120, 0x0fu32 << shift, v0 << shift);
        } else {
            let shift = ((k & 7) as u32) << 2;
            rmw32(0x6000_e124, 0x0fu32 << shift, v1 << shift);
            rmw32(0x6000_e124, 0x0fu32 << (shift + 16), v0 << (shift + 16));
        }
    }

    for k in 0..count {
        let v1 = *idx1.add(k as usize);
        let sel1 = v1 >> 2;
        let mut shift1 = ((v1 & 3) as u32) << 3;
        let d1 = *data1.add(k as usize) as u32;
        if sel1 == 0 {
            shift1 = (v1 as u32) << 3;
            rmw32(0x6000_e0c8, 0xffu32 << shift1, d1 << shift1);
        } else if sel1 == 1 {
            rmw32(0x6000_e0cc, 0xffu32 << shift1, d1 << shift1);
        } else if sel1 == 2 {
            rmw32(0x6000_e114, 0xffu32 << shift1, d1 << shift1);
        } else if sel1 == 3 {
            rmw32(0x6000_e118, 0xffu32 << shift1, d1 << shift1);
        }

        let v0 = *idx0.add(k as usize);
        let sel0 = v0 >> 2;
        let mut shift0 = ((v0 & 3) as u32) << 3;
        let d0 = *data0.add(k as usize) as u32;
        if sel0 == 0 {
            shift0 = (v0 as u32) << 3;
            rmw32(0x6000_e0c8, 0xffu32 << shift0, d0 << shift0);
        } else if sel0 == 1 {
            rmw32(0x6000_e0cc, 0xffu32 << shift0, d0 << shift0);
        } else if sel0 == 2 {
            rmw32(0x6000_e114, 0xffu32 << shift0, d0 << shift0);
        } else if sel0 == 3 {
            rmw32(0x6000_e118, 0xffu32 << shift0, d0 << shift0);
        }
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn pll_cap_mem_update(cap: i16) {
    let mut addr = 0u8;
    for _ in 0..85u32 {
        rmw32(0x6000_e0c4, 0x0000_00ff, addr as u32);
        let word = read32(0x6000_e0c0);
        addr = addr.wrapping_add(3);

        let cur = ((((word >> 12) & 1) << 8) | (word & 0xff)) as i16;
        let next = cur.wrapping_add(cap);
        let hi = if next >= 0 {
            (next as i32) >> 8
        } else {
            -((-(next as i32) + 255) >> 8)
        };
        let updated = (word & 0x0000_ef00)
            | ((next as u16 as u32) & 0x0000_00ff)
            | ((hi as u32).wrapping_shl(12));

        write32(0x6000_e148, updated);
        set_bits32(0x6000_e0c4, 0x0000_0200);
        clear_bits32(0x6000_e0c4, 0x0000_0200);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn get_rf_freq_cap(freq: u16, off: i16, sdm: *mut i8, cap_out: *mut u8) {
    set_rfpll_freq(param_fields().xtal_freq, freq, off, sdm as *mut u8);
    let r = rom().i2c_readReg_Mask.unwrap();
    *cap_out.add(0) = r(98, 1, 5, 7, 0);
    let bit = r(98, 1, 7, 2, 2);
    let lo = r(98, 1, 6, 3, 0);
    *cap_out.add(1) = (bit << 4) | lo | 0x80;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn get_rf_freq_init() {
    let p = param_fields_mut();
    if (p.phy_status_bits & 0x20) != 0 {
        return;
    }

    let mut sdm = [0u8; 4];
    let f = rom();

    (f.wrtie_pll_cap.unwrap())(200);
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 2, 7, 7, 0);
    set_rfpll_freq(p.xtal_freq, 2437, 0, sdm.as_mut_ptr());
    let cap_lo = (f.i2c_readReg_Mask.unwrap())(98, 1, 6, 3, 0);
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 2, 3, 0, cap_lo);
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 2, 7, 7, 1);

    set_rfpll_freq(p.xtal_freq, 2400, 0, sdm.as_mut_ptr());
    let cap_2400 = read_pll_cap() as i16;

    set_rfpll_freq(p.xtal_freq, 2464, 0, sdm.as_mut_ptr());
    let cap_2464 = read_pll_cap() as i16;

    let cap_diff = (cap_2464 as i32) - (cap_2400 as i32);
    let cap_hi_nibble = cap_lo | 0x80;
    let mut acc = 0i32;

    for i in 0..85u8 {
        rfpll_set_freq(2400u16 + (i as u16), p.xtal_freq, 0, sdm.as_mut_ptr() as *mut i8);

        let interp = acc / 64;
        let cap_raw = (cap_2400 as i32).wrapping_add(interp) as i16;
        let cap = (f.get_data_sat.unwrap())(cap_raw as i32, 0x1ff, 0) as i16;

        let byte1 = (((((cap >> 8) as u16 as u32) << 4) | (cap_hi_nibble as u32)) & 0xff) as u32;
        let mem = [
            (byte1 << 8) | ((cap as u16 as u32) & 0xff),
            ((sdm[0] as u32) << 16) | ((sdm[1] as u32) << 8) | (sdm[2] as u32),
            0u32,
        ];
        wr_rf_freq_mem(i, mem.as_ptr());

        acc = acc.wrapping_add(cap_diff);
    }

    p.phy_status_bits |= 0x20;
    p.hw_freq_cap = 0;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn freq_get_i2c_data(
    wr_en: *mut u8,
    block: *mut u8,
    reg_addr: *mut u8,
    idx0: *mut u8,
    data0: *mut u8,
    idx1: *mut u8,
    data1: *mut u8,
    count: u8,
    flag: *mut u8,
) {
    let f = rom();
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 11, 6, 6, 1);
    let r98_11 = (f.i2c_readReg.unwrap())(98, 1, 11);
    let r99_0 = (f.i2c_readReg.unwrap())(99, 1, 0);
    let r99_0_clr = r99_0 & 0xef;
    let r99_0_set = r99_0 | 0x10;

    (f.set_txcap_reg.unwrap())(param_fields().txcap_tbl.as_ptr(), 6);

    for k in 0..count {
        let ku = k as usize;
        *flag.add(ku) = 0;
        match k {
            0 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 0;
                *idx0.add(ku) = 15;
                *idx1.add(ku) = 15;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
                *flag.add(ku) = 1;
            }
            1 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 98;
                *reg_addr.add(ku) = 1;
                *idx0.add(ku) = 16;
                *idx1.add(ku) = 16;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
            }
            2 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 98;
                *reg_addr.add(ku) = 2;
                *idx0.add(ku) = 17;
                *idx1.add(ku) = 17;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
            }
            3 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 0;
                *idx0.add(ku) = 0;
                *idx1.add(ku) = 0;
                *data0.add(ku) = r99_0_clr;
                *data1.add(ku) = 0;
            }
            4 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 3;
                *idx0.add(ku) = 22;
                *idx1.add(ku) = 22;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
            }
            5 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 5;
                *idx0.add(ku) = 20;
                *idx1.add(ku) = 20;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
            }
            6 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 4;
                *idx0.add(ku) = 21;
                *idx1.add(ku) = 21;
                *data0.add(ku) = 0;
                *data1.add(ku) = 0;
            }
            7 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 99;
                *reg_addr.add(ku) = 0;
                *idx0.add(ku) = 1;
                *idx1.add(ku) = 1;
                *data0.add(ku) = r99_0_set;
                *data1.add(ku) = 0;
            }
            8 => {
                *wr_en.add(ku) = 1;
                *block.add(ku) = 98;
                *reg_addr.add(ku) = 11;
                *idx0.add(ku) = 2;
                *idx1.add(ku) = 2;
                *data0.add(ku) = r98_11;
                *data1.add(ku) = 0;
            }
            9 => {
                *wr_en.add(ku) = 0;
                *block.add(ku) = 103;
                *reg_addr.add(ku) = 3;
                *idx0.add(ku) = 3;
                *idx1.add(ku) = 4;
                *data0.add(ku) = 0xf0;
                *data1.add(ku) = 0xf4;
            }
            _ => {}
        }
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn freq_i2c_data_write() {
    let mut wr_en = [0u8; 10];
    let mut block = [0u8; 10];
    let mut reg_addr = [0u8; 10];
    let mut idx0 = [0u8; 10];
    let mut data0 = [0u8; 10];
    let mut idx1 = [0u8; 10];
    let mut data1 = [0u8; 10];
    let mut flag = [0u8; 10];

    freq_get_i2c_data(
        wr_en.as_mut_ptr(),
        block.as_mut_ptr(),
        reg_addr.as_mut_ptr(),
        idx0.as_mut_ptr(),
        data0.as_mut_ptr(),
        idx1.as_mut_ptr(),
        data1.as_mut_ptr(),
        10,
        flag.as_mut_ptr(),
    );
    freq_i2c_write_set(
        wr_en.as_ptr(),
        block.as_ptr(),
        reg_addr.as_ptr(),
        idx0.as_ptr(),
        data0.as_ptr(),
        idx1.as_ptr(),
        data1.as_ptr(),
        10,
        flag.as_ptr(),
    );
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_chan_freq_hw_init(a: u8, b: u8) {
    param_fields_mut().bias_ref_code = get_bias_ref_code();
    get_rf_freq_init();
    freq_i2c_data_write();

    write32(0x6003_509c, (read32(0x6003_509c) & 0x0000_ffff) | 0x0c80_0000);
    rmw32(0x6000_e0c4, 0x000f_0000, ((a & 0x0f) as u32) << 16);
    rmw32(0x6000_e0c4, 0x00f0_0000, ((b & 0x0f) as u32) << 20);
    set_bits32(0x6000_e0c4, 0x0100_0000);
    set_bits32(0x6000_e0c4, 0x4000_0000);
    clear_bits32(0x6000_e0c4, 0x2000_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn set_chan_freq_sw_start(a: u8, b: i16, c: u8) {
    clear_bits32(0x6000_e0c4, 0x0000_0100);
    let cap_ptr = core::ptr::addr_of_mut!(param_fields_mut().hw_freq_cap) as *mut i16;
    correct_rfpll_offset(b, c, cap_ptr);

    rmw32(0x6000_e150, 0x0ff0_0000, (a as u32) << 20);
    rmw32(0x6000_e0c4, 0x0000_00ff, a.wrapping_shl(1) as u32);

    let mut retry = 3u8;
    while retry != 0 {
        while (read32(0x6000_e168) as i32) < 0 {}
        set_bits32(0x6000_e0c4, 0x0000_0100);
        clear_bits32(0x6000_e0c4, 0x0000_0100);
        delay_us(1);
        while (read32(0x6000_e168) as i32) < 0 {}
        let cur = (read32(0x6000_e170) >> 17) & 0x7f;
        if cur == (a as u32) {
            break;
        }
        retry -= 1;
    }

    param_fields_mut().hw_freq_val_2aa = read_pll_cap();
}

// ==========================================================================
// 2. RFPLL Synthesis, SDM & Capacitor Calibration (from phy_rfpll.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn restart_cal() {
    let wm = rom().i2c_writeReg_Mask.unwrap();
    wm(98, 1, 0, 6, 6, 1);
    wm(98, 1, 0, 5, 5, 0);
    wm(98, 1, 0, 5, 5, 1);
    wm(98, 1, 0, 6, 6, 0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn write_rfpll_sdm(sdm: *const u8) {
    let w = rom().i2c_writeReg.unwrap();
    w(99, 1, 0, 7);
    w(99, 1, 3, *sdm.add(0));
    w(99, 1, 4, *sdm.add(1));
    w(99, 1, 5, *sdm.add(2));
    w(99, 1, 0, 23);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn wait_rfpll_cal_end() {
    let rm = rom().i2c_readReg_Mask.unwrap();
    for _ in 0..100u8 {
        delay_us(20);
        if rm(98, 1, 7, 1, 1) != 0 {
            break;
        }
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rfpll_set_freq(freq: u16, a: u8, b: i16, out: *mut i8) {
    let xtal = if a == 1 {
        26i32
    } else if a == 2 {
        32i32
    } else {
        40i32
    };
    let denom = xtal * 3000;
    let num = (((freq as i32) * 1000) + (b as i32)) * 4 - (denom << 5);

    let n = (num / denom) as u8;
    *out.add(0) = n as i8;

    let mut rem = (num - (n as i32) * denom) << 8;
    let f1 = (rem / denom) as u8;
    *out.add(1) = f1 as i8;

    rem = (rem - (f1 as i32) * denom) << 8;
    *out.add(2) = (rem / denom) as i8;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn correct_rfpll_offset(freq: i16, a: u8, b: *mut i16) {
    let new_off_32 = if a == 0 {
        let v = (freq as i32) * 9;
        if v >= 0 { v >> 2 } else { -((-v + 3) >> 2) }
    } else {
        let v = (freq as i32) * 27;
        if v >= 0 { v >> 3 } else { -((-v + 7) >> 3) }
    };
    let new_off = new_off_32 as i16;
    let old_off = *b;
    if new_off == old_off {
        return;
    }

    let delta = (new_off as i32) - (old_off as i32);
    let mut addr = 1u8;
    for _ in 0..85u32 {
        rmw32(0x6000_e0c4, 0x0000_00ff, addr as u32);
        let word = read32(0x6000_e0c0);
        addr = addr.wrapping_add(3);

        let sdm = delta.wrapping_add((word & 0x00ff_ffff) as i32) as u32;
        write32(0x6000_e148, (word & 0xff00_0000) | sdm);

        set_bits32(0x6000_e0c4, 0x0000_0200);
        clear_bits32(0x6000_e0c4, 0x0000_0200);
    }

    *b = new_off;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_pll_vol_cal() {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_write_pll_cap(cap: u16) {
    let f = rom();
    // Reg 1 holds OR_PLL_CAP[7:0] (reg 5 is read-only cap readback).
    (f.i2c_writeReg.unwrap())(98, 1, 1, (cap & 0xff) as u8);
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 2, 4, 4, (cap >> 8) as u8);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn read_pll_cap() -> u16 {
    let f = rom();
    let lo = (f.i2c_readReg.unwrap())(98, 1, 5);
    let hi = (f.i2c_readReg_Mask.unwrap())(98, 1, 7, 2, 2) as u16;
    (hi << 8) + (lo as u16)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfpll_cap_correct(a: u8, b: u8) -> u16 {
    let f = rom();
    let init_cap = read_pll_cap();
    let st = (((f.i2c_readReg.unwrap())(98, 1, 12) >> 2) & 3) as u32;
    let flag_b = if b != 0 { 1u8 } else { 0u8 };
    let mut step: i8 = if st == 2 { -2 } else { 2 };

    let mut iter_cnt = 10u8;
    let mut step_idx = 0u8;
    let found: u8;
    let mut fast_exit = 0u8;
    let mut st_cur = 0u32;
    let mut cur_cap: i16;

    loop {
        let target = (init_cap as i16 as i32) + ((step as i32) * (step_idx as i32));
        cur_cap = (f.get_data_sat.unwrap())(target, 0x1ff, 0) as i16;

        if param_fields().rfpll_cap_track_flag != 0 && flag_b != 0 {
            fast_exit = 1;
            cur_cap = init_cap as i16;
            found = 0;
            break;
        }

        (f.wrtie_pll_cap.unwrap())(cur_cap as u16);
        delay_us(20);

        st_cur = (((f.i2c_readReg.unwrap())(98, 1, 12) >> 2) & 3) as u32;
        if st == 1 && st_cur == 0 {
            found = 1;
            step = 2;
            st_cur = 0;
            break;
        }
        if st == 0 && st_cur == 2 {
            found = 1;
            step = -6;
            st_cur = 2;
            break;
        }
        if st == 2 && st_cur == 0 {
            found = 1;
            step = -4;
            st_cur = 0;
            break;
        }

        iter_cnt -= 1;
        if iter_cnt == 0 {
            (f.wrtie_pll_cap.unwrap())(init_cap);
            step_idx = 10;
            found = 0;
            cur_cap = init_cap as i16;
            break;
        }
        step_idx += 1;
    }

    let mut delta_cap = 0i16;
    if param_fields().rfpll_cap_track_flag != 0 && (fast_exit != 0 || flag_b != 0) {
        (f.wrtie_pll_cap.unwrap())(param_fields().hw_freq_val_2aa);
    } else if found != 0 {
        let new_cap = (f.get_data_sat.unwrap())((cur_cap as i32) + (step as i32), 0x1ff, 0) as i16;
        cur_cap = new_cap;
        (f.wrtie_pll_cap.unwrap())(new_cap as u16);
        delay_us(20);
        if (((f.i2c_readReg.unwrap())(98, 1, 12) >> 2) & 3) == 0 {
            delta_cap = new_cap.wrapping_sub(init_cap as i16);
            if delta_cap != 0 {
                pll_cap_mem_update(delta_cap);
            }
        }
    }

    if a != 0 {
        __phy_s3_printf!(
            b"%d,%d,%d,%d,%d,%d\n\0",
            delta_cap as i32,
            init_cap as i16 as i32,
            cur_cap as i32,
            step_idx as i32,
            st as i32,
            st_cur as i32,
        );
    }

    delta_cap as u16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn rfpll_cap_init_cal() -> u32 {
    let f = rom();
    let init_cap = read_pll_cap();
    (f.i2c_writeReg_Mask.unwrap())(98, 1, 11, 6, 6, 1);

    let start_2 = init_cap.wrapping_shl(1).wrapping_add(1);
    let cap_min = init_cap.wrapping_add(1);
    let cap_max = init_cap.wrapping_add(11);
    let mut cnt = 0u8;
    let mut sum = 0u16;

    for pass in 0..2u8 {
        let mut k = cap_min;
        while k != cap_max {
            let c = if pass == 0 {
                start_2.wrapping_sub(k)
            } else {
                k
            };
            (f.wrtie_pll_cap.unwrap())(c);
            delay_us(20);

            if (((f.i2c_readReg.unwrap())(98, 1, 12) >> 2) & 3) == 0 {
                sum = sum.wrapping_add(c);
                cnt = cnt.wrapping_add(1);
            } else if cnt != 0 {
                break;
            }
            k = k.wrapping_add(1);
        }
    }

    let final_cap = if cnt != 0 {
        sum / (cnt as u16)
    } else {
        init_cap
    };
    (f.wrtie_pll_cap.unwrap())(final_cap);
    delay_us(5);

    ((init_cap as u32) << 16) | (final_cap as u32)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn set_rfpll_freq(a: u8, freq: u16, off: i16, sdm: *mut u8) {
    (rom().i2c_writeReg_Mask.unwrap())(98, 1, 11, 6, 6, 0);
    rfpll_set_freq(freq, a, off, sdm as *mut i8);
    write_rfpll_sdm(sdm);
    restart_cal();
    wait_rfpll_cal_end();
    delay_us(5);
    let _ = rfpll_cap_init_cal();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn set_rf_freq_offset(a: u8, freq: u16, off: i16) {
    let mut sdm = [0u8; 4];
    set_rfpll_freq(a, freq, off, sdm.as_mut_ptr());
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_channel_rfpll_freq(chan: i8, bw: u8, off: i16) {
    let freq = (rom().chan_to_freq.unwrap())(chan);
    if freq == 0 {
        return;
    }

    if (param_fields().phy_status_bits & 0x20) != 0 && freq >= 2400 && (freq - 2400) < 85 {
        set_chan_freq_sw_start((freq - 2400) as u8, off, bw);
    } else {
        set_rf_freq_offset(bw, freq, off);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_freq(freq: u16, off: i16) {
    let mut sdm = [0u8; 4];
    set_rfpll_freq(param_fields().xtal_freq, freq, off, sdm.as_mut_ptr());
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan_misc(chan: u8) {
    if !(1..=14).contains(&chan) {
        return;
    }

    let p = param_fields();
    let rx_gain = p.rx_gain_f1;
    wr_rx_gain_mem(
        0,
        1usize as *const u16,
        &rx_gain,
        p.rf_gain_mem_210.as_ptr().add(23),
        p.i2c_data_ptr_290.as_ptr(),
        p.rf_gain_mem_210.as_ptr(),
        p.rx_gain_1f6.wrapping_add(1),
        core::ptr::null(),
    );

    let f = rom();
    (f.set_chan_reg.unwrap())(1);
    (f.wifi_set_tx_gain.unwrap())(chan, 0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan(channel: u8, bw: u8) {
    if !(1..=14).contains(&channel) {
        return;
    }

    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    let p = param_fields_mut();
    let ch = channel as i8;
    let off = p.rfpll_param_e0 as i16;

    if (p.cur_chan as i8) != ch {
        set_bits32(0x6001_c130, 0x0000_1000);
    }

    let bw_s = bw as i8;
    p.cur_bw = bw;
    p.cur_chan = channel;
    p.rfpll_chan_1f3 = if bw_s != 0 { 1 } else { 0 };
    p.rfpll_cap_track_flag = 1;

    (f.disable_wifi_agc.unwrap())();
    force_txrx_off(1);
    set_channel_rfpll_freq(ch, p.xtal_freq, off);
    (f.bb_bss_cbw40.unwrap())(bw_s);
    chip_v7_set_chan_misc(channel);

    if p.chan14_mic_dis != 0 {
        chan14_mic_cfg(if ch == 14 { 1 } else { 0 });
    }
    if p.phy_11p_en != 0 {
        phy_11p_set(p.phy_11p_en, p.phy_11p_bw5m);
    }

    force_txrx_off(0);
    (f.enable_wifi_agc.unwrap())();
    (f.exit_critical_phy.unwrap())(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan_offset(off: i16) {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    let p = param_fields_mut();
    let mut aligned = off.wrapping_add(2) & !3;

    p.rfpll_param_e0 = aligned as u16;
    if p.rfpll_flag_11e != 0 {
        aligned = ((p.rfpll_flag_11f as i8 as i16).wrapping_mul(8)).wrapping_add(aligned);
        p.rfpll_param_e0 = aligned as u16;
    }

    phy_freq_correct(1, p.rfpll_param_e0 as i16);
    (f.disable_wifi_agc.unwrap())();
    set_channel_rfpll_freq(p.cur_chan as i8, p.xtal_freq, p.rfpll_param_e0 as i16);
    (f.enable_wifi_agc.unwrap())();
    (f.exit_critical_phy.unwrap())(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn chip_v7_set_chan_ana(bw: u8) {
    if !(1..=14).contains(&bw) {
        return;
    }

    let p = param_fields_mut();
    set_channel_rfpll_freq(bw as i8, p.xtal_freq, 0);
    p.cur_chan = bw;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_chanfreq(freq: u16, bw: u8) {
    let ch = (rom().mhz2ieee.unwrap())(freq);
    if !(1..=14).contains(&ch) {
        return;
    }

    chip_v7_set_chan(ch, bw);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn get_pll_ref_code() {}

// ==========================================================================
// 3. Temperature, RFPLL Capacitor & TX Power Tracking (from phy_track.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn wait_hw_freq_busy() {
    let mut waited = 0u8;
    while (read32(0x6000_e168) as i32) < 0 {
        waited = 1;
    }
    if waited != 0 {
        delay_us(50);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_param_track(en_wifi: u8, en_ble: u8) {
    let state = call_phy_enter_critical();
    let f = rom();
    (f.tsens_temp_read.unwrap())();
    (f.wifi_track_tx_power.unwrap())(en_wifi, en_ble);
    (f.bt_track_tx_power.unwrap())(en_wifi, en_ble);
    call_phy_exit_critical(state);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_txpwr_cal_track(a: u8, b: u8, c: u8) {
    let f = rom();
    let p = param_fields_mut();

    let init_temp: i16 = if a == 0 && p.tsens_en_flag == 1 {
        p.tsens_val_206 as i16
    } else if a == 1 && p.tsens_en_flag == 16 {
        p.rfpll_val_208 as i16
    } else {
        p.tsens_val_2c4 as i16
    };

    let cur_temp = p.tsens_init_temp as i16;
    let dtemp_init = (f.abs_temp.unwrap())((cur_temp as i32) - (init_temp as i32));
    let thresh = if dtemp_init < 8 { 2 } else { 4 };

    let lo = if a != 0 {
        p.temp_thresh[2]
    } else {
        p.temp_thresh[0]
    };
    let hi = if a != 0 {
        p.temp_thresh[3]
    } else {
        p.temp_thresh[1]
    };
    let sat_temp = (f.get_data_sat.unwrap())(cur_temp as i32, hi as i32, lo as i32) as i16;

    let prev_temp = p.tsens_track_val1 as i16;
    let dtemp_prev = (f.abs_temp.unwrap())((sat_temp as i32) - (prev_temp as i32));

    let pwr = if dtemp_prev >= thresh {
        ram_temp_to_power(sat_temp, init_temp)
    } else {
        p.track_1fa as i8
    };

    if b == 0 {
        return;
    }

    let old_pwr = if a != 0 {
        p.track_1fc as i8
    } else {
        p.track_1fb as i8
    };
    if old_pwr == pwr {
        return;
    }

    (f.phy_bbpll_cal.unwrap())(1);
    p.track_1fa = pwr as u8;
    p.tsens_track_val1 = p.tsens_init_temp;

    if a != 0 {
        p.track_1fc = pwr as u8;
        (f.bt_set_tx_gain.unwrap())(0);
    } else {
        p.track_1fb = pwr as u8;
        (f.wifi_set_tx_gain.unwrap())(p.cur_chan, 0);
    }

    if c != 0 {
        __phy_s3_printf!(
            b"correct_power=%d,%d,temp=%d %d\n\0",
            p.track_1fc as i8 as i32,
            p.track_1fb as i8 as i32,
            p.tsens_init_temp as i16 as i32,
            init_temp as i32,
        );
    }

    (f.phy_bbpll_cal.unwrap())(0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_bt_track_tx_power(a: u8, b: u8) {
    (rom().txpwr_cal_track.unwrap())(1, a, b);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_wifi_track_tx_power(a: u8, b: u8) {
    (rom().txpwr_cal_track.unwrap())(0, a, b);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ulp_ext_code_set(a: u8, b: u8) {
    let f = rom();
    if a != 0 {
        let code = (f.i2c_readReg.unwrap())(97, 0, 4);
        let p = param_fields_mut();
        p.ulp_code_ref = code;
        p.ulp_code_cur = code;
        (f.i2c_writeReg.unwrap())(97, 0, 6, code);
        (f.i2c_writeReg_Mask.unwrap())(97, 0, 5, 6, 6, 1);
    } else {
        (f.i2c_writeReg.unwrap())(97, 0, 6, b);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ulp_code_track(a: u8) {
    let p = param_fields_mut();
    let diff = (p.tsens_track_val0 as i16).wrapping_sub(p.tsens_val_2c6 as i16);
    let step = if diff >= 0 { diff >> 3 } else { diff / 6 };
    let clamped = (rom().get_data_sat.unwrap())(step as i32, 15, -15) as i16;

    let target = ((p.ulp_code_ref as i32) + (clamped as i32)) as i16;
    if target != (p.ulp_code_cur as i16) {
        p.ulp_code_cur = target as u8;
        ulp_ext_code_set(0, target as u8);
    }

    if a != 0 {
        __phy_s3_printf!(
            b"ulp:set=%d,init=%d\n\0",
            p.ulp_code_cur as i32,
            p.ulp_code_ref as i32,
        );
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfpll_cap_track(a: u8) {
    let f = rom();
    let p = param_fields_mut();
    let cur_temp = p.tsens_init_temp as i16;
    let prev_temp = p.tsens_track_val0 as i16;
    let dtemp = (f.abs_temp.unwrap())((cur_temp as i32) - (prev_temp as i32));

    if dtemp <= 9 || p.track_2a4 != 0 {
        return;
    }

    p.track_2a4 = 1;
    p.rfpll_cap_track_flag = 0;
    (f.phy_dis_hw_set_freq.unwrap())();
    wait_hw_freq_busy();

    let delta_cap = rfpll_cap_correct(p.track_flag_9b, 1) as i16;
    if a != 0 {
        let stg1 = (f.i2c_readReg_Mask.unwrap())(107, 0, 4, 7, 4);
        __phy_s3_printf!(
            b"temp=%d,%d,delta=%d,stg1=%d\n\0",
            p.tsens_init_temp as i16 as i32,
            p.tsens_track_val0 as i16 as i32,
            delta_cap as i32,
            stg1 as i32,
        );
    }

    p.tsens_track_val0 = p.tsens_init_temp;
    if p.ulp_code_ref != 0 {
        ulp_code_track(a);
    }

    (f.phy_en_hw_set_freq.unwrap())();
    p.track_2a4 = 0;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_bt_track_pll_cap() {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    let p = param_fields();

    if p.tsens_xpd_flag == 0 && p.phy_wakeup_flag == 0 {
        (f.tsens_temp_read.unwrap())();
        if p.track_flag_9c != 0 {
            rfpll_cap_track(p.track_flag_9b);
        }
        if p.bt_power_track_en != 0 {
            (f.bt_track_tx_power.unwrap())(1, p.track_flag_9b);
        }
    }

    (f.exit_critical_phy.unwrap())(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_track_pll_cap() {
    ram_bt_track_pll_cap();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_tx_pwctrl_background(a: u8, b: u8) {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    let p = param_fields();

    if p.tsens_xpd_flag == 0 && p.phy_wakeup_flag == 0 {
        (f.tsens_temp_read.unwrap())();
        (f.wifi_track_tx_power.unwrap())(a, b);
        if p.track_flag_9c != 0 {
            rfpll_cap_track(p.track_flag_9b);
        }
    }

    (f.exit_critical_phy.unwrap())(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txpwr_offset() {
    let p = param_fields_mut();
    if (p.phy_status_bits & 0x0040_0000) != 0 {
        return;
    }

    let vdd = phy_get_vdd33();
    let mut offset = 0u8;

    if vdd <= 3299 {
        let f = rom();
        let db_vdd = (f.linear_to_db.unwrap())(vdd as i32, 3);
        let db_ref = (f.linear_to_db.unwrap())(3300, 3);
        let diff = db_vdd.wrapping_sub(db_ref).wrapping_mul(2) as i8;
        offset = ((((diff as i32).wrapping_add(2)) as u32) >> 2) as u8;
    }

    p.rfpll_val_200 = ((vdd as u32) << 16) | ((offset as u32) << 8);
    p.phy_status_bits |= 0x0040_0000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pocket_sar_power(a: u8) -> i16 {
    let f = rom();
    let mut sar_buf = [0u16; 8];
    (f.read_sar_dout.unwrap())(sar_buf.as_mut_ptr());

    let mut sig = 0i16;
    let mut ref_v = 0i16;
    get_sar_sig_ref(sar_buf[1], &mut sig, &mut ref_v);

    sig = sig.wrapping_sub(40);
    let extra = if a >= 8 { 8i32 } else { 0i32 };

    let db_sig = (f.linear_to_db.unwrap())(sig as u16 as i32, 3);
    let db_ref = (f.linear_to_db.unwrap())(ref_v as i32, 3);

    (db_sig.wrapping_add(extra).wrapping_add(218).wrapping_sub(db_ref)) as i16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_wifi_track_pll_cap() {}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_param_track_tot(en_wifi: bool, en_ble_154: bool) {
    let f = rom();
    let crit = (f.enter_critical_phy.unwrap())();
    let p = param_fields();

    if p.tsens_xpd_flag == 0 && p.phy_wakeup_flag == 0 {
        if p.track_flag_9c != 0 {
            rfpll_cap_track(p.track_flag_9b);
        }
        if en_ble_154 && p.bt_power_track_en != 0 {
            (f.bt_track_tx_power.unwrap())(1, p.track_flag_9b);
        }
        if en_wifi {
            (f.wifi_track_tx_power.unwrap())(1, p.track_flag_9b);
        }
        (f.tsens_temp_read.unwrap())();
    }

    (f.exit_critical_phy.unwrap())(crit);
}
