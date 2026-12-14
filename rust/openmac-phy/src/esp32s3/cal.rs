//! ESP32-S3 PHY calibration routines: analog RC/delay, temperature sensor,
//! power detector, RX/TX gain tables, RX DC/IQ/spur/sat cal, TX DC/IQ/cap/pwrctrl
//! cal (ported from `phy_s3_cal.c`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_void;
use core::mem::size_of;
use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};
use openmac_idf_sys::rtos::delay_us;

use super::init::chip7_phy_init_ctrl;
use super::reg_i2c::{
    ram_wifi_tx_dig_gain_reg, rxiq_set_reg, start_tx_tone_step, stop_tx_tone, txcal_debuge_mode,
    txcal_work_mode, txiq_set_reg,
};
use super::rfpll_freq::{
    chip_v7_set_chan, chip_v7_set_chan_ana, phy_set_freq, set_channel_rfpll_freq,
    set_rf_freq_offset,
};
use super::rom::{
    call_phy_get_tsens_value, call_phy_set_tsens_power, param_fields, param_fields_mut, param_raw,
    param_raw_mut, rom,
};
use crate::__phy_s3_printf;

// ==========================================================================
// 1. Analog RC & Filter Delay Calibration (from phy_analog_cal.o)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_ANALOG_DCO_INIT: [u16; 4] = [1, 1, 1, 1];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_ANALOG_DELAY_TBL0: [u8; 21] = [
    0x34, 0x37, 0x3a, 0x3c, 0x40, 0x43, 0x46, 0x4a, 0x4d, 0x52, 0x56, 0x5a, 0x5f, 0x65, 0x6a, 0x70,
    0x77, 0x7f, 0x87, 0x90, 0x9a,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_ANALOG_DELAY_TBL1: [u8; 21] = [
    0x09, 0x0b, 0x0c, 0x0e, 0x10, 0x11, 0x13, 0x15, 0x16, 0x18, 0x1a, 0x1c, 0x1e, 0x20, 0x22, 0x24,
    0x26, 0x28, 0x2a, 0x2d, 0x2f,
];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_rc_dout(bw: u8) -> u8 {
    let f = rom();
    let wm = f.i2c_writeReg_Mask.unwrap();
    wm(106, 0, 6, 5, 2, 2);
    wm(106, 0, 6, 4, 0, 2);

    let bw_cfg = if bw == 1 {
        7
    } else if bw == 2 {
        6
    } else {
        11
    };

    wm(106, 0, 4, 7, 4, bw_cfg);
    wm(97, 0, 8, 2, 2, 1);
    wm(106, 0, 4, 0, 0, 1);
    wm(106, 0, 4, 3, 3, 0);
    wm(106, 0, 4, 3, 3, 1);
    delay_us(100);
    let dout = (f.i2c_readReg_Mask.unwrap())(106, 0, 5, 5, 0);
    wm(97, 0, 8, 2, 2, 0);
    wm(106, 0, 4, 0, 0, 0);
    dout
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rc_cal() {
    if (param_fields().phy_status_bits & 0x0080_0000) != 0 {
        return;
    }

    let flag = param_fields().analog_cal_2a5;
    let d1 = if flag != 0 { 155i32 } else { 190i32 };
    let d2 = if flag != 0 { 355i32 } else { 410i32 };

    let dout = get_rc_dout(param_fields().xtal_freq);
    param_raw_mut()[0x166] = dout;

    let scaled = ((dout as i32) + 56) * 82;

    let mut rc0 = [
        (scaled / 190 - 8) as i16,
        (scaled / d1 - 8) as i16,
        (scaled / 410 - 8) as i16,
        (scaled / d2 - 8) as i16,
    ];

    for i in 0..4usize {
        if rc0[i] > 63 {
            rc0[i] = 63;
        } else if rc0[i] < 2 {
            rc0[i] = 2;
        }
        param_raw_mut()[0x167 + i] = rc0[i] as u8;
    }

    let d_scaled = scaled as f64;
    let v312 = (scaled / 312 - 8) as i16;

    let mut rc1 = [
        (d_scaled / 260.0 - 8.0) as i16,
        v312,
        (d_scaled / 197.6 - 8.0) as i16,
        v312,
    ];

    for i in 0..4usize {
        if rc1[i] > 63 {
            rc1[i] = 63;
        } else if rc1[i] < 2 {
            rc1[i] = 2;
        }
        param_raw_mut()[0x16b + i] = rc1[i] as u8;
    }

    param_fields_mut().phy_status_bits |= 0x0080_0000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_analog_delay_cal() {
    let mut dco_init = S_ANALOG_DCO_INIT;
    let tbl0 = S_ANALOG_DELAY_TBL0;
    let tbl1 = S_ANALOG_DELAY_TBL1;
    let mut res_k = [0u8; 2];

    if (param_fields().phy_status_bits & 0x0200_0000) != 0 {
        return;
    }

    let f = rom();
    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_force_test.unwrap())(0, 1, 0x104);
    (f.pbus_force_test.unwrap())(1, 2, 0x20);
    (f.pbus_force_test.unwrap())(1, 1, 0x1c9);
    (f.set_txclk_en.unwrap())(1);
    (f.set_rxclk_en.unwrap())(1);

    clear_bits32(0x6000_607c, 0x0800_0800);
    clear_bits32(0x6000_6078, 0x0200_0000);

    for k in 0..2usize {
        (f.pbus_force_test.unwrap())(4, 2, (k << 5) as u16);
        pbus_rx_dco_cal(4000, dco_init.as_mut_ptr() as *mut c_void, 10, 0, 0);
        start_tx_tone_step(1, 64, 24, 0, 0, 0);
        delay_us(1);
        (f.iq_est_enable.unwrap())(1, 0xfff);

        let r0 = read32(0x6000_6148) as i32;
        let r1 = read32(0x6000_614c) as i32;
        let r2 = read32(0x6000_6150) as i32;
        let r3 = read32(0x6000_6154) as i32;

        let sum = r0.wrapping_add(r3);
        let diff = r2.wrapping_sub(r1);

        (f.iq_est_disable.unwrap())();
        stop_tx_tone(1);

        let ratio = diff / (sum >> 6);
        let tbl = if k == 0 { &tbl0 } else { &tbl1 };
        let base = if k == 0 { 156i32 } else { 134i32 };

        let mut idx = 0u8;
        if ratio < tbl[0] as i32 {
            idx = 0;
        } else if ratio > tbl[20] as i32 {
            idx = 20;
        } else {
            for i in 0..20usize {
                if ratio >= tbl[i] as i32 && ratio < tbl[i + 1] as i32 {
                    break;
                }
                idx += 1;
            }
        }

        res_k[k] = ((idx as i32) + base - 88) as u8;
        if idx == 0 || idx == 20 {
            __phy_s3_printf!(b"phy_filt_delay fail!!!, k=%d\n\0", k as i32);
        }
    }

    let r0 = res_k[0];
    let r1 = res_k[1];
    let d = r0.wrapping_sub(r1) as i8;
    let m = r1.wrapping_sub(if d > 0 { d as u8 } else { 0 });

    let (c0, c1) = if (m.wrapping_sub(28) as i8) > 4 {
        (4u8, m.wrapping_sub(32))
    } else {
        let dm = m.wrapping_sub(28) as i8;
        (if dm > 0 { dm as u8 } else { 0 }, 0u8)
    };

    let p = param_fields_mut();
    p.rc_cal_ed = r0
        .wrapping_sub(c0.wrapping_mul(2))
        .wrapping_sub(28)
        .wrapping_sub(c1);
    p.rc_cal_ee = r1
        .wrapping_sub(c0.wrapping_mul(2))
        .wrapping_sub(28)
        .wrapping_sub(c1);

    set_bits32(0x6000_607c, 0x0800_0800);
    set_bits32(0x6000_6078, 0x0200_0000);

    (f.set_txclk_en.unwrap())(0);
    (f.set_rxclk_en.unwrap())(0);
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();

    p.phy_status_bits |= 0x0200_0000;
}

// ==========================================================================
// 2. Temperature Sensor Calibration & Conversion (from phy_tsens.o)
// ==========================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PhyTsensAttr {
    pub offset: i8,
    pub dac: u8,
    pub min_temp: i16,
    pub max_temp: i16,
}

const _: () = assert!(size_of::<PhyTsensAttr>() == 6);

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static phy_tsens_attribute: [PhyTsensAttr; 5] = [
    PhyTsensAttr { offset: -2, dac: 5, min_temp: 50, max_temp: 125 },
    PhyTsensAttr { offset: -1, dac: 7, min_temp: 20, max_temp: 100 },
    PhyTsensAttr { offset: 0, dac: 15, min_temp: -10, max_temp: 80 },
    PhyTsensAttr { offset: 1, dac: 11, min_temp: -30, max_temp: 50 },
    PhyTsensAttr { offset: 2, dac: 10, min_temp: -40, max_temp: 20 },
];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn tsens_read_init_new() {
    set_bits32(0x6000_8034, 0x0040_0000);
    set_bits32(0x6000_8904, 0x8000_0000);
    set_bits32(0x6000_8904, 0x2000_0000);
    call_phy_set_tsens_power(true);
    clear_bits32(0x6000_8850, 0x0100_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn tsens_dac_to_index(dac: u8) -> u8 {
    match dac {
        5 => 0,
        7 => 1,
        15 => 2,
        11 => 3,
        10 => 4,
        _ => 5,
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn tsens_dac_cal_new(temp: i16, idx: u8) -> u8 {
    let min_t = if idx < 5 {
        phy_tsens_attribute[idx as usize].min_temp
    } else {
        10
    };
    let max_t = if idx < 5 {
        phy_tsens_attribute[idx as usize].max_temp
    } else {
        55
    };

    if temp >= min_t && temp <= max_t {
        return if idx < 5 {
            phy_tsens_attribute[idx as usize].dac
        } else {
            15
        };
    }

    let dac = if temp > 99 {
        5
    } else if temp > 79 {
        7
    } else if temp >= -9 {
        15
    } else if temp >= -29 {
        11
    } else {
        10
    };

    (rom().i2c_writeReg_Mask.unwrap())(105, 0, 6, 3, 0, dac);
    dac
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_set_tsens_range(temp: i16) -> u8 {
    tsens_dac_cal_new(temp, param_fields().tsens_dac_idx)
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_tsens_code_read() -> i16 {
    set_bits32(0x6000_8850, 0x0100_0000);
    clear_bits32(0x6000_8850, 0x0100_0000);
    (read32(0x6000_8850) & 0xff) as i16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_tsens_temp_read_new() -> i16 {
    let f = rom();
    let dac = (f.i2c_readReg.unwrap())(105, 0, 6) & 0x0f;
    let idx = tsens_dac_to_index(dac);
    param_fields_mut().tsens_dac_idx = idx;

    let code = (f.tsens_code_read.unwrap())();
    let offset = if idx < 5 {
        phy_tsens_attribute[idx as usize].offset
    } else {
        0
    };
    let temp = (f.code_to_temp.unwrap())(code, offset as u8);
    let _ = tsens_dac_cal_new(temp, idx);
    temp
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_tsens_temp_read() -> i16 {
    let temp = call_phy_get_tsens_value();
    param_fields_mut().tsens_init_temp = temp as u16;
    temp
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_temp_to_power(temp: i16, ref_temp: i16) -> i8 {
    let diff = temp.wrapping_sub(ref_temp);
    let mut adj = if diff > 0 {
        (diff as i32) / 5
    } else {
        let mut a = (diff as i32) / 4;
        if (a as i8) < -12 {
            a -= 1;
        }
        a
    };
    let _ = &mut adj;
    adj as u8 as i8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_temp_init(_a: u8, b: u8) {
    (rom().tsens_temp_read.unwrap())();

    let p = param_fields_mut();
    if p.tsens_en_flag == 17 {
        p.tsens_val_20a = p.tsens_val_206;
    } else if b != 0 {
        p.tsens_val_20a = p.tsens_init_temp;
    }

    let v20a = p.tsens_val_20a;
    let init_t = p.tsens_init_temp;
    p.tsens_val_2c4 = v20a;
    p.tsens_val_2c6 = init_t;
    p.tsens_track_val1 = v20a;
    p.tsens_track_val0 = init_t;
}

// ==========================================================================
// 3. Power Detector & SAR2 Readings (from phy_pwdet.o)
// ==========================================================================

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_sar_sig_ref(dout: u16, sig: *mut i16, ref_out: *mut i16) {
    let d = dout.wrapping_add(50);
    let p = param_fields();
    let ref_da = p.pwdet_ref_da;
    let ref_dc = p.pwdet_ref_dc;

    *sig = if d >= ref_da {
        d.wrapping_sub(ref_da) as i16
    } else {
        0
    };
    *ref_out = if ref_dc >= ref_da {
        ref_dc.wrapping_sub(ref_da) as i16
    } else {
        0
    };
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pwdet_tone_start() {
    set_bits32(0x6000_6040, 0x0004_0000);
    delay_us(1);
    clear_bits32(0x6000_e050, 0x0000_0002);
    set_bits32(0x6000_e050, 0x0000_0002);
    delay_us(2);
    while ((read32(0x6000_e050) >> 24) & 7) != 7 {}
    clear_bits32(0x6000_6040, 0x0004_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_tone_sar_dout(count: u8) -> u16 {
    if count == 0 {
        return 0;
    }
    let read_sar = rom().read_sar_dout.unwrap();
    let mut sum = 0u32;
    for _ in 0..count {
        let mut tmp = [0u16; 2];
        pwdet_tone_start();
        read_sar(tmp.as_mut_ptr());
        sum = sum.wrapping_add(tmp[1] as u32);
    }
    (sum / (count as u32)) as u16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_fm_sar_dout(sig: *mut i16, ref_out: *mut i16) -> u16 {
    let dout = get_tone_sar_dout(2);
    get_sar_sig_ref(dout, sig, ref_out);
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txtone_linear_pwr() -> i32 {
    let mut acc = 0i16;
    for _ in 0..2 {
        let dout = get_tone_sar_dout(2);
        let mut sig = 0i16;
        let mut ref_v = 0i16;
        get_sar_sig_ref(dout, &mut sig, &mut ref_v);
        if ref_v == 0 {
            ref_v = 1;
        }
        acc = acc.wrapping_add((((sig as i32) << 10) / (ref_v as i32)) as i16);
    }
    acc as i32
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_power_db(val: u16) -> i32 {
    let mut sig = 0i16;
    let mut ref_v = 0i16;
    get_fm_sar_dout(&mut sig, &mut ref_v);

    let l2d = rom().linear_to_db.unwrap();
    let db_sig = l2d(sig as i32, 3);
    let db_ref = l2d(ref_v as i32, 3);
    ((val as i32).wrapping_add(db_sig).wrapping_sub(db_ref)) as i16 as i32
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn meas_tone_pwr_db(gain: u8, freq: i16, val: u16) -> i16 {
    start_tx_tone_step(1, freq, gain, 0, 0, 0);

    let mut sum = 0i16;
    for _ in 0..4 {
        sum = sum.wrapping_add(get_power_db(val) as i16);
    }

    let mut adj = (sum as i32) + 4;
    if adj < 0 {
        adj = (sum as i32) + 11;
    }

    stop_tx_tone(1);
    (adj >> 3) as i16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_read_sar2_code() -> u16 {
    let f = rom();
    let mut tmp = [0u16; 2];
    (f.pkdet_vol_start.unwrap())();
    (f.read_sar_dout.unwrap())(tmp.as_mut_ptr());
    tmp[1]
}

// ==========================================================================
// 4. RX Gain Table Generation & Memory Programming (from phy_rx_gain.o)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_GAIN_D: [u16; 5] = [0, 1, 5, 13, 29];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_LEN15: [u8; 15] = [7, 13, 10, 5, 12, 8, 5, 9, 0, 0, 0, 0, 0, 0, 0];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_TBL_1E5: [u8; 9] = [0xa0, 0x84, 0x8e, 0xe8, 0xee, 0xd2, 0xf2, 0xf8, 0xfe];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_TBL_1DC: [u8; 9] = [0xa0, 0x84, 0x86, 0xe2, 0xe8, 0xd0, 0xf4, 0xf8, 0xfe];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_TBL_1BE: [u8; 15] = [7, 9, 8, 5, 8, 12, 11, 7, 0, 0, 0, 0, 0, 0, 0];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_TBL_1AF: [u8; 15] = [0, 0, 0, 0, 0, 0, 4, 4, 8, 0, 0, 0, 0, 0, 0];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_TBL_1A0: [u8; 15] = [0, 0, 0, 0, 0, 0, 4, 8, 10, 0, 0, 0, 0, 0, 0];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn gen_rx_gain_table(
    rx_mem: *mut u32,
    max_gain: u8,
    t1: *const u8,
    t2: *const u8,
    t3: *const u8,
    len: u8,
    print_en: u8,
) -> u8 {
    let d = S_RX_GAIN_D;
    let mut idx = 0u8;
    let mut cur_g = *t3.add(0);

    for gain_idx in 0..127u8 {
        let next_sum = (*t2.add(idx as usize) as i8 as i32) + (*t3.add(idx as usize) as i8 as i32);
        if (cur_g as i32) == next_sum && idx < len.wrapping_sub(1) {
            loop {
                idx += 1;
                if *t2.add(idx as usize) != 0 || idx >= len.wrapping_sub(1) {
                    break;
                }
            }
            cur_g = *t3.add(idx as usize);
        }

        let q = cur_g / 6;
        let r = cur_g - q * 6;
        let val = (((*t1.add(idx as usize) as u32) << 8)
            + ((d[q as usize] as u32) << 3)
            + (r as u32)) as u16;

        let slot = rx_mem.add((gain_idx >> 1) as usize);
        if (gain_idx & 1) != 0 {
            *slot = (*slot).wrapping_add((val as u32) << 16);
        } else {
            *slot = val as u32;
        }

        if print_en != 0 {
            __phy_s3_printf!(
                b"index: %d value: 0x%x 0x%x 0x%x %d %d %d %d\n\0",
                gain_idx as i32,
                idx as i32,
                *t2.add(idx as usize) as i8 as i32,
                *t1.add(idx as usize) as i32,
                len as i32,
                cur_g as i8 as i32,
                q as i32,
                r as i32,
            );
        }

        if max_gain < cur_g {
            if print_en != 0 {
                __phy_s3_printf!(b"max_gain: %d\n\0", gain_idx as i32);
            }
            return gain_idx;
        }

        cur_g = cur_g.wrapping_add(1);
    }

    85
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn wr_rx_gain_mem(
    mode: u8,
    b: *const u16,
    c: *const u8,
    d: *const u32,
    e: *const u32,
    f: *const u32,
    g: u8,
    h: *const u32,
) {
    let d_tbl = S_RX_GAIN_D;
    let len15 = S_RX_LEN15;

    let mut sum = 0u8;
    for i in 0..8usize {
        sum = sum.wrapping_add(len15[i]);
    }

    let base = if mode != 0 { 83u8 } else { 0u8 };
    let mut k = if !b.is_null() { sum } else { 0u8 };
    let flag60 = if mode != 0 { 1u8 } else { 0u8 };
    let mut idx = 8u8;
    let mut r_idx = 0u8;

    let write_gm = rom().write_gain_mem.unwrap();
    let p = param_fields();

    while k < g {
        let gain_val: u16;
        if !b.is_null() {
            let q = idx / 6;
            let r = idx - q * 6;
            let low = ((d_tbl[q as usize] & 0xff) as u8)
                .wrapping_shl(3)
                .wrapping_add(r);
            gain_val = (((*c.add(0) as u32) << 8) | (low as u32)) as u16;
        } else {
            let word = *h.add((k >> 1) as usize);
            gain_val = if (k & 1) != 0 {
                (word >> 16) as u16
            } else {
                (word & 0xffff) as u16
            };

            let mut cnt = 0u8;
            for bit in 3..9 {
                cnt = cnt.wrapping_add(((gain_val >> bit) & 1) as u8);
            }
            idx = cnt.wrapping_mul(6).wrapping_add((gain_val & 7) as u8);
        }

        let w_lo: u16;
        let w_hi: u16;
        let mut e_lo: u16 = 0x100;
        let mut e_hi: u16 = 0x100;

        if flag60 == 0 && k >= sum {
            let ch = p.cur_chan;
            let ch_idx = if (1..=14).contains(&ch) { ch - 1 } else { 0 };
            let fw = *f.add(ch_idx as usize);
            w_hi = (fw >> 16) as u16;
            w_lo = (fw & 0xffff) as u16;
        } else {
            if r_idx < 8 && ((gain_val as u32) & 0xffff_ff00) != ((*c.add(r_idx as usize) as u32) << 8)
            {
                r_idx += 1;
            }
            let dw = *d.add(r_idx as usize);
            w_hi = (dw >> 16) as u16;
            w_lo = (dw & 0xffff) as u16;
        }

        if mode == 0 {
            let mut cnt = 0u8;
            for bit in 3..9 {
                cnt = cnt.wrapping_add(((gain_val >> bit) & 1) as u8);
            }
            if cnt > 3 {
                cnt = 3;
            }
            let ew = *e.add(cnt as usize);
            e_hi = (ew >> 16) as u16;
            e_lo = (ew & 0xffff) as u16;
        }

        let mut iq_packed = 0u16;
        if mode == 0 {
            let u = (gain_val >> 3) & 0x1f;
            let mut pop = (((u >> 4) & 1)
                + ((u >> 3) & 1)
                + ((u >> 2) & 1)
                + ((u >> 1) & 1)
                + (u & 1)) as u8;
            if pop > 1 {
                pop = 1;
            }
            let iq_raw = p.rx_cal_iq[2 + (pop as usize)];
            iq_packed = ((iq_raw >> 7) << 6) | (iq_raw & 0x3f);
        }

        let mem_hi = ((gain_val as u32) << 17)
            .wrapping_add((w_hi as u32) << 8)
            .wrapping_add((e_hi as u32) >> 1);
        let mem_lo = (((e_hi as u32) & 1) << 31)
            .wrapping_add((w_lo as u32) << 22)
            .wrapping_add((e_lo as u32) << 13)
            .wrapping_add(((iq_packed & 0x7ff) as u32) << 2);
        write_gm(mem_hi, mem_lo, base.wrapping_add(k));

        if !b.is_null() {
            idx = idx.wrapping_add(1);
        }
        k = k.wrapping_add(1);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_rx_gain_param(
    mode: u8,
    _status: *mut u32,
    c: *const u8,
    _d_len: u8,
    _rx_mem: *mut u32,
    f_len: u8,
) {
    let i_val = if mode == 0 { 4u8 } else { 0u8 };

    set_bits32(0x6000_6110, 0x0000_4000);
    set_bits32(0x6000_6110, 0x0000_8000);

    let f = rom();
    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_rx_on.unwrap())(0);

    let p = param_fields_mut();
    if mode != 0 {
        let v = (f.pbus_rd.unwrap())(1, 1);
        (f.pbus_force_test.unwrap())(1, 1, v | 2);
    } else if (p.phy_status_bits & 0x400) == 0 {
        set_rx_gain_cal_iq(0, 128, p.rx_cal_iq.as_mut_ptr().add(2), 0);
        p.phy_status_bits |= 0x400;
    }

    clear_bits32(0x6000_607c, 0x0800_0000);
    (f.pbus_xpd_rx_on.unwrap())(0);

    let p_290 = p.rf_gain_mem_210.as_mut_ptr().add(14);
    let p_248 = p.i2c_data_ptr_290.as_mut_ptr();
    let p_210 = p.rf_gain_mem_210.as_mut_ptr();
    if mode != 0 {
        let v = (f.pbus_rd.unwrap())(1, 1);
        (f.pbus_force_test.unwrap())(1, 1, v | 2);
        (f.pbus_force_test.unwrap())(4, 2, 0);
        set_rx_gain_cal_dc(1, 0, 1, c, p_290, p_248, p_210, f_len, i_val);
    } else {
        set_rx_gain_cal_dc(0, 0, 3, c, p_290, p_248, p_210, f_len, i_val);
    }

    clear_bits32(0x6000_6110, 0x0000_8000);

    if mode != 0 {
        (f.pbus_force_test.unwrap())(4, 2, 0);
    }

    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_rx_gain_table(freq: u16, rx_comp_en: u8) {
    let mut rx_mem1 = [0u32; 46];
    let mut rx_mem2 = [0u32; 46];
    let t_1e5 = S_RX_TBL_1E5;
    let t_1dc = S_RX_TBL_1DC;
    let t_1cd = S_RX_LEN15;
    let t_1be = S_RX_TBL_1BE;
    let t_1af = S_RX_TBL_1AF;
    let t_1a0 = S_RX_TBL_1A0;

    let len_adj = 9u8.wrapping_sub(rx_comp_en);
    let p = param_fields_mut();
    p.rx_gain_f1 = t_1e5[(len_adj - 1) as usize];

    if (p.phy_status_bits & 0x200) == 0 {
        let g1 = gen_rx_gain_table(
            rx_mem1.as_mut_ptr(),
            22,
            t_1dc.as_ptr(),
            t_1be.as_ptr(),
            t_1a0.as_ptr(),
            9,
            0,
        );
        p.rx_gain_1f5 = if g1 <= 76 { g1 } else { 76 };

        let g2 = gen_rx_gain_table(
            rx_mem2.as_mut_ptr(),
            25,
            t_1e5.as_ptr(),
            t_1cd.as_ptr(),
            t_1af.as_ptr(),
            9,
            0,
        );
        p.rx_gain_1f6 = if g2 <= 82 { g2 } else { 82 };

        let status_ptr = core::ptr::addr_of_mut!(p.phy_status_bits);
        set_rf_freq_offset(p.xtal_freq, freq, 0);
        set_rx_gain_param(
            1,
            status_ptr,
            t_1dc.as_ptr(),
            p.rx_gain_1f5.wrapping_add(1),
            rx_mem1.as_mut_ptr(),
            9,
        );

        set_rf_freq_offset(p.xtal_freq, freq, 0);
        set_rx_gain_param(
            0,
            status_ptr,
            t_1e5.as_ptr(),
            p.rx_gain_1f6.wrapping_add(1),
            rx_mem2.as_mut_ptr(),
            len_adj,
        );

        wr_rx_gain_mem(
            1,
            core::ptr::null(),
            t_1dc.as_ptr(),
            p.rf_gain_mem_210.as_ptr().add(14),
            p.i2c_data_ptr_290.as_ptr(),
            p.rf_gain_mem_210.as_ptr(),
            p.rx_gain_1f5.wrapping_add(1),
            rx_mem1.as_ptr(),
        );
        wr_rx_gain_mem(
            0,
            core::ptr::null(),
            t_1e5.as_ptr(),
            p.rf_gain_mem_210.as_ptr().add(23),
            p.i2c_data_ptr_290.as_ptr(),
            p.rf_gain_mem_210.as_ptr(),
            p.rx_gain_1f6.wrapping_add(1),
            rx_mem2.as_ptr(),
        );

        p.phy_status_bits |= 0x200;
    }

    rmw32(0x6001_c02c, 0x0000_7f00, ((p.rx_gain_1f6 & 0x7f) as u32) << 8);
    let g_lim = if p.rx_gain_1f6 < 76 {
        p.rx_gain_1f6
    } else {
        76
    };
    rmw32(0x6001_c13c, 0x01fc_0000, (g_lim as u32) << 18);
    rmw32(0x6001_c0d0, 0x01fe_0000, 0x00a6_0000);
    rmw32(0x6001_1848, 0x00ff_0000, 0x0053_0000);
    rmw32(0x6001_c0a4, 0x003f_8000, ((p.rx_gain_1f5 & 0x7f) as u32) << 15);

    set_bits32(0x6000_607c, 0x0000_0800);
    set_bits32(0x6000_607c, 0x0000_1000);
    set_bits32(0x6000_607c, 0x0800_0000);
    set_bits32(0x6000_607c, 0x1000_0000);

    if p.rx_cal_2da != 0 {
        let v1 = p.rx_gain_1f6.wrapping_sub(5) as u32;
        p.agc_sat_gain = (v1 << 24) | (v1 << 16) | (v1 << 8) | v1;
        let v2 = p.rx_gain_1f5.wrapping_sub(5) as u32;
        p.rx_gain_2dc = (v2 << 24) | (v2 << 16) | (v2 << 8) | v2;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rx_blocking_set(a: u8) {
    param_fields_mut().phy_status_bits &= !0x0002_0240;
    set_rx_gain_table(0x985, a);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_rx_table_init() {
    let p = param_fields_mut();
    p.rx_gain_1f6 = 82;
    p.rx_gain_1f5 = 76;

    let f = rom();
    let wgm = f.write_gain_mem.unwrap();
    for i in 0..82u8 {
        wgm(0x0001_0080, 0x4020_0000, i);
    }

    (f.phy_reg_init.unwrap())();
    (f.enable_agc.unwrap())();
}

// ==========================================================================
// 5. TX Gain Tables & Digital/RF Gain Control (from phy_tx_gain.o)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_FCC_DEFAULT: [u8; 4] = [100, 100, 100, 100];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_PBUS_PARAM_V0: [u8; 18] = [
    0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x6f, 0x5f, 0x6b, 0x77, 0x57, 0x73, 0x52, 0x51, 0x31, 0x30, 0x20,
    0x10, 0x00,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_PBUS_GAIN_V0: [u16; 18] = [
    0xa0, 0x20, 0x100, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_GAIN_DB_V0: [i16; 18] = [
    48, 40, 32, 24, 16, 12, 6, 0, -7, -16, -30, -53, -63, -78, -99, -110, -124, -148,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_PBUS_PARAM_V1: [u16; 18] = [
    0x7f, 0x7f, 0x7f, 0x7f, 0x6f, 0x5f, 0x4f, 0x4b, 0x47, 0x37, 0x36, 0x43, 0x33, 0x32, 0x13, 0x06,
    0x03, 0x02,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_GAIN_DB_V1: [i16; 18] = [
    40, 32, 24, 16, 12, 6, 0, -10, -24, -31, -40, -47, -55, -64, -79, -88, -103, -112,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_BBGAIN_TBL: [u16; 5] = [0, 128, 256, 32, 160];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_wifi_tx_dig_gain(gain: *const u8) {
    let raw = param_raw();
    let mut buf = [0u8; 16];
    for i in 0..14usize {
        buf[i] = (*gain.add(i)).wrapping_add(raw[i]);
    }
    buf[0] = buf[0].wrapping_add(3);
    buf[1] = buf[1].wrapping_add(3);
    for i in 0..4usize {
        buf[10 + i] = buf[10 + i].wrapping_add(3);
    }
    ram_wifi_tx_dig_gain_reg(buf.as_ptr());
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn ram_bt_set_tx_gain(a: u8) {
    let f = rom();
    let raw = param_raw_mut();
    let pf = param_fields_mut();

    (f.bt_get_tx_gain.unwrap())(
        raw.as_ptr().add(0x179),
        raw[0x17c] as i8,
        raw[0x1fc].wrapping_sub(pf.tx_gain_flag_9a) as i8,
        pf.tx_gain_lvl_tbl.as_ptr(),
        pf.txcal_pbus_gain.as_ptr(),
        pf.tx_gain_db_tbl.as_ptr(),
        pf.bt_tx_dig_gain.as_mut_ptr(),
        raw.as_mut_ptr().add(0x19a),
        -96,
        3,
        a,
    );

    (f.set_tx_gain_mem.unwrap())(
        1,
        16,
        raw.as_ptr().add(0x19a),
        raw.as_ptr().add(0x17e) as *const u16,
        raw.as_ptr().add(0x182) as *const u16,
        raw.as_ptr().add(0x180) as *const u16,
    );

    (f.bt_tx_dig_gain.unwrap())(pf.bt_tx_dig_gain.as_ptr());
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_txbbgain_to_index(gain: u16) -> u8 {
    match gain {
        128 => 1,
        256 => 2,
        32 => 3,
        160 => 4,
        _ => 0,
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_index_to_txbbgain(idx: u8) -> u16 {
    if idx >= 5 {
        return 128;
    }
    S_TX_BBGAIN_TBL[idx as usize]
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn dig_gain_check(a: *mut i16, b: *mut i16) {
    let f = rom();
    let mut idx = (f.txbbgain_to_index.unwrap())(*a as u16);
    let mut v = *b as u8;

    while idx < 4 && v != 0 && (v & 0x80) == 0 {
        idx += 1;
        v = v.wrapping_sub(8);
    }

    *a = (f.index_to_txbbgain.unwrap())(idx as u8) as i16;
    *b = v as i8 as i16;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_chan_pwr_interp(a: *const u8, b: u8) -> i8 {
    let res = if b <= 37 {
        let bias = if b <= 12 { -12i32 } else { 12i32 };
        (*a.add(0) as i8 as i32)
            + (((*a.add(1) as i8 as i32) - (*a.add(0) as i8 as i32)) * ((b as i32) - 12) + bias)
                / 25
    } else {
        (*a.add(1) as i8 as i32)
            + (((*a.add(2) as i8 as i32) - (*a.add(1) as i8 as i32)) * ((b as i32) - 37) + 12) / 25
    };
    res as u8 as i8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_set_tx_gain_mem(
    mode: u8,
    count: u8,
    c: *const u8,
    d: *const u16,
    e: *const u16,
    f_tbl: *const u16,
) {
    let off = if mode != 0 { 16u8 } else { 0u8 };
    let base = (((read32(0x6000_6000) >> 18) & 0xff) as u8).wrapping_add(off);
    let rf = rom();

    for i in 0..count {
        let d_val = if mode != 0 { *d.add(0) } else { *d.add(i as usize) };
        let idx = if mode != 0 {
            (rf.bt_bb_to_index.unwrap())(d_val as u8) as u16
        } else {
            (rf.txbbgain_to_index.unwrap())(d_val)
        };

        let mut w = [0u16; 4];
        for k in 0..4usize {
            w[k] = *f_tbl.add((idx as usize) * 4 + k);
        }

        let mem_hi = ((*e.add(0) as u32) << 21)
            | ((w[0] as u32) << 12)
            | ((w[1] as u32) << 3)
            | ((w[2] as u32) >> 6);
        let mem_lo = ((w[2] as u32) << 26)
            | ((w[3] as u32) << 17)
            | ((*c.add(i as usize) as u32) << 10)
            | (((d_val >> 6) as u32) & 0xff)
            | (((d_val & 0x3f) as u32) << 3);

        (rf.write_gain_mem.unwrap())(mem_hi, mem_lo, base.wrapping_add(i));
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_txpwr_param(_a: u8, b: *mut u8, _c: u8, d: *mut u8) {
    let p = param_fields();
    *d.add(0) = p.tx_gain_tbl_16f[0];
    *d.add(1) = p.tx_gain_tbl_16f[1];
    *d.add(2) = p.tx_gain_tbl_16f[2];
    *b.add(0) = 0;
    *b.add(1) = 0;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn target_power_backoff(a: i8) {
    let p = param_fields_mut();
    p.tx_gain_flag_9a = a as u8;
    let f = rom();
    (f.wifi_set_tx_gain.unwrap())(p.cur_chan, 0);
    (f.bt_set_tx_gain.unwrap())(0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_get_rate_fcc_index(
    mut chan: u8,
    out: *mut u8,
    t1: *const u8,
    t2: *const u8,
) {
    if chan < 1 {
        chan = 1;
    } else if chan > 14 {
        chan = 14;
    }

    let c = chan as usize;
    let v0 = *t1.add(c - 1);
    let v1 = *t1.add(c + 13);
    let v2 = *t1.add(c + 27);
    let v3 = if chan.wrapping_sub(3) <= 8 {
        *t2.add(c - 3)
    } else if chan < 3 {
        *t2.add(0)
    } else {
        *t2.add(8)
    };

    *out.add(0) = if v0 < 100 { v0 } else { 100 };
    *out.add(1) = if v1 < 100 { v1 } else { 100 };
    *out.add(2) = if v2 < 100 { v2 } else { 100 };
    *out.add(3) = if v3 < 100 { v3 } else { 100 };
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_get_chan_target_power(
    chan: u8,
    max_pwr: i8,
    out: *mut i8,
    init_pwr: *const u8,
    f_en: u8,
    t1: *const u8,
    t2: *const u8,
) {
    let mut fcc = S_TX_FCC_DEFAULT;
    if f_en == 1 {
        ram_get_rate_fcc_index(chan, fcc.as_mut_ptr(), t1, t2);
    }

    for i in 0..14u8 {
        let mut p = *init_pwr.add(i as usize) as i8;
        let lim = if i < 2 {
            fcc[0] as i8
        } else if i < 6 {
            fcc[1] as i8
        } else if i <= 9 {
            fcc[2] as i8
        } else {
            fcc[3] as i8
        };

        if p > lim {
            p = lim;
        }
        if p > max_pwr {
            p = max_pwr;
        }
        *out.add(i as usize) = p;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_tx_gain_value(
    mut idx: u8,
    b: i16,
    target: i16,
    out_lvl: *mut u8,
    out_db: *mut i16,
    out_diff: *mut i16,
    tbl_lvl: *const u8,
    tbl_16: *const i16,
    tbl_db: *const i16,
    len: u8,
    max_dig: i8,
) -> u8 {
    for _ in 0..len {
        if target >= *tbl_db.add(idx as usize) {
            if idx == 0 || target >= *tbl_db.add((idx - 1) as usize) {
                break;
            }
            idx -= 1;
        } else {
            if idx == len.wrapping_sub(1) {
                break;
            }
            idx += 1;
            if target >= *tbl_db.add(idx as usize) {
                break;
            }
        }
    }

    let mut diff = target.wrapping_sub(*tbl_db.add(idx as usize));
    *out_diff = diff;

    if ((b as i32) + (diff as i32)) > (max_dig as i32) && idx != 0 {
        idx -= 1;
        diff = target.wrapping_sub(*tbl_db.add(idx as usize));
    }

    *out_diff = diff;
    *out_lvl = *tbl_lvl.add(idx as usize);
    *out_db = *tbl_16.add(idx as usize);
    idx
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_bt_get_tx_gain(
    a: *const u8,
    b: i8,
    c: i8,
    d: *const u8,
    e: *const u16,
    f_tbl: *const i16,
    g: *mut u8,
    h: *mut u8,
    i_off: i8,
    j: i8,
    k: u8,
) {
    let mut idx = 0u8;
    let pwr_off = (c as i16).wrapping_sub(b as i16);
    let a_bias = (*a.add(1) as i8) as i16;
    let mut cur_db = 0i16;
    let sat_fn = rom().get_data_sat.unwrap();

    for lvl in 0..16u8 {
        let sat_in = (cur_db as i32) + (i_off as i32);
        let sat = sat_fn(sat_in, 80, -96) as i16;

        let mut out_lvl = 0u8;
        let mut out_db = 0i16;
        let mut out_diff = 0i16;
        idx = get_tx_gain_value(
            idx,
            a_bias.wrapping_neg(),
            pwr_off.wrapping_add(sat),
            &mut out_lvl,
            &mut out_db,
            &mut out_diff,
            d,
            e as *const i16,
            f_tbl,
            14,
            -8,
        );

        let mut dig = out_diff.wrapping_sub(a_bias);
        if dig < -64 {
            dig = -64;
        }
        *h.add(lvl as usize) = out_lvl;
        *g.add(lvl as usize) = dig as i8 as u8;

        if k != 0 {
            __phy_s3_printf!(
                b"%d,0x%x,%d, %d, power=%d, %d\n\0",
                lvl as i32,
                out_lvl as i32,
                dig as i8 as i32,
                out_diff as i32,
                sat as i32,
                pwr_off.wrapping_add(sat) as i32,
            );
        }

        cur_db = cur_db.wrapping_add((j as i16).wrapping_shl(2));
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_wifi_get_tx_gain(
    chan: u8,
    b: *const u8,
    target_pwr: *const i8,
    d: i8,
    e: i8,
    f_tbl: *const u8,
    g: *const u16,
    h: *const u16,
    i_out: *mut u8,
    j_out: *mut u16,
    k_out: *mut u8,
    _l: *const u8,
    bw: u8,
) -> i8 {
    let chg = (rom().set_chan_cal_interp.unwrap())(b as *const i8, chan);
    let dig_bias = (chg as i16).wrapping_neg();
    let mut idx = 0u8;

    for r in 0..14u8 {
        let target = (*target_pwr.add(r as usize) as i16)
            .wrapping_sub(d as i16)
            .wrapping_add(e as i16);
        let mut out_lvl = 0u8;
        let mut out_db = 0i16;
        let mut out_diff = 0i16;

        idx = get_tx_gain_value(
            idx,
            dig_bias,
            target,
            &mut out_lvl,
            &mut out_db,
            &mut out_diff,
            f_tbl,
            g as *const i16,
            h as *const i16,
            18,
            0,
        );

        let mut dig = out_diff.wrapping_sub(chg as i16);
        if dig > 0 {
            dig_gain_check(&mut out_db, &mut dig);
        }

        *i_out.add(r as usize) = dig as i8 as u8;
        *j_out.add(r as usize) = out_db as u16;
        *k_out.add(r as usize) = out_lvl;

        if bw != 0 {
            __phy_s3_printf!(
                b"%d,0x%x,0x%x,%d, %d, power=%d, %d\n\0",
                r as i32,
                out_lvl as i32,
                out_db as u16 as i32,
                dig as i8 as i32,
                target as i32,
                *target_pwr.add(r as usize) as i32,
                out_diff as i32,
            );
        }
    }

    dig_bias as i8
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_wifi_set_tx_gain(chan: u8, bw: u8) {
    let pf = param_fields_mut();
    if pf.tx_gain_flag_99 != 0 {
        return;
    }

    let raw = param_raw_mut();
    let mut target_pwr = [0i8; 14];
    let backoff = raw[0x1fb].wrapping_sub(pf.tx_gain_flag_9a);

    let ctrl_ptr = core::ptr::addr_of!(chip7_phy_init_ctrl) as *const u8;
    ram_get_chan_target_power(
        chan,
        pf.most_tpw,
        target_pwr.as_mut_ptr(),
        pf.tx_pwr_limit.as_ptr(),
        pf.feature_104,
        ctrl_ptr,
        core::ptr::addr_of!(pf.feature_105),
    );

    let (b_ptr, d_val) = if raw[0x2c8] == 1 {
        (raw.as_ptr().add(0x2ca), raw[0x2c9] as i8)
    } else {
        (raw.as_ptr().add(0x16f), raw[0x175] as i8)
    };

    let f = rom();
    (f.wifi_get_tx_gain.unwrap())(
        chan,
        b_ptr,
        target_pwr.as_ptr(),
        d_val,
        backoff as i8,
        pf.txcal_pbus_param.as_ptr(),
        pf.txcal_pbus_gain.as_ptr(),
        pf.tx_gain_param.as_ptr(),
        pf.wifi_tx_dig_gain.as_mut_ptr(),
        raw.as_mut_ptr().add(0x1c8) as *mut u16,
        raw.as_mut_ptr().add(0x1e4),
        ctrl_ptr,
        bw,
    );

    (f.set_tx_gain_mem.unwrap())(
        0,
        14,
        raw.as_ptr().add(0x1e4),
        raw.as_ptr().add(0x1c8) as *const u16,
        raw.as_ptr().add(0x124) as *const u16,
        raw.as_ptr().add(0x14c) as *const u16,
    );

    (f.wifi_tx_dig_gain.unwrap())(pf.wifi_tx_dig_gain.as_ptr());
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_tx_gain_init() {
    bt_txdc_cal();
    bt_txiq_cal();
    bt_tx_pwctrl_init();
    (rom().bt_set_tx_gain.unwrap())(0);
    bt_txpwr_freq(param_raw().as_ptr().add(0x179));
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_gain_set() {
    let pbus_v0 = S_TX_PBUS_PARAM_V0;
    let gain_v0 = S_TX_PBUS_GAIN_V0;
    let db_v0 = S_TX_GAIN_DB_V0;
    let pbus_v1 = S_TX_PBUS_PARAM_V1;
    let mut gain_v1 = [0u16; 18];
    gain_v1[0] = 32;
    gain_v1[1] = 256;
    gain_v1[2] = 128;
    let db_v1 = S_TX_GAIN_DB_V1;

    let p = param_fields_mut();
    let ver = p.chip_ver_20d;
    for i in 0..18usize {
        p.txcal_pbus_param[i] = if ver == 1 {
            (pbus_v1[i] & 0xff) as u8
        } else {
            pbus_v0[i]
        };
        p.txcal_pbus_gain[i] = if ver == 1 { gain_v1[i] } else { gain_v0[i] };
        p.tx_gain_param[i] = if ver == 1 {
            db_v1[i] as u16
        } else {
            db_v0[i] as u16
        };
    }

    let ref_idx = if ver == 1 { 6u8 } else { 8u8 };
    p.txcal_pbus_idx = ref_idx;
    let ref_db = p.tx_gain_param[ref_idx as usize] as i16;
    for i in 0..18usize {
        p.tx_gain_param[i] = (p.tx_gain_param[i] as i16).wrapping_sub(ref_db) as u16;
    }
}

// ==========================================================================
// 6. RX DC / IQ / Spur / Saturation Calibration (from phy_rx_cal.o)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_CAL_IQ_MASK: [u8; 7] = [63, 31, 15, 7, 3, 1, 0];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_CAL_IQ_GAIN: [u8; 5] = [0, 32, 40, 44, 46];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_CAL_DC_D: [u16; 5] = [0, 1, 5, 13, 29];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RFRX_SAT_GAINS: [u8; 4] = [200, 200, 200, 200];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_SAT_DCO: [u16; 4] = [1, 1, 1, 1];
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static DCO_GAIN_COARSE: [u8; 6] = [80, 71, 63, 56, 50, 44];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_force_rx_gain_trig() {
    rmw32(0x6001_c02c, 0xff00_0000, 0x4600_0000);
    set_bits32(0x6001_c02c, 0x0080_0000);
    delay_us(1);
    clear_bits32(0x6001_c02c, 0x0080_0000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn ram_iq_est_enable(_a: u8, b: u16) {
    param_fields_mut().rx_cal_2e0 = 0;

    rmw32(0x6000_6140, 0x0c00_0000, 0x0400_0000);
    rmw32(0x6000_6144, 0x0018_0000, 0x0010_0000);
    rmw32(0x6000_6144, 0x0001_fffc, ((b & 0x7fff) as u32) << 2);
    set_bits32(0x6000_6144, 0x0000_0001);

    delay_us(1);

    set_bits32(0x6000_6144, 0x0000_0002);
    phy_force_rx_gain_trig();

    let mut sat_cnt = param_fields().rx_cal_2e0;
    let mut sat_seen = 0u8;
    while (read32(0x6000_6174) & 0x0001_0000) == 0 {
        if ((read32(0x6001_c08c) >> 12) & 0x7f) <= 69 {
            sat_cnt = sat_cnt.wrapping_add(1);
            sat_seen = 1;
        }
    }
    if sat_seen != 0 {
        param_fields_mut().rx_cal_2e0 = sat_cnt;
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rxiq_get_mis(a: u8, out: *mut i8, print_en: u8) {
    let mut r0 = read32(0x6000_6148) as i32;
    let mut r1 = read32(0x6000_614c) as i32;
    let mut r2 = read32(0x6000_6150) as i32;
    let mut r3 = read32(0x6000_6154) as i32;

    let sh = if a >= 2 { a - 2 } else { 0 };
    r0 >>= sh;
    r1 >>= sh;
    r2 >>= sh;
    r3 >>= sh;

    let ip = r0.wrapping_add(r3) as i64;
    let im = r0.wrapping_sub(r3) as i64;
    let qp = r2.wrapping_add(r1) as i64;
    let qm = r1.wrapping_sub(r2) as i64;

    let mut denom = ip * ip + qm * qm;
    let num_g = ip * im - qm * qp;
    let num_p = qm * im + ip * qp;

    if denom == 0 {
        denom = 1;
    }

    let mg_q = ((num_g * 512) / denom) as i32 as i8;
    let mp_q = ((num_p * 512) / denom) as i32 as i8;
    let mg = (((mg_q as i32) + 1) >> 1) as i8;
    let mp = (((mp_q as i32) + 1) >> 1) as i8;
    *out.add(0) = mg;
    *out.add(1) = mp;

    if print_en != 0 {
        let sh_acc = if a >= 3 { a - 3 } else { 0 };
        let acc = (read32(0x6000_6164) as i32) >> sh_acc;
        __phy_s3_printf!(b"%d, %d-%d, \0", acc, mg as i32, mp as i32);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rxiq_cover_mg_mp(a: u8, out_g: *mut i8, out_p: *mut i8, print_en: u8) {
    let est_len = (1u16).wrapping_shl(a as u32);
    let mut cur_g = 0i8;
    let mut cur_p = 0i8;
    let f = rom();

    let mut iter = 2u8;
    while iter > 0 {
        let mut mis = [0i8; 2];
        let corr = (((cur_p as i16) * (cur_p as i16) + 128) >> 8) as i8;
        let reg_g = cur_g.wrapping_sub(corr);
        cur_g = rxiq_set_reg(reg_g, 1);
        cur_p = rxiq_set_reg(cur_p, 0);

        (f.iq_est_enable.unwrap())(1, est_len);
        rxiq_get_mis(a, mis.as_mut_ptr(), print_en);
        cur_g = cur_g.wrapping_add(corr).wrapping_add(mis[0]);
        cur_p = cur_p.wrapping_sub(mis[1]);
        (f.iq_est_disable.unwrap())();
        iter -= 1;
    }

    if cur_g < -31 {
        cur_g = -31;
    } else if cur_g > 31 {
        cur_g = 31;
    }
    if cur_p < -31 {
        cur_p = -31;
    } else if cur_p > 31 {
        cur_p = 31;
    }

    rxiq_set_reg(cur_g, 1);
    rxiq_set_reg(cur_p, 0);
    *out_g = cur_g;
    *out_p = cur_p;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfcal_rxiq(a: u8, b: i16, c: u8, d: *mut i8, e: u8) {
    let mut g_val = 0i8;
    let mut p_val = 0i8;

    set_bits32(0x6000_607c, 0x0800_0000);
    clear_bits32(0x6000_607c, 0x1000_0000);

    start_tx_tone_step(1, b, c, 0, 0, 0);
    rxiq_cover_mg_mp(a, &mut g_val, &mut p_val, e);
    stop_tx_tone(1);

    *d.add(0) = g_val;
    *d.add(1) = p_val;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_rfcal_rxiq_data(freq: i16, gain: u8, print_en: u8) -> u16 {
    let mut iq = [0i8; 2];
    let mut prev0 = 0i8;
    let mut prev1 = 0i8;
    let mut sum0 = 0i16;
    let mut sum1 = 0i16;
    let mut avg0: i8 = 0;
    let mut avg1: i8 = 0;
    let mut early = false;
    let abs_fn = rom().abs_temp.unwrap();

    for i in 0..4 {
        rfcal_rxiq(14, freq, gain, iq.as_mut_ptr(), print_en);
        if print_en != 0 {
            __phy_s3_printf!(b"%d_%d_%d\n\0", i, iq[0] as i32, iq[1] as i32);
        }

        if i != 0
            && abs_fn((prev0 as i32) - (iq[0] as i32)) < 2
            && abs_fn((prev1 as i32) - (iq[1] as i32)) < 2
        {
            avg0 = (((iq[0] as i32) + (prev0 as i32) + 1) >> 1) as i8;
            avg1 = (((iq[1] as i32) + (prev1 as i32) + 1) >> 1) as i8;
            early = true;
            break;
        }

        prev0 = iq[0];
        prev1 = iq[1];
        sum0 = sum0.wrapping_add(iq[0] as i16);
        sum1 = sum1.wrapping_add(iq[1] as i16);
    }

    if !early {
        avg0 = ((sum0.wrapping_add(2)) >> 2) as i8;
        avg1 = ((sum1.wrapping_add(2)) >> 2) as i8;
    }

    if avg0 < -31 {
        avg0 = -31;
    } else if avg0 > 31 {
        avg0 = 31;
    }
    if avg1 < -31 {
        avg1 = -31;
    } else if avg1 > 31 {
        avg1 = 31;
    }

    ((((avg0 as u8 as u32) & 0x3f) << 6) | ((avg1 as u8 as u32) & 0x3f)) as u16
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pbus_rx_dco_cal(a: u16, b: *mut c_void, c: u16, d: u8, e: u8) {
    let mut dco = b as *mut i16;
    let f = rom();
    let r = (f.pbus_rd.unwrap())(1, 2);

    let mut cgain_popcnt = 0u8;
    let mut m = (r & 0x30) as u8;
    while m != 0 {
        cgain_popcnt += m & 1;
        m >>= 1;
    }
    let mut fgain_popcnt = 0u8;
    let mut m = (r & 0x0f) as u8;
    while m != 0 {
        fgain_popcnt += m & 1;
        m >>= 1;
    }
    let popcnt = cgain_popcnt + fgain_popcnt;

    let mut coarse_idx = ((r >> 6) & 0xff) as u8;
    if coarse_idx >= 6 {
        coarse_idx = 5;
    }
    (f.pbus_force_test.unwrap())(2, 2, 0x100);
    (f.pbus_force_test.unwrap())(3, 2, 0x100);

    let mut thresh = if popcnt < 3 { 5i32 } else { 15i32 };
    let sh2 = (if fgain_popcnt == 0 {
        4u8
    } else {
        fgain_popcnt + 5
    }) + 2;
    let thresh2 = if popcnt >= 4 { 5i32 } else { 2i32 };
    let sh1 = popcnt + 6;
    let abs_fn = f.abs_temp.unwrap();

    for stage in 0..2u8 {
        let mut dc_i: i16;
        let mut dc_q: i16;
        let max_iter: u8;

        if stage == 0 {
            dc_i = (*dco.add(0)).wrapping_mul(2);
            dc_q = (*dco.add(1)).wrapping_mul(2);
            max_iter = 12;
        } else {
            dc_i = 0x200;
            dc_q = 0x200;
            max_iter = 4;
            thresh = thresh2;
        }

        let mut prev_i = 0i32;
        let mut prev_q = 0i32;
        let mut iter = 0u8;

        while iter < max_iter {
            *dco.add(0) = dc_i.wrapping_add(1) >> 1;
            *dco.add(1) = dc_q.wrapping_add(1) >> 1;
            (f.pbus_force_test.unwrap())(2, stage + 1, *dco.add(0) as u16);
            (f.pbus_force_test.unwrap())(3, stage + 1, *dco.add(1) as u16);
            delay_us(c as u32);

            let mut est = [0i32; 3];
            (f.dc_iq_est.unwrap())(1, a, est.as_mut_ptr());

            if e != 0 {
                __phy_s3_printf!(b" (%d,%d) \0", *dco.add(0) as i32, *dco.add(1) as i32);
                __phy_s3_printf!(b"%d,%d \0", est[0], est[1]);
            }

            if abs_fn(est[0]) <= thresh && abs_fn(est[1]) <= thresh {
                break;
            }

            if iter == 0 {
                prev_i = est[0];
                prev_q = est[1];
            }

            if stage == 0 {
                let mut s = sh1;
                if abs_fn(est[0]) > thresh {
                    if abs_fn(est[0].wrapping_sub(prev_i)) > abs_fn((est[0].wrapping_mul(3)) / 2) {
                        s = popcnt + 7;
                    }
                    dc_i = dc_i.wrapping_sub(
                        (((DCO_GAIN_COARSE[coarse_idx as usize] as i32)
                            .wrapping_mul(est[0])
                            .wrapping_mul(6))
                            >> (s + 2)) as i16,
                    );
                }
                if abs_fn(est[1]) > thresh {
                    if abs_fn(est[1].wrapping_sub(prev_q)) > abs_fn((est[1].wrapping_mul(3)) / 2) {
                        s = s + 1;
                    }
                    dc_q = dc_q.wrapping_sub(
                        (((DCO_GAIN_COARSE[coarse_idx as usize] as i32)
                            .wrapping_mul(est[1])
                            .wrapping_mul(6))
                            >> (s + 2)) as i16,
                    );
                }
            } else {
                if abs_fn(est[0]) > thresh {
                    dc_i = dc_i.wrapping_sub(((280i32.wrapping_mul(est[0])) >> sh2) as i16);
                }
                if abs_fn(est[1]) > thresh {
                    dc_q = dc_q.wrapping_sub(((280i32.wrapping_mul(est[1])) >> sh2) as i16);
                }
            }

            if dc_i > 0x3fe {
                dc_i = 0x3fe;
            } else if dc_i < 0 {
                dc_i = 0;
            }
            if dc_q > 0x3fe {
                dc_q = 0x3fe;
            } else if dc_q < 0 {
                dc_q = 0;
            }

            prev_i = est[0];
            prev_q = est[1];
            iter += 1;
        }

        if d != 0 {
            __phy_s3_printf!(
                b"stage %d: CGAIN=%d FGAIN=%d, (%d,%d) %d; \0",
                (stage + 1) as i32,
                popcnt as i32,
                coarse_idx as i32,
                *dco.add(0) as i32,
                *dco.add(1) as i32,
                iter as i32,
            );
        }
        if e != 0 {
            __phy_s3_printf!(b"\n\0");
        }

        dco = dco.add(2);
    }

    if d != 0 {
        __phy_s3_printf!(b"\n\0");
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rxdc_est_min(a: u16, _b: u8, c: *mut u32) {
    let out = c as *mut i32;
    let mut best_max = 100i32;
    let dc_est = rom().dc_iq_est.unwrap();
    let p = param_fields();

    for i in 0..8u8 {
        let mut est = [0i32; 3];
        dc_est(1, a, est.as_mut_ptr());

        if est[2] < best_max && (p.rx_cal_2e0 == 0 || p.rx_cal_2da != 1) {
            *out.add(0) = est[0];
            *out.add(1) = est[1];
            *out.add(2) = est[2];
            best_max = est[2];
        }

        if (best_max <= 47 && i >= 2) || best_max <= 35 {
            return;
        }
    }

    *out.add(2) = 56;
    *out.add(0) = 0;
    *out.add(1) = 0;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pbus_rx_dco_cal_1step(
    a: u8,
    mode: u8,
    cycles: u16,
    rx_dc: *mut i16,
    est: *mut i32,
    flag_out: *mut u8,
) {
    let mode_flag = if mode == 1 { 1u8 } else { 0u8 };
    let max_iter = if mode == 1 { 8i8 } else { 16i8 };

    let f = rom();
    let r1 = (f.pbus_rd.unwrap())(1, 2);
    let r0 = (f.pbus_rd.unwrap())(0, 1);

    let mut popcnt = 0u8;
    for bit in 0..6 {
        popcnt += ((r1 >> bit) & 1) as u8;
    }

    let thresh = if mode == 1 {
        if popcnt < 3 { popcnt } else { popcnt - 1 }
    } else if a != 0 {
        10
    } else {
        1
    };

    *flag_out = 0;
    let abs_fn = f.abs_temp.unwrap();

    for _ in 0..max_iter {
        (f.pbus_force_test.unwrap())(2, mode_flag + 1, *rx_dc.add(0) as u16);
        (f.pbus_force_test.unwrap())(3, mode_flag + 1, *rx_dc.add(1) as u16);

        let sh: u8;
        let mut est1 = [0i32; 3];
        let mut est2 = [0i32; 3];
        let max_val: i32;

        if mode == 1 {
            delay_us(10);
            rxdc_est_min(cycles, 1, est as *mut u32);
            max_val = *est.add(2);
            sh = if popcnt < 2 { 0 } else { popcnt - 1 };
        } else {
            (f.pbus_force_test.unwrap())(1, 2, 0);
            delay_us(10);
            rxdc_est_min(cycles, 1, est1.as_mut_ptr() as *mut u32);

            (f.pbus_force_test.unwrap())(1, 2, 32);
            delay_us(10);
            rxdc_est_min(cycles, 1, est2.as_mut_ptr() as *mut u32);

            *est.add(0) = est2[0].wrapping_sub(est1[0]);
            *est.add(1) = est2[1].wrapping_sub(est1[1]);
            max_val = if est1[2] > est2[2] { est1[2] } else { est2[2] };

            if a != 0 {
                sh = 3;
            } else {
                let av = abs_fn(*est.add(0));
                sh = if av < 5 { 1 } else { a };
            }
        }

        let thresh_i = thresh as i8 as i32;
        let mut di = if abs_fn(*est.add(0)) >= thresh_i {
            (*est.add(0) >> sh) as i16
        } else {
            0
        };
        let mut dq = if abs_fn(*est.add(1)) >= thresh_i {
            (*est.add(1) >> sh) as i16
        } else {
            0
        };

        if di == 0 {
            let av = abs_fn(est1[0]);
            di = if av <= 49 {
                if *est.add(0) >= 1 {
                    1
                } else if *est.add(0) != 0 {
                    -1
                } else {
                    0
                }
            } else {
                (est1[0] >> sh) as i16
            };
        }
        if dq == 0 {
            let av = abs_fn(est1[1]);
            dq = if av <= 49 {
                if *est.add(1) >= 1 {
                    1
                } else if *est.add(1) != 0 {
                    -1
                } else {
                    0
                }
            } else {
                (est1[1] >> sh) as i16
            };
        }

        if max_val > 44 && mode != 1 {
            di = 0;
            dq = 0;
        }
        if r0 > 0x1b4 && mode != 1 {
            di = (f.get_data_sat.unwrap())(di as i32, 5, -5) as i16;
            dq = (f.get_data_sat.unwrap())(dq as i32, 5, -5) as i16;
        }

        if abs_fn(*est.add(0)) <= 4 && abs_fn(*est.add(1)) <= 4 && max_val <= 45 {
            *flag_out = 1;
            break;
        }

        let mut next_i = *rx_dc.add(0);
        let mut next_q = *rx_dc.add(1);
        if abs_fn(*est.add(0)) > 4 {
            next_i = next_i.wrapping_sub(di);
        }
        if abs_fn(*est.add(1)) > 4 {
            next_q = next_q.wrapping_sub(dq);
        }

        if next_i > 0x1ff {
            next_i = 0x1ff;
        } else if next_i < 0 {
            next_i = 0;
        }
        if next_q > 0x1ff {
            next_q = 0x1ff;
        } else if next_q < 0 {
            next_q = 0;
        }
        *rx_dc.add(0) = next_i;
        *rx_dc.add(1) = next_q;
    }

    if *rx_dc.add(0) < 0 {
        *rx_dc.add(0) = 0;
    } else if *rx_dc.add(0) > 0x1ff {
        *rx_dc.add(0) = 0x1ff;
    }
    if *rx_dc.add(1) < 0 {
        *rx_dc.add(1) = 0;
    } else if *rx_dc.add(1) > 0x1ff {
        *rx_dc.add(1) = 0x1ff;
    }

    (f.pbus_force_test.unwrap())(2, mode_flag + 1, *rx_dc.add(0) as u16);
    (f.pbus_force_test.unwrap())(3, mode_flag + 1, *rx_dc.add(1) as u16);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_rx_gain_cal_iq(a: u8, b: i16, c: *mut u16, d: u8) {
    let iq_mask = S_RX_CAL_IQ_MASK;
    let iq_gain = S_RX_CAL_IQ_GAIN;
    let f = rom();

    let mut saved_103 = 0u8;
    if a != 0 {
        saved_103 = (f.i2c_readReg_Mask.unwrap())(103, 0, 3, 2, 2);
        (f.i2c_writeReg_Mask.unwrap())(103, 0, 3, 2, 2, 0);
    }

    (f.loopback_mode_en.unwrap())(1);
    (f.set_rxclk_en.unwrap())(1);
    (f.set_txclk_en.unwrap())(1);

    set_bits32(0x6000_607c, 0x0800_0000);
    clear_bits32(0x6000_607c, 0x1000_0000);
    clear_bits32(0x6000_607c, 0x0000_1000);

    let tx_iq = param_fields().rx_cal_iq[0];
    let mut tx_i = ((tx_iq >> 6) & 0x1f) as i8;
    if tx_i > 15 {
        tx_i = tx_i.wrapping_sub(32);
    }
    let mut tx_q = (tx_iq & 0x3f) as i8;
    if tx_q > 31 {
        tx_q = tx_q.wrapping_sub(64);
    }
    txiq_set_reg(tx_i, 1);
    txiq_set_reg(tx_q, 0);

    let mut dco = [0x100u16; 4];
    for step in 0..2usize {
        let rx_gain = iq_gain[step].wrapping_add(128);
        let mut mask_idx = (step + 2) as i8;
        let mut lna = 0u8;
        let mut atten = 24u8;

        let mut tries = 4;
        while tries > 0 {
            lna = iq_mask[mask_idx as usize];
            (f.set_loopback_gain.unwrap())(lna, 0x104, rx_gain);

            pbus_rx_dco_cal(4000, dco.as_mut_ptr() as *mut c_void, 10, 0, 0);
            (f.pbus_force_test.unwrap())(1, 1, 0x1f1);
            (f.pbus_force_test.unwrap())(1, 1, 0x1f9);

            start_tx_tone_step(1, b, atten, 0, 0, 0);
            (f.iq_est_enable.unwrap())(1, 0x3ff);

            let total_pwr = (read32(0x6000_6164) as i32) >> 7;
            if d != 0 {
                let rftx = (f.pbus_rd.unwrap())(5, 1);
                let rfrx = (f.pbus_rd.unwrap())(1, 2);
                let dc_i = (read32(0x6000_615c) as i32) >> 16;
                let dc_q = (read32(0x6000_6160) as i32) >> 16;
                __phy_s3_printf!(
                    b"total_pwr=%ld, min=%ld, max=%ld, rftx=0x%x, bb=0x%x, att=%d, dc_i=%d, dc_q=%d\n\0",
                    total_pwr as isize,
                    0x4000isize,
                    0x20000isize,
                    rftx as i32,
                    rfrx as i32,
                    atten as i32,
                    dc_i,
                    dc_q,
                );
            }

            (f.iq_est_disable.unwrap())();
            stop_tx_tone(1);

            if total_pwr > 0x20000 {
                if mask_idx < 6 {
                    mask_idx += 1;
                } else {
                    atten = atten.wrapping_add(20);
                }
            } else if total_pwr <= 0x3fff {
                if mask_idx > 0 {
                    mask_idx -= 1;
                } else {
                    atten = if atten >= 20 { atten - 20 } else { 0 };
                }
            } else {
                break;
            }
            if atten > 120 {
                atten = 120;
            }
            tries -= 1;
        }

        if d != 0 {
            __phy_s3_printf!(
                b"rxiq: rftx=0x%x, rfrx=x%x, att=%d, bb=0x%x, %d, %d\n\0",
                lna as i32,
                0x104i32,
                atten as i32,
                rx_gain as i32,
                step as i32,
                2i32,
            );
        }

        *c.add(step) = get_rfcal_rxiq_data(b, atten, d);
    }

    if a != 0 {
        (f.i2c_writeReg_Mask.unwrap())(103, 0, 3, 2, 2, saved_103);
    }

    (f.loopback_mode_en.unwrap())(0);
    set_bits32(0x6000_607c, 0x1000_0000);
    set_bits32(0x6000_607c, 0x0000_1000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rx_chan_dc_sort(a: *mut c_void, b: *mut c_void) {
    let dc_tbl = a as *mut u32;
    let flags = b as *const u8;
    let abs_fn = rom().abs_temp.unwrap();

    let mut ones = 0u8;
    for i in 0..14usize {
        if *flags.add(i) == 1 {
            ones += 1;
        }
    }
    let target = if ones != 0 { 1u8 } else { 2u8 };

    for i in 0..14u8 {
        if *flags.add(i as usize) == 1 {
            continue;
        }
        let mut best_j = i;
        let mut best_d = 20u8;
        for j in 0..14u8 {
            if *flags.add(j as usize) != target {
                continue;
            }
            let dist = abs_fn((i as i32) - (j as i32)) as u8;
            if dist < best_d {
                best_j = j;
                best_d = dist;
            }
        }
        let src = *dc_tbl.add(best_j as usize);
        *dc_tbl.add(i as usize) = ((src >> 16) << 16) | (src & 0x1ff);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn set_rx_gain_cal_dc(
    a: u8,
    b: u8,
    c: u8,
    c_tbl: *const u8,
    stage0_mem: *mut u32,
    stage1_mem: *mut u32,
    stage2_mem: *mut u32,
    f_len: u8,
    i_val: u8,
) {
    let d_tbl = S_RX_CAL_DC_D;
    let mut rx_dc = [0x100u16; 2];
    let mut est = [0i32; 3];
    let mut flags = [0u8; 14];
    let f = rom();

    (f.set_rxclk_en.unwrap())(1);
    (f.set_txclk_en.unwrap())(1);
    chip_v7_set_chan_ana(14);

    let mut saved_103 = 0u8;
    if a != 0 {
        saved_103 = (f.i2c_readReg_Mask.unwrap())(103, 0, 3, 2, 2);
        (f.i2c_writeReg_Mask.unwrap())(103, 0, 3, 2, 2, 0);
    }

    let base_k = if a == 0 { 9u8 } else { 0u8 };
    let end_k = if f_len > 0 { f_len - 1 } else { 0 };

    for stage in b..c {
        let outer_n: u8;
        let inner_n: u8;

        if stage == 0 {
            inner_n = f_len;
            rx_dc[0] = 0x100;
            rx_dc[1] = 0x100;
            outer_n = 1;
        } else if stage == 1 {
            inner_n = if i_val <= 5 { i_val } else { 5 };
            rx_dc[0] = 0x100;
            rx_dc[1] = 0x100;
            outer_n = 1;
        } else {
            inner_n = 1;
            outer_n = if stage == 2 { 7 } else { 1 };
        }

        let mut idx0 = base_k;
        let mut idx1 = 0u8;
        let mut idx2 = 0u8;

        for o in 0..outer_n {
            if stage == 2 {
                chip_v7_set_chan_ana((o + 1) * 2);
                if a != 0 {
                    (f.i2c_writeReg_Mask.unwrap())(103, 0, 3, 2, 2, 2);
                }
            }

            for inn in 0..inner_n {
                let rx_gain = if stage == 0 {
                    ((*c_tbl.add(inn as usize) as u32) << 8) as u16
                } else if stage == 1 {
                    (((d_tbl[inn as usize] as u32) << 3) | ((*c_tbl.add(2) as u32) << 8)) as u16
                } else {
                    ((*c_tbl.add(end_k as usize) as u32) << 8) as u16
                };

                (f.pbus_set_rxgain.unwrap())(rx_gain);

                if stage == 1 {
                    let w = *stage0_mem.add(11);
                    (f.pbus_force_test.unwrap())(2, 1, (w >> 16) as u16);
                    (f.pbus_force_test.unwrap())(3, 1, (w & 0xffff) as u16);
                } else if stage == 2 {
                    let w1 = *stage1_mem.add(1);
                    (f.pbus_force_test.unwrap())(2, 2, (w1 >> 16) as u16);
                    (f.pbus_force_test.unwrap())(3, 2, (w1 & 0xffff) as u16);
                    let w0 = *stage0_mem.add(11);
                    rx_dc[0] = (w0 >> 16) as u16;
                    rx_dc[1] = (w0 & 0xffff) as u16;
                } else {
                    (f.pbus_force_test.unwrap())(2, 2, 0x100);
                    (f.pbus_force_test.unwrap())(3, 2, 0x100);
                }

                pbus_rx_dco_cal_1step(
                    a,
                    stage,
                    0x800,
                    rx_dc.as_mut_ptr() as *mut i16,
                    est.as_mut_ptr(),
                    &mut flags[(idx2 as usize) * 2],
                );

                let packed = ((rx_dc[0] as u32) << 16) | (rx_dc[1] as u32);
                if stage == 1 {
                    *stage1_mem.add(idx1 as usize) = packed;
                    idx1 += 1;
                } else if stage == 0 {
                    *stage0_mem.add(idx0 as usize) = packed;
                    idx0 += 1;
                } else {
                    *stage2_mem.add((idx2 as usize) * 2) = packed;
                    *stage2_mem.add((idx2 as usize) * 2 + 1) = packed;
                    flags[(idx2 as usize) * 2 + 1] = flags[(idx2 as usize) * 2];
                    idx2 += 1;
                }
            }
        }
    }

    if a == 0 {
        rx_chan_dc_sort(stage2_mem as *mut c_void, flags.as_mut_ptr() as *mut c_void);
    } else {
        (f.i2c_writeReg_Mask.unwrap())(103, 0, 3, 2, 2, saved_103);
    }

    (f.set_rxclk_en.unwrap())(0);
    (f.set_txclk_en.unwrap())(0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn spur_coef_cfg_new(
    chan: u8,
    bw: i8,
    a: u8,
    b: u8,
    c: u16,
    d: u16,
    e: u8,
) -> i32 {
    let f = rom();
    let p = param_fields();
    let bw_mhz = if bw >= 2 { 20u8 } else { 10u8 };
    let freq = (f.chan_to_freq.unwrap())(chan as i8);

    let coef_a = match b {
        0 => 40u8,
        1 => 26u8,
        2 => 24u8,
        _ => 40u8,
    };

    if a != 0 || (p.enable_usb != 0 && p.rx_cal_2d7 > 10) {
        let arg2 = if p.enable_usb != 0 { 48u16 } else { coef_a as u16 };
        let spur = (f.spur_cal.unwrap())(freq, bw_mhz, arg2, 1);
        let tone_coef = ((spur << 10) / 25) as i16;
        (f.spur_reg_write_one_tone.unwrap())(0, tone_coef as u16);
    } else {
        clear_bits32(0x6001_d014, 0x0000_2000);
    }

    if c != 0 {
        let spur = (f.spur_cal.unwrap())(freq, bw_mhz, d, e);
        let bit_en = if (1..=14).contains(&chan) {
            (((c >> 14) as u32) & ((c as u32) >> (chan - 1)) & 1) as u8
        } else {
            0
        };
        let tone_coef = if spur != 0 && bit_en != 0 {
            ((spur << 10) / 25) as i16
        } else {
            0
        };
        (f.spur_reg_write_one_tone.unwrap())(1, tone_coef as u16);
    } else {
        clear_bits32(0x6001_d018, 0x0000_2000);
    }

    if freq != 0 {
        let shift = (read32(0x6001_cc48) >> 24) & 0x1f;
        let val = (80u32.wrapping_shl(shift)) / (freq as u32);
        rmw32(0x6001_cc48, 0x00ff_ffff, val & 0x00ff_ffff);
    }
    0
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfrx_sat_rst(a: u8) {
    write32(0x6001_c068, 0x404);
    if a != 0 {
        set_bits32(0x6001_c05c, 0xd108_0000);
        rmw32(0x6001_c05c, 0x0007_ffff, 0x0000_0800);
    } else {
        clear_bits32(0x6001_c05c, !0x2ef7_ffff);
        rmw32(0x6001_c05c, 0x0007_ffff, 0x0000_0400);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_rfrx_sat() -> u8 {
    let mut cnt = 0u8;
    for _ in 0..100 {
        let v = (read32(0x6001_c08c) >> 12) & 0x7f;
        if v == 49 {
            cnt += 1;
        }
    }
    cnt
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfrx_sat_check(print_en: u8) {
    let mut gains = S_RFRX_SAT_GAINS;
    let f = rom();
    let rm = f.i2c_readReg_Mask.unwrap();
    let wm = f.i2c_writeReg_Mask.unwrap();

    chip_v7_set_chan(14, 0);

    let r0 = rm(107, 0, 7, 3, 0);
    let r1 = rm(107, 0, 7, 7, 4);
    let r2 = rm(107, 0, 8, 3, 0);
    let r3 = rm(107, 0, 3, 3, 0);
    let r4 = rm(107, 0, 5, 3, 0);

    wm(107, 0, 7, 3, 0, 0);
    wm(107, 0, 7, 7, 4, 0);
    wm(107, 0, 8, 3, 0, 0);
    wm(107, 0, 3, 3, 0, 0);
    wm(107, 0, 5, 3, 0, 0);

    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.loopback_mode_en.unwrap())(1);
    rfrx_sat_rst(0);
    (f.set_loopback_gain.unwrap())(0, 0x1d0, 0);
    (f.pbus_force_test.unwrap())(1, 1, 0);
    (f.pbus_force_test.unwrap())(1, 1, 0x1f9);

    let mut dco_buf = [0u16; 4];
    pbus_rx_dco_cal(4000, dco_buf.as_mut_ptr() as *mut c_void, 10, 0, 0);
    wm(100, 1, 8, 2, 0, 0);

    let mut atten = 0u16;
    let mut iter = 0i32;
    let mut est = [0i32; 3];

    loop {
        start_tx_tone_step(1, 64, atten as u8, 0, 0, 0);
        (f.dc_iq_est.unwrap())(1, 0x400, est.as_mut_ptr());

        if print_en != 0 {
            __phy_s3_printf!(
                b"%d, atten=%d, %d, %d %d\n\0",
                iter,
                atten as i32,
                est[0],
                est[1],
                est[2],
            );
        }

        if (est[2].wrapping_sub(33) as u32) < 3 {
            break;
        }
        let mut new_att = (atten as i32) + (est[2].wrapping_sub(34)).wrapping_mul(4);
        if new_att < 120 {
            new_att = 120;
        }
        atten = new_att as u16;
        iter += 1;
        if iter == 20 {
            break;
        }
    }

    let high_atten = atten.wrapping_add(8);
    let mut dac_idx = 20u8;

    loop {
        wm(100, 1, 8, 7, 3, dac_idx);
        delay_us(10);

        let mut att_cur = high_atten as i16;
        let mut a_clamped = 0u8;
        for k in 0..4usize {
            a_clamped = if att_cur > 127 {
                127
            } else if att_cur < 0 {
                0
            } else {
                att_cur as u8
            };
            start_tx_tone_step(1, 64, a_clamped, 0, 0, 0);
            delay_us(1);
            let _ = get_rfrx_sat();
            gains[k] = get_rfrx_sat();
            if gains[0] != 0 {
                break;
            }
            att_cur = att_cur.wrapping_sub(8);
        }
        start_tx_tone_step(0, 64, a_clamped, 0, 0, 0);

        let mut sat_sum = 0u8;
        for &g in &gains {
            if g != 0 {
                sat_sum += 1;
            }
        }

        if print_en != 0 {
            __phy_s3_printf!(
                b"dac=%d, atten=%d, sat=%d, %d, %d %d, num=%d\n\0",
                dac_idx as i32,
                a_clamped as i32,
                gains[0] as i32,
                gains[1] as i32,
                gains[2] as i32,
                gains[3] as i32,
                sat_sum as i32,
            );
        }

        if sat_sum < 3 {
            break;
        }
        dac_idx -= 1;
        if dac_idx == 0 {
            break;
        }
    }

    wm(100, 1, 8, 7, 3, dac_idx);
    rfrx_sat_rst(1);
    (f.loopback_mode_en.unwrap())(0);
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();

    wm(107, 0, 7, 3, 0, r0);
    wm(107, 0, 7, 7, 4, r1);
    wm(107, 0, 8, 3, 0, r2);
    wm(107, 0, 3, 3, 0, r3);
    wm(107, 0, 5, 3, 0, r4);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rom_noise_check_loop(a: u8, b: u8) {
    clear_bits32(0x6001_d044, 0x0000_0001);
    set_bits32(0x6001_d050, 0x0000_0001);
    set_bits32(0x6001_c018, 0x0800_0000);
    clear_bits32(0x6001_c018, 0x0800_0000);

    let raw = read32(0x6001_c050) & 0x3ff;
    let nf = ((raw as i32) - 1024) as i16;
    let p = param_fields_mut();
    let prev = p.rx_cal_1f8 as i16;
    p.rx_cal_val_ac = nf as u16;

    if a == 255 {
        __phy_s3_printf!(
            b"noise value: %d, %d, %d\n\0",
            nf as i32,
            prev as i32,
            p.noisefloor_164 as i32,
        );
    }

    if (raw as u16).wrapping_sub(621) <= 62 {
        let lim = if nf >= -351 {
            -352i32
        } else if nf > -392 {
            nf as i32
        } else {
            -392i32
        };
        let prev_i = prev as i32;
        if prev_i < lim {
            let mut avg = lim + (prev_i * 3);
            if avg >= 2 {
                avg -= 2;
            } else {
                avg += 1;
            }
            p.rx_cal_1f8 = (avg >> 2) as i16 as u16;
        } else if prev_i <= lim {
            // keep
        } else if lim >= prev_i - 16 {
            let mut avg = (lim * 3) + prev_i;
            if avg >= 2 {
                avg -= 2;
            } else {
                avg += 1;
            }
            p.rx_cal_1f8 = (avg >> 2) as i16 as u16;
        } else {
            p.rx_cal_1f8 = prev.wrapping_sub(12) as u16;
        }
    }

    let old_nf = p.noisefloor_164;
    let mut changed = 0u8;
    if p.rx_cal_flag_ab != 0 {
        let cur = p.rx_cal_1f8 as i16;
        if cur < -383 {
            p.noisefloor_164 = cur;
        } else {
            let d = (cur as i32) - 384;
            p.noisefloor_164 = ((d + if d < 0 { 1 } else { 0 }) >> 1) as i16;
        }
        changed = 1;
    } else {
        let cur = p.rx_cal_1f8 as i16;
        if cur > old_nf.wrapping_add(4) || cur < old_nf.wrapping_sub(4) {
            p.noisefloor_164 = cur;
            changed = 1;
        }
    }

    if b != 0 && changed != 0 {
        let ret = (rom().set_noise_floor.unwrap())(p.noisefloor_164);
        if ret == 255 {
            __phy_s3_printf!(
                b"rx noise set : old=%d, new=%d\n\0",
                old_nf as i32,
                p.noisefloor_164 as i32,
            );
        }
    }

    set_bits32(0x6001_d044, 0x0000_0001);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_2448m_spur_pwr(a: u8) {
    let t0 = read32(0x6003_5000);
    let f = rom();

    chip_v7_set_chan(7, 0);
    phy_set_freq(2443, 0);
    (f.rx_gain_force.unwrap())(1, 54);

    start_tx_tone_step(1, 128, 0, 0, 0, 0);

    let mut k = 0u8;
    let mut best_sig = 0i32;
    let mut best = 0i32;

    while k < 10 {
        (f.iq_est_enable.unwrap())(1, 0xfff);

        let r0 = read32(0x6000_6148) as i32;
        let r1 = read32(0x6000_614c) as i32;
        let r2 = read32(0x6000_6150) as i32;
        let r3 = read32(0x6000_6154) as i32;

        let ip = (r0 as i64) + (r3 as i64);
        let qm = (r1 as i64) - (r2 as i64);
        let pwr = ip * ip + qm * qm;

        let l2d = f.linear_to_db.unwrap();
        let db1 = l2d((pwr >> 38) as i32, 0);
        let db2 = l2d((read32(0x6000_6164) as i32) >> 9, 0);
        let val = db2.wrapping_add(8) >> 4;

        (f.iq_est_disable.unwrap())();

        if k == 0 || (val as u32) < (best as u32) {
            best_sig = db1.wrapping_add(8) >> 4;
            best = val;
        }
        if (best as u32) <= 24 {
            break;
        }
        k += 1;
    }

    start_tx_tone_step(0, 128, 0, 0, 0, 0);
    (f.rx_gain_force.unwrap())(0, 54);

    let raw = param_raw_mut();
    raw[0x2d7] = best_sig as u8;
    raw[0x2d8] = best as u8;

    if a != 0 {
        __phy_s3_printf!(
            b"i=%d,%d,%d,%d\n\0",
            k as i32,
            read32(0x6003_5000).wrapping_sub(t0) as i32,
            best_sig,
            best,
        );
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_check_rx_sat() {
    let dco = S_RX_SAT_DCO;
    let f = rom();

    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_set_dco.unwrap())(dco.as_ptr());
    phy_force_rx_gain_trig();
    delay_us(5);

    let mut sat_cnt = 0u16;
    for _ in 0..100 {
        if ((read32(0x6001_c08c) >> 12) & 0x7f) <= 69 {
            sat_cnt += 1;
        }
    }

    if sat_cnt != 0 {
        param_fields_mut().rx_cal_2da = 1;
    }

    (f.pbus_workmode.unwrap())();
}

// ==========================================================================
// 7. TX DC / IQ / Cap / Power Control Calibration (from phy_tx_cal.o)
// ==========================================================================

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_TX_CAL_CHANS: [u8; 3] = [1, 6, 11];

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txdc_cal_v70(mut out: *mut i16) {
    let f = rom();
    let ft = f.pbus_force_test.unwrap();
    ft(2, 2, 0x100);
    ft(3, 2, 0x100);

    for stage in 1..3u8 {
        let mut cur_i = 0x100i16;
        let mut cur_q = 0x100i16;
        let mut acc_i = 0i16;
        let mut acc_q = 0i16;
        let mut step = 124i16;

        for iter in 0..12u8 {
            ft(3, stage, cur_q as u16);
            ft(2, stage, cur_i as u16);
            delay_us(2);

            rmw32(0x6000_e04c, 0x00ff_ffff, 0x0011_3cf1);
            rmw32(0x6000_e04c, 0x00ff_ffff, 0x0011_3cf3);
            while (read32(0x6000_e04c) & 0x0100_0000) == 0 {}

            let res = read32(0x6000_e04c);
            if (res as i32) < 0 {
                cur_i = cur_i.wrapping_sub(step);
                if cur_i < 0 {
                    cur_i = 0;
                }
            } else {
                cur_i = cur_i.wrapping_add(step);
                if cur_i > 0x1ff {
                    cur_i = 0x1ff;
                }
            }

            if (res & 0x4000_0000) != 0 {
                cur_q = cur_q.wrapping_sub(step);
                if cur_q < 0 {
                    cur_q = 0;
                }
            } else {
                cur_q = cur_q.wrapping_add(step);
                if cur_q > 0x1ff {
                    cur_q = 0x1ff;
                }
            }

            step = if step == 2 { 1 } else { (step >> 1) + 1 };

            if iter >= 8 {
                acc_i = acc_i.wrapping_add(cur_i);
                acc_q = acc_q.wrapping_add(cur_q);
            }
        }

        cur_i = acc_i.wrapping_add(2) >> 2;
        cur_q = acc_q.wrapping_add(2) >> 2;
        ft(3, stage, cur_q as u16);
        ft(2, stage, cur_i as u16);
        *out.add(0) = cur_i;
        *out.add(1) = cur_q;
        out = out.add(2);
    }

    rmw32(0x6000_e04c, 0x00ff_ffff, 0x0011_3cf0);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_txdc_cal() {
    if (param_fields().phy_status_bits & 0x1000) != 0 {
        return;
    }

    let f = rom();
    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_tx_on.unwrap())(15, 32);

    let r1 = (f.pbus_rd.unwrap())(1, 1);
    (f.pbus_force_test.unwrap())(1, 1, r1 | 2);
    (f.pbus_force_test.unwrap())(4, 2, 24);
    let bb = (f.bt_index_to_bb.unwrap())(0);
    (f.pbus_force_test.unwrap())(1, 2, bb as u16);

    txdc_cal_v70(param_raw_mut().as_mut_ptr().add(0x182) as *mut i16);

    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();

    let raw = param_raw_mut();
    for i in 0..8usize {
        raw[0x18a + i * 2] = 0x00;
        raw[0x18a + i * 2 + 1] = 0x01;
    }

    param_fields_mut().phy_status_bits |= 0x1000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txdc_cal_init(pbus_dco: *mut u16, a: u16, b: u16, c: u8) {
    let f = rom();
    (f.pbus_debugmode.unwrap())();
    (f.pbus_xpd_tx_on.unwrap())(a, b);

    if c != 0 {
        let r1 = (f.pbus_rd.unwrap())(1, 1);
        (f.pbus_force_test.unwrap())(1, 1, r1 | 2);
    }

    for i in 0..5u8 {
        let g = (f.index_to_txbbgain.unwrap())(i);
        (f.pbus_force_test.unwrap())(1, 2, g);
        txdc_cal_v70(pbus_dco.add((i as usize) * 4) as *mut i16);
    }

    (f.pbus_xpd_rx_on.unwrap())(0);
    (f.pbus_workmode.unwrap())();
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txiq_get_mis_pwr(
    a: u8,
    b: u8,
    freq: i16,
    p0: *mut i16,
    p1: *mut i16,
) {
    let neg_b = ((b as i8).wrapping_neg() as u8) as u32;
    let v = ((a as u32) << 26)
        | 0x002c_0000
        | (neg_b << 10)
        | (((freq >> 2) as i32 as u32) & 0x3ff);
    rmw32(0x6000_6040, 0x0fff_ffff, v & 0x0fff_ffff);
    rmw32(0x6000_6050, 0x0000_0003, (freq as i32 as u32) & 3);

    delay_us(2);
    *p0 = txtone_linear_pwr() as i16;

    let v2 = (((a as u32) << 3) | ((a ^ 1) as u32)) & 0x0f;
    rmw32(0x6000_6040, 0x0f00_0000, v2 << 24);

    delay_us(2);
    *p1 = txtone_linear_pwr() as i16;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txiq_cover(gain: u8, freq: i16, iq_out: *mut i8) {
    let mut att = gain.wrapping_sub(12) as i8;
    if att < 0 {
        att = 0;
    }

    let mut cur_g = 0i8;
    let mut cur_p = 0i8;
    let mut sum_g = 0i8;
    let mut sum_p = 0i8;
    let abs_fn = rom().abs_temp.unwrap();

    for iter in 0..7u8 {
        cur_g = txiq_set_reg(cur_g, 1);
        cur_p = txiq_set_reg(cur_p, 0);

        let mut p0 = 0i16;
        let mut p1 = 0i16;
        txiq_get_mis_pwr(1, att as u8, freq, &mut p0, &mut p1);

        let mut denom_g = if p0 < p1 { p0 as i32 } else { p1 as i32 };
        if denom_g == 0 {
            denom_g = 1;
        }
        let mg = (((((p1 as i32) - (p0 as i32)) * 2048) / denom_g + 16) >> 5) as i8;
        *iq_out.add(0) = mg;

        txiq_get_mis_pwr(0, att as u8, freq, &mut p0, &mut p1);
        let mut denom_p = ((p1 as u16).wrapping_add(p0 as u16) as i16) as i32;
        if denom_p == 0 {
            denom_p = 1;
        }
        let mp = (((((p0 as i32) - (p1 as i32)) * 4096) / denom_p + 16) >> 5) as i8;
        *iq_out.add(1) = mp;

        if iter < 3 {
            cur_g = cur_g.wrapping_sub(mg);
            cur_p = cur_p.wrapping_sub(mp);
        } else {
            sum_g = sum_g.wrapping_add(mg);
            sum_p = sum_p.wrapping_add(mp);
            if abs_fn(mg as i32) < 2 && abs_fn(mp as i32) < 2 {
                break;
            }
            if iter == 6 {
                cur_g = cur_g.wrapping_sub((sum_g.wrapping_add(2)) >> 2);
                cur_p = cur_p.wrapping_sub((sum_p.wrapping_add(2)) >> 2);
            }
        }
    }

    txiq_set_reg(cur_g, 1);
    txiq_set_reg(cur_p, 0);
    *iq_out.add(0) = cur_g;
    *iq_out.add(1) = cur_p;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn get_power_atten(
    freq: i16,
    gain: i8,
    target_pwr: u8,
    ref_val: u16,
    print_en: u8,
) -> i16 {
    let mut cur_gain = gain as i16;
    let mut prev_gain = 0i16;
    let mut prev_pwr = 0i16;

    for iter in 0..6u8 {
        start_tx_tone_step(1, freq, cur_gain as u8, 0, 0, 0);
        delay_us(2);

        let pwr = (get_power_db(ref_val) >> 2) as i16;
        let diff = pwr.wrapping_sub(target_pwr as i16);

        if iter != 0 && prev_gain < cur_gain && prev_pwr < pwr {
            cur_gain = prev_gain.wrapping_sub(20);
        }

        if print_en != 0 {
            __phy_s3_printf!(
                b"%d, atten=%d, pwr=%d, %d, %d\n\0",
                iter as i32,
                cur_gain as i32,
                pwr as i32,
                target_pwr as i32,
                diff as i32,
            );
        }

        if (diff.wrapping_add(3) as u16) < 7 {
            return cur_gain;
        }

        let step = if diff < 1 {
            ((diff.wrapping_mul(3).wrapping_add(if diff < 0 { 3 } else { 0 })) >> 2) as i16
        } else {
            diff
        };
        let next = cur_gain.wrapping_add(step);
        if next < 0 {
            return 0;
        }
        if next > 120 {
            return 120;
        }

        prev_gain = cur_gain;
        prev_pwr = pwr;
        cur_gain = next;
    }

    cur_gain
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfcal_txiq(
    a: u16,
    b: *const u16,
    c: *mut u16,
    d: u8,
    e: i8,
    f_mode: u8,
) {
    set_bits32(0x6000_607c, 0x0000_0800);
    clear_bits32(0x6000_607c, 0x0000_1000);

    txcal_debuge_mode();
    let rf = rom();
    (rf.pbus_force_test.unwrap())(1, 2, a);

    if f_mode == 1 {
        let r1 = (rf.pbus_rd.unwrap())(1, 1);
        (rf.pbus_force_test.unwrap())(1, 1, r1 | 2);
        (rf.pbus_force_test.unwrap())(4, 2, 24);
    } else if f_mode == 2 {
        (rf.loopback_mode_en.unwrap())(1);
        txdc_cal_v70(b as *mut i16);
    } else {
        (rf.pbus_set_dco.unwrap())(b);
    }

    let saved_6040 = read32(0x6000_6040);
    let atten = get_power_atten(d as i16, e, 56, 224, 0);
    let mut iq = [0i8; 2];
    txiq_cover(atten as u8, d as i16, iq.as_mut_ptr());
    txcal_work_mode();

    if iq[0] > 15 {
        iq[0] = 15;
    } else if iq[0] < -15 {
        iq[0] = -15;
    }
    if iq[1] > 31 {
        iq[1] = 31;
    } else if iq[1] < -31 {
        iq[1] = -31;
    }

    *c = ((((iq[0] as u8 as u32) & 0x1f) << 6) | ((iq[1] as u8 as u32) & 0x3f)) as u16;
    write32(0x6000_6040, saved_6040);

    if f_mode == 2 {
        (rf.loopback_mode_en.unwrap())(0);
    }

    set_bits32(0x6000_607c, 0x0000_1000);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_txiq_cal() {
    if (param_fields().phy_status_bits & 0x800) != 0 {
        return;
    }

    let f = rom();
    let r28 = (f.i2c_readReg.unwrap())(103, 0, 28);
    let r29 = (f.i2c_readReg.unwrap())(103, 0, 29);

    (f.i2c_writeReg.unwrap())(103, 0, 28, 0);
    (f.i2c_writeReg.unwrap())(103, 0, 29, 0);

    let raw = param_raw_mut();
    rfcal_txiq(
        0,
        raw.as_ptr().add(0x182) as *const u16,
        raw.as_mut_ptr().add(0x180) as *mut u16,
        32,
        raw[0xd8] as i8,
        1,
    );

    param_fields_mut().phy_status_bits |= 0x800;

    (f.i2c_writeReg.unwrap())(103, 0, 28, r28);
    (f.i2c_writeReg.unwrap())(103, 0, 29, r29);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn txiq_cal_init() {
    if (param_fields().phy_status_bits & 0x4000) != 0 {
        return;
    }

    let raw = param_raw();
    let mut g0 = raw[0xd8] as i8;
    if g0 < 0 {
        g0 = 0;
    }

    let pf = param_fields_mut();
    rfcal_txiq(
        0,
        raw.as_ptr().add(0x124) as *const u16,
        pf.rx_cal_iq.as_mut_ptr(),
        128,
        g0,
        0,
    );

    let mut g1 = (raw[0xd8] as i8 as i16).wrapping_sub(20);
    if g1 < 0 {
        g1 = 0;
    }

    let dummy_dco = [0u16; 4];
    rfcal_txiq(
        0,
        dummy_dco.as_ptr(),
        core::ptr::addr_of_mut!(pf.cal_val_162),
        128,
        g1 as i8,
        2,
    );

    pf.phy_status_bits |= 0x4000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pwdet_ref_code(a: u8) {
    start_tx_tone_step(1, 128, a, 0, 0, 0);

    clear_bits32(0x6000_e05c, 0x0000_ffff);
    param_fields_mut().pwdet_ref_da = get_tone_sar_dout(4);

    rmw32(0x6000_e05c, 0x0000_ffff, 0x0000_5555);
    param_fields_mut().pwdet_ref_dc = get_tone_sar_dout(4);

    rmw32(0x6000_e05c, 0x0000_ffff, 0x0000_aaaa);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn pwdet_code_cal() {
    if (param_fields().phy_status_bits & 0x0100_0000) != 0 {
        return;
    }

    txcal_debuge_mode();
    pwdet_ref_code(80);
    txcal_work_mode();
    param_fields_mut().phy_status_bits |= 0x0100_0000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfcal_txcap(a: u8, b: u8, c: u8, d: *mut u8) {
    start_tx_tone_step(1, a as i16, b, 0, 0, 0);

    let wm = rom().i2c_writeReg_Mask.unwrap();
    let mut best_cap = 15u8;
    let mut stage = 0i8;

    loop {
        *d.add(stage as usize) = best_cap;
        let mut best_dout = 0i16;

        let mut cap = best_cap as i8;
        while cap >= 0 {
            if stage == 1 {
                wm(107, 0, 2, 3, 0, cap as u8);
            } else if stage == 2 {
                wm(107, 0, 2, 7, 4, cap as u8);
            } else {
                wm(107, 0, 1, 3, 0, cap as u8);
            }

            let dout = get_tone_sar_dout(1) as i16;
            if c != 0 {
                __phy_s3_printf!(b"%d, %d; \0", cap as i32, dout as i32);
            }

            if dout > best_dout {
                *d.add(stage as usize) = cap as u8;
                best_dout = dout;
            }

            if best_dout.wrapping_sub(dout) > 20 && (cap as u8) < *d.add(stage as usize) {
                if c != 0 {
                    __phy_s3_printf!(
                        b"reg_i=%d, indata=%d\n\0",
                        stage as i32,
                        *d.add(stage as usize) as i32,
                    );
                }
                break;
            }
            cap -= 1;
        }

        if stage == 1 {
            wm(107, 0, 2, 3, 0, *d.add(1));
        } else if stage == 2 {
            wm(107, 0, 2, 7, 4, *d.add(2));
        } else {
            wm(107, 0, 1, 3, 0, *d.add(0));
        }

        if stage == 2 {
            break;
        }
        stage += 1;
        best_cap = if stage == 2 { 7 } else { 15 };
    }

    stop_tx_tone(1);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_cap_init() {
    let p = param_fields_mut();
    if (p.phy_status_bits & 0x40000) != 0 {
        return;
    }

    txcal_debuge_mode();
    let mut atten = 80u8;
    let wm = rom().i2c_writeReg_Mask.unwrap();

    for i in 0..3u8 {
        set_channel_rfpll_freq(S_TX_CAL_CHANS[i as usize] as i8, p.xtal_freq, 0);

        wm(107, 0, 1, 3, 0, 10);
        wm(107, 0, 2, 3, 0, 13);
        wm(107, 0, 2, 7, 4, 4);

        if i == 0 {
            atten = get_power_atten(128, atten as i8, 40, 224, 0) as u8;
        }

        rfcal_txcap(128, atten, 0, p.txcap_tbl.as_mut_ptr().add((i as usize) * 3));
    }

    txcal_work_mode();
    p.phy_status_bits |= 0x40000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn rfcal_pwrctrl(
    freq: u8,
    target_tbl: *mut u8,
    count: u8,
    d: u8,
    out: *mut u8,
    ref_val: u16,
    g: i8,
    print_en: u8,
) {
    let mut delta = 0i16;
    let mut idx = count.wrapping_sub(1) as i8;

    while idx >= 0 {
        let target = *target_tbl.add(idx as usize);
        if idx < (count.wrapping_sub(1) as i8) {
            delta = delta.wrapping_add(
                (*target_tbl.add((idx + 1) as usize) as i16).wrapping_sub(target as i16),
            );
        }

        let mut atten = 0u8;
        let mut limit = 2u8;

        for iter in 0..10i32 {
            let mut raw_att = (g as i32) + (delta as i32);
            if raw_att < 0 {
                raw_att = 0;
            } else if raw_att > 100 {
                raw_att = 100;
            }
            atten = raw_att as u8;

            start_tx_tone_step(1, freq as i16, atten, 0, 0, 0);
            clear_bits32(0x6000_6040, 0x0004_0000);

            let p_sum = (get_power_db(ref_val).wrapping_add(get_power_db(ref_val))) as i16;
            let mut p = p_sum.wrapping_add(4) >> 3;
            if p < 0 {
                p = 0;
            }
            let err = p.wrapping_sub(target as i16);

            if err > 24 || err < -24 {
                if print_en != 0 {
                    __phy_s3_printf!(
                        b"i=%02d  acc=%03d  tgt=%03d  err=%03d  ser=%03d att=%03d\n\0",
                        iter,
                        p as i32,
                        target as i32,
                        err as i32,
                        delta as i32,
                        atten as i32,
                    );
                }
            } else {
                if print_en != 0 {
                    __phy_s3_printf!(
                        b"i=%02d  acc=%03d  tgt=%03d  err=%03d  ser=%03d att=%03d\n\0",
                        iter,
                        p as i32,
                        target as i32,
                        err as i32,
                        delta as i32,
                        atten as i32,
                    );
                }
                if err == 0 && iter > 0 {
                    break;
                }
            }

            if (err == -1 && limit == 1) || limit == 0 {
                break;
            }
            if atten == 0 && err < 0 {
                atten = 0;
                break;
            }
            if atten == 100 && err > 0 {
                atten = 100;
                break;
            }

            delta = delta.wrapping_add(err);
            if (err.wrapping_add(2) as u16) >= 5 {
                delta = delta.wrapping_sub(err >> 2);
            }
            limit = err as u8;
        }

        let mut val = ((atten as i32) - (d as i32)) as i8;
        if val < -24 {
            val = -24;
        }
        *out.add(idx as usize) = val as u8;
        idx -= 1;
    }

    stop_tx_tone(1);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_pwctrl_init_cal(mode: u8, a: *mut u8, b: *mut u8, c: *mut u8) {
    let mut tgt_tbl = [0u8; 16];
    tgt_tbl[0] = 56;

    let f = rom();
    let p = param_fields();
    let (freq, ref_att, thr_hi, thr_lo, d_val) = if mode != 0 {
        (f.set_txcap_reg.unwrap())(p.txcap_tbl.as_ptr(), 6);
        (32u8, 19u8, 40i8, 12i8, 6u8)
    } else {
        (128u8, 15u8, 28i8, 8i8, 40u8)
    };

    for i in 0..3u8 {
        let ch = S_TX_CAL_CHANS[i as usize];
        set_channel_rfpll_freq(ch as i8, p.xtal_freq, 0);

        if mode == 0 {
            (f.set_txcap_reg.unwrap())(p.txcap_tbl.as_ptr(), ch);
        }

        let d8 = param_raw()[0xd8] as i8;
        rfcal_pwrctrl(
            freq,
            tgt_tbl.as_mut_ptr(),
            1,
            d_val,
            a.add(i as usize),
            224,
            d8,
            0,
        );
        param_raw_mut()[0xd8] = d_val.wrapping_add(*a.add(i as usize));
    }

    let a0 = *a.add(0) as i8;
    if a0 < thr_lo || a0 > thr_hi {
        let sat = (f.get_data_sat.unwrap())((a0 as i32) - (ref_att as i8 as i32), 40, -40) as i8;
        *c.add(0) = tgt_tbl[0].wrapping_add(sat as u8);
        *a.add(0) = (*a.add(0)).wrapping_sub(sat as u8);
        *a.add(1) = (*a.add(1)).wrapping_sub(sat as u8);
        *a.add(2) = (*a.add(2)).wrapping_sub(sat as u8);
    } else {
        *c.add(0) = tgt_tbl[0];
    }
    if !b.is_null() {
        *b.add(0) = *c.add(0);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn tx_pwctrl_init() {
    let p = param_fields_mut();
    let raw = param_raw_mut();
    if (p.phy_status_bits & 0x0010_0000) != 0 {
        if raw[0x175] == 0 && raw[0x172] != 0 {
            raw[0x175] = raw[0x172];
        }
        return;
    }

    txcal_debuge_mode();
    set_channel_rfpll_freq(1, p.xtal_freq, 0);
    (rom().set_txcap_reg.unwrap())(p.txcap_tbl.as_ptr(), 1);
    pwdet_ref_code(80);
    raw[0xd8] = 80;

    if (p.tsens_en_flag & 0x0f) != 1 {
        tx_pwctrl_init_cal(
            0,
            raw.as_mut_ptr().add(0x16f),
            raw.as_mut_ptr().add(0x175),
            raw.as_mut_ptr().add(0x172),
        );
    }

    txcal_work_mode();
    p.phy_status_bits |= 0x0010_0000;
    p.cur_chan = 11;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_tx_pwctrl_init() {
    let p = param_fields_mut();
    let raw = param_raw_mut();
    if (p.phy_status_bits & 0x8000) != 0 {
        if raw[0x17c] == 0 && raw[0x176] != 0 {
            raw[0x17c] = raw[0x176];
        }
        return;
    }

    let f = rom();
    let r28 = (f.i2c_readReg.unwrap())(103, 0, 28);
    let r29 = (f.i2c_readReg.unwrap())(103, 0, 29);
    let r30 = (f.i2c_readReg.unwrap())(103, 0, 30);

    let w = f.i2c_writeReg.unwrap();
    w(103, 0, 28, 2);
    w(103, 0, 29, 2);
    w(103, 0, 30, 2);
    w(103, 0, 31, 2);

    txcal_debuge_mode();
    (f.pbus_force_test.unwrap())(5, 1, 31);
    (f.pbus_force_test.unwrap())(1, 2, 0);
    let bb = (f.bt_index_to_bb.unwrap())(0);
    (f.pbus_set_dco.unwrap())(raw.as_ptr().add(0x182 + (bb as usize) * 8) as *const u16);
    (f.pbus_force_test.unwrap())(4, 2, 24);

    let r1 = (f.pbus_rd.unwrap())(1, 1);
    (f.pbus_force_test.unwrap())(1, 1, r1 | 2);

    if (p.tsens_en_flag & 0xf0) != 16 {
        tx_pwctrl_init_cal(
            1,
            raw.as_mut_ptr().add(0x179),
            raw.as_mut_ptr().add(0x17c),
            raw.as_mut_ptr().add(0x176),
        );
    }

    p.tx_cal_17e[0] = 0;

    w(103, 0, 28, r28);
    w(103, 0, 29, r29);
    w(103, 0, 30, r30);
    w(103, 0, 31, r30);

    txcal_work_mode();
    p.phy_status_bits |= 0x8000;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn bt_txpwr_freq(a: *const u8) {
    let base = *a.add(1);
    for i in 0..85u8 {
        let interp = bt_chan_pwr_interp(a, i);
        rmw32(0x6000_e0c4, 0x0000_00ff, (i as u32) * 3);
        let diff = base.wrapping_sub(interp as u8) as u32;
        let r = read32(0x6000_e0c0) & 0xff00_ffff;
        write32(0x6000_e148, r | (diff << 16));
        set_bits32(0x6000_e0c4, 0x0000_0200);
        clear_bits32(0x6000_e0c4, 0x0000_0200);
    }
}
