//! Host integration tests for the ESP32-S3 open-source PHY implementation,
//! migrated from `tests/host/test_phy_s3.c`.

use std::ffi::CStr;
use std::mem::{offset_of, size_of};
use std::sync::Mutex;

use openmac_idf_sys::mmio::{mock_get_reg, mock_reset, mock_set_reg};
use openmac_phy::esp32s3::*;
use openmac_phy::{EspPhyCalibrationData, EspPhyInitData, PHY_RF_CAL_FULL, PHY_RF_CAL_PARTIAL};

static TEST_LOCK: Mutex<()> = Mutex::new(());

// --------------------------------------------------------------------------
// Mock ROM table & stateful test fixtures (mirrors tests/host/test_phy_s3.c)
// --------------------------------------------------------------------------

struct MockState {
    rom: PhyRomFuncs,
    last_chan: u8,
    last_i2c_block: u8,
    last_i2c_reg: u8,
    last_i2c_data: u8,
    mock_rc_dout: u8,
    mock_pbus_rd_val: u16,
    mock_tsens_dac: u8,
    i2c_block_regs: [[u8; 32]; 16],
    last_rx_comp_chan: u8,
    mock_txiq_plant_en: u8,
    mock_txiq_bias_g: i32,
    mock_txiq_bias_p: i32,
    last_gain_mem_hi: u32,
    last_gain_mem_lo: u32,
    last_gain_mem_idx: u8,
}

static mut MOCK_STATE: MockState = MockState {
    rom: PhyRomFuncs::zeroed(),
    last_chan: 0,
    last_i2c_block: 0,
    last_i2c_reg: 0,
    last_i2c_data: 0,
    mock_rc_dout: 0,
    mock_pbus_rd_val: 0,
    mock_tsens_dac: 15,
    i2c_block_regs: [[0; 32]; 16],
    last_rx_comp_chan: 0xff,
    mock_txiq_plant_en: 0,
    mock_txiq_bias_g: 0,
    mock_txiq_bias_p: 0,
    last_gain_mem_hi: 0,
    last_gain_mem_lo: 0,
    last_gain_mem_idx: 0xff,
};

unsafe fn st() -> &'static mut MockState {
    &mut *core::ptr::addr_of_mut!(MOCK_STATE)
}

unsafe fn mmio_reset_s3() {
    mock_reset();
    // Pre-seed hardware ready status bits so polling loops terminate cleanly
    mock_set_reg(0x6001_c018, 1 << 24);
    mock_set_reg(0x6000_e050, 7 << 24);
    mock_set_reg(0x6000_6174, 0x0001_0000);
    mock_set_reg(0x6000_e04c, 0x0100_0000);
}

unsafe extern "C" fn mock_phy_byte_to_word(b: *const u8) -> u32 {
    (*b.add(0) as u32)
        | ((*b.add(1) as u32) << 8)
        | ((*b.add(2) as u32) << 16)
        | ((*b.add(3) as u32) << 24)
}

unsafe extern "C" fn mock_abs_temp(t: i32) -> i32 {
    if t < 0 { -t } else { t }
}

unsafe extern "C" fn mock_enter_critical() -> u32 {
    0x1234
}
unsafe extern "C" fn mock_exit_critical(_s: u32) {}
unsafe extern "C" fn mock_noop_v() {}
unsafe extern "C" fn mock_noop_u8(_a: u8) {}
unsafe extern "C" fn mock_noop_u16p(_p: *const u16) {}
unsafe extern "C" fn mock_noop_u8p(_p: *const u8) {}
unsafe extern "C" fn mock_noop_u32(_v: u32) {}
unsafe extern "C" fn mock_noop_agc(_a: u8, _b: u8) {}
unsafe extern "C" fn mock_pbus_force(_a: u8, _b: u8, _c: u16) -> u16 {
    0
}

unsafe extern "C" fn mock_get_data_sat(a: i32, b: i32, c: i32) -> i32 {
    if a > b {
        b
    } else if a < c {
        c
    } else {
        a
    }
}

unsafe extern "C" fn mock_i2c_write_reg(block: u8, _host_id: u8, reg: u8, data: u8) {
    let s = st();
    s.last_i2c_block = block;
    s.last_i2c_reg = reg;
    s.last_i2c_data = data;
    if (96..112).contains(&block) && reg < 32 {
        s.i2c_block_regs[(block - 96) as usize][reg as usize] = data;
    }
}

unsafe extern "C" fn mock_i2c_write_reg_mask(
    block: u8,
    _host_id: u8,
    reg: u8,
    msb: u8,
    lsb: u8,
    data: u8,
) {
    let s = st();
    s.last_i2c_block = block;
    s.last_i2c_reg = reg;
    s.last_i2c_data = data;
    if (96..112).contains(&block) && reg < 32 {
        let width = msb - lsb + 1;
        let mask = if width >= 8 {
            0xffu8
        } else {
            (((1u32 << width) - 1) << lsb) as u8
        };
        let cur = s.i2c_block_regs[(block - 96) as usize][reg as usize];
        s.i2c_block_regs[(block - 96) as usize][reg as usize] =
            (cur & !mask) | (data.wrapping_shl(lsb as u32) & mask);
    }
}

unsafe extern "C" fn mock_i2c_read_reg(block: u8, _host_id: u8, reg: u8) -> u8 {
    let s = st();
    if block == 105 && reg == 6 {
        return s.mock_tsens_dac;
    }
    if (96..112).contains(&block) && reg < 32 {
        return s.i2c_block_regs[(block - 96) as usize][reg as usize];
    }
    0
}

unsafe extern "C" fn mock_write_chan_freq(chan: u8) {
    st().last_chan = chan;
}

unsafe extern "C" fn mock_bb_bss_cbw40(_off: i8) {}

unsafe extern "C" fn mock_set_rx_comp(chan: u8, _b: *const u8, _c: *const u8, _d: u8) {
    st().last_rx_comp_chan = chan;
}

unsafe extern "C" fn mock_spur_coef_cfg(
    _chan: u8,
    _bw: i8,
    _a: u8,
    _b: u8,
    _c: u16,
    _d: u16,
    _e: u8,
) -> i32 {
    0
}

unsafe extern "C" fn mock_i2c_paral_write_num(
    _b0: *const u8,
    _r0: *const u8,
    _d0: *const u8,
    _b1: *const u8,
    _r1: *const u8,
    _d1: *const u8,
    _count: u8,
    _wr_en: u8,
) {
}

unsafe extern "C" fn mock_i2c_read_reg_mask(
    block: u8,
    _host_id: u8,
    reg: u8,
    _msb: u8,
    _lsb: u8,
) -> u8 {
    if block == 106 && reg == 5 {
        return st().mock_rc_dout;
    }
    0
}

unsafe extern "C" fn mock_get_mask(_block: u8) -> u32 {
    0
}
unsafe extern "C" fn mock_u16_u8(_a: u8) -> u16 {
    0
}
unsafe extern "C" fn mock_noop_u16(_a: u16) {}
unsafe extern "C" fn mock_noop_u16_u16(_a: u16, _b: u16) {}
unsafe extern "C" fn mock_chip_i2c_read_org(_b: u8, _m: u32, _h: u8, _r: u8) -> u8 {
    0
}
unsafe extern "C" fn mock_bt_index_to_bb(idx: u8) -> u8 {
    idx
}
unsafe extern "C" fn mock_bt_bb_to_index(bb: u8) -> u8 {
    bb
}
unsafe extern "C" fn mock_index_to_txbbgain(idx: u8) -> u16 {
    0x10 + (idx as u16)
}
unsafe extern "C" fn mock_txbbgain_to_index(gain: u16) -> u16 {
    gain & 0x0f
}

unsafe extern "C" fn mock_chan_to_freq(chan: i8) -> u16 {
    if chan == 14 {
        return 2484;
    }
    if (1..=13).contains(&chan) {
        return 2407 + (chan as u16) * 5;
    }
    2412
}

unsafe extern "C" fn mock_mhz2ieee(freq_mhz: u16) -> u8 {
    if freq_mhz == 2484 {
        return 14;
    }
    if (2412..=2472).contains(&freq_mhz) {
        return (((freq_mhz - 2407) + 2) / 5) as u8;
    }
    0
}

unsafe extern "C" fn mock_code_to_temp(code: i16, _dac_idx: u8) -> i16 {
    code.wrapping_add(25)
}

unsafe extern "C" fn mock_dc_iq_est(_a: u8, _b: u16, out: *mut i32) {
    if !out.is_null() {
        *out.add(0) = 10;
        *out.add(1) = 10;
        *out.add(2) = 34;
    }
}

unsafe extern "C" fn mock_linear_to_db(val: i32, _shift: u8) -> i32 {
    if val >= 3300 {
        20
    } else if val > 0 {
        12
    } else {
        0
    }
}

unsafe extern "C" fn mock_pbus_rd(_a: u8, _b: u8) -> u16 {
    st().mock_pbus_rd_val
}

unsafe extern "C" fn mock_pkdet_vol_start() -> u16 {
    128
}

unsafe extern "C" fn mock_read_sar_dout(out: *mut u16) {
    if out.is_null() {
        return;
    }
    let s = st();
    if s.mock_txiq_plant_en != 0 {
        let r6040 = mock_get_reg(0x6000_6040);
        let r607c = mock_get_reg(0x6000_607c);
        let g_raw = (r607c & 0x1f) as i32;
        let cur_g = if g_raw >= 16 { g_raw - 32 } else { g_raw };
        let p_raw = ((r607c >> 5) & 0x3f) as i32;
        let cur_p = if p_raw >= 32 { p_raw - 64 } else { p_raw };
        let nib = (r6040 >> 24) & 0x0f;
        let imbal_g = s.mock_txiq_bias_g + cur_g;
        let imbal_p = s.mock_txiq_bias_p + cur_p;
        let mut score = match nib {
            4 => 250 - imbal_g * 2,
            8 => 250 + imbal_g * 2,
            0 => 250 + imbal_p * 2,
            1 => 250 - imbal_p * 2,
            _ => 250,
        };
        if score < 60 {
            score = 60;
        }
        *out.add(0) = score as u16;
        *out.add(1) = score as u16;
        return;
    }
    // Produce a cap-dependent curve peaking at c0=5, c1=7, c2=6 in block 107
    let r1 = s.i2c_block_regs[107 - 96][1];
    let r2 = s.i2c_block_regs[107 - 96][2];
    let d0 = (r1 & 0x0f) as i32 - 5;
    let d1 = (r2 & 0x0f) as i32 - 7;
    let d2 = ((r2 >> 4) & 0x0f) as i32 - 6;
    let mut score = 300 - (d0 * d0 * 4) - (d1 * d1 * 4) - (d2 * d2 * 4);
    if score < 10 {
        score = 10;
    }
    *out.add(0) = score as u16;
    *out.add(1) = score as u16;
}

unsafe extern "C" fn mock_rx_gain_force(_en: u8, _gain: u8) {}
unsafe extern "C" fn mock_set_loopback_gain(_a: u8, _b: u16, _c: u8) {}
unsafe extern "C" fn mock_set_tx_gain_mem(
    _mode: u8,
    _count: u8,
    _dig_gain: *const u8,
    _b: *const u16,
    _c: *const u16,
    _d: *const u16,
) {
}
unsafe extern "C" fn mock_spur_cal(_a: u16, _b: u8, _c: u16, _d: u8) -> i32 {
    0
}
unsafe extern "C" fn mock_spur_reg_write_one_tone(_freq: u16, _coef: u16) {}
unsafe extern "C" fn mock_write_gain_mem(a: u32, b: u32, idx: u8) {
    let s = st();
    s.last_gain_mem_hi = a;
    s.last_gain_mem_lo = b;
    s.last_gain_mem_idx = idx;
}

unsafe fn init_mock_rom() {
    host_mock::reset();
    let s = st();
    s.rom = PhyRomFuncs::zeroed();
    s.i2c_block_regs = [[0; 32]; 16];
    s.mock_rc_dout = 0;
    s.mock_pbus_rd_val = 0;
    s.mock_tsens_dac = 15;
    s.last_gain_mem_hi = 0;
    s.last_gain_mem_lo = 0;
    s.last_gain_mem_idx = 0xff;
    s.mock_txiq_plant_en = 0;
    s.mock_txiq_bias_g = 0;
    s.mock_txiq_bias_p = 0;
    s.last_chan = 0;
    s.last_i2c_block = 0;
    s.last_i2c_reg = 0;
    s.last_i2c_data = 0;
    s.last_rx_comp_chan = 0xff;

    let r = &mut s.rom;
    r.disable_agc = Some(mock_noop_v);
    r.enable_agc = Some(mock_noop_v);
    r.disable_wifi_agc = Some(mock_noop_v);
    r.enable_wifi_agc = Some(mock_noop_v);
    r.set_txclk_en = Some(mock_noop_u8);
    r.set_rxclk_en = Some(mock_noop_u8);
    r.spur_reg_write_one_tone = Some(mock_spur_reg_write_one_tone);
    r.spur_cal = Some(mock_spur_cal);
    r.spur_coef_cfg = Some(mock_spur_coef_cfg);
    r.mhz2ieee = Some(mock_mhz2ieee);
    r.bb_bss_cbw40 = Some(mock_bb_bss_cbw40);
    r.set_rx_comp = Some(mock_set_rx_comp);
    r.set_loopback_gain = Some(mock_set_loopback_gain);
    r.loopback_mode_en = Some(mock_noop_u8);
    r.write_gain_mem = Some(mock_write_gain_mem);
    r.bt_index_to_bb = Some(mock_bt_index_to_bb);
    r.bt_bb_to_index = Some(mock_bt_bb_to_index);
    r.rx_gain_force = Some(mock_rx_gain_force);
    r.txbbgain_to_index = Some(mock_txbbgain_to_index);
    r.index_to_txbbgain = Some(mock_index_to_txbbgain);
    r.en_pwdet = Some(mock_noop_v);
    r.pkdet_vol_start = Some(mock_pkdet_vol_start);
    r.read_sar_dout = Some(mock_read_sar_dout);
    r.get_sar2_vol = Some(mock_u16_u8);
    r.get_i2c_read_mask = Some(mock_get_mask);
    r.get_i2c_mst0_mask = Some(mock_get_mask);
    r.chip_i2c_readReg_org = Some(mock_chip_i2c_read_org);
    r.i2c_paral_write_num = Some(mock_i2c_paral_write_num);
    r.i2c_readReg_Mask = Some(mock_i2c_read_reg_mask);
    r.pbus_xpd_rx_on = Some(mock_noop_u8);
    r.pbus_xpd_tx_on = Some(mock_noop_u16_u16);
    r.i2c_sar2_init_code = Some(mock_noop_u16);
    r.get_data_sat = Some(mock_get_data_sat);
    r.noise_floor_auto_set = Some(mock_noop_v);
    r.tx_paon_set = Some(mock_noop_v);
    r.i2cmst_reg_init = Some(mock_noop_v);
    r.iq_corr_enable = Some(mock_noop_v);
    r.fe_reg_init = Some(mock_noop_v);
    r.agc_reg_init = Some(mock_noop_agc);
    r.bb_reg_init = Some(mock_noop_v);
    r.mac_enable_bb = Some(mock_noop_v);
    r.bb_wdg_cfg = Some(mock_noop_v);
    r.fe_txrx_reset = Some(mock_noop_v);
    r.write_chan_freq = Some(mock_write_chan_freq);
    r.abs_temp = Some(mock_abs_temp);
    r.iq_est_disable = Some(mock_noop_v);
    r.dc_iq_est = Some(mock_dc_iq_est);
    r.linear_to_db = Some(mock_linear_to_db);
    r.phy_byte_to_word = Some(mock_phy_byte_to_word);
    r.write_txrate_power_offset = Some(mock_noop_v);
    r.phy_set_bbfreq_init = Some(mock_noop_v);
    r.tx_pwctrl_bg_init = Some(mock_noop_v);
    r.enter_critical_phy = Some(mock_enter_critical);
    r.exit_critical_phy = Some(mock_exit_critical);
    r.i2c_writeReg = Some(mock_i2c_write_reg);
    r.i2c_writeReg_Mask = Some(mock_i2c_write_reg_mask);
    r.i2c_readReg = Some(mock_i2c_read_reg);
    r.pbus_force_test = Some(mock_pbus_force);
    r.pbus_rd = Some(mock_pbus_rd);
    r.pbus_debugmode = Some(mock_noop_v);
    r.pbus_workmode = Some(mock_noop_v);
    r.pbus_set_rxgain = Some(mock_noop_u16);
    r.pbus_xpd_rx_off = Some(mock_noop_v);
    r.pbus_xpd_tx_off = Some(mock_noop_v);
    r.pbus_set_dco = Some(mock_noop_u16p);
    r.chan_to_freq = Some(mock_chan_to_freq);
    r.open_i2c_xpd = Some(mock_noop_v);
    r.code_to_temp = Some(mock_code_to_temp);
    r.set_tx_gain_mem = Some(mock_set_tx_gain_mem);
    r.wifi_agc_sat_gain = Some(mock_noop_u32);
    r.bt_filter_reg = Some(mock_noop_v);
    r.bt_tx_dig_gain = Some(mock_noop_u8p);
    r.phy_bbpll_cal = Some(mock_noop_u8);
    r.phy_reg_init = Some(mock_noop_v);
    r.set_chan_reg = Some(mock_noop_u8);
    r.phy_xpd_rf = Some(mock_noop_v);
    r.phy_ant_init = Some(mock_noop_v);

    host_mock::set_romfuncs(core::ptr::addr_of_mut!(s.rom));
}

unsafe fn reset_phy_param() {
    phy_param = PHY_PARAM_DEFAULT;
}

// --------------------------------------------------------------------------
// Tests (1:1 migration from tests/host/test_phy_s3.c + rx_gain coverage)
// --------------------------------------------------------------------------

#[test]
fn test_struct_layout() {
    let _g = TEST_LOCK.lock().unwrap();
    assert_eq!(size_of::<PhyParam>(), 0x2e4);
    assert_eq!(size_of::<PhyParamFields>(), 0x2e4);
    assert_eq!(size_of::<[u8; 42]>(), 42);

    assert_eq!(offset_of!(PhyParamFields, track_flag_9b), 0x09b);
    assert_eq!(offset_of!(PhyParamFields, agc_sat_gain), 0x0d4);
    assert_eq!(offset_of!(PhyParamFields, cal_flag_e5), 0x0e5);
    assert_eq!(offset_of!(PhyParamFields, init_param_f2), 0x0f2);
    assert_eq!(offset_of!(PhyParamFields, xtal_freq), 0x0f3);
    assert_eq!(offset_of!(PhyParamFields, tx_pwr_limit), 0x0f4);
    assert_eq!(offset_of!(PhyParamFields, phy_status_bits), 0x120);
    assert_eq!(offset_of!(PhyParamFields, txcap_tbl), 0x158);
    assert_eq!(offset_of!(PhyParamFields, bt_tx_dig_gain), 0x1aa);
    assert_eq!(offset_of!(PhyParamFields, wifi_tx_dig_gain), 0x1ba);
    assert_eq!(offset_of!(PhyParamFields, cur_chan), 0x1f2);
    assert_eq!(offset_of!(PhyParamFields, chip_ver_20d), 0x20d);
    assert_eq!(offset_of!(PhyParamFields, bbpll_reg5_val), 0x2a1);
    assert_eq!(offset_of!(PhyParamFields, tsens_xpd_flag), 0x2a2);
    assert_eq!(offset_of!(PhyParamFields, enable_usb), 0x2a6);
    assert_eq!(offset_of!(PhyParamFields, combo_module), 0x2a7);
    assert_eq!(offset_of!(PhyParamFields, rx_gain_2dc), 0x2dc);

    let ptr_sz = size_of::<usize>();
    assert_eq!(size_of::<PhyRomFuncs>(), 165 * ptr_sz);
    assert_eq!(offset_of!(PhyRomFuncs, disable_wifi_agc) / ptr_sz, 0x008 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, enable_wifi_agc) / ptr_sz, 0x00c / 4);
    assert_eq!(offset_of!(PhyRomFuncs, spur_coef_cfg) / ptr_sz, 0x054 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, set_noise_floor) / ptr_sz, 0x080 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, set_chan_cal_interp) / ptr_sz, 0x0fc / 4);
    assert_eq!(offset_of!(PhyRomFuncs, set_txcap_reg) / ptr_sz, 0x100 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, phy_en_hw_set_freq) / ptr_sz, 0x200 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, wifi_set_tx_gain) / ptr_sz, 0x264 / 4);
    assert_eq!(offset_of!(PhyRomFuncs, phy_dig_reg_backup) / ptr_sz, 0x290 / 4);
}

#[test]
fn test_phy_param_defaults() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        let expected_68_f3: [u8; 0x8c] = [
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

        let raw = &(*core::ptr::addr_of!(phy_param)).raw;
        for i in 0..0x68usize {
            assert_eq!(raw[i], 0);
        }
        assert_eq!(&raw[0x68..0x68 + 0x8c], &expected_68_f3[..]);
        for i in 0xf4..0x2dcusize {
            assert_eq!(raw[i], 0);
        }
        assert_eq!(raw[0x2dc], 0x30);
        assert_eq!(raw[0x2dd], 0x24);
        assert_eq!(raw[0x2de], 0x17);
        assert_eq!(raw[0x2df], 0x06);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.rx_gain_2dc, 0x0617_2430);
        for i in 0x2e0..0x2e4usize {
            assert_eq!(raw[i], 0);
        }
    }
}

#[test]
fn test_rf_cal_version_and_str() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        assert_eq!(phy_get_rf_cal_version(), 0x2c7);
        assert_eq!(phy_get_rfdata_num(), 0x2f4);

        let ver = get_phy_version_str();
        assert!(!ver.is_null());
        let s = CStr::from_ptr(ver).to_str().unwrap();
        assert!(s.starts_with("711,open-s3,"), "unexpected version str: {s}");
    }
}

#[test]
fn test_rfcal_checksum_and_value_check() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        init_mock_rom();
        phy_get_romfunc_addr();

        let phy_funs_ptr = core::ptr::read(core::ptr::addr_of!(g_phyFuns));
        assert_eq!(phy_funs_ptr, core::ptr::addr_of_mut!(st().rom));
        assert_eq!(
            host_mock::get_bound_phy_param(),
            core::ptr::addr_of_mut!(phy_param) as *mut core::ffi::c_void
        );
        assert_eq!(
            (*phy_funs_ptr).disable_wifi_agc.map(|f| f as usize),
            Some(ram_disable_wifi_agc as *const () as usize)
        );
        assert_eq!(
            (*phy_funs_ptr).enable_wifi_agc.map(|f| f as usize),
            Some(ram_enable_wifi_agc as *const () as usize)
        );
        assert_eq!(
            (*phy_funs_ptr).set_chan_cal_interp.map(|f| f as usize),
            Some(ram_set_chan_cal_interp as *const () as usize)
        );
        assert_eq!(
            (*phy_funs_ptr).set_txcap_reg.map(|f| f as usize),
            Some(ram_set_txcap_reg as *const () as usize)
        );

        let mut cal = EspPhyCalibrationData {
            version: [0; 4],
            mac: [0; 6],
            opaque: [0; 1894],
        };
        let cal_bytes = &mut cal as *mut EspPhyCalibrationData as *mut u8;

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.pbus_dco_tbl[0] = 0x0120;
        pf.rx_cal_iq[0] = 0x0041;
        pf.rx_cal_iq[2] = 0x0082;
        pf.tx_cal_17e[1] = 0x0023;
        (*core::ptr::addr_of_mut!(phy_param)).raw[0x172] = 0x0a;
        (*core::ptr::addr_of_mut!(phy_param)).raw[0x176] = 0x0c;
        pf.txcap_tbl[3] = 0x18;

        assert_eq!(rf_cal_data_backup(cal_bytes), 0);
        assert_eq!(phy_rfcal_data_check(0, cal_bytes, phy_get_rf_cal_version()), 0);

        assert_eq!(cal.version, [0xc7, 0x02, 0x00, 0x00]);
        assert_eq!(phy_rfcal_data_check(1, cal_bytes, phy_get_rf_cal_version()), 0);

        *cal_bytes.add(100) ^= 0x01;
        assert_eq!(phy_rfcal_data_check(1, cal_bytes, phy_get_rf_cal_version()), 1);
        *cal_bytes.add(100) ^= 0x01;
        assert_eq!(phy_rfcal_data_check(1, cal_bytes, phy_get_rf_cal_version()), 0);

        let mut check_buf = [0u8; 96];
        assert_eq!(phy_rfcal_data_check_value(cal_bytes, check_buf.as_mut_ptr(), 0), 0);
        assert_eq!(phy_rfcal_data_check_value(cal_bytes, check_buf.as_mut_ptr(), 1), 0);

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.pbus_dco_tbl[0] += 4;
        assert_eq!(phy_rfcal_data_check_value(cal_bytes, check_buf.as_mut_ptr(), 1), 0);

        pf.pbus_dco_tbl[0] += 1;
        pf.txcap_tbl[3] += 5;
        assert_eq!(phy_rfcal_data_check_value(cal_bytes, check_buf.as_mut_ptr(), 1), 2);

        assert_eq!(phy_rfcal_data_check(1, core::ptr::null_mut(), 0x2c7), 1);
        assert_eq!(
            phy_rfcal_data_check_value(core::ptr::null_mut(), check_buf.as_mut_ptr(), 1),
            1
        );
        assert_eq!(phy_rfcal_data_check_value(cal_bytes, core::ptr::null_mut(), 0), 0);
        assert_eq!(rf_cal_data_backup(core::ptr::null_mut()), -1);
        noise_check_loop(0, 0);

        reset_phy_param();
    }
}

#[test]
fn test_mmio_and_api_flags() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();

        mock_set_reg(0x6002_600c, 0xa5a5_0001);
        phy_wifi_enable_set(1);
        assert_eq!(mock_get_reg(0x6002_600c), 0xa5a5_0003);
        phy_wifi_enable_set(0);
        assert_eq!(mock_get_reg(0x6002_600c), 0xa5a5_0001);

        mock_set_reg(0x6001_c400, 0xdead_be80);
        phy_set_tx_seed(0xda);
        assert_eq!(mock_get_reg(0x6001_c400), 0xdead_beda);
        assert_eq!(phy_get_tx_seed(), 0x5a);

        phy_bbpll_en_usb(true);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.enable_usb, 1);
        phy_bbpll_en_usb(false);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.enable_usb, 0);

        phy_init_param_set(0x03);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.combo_module, 1);
        phy_init_param_set(0x02);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.combo_module, 0);

        ant_tx_cfg(2);
        assert_eq!(mock_get_reg(0x6000_60b0) & 0x00ff_ff00, 0x0002_0200);
        assert_eq!(mock_get_reg(0x6000_60b4) & 0xff00_0000, 0x0200_0000);
        assert_eq!(mock_get_reg(0x6000_60b8) & 0x0000_00ff, 0x0000_0002);

        ant_rx_cfg(true, 1, 3);
        assert_eq!(mock_get_reg(0x6001_c11c) & 0x0000_000a, 0x0000_000a);
        assert_eq!(mock_get_reg(0x6000_60b4) & 0x00ff_ffff, 0x0003_0301);
        assert_eq!(mock_get_reg(0x6000_60b8) & 0xffff_ff00, 0x0301_0100);

        reset_phy_param();
    }
}

#[test]
fn test_channel_and_rfpll_math() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        RFChannelSel(6, 0);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cur_chan, 6);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cur_bw, 0);
        assert_eq!(phy_change_channel(2462, 1), 0);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cur_chan, 11);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cur_bw, 1);

        let cal_tbl: [i8; 3] = [0, 10, 20];
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 1), 0);
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 4), 6);
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 6), 10);
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 8), 14);
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 11), 20);
        assert_eq!(ram_set_chan_cal_interp(cal_tbl.as_ptr(), 14), 22);

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.cur_chan = 9;
        pf.txcap_tbl[6] = 0x05;
        pf.txcap_tbl[7] = 0x03;
        pf.txcap_tbl[8] = 0x02;
        st().last_rx_comp_chan = 0xff;
        st().last_i2c_block = 0;
        rom_set_chan_reg(0);
        assert_eq!(st().last_rx_comp_chan, 9);
        assert_eq!(st().last_i2c_block, 0);
        st().last_rx_comp_chan = 0xff;
        rom_set_chan_reg(1);
        assert_eq!(st().last_rx_comp_chan, 9);
        assert_eq!(st().last_i2c_block, 107);
        assert_eq!(pf.i2c_data[0] & 0x0f, 0x05);
        assert_eq!(pf.i2c_data[1], 0x23);

        (*core::ptr::addr_of_mut!(phy_param)).raw[0x167] = 10;
        phy_rx_band_set(0, 0);
        assert_eq!(st().last_i2c_block, 103);
        assert_eq!(st().last_i2c_reg, 5);
        assert_eq!(st().last_i2c_data, 10);

        phy_rx_band_set(1, 10);
        assert_eq!(st().last_i2c_data, 26);

        reset_phy_param();
    }
}

#[test]
fn test_init_param_and_lifecycle() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        get_chip_version();
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.chip_ver_20d, 1);

        let mut init_data = EspPhyInitData { params: [0u8; 128] };
        init_data.params[0] = 6;
        init_data.params[1] = 0;
        for i in 0..14usize {
            init_data.params[2 + i] = 100;
        }
        for i in 0..42usize {
            init_data.params[19 + i] = (i + 1) as u8;
        }
        init_data.params[70] = 0x12;
        init_data.params[71] = 0x34;
        init_data.params[72] = 0x56;
        init_data.params[73] = 0x8a;
        init_data.params[74] = 0xbc;
        init_data.params[75] = 1;
        init_data.params[76] = 2;

        assert_eq!(register_chipv7_phy_init_param(core::ptr::null()), -1);
        assert_eq!(register_chipv7_phy_init_param(&init_data), 0);
        let pf = &(*core::ptr::addr_of!(phy_param)).fields;
        let raw = &(*core::ptr::addr_of!(phy_param)).raw;
        assert_eq!(pf.init_param_f2, 6);
        assert_eq!(pf.xtal_freq, 0);
        assert_eq!(raw[0x0f4], 80);
        assert_eq!(raw[0x0f6], 76);
        assert_eq!(raw[0x101], 66);
        assert_eq!((*core::ptr::addr_of!(chip7_phy_init_ctrl))[0], 1);
        assert_eq!((*core::ptr::addr_of!(chip7_phy_init_ctrl))[41], 42);
        assert_eq!(pf.spur_param_118, 0x1234);
        assert_eq!(pf.spur_param_11a, 0x56);
        assert_eq!(pf.spur_param_11c, 0x0abc);
        assert_eq!(pf.rfpll_flag_11e, 1);
        assert_eq!(pf.rfpll_flag_11f, 2);

        let mut mac = [0u8; 6];
        phy_get_mac_addr(mac.as_mut_ptr());
        assert_eq!(mac[0], 0x66);
        assert_eq!(mac[5], 0x11);

        let pf_mut = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf_mut.cur_chan = 7;
        pf_mut.phy_status_bits = 0;
        phy_wakeup_init();
        assert_ne!(pf_mut.phy_status_bits & (1 << 5), 0);
        assert_eq!(pf_mut.phy_wakeup_flag, 0);
        assert_eq!(pf_mut.tsens_xpd_flag, 0);
        assert_eq!(st().last_chan, 7);
        assert!(host_mock::get_tsens_power());

        phy_xpd_tsens();
        assert!(!host_mock::get_tsens_power());
        assert_eq!(pf_mut.tsens_xpd_flag, 1);

        phy_close_rf();
        assert_eq!(pf_mut.phy_wakeup_flag, 1);

        // Full register_chipv7_phy() flow: FULL then PARTIAL
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        let mut cal = EspPhyCalibrationData {
            version: [0; 4],
            mac: [0; 6],
            opaque: [0; 1894],
        };
        let rc = register_chipv7_phy(&init_data, &mut cal, PHY_RF_CAL_FULL);
        assert_eq!(rc, 1);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cal_flag_e5, 1);
        assert_eq!(mock_get_reg(0x6001_cd0c), 23);
        assert_eq!(
            phy_rfcal_data_check(
                1,
                &mut cal as *mut EspPhyCalibrationData as *mut u8,
                phy_get_rf_cal_version()
            ),
            0
        );

        // Second cold boot with PARTIAL mode validates saved cal cleanly (returns 0)
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        let rc = register_chipv7_phy(&init_data, &mut cal, PHY_RF_CAL_PARTIAL);
        assert_eq!(rc, 0);
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.cal_flag_e5, 1);

        // NULL pointer safety
        assert_eq!(phy_rfcal_data_check(1, core::ptr::null_mut(), 0x2c7), 1);
        assert_eq!(
            phy_rfcal_data_check_value(core::ptr::null_mut(), core::ptr::null_mut(), 1),
            1
        );
        assert_eq!(rf_cal_data_backup(core::ptr::null_mut()), -1);
        reset_phy_param();
        let rc = register_chipv7_phy(&init_data, core::ptr::null_mut(), PHY_RF_CAL_PARTIAL);
        assert_eq!(rc, 1);
        noise_check_loop(0, 0);

        reset_phy_param();
    }
}

#[test]
fn test_gate2_bb_init_and_rx_gain_table() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        (*core::ptr::addr_of_mut!(phy_param)).fields.rx_cal_2da = 0;
        for i in 0x2a0..=0x2d7usize {
            (*core::ptr::addr_of_mut!(phy_param)).raw[i] = 0xa5 ^ (i as u8);
        }

        set_rx_gain_table(0x985, 0);
        assert_ne!((*core::ptr::addr_of!(phy_param)).fields.phy_status_bits & 0x200, 0);
        for i in 0x2a0..=0x2d7usize {
            assert_eq!((*core::ptr::addr_of!(phy_param)).raw[i], 0xa5 ^ (i as u8));
        }

        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();
        bb_init();
        let pf = &(*core::ptr::addr_of!(phy_param)).fields;
        assert_ne!(pf.phy_status_bits & 0x0001_0000, 0);
        assert_ne!(pf.phy_status_bits & 0x0008_0000, 0);
        assert_ne!(pf.phy_status_bits & 0x0004_0000, 0);
        assert_eq!(pf.noisefloor_164, -384);

        reset_phy_param();
    }
}

#[test]
fn test_gate2_set_chan_preserves_tx_pwr_and_xtal() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        let mut expected_pwr = [0u8; 14];
        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        for i in 0..14usize {
            expected_pwr[i] = (82 - i) as u8;
            pf.tx_pwr_limit[i] = expected_pwr[i];
        }
        pf.xtal_freq = 40;

        for ch in 1..=13u8 {
            chip_v7_set_chan(ch, 0);
            assert_eq!(pf.cur_chan, ch);
            assert_eq!(pf.cur_bw, 0);
            assert_eq!(pf.xtal_freq, 40);
            assert_eq!(pf.tx_pwr_limit, expected_pwr);
        }

        reset_phy_param();
    }
}

#[test]
fn test_gate2_tx_gain_and_dig_gain_offsets() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        assert_eq!(offset_of!(PhyParamFields, bt_tx_dig_gain), 0x1aa);
        assert_eq!(offset_of!(PhyParamFields, wifi_tx_dig_gain), 0x1ba);

        let chan_cal: [i8; 3] = [0, 8, 16];
        let low_target: [i8; 14] = [30; 14];
        let high_target: [i8; 14] = [76; 14];

        let mut f = [0u8; 18];
        let mut g = [0u16; 18];
        let mut h = [0u16; 18];
        for i in 0..18u8 {
            f[i as usize] = i * 2;
            g[i as usize] = 0x20 + (i as u16);
            h[i as usize] = 20 + (i as u16) * 4;
        }

        let mut i_low = [0u8; 14];
        let mut k_low = [0u8; 14];
        let mut j_low = [0u16; 14];
        let bias = ram_wifi_get_tx_gain(
            6,
            chan_cal.as_ptr() as *const u8,
            low_target.as_ptr(),
            0,
            0,
            f.as_ptr(),
            g.as_ptr(),
            h.as_ptr(),
            i_low.as_mut_ptr(),
            j_low.as_mut_ptr(),
            k_low.as_mut_ptr(),
            core::ptr::null(),
            0,
        );
        assert_eq!(bias, -8);

        let mut i_high = [0u8; 14];
        let mut k_high = [0u8; 14];
        let mut j_high = [0u16; 14];
        let _ = ram_wifi_get_tx_gain(
            6,
            chan_cal.as_ptr() as *const u8,
            high_target.as_ptr(),
            0,
            0,
            f.as_ptr(),
            g.as_ptr(),
            h.as_ptr(),
            i_high.as_mut_ptr(),
            j_high.as_mut_ptr(),
            k_high.as_mut_ptr(),
            core::ptr::null(),
            0,
        );
        assert!(k_high[0] > k_low[0] || j_high[0] > j_low[0]);

        reset_phy_param();
    }
}

#[test]
fn test_gate2_tx_cap_init_stride3() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.txcap_tbl = [0; 9];
        pf.phy_status_bits &= !0x0004_0000;

        tx_cap_init();
        for ch in 0..3usize {
            assert_eq!(pf.txcap_tbl[ch * 3 + 0], 5);
            assert_eq!(pf.txcap_tbl[ch * 3 + 1], 7);
            assert_eq!(pf.txcap_tbl[ch * 3 + 2], 6);
        }

        reset_phy_param();
    }
}

#[test]
fn test_gate2_tsens_oob_and_rc_cal() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        assert_eq!(tsens_dac_to_index(0), 5);
        assert_eq!(tsens_dac_to_index(99), 5);

        st().mock_tsens_dac = 0;
        let temp = ram_tsens_temp_read();
        assert_eq!((*core::ptr::addr_of!(phy_param)).fields.tsens_dac_idx, 5);
        assert_eq!(temp, 25);

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.phy_status_bits &= !0x0080_0000;
        pf.xtal_freq = 40;
        pf.analog_cal_2a5 = 1;
        st().mock_rc_dout = 20;
        rc_cal();
        assert_ne!(pf.phy_status_bits & 0x0080_0000, 0);
        let raw = &(*core::ptr::addr_of!(phy_param)).raw;
        assert_eq!(raw[0x167], 24);
        assert_eq!(raw[0x168], 32);
        assert_eq!(raw[0x169], 7);
        assert_eq!(raw[0x16a], 9);
        assert_eq!(raw[0x16b], 15);
        assert_eq!(raw[0x16c], 11);
        assert_eq!(raw[0x16d], 23);
        assert_eq!(raw[0x16e], 11);

        reset_phy_param();
    }
}

#[test]
fn test_challenger_oob_and_null_guards() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        let mut t1 = [0u8; 42];
        let mut t2 = [0u8; 9];
        for i in 0..t1.len() {
            t1[i] = (40 + i) as u8;
        }
        for i in 0..t2.len() {
            t2[i] = (60 + i) as u8;
        }
        let mut fcc_out = [0u8; 4];
        let bad_chans = [0u8, 15, 255];
        for &ch in &bad_chans {
            ram_get_rate_fcc_index(ch, fcc_out.as_mut_ptr(), t1.as_ptr(), t2.as_ptr());
            assert!(fcc_out[0] <= 100 && fcc_out[3] <= 100);
        }

        let rx_mem = [0u32; 46];
        let c_tbl = [0u8; 9];
        let d_tbl = [0u32; 9];
        let e_tbl = [0u32; 16];
        let f_tbl = [0x0100_0100u32; 14];
        for &ch in &bad_chans {
            (*core::ptr::addr_of_mut!(phy_param)).fields.cur_chan = ch;
            wr_rx_gain_mem(
                0,
                core::ptr::null(),
                c_tbl.as_ptr(),
                d_tbl.as_ptr(),
                e_tbl.as_ptr(),
                f_tbl.as_ptr(),
                4,
                rx_mem.as_ptr(),
            );
        }

        for &ch in &bad_chans {
            let _ = spur_coef_cfg_new(ch, 2, 1, 0, 0xffff, 10, 1);
        }

        let mut dco = [0i16; 4];
        st().mock_pbus_rd_val = 7 << 6;
        pbus_rx_dco_cal(0, dco.as_mut_ptr() as *mut core::ffi::c_void, 0, 0, 0);
        st().mock_pbus_rd_val = 255 << 6;
        pbus_rx_dco_cal(0, dco.as_mut_ptr() as *mut core::ffi::c_void, 0, 0, 0);

        assert_eq!(phy_rfcal_data_check(1, core::ptr::null_mut(), 0x2c7), 1);
        assert_eq!(phy_dig_reg_backup(true, core::ptr::null_mut()), 0);
        phy_freq_mem_backup(true, core::ptr::null_mut());

        reset_phy_param();
    }
}

#[test]
fn test_disasm_audit_fixes() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        // 1. txpwr_offset() with low VDD
        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.phy_status_bits &= !0x0040_0000;
        pf.rfpll_val_200 = 0;
        txpwr_offset();
        assert_ne!(pf.phy_status_bits & 0x0040_0000, 0);
        assert!((pf.rfpll_val_200 >> 16) as u16 <= 3299);

        // rxiq_set_reg negative values
        assert_eq!(rxiq_set_reg(-15, (-5i8) as u8), -14);
        assert_eq!(rxiq_set_reg(-15, 0), -15);
        assert_eq!(rxiq_set_reg(-5, 0), -5);

        // 2. tx_pwctrl_init() & bt_tx_pwctrl_init()
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();
        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.phy_status_bits &= !(0x0010_0000 | 0x0000_8000);
        pf.tsens_en_flag = 0;
        pf.feature_104 = 0;
        (&mut (*core::ptr::addr_of_mut!(phy_param)).raw)[0x16f..0x17f].fill(0x5a);

        tx_pwctrl_init();
        let raw = &(*core::ptr::addr_of!(phy_param)).raw;
        assert_ne!(pf.phy_status_bits & 0x0010_0000, 0);
        assert_ne!(raw[0x16f], 0x5a);
        assert_ne!(raw[0x170], 0x5a);
        assert_ne!(raw[0x171], 0x5a);
        assert_ne!(raw[0x172], 0x5a);

        bt_tx_pwctrl_init();
        assert_ne!(pf.phy_status_bits & 0x0000_8000, 0);
        assert_ne!(raw[0x179], 0x5a);
        assert_ne!(raw[0x176], 0x5a);

        let mut cal = EspPhyCalibrationData {
            version: [0; 4],
            mac: [0; 6],
            opaque: [0; 1894],
        };
        let cal_ptr = &mut cal as *mut EspPhyCalibrationData as *mut u8;
        let mut check_buf = [0u8; 96];
        assert_eq!(rf_cal_data_backup(cal_ptr), 0);
        assert_eq!(phy_rfcal_data_check_value(cal_ptr, check_buf.as_mut_ptr(), 0), 0);
        assert_eq!(check_buf[78], raw[0x172]);
        assert_eq!(check_buf[81], raw[0x176]);
        assert_eq!(phy_rfcal_data_check_value(cal_ptr, check_buf.as_mut_ptr(), 1), 0);

        // 3. txiq_cal_init() preserves pbus_dco_tbl[0..4]
        pf.phy_status_bits &= !0x0000_4000;
        pf.pbus_dco_tbl[0] = 0x1111;
        pf.pbus_dco_tbl[1] = 0x2222;
        pf.pbus_dco_tbl[2] = 0x3333;
        pf.pbus_dco_tbl[3] = 0x4444;
        txiq_cal_init();
        assert_ne!(pf.phy_status_bits & 0x0000_4000, 0);
        assert_eq!(pf.pbus_dco_tbl[0], 0x1111);
        assert_eq!(pf.pbus_dco_tbl[1], 0x2222);
        assert_eq!(pf.pbus_dco_tbl[2], 0x3333);
        assert_eq!(pf.pbus_dco_tbl[3], 0x4444);

        // 4. get_tone_sar_dout(0), rxiq_get_mis(0, ...), freq_i2c_write_set(..., 25, ...)
        assert_eq!(get_tone_sar_dout(0), 0);

        let mut mis = [0i8; 2];
        mock_set_reg(0x6000_6148, 0x100);
        mock_set_reg(0x6000_614c, 0x010);
        mock_set_reg(0x6000_6150, 0x010);
        mock_set_reg(0x6000_6154, 0x100);
        rxiq_get_mis(0, mis.as_mut_ptr(), 0);
        rxiq_get_mis(0, mis.as_mut_ptr(), 1);

        let mut wr_en = [0u8; 20];
        let mut block = [0u8; 20];
        let mut reg_addr = [0u8; 20];
        let mut idx0 = [0u8; 20];
        let mut data0 = [0u8; 20];
        let mut idx1 = [0u8; 20];
        let mut data1 = [0u8; 20];
        let mut flag = [0u8; 20];
        for i in 0..20u8 {
            let iu = i as usize;
            wr_en[iu] = i & 1;
            block[iu] = 103;
            reg_addr[iu] = i;
            idx0[iu] = i;
            data0[iu] = 0x10 + i;
            idx1[iu] = i;
            data1[iu] = 0x20 + i;
            flag[iu] = if (i & 1) == 0 { 1 } else { 0 };
        }
        freq_i2c_write_set(
            wr_en.as_ptr(),
            block.as_ptr(),
            reg_addr.as_ptr(),
            idx0.as_ptr(),
            data0.as_ptr(),
            idx1.as_ptr(),
            data1.as_ptr(),
            25,
            flag.as_ptr(),
        );
        assert_eq!((mock_get_reg(0x6000_e0c4) >> 10) & 0x1f, 20);

        reset_phy_param();
    }
}

#[test]
fn test_rx_cal_fixes() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        let rx_mem = [0u32; 46];
        let c_tbl = [0u8; 9];
        let d_tbl = [0u32; 9];
        let e_tbl = [0x0100_0100u32; 16];
        let f_tbl = [0u32; 14];
        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.cur_chan = 1;
        pf.rx_cal_iq[2] = (0x12 << 7) | 0x15;
        let expected_iq: u16 = (0x12 << 6) | 0x15;

        wr_rx_gain_mem(
            0,
            core::ptr::null(),
            c_tbl.as_ptr(),
            d_tbl.as_ptr(),
            e_tbl.as_ptr(),
            f_tbl.as_ptr(),
            1,
            rx_mem.as_ptr(),
        );
        assert_eq!(st().last_gain_mem_idx, 0);
        assert_ne!(st().last_gain_mem_hi, 0);
        assert_eq!(st().last_gain_mem_lo & 0x3, 0);
        assert_eq!((st().last_gain_mem_lo >> 2) & 0x7ff, (expected_iq & 0x7ff) as u32);

        let mut mis = [0i8; 2];
        mock_set_reg(0x6000_6148, 100);
        mock_set_reg(0x6000_614c, 25);
        mock_set_reg(0x6000_6150, 5);
        mock_set_reg(0x6000_6154, 100);
        rxiq_get_mis(2, mis.as_mut_ptr(), 0);
        assert_eq!(mis[0], -3);
        assert_eq!(mis[1], 38);

        mock_set_reg(0x6000_614c, 5);
        mock_set_reg(0x6000_6150, 25);
        rxiq_get_mis(2, mis.as_mut_ptr(), 0);
        assert_eq!(mis[0], 4);
        assert_eq!(mis[1], 38);

        reset_phy_param();
    }
}

#[test]
fn test_txiq_cover_and_bt_tx_gain() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        reset_phy_param();
        mmio_reset_s3();
        init_mock_rom();
        phy_get_romfunc_addr();

        let pf = &mut (*core::ptr::addr_of_mut!(phy_param)).fields;
        pf.pwdet_ref_da = 100;
        pf.pwdet_ref_dc = 300;
        st().mock_txiq_plant_en = 1;
        st().mock_txiq_bias_g = 4;
        st().mock_txiq_bias_p = 4;
        let mut iq_out = [0i8; 2];
        txiq_cover(80, 128, iq_out.as_mut_ptr());
        assert!(iq_out[0] < 0 && iq_out[0] > -15);
        assert!(iq_out[1] < 0 && iq_out[1] > -15);

        st().mock_txiq_bias_g = -4;
        st().mock_txiq_bias_p = -4;
        txiq_cover(80, 128, iq_out.as_mut_ptr());
        assert!(iq_out[0] > 0 && iq_out[0] < 15);
        assert!(iq_out[1] > 0 && iq_out[1] < 15);

        st().mock_txiq_plant_en = 0;
        let mut d = [0u8; 18];
        let mut e = [0u16; 18];
        let mut f = [0i16; 18];
        for i in 0..18u8 {
            d[i as usize] = i * 2;
            e[i as usize] = 0x20 + (i as u16);
            f[i as usize] = 20 + (i as i16) * 4;
        }
        let a_zero = [0u8; 4];
        let a_bias = [0u8, 12, 0, 0];
        let mut g0 = [0u8; 16];
        let mut h0 = [0u8; 16];
        let mut g1 = [0u8; 16];
        let mut h1 = [0u8; 16];
        ram_bt_get_tx_gain(
            a_zero.as_ptr(),
            20,
            40,
            d.as_ptr(),
            e.as_ptr(),
            f.as_ptr(),
            g0.as_mut_ptr(),
            h0.as_mut_ptr(),
            0,
            4,
            0,
        );
        ram_bt_get_tx_gain(
            a_bias.as_ptr(),
            20,
            40,
            d.as_ptr(),
            e.as_ptr(),
            f.as_ptr(),
            g1.as_mut_ptr(),
            h1.as_mut_ptr(),
            0,
            4,
            0,
        );
        assert!(g0 != g1 || h0 != h1);

        reset_phy_param();
    }
}

#[test]
fn test_rx_gain_force_and_fft_scale() {
    let _g = TEST_LOCK.lock().unwrap();
    unsafe {
        mmio_reset_s3();
        // Default max gain when hardware register is 0 -> 80
        assert_eq!(phy_s3_get_max_rx_gain(), 80);

        mock_set_reg(PHY_S3_BB_RX_GAIN_CTRL_REG, 76 << PHY_S3_RX_GAIN_MAX_SHIFT);
        assert_eq!(phy_s3_get_max_rx_gain(), 76);

        mock_set_reg(PHY_S3_BB_RX_GAIN_LIVE_REG, 42);
        phy_s3_force_rx_gain(false, 0);
        assert_eq!(phy_s3_get_rx_gain(), 42);
        assert!(!phy_s3_is_rx_gain_forced(core::ptr::null_mut()));

        // Clamp above max_gain (76)
        phy_s3_force_rx_gain(true, 99);
        let mut out_idx = 0u8;
        assert!(phy_s3_is_rx_gain_forced(&mut out_idx));
        assert_eq!(out_idx, 76);
        assert_eq!(phy_s3_get_rx_gain(), 76);
        let ctrl = mock_get_reg(PHY_S3_BB_RX_GAIN_CTRL_REG);
        assert_ne!(ctrl & PHY_S3_RX_GAIN_FORCE_EN_BIT, 0);
        assert_eq!((ctrl & PHY_S3_RX_GAIN_FORCE_MASK) >> PHY_S3_RX_GAIN_FORCE_SHIFT, 76);

        // Clamp below 0
        phy_s3_force_rx_gain(true, -5);
        assert_eq!(phy_s3_get_rx_gain(), 0);

        // FFT scale lock & reapply
        phy_s3_force_fft_scale(true, 0x3a);
        let fft = mock_get_reg(PHY_S3_BB_FFT_SCALE_CTRL_REG);
        assert_ne!(fft & PHY_S3_FFT_SCALE_FORCE_EN_BIT, 0);
        assert_eq!((fft & PHY_S3_FFT_SCALE_VAL_MASK) >> PHY_S3_FFT_SCALE_VAL_SHIFT, 0x3a);

        // Clear hardware regs and verify reapply restores both
        mock_set_reg(PHY_S3_BB_RX_GAIN_CTRL_REG, 76 << PHY_S3_RX_GAIN_MAX_SHIFT);
        mock_set_reg(PHY_S3_BB_FFT_SCALE_CTRL_REG, 0);
        phy_s3_reapply_rx_gain();
        assert_ne!(mock_get_reg(PHY_S3_BB_RX_GAIN_CTRL_REG) & PHY_S3_RX_GAIN_FORCE_EN_BIT, 0);
        assert_ne!(mock_get_reg(PHY_S3_BB_FFT_SCALE_CTRL_REG) & PHY_S3_FFT_SCALE_FORCE_EN_BIT, 0);

        // Disable both locks cleanly
        phy_s3_force_rx_gain(false, 0);
        phy_s3_force_fft_scale(false, 0);
    }
}
