//! ESP32 Mask ROM bindings, peripheral register definitions, and host test mocks.

use core::ffi::c_void;

/* --------------------------------------------------------------------------
 * ESP32 Peripheral Register Addresses (DPORT / FE / AGC / NRX / BB / I2C)
 * -------------------------------------------------------------------------- */

pub const PHY_ESP32_DPORT_WIFI_BB_CFG_REG: u32 = 0x3ff0_0024;
pub const PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG: u32 = 0x3ff0_0028;

pub const PHY_ESP32_FE_BASE: u32 = 0x3ff4_6000;
pub const PHY_ESP32_FE_TX_DIG_GAIN_CTRL: u32 = PHY_ESP32_FE_BASE + 0x0000;
pub const PHY_ESP32_FE_ANT_TX0_CTRL: u32 = PHY_ESP32_FE_BASE + 0x00b0;
pub const PHY_ESP32_FE_ANT_TX1_CTRL: u32 = PHY_ESP32_FE_BASE + 0x00b4;
pub const PHY_ESP32_FE_ANT_BT0_CTRL: u32 = PHY_ESP32_FE_BASE + 0x00b8;
pub const PHY_ESP32_FE_ANT_BT1_CTRL: u32 = PHY_ESP32_FE_BASE + 0x00bc;

pub const PHY_ESP32_ANA_I2C_BASE: u32 = 0x6000_e000;
pub const PHY_ESP32_ANA_CONFIG_REG: u32 = PHY_ESP32_ANA_I2C_BASE + 0x0044;
pub const PHY_ESP32_I2C_BBPLL_MASK: u32 = 1 << 17;
pub const PHY_ESP32_I2C_APLL_MASK: u32 = 1 << 14;
pub const PHY_ESP32_FREQ_MEM_ADDR_REG: u32 = PHY_ESP32_ANA_I2C_BASE + 0x00c4;
pub const PHY_ESP32_FREQ_MEM_RDATA_REG: u32 = PHY_ESP32_ANA_I2C_BASE + 0x00c0;
pub const PHY_ESP32_FREQ_MEM_WDATA_REG: u32 = PHY_ESP32_ANA_I2C_BASE + 0x0148;

pub const PHY_ESP32_BB_AGC_BASE: u32 = 0x3ff5_c000;
pub const PHY_ESP32_BB_AGC_GAIN_CTRL: u32 = PHY_ESP32_BB_AGC_BASE + 0x001c;
pub const PHY_ESP32_BB_AGC_CTRL: u32 = PHY_ESP32_BB_AGC_BASE + 0x0034;
pub const PHY_ESP32_BB_AGC_SAT_GAIN: u32 = PHY_ESP32_BB_AGC_BASE + 0x0064;
pub const PHY_ESP32_BB_AGC_FORCE_OFF: u32 = PHY_ESP32_BB_AGC_BASE + 0x0080;
pub const PHY_ESP32_BB_AGC_ANT_CTRL: u32 = PHY_ESP32_BB_AGC_BASE + 0x011c;
pub const PHY_ESP32_BB_TX_SEED_CTRL: u32 = PHY_ESP32_BB_AGC_BASE + 0x0400;

pub const PHY_ESP32_NRX_BASE: u32 = 0x3ff5_cc00;
pub const PHY_ESP32_BB_BASE: u32 = 0x3ff5_d000;

/* --------------------------------------------------------------------------
 * ESP32 Mask ROM PHY Function Table (verified in esp32.rom.ld)
 *   phy_get_romfuncs    = 0x40004100
 *   rom_phyFuns         = 0x3ffae0c0
 *   g_phyFuns_instance  = 0x3ffae0c4 (0x1ac bytes before g_rom_flashchip)
 * -------------------------------------------------------------------------- */

pub const PHY_ESP32_ROM_PHY_GET_ROMFUNCS_ADDR: u32 = 0x4000_4100;
pub const PHY_ESP32_ROM_PHYFUNS_ADDR: u32 = 0x3ffa_e0c0;
pub const PHY_ESP32_ROM_GFUN_INSTANCE_ADDR: u32 = 0x3ffa_e0c4;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PhyEsp32RomFuncs {
    /// 0x1ac bytes on 32-bit Xtensa: `0x3ffae0c4..0x3ffae26f`.
    pub slots: [*mut c_void; 107],
}

impl PhyEsp32RomFuncs {
    pub const ZEROED: Self = Self {
        slots: [core::ptr::null_mut(); 107],
    };
}

#[cfg(target_pointer_width = "32")]
const _: () = assert!(
    core::mem::size_of::<PhyEsp32RomFuncs>() == 0x1ac,
    "ESP32 g_phyFuns_instance span must be 0x1ac bytes"
);

/* --------------------------------------------------------------------------
 * ESP32 Open-Source PHY State Structure
 * -------------------------------------------------------------------------- */

pub const PHY_ESP32_CAL_DATA_VERSION: u32 = 0x101;
pub const PHY_ESP32_DIG_REG_COUNT: usize = 21;
pub const PHY_ESP32_CAL_MAGIC: u32 = 0x3250_4859; // "2PHY"

pub const ESP32_DEFAULT_PWR_LIMIT: [u8; 14] = [
    80, 80, 80, 76, 76, 72, 76, 72, 72, 68, 74, 70, 70, 66,
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PhyEsp32State {
    pub rom_funcs: *mut PhyEsp32RomFuncs,
    pub cur_chan: u8,
    /// `0` = 20 MHz, `1` = 40 MHz above, `0xff` (`-1`) = 40 MHz below.
    pub cur_bw: u8,
    /// `0` = 40 MHz, `1` = 26 MHz, `2` = 32 MHz.
    pub xtal_freq: u8,
    pub combo_module: u8,
    pub wifi_only: bool,
    pub cal_done: bool,
    pub rf_enabled: bool,
    pub most_tpw: i8,
    pub freq_offset: i16,
    pub noisefloor: i16,
    pub vdd33: u16,
    pub tx_pwr_limit: [u8; 14],
    pub txcap_tbl: [u8; 9],
    pub tx_pwr_cal_out: [u8; 14],
    pub rxiq_mis: [i8; 2],
    pub txiq_mis: [i8; 2],
    pub txdc_cal: [i16; 4],
    pub pbus_dco_tbl: [u16; 16],
    pub rx_gain_mem: [u32; 32],
}

impl PhyEsp32State {
    pub const DEFAULT: Self = Self {
        rom_funcs: core::ptr::null_mut(),
        cur_chan: 1,
        cur_bw: 0,
        xtal_freq: 0,
        combo_module: 0,
        wifi_only: false,
        cal_done: false,
        rf_enabled: false,
        most_tpw: 80,
        freq_offset: 0,
        noisefloor: -384,
        vdd33: 3300,
        tx_pwr_limit: ESP32_DEFAULT_PWR_LIMIT,
        txcap_tbl: [0; 9],
        tx_pwr_cal_out: [0; 14],
        rxiq_mis: [0; 2],
        txiq_mis: [0; 2],
        txdc_cal: [0; 4],
        pbus_dco_tbl: [0; 16],
        rx_gain_mem: [0; 32],
    };
}

/// ROM delay primitive routed through `openmac-idf-sys`.
pub use openmac_idf_sys::rtos::delay_us as ets_delay_us;

/* --------------------------------------------------------------------------
 * Xtensa / bare-metal external Mask ROM & esp_phy hook declarations
 * -------------------------------------------------------------------------- */

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    pub static mut rom_phyFuns: *mut PhyEsp32RomFuncs;
    pub static mut g_phyFuns_instance: PhyEsp32RomFuncs;

    pub fn phy_get_romfuncs() -> *mut PhyEsp32RomFuncs;

    /* AGC & CCA */
    pub fn rom_phy_disable_agc();
    pub fn rom_phy_enable_agc();
    pub fn rom_disable_agc();
    pub fn rom_enable_agc();
    pub fn rom_phy_disable_cca();
    pub fn rom_phy_enable_cca();

    /* Math, utility, and loopback */
    pub fn rom_pow_usr(a: i32, b: i32) -> u32;
    pub fn rom_set_loopback_gain(a: u8, b: u16, c: u8);
    pub fn rom_set_cal_rxdc(a: u8, b: u8, c: u8);
    pub fn rom_loopback_mode_en(en: u8);
    pub fn rom_get_data_sat(val: i32, max_val: i32, min_val: i32) -> i32;
    pub fn rom_abs_temp(t: i32) -> i32;
    pub fn rom_linear_to_db(val: i32, shift: u8) -> i32;
    pub fn rom_mhz2ieee(freq_mhz: u16) -> u8;

    /* PBUS, gain memory, and clocks */
    pub fn rom_set_pbus_mem();
    pub fn rom_write_gain_mem(a: u32, b: u32, idx: u8);
    pub fn rom_rx_gain_force(en: u8, gain: u8);
    pub fn rom_set_txclk_en(en: u8);
    pub fn rom_set_rxclk_en(en: u8);
    pub fn rom_pbus_force_mode(en: u8);
    pub fn rom_pbus_rd_addr(a: u8, b: u8) -> u16;
    pub fn rom_pbus_rd_shift(a: u8, b: u8) -> u16;
    pub fn rom_pbus_force_test(bus_id: u8, bus_en: u8, val: u16) -> u16;
    pub fn rom_pbus_rd(a: u8, b: u8) -> u16;
    pub fn rom_pbus_debugmode();
    pub fn rom_pbus_workmode();
    pub fn rom_pbus_set_rxgain(gain: u16);
    pub fn rom_pbus_xpd_rx_off();
    pub fn rom_pbus_xpd_rx_on(en: u8);
    pub fn rom_pbus_xpd_tx_off();
    pub fn rom_pbus_xpd_tx_on(a: u16, b: u16);
    pub fn rom_pbus_set_dco(dco: *const u16);

    /* Tones, baseband, HT20/HT40, spur, noise floor, and backup */
    pub fn rom_start_tx_tone_step(
        en0: u8,
        freq0: i16,
        gain0: u8,
        en1: u8,
        freq1: i16,
        gain1: u8,
    );
    pub fn rom_start_tx_tone(
        en0: u8,
        freq0_khz: i16,
        gain0: u8,
        en1: u8,
        freq1_khz: i16,
        gain1: u8,
    );
    pub fn rom_stop_tx_tone(mode: u8);
    pub fn rom_clk_force_on_vit(en: u8);
    pub fn rom_bb_rx_ht20_cen_bcov_en(en: u8);
    pub fn rom_bb_tx_ht20_cen(en: u8);
    pub fn rom_spur_reg_write_one_tone(freq: u16, coef: u16);
    pub fn rom_spur_coef_cfg(
        chan: u8,
        bw: i8,
        a: u8,
        b: u8,
        c: u16,
        d: u16,
        e: u8,
    ) -> i32;
    pub fn rom_bb_wdg_test_en(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8);
    pub fn rom_bb_bss_cbw40_dig(cbw40: u8) -> u8;
    pub fn rom_bb_bss_bw_40_en(en: u8);
    pub fn rom_cbw2040_cfg(cbw40: u8);
    pub fn rom_noise_floor_auto_set();
    pub fn rom_phy_get_noisefloor() -> i16;
    pub fn rom_check_noise_floor() -> i16;
    pub fn rom_set_noise_floor(nf: i16) -> u8;
    pub fn rom_chip_v7_rx_rifs_en(en: u8);
    pub fn rom_rtc_mem_backup(backup_en: u8, mem: *mut u32);
    pub fn rom_rtc_mem_recovery(rec_en: u8, mem: *mut u32);
    pub fn rom_gen_rx_gain_table(
        rx_mem: *mut u32,
        max_gain: u8,
        t1: *const u8,
        t2: *const u8,
        t3: *const u8,
        len: u8,
        print_en: u8,
    ) -> u8;

    /* Analogue I2C */
    pub fn rom_chip_i2c_readReg(block: u8, host_id: u8, reg_addr: u8) -> u8;
    pub fn rom_i2c_readReg(block: u8, host_id: u8, reg_addr: u8) -> u8;
    pub fn rom_chip_i2c_writeReg(block: u8, host_id: u8, reg_addr: u8, data: u8);
    pub fn rom_i2c_writeReg(block: u8, host_id: u8, reg_addr: u8, data: u8);
    pub fn rom_i2c_readReg_Mask(
        block: u8,
        host_id: u8,
        reg_addr: u8,
        msb: u8,
        lsb: u8,
    ) -> u8;
    pub fn rom_i2c_writeReg_Mask(
        block: u8,
        host_id: u8,
        reg_addr: u8,
        msb: u8,
        lsb: u8,
        data: u8,
    );

    /* RFPLL & frequency synthesis */
    pub fn rom_rfpll_reset();
    pub fn rom_restart_cal();
    pub fn rom_write_rfpll_sdm(sdm: *const u8);
    pub fn rom_wait_rfpll_cal_end();
    pub fn rom_rfpll_set_freq(freq: u16, xtal_freq: u8, off: i16, sdm_out: *mut i8);
    pub fn rom_set_channel_freq(chan: i8, bw: u8, off: i16);
    pub fn rom_phy_freq_correct(en: u8, offset: i16);
    pub fn rom_set_rf_freq_offset(xtal_freq: u8, freq: u16, off: i16);

    /* Chip v7 init, TX/RX gain, IQ, DC, TXCAP, and power control */
    pub fn rom_chip_v7_rx_init();
    pub fn rom_chip_v7_tx_init();
    pub fn rom_chip_v7_bt_init();
    pub fn rom_txbbgain_to_index(gain: u16) -> u16;
    pub fn rom_index_to_txbbgain(idx: u8) -> u16;
    pub fn rom_txdc_cal_init(a: *mut u16, b: u16, c: u16, d: u8);
    pub fn rom_txdc_cal_v70(out: *mut i16);
    pub fn rom_en_pwdet();
    pub fn rom_txcal_work_mode();
    pub fn rom_txiq_set_reg(val: i8, phase_en: u8) -> i8;
    pub fn rom_read_sar_dout(out: *mut u16);
    pub fn rom_get_fm_sar_dout(sig: *mut i16, ref_val: *mut i16) -> u16;
    pub fn rom_txtone_linear_pwr() -> i32;
    pub fn rom_txiq_get_mis_pwr(a: u8, b: u8, freq: i16, p0: *mut i16, p1: *mut i16);
    pub fn rom_txiq_cover(gain: u8, freq: i16, iq_out: *mut i8);
    pub fn rom_iq_est_enable(a: u8, b: u16);
    pub fn rom_iq_est_disable();
    pub fn rom_dc_iq_est(a: u8, b: u16, out: *mut i32);
    pub fn rom_pbus_rx_dco_cal(a: u16, b: *mut c_void, c: u16, d: u8, e: u8);
    pub fn rom_rxiq_get_mis(a: u8, out: *mut i8, print_en: u8);
    pub fn rom_rxiq_set_reg(val: i8, phase_en: u8) -> i8;
    pub fn rom_rxiq_cover_mg_mp(a: u8, out_g: *mut i8, out_p: *mut i8, print_en: u8);
    pub fn rom_rfcal_rxiq(a: u8, b: i16, c: u8, d: *mut i8, e: u8);
    pub fn rom_get_rfcal_rxiq_data(freq: i16, gain: u8, print_en: u8) -> u16;
    pub fn rom_set_chan_cal_interp(tbl: *const i8, chan: u8) -> i8;
    pub fn rom_set_txcap_reg(txcap_tbl: *const u8, chan: u8);
    pub fn rom_rfcal_txcap(a: u8, b: u8, c: u8, d: *mut u8);
    pub fn rom_get_power_db(val: u16) -> i32;
    pub fn rom_meas_tone_pwr_db() -> i32;
    pub fn rom_rfcal_pwrctrl(
        freq: u8,
        target_tbl: *mut u8,
        count: u8,
        d: u8,
        out: *mut u8,
        ref_vdd: u16,
        g: i8,
        print_en: u8,
    );
    pub fn rom_tx_atten_set_interp(a: u8, b: u8);
    pub fn rom_target_power_add_backoff(a: u8, b: u8, c: i8);
    pub fn rom_get_rf_gain_qdb(idx: u8) -> i16;
    pub fn rom_correct_rf_ana_gain(a: u8, b: u8);
    pub fn rom_phy_get_vdd33() -> u16;
    pub fn rom_get_sar_dout(out: *mut u16);
    pub fn rom_get_pwctrl_correct(a: i32, b: i32, c: i32, d: i32) -> i32;
    pub fn rom_tx_pwctrl_bg_init();

    /* Open-source esp_phy hooks */
    pub fn phy_i2c_enter_critical();
    pub fn phy_i2c_exit_critical();
    pub fn phy_set_pwdet_power(en: bool);
    pub fn phy_set_tsens_power(en: bool);
    pub fn phy_enter_critical() -> u32;
    pub fn phy_exit_critical(level: u32);
}

/* --------------------------------------------------------------------------
 * Host test mock ROM table & call counters
 * -------------------------------------------------------------------------- */

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod host_mock {
    use core::ffi::c_void;
    use std::sync::Mutex;

    use super::PhyEsp32RomFuncs;

    #[allow(non_upper_case_globals)]
    pub static mut rom_phyFuns: *mut PhyEsp32RomFuncs = core::ptr::null_mut();
    #[allow(non_upper_case_globals)]
    pub static mut g_phyFuns_instance: PhyEsp32RomFuncs = PhyEsp32RomFuncs::ZEROED;
    static mut MOCK_ROM: PhyEsp32RomFuncs = PhyEsp32RomFuncs::ZEROED;

    #[derive(Clone, Copy, Debug)]
    pub struct MockState {
        pub agc_disable_calls: u32,
        pub agc_enable_calls: u32,
        pub rfpll_reset_calls: u32,
        pub wait_rfpll_calls: u32,
        pub pbus_mem_calls: u32,
        pub rx_init_calls: u32,
        pub tx_init_calls: u32,
        pub bt_init_calls: u32,
        pub xpd_tx_off_calls: u32,
        pub xpd_rx_off_calls: u32,
        pub full_cal_steps: u32,
        pub rtc_backup_calls: u32,
        pub rtc_recovery_calls: u32,
        pub i2c_crit_depth: u32,
        pub crit_depth: u32,
        pub last_chan_freq: i8,
        pub last_spur_bw: i8,
        pub last_cbw40_dig: u8,
        pub last_cbw40_en: u8,
        pub last_cbw2040_cfg: u8,
        pub last_rx_ht20_cen: u8,
        pub last_tx_ht20_cen: u8,
        pub last_backoff: i8,
        pub last_backoff_chan: u8,
        pub pwdet_power: bool,
        pub tsens_power: bool,
        pub last_noisefloor_written: i16,
        pub last_txiq_reg: [i8; 2],
        pub last_rxiq_reg: [i8; 2],
        pub i2c_regs: [[u8; 32]; 16],
        pub mock_vdd33: u16,
        pub mock_noisefloor: i16,
        pub mock_pwctrl_corr: i32,
    }

    impl MockState {
        pub const fn new() -> Self {
            Self {
                agc_disable_calls: 0,
                agc_enable_calls: 0,
                rfpll_reset_calls: 0,
                wait_rfpll_calls: 0,
                pbus_mem_calls: 0,
                rx_init_calls: 0,
                tx_init_calls: 0,
                bt_init_calls: 0,
                xpd_tx_off_calls: 0,
                xpd_rx_off_calls: 0,
                full_cal_steps: 0,
                rtc_backup_calls: 0,
                rtc_recovery_calls: 0,
                i2c_crit_depth: 0,
                crit_depth: 0,
                last_chan_freq: 0,
                last_spur_bw: 0,
                last_cbw40_dig: 0,
                last_cbw40_en: 0,
                last_cbw2040_cfg: 0,
                last_rx_ht20_cen: 0,
                last_tx_ht20_cen: 0,
                last_backoff: 0,
                last_backoff_chan: 0,
                pwdet_power: false,
                tsens_power: false,
                last_noisefloor_written: 0,
                last_txiq_reg: [0; 2],
                last_rxiq_reg: [0; 2],
                i2c_regs: [[0; 32]; 16],
                mock_vdd33: 3250,
                mock_noisefloor: -360,
                mock_pwctrl_corr: 4,
            }
        }
    }

    static MOCK: Mutex<MockState> = Mutex::new(MockState::new());

    fn with_mock<R>(f: impl FnOnce(&mut MockState) -> R) -> R {
        let mut guard = MOCK.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub fn reset() {
        with_mock(|m| {
            *m = MockState::new();
        });
        unsafe {
            MOCK_ROM = PhyEsp32RomFuncs::ZEROED;
            g_phyFuns_instance = PhyEsp32RomFuncs::ZEROED;
            rom_phyFuns = core::ptr::null_mut();
        }
    }

    pub fn snapshot() -> MockState {
        with_mock(|m| *m)
    }

    pub fn set_vdd33(v: u16) {
        with_mock(|m| m.mock_vdd33 = v);
    }

    pub fn set_noisefloor(nf: i16) {
        with_mock(|m| m.mock_noisefloor = nf);
    }

    pub fn set_pwctrl_corr(corr: i32) {
        with_mock(|m| m.mock_pwctrl_corr = corr);
    }

    pub fn set_last_backoff(val: i8) {
        with_mock(|m| m.last_backoff = val);
    }

    pub fn mock_rom_ptr() -> *mut PhyEsp32RomFuncs {
        core::ptr::addr_of_mut!(MOCK_ROM)
    }

    pub fn g_phy_funs_instance_ptr() -> *mut PhyEsp32RomFuncs {
        core::ptr::addr_of_mut!(g_phyFuns_instance)
    }

    pub fn rom_phy_funs_ptr() -> *mut PhyEsp32RomFuncs {
        unsafe { rom_phyFuns }
    }

    pub unsafe fn phy_get_romfuncs() -> *mut PhyEsp32RomFuncs {
        core::ptr::addr_of_mut!(MOCK_ROM)
    }

    pub unsafe fn phy_i2c_enter_critical() {
        with_mock(|m| m.i2c_crit_depth += 1);
    }

    pub unsafe fn phy_i2c_exit_critical() {
        with_mock(|m| {
            assert!(m.i2c_crit_depth > 0);
            m.i2c_crit_depth -= 1;
        });
    }

    pub unsafe fn phy_enter_critical() -> u32 {
        with_mock(|m| m.crit_depth += 1);
        0x42
    }

    pub unsafe fn phy_exit_critical(level: u32) {
        assert_eq!(level, 0x42);
        with_mock(|m| {
            assert!(m.crit_depth > 0);
            m.crit_depth -= 1;
        });
    }

    pub unsafe fn phy_set_pwdet_power(en: bool) {
        with_mock(|m| m.pwdet_power = en);
    }

    pub unsafe fn phy_set_tsens_power(en: bool) {
        with_mock(|m| m.tsens_power = en);
    }

    pub unsafe fn rom_phy_disable_agc() {
        with_mock(|m| m.agc_disable_calls += 1);
    }

    pub unsafe fn rom_phy_enable_agc() {
        with_mock(|m| m.agc_enable_calls += 1);
    }

    pub unsafe fn rom_set_pbus_mem() {
        with_mock(|m| m.pbus_mem_calls += 1);
    }

    pub unsafe fn rom_chip_v7_rx_init() {
        with_mock(|m| m.rx_init_calls += 1);
    }

    pub unsafe fn rom_chip_v7_tx_init() {
        with_mock(|m| m.tx_init_calls += 1);
    }

    pub unsafe fn rom_chip_v7_bt_init() {
        with_mock(|m| m.bt_init_calls += 1);
    }

    pub unsafe fn rom_tx_pwctrl_bg_init() {
        with_mock(|m| m.full_cal_steps += 1);
    }

    pub unsafe fn rom_noise_floor_auto_set() {
        with_mock(|m| m.full_cal_steps += 1);
    }

    pub unsafe fn rom_pbus_debugmode() {}
    pub unsafe fn rom_pbus_workmode() {}

    pub unsafe fn rom_pbus_xpd_tx_off() {
        with_mock(|m| m.xpd_tx_off_calls += 1);
    }

    pub unsafe fn rom_pbus_xpd_rx_off() {
        with_mock(|m| m.xpd_rx_off_calls += 1);
    }

    pub unsafe fn rom_pbus_set_dco(_dco: *const u16) {}

    pub unsafe fn rom_pbus_rx_dco_cal(
        _a: u16,
        _b: *mut c_void,
        _c: u16,
        _d: u8,
        _e: u8,
    ) {
        with_mock(|m| m.full_cal_steps += 1);
    }

    pub unsafe fn rom_set_cal_rxdc(_a: u8, _b: u8, _c: u8) {}

    pub unsafe fn rom_phy_get_vdd33() -> u16 {
        with_mock(|m| m.mock_vdd33)
    }

    pub unsafe fn rom_phy_get_noisefloor() -> i16 {
        with_mock(|m| m.mock_noisefloor)
    }

    pub unsafe fn rom_check_noise_floor() -> i16 {
        with_mock(|m| m.mock_noisefloor)
    }

    pub unsafe fn rom_set_noise_floor(nf: i16) -> u8 {
        with_mock(|m| m.last_noisefloor_written = nf);
        0
    }

    #[allow(non_snake_case)]
    pub unsafe fn rom_i2c_readReg(block: u8, _host_id: u8, reg_addr: u8) -> u8 {
        with_mock(|m| {
            if (96..112).contains(&block) && reg_addr < 32 {
                m.i2c_regs[(block - 96) as usize][reg_addr as usize]
            } else {
                0
            }
        })
    }

    #[allow(non_snake_case)]
    pub unsafe fn rom_i2c_writeReg(block: u8, _host_id: u8, reg_addr: u8, data: u8) {
        with_mock(|m| {
            if (96..112).contains(&block) && reg_addr < 32 {
                m.i2c_regs[(block - 96) as usize][reg_addr as usize] = data;
            }
        });
    }

    #[allow(non_snake_case)]
    pub unsafe fn rom_i2c_readReg_Mask(
        block: u8,
        host_id: u8,
        reg_addr: u8,
        msb: u8,
        lsb: u8,
    ) -> u8 {
        let v = rom_i2c_readReg(block, host_id, reg_addr);
        let width = msb.wrapping_sub(lsb).wrapping_add(1);
        let mask: u8 = if width >= 8 { 0xff } else { (1u8 << width) - 1 };
        (v >> lsb) & mask
    }

    #[allow(non_snake_case)]
    pub unsafe fn rom_i2c_writeReg_Mask(
        block: u8,
        host_id: u8,
        reg_addr: u8,
        msb: u8,
        lsb: u8,
        data: u8,
    ) {
        let cur = rom_i2c_readReg(block, host_id, reg_addr);
        let width = msb.wrapping_sub(lsb).wrapping_add(1);
        let mask: u8 = if width >= 8 {
            0xff
        } else {
            ((1u8 << width) - 1) << lsb
        };
        let next = (cur & !mask) | ((data << lsb) & mask);
        rom_i2c_writeReg(block, host_id, reg_addr, next);
    }

    pub unsafe fn rom_rtc_mem_backup(_backup_en: u8, mem: *mut u32) {
        with_mock(|m| m.rtc_backup_calls += 1);
        if !mem.is_null() {
            *mem.add(0) = 0xdead_0001;
            *mem.add(1) = 0xdead_0002;
        }
    }

    pub unsafe fn rom_rtc_mem_recovery(_rec_en: u8, _mem: *mut u32) {
        with_mock(|m| m.rtc_recovery_calls += 1);
    }

    pub unsafe fn rom_rfpll_reset() {
        with_mock(|m| m.rfpll_reset_calls += 1);
    }

    pub unsafe fn rom_wait_rfpll_cal_end() {
        with_mock(|m| m.wait_rfpll_calls += 1);
    }

    pub unsafe fn rom_set_channel_freq(chan: i8, _bw: u8, _off: i16) {
        with_mock(|m| m.last_chan_freq = chan);
    }

    pub unsafe fn rom_bb_bss_cbw40_dig(cbw40: u8) -> u8 {
        with_mock(|m| m.last_cbw40_dig = cbw40);
        cbw40
    }

    pub unsafe fn rom_bb_bss_bw_40_en(en: u8) {
        with_mock(|m| m.last_cbw40_en = en);
    }

    pub unsafe fn rom_cbw2040_cfg(cbw40: u8) {
        with_mock(|m| m.last_cbw2040_cfg = cbw40);
    }

    pub unsafe fn rom_bb_rx_ht20_cen_bcov_en(en: u8) {
        with_mock(|m| m.last_rx_ht20_cen = en);
    }

    pub unsafe fn rom_bb_tx_ht20_cen(en: u8) {
        with_mock(|m| m.last_tx_ht20_cen = en);
    }

    pub unsafe fn rom_set_txcap_reg(_txcap_tbl: *const u8, _chan: u8) {}
    pub unsafe fn rom_tx_atten_set_interp(_a: u8, _b: u8) {}

    pub unsafe fn rom_spur_coef_cfg(
        _chan: u8,
        bw: i8,
        _a: u8,
        _b: u8,
        _c: u16,
        _d: u16,
        _e: u8,
    ) -> i32 {
        with_mock(|m| m.last_spur_bw = bw);
        0
    }

    pub unsafe fn rom_mhz2ieee(freq_mhz: u16) -> u8 {
        if freq_mhz == 2484 {
            return 14;
        }
        if (2412..=2472).contains(&freq_mhz) && ((freq_mhz - 2407) % 5) == 0 {
            return ((freq_mhz - 2407) / 5) as u8;
        }
        0
    }

    pub unsafe fn rom_get_pwctrl_correct(_a: i32, _b: i32, _c: i32, _d: i32) -> i32 {
        with_mock(|m| m.mock_pwctrl_corr)
    }

    pub unsafe fn rom_get_data_sat(val: i32, max_val: i32, min_val: i32) -> i32 {
        if val > max_val {
            max_val
        } else if val < min_val {
            min_val
        } else {
            val
        }
    }

    pub unsafe fn rom_target_power_add_backoff(a: u8, _b: u8, c: i8) {
        with_mock(|m| {
            m.last_backoff_chan = a;
            m.last_backoff = c;
        });
    }

    pub unsafe fn rom_txdc_cal_init(a: *mut u16, _b: u16, _c: u16, _d: u8) {
        for i in 0..16usize {
            *a.add(i) = 0x100u16 + i as u16;
        }
    }

    pub unsafe fn rom_txdc_cal_v70(out: *mut i16) {
        for i in 0..4usize {
            *out.add(i) = -10i16 + (i as i16) * 5;
        }
    }

    pub unsafe fn rom_txiq_cover(_gain: u8, _freq: i16, iq_out: *mut i8) {
        *iq_out.add(0) = -3;
        *iq_out.add(1) = 4;
    }

    pub unsafe fn rom_txiq_set_reg(val: i8, phase_en: u8) -> i8 {
        with_mock(|m| m.last_txiq_reg[if phase_en != 0 { 1 } else { 0 }] = val);
        val
    }

    pub unsafe fn rom_txcal_work_mode() {}

    pub unsafe fn rom_rfcal_txcap(_a: u8, _b: u8, _c: u8, d: *mut u8) {
        for i in 0..9usize {
            *d.add(i) = 4u8 + i as u8;
        }
    }

    pub unsafe fn rom_en_pwdet() {}

    pub unsafe fn rom_rfcal_pwrctrl(
        _freq: u8,
        _target_tbl: *mut u8,
        count: u8,
        _d: u8,
        out: *mut u8,
        _ref_vdd: u16,
        _g: i8,
        _print_en: u8,
    ) {
        for i in 0..(count as usize) {
            *out.add(i) = 40u8 + i as u8;
        }
    }

    pub unsafe fn rom_rfcal_rxiq(_a: u8, _b: i16, _c: u8, d: *mut i8, _e: u8) {
        *d.add(0) = 2;
        *d.add(1) = -2;
    }

    pub unsafe fn rom_rxiq_set_reg(val: i8, phase_en: u8) -> i8 {
        with_mock(|m| m.last_rxiq_reg[if phase_en != 0 { 1 } else { 0 }] = val);
        val
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub use host_mock::{
    g_phyFuns_instance, phy_enter_critical, phy_exit_critical, phy_get_romfuncs,
    phy_i2c_enter_critical, phy_i2c_exit_critical, phy_set_pwdet_power, phy_set_tsens_power,
    rom_bb_bss_bw_40_en, rom_bb_bss_cbw40_dig, rom_bb_rx_ht20_cen_bcov_en, rom_bb_tx_ht20_cen,
    rom_cbw2040_cfg, rom_check_noise_floor, rom_chip_v7_bt_init, rom_chip_v7_rx_init,
    rom_chip_v7_tx_init, rom_en_pwdet, rom_get_data_sat, rom_get_pwctrl_correct, rom_i2c_readReg,
    rom_i2c_readReg_Mask, rom_i2c_writeReg, rom_i2c_writeReg_Mask, rom_mhz2ieee,
    rom_noise_floor_auto_set, rom_pbus_debugmode, rom_pbus_rx_dco_cal, rom_pbus_set_dco,
    rom_pbus_workmode, rom_pbus_xpd_rx_off, rom_pbus_xpd_tx_off, rom_phyFuns,
    rom_phy_disable_agc, rom_phy_enable_agc, rom_phy_get_noisefloor, rom_phy_get_vdd33,
    rom_rfcal_pwrctrl, rom_rfcal_rxiq, rom_rfcal_txcap, rom_rfpll_reset, rom_rtc_mem_backup,
    rom_rtc_mem_recovery, rom_rxiq_set_reg, rom_set_cal_rxdc, rom_set_channel_freq,
    rom_set_noise_floor, rom_set_pbus_mem, rom_set_txcap_reg, rom_spur_coef_cfg,
    rom_target_power_add_backoff, rom_tx_atten_set_interp, rom_tx_pwctrl_bg_init,
    rom_txcal_work_mode, rom_txdc_cal_init, rom_txdc_cal_v70, rom_txiq_cover, rom_txiq_set_reg,
    rom_wait_rfpll_cal_end,
};
