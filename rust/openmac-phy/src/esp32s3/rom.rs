//! ESP32-S3 Mask ROM PHY function table, `phy_param` DRAM state block, and
//! external ROM / ESP-IDF hook bindings.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use core::ffi::c_void;
use core::mem::{offset_of, size_of};

/// ESP32-S3 Mask ROM PHY function table (`phy_get_romfuncs()` at `0x40005c58`).
/// Layout matches `g_phyFuns_instance` (`0x3fcef3d8`, 165 slots, `0x000..0x290`).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct PhyRomFuncs {
    pub disable_agc: Option<unsafe extern "C" fn()>,                                                  // 0x000
    pub enable_agc: Option<unsafe extern "C" fn()>,                                                   // 0x004
    pub disable_wifi_agc: Option<unsafe extern "C" fn()>,                                             // 0x008
    pub enable_wifi_agc: Option<unsafe extern "C" fn()>,                                              // 0x00c
    pub phy_disable_cca: Option<unsafe extern "C" fn()>,                                              // 0x010
    pub phy_enable_cca: Option<unsafe extern "C" fn()>,                                               // 0x014
    pub pow_usr: Option<unsafe extern "C" fn(a: i32, b: i32) -> u32>,                                 // 0x018
    pub set_loopback_gain: Option<unsafe extern "C" fn(a: u8, b: u16, c: u8)>,                        // 0x01c
    pub set_cal_rxdc: Option<unsafe extern "C" fn(a: u8, b: u8, c: u8)>,                              // 0x020
    pub loopback_mode_en: Option<unsafe extern "C" fn(en: u8)>,                                       // 0x024
    pub get_data_sat: Option<unsafe extern "C" fn(val: i32, max_val: i32, min_val: i32) -> i32>,      // 0x028
    pub write_gain_mem: Option<unsafe extern "C" fn(a: u32, b: u32, idx: u8)>,                        // 0x02c
    pub bt_index_to_bb: Option<unsafe extern "C" fn(idx: u8) -> u8>,                                  // 0x030
    pub bt_bb_to_index: Option<unsafe extern "C" fn(bb: u8) -> u8>,                                   // 0x034
    pub get_bbgain_db: Option<unsafe extern "C" fn(idx: u8) -> i16>,                                  // 0x038
    pub set_tx_dig_gain: Option<unsafe extern "C" fn(force_en: u8, gain: u16)>,                       // 0x03c
    pub rx_gain_force: Option<unsafe extern "C" fn(en: u8, gain: u8)>,                                // 0x040
    pub set_txclk_en: Option<unsafe extern "C" fn(en: u8)>,                                           // 0x044
    pub set_rxclk_en: Option<unsafe extern "C" fn(en: u8)>,                                           // 0x048
    pub spur_reg_write_one_tone: Option<unsafe extern "C" fn(freq: u16, coef: u16)>,                  // 0x04c
    pub spur_cal: Option<unsafe extern "C" fn(a: u16, b: u8, c: u16, d: u8) -> i32>,                  // 0x050
    pub spur_coef_cfg: Option<
        unsafe extern "C" fn(chan: u8, bw: i8, a: u8, b: u8, c: u16, d: u16, e: u8) -> i32,
    >, // 0x054
    pub bb_wdg_test_en: Option<unsafe extern "C" fn(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8)>,       // 0x058
    pub mhz2ieee: Option<unsafe extern "C" fn(freq_mhz: u16) -> u8>,                                  // 0x05c
    pub bb_bss_cbw40_dig: Option<unsafe extern "C" fn(cbw40: u8) -> u8>,                              // 0x060
    pub cbw2040_cfg: Option<unsafe extern "C" fn(cbw40: u8)>,                                         // 0x064
    pub mac_tx_chan_offset: Option<unsafe extern "C" fn(chan_off: u8) -> u8>,                         // 0x068
    pub bb_bss_cbw40: Option<unsafe extern "C" fn(chan_off: i8)>,                                     // 0x06c
    pub noise_floor_auto_set: Option<unsafe extern "C" fn()>,                                         // 0x070
    pub phy_get_noisefloor: Option<unsafe extern "C" fn() -> i16>,                                    // 0x074
    pub check_noise_floor: Option<unsafe extern "C" fn() -> i16>,                                     // 0x078
    pub read_hw_noisefloor: Option<unsafe extern "C" fn() -> i16>,                                    // 0x07c
    pub set_noise_floor: Option<unsafe extern "C" fn(nf: i16) -> u8>,                                 // 0x080
    pub set_cca: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                          // 0x084
    pub bb_wdt_rst_enable: Option<unsafe extern "C" fn(en: u8)>,                                      // 0x088
    pub bb_wdt_int_enable: Option<unsafe extern "C" fn(en: u8)>,                                      // 0x08c
    pub bb_wdt_timeout_clear: Option<unsafe extern "C" fn()>,                                         // 0x090
    pub bb_wdt_get_status: Option<unsafe extern "C" fn() -> u32>,                                     // 0x094
    pub phy_byte_to_word: Option<unsafe extern "C" fn(bytes: *const u8) -> u32>,                      // 0x098
    pub tx_paon_set: Option<unsafe extern "C" fn()>,                                                  // 0x09c
    pub i2cmst_reg_init: Option<unsafe extern "C" fn()>,                                              // 0x0a0
    pub iq_corr_enable: Option<unsafe extern "C" fn()>,                                               // 0x0a4
    pub fe_reg_init: Option<unsafe extern "C" fn()>,                                                  // 0x0a8
    pub agc_reg_init: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                     // 0x0ac
    pub bb_reg_init: Option<unsafe extern "C" fn()>,                                                  // 0x0b0
    pub mac_enable_bb: Option<unsafe extern "C" fn()>,                                                // 0x0b4
    pub bb_wdg_cfg: Option<unsafe extern "C" fn()>,                                                   // 0x0b8
    pub force_txon: Option<unsafe extern "C" fn(on: u8)>,                                             // 0x0bc
    pub fe_txrx_reset: Option<unsafe extern "C" fn()>,                                                // 0x0c0
    pub set_rx_comp: Option<unsafe extern "C" fn(chan: u8, b: *const u8, c: *const u8, d: u8)>,       // 0x0c4
    pub set_pbus_reg: Option<unsafe extern "C" fn()>,                                                 // 0x0c8
    pub write_chan_freq: Option<unsafe extern "C" fn(chan: u8)>,                                      // 0x0cc
    pub phy_get_rx_freq: Option<unsafe extern "C" fn(a: u8, b: u8) -> u16>,                           // 0x0d0
    pub phy_xpd_rf: Option<unsafe extern "C" fn()>,                                                   // 0x0d4
    pub set_xpd_sar: Option<unsafe extern "C" fn(en: u8)>,                                            // 0x0d8
    pub txbbgain_to_index: Option<unsafe extern "C" fn(gain: u16) -> u16>,                            // 0x0dc
    pub index_to_txbbgain: Option<unsafe extern "C" fn(idx: u8) -> u16>,                              // 0x0e0
    pub pwdet_sar2_init: Option<unsafe extern "C" fn()>,                                              // 0x0e4
    pub en_pwdet: Option<unsafe extern "C" fn()>,                                                     // 0x0e8
    pub abs_temp: Option<unsafe extern "C" fn(t: i32) -> i32>,                                        // 0x0ec
    pub iq_est_enable: Option<unsafe extern "C" fn(a: u8, b: u16)>,                                   // 0x0f0
    pub iq_est_disable: Option<unsafe extern "C" fn()>,                                               // 0x0f4
    pub dc_iq_est: Option<unsafe extern "C" fn(a: u8, b: u16, out: *mut i32)>,                        // 0x0f8
    pub set_chan_cal_interp: Option<unsafe extern "C" fn(tbl: *const i8, chan: u8) -> i8>,            // 0x0fc
    pub set_txcap_reg: Option<unsafe extern "C" fn(txcap_tbl: *const u8, chan: u8)>,                  // 0x100
    pub linear_to_db: Option<unsafe extern "C" fn(val: i32, shift: u8) -> i32>,                       // 0x104
    pub wifi_11g_rate_chg: Option<unsafe extern "C" fn(rate: u8) -> u8>,                              // 0x108
    pub get_target_power_offset: Option<unsafe extern "C" fn(idx: u8) -> i8>,                         // 0x10c
    pub write_txrate_power_offset: Option<unsafe extern "C" fn()>,                                    // 0x110
    pub get_rate_fcc_index: Option<unsafe extern "C" fn(a: u8, b: *mut u8, c: u8, d: *mut u8)>,       // 0x114
    pub get_rate_target_power: Option<unsafe extern "C" fn(a: u8, b: u8) -> i8>,                      // 0x118
    pub target_power_add_backoff: Option<unsafe extern "C" fn(a: u8, b: u8, c: i8)>,                  // 0x11c
    pub pkdet_vol_start: Option<unsafe extern "C" fn() -> u16>,                                       // 0x120
    pub read_sar_dout: Option<unsafe extern "C" fn(out: *mut u16)>,                                   // 0x124
    pub read_sar2_code: Option<unsafe extern "C" fn() -> u16>,                                        // 0x128
    pub get_sar2_vol: Option<unsafe extern "C" fn(idx: u8) -> u16>,                                   // 0x12c
    pub get_pll_vol: Option<unsafe extern "C" fn(a: u8) -> u16>,                                      // 0x130
    pub phy_set_bbfreq_init: Option<unsafe extern "C" fn()>,                                          // 0x134
    pub get_pwctrl_correct: Option<unsafe extern "C" fn(a: i32, b: i32, c: i32, d: i32) -> i32>,      // 0x138
    pub tx_pwctrl_bg_init: Option<unsafe extern "C" fn()>,                                            // 0x13c
    pub get_phy_target_power: Option<unsafe extern "C" fn(a: u8, b: u8, c: u8, d: u8) -> i8>,         // 0x140
    pub temp_to_power: Option<unsafe extern "C" fn(temp: i16, init_temp: i16) -> i8>,                 // 0x144
    pub phy_track_pll_cap: Option<unsafe extern "C" fn(a: u8, b: u8, c: u8, d: u8, e: u8)>,           // 0x148
    pub phy_pwdet_always_en: Option<unsafe extern "C" fn(en: u8)>,                                    // 0x14c
    pub phy_pwdet_onetime_en: Option<unsafe extern "C" fn()>,                                         // 0x150
    pub get_i2c_read_mask: Option<unsafe extern "C" fn(block: u8) -> u32>,                            // 0x154
    pub get_i2c_mst0_mask: Option<unsafe extern "C" fn(block: u8) -> u32>,                            // 0x158
    pub get_i2c_hostid: Option<unsafe extern "C" fn(block: u8) -> u8>,                                // 0x15c
    pub enter_critical_phy: Option<unsafe extern "C" fn() -> u32>,                                    // 0x160
    pub exit_critical_phy: Option<unsafe extern "C" fn(state: u32)>,                                  // 0x164
    pub chip_i2c_readReg_org: Option<unsafe extern "C" fn(block: u8, mask: u32, host_id: u8, reg: u8) -> u8>, // 0x168
    pub chip_i2c_readReg: Option<unsafe extern "C" fn(block: u8, host_id: u8, reg: u8) -> u8>,        // 0x16c
    pub i2c_paral_set_mst0: Option<unsafe extern "C" fn(a: u8, b: u8)>,                               // 0x170
    pub i2c_paral_set_read: Option<unsafe extern "C" fn(a: u8, b: u8)>,                               // 0x174
    pub i2c_paral_read: Option<
        unsafe extern "C" fn(b0: u8, r0: u8, m0: u8, d0: *mut u8, b1: u8, r1: u8, d1: *mut u8),
    >, // 0x178
    pub i2c_paral_write: Option<
        unsafe extern "C" fn(b0: u8, r0: u8, d0: u8, b1: u8, r1: u8, d1: u8, wr_en: u8),
    >, // 0x17c
    pub i2c_paral_write_num: Option<
        unsafe extern "C" fn(
            b0: *const u8,
            r0: *const u8,
            d0: *const u8,
            b1: *const u8,
            r1: *const u8,
            d1: *const u8,
            count: u8,
            wr_en: u8,
        ),
    >, // 0x180
    pub i2c_paral_write_mask: Option<
        unsafe extern "C" fn(
            b0: u8,
            r0: u8,
            msb0: u8,
            lsb0: u8,
            d0: u8,
            b1: u8,
            r1: u8,
            msb1: u8,
            lsb1: u8,
            d1: u8,
            wr_en: u8,
        ),
    >, // 0x184
    pub i2c_readReg: Option<unsafe extern "C" fn(block: u8, host_id: u8, reg: u8) -> u8>,             // 0x188
    pub chip_i2c_writeReg: Option<unsafe extern "C" fn(block: u8, host_id: u8, reg: u8, data: u8)>,   // 0x18c
    pub i2c_writeReg: Option<unsafe extern "C" fn(block: u8, host_id: u8, reg: u8, data: u8)>,        // 0x190
    pub i2c_readReg_Mask: Option<
        unsafe extern "C" fn(block: u8, host_id: u8, reg: u8, msb: u8, lsb: u8) -> u8,
    >, // 0x194
    pub i2c_writeReg_Mask: Option<
        unsafe extern "C" fn(block: u8, host_id: u8, reg: u8, msb: u8, lsb: u8, data: u8),
    >, // 0x198
    pub pbus_force_mode: Option<unsafe extern "C" fn(en: u8)>,                                        // 0x19c
    pub pbus_rd_addr: Option<unsafe extern "C" fn(a: u8, b: u8) -> u16>,                              // 0x1a0
    pub pbus_rd_shift: Option<unsafe extern "C" fn(a: u8, b: u8) -> u16>,                             // 0x1a4
    pub pbus_force_test: Option<unsafe extern "C" fn(bus_id: u8, bus_en: u8, val: u16) -> u16>,       // 0x1a8
    pub pbus_rd: Option<unsafe extern "C" fn(a: u8, b: u8) -> u16>,                                   // 0x1ac
    pub pbus_debugmode: Option<unsafe extern "C" fn()>,                                               // 0x1b0
    pub pbus_workmode: Option<unsafe extern "C" fn()>,                                                // 0x1b4
    pub pbus_set_rxgain: Option<unsafe extern "C" fn(gain: u16)>,                                     // 0x1b8
    pub pbus_xpd_rx_off: Option<unsafe extern "C" fn()>,                                              // 0x1bc
    pub pbus_xpd_rx_on: Option<unsafe extern "C" fn(en: u8)>,                                         // 0x1c0
    pub pbus_xpd_tx_off: Option<unsafe extern "C" fn()>,                                              // 0x1c4
    pub pbus_xpd_tx_on: Option<unsafe extern "C" fn(a: u16, b: u16)>,                                 // 0x1c8
    pub pbus_set_dco: Option<unsafe extern "C" fn(dco: *const u16)>,                                  // 0x1cc
    pub bb_bss_cbw40_ana: Option<unsafe extern "C" fn(cbw40: u8)>,                                    // 0x1d0
    pub chan_to_freq: Option<unsafe extern "C" fn(chan: i8) -> u16>,                                  // 0x1d4
    pub open_i2c_xpd: Option<unsafe extern "C" fn()>,                                                 // 0x1d8
    pub dac_rate_set: Option<unsafe extern "C" fn()>,                                                 // 0x1dc
    pub tsens_read_init: Option<unsafe extern "C" fn()>,                                              // 0x1e0
    pub tsens_code_read: Option<unsafe extern "C" fn() -> i16>,                                       // 0x1e4
    pub tsens_index_to_dac: Option<unsafe extern "C" fn(idx: u8) -> u8>,                              // 0x1e8
    pub tsens_index_to_offset: Option<unsafe extern "C" fn(idx: u8) -> i8>,                           // 0x1ec
    pub tsens_dac_cal: Option<unsafe extern "C" fn(a: i16, b: u8) -> i16>,                            // 0x1f0
    pub code_to_temp: Option<unsafe extern "C" fn(code: i16, dac_idx: u8) -> i16>,                    // 0x1f4
    pub write_pll_cap_mem: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                // 0x1f8
    pub pll_correct_dcap: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                 // 0x1fc
    pub phy_en_hw_set_freq: Option<unsafe extern "C" fn()>,                                           // 0x200
    pub phy_dis_hw_set_freq: Option<unsafe extern "C" fn()>,                                          // 0x204
    pub pll_vol_cal: Option<unsafe extern "C" fn()>,                                                  // 0x208
    pub wrtie_pll_cap: Option<unsafe extern "C" fn(cap: u16)>,                                        // 0x20c
    pub set_tx_gain_mem: Option<
        unsafe extern "C" fn(
            mode: u8,
            count: u8,
            dig_gain: *const u8,
            b: *const u16,
            c: *const u16,
            d: *const u16,
        ),
    >, // 0x210
    pub bt_tx_dig_gain: Option<unsafe extern "C" fn(gain: *const u8)>,                                // 0x214
    pub bt_get_tx_gain: Option<
        unsafe extern "C" fn(
            a: *const u8,
            b: i8,
            c: i8,
            d: *const u8,
            e: *const u16,
            f: *const i16,
            g: *mut u8,
            h: *mut u8,
            i: i8,
            j: i8,
            k: u8,
        ),
    >, // 0x218
    pub get_chan_target_power: Option<
        unsafe extern "C" fn(a: u8, b: u8, c: u8, d: *mut i8, e: u8, f: u8, g: u8),
    >, // 0x21c
    pub get_tx_gain_value: Option<
        unsafe extern "C" fn(
            a: i16,
            b: i16,
            c: i16,
            d: *mut i8,
            e: *mut i16,
            f: *mut i8,
            g: *const i16,
            h: u8,
        ),
    >, // 0x220
    pub wifi_tx_dig_gain: Option<unsafe extern "C" fn(gain: *const u8)>,                              // 0x224
    pub wifi_get_tx_gain: Option<
        unsafe extern "C" fn(
            chan: u8,
            b: *const u8,
            target_pwr: *const i8,
            d: i8,
            e: i8,
            f: *const u8,
            g: *const u16,
            h: *const u16,
            i_out: *mut u8,
            j_out: *mut u16,
            k_out: *mut u8,
            l: *const u8,
            bw: u8,
        ) -> i8,
    >, // 0x228
    pub fe_i2c_reg_renew: Option<unsafe extern "C" fn()>,                                             // 0x22c
    pub wifi_agc_sat_gain: Option<unsafe extern "C" fn(val: u32)>,                                    // 0x230
    pub i2c_master_reset: Option<unsafe extern "C" fn()>,                                             // 0x234
    pub bt_filter_reg: Option<unsafe extern "C" fn()>,                                                // 0x238
    pub i2c_sar2_init_code: Option<unsafe extern "C" fn(code: u16)>,                                  // 0x23c
    pub phy_bbpll_cal: Option<unsafe extern "C" fn(en: u8)>,                                          // 0x240
    pub phy_param_addr: Option<unsafe extern "C" fn(param: *mut c_void)>,                             // 0x244
    pub phy_reg_init: Option<unsafe extern "C" fn()>,                                                 // 0x248
    pub set_chan_reg: Option<unsafe extern "C" fn(cbw40: u8)>,                                        // 0x24c
    pub phy_wakeup_init: Option<unsafe extern "C" fn()>,                                              // 0x250
    pub phy_i2c_init1: Option<unsafe extern "C" fn()>,                                                // 0x254
    pub tsens_temp_read: Option<unsafe extern "C" fn() -> i16>,                                       // 0x258
    pub bt_track_pll_cap: Option<unsafe extern "C" fn()>,                                             // 0x25c
    pub wifi_track_pll_cap: Option<unsafe extern "C" fn()>,                                           // 0x260
    pub wifi_set_tx_gain: Option<unsafe extern "C" fn(chan: u8, bw: u8)>,                             // 0x264
    pub txpwr_cal_track: Option<unsafe extern "C" fn(a: u8, b: u8, c: u8)>,                           // 0x268
    pub tx_pwctrl_background: Option<unsafe extern "C" fn(a: u8, b: u8)>,                             // 0x26c
    pub bt_set_tx_gain: Option<unsafe extern "C" fn(a: u8)>,                                          // 0x270
    pub noise_check_loop: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                 // 0x274
    pub phy_close_rf: Option<unsafe extern "C" fn()>,                                                 // 0x278
    pub phy_xpd_tsens: Option<unsafe extern "C" fn()>,                                                // 0x27c
    pub phy_freq_mem_backup: Option<unsafe extern "C" fn(backup_en: u8, mem: *mut u32)>,              // 0x280
    pub phy_ant_init: Option<unsafe extern "C" fn()>,                                                 // 0x284
    pub bt_track_tx_power: Option<unsafe extern "C" fn(a: u8, b: u8)>,                                // 0x288
    pub wifi_track_tx_power: Option<unsafe extern "C" fn(a: u8, b: u8)>,                              // 0x28c
    pub phy_dig_reg_backup: Option<unsafe extern "C" fn(backup_en: u8, mem: *mut u32) -> u8>,         // 0x290
}

impl PhyRomFuncs {
    pub const fn zeroed() -> Self {
        Self {
            disable_agc: None,
            enable_agc: None,
            disable_wifi_agc: None,
            enable_wifi_agc: None,
            phy_disable_cca: None,
            phy_enable_cca: None,
            pow_usr: None,
            set_loopback_gain: None,
            set_cal_rxdc: None,
            loopback_mode_en: None,
            get_data_sat: None,
            write_gain_mem: None,
            bt_index_to_bb: None,
            bt_bb_to_index: None,
            get_bbgain_db: None,
            set_tx_dig_gain: None,
            rx_gain_force: None,
            set_txclk_en: None,
            set_rxclk_en: None,
            spur_reg_write_one_tone: None,
            spur_cal: None,
            spur_coef_cfg: None,
            bb_wdg_test_en: None,
            mhz2ieee: None,
            bb_bss_cbw40_dig: None,
            cbw2040_cfg: None,
            mac_tx_chan_offset: None,
            bb_bss_cbw40: None,
            noise_floor_auto_set: None,
            phy_get_noisefloor: None,
            check_noise_floor: None,
            read_hw_noisefloor: None,
            set_noise_floor: None,
            set_cca: None,
            bb_wdt_rst_enable: None,
            bb_wdt_int_enable: None,
            bb_wdt_timeout_clear: None,
            bb_wdt_get_status: None,
            phy_byte_to_word: None,
            tx_paon_set: None,
            i2cmst_reg_init: None,
            iq_corr_enable: None,
            fe_reg_init: None,
            agc_reg_init: None,
            bb_reg_init: None,
            mac_enable_bb: None,
            bb_wdg_cfg: None,
            force_txon: None,
            fe_txrx_reset: None,
            set_rx_comp: None,
            set_pbus_reg: None,
            write_chan_freq: None,
            phy_get_rx_freq: None,
            phy_xpd_rf: None,
            set_xpd_sar: None,
            txbbgain_to_index: None,
            index_to_txbbgain: None,
            pwdet_sar2_init: None,
            en_pwdet: None,
            abs_temp: None,
            iq_est_enable: None,
            iq_est_disable: None,
            dc_iq_est: None,
            set_chan_cal_interp: None,
            set_txcap_reg: None,
            linear_to_db: None,
            wifi_11g_rate_chg: None,
            get_target_power_offset: None,
            write_txrate_power_offset: None,
            get_rate_fcc_index: None,
            get_rate_target_power: None,
            target_power_add_backoff: None,
            pkdet_vol_start: None,
            read_sar_dout: None,
            read_sar2_code: None,
            get_sar2_vol: None,
            get_pll_vol: None,
            phy_set_bbfreq_init: None,
            get_pwctrl_correct: None,
            tx_pwctrl_bg_init: None,
            get_phy_target_power: None,
            temp_to_power: None,
            phy_track_pll_cap: None,
            phy_pwdet_always_en: None,
            phy_pwdet_onetime_en: None,
            get_i2c_read_mask: None,
            get_i2c_mst0_mask: None,
            get_i2c_hostid: None,
            enter_critical_phy: None,
            exit_critical_phy: None,
            chip_i2c_readReg_org: None,
            chip_i2c_readReg: None,
            i2c_paral_set_mst0: None,
            i2c_paral_set_read: None,
            i2c_paral_read: None,
            i2c_paral_write: None,
            i2c_paral_write_num: None,
            i2c_paral_write_mask: None,
            i2c_readReg: None,
            chip_i2c_writeReg: None,
            i2c_writeReg: None,
            i2c_readReg_Mask: None,
            i2c_writeReg_Mask: None,
            pbus_force_mode: None,
            pbus_rd_addr: None,
            pbus_rd_shift: None,
            pbus_force_test: None,
            pbus_rd: None,
            pbus_debugmode: None,
            pbus_workmode: None,
            pbus_set_rxgain: None,
            pbus_xpd_rx_off: None,
            pbus_xpd_rx_on: None,
            pbus_xpd_tx_off: None,
            pbus_xpd_tx_on: None,
            pbus_set_dco: None,
            bb_bss_cbw40_ana: None,
            chan_to_freq: None,
            open_i2c_xpd: None,
            dac_rate_set: None,
            tsens_read_init: None,
            tsens_code_read: None,
            tsens_index_to_dac: None,
            tsens_index_to_offset: None,
            tsens_dac_cal: None,
            code_to_temp: None,
            write_pll_cap_mem: None,
            pll_correct_dcap: None,
            phy_en_hw_set_freq: None,
            phy_dis_hw_set_freq: None,
            pll_vol_cal: None,
            wrtie_pll_cap: None,
            set_tx_gain_mem: None,
            bt_tx_dig_gain: None,
            bt_get_tx_gain: None,
            get_chan_target_power: None,
            get_tx_gain_value: None,
            wifi_tx_dig_gain: None,
            wifi_get_tx_gain: None,
            fe_i2c_reg_renew: None,
            wifi_agc_sat_gain: None,
            i2c_master_reset: None,
            bt_filter_reg: None,
            i2c_sar2_init_code: None,
            phy_bbpll_cal: None,
            phy_param_addr: None,
            phy_reg_init: None,
            set_chan_reg: None,
            phy_wakeup_init: None,
            phy_i2c_init1: None,
            tsens_temp_read: None,
            bt_track_pll_cap: None,
            wifi_track_pll_cap: None,
            wifi_set_tx_gain: None,
            txpwr_cal_track: None,
            tx_pwctrl_background: None,
            bt_set_tx_gain: None,
            noise_check_loop: None,
            phy_close_rf: None,
            phy_xpd_tsens: None,
            phy_freq_mem_backup: None,
            phy_ant_init: None,
            bt_track_tx_power: None,
            wifi_track_tx_power: None,
            phy_dig_reg_backup: None,
        }
    }
}

// Compile-time ROM table slot checks (all targets + exact byte offsets on 32-bit Xtensa)
const _: () = {
    let ptr_sz = size_of::<usize>();
    assert!(size_of::<PhyRomFuncs>() == 165 * ptr_sz);
    assert!(offset_of!(PhyRomFuncs, disable_wifi_agc) / ptr_sz == 0x008 / 4);
    assert!(offset_of!(PhyRomFuncs, enable_wifi_agc) / ptr_sz == 0x00c / 4);
    assert!(offset_of!(PhyRomFuncs, spur_coef_cfg) / ptr_sz == 0x054 / 4);
    assert!(offset_of!(PhyRomFuncs, set_noise_floor) / ptr_sz == 0x080 / 4);
    assert!(offset_of!(PhyRomFuncs, set_pbus_reg) / ptr_sz == 0x0c8 / 4);
    assert!(offset_of!(PhyRomFuncs, iq_est_enable) / ptr_sz == 0x0f0 / 4);
    assert!(offset_of!(PhyRomFuncs, set_chan_cal_interp) / ptr_sz == 0x0fc / 4);
    assert!(offset_of!(PhyRomFuncs, set_txcap_reg) / ptr_sz == 0x100 / 4);
    assert!(offset_of!(PhyRomFuncs, read_sar2_code) / ptr_sz == 0x128 / 4);
    assert!(offset_of!(PhyRomFuncs, temp_to_power) / ptr_sz == 0x144 / 4);
    assert!(offset_of!(PhyRomFuncs, get_i2c_hostid) / ptr_sz == 0x15c / 4);
    assert!(offset_of!(PhyRomFuncs, chip_i2c_readReg) / ptr_sz == 0x16c / 4);
    assert!(offset_of!(PhyRomFuncs, chip_i2c_writeReg) / ptr_sz == 0x18c / 4);
    assert!(offset_of!(PhyRomFuncs, tsens_code_read) / ptr_sz == 0x1e4 / 4);
    assert!(offset_of!(PhyRomFuncs, phy_en_hw_set_freq) / ptr_sz == 0x200 / 4);
    assert!(offset_of!(PhyRomFuncs, phy_dis_hw_set_freq) / ptr_sz == 0x204 / 4);
    assert!(offset_of!(PhyRomFuncs, pll_vol_cal) / ptr_sz == 0x208 / 4);
    assert!(offset_of!(PhyRomFuncs, wrtie_pll_cap) / ptr_sz == 0x20c / 4);
    assert!(offset_of!(PhyRomFuncs, bt_get_tx_gain) / ptr_sz == 0x218 / 4);
    assert!(offset_of!(PhyRomFuncs, wifi_tx_dig_gain) / ptr_sz == 0x224 / 4);
    assert!(offset_of!(PhyRomFuncs, wifi_get_tx_gain) / ptr_sz == 0x228 / 4);
    assert!(offset_of!(PhyRomFuncs, fe_i2c_reg_renew) / ptr_sz == 0x22c / 4);
    assert!(offset_of!(PhyRomFuncs, i2c_master_reset) / ptr_sz == 0x234 / 4);
    assert!(offset_of!(PhyRomFuncs, phy_i2c_init1) / ptr_sz == 0x254 / 4);
    assert!(offset_of!(PhyRomFuncs, tsens_temp_read) / ptr_sz == 0x258 / 4);
    assert!(offset_of!(PhyRomFuncs, wifi_set_tx_gain) / ptr_sz == 0x264 / 4);
    assert!(offset_of!(PhyRomFuncs, txpwr_cal_track) / ptr_sz == 0x268 / 4);
    assert!(offset_of!(PhyRomFuncs, bt_set_tx_gain) / ptr_sz == 0x270 / 4);
    assert!(offset_of!(PhyRomFuncs, bt_track_tx_power) / ptr_sz == 0x288 / 4);
    assert!(offset_of!(PhyRomFuncs, wifi_track_tx_power) / ptr_sz == 0x28c / 4);
    assert!(offset_of!(PhyRomFuncs, phy_dig_reg_backup) / ptr_sz == 0x290 / 4);
};

#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(size_of::<PhyRomFuncs>() == 0x294);
    assert!(offset_of!(PhyRomFuncs, phy_dig_reg_backup) == 0x290);
};

/// Named fields of the `0x2e4`-byte `phy_param` DRAM state block.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct PhyParamFields {
    pub rsvd_000: [u8; 0x0e],         // 0x000..0x00d
    pub txcal_pbus_param: [u8; 0x12], // 0x00e..0x01f
    pub txcal_pbus_gain: [u16; 18],   // 0x020..0x043
    pub tx_gain_param: [u16; 18],     // 0x044..0x067
    pub tx_gain_lvl_tbl: [u8; 14],    // 0x068..0x075
    pub tx_gain_db_tbl: [i16; 14],    // 0x076..0x091
    pub tsens_init_temp: u16,         // 0x092..0x093
    pub tsens_track_val0: u16,        // 0x094..0x095
    pub tsens_track_val1: u16,        // 0x096..0x097
    pub most_tpw: i8,                 // 0x098
    pub tx_gain_flag_99: u8,          // 0x099
    pub tx_gain_flag_9a: u8,          // 0x09a
    pub track_flag_9b: u8,            // 0x09b
    pub track_flag_9c: u8,            // 0x09c
    pub bt_power_track_en: u8,        // 0x09d
    pub rsvd_09e: u8,                 // 0x09e
    pub ulp_code_ref: u8,             // 0x09f
    pub ulp_code_cur: u8,             // 0x0a0
    pub rsvd_0a1: [u8; 9],            // 0x0a1..0x0a9
    pub tsens_dac_idx: u8,            // 0x0aa
    pub rx_cal_flag_ab: u8,           // 0x0ab
    pub rx_cal_val_ac: u16,           // 0x0ac..0x0ad
    pub temp_thresh: [i16; 4],        // 0x0ae..0x0b5
    pub chan_reg_b6: [u8; 3],         // 0x0b6..0x0b8
    pub chan_reg_b9: [u8; 3],         // 0x0b9..0x0bb
    pub chan_reg_bc: u8,              // 0x0bc
    pub i2c_data: [u8; 20],           // 0x0bd..0x0d0
    pub bbpll_reg9: u8,               // 0x0d1
    pub bbpll_reg10: u8,              // 0x0d2
    pub rsvd_0d3: u8,                 // 0x0d3
    pub agc_sat_gain: u32,            // 0x0d4..0x0d7
    pub tx_cal_state_d8: u8,          // 0x0d8
    pub rsvd_0d9: u8,                 // 0x0d9
    pub pwdet_ref_da: u16,            // 0x0da..0x0db
    pub pwdet_ref_dc: u16,            // 0x0dc..0x0dd
    pub bias_ref_code: u16,           // 0x0de..0x0df
    pub rfpll_param_e0: u16,          // 0x0e0..0x0e1
    pub hw_freq_cap: u16,             // 0x0e2..0x0e3
    pub chan14_mic_pwr: i8,           // 0x0e4
    pub cal_flag_e5: u8,              // 0x0e5
    pub chan14_mic_dis: u8,           // 0x0e6
    pub rsvd_0e7: u8,                 // 0x0e7
    pub feature_val_e8: u32,          // 0x0e8..0x0eb
    pub rsvd_0ec: u8,                 // 0x0ec
    pub rc_cal_ed: u8,                // 0x0ed
    pub rc_cal_ee: u8,                // 0x0ee
    pub phy_11p_en: u8,               // 0x0ef
    pub phy_11p_bw5m: u8,             // 0x0f0
    pub rx_gain_f1: u8,               // 0x0f1
    pub init_param_f2: u8,            // 0x0f2
    pub xtal_freq: u8,                // 0x0f3
    pub tx_pwr_limit: [u8; 14],       // 0x0f4..0x101
    pub rsvd_102: [u8; 2],            // 0x102..0x103
    pub feature_104: u8,              // 0x104
    pub feature_105: u8,              // 0x105
    pub rsvd_106: [u8; 0x12],         // 0x106..0x117
    pub spur_param_118: u16,          // 0x118..0x119
    pub spur_param_11a: u8,           // 0x11a
    pub rsvd_11b: u8,                 // 0x11b
    pub spur_param_11c: u16,          // 0x11c..0x11d
    pub rfpll_flag_11e: u8,           // 0x11e
    pub rfpll_flag_11f: u8,           // 0x11f
    pub phy_status_bits: u32,         // 0x120..0x123
    pub pbus_dco_tbl: [u16; 16],      // 0x124..0x143
    pub rsvd_144: [u8; 8],            // 0x144..0x14b
    pub rx_cal_iq: [u16; 6],          // 0x14c..0x157
    pub txcap_tbl: [u8; 9],           // 0x158..0x160
    pub rsvd_161: u8,                 // 0x161
    pub cal_val_162: u16,             // 0x162..0x163
    pub noisefloor_164: i16,          // 0x164..0x165
    pub rsvd_166: [u8; 9],            // 0x166..0x16e
    pub tx_gain_tbl_16f: [u8; 15],    // 0x16f..0x17d
    pub tx_cal_17e: [u16; 9],         // 0x17e..0x18f
    pub track_val_190: u32,           // 0x190..0x193
    pub hw_freq_val_194: u32,         // 0x194..0x197
    pub rsvd_198: [u8; 10],           // 0x198..0x1a1
    pub tx_gain_1a2: u8,              // 0x1a2
    pub rsvd_1a3: [u8; 3],            // 0x1a3..0x1a5
    pub tx_gain_1a6: u8,              // 0x1a6
    pub tx_gain_1a7: u8,              // 0x1a7
    pub tx_gain_1a8: u8,              // 0x1a8
    pub rsvd_1a9: u8,                 // 0x1a9
    pub bt_tx_dig_gain: [u8; 16],     // 0x1aa..0x1b9
    pub wifi_tx_dig_gain: [u8; 14],   // 0x1ba..0x1c7
    pub rsvd_1c8: [u8; 2],            // 0x1c8..0x1c9
    pub rsvd_1ca: [u8; 0x28],         // 0x1ca..0x1f1
    pub cur_chan: u8,                 // 0x1f2
    pub rfpll_chan_1f3: u8,           // 0x1f3
    pub cur_bw: u8,                   // 0x1f4
    pub rx_gain_1f5: u8,              // 0x1f5
    pub rx_gain_1f6: u8,              // 0x1f6
    pub rsvd_1f7: u8,                 // 0x1f7
    pub rx_cal_1f8: u16,              // 0x1f8..0x1f9
    pub track_1fa: u8,                // 0x1fa
    pub track_1fb: u8,                // 0x1fb
    pub track_1fc: u8,                // 0x1fc
    pub rsvd_1fd: [u8; 3],            // 0x1fd..0x1ff
    pub rfpll_val_200: u32,           // 0x200..0x203
    pub tsens_en_flag: u8,            // 0x204
    pub rsvd_205: u8,                 // 0x205
    pub tsens_val_206: u16,           // 0x206..0x207
    pub rfpll_val_208: u16,           // 0x208..0x209
    pub tsens_val_20a: u16,           // 0x20a..0x20b
    pub txcal_pbus_idx: u8,           // 0x20c
    pub chip_ver_20d: u8,             // 0x20d
    pub rsvd_20e: [u8; 2],            // 0x20e..0x20f
    pub rf_gain_mem_210: [u32; 32],   // 0x210..0x28f
    pub i2c_data_ptr_290: [u32; 4],   // 0x290..0x29f
    pub track_val_2a0: u8,            // 0x2a0
    pub bbpll_reg5_val: u8,           // 0x2a1
    pub tsens_xpd_flag: u8,           // 0x2a2
    pub phy_wakeup_flag: u8,          // 0x2a3
    pub track_2a4: u8,                // 0x2a4
    pub analog_cal_2a5: u8,           // 0x2a5
    pub enable_usb: u8,               // 0x2a6
    pub combo_module: u8,             // 0x2a7
    pub rfpll_cap_track_flag: u8,     // 0x2a8
    pub rsvd_2a9: u8,                 // 0x2a9
    pub hw_freq_val_2aa: u16,         // 0x2aa..0x2ab
    pub pbus_reg: [u32; 6],           // 0x2ac..0x2c3
    pub tsens_val_2c4: u16,           // 0x2c4..0x2c5
    pub tsens_val_2c6: u16,           // 0x2c6..0x2c7
    pub tx_gain_2c8: [u8; 5],         // 0x2c8..0x2cc
    pub txcap_override_en: u8,        // 0x2cd
    pub txcap_override: [u8; 9],      // 0x2ce..0x2d6
    pub rx_cal_2d7: u8,               // 0x2d7
    pub rx_cal_2d8: u8,               // 0x2d8
    pub signal_test_en: u8,           // 0x2d9
    pub rx_cal_2da: u8,               // 0x2da
    pub rsvd_2db: u8,                 // 0x2db
    pub rx_gain_2dc: u32,             // 0x2dc..0x2df
    pub rx_cal_2e0: u16,              // 0x2e0..0x2e1
    pub rsvd_2e2: [u8; 2],            // 0x2e2..0x2e3
}

/// PHY Parameter State Block (`phy_param`, `0x2e4` = 740 bytes in DRAM `.data`).
#[repr(C)]
#[derive(Copy, Clone)]
pub union PhyParam {
    pub raw: [u8; 0x2e4],
    pub fields: PhyParamFields,
}

// Compile-time `PhyParam` size & field offset checks matching `phy_s3_rom.h`
const _: () = {
    assert!(size_of::<PhyParamFields>() == 0x2e4);
    assert!(size_of::<PhyParam>() == 0x2e4);
    assert!(offset_of!(PhyParamFields, track_flag_9b) == 0x09b);
    assert!(offset_of!(PhyParamFields, track_flag_9c) == 0x09c);
    assert!(offset_of!(PhyParamFields, bt_power_track_en) == 0x09d);
    assert!(offset_of!(PhyParamFields, i2c_data) == 0x0bd);
    assert!(offset_of!(PhyParamFields, agc_sat_gain) == 0x0d4);
    assert!(offset_of!(PhyParamFields, rfpll_param_e0) == 0x0e0);
    assert!(offset_of!(PhyParamFields, cal_flag_e5) == 0x0e5);
    assert!(offset_of!(PhyParamFields, init_param_f2) == 0x0f2);
    assert!(offset_of!(PhyParamFields, xtal_freq) == 0x0f3);
    assert!(offset_of!(PhyParamFields, tx_pwr_limit) == 0x0f4);
    assert!(offset_of!(PhyParamFields, phy_status_bits) == 0x120);
    assert!(offset_of!(PhyParamFields, txcap_tbl) == 0x158);
    assert!(offset_of!(PhyParamFields, noisefloor_164) == 0x164);
    assert!(offset_of!(PhyParamFields, tx_gain_1a2) == 0x1a2);
    assert!(offset_of!(PhyParamFields, tx_gain_1a6) == 0x1a6);
    assert!(offset_of!(PhyParamFields, tx_gain_1a7) == 0x1a7);
    assert!(offset_of!(PhyParamFields, tx_gain_1a8) == 0x1a8);
    assert!(offset_of!(PhyParamFields, bt_tx_dig_gain) == 0x1aa);
    assert!(offset_of!(PhyParamFields, wifi_tx_dig_gain) == 0x1ba);
    assert!(offset_of!(PhyParamFields, cur_chan) == 0x1f2);
    assert!(offset_of!(PhyParamFields, cur_bw) == 0x1f4);
    assert!(offset_of!(PhyParamFields, chip_ver_20d) == 0x20d);
    assert!(offset_of!(PhyParamFields, track_val_2a0) == 0x2a0);
    assert!(offset_of!(PhyParamFields, bbpll_reg5_val) == 0x2a1);
    assert!(offset_of!(PhyParamFields, tsens_xpd_flag) == 0x2a2);
    assert!(offset_of!(PhyParamFields, enable_usb) == 0x2a6);
    assert!(offset_of!(PhyParamFields, combo_module) == 0x2a7);
    assert!(offset_of!(PhyParamFields, pbus_reg) == 0x2ac);
    assert!(offset_of!(PhyParamFields, txcap_override_en) == 0x2cd);
    assert!(offset_of!(PhyParamFields, txcap_override) == 0x2ce);
    assert!(offset_of!(PhyParamFields, rx_gain_2dc) == 0x2dc);
};

// --------------------------------------------------------------------------
// Target (Xtensa / bare-metal) external Mask ROM bindings
// --------------------------------------------------------------------------

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    fn phy_get_romfuncs() -> *mut PhyRomFuncs;
    fn rom_phy_param_addr(param: *mut c_void);
    fn rom_rx_gain_force(en: u8, gain: u8);
}

// --------------------------------------------------------------------------
// Host mock hooks for deterministic unit testing
// --------------------------------------------------------------------------

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod host_mock {
    use super::PhyRomFuncs;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
    use std::sync::Mutex;

    static ROM_PTR: AtomicPtr<PhyRomFuncs> = AtomicPtr::new(core::ptr::null_mut());
    static BOUND_PARAM: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());
    static TSENS_POWER: AtomicBool = AtomicBool::new(true);
    static PWDET_POWER: AtomicBool = AtomicBool::new(false);
    static CHIP_VER_PKG: AtomicU32 = AtomicU32::new(1);
    static EFUSE_MAC: Mutex<[u8; 6]> = Mutex::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

    pub fn reset() {
        ROM_PTR.store(core::ptr::null_mut(), Ordering::SeqCst);
        BOUND_PARAM.store(core::ptr::null_mut(), Ordering::SeqCst);
        TSENS_POWER.store(true, Ordering::SeqCst);
        PWDET_POWER.store(false, Ordering::SeqCst);
        CHIP_VER_PKG.store(1, Ordering::SeqCst);
        *EFUSE_MAC.lock().unwrap() = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    }

    pub fn set_romfuncs(ptr: *mut PhyRomFuncs) {
        ROM_PTR.store(ptr, Ordering::SeqCst);
    }

    pub fn get_romfuncs() -> *mut PhyRomFuncs {
        ROM_PTR.load(Ordering::SeqCst)
    }

    pub fn set_bound_phy_param(ptr: *mut c_void) {
        BOUND_PARAM.store(ptr, Ordering::SeqCst);
    }

    pub fn get_bound_phy_param() -> *mut c_void {
        BOUND_PARAM.load(Ordering::SeqCst)
    }

    pub fn set_tsens_power(en: bool) {
        TSENS_POWER.store(en, Ordering::SeqCst);
    }

    pub fn get_tsens_power() -> bool {
        TSENS_POWER.load(Ordering::SeqCst)
    }

    pub fn set_pwdet_power(en: bool) {
        PWDET_POWER.store(en, Ordering::SeqCst);
    }

    pub fn get_pwdet_power() -> bool {
        PWDET_POWER.load(Ordering::SeqCst)
    }

    pub fn set_chip_ver_pkg(ver: u32) {
        CHIP_VER_PKG.store(ver, Ordering::SeqCst);
    }

    pub fn get_chip_ver_pkg() -> u32 {
        CHIP_VER_PKG.load(Ordering::SeqCst)
    }

    pub fn set_efuse_mac(mac: [u8; 6]) {
        *EFUSE_MAC.lock().unwrap() = mac;
    }

    pub fn get_efuse_mac() -> [u8; 6] {
        *EFUSE_MAC.lock().unwrap()
    }
}

// --------------------------------------------------------------------------
// Unified internal wrappers (IRAM-safe on Xtensa, mockable on host)
// --------------------------------------------------------------------------

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_get_romfuncs() -> *mut PhyRomFuncs {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        phy_get_romfuncs()
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        host_mock::get_romfuncs()
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_rom_phy_param_addr(param: *mut c_void) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        rom_phy_param_addr(param);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        host_mock::set_bound_phy_param(param);
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_rom_rx_gain_force(en: u8, gain: u8) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        rom_rx_gain_force(en, gain);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = (en, gain);
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_i2c_enter_critical() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::phy_i2c_enter_critical();
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_i2c_exit_critical() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::phy_i2c_exit_critical();
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_set_pwdet_power(en: bool) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::phy_set_pwdet_power(en);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        host_mock::set_pwdet_power(en);
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_set_tsens_power(en: bool) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::phy_set_tsens_power(en);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        host_mock::set_tsens_power(en);
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_get_tsens_value() -> i16 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::phy_get_tsens_value()
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        super::cal::ram_tsens_temp_read_new()
    }
}

#[inline(always)]
pub(crate) unsafe fn call_esp_phy_efuse_get_mac(mac: *mut u8) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::esp_phy_efuse_get_mac(mac);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let m = host_mock::get_efuse_mac();
        core::ptr::copy_nonoverlapping(m.as_ptr(), mac, 6);
    }
}

#[inline(always)]
pub(crate) unsafe fn call_esp_phy_efuse_get_chip_ver_pkg() -> u32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::override_hooks::esp_phy_efuse_get_chip_ver_pkg()
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        host_mock::get_chip_ver_pkg()
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_enter_critical() -> u32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::init::phy_enter_critical()
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        0x5678
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn call_phy_exit_critical(level: u32) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        crate::init::phy_exit_critical(level);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = level;
    }
}

/// Convenience accessor for the active ROM function table (`*g_phyFuns`).
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn rom() -> &'static PhyRomFuncs {
    &*super::init::g_phyFuns
}

/// Convenience accessor for `phy_param` fields.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn param_fields() -> &'static PhyParamFields {
    &(*core::ptr::addr_of!(super::init::phy_param)).fields
}

/// Convenience mutable accessor for `phy_param` fields.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn param_fields_mut() -> &'static mut PhyParamFields {
    &mut (*core::ptr::addr_of_mut!(super::init::phy_param)).fields
}

/// Convenience raw byte slice accessor for `phy_param.raw`.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn param_raw() -> &'static [u8; 0x2e4] {
    &(*core::ptr::addr_of!(super::init::phy_param)).raw
}

/// Convenience mutable raw byte slice accessor for `phy_param.raw`.
#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub(crate) unsafe fn param_raw_mut() -> &'static mut [u8; 0x2e4] {
    &mut (*core::ptr::addr_of_mut!(super::init::phy_param)).raw
}

/// Macro for invoking `phy_printf` on Xtensa while being a zero-cost no-op on host.
#[macro_export]
#[doc(hidden)]
macro_rules! __phy_s3_printf {
    ($fmt:expr $(, $arg:expr)* $(,)?) => {{
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            $crate::lib_printf::phy_printf($fmt.as_ptr() as *const core::ffi::c_char $(, $arg)*);
        }
        #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
        {
            let _ = ($fmt $(, $arg)*);
        }
    }};
}
