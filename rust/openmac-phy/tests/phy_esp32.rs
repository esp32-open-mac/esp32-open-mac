//! Host unit tests for the ESP32 open-source PHY (migrated from `tests/host/test_phy_esp32.c`).

use std::ffi::CStr;
use std::sync::Mutex;

use openmac_idf_sys::mmio::{mock_get_reg, mock_reset as mmio_reset, mock_set_reg};
use openmac_phy::esp32::rom::{
    self, host_mock, PhyEsp32State, PHY_ESP32_BB_AGC_ANT_CTRL, PHY_ESP32_CAL_DATA_VERSION,
    PHY_ESP32_DIG_REG_COUNT, PHY_ESP32_DPORT_WIFI_BB_CFG_REG, PHY_ESP32_FE_ANT_BT0_CTRL,
    PHY_ESP32_FE_ANT_BT1_CTRL, PHY_ESP32_FE_ANT_TX0_CTRL, PHY_ESP32_FE_ANT_TX1_CTRL,
};
use openmac_phy::esp32::{
    ant_dft_cfg, ant_rx_cfg, ant_tx_cfg, chip_v7_set_chan_nomac, disable_wifi_agc,
    enable_wifi_agc, g_phy_esp32_state, get_phy_version_str, phy_change_channel, phy_close_rf,
    phy_dig_reg_backup, phy_esp32_cal_data_verify_or_sign, phy_esp32_i2c_read,
    phy_esp32_i2c_read_mask, phy_esp32_i2c_write, phy_esp32_i2c_write_mask, phy_freq_mem_backup,
    phy_get_rf_cal_version, phy_get_romfunc_addr, phy_get_vdd33, phy_init_param_set,
    phy_param_track_tot, phy_set_wifi_mode_only, phy_wakeup_init, phy_wifi_enable_set,
    register_chipv7_phy, register_chipv7_phy_init_param, tx_pwctrl_background, RFChannelSel,
};
use openmac_phy::{EspPhyCalibrationData, EspPhyInitData, PHY_RF_CAL_NONE, PHY_RF_CAL_PARTIAL};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn state_copy() -> PhyEsp32State {
    unsafe { *core::ptr::addr_of!(g_phy_esp32_state) }
}

fn state_restore(saved: PhyEsp32State) {
    unsafe {
        *core::ptr::addr_of_mut!(g_phy_esp32_state) = saved;
    }
}

#[test]
fn test_rom_binding_and_version() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = state_copy();
    host_mock::reset();

    unsafe {
        phy_get_romfunc_addr();
        assert_eq!(state_copy().rom_funcs, host_mock::mock_rom_ptr());
        assert_eq!(
            host_mock::rom_phy_funs_ptr(),
            host_mock::g_phy_funs_instance_ptr()
        );

        phy_set_wifi_mode_only(false);
        assert_eq!(phy_get_rf_cal_version(), PHY_ESP32_CAL_DATA_VERSION);
        phy_set_wifi_mode_only(true);
        assert_eq!(
            phy_get_rf_cal_version(),
            PHY_ESP32_CAL_DATA_VERSION | (1u32 << 16)
        );

        let ver_ptr = get_phy_version_str();
        assert!(!ver_ptr.is_null());
        let ver_str = CStr::from_ptr(ver_ptr).to_str().expect("valid UTF-8");
        assert!(ver_str.contains(",open-esp32,"), "got: {ver_str}");

        phy_init_param_set(0x03);
        assert_eq!(state_copy().combo_module, 1);
        phy_init_param_set(0x02);
        assert_eq!(state_copy().combo_module, 0);

        host_mock::set_vdd33(3315);
        assert_eq!(phy_get_vdd33(), 3315);
        assert_eq!(state_copy().vdd33, 3315);
        assert_eq!(host_mock::snapshot().crit_depth, 0);
    }

    state_restore(saved);
}

#[test]
fn test_channel_bw_and_agc() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = state_copy();
    mmio_reset();
    host_mock::reset();

    unsafe {
        // 20 MHz tuning (bw = 0)
        chip_v7_set_chan_nomac(6, 0);
        assert_eq!(state_copy().cur_chan, 6);
        assert_eq!(state_copy().cur_bw, 0);
        let m = host_mock::snapshot();
        assert_eq!(m.last_chan_freq, 6);
        assert_eq!(m.last_cbw40_dig, 0);
        assert_eq!(m.last_cbw40_en, 0);
        assert_eq!(m.last_cbw2040_cfg, 0);
        assert_eq!(m.last_rx_ht20_cen, 1);
        assert_eq!(m.last_tx_ht20_cen, 1);
        assert_eq!(m.last_spur_bw, 0);
        assert_eq!(m.agc_disable_calls, 1);
        assert_eq!(m.agc_enable_calls, 1);
        assert_eq!(m.wait_rfpll_calls, 1);

        // HT40 above (bw = +1)
        chip_v7_set_chan_nomac(3, 1);
        assert_eq!(state_copy().cur_chan, 3);
        assert_eq!(state_copy().cur_bw, 1);
        let m = host_mock::snapshot();
        assert_eq!(m.last_cbw40_dig, 1);
        assert_eq!(m.last_cbw40_en, 1);
        assert_eq!(m.last_cbw2040_cfg, 1);
        assert_eq!(m.last_rx_ht20_cen, 0);
        assert_eq!(m.last_tx_ht20_cen, 0);
        assert_eq!(m.last_spur_bw, 1);

        // HT40 below (bw = -1 -> 0xff)
        chip_v7_set_chan_nomac(11, (-1i8) as u8);
        assert_eq!(state_copy().cur_chan, 11);
        assert_eq!(state_copy().cur_bw, 0xff);
        let m = host_mock::snapshot();
        assert_eq!(m.last_cbw40_dig, 1);
        assert_eq!(m.last_spur_bw, -1);

        // Invalid channels ignored cleanly
        chip_v7_set_chan_nomac(0, 0);
        chip_v7_set_chan_nomac(15, 0);
        assert_eq!(state_copy().cur_chan, 11);

        // Direct RFChannelSel and phy_change_channel
        RFChannelSel(1, 0);
        assert_eq!(state_copy().cur_chan, 1);
        assert_eq!(phy_change_channel(2437, 1), 0);
        assert_eq!(state_copy().cur_chan, 6);
        assert_eq!(state_copy().cur_bw, 1);
        assert_eq!(phy_change_channel(5180, 0), -1);
        assert_eq!(state_copy().cur_chan, 6);

        // Explicit AGC enable/disable wrappers
        let before = host_mock::snapshot();
        disable_wifi_agc();
        enable_wifi_agc();
        let after = host_mock::snapshot();
        assert_eq!(after.agc_disable_calls, before.agc_disable_calls + 1);
        assert_eq!(after.agc_enable_calls, before.agc_enable_calls + 1);
        assert_eq!(after.crit_depth, 0);
    }

    state_restore(saved);
}

#[test]
fn test_tx_power_tracking_and_antenna_i2c() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = state_copy();
    mmio_reset();
    host_mock::reset();

    unsafe {
        // TX power tracking gated while rf_enabled or cal_done is false
        (*core::ptr::addr_of_mut!(g_phy_esp32_state)).rf_enabled = false;
        (*core::ptr::addr_of_mut!(g_phy_esp32_state)).cal_done = false;
        host_mock::set_last_backoff(99);
        tx_pwctrl_background(1, 0);
        assert_eq!(host_mock::snapshot().last_backoff, 99);

        // Active TX power tracking clamps backoff to [-12, 12] and updates noisefloor
        {
            let st = &mut *core::ptr::addr_of_mut!(g_phy_esp32_state);
            st.rf_enabled = true;
            st.cal_done = true;
            st.cur_chan = 9;
        }
        host_mock::set_vdd33(3100);
        host_mock::set_pwctrl_corr(25);
        host_mock::set_noisefloor(-345);
        phy_param_track_tot(true, false);
        assert_eq!(state_copy().vdd33, 3100);
        let m = host_mock::snapshot();
        assert_eq!(m.last_backoff_chan, 9);
        assert_eq!(m.last_backoff, 12);
        assert_eq!(state_copy().noisefloor, -345);

        host_mock::set_pwctrl_corr(-30);
        tx_pwctrl_background(1, 0);
        assert_eq!(host_mock::snapshot().last_backoff, -12);

        // Antenna configuration MMIO
        ant_dft_cfg(true);
        assert_eq!(
            mock_get_reg(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x0000_0800,
            0x0000_0800
        );
        ant_dft_cfg(false);
        assert_eq!(mock_get_reg(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x0000_0800, 0);

        ant_tx_cfg(2);
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_TX0_CTRL) & 0x00ff_ff00,
            0x0002_0200
        );
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_TX1_CTRL) & 0xff00_0000,
            0x0200_0000
        );
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_BT0_CTRL) & 0x0000_00ff,
            0x0000_0002
        );

        ant_rx_cfg(true, 1, 3);
        assert_eq!(
            mock_get_reg(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x0000_000a,
            0x0000_000a
        );
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_TX1_CTRL) & 0x00ff_ffff,
            0x0003_0301
        );
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_BT0_CTRL) & 0xffff_ff00,
            0x0301_0100
        );
        assert_eq!(
            mock_get_reg(PHY_ESP32_FE_ANT_BT1_CTRL) & 0x0000_00ff,
            0x0000_0003
        );

        // Wi-Fi BB enable/disable DPORT bits
        mock_set_reg(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x1234_0000);
        phy_wifi_enable_set(1);
        assert_eq!(mock_get_reg(PHY_ESP32_DPORT_WIFI_BB_CFG_REG), 0x1234_0002);
        phy_wifi_enable_set(0);
        assert_eq!(mock_get_reg(PHY_ESP32_DPORT_WIFI_BB_CFG_REG), 0x1234_0000);

        // Analogue I2C read/write/mask with critical sections
        phy_esp32_i2c_write(103, 1, 4, 0x5a);
        assert_eq!(phy_esp32_i2c_read(103, 1, 4), 0x5a);
        phy_esp32_i2c_write_mask(103, 1, 4, 7, 4, 0x0c);
        assert_eq!(phy_esp32_i2c_read(103, 1, 4), 0xca);
        assert_eq!(phy_esp32_i2c_read_mask(103, 1, 4, 3, 0), 0x0a);
        let m = host_mock::snapshot();
        assert_eq!(m.i2c_crit_depth, 0);
        assert_eq!(m.crit_depth, 0);

        // Digital register backup/restore and frequency memory backup
        const DIG_ADDRS: [u32; PHY_ESP32_DIG_REG_COUNT] = [
            0x3ff5_cd0c, 0x3ff5_cc0c, 0x3ff5_cd08, 0x3ff5_cd04,
            0x3ff5_c074, 0x3ff5_c11c, 0x3ff4_60b0, 0x3ff4_60b4,
            0x3ff4_60b8, 0x3ff4_60bc, 0x3ff5_c860, 0x3ff5_c87c,
            0x3ff5_c02c, 0x3ff5_c018, 0x3ff5_c01c, 0x3ff5_c010,
            0x3ff5_c014, 0x3ff5_c044, 0x3ff5_c108, 0x3ff5_c0cc,
            0x3ff5_c124,
        ];
        let mut dig_mem = [0u32; PHY_ESP32_DIG_REG_COUNT];
        for (i, &addr) in DIG_ADDRS.iter().enumerate() {
            mock_set_reg(addr, 0xa000 + i as u32);
        }
        assert_eq!(phy_dig_reg_backup(true, core::ptr::null_mut()), 0);
        assert_eq!(
            phy_dig_reg_backup(true, dig_mem.as_mut_ptr()) as usize,
            PHY_ESP32_DIG_REG_COUNT
        );
        for &addr in &DIG_ADDRS {
            mock_set_reg(addr, 0);
        }
        assert_eq!(
            phy_dig_reg_backup(false, dig_mem.as_mut_ptr()) as usize,
            PHY_ESP32_DIG_REG_COUNT
        );
        for (i, &addr) in DIG_ADDRS.iter().enumerate() {
            assert_eq!(mock_get_reg(addr), 0xa000 + i as u32);
        }

        let mut freq_mem = [0u32; 4];
        phy_freq_mem_backup(true, core::ptr::null_mut());
        phy_freq_mem_backup(true, freq_mem.as_mut_ptr());
        phy_freq_mem_backup(false, freq_mem.as_mut_ptr());
        let m = host_mock::snapshot();
        assert_eq!(m.rtc_backup_calls, 1);
        assert_eq!(m.rtc_recovery_calls, 1);
    }

    state_restore(saved);
}

#[test]
fn test_cal_checksum_save_restore_and_lifecycle() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let saved = state_copy();
    mmio_reset();
    host_mock::reset();

    unsafe {
        // Init param clamping
        let mut init_data = EspPhyInitData { params: [0; 128] };
        init_data.params[1] = 1; // 26 MHz XTAL
        for i in 0..14usize {
            init_data.params[2 + i] = 120;
        }
        assert_eq!(register_chipv7_phy_init_param(core::ptr::null()), -1);
        assert_eq!(register_chipv7_phy_init_param(&init_data), 0);
        assert_eq!(state_copy().xtal_freq, 1);
        assert_eq!(state_copy().tx_pwr_limit[0], 80);
        assert_eq!(state_copy().tx_pwr_limit[13], 66);
        assert_eq!(state_copy().most_tpw, 80);

        // Full registration with empty cal_data -> triggers full cal & writes checksum
        let mut cal = EspPhyCalibrationData {
            version: [0; 4],
            mac: [0; 6],
            opaque: [0; 1894],
        };
        let rc = register_chipv7_phy(&init_data, &mut cal, PHY_RF_CAL_PARTIAL);
        assert_eq!(rc, 1); // initial empty cal failed verification -> ran FULL cal
        assert!(state_copy().cal_done);
        assert!(state_copy().rf_enabled);
        assert_eq!(state_copy().cur_chan, 11);
        assert!(!host_mock::snapshot().pwdet_power);
        assert_eq!(host_mock::snapshot().rfpll_reset_calls, 1);
        assert_eq!(
            phy_esp32_cal_data_verify_or_sign(true, &mut cal, phy_get_rf_cal_version()),
            0
        );

        // Bit flip invalidates checksum; NULL or wrong version fails
        let raw = core::slice::from_raw_parts_mut(
            (&mut cal as *mut EspPhyCalibrationData) as *mut u8,
            core::mem::size_of::<EspPhyCalibrationData>(),
        );
        raw[24] ^= 0x80;
        assert_eq!(
            phy_esp32_cal_data_verify_or_sign(true, &mut cal, phy_get_rf_cal_version()),
            1
        );
        let raw = core::slice::from_raw_parts_mut(
            (&mut cal as *mut EspPhyCalibrationData) as *mut u8,
            core::mem::size_of::<EspPhyCalibrationData>(),
        );
        raw[24] ^= 0x80;
        assert_eq!(
            phy_esp32_cal_data_verify_or_sign(true, &mut cal, phy_get_rf_cal_version() + 1),
            1
        );
        assert_eq!(
            phy_esp32_cal_data_verify_or_sign(
                true,
                core::ptr::null_mut(),
                phy_get_rf_cal_version()
            ),
            1
        );

        // Second boot with PHY_RF_CAL_NONE restores saved cal cleanly (returns 0)
        let cal_snapshot = state_copy();
        state_restore(saved);
        mmio_reset();
        host_mock::reset();
        let rc = register_chipv7_phy(&init_data, &mut cal, PHY_RF_CAL_NONE);
        assert_eq!(rc, 0);
        assert!(state_copy().cal_done);
        assert!(state_copy().rf_enabled);
        assert_eq!(state_copy().txcap_tbl, cal_snapshot.txcap_tbl);
        assert_eq!(state_copy().pbus_dco_tbl, cal_snapshot.pbus_dco_tbl);
        assert_eq!(
            host_mock::snapshot().last_txiq_reg[0],
            cal_snapshot.txiq_mis[0]
        );
        assert_eq!(
            host_mock::snapshot().last_rxiq_reg[1],
            cal_snapshot.rxiq_mis[1]
        );

        // Close RF then wake up on custom channel/BW
        chip_v7_set_chan_nomac(6, 1);
        phy_close_rf();
        assert!(!state_copy().rf_enabled);
        assert!(host_mock::snapshot().xpd_tx_off_calls >= 1);
        assert!(host_mock::snapshot().xpd_rx_off_calls >= 1);
        assert_eq!(mock_get_reg(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) & 0x2, 0);

        phy_wakeup_init();
        assert!(state_copy().rf_enabled);
        assert_eq!(state_copy().cur_chan, 6);
        assert_eq!(state_copy().cur_bw, 1);
        assert_eq!(host_mock::snapshot().last_chan_freq, 6);
        assert_eq!(mock_get_reg(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) & 0x2, 0x2);

        // wifi_only=true skips BT init
        phy_set_wifi_mode_only(true);
        let bt_before = host_mock::snapshot().bt_init_calls;
        phy_wakeup_init();
        assert_eq!(host_mock::snapshot().bt_init_calls, bt_before);

        // Silence unused import warning for rom module
        let _ = rom::PHY_ESP32_CAL_MAGIC;
    }

    state_restore(saved);
}
