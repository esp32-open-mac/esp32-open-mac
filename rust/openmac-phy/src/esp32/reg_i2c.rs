//! ESP32 PHY version, analogue I2C, AGC, antenna, and register retention.

use core::ffi::c_char;
use core::fmt::Write as _;

use openmac_idf_sys::mmio::{clear_bits32, read32, rmw32, set_bits32, write32};
use openmac_idf_sys::sdkconfig;

use super::init::{g_phy_esp32_state, phy_get_rf_cal_version};
use super::rom::{
    self, PHY_ESP32_ANA_CONFIG_REG, PHY_ESP32_BB_AGC_ANT_CTRL, PHY_ESP32_DIG_REG_COUNT,
    PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG, PHY_ESP32_DPORT_WIFI_BB_CFG_REG, PHY_ESP32_FE_ANT_BT0_CTRL,
    PHY_ESP32_FE_ANT_BT1_CTRL, PHY_ESP32_FE_ANT_TX0_CTRL, PHY_ESP32_FE_ANT_TX1_CTRL,
    PHY_ESP32_I2C_APLL_MASK, PHY_ESP32_I2C_BBPLL_MASK,
};

/* ==========================================================================
 * 1. Version & Debug Helpers
 * ========================================================================== */

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static mut S_PHY_ESP32_VERSION_STR: [u8; 40] = [0; 40];

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl core::fmt::Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let max_len = self.buf.len().saturating_sub(1);
        for &b in s.as_bytes() {
            if self.pos >= max_len {
                break;
            }
            self.buf[self.pos] = b;
            self.pos += 1;
        }
        Ok(())
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn get_phy_version_str() -> *mut c_char {
    let ver = phy_get_rf_cal_version() & 0xffff;
    let buf = &mut *core::ptr::addr_of_mut!(S_PHY_ESP32_VERSION_STR);
    let mut w = BufWriter { buf, pos: 0 };
    let _ = write!(w, "{ver},open-esp32,rust,0.1.0");
    let end = w.pos;
    w.buf[end] = 0;
    w.buf.as_mut_ptr() as *mut c_char
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_get_vdd33() -> u16 {
    let crit = rom::phy_enter_critical();
    let vdd = rom::rom_phy_get_vdd33();
    rom::phy_exit_critical(crit);
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).vdd33 = vdd;
    vdd
}

/* ==========================================================================
 * 2. Analogue I2C Bus Accessors (with critical-section protection)
 * ========================================================================== */

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_i2c_read(block: u8, host_id: u8, reg: u8) -> u8 {
    let crit = rom::phy_enter_critical();
    rom::phy_i2c_enter_critical();
    let val = rom::rom_i2c_readReg(block, host_id, reg);
    rom::phy_i2c_exit_critical();
    rom::phy_exit_critical(crit);
    val
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_i2c_write(block: u8, host_id: u8, reg: u8, data: u8) {
    let crit = rom::phy_enter_critical();
    rom::phy_i2c_enter_critical();
    rom::rom_i2c_writeReg(block, host_id, reg, data);
    rom::phy_i2c_exit_critical();
    rom::phy_exit_critical(crit);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_i2c_read_mask(
    block: u8,
    host_id: u8,
    reg: u8,
    msb: u8,
    lsb: u8,
) -> u8 {
    let crit = rom::phy_enter_critical();
    rom::phy_i2c_enter_critical();
    let val = rom::rom_i2c_readReg_Mask(block, host_id, reg, msb, lsb);
    rom::phy_i2c_exit_critical();
    rom::phy_exit_critical(crit);
    val
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_i2c_write_mask(
    block: u8,
    host_id: u8,
    reg: u8,
    msb: u8,
    lsb: u8,
    data: u8,
) {
    let crit = rom::phy_enter_critical();
    rom::phy_i2c_enter_critical();
    rom::rom_i2c_writeReg_Mask(block, host_id, reg, msb, lsb, data);
    rom::phy_i2c_exit_critical();
    rom::phy_exit_critical(crit);
}

/* ==========================================================================
 * 3. AGC, Wi-Fi BB Enable, Coex, Antenna, and Register Retention
 * ========================================================================== */

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn disable_wifi_agc() {
    rom::rom_phy_disable_agc();
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn enable_wifi_agc() {
    rom::rom_phy_enable_agc();
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_wifi_enable_set(enable: u8) {
    if enable != 0 {
        set_bits32(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x0000_0002);
    } else {
        clear_bits32(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x0000_0002);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn coex_bt_high_prio() {
    if sdkconfig::CONFIG_BT_ENABLED {
        // When Bluetooth coexistence is enabled, raise BT baseband arbitration priority.
        set_bits32(PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG, 0x0000_0001);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_set_wifi_mode_only(wifi_only: bool) {
    (*core::ptr::addr_of_mut!(g_phy_esp32_state)).wifi_only = wifi_only;
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn ant_dft_cfg(default_ant: bool) {
    rmw32(
        PHY_ESP32_BB_AGC_ANT_CTRL,
        0x0000_0800,
        (u32::from(default_ant)) << 11,
    );
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn ant_tx_cfg(ant0: u8) {
    let a = u32::from(ant0);
    rmw32(PHY_ESP32_FE_ANT_TX0_CTRL, 0x00ff_ff00, (a << 8) | (a << 16));
    rmw32(PHY_ESP32_FE_ANT_TX1_CTRL, 0xff00_0000, a << 24);
    rmw32(PHY_ESP32_FE_ANT_BT0_CTRL, 0x0000_00ff, a);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn ant_rx_cfg(auto_en: bool, ant0: u8, ant1: u8) {
    let en = u32::from(auto_en);
    let a0 = u32::from(ant0);
    let a1 = u32::from(ant1);
    rmw32(
        PHY_ESP32_BB_AGC_ANT_CTRL,
        0x0000_000a,
        (en << 1) | (en << 3),
    );
    rmw32(PHY_ESP32_FE_ANT_TX0_CTRL, 0xff00_0000, a0 << 24);
    rmw32(
        PHY_ESP32_FE_ANT_TX1_CTRL,
        0x00ff_ffff,
        a0 | (a1 << 8) | (a1 << 16),
    );
    rmw32(
        PHY_ESP32_FE_ANT_BT0_CTRL,
        0xffff_ff00,
        (a0 << 8) | (a0 << 16) | (a1 << 24),
    );
    rmw32(PHY_ESP32_FE_ANT_BT1_CTRL, 0x0000_00ff, a1);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static DIG_REGS: [u32; PHY_ESP32_DIG_REG_COUNT] = [
    0x3ff5_cd0c, 0x3ff5_cc0c, 0x3ff5_cd08, 0x3ff5_cd04,
    0x3ff5_c074, 0x3ff5_c11c, 0x3ff4_60b0, 0x3ff4_60b4,
    0x3ff4_60b8, 0x3ff4_60bc, 0x3ff5_c860, 0x3ff5_c87c,
    0x3ff5_c02c, 0x3ff5_c018, 0x3ff5_c01c, 0x3ff5_c010,
    0x3ff5_c014, 0x3ff5_c044, 0x3ff5_c108, 0x3ff5_c0cc,
    0x3ff5_c124,
];

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_dig_reg_backup(backup_en: bool, mem_addr: *mut u32) -> u8 {
    if mem_addr.is_null() {
        return 0;
    }
    if backup_en {
        for (i, &addr) in DIG_REGS.iter().enumerate() {
            *mem_addr.add(i) = read32(addr);
        }
    } else {
        for (i, &addr) in DIG_REGS.iter().enumerate() {
            write32(addr, *mem_addr.add(i));
        }
    }
    PHY_ESP32_DIG_REG_COUNT as u8
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_freq_mem_backup(backup_en: bool, mem: *mut u32) {
    if mem.is_null() {
        return;
    }
    if backup_en {
        rom::rom_rtc_mem_backup(1, mem);
    } else {
        rom::rom_rtc_mem_recovery(1, mem);
    }
}

/* ==========================================================================
 * 4. ESP32 Front-End / Baseband Power & Register Bring-Up
 * ========================================================================== */

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_fe_bb_init() {
    // Ensure BBPLL and APLL internal I2C buses are enabled.
    clear_bits32(
        PHY_ESP32_ANA_CONFIG_REG,
        PHY_ESP32_I2C_BBPLL_MASK | PHY_ESP32_I2C_APLL_MASK,
    );

    // Initialise PBUS sequence memory and baseband/RF front-end state.
    rom::rom_set_pbus_mem();
    rom::rom_chip_v7_rx_init();
    rom::rom_chip_v7_tx_init();
    if !(*core::ptr::addr_of!(g_phy_esp32_state)).wifi_only {
        rom::rom_chip_v7_bt_init();
    }
    rom::rom_tx_pwctrl_bg_init();
    rom::rom_noise_floor_auto_set();
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32),
    no_mangle
)]
pub unsafe extern "C" fn phy_esp32_xpd_rf() {
    rom::rom_phy_disable_agc();
    phy_wifi_enable_set(0);
    rom::rom_pbus_debugmode();
    rom::rom_pbus_xpd_tx_off();
    rom::rom_pbus_xpd_rx_off();
    rom::rom_pbus_workmode();
}
