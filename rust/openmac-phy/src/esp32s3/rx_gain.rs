//! ESP32-S3 baseband RX AGC gain & FFT scale control.
//!
//! All ISR-reachable functions are placed in `.iram1.openmac` and state statics
//! in `.dram1.openmac` because `wifi_interrupt_handler` -> `openmac_csi_isr_latch_rx_gain`
//! invokes them from interrupt context.

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use openmac_idf_sys::mmio::{read32, write32};

pub const PHY_S3_BB_RX_GAIN_CTRL_REG: u32 = 0x6001_c02c;
pub const PHY_S3_BB_RX_GAIN_LIVE_REG: u32 = 0x6001_c06c;
pub const PHY_S3_BB_FFT_SCALE_CTRL_REG: u32 = 0x6001_cc00;

pub const PHY_S3_RX_GAIN_FORCE_EN_BIT: u32 = 1 << 23;
pub const PHY_S3_RX_GAIN_FORCE_SHIFT: u32 = 24;
pub const PHY_S3_RX_GAIN_FORCE_MASK: u32 = 0xff00_0000;
pub const PHY_S3_RX_GAIN_MAX_SHIFT: u32 = 8;
pub const PHY_S3_RX_GAIN_MAX_MASK: u32 = 0x0000_7f00;

pub const PHY_S3_FFT_SCALE_FORCE_EN_BIT: u32 = 1 << 19;
pub const PHY_S3_FFT_SCALE_VAL_SHIFT: u32 = 20;
pub const PHY_S3_FFT_SCALE_VAL_MASK: u32 = 0x0ff0_0000;

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_GAIN_FORCED: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_RX_GAIN_INDEX: AtomicU8 = AtomicU8::new(0);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_FFT_SCALE_FORCED: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_FFT_SCALE_VAL: AtomicU8 = AtomicU8::new(0);

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_s3_get_max_rx_gain() -> u8 {
    let reg = read32(PHY_S3_BB_RX_GAIN_CTRL_REG);
    let max_gain = ((reg & PHY_S3_RX_GAIN_MAX_MASK) >> PHY_S3_RX_GAIN_MAX_SHIFT) as u8;
    if max_gain != 0 {
        max_gain
    } else {
        80
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_s3_get_rx_gain() -> u8 {
    if S_RX_GAIN_FORCED.load(Ordering::Relaxed) {
        return S_RX_GAIN_INDEX.load(Ordering::Relaxed);
    }
    (read32(PHY_S3_BB_RX_GAIN_LIVE_REG) & 0xff) as u8
}

#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
unsafe fn apply_rx_gain_hw(enable: bool, gain_idx: u8) {
    let mut reg = read32(PHY_S3_BB_RX_GAIN_CTRL_REG);
    // Clear force_en first so updating force_gain while locked always re-latches.
    reg &= !(PHY_S3_RX_GAIN_FORCE_MASK | PHY_S3_RX_GAIN_FORCE_EN_BIT);
    reg |= (gain_idx as u32) << PHY_S3_RX_GAIN_FORCE_SHIFT;
    write32(PHY_S3_BB_RX_GAIN_CTRL_REG, reg);

    if enable {
        write32(PHY_S3_BB_RX_GAIN_CTRL_REG, reg | PHY_S3_RX_GAIN_FORCE_EN_BIT);
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_s3_force_rx_gain(enable: bool, gain_idx: i32) {
    let max_gain = phy_s3_get_max_rx_gain() as i32;
    let clamped = if gain_idx < 0 {
        0
    } else if gain_idx > max_gain {
        max_gain
    } else {
        gain_idx
    } as u8;

    S_RX_GAIN_FORCED.store(enable, Ordering::Relaxed);
    S_RX_GAIN_INDEX.store(clamped, Ordering::Relaxed);
    apply_rx_gain_hw(enable, clamped);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_s3_force_fft_scale(enable: bool, scale: u8) {
    S_FFT_SCALE_FORCED.store(enable, Ordering::Relaxed);
    S_FFT_SCALE_VAL.store(scale, Ordering::Relaxed);

    let mut reg = read32(PHY_S3_BB_FFT_SCALE_CTRL_REG);
    reg &= !(PHY_S3_FFT_SCALE_VAL_MASK | PHY_S3_FFT_SCALE_FORCE_EN_BIT);
    reg |= (scale as u32) << PHY_S3_FFT_SCALE_VAL_SHIFT;
    if enable {
        reg |= PHY_S3_FFT_SCALE_FORCE_EN_BIT;
    }
    write32(PHY_S3_BB_FFT_SCALE_CTRL_REG, reg);
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_s3_reapply_rx_gain() {
    if S_RX_GAIN_FORCED.load(Ordering::Relaxed) {
        apply_rx_gain_hw(true, S_RX_GAIN_INDEX.load(Ordering::Relaxed));
    }
    if S_FFT_SCALE_FORCED.load(Ordering::Relaxed) {
        phy_s3_force_fft_scale(true, S_FFT_SCALE_VAL.load(Ordering::Relaxed));
    }
}

#[cfg_attr(
    all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3),
    no_mangle
)]
pub unsafe extern "C" fn phy_s3_is_rx_gain_forced(out_gain_idx: *mut u8) -> bool {
    if !out_gain_idx.is_null() {
        *out_gain_idx = S_RX_GAIN_INDEX.load(Ordering::Relaxed);
    }
    S_RX_GAIN_FORCED.load(Ordering::Relaxed)
}
