#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EspPhyInitData {
    pub params: [u8; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EspPhyCalibrationData {
    pub version: [u8; 4],
    pub mac: [u8; 6],
    pub opaque: [u8; 1894],
}

pub const PHY_RF_CAL_PARTIAL: u32 = 0;
pub const PHY_RF_CAL_NONE: u32 = 1;
pub const PHY_RF_CAL_FULL: u32 = 2;
pub const ESP_CAL_DATA_CHECK_FAIL: i32 = 1;

pub mod btbb;
pub mod common;
pub mod init;
pub mod init_data;
pub mod lib_printf;
pub mod override_hooks;

#[cfg(any(not(any(target_arch = "xtensa", target_os = "none")), openmac_target_esp32))]
pub mod esp32;

#[cfg(any(not(any(target_arch = "xtensa", target_os = "none")), openmac_target_esp32s3))]
pub mod esp32s3;

pub use btbb::*;
pub use common::*;
pub use init::*;
pub use init_data::*;
pub use lib_printf::*;
pub use override_hooks::*;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32))]
pub use esp32::*;

#[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32s3))]
pub use esp32s3::*;
