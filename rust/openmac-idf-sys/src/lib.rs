#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

pub const IS_ESP32: bool = cfg!(openmac_target_esp32);
pub const IS_ESP32S3: bool = cfg!(openmac_target_esp32s3);

pub mod mmio;
pub mod rtos;

pub mod sdkconfig {
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/sdkconfig.rs"));
}

#[cfg(openmac_has_idf_bindings)]
pub mod raw {
    #![allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code, clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/idf_bindings.rs"));
}

#[cfg(all(openmac_has_idf_bindings, openmac_target_esp32s3))]
pub const WIFI_PWR_INTR_SOURCE: Option<u32> =
    Some(raw::periph_interrupt_t_ETS_WIFI_PWR_INTR_SOURCE as u32);

#[cfg(all(openmac_has_idf_bindings, not(openmac_target_esp32s3)))]
pub const WIFI_PWR_INTR_SOURCE: Option<u32> = None;

#[cfg(all(openmac_has_idf_bindings, openmac_target_esp32s3))]
pub const MODEM_RST_EN_REG: u32 = raw::SYSCON_WIFI_RST_EN_REG;

#[cfg(all(openmac_has_idf_bindings, openmac_target_esp32))]
pub const MODEM_RST_EN_REG: u32 = raw::DPORT_CORE_RST_EN_REG;
