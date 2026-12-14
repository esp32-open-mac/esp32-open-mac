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
