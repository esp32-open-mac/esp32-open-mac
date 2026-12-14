#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types, non_upper_case_globals)]

pub mod hardware;
pub mod hwinit;
pub mod regs;

pub use hardware::*;
pub use hwinit::*;
