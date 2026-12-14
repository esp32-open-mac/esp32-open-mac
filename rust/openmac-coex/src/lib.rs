#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types)]

pub mod coex;
pub mod pti;

pub use coex::*;
pub use pti::*;
