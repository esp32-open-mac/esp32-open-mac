#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

pub use openmac_idf_sys;
pub use rust_crate;

#[cfg(all(not(test), any(target_arch = "xtensa", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    rust_crate::ffi::log_msg(1, "openmac_rs", "fatal panic in openmac Rust firmware");
    loop {}
}
