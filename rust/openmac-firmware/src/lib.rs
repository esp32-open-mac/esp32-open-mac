#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

pub use openmac_coex;
pub use openmac_crypto;
pub use openmac_csi;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use openmac_csi::csi::device as csi_device;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use openmac_csi::stream::device as aquila_stream_device;
pub use openmac_hal;
pub use openmac_idf_sys;
pub use openmac_phy;
pub use openmac_wifi;
pub use rust_crate;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use rust_crate::interface::device as mac_interface;

#[cfg(all(not(test), any(target_arch = "xtensa", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    rust_crate::ffi::log_msg(1, "openmac_rs", "fatal panic in openmac Rust firmware");
    loop {}
}
