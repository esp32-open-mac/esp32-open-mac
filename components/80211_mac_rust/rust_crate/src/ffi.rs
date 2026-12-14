#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]
#![allow(dead_code)]

pub mod sys {
    #![allow(non_upper_case_globals)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(unnecessary_transmutes)]
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use sys::*;

/* Compile-time ABI size assertions for target-accurate wifi_pkt_rx_ctrl_openmac_t layout */
#[cfg(openmac_target_esp32s3)]
const _: () = assert!(core::mem::size_of::<wifi_pkt_rx_ctrl_openmac_t>() == 48);

#[cfg(openmac_target_esp32)]
const _: () = assert!(core::mem::size_of::<wifi_pkt_rx_ctrl_openmac_t>() == 28);

/// Constant-time slice comparison returning `true` when both slices have equal length and content.
#[inline(never)]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        // Volatile read prevents compiler short-circuit optimisation across secret bytes.
        let av = unsafe { core::ptr::read_volatile(&a[i]) };
        let bv = unsafe { core::ptr::read_volatile(&b[i]) };
        diff |= av ^ bv;
    }
    diff == 0
}

/// Zeroise sensitive memory via the pure-C `mbedtls_platform_zeroize` wrapper.
#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    if !buf.is_empty() {
        unsafe {
            sys::rs_crypto_zeroize(buf.as_mut_ptr() as *mut core::ffi::c_void, buf.len());
        }
    }
}

/// Yield the current FreeRTOS task (`ms == 0`) or delay at least one tick (`ms > 0`).
#[inline]
pub fn task_yield_or_delay(ms: u32) {
    unsafe {
        sys::rs_task_yield_or_delay(ms);
    }
}

/// Log a message through the platform `rs_log` bridge using fixed stack buffers (no heap).
pub fn log_msg(level: u8, tag: &str, msg: &str) {
    let mut tag_buf = [0u8; 32];
    let mut msg_buf = [0u8; 192];

    let tag_len = tag.len().min(tag_buf.len() - 1);
    tag_buf[..tag_len].copy_from_slice(&tag.as_bytes()[..tag_len]);
    tag_buf[tag_len] = 0;

    let msg_len = msg.len().min(msg_buf.len() - 1);
    msg_buf[..msg_len].copy_from_slice(&msg.as_bytes()[..msg_len]);
    msg_buf[msg_len] = 0;

    unsafe {
        sys::rs_log(
            level,
            tag_buf.as_ptr() as *const core::ffi::c_char,
            msg_buf.as_ptr() as *const core::ffi::c_char,
        );
    }
}
