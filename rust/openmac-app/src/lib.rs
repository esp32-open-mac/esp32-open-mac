#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_coex;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_csi;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_hal;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_phy;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_wifi;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate rust_crate;

pub mod app_config {
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/app_config.rs"));
}

#[cfg(openmac_has_app_bindings)]
pub mod bindings {
    #![allow(
        warnings,
        non_camel_case_types,
        non_snake_case,
        non_upper_case_globals,
        dead_code,
        clippy::all
    )]
    include!(concat!(env!("OUT_DIR"), "/app_bindings.rs"));

    extern "C" {
        pub fn xTaskCreatePinnedToCore(
            pxTaskCode: Option<unsafe extern "C" fn(*mut core::ffi::c_void)>,
            pcName: *const core::ffi::c_char,
            usStackDepth: u32,
            pvParameters: *mut core::ffi::c_void,
            uxPriority: UBaseType_t,
            pxCreatedTask: *mut TaskHandle_t,
            xCoreID: BaseType_t,
        ) -> BaseType_t;
    }
}

#[cfg(openmac_has_app_bindings)]
pub(crate) mod util {
    use crate::bindings;
    use core::cell::UnsafeCell;
    use core::ffi::{c_char, c_int, c_ulong, c_void};

    /// `Sync` wrapper around `UnsafeCell` for single-owner or spinlock-guarded statics.
    pub struct SyncCell<T>(pub UnsafeCell<T>);
    unsafe impl<T> Sync for SyncCell<T> {}

    impl<T> SyncCell<T> {
        pub const fn new(v: T) -> Self {
            Self(UnsafeCell::new(v))
        }

        #[inline(always)]
        pub fn get(&self) -> *mut T {
            self.0.get()
        }
    }

    extern "C" {
        pub fn printf(fmt: *const c_char, ...) -> c_int;
        pub fn snprintf(s: *mut c_char, n: usize, fmt: *const c_char, ...) -> c_int;
        pub fn getchar() -> c_int;
        pub fn malloc(size: usize) -> *mut c_void;
        pub fn calloc(nmemb: usize, size: usize) -> *mut c_void;
        pub fn free(ptr: *mut c_void);
        pub fn strlen(s: *const c_char) -> usize;
        pub fn strcmp(a: *const c_char, b: *const c_char) -> c_int;
        pub fn strtoul(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> c_ulong;
        pub fn atoi(nptr: *const c_char) -> c_int;
        pub fn _esp_error_check_failed(
            rc: bindings::esp_err_t,
            file: *const c_char,
            line: c_int,
            function: *const c_char,
            expression: *const c_char,
        ) -> !;
    }

    #[inline(always)]
    pub fn pd_ms_to_ticks(ms: u32) -> u32 {
        let hz = bindings::APP_CONFIG_TICK_RATE_HZ as u64;
        (((ms as u64) * hz) / 1000) as u32
    }

    #[inline(always)]
    pub unsafe fn get_errno() -> c_int {
        let p = bindings::__errno();
        if p.is_null() {
            0
        } else {
            *p
        }
    }

    #[inline(always)]
    pub fn ip4_octets(addr: u32) -> (u32, u32, u32, u32) {
        let b = addr.to_ne_bytes();
        (b[0] as u32, b[1] as u32, b[2] as u32, b[3] as u32)
    }

    #[inline(always)]
    pub unsafe fn esp_error_check(err: bindings::esp_err_t, expr: *const c_char) {
        if err != bindings::APP_ESP_OK {
            _esp_error_check_failed(err, c"openmac-app".as_ptr(), 0, c"openmac".as_ptr(), expr);
        }
    }

    /// Copy a Rust `&str` into a NUL-terminated stack buffer.
    pub fn copy_str_to_c<const N: usize>(s: &str, buf: &mut [u8; N]) -> *const c_char {
        let n = s.len().min(N - 1);
        buf[..n].copy_from_slice(&s.as_bytes()[..n]);
        buf[n] = 0;
        buf.as_ptr() as *const c_char
    }
}

pub mod mac;
pub mod main_app;
pub mod ota_server;

#[cfg(openmac_has_app_bindings)]
pub use mac::*;
#[cfg(openmac_has_app_bindings)]
pub use main_app::*;
pub use ota_server::*;
