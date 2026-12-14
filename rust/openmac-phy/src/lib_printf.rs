//! Pure-Rust replacement for `components/esp_phy/src/lib_printf.c`.

use core::ffi::{c_char, c_int};

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    fn vsnprintf(s: *mut c_char, n: usize, format: *const c_char, ap: core::ffi::VaList) -> c_int;
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe fn lib_printf(tag: *const c_char, format: *const c_char, args: core::ffi::VaList) -> c_int {
    let mut temp = [0u8; 80];
    let len = vsnprintf(temp.as_mut_ptr() as *mut c_char, temp.len() - 1, format, args);
    temp[79] = 0;
    let mut i = (len - 1).min(78);
    while i >= 0 {
        let b = temp[i as usize];
        if b != b'\n' && b != b'\r' && b != b' ' {
            break;
        }
        temp[i as usize] = 0;
        i -= 1;
    }
    if i > 0 {
        openmac_idf_sys::raw::esp_log_write(
            openmac_idf_sys::raw::esp_log_level_t_ESP_LOG_INFO,
            tag,
            b"I %s: %s\n\0".as_ptr() as *const c_char,
            tag,
            temp.as_ptr() as *const c_char,
        );
    }
    len
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn phy_printf(format: *const c_char, args: ...) -> c_int {
    lib_printf(b"phy\0".as_ptr() as *const c_char, format, args)
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[no_mangle]
pub unsafe extern "C" fn phy_printf(_format: *const c_char) -> c_int {
    0
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn rtc_printf(format: *const c_char, args: ...) -> c_int {
    lib_printf(b"rtc\0".as_ptr() as *const c_char, format, args)
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[no_mangle]
pub unsafe extern "C" fn rtc_printf(_format: *const c_char) -> c_int {
    0
}
