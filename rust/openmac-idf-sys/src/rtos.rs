//! Minimal `#![no_std]` FreeRTOS / ESP-IDF runtime helpers.

use core::cell::UnsafeCell;

pub const QUEUE_TYPE_BASE: u8 = 0;
pub const QUEUE_TYPE_MUTEX: u8 = 1;
pub const QUEUE_TYPE_BINARY_SEMAPHORE: u8 = 3;
pub const QUEUE_SEND_TO_BACK: i32 = 0;
pub const PD_FALSE: i32 = 0;
pub const PD_TRUE: i32 = 1;

/// Layout-compatible with ESP-IDF `portMUX_TYPE` (`spinlock_t`: `{ owner: u32, count: u32 }`).
#[repr(C)]
pub struct Spinlock {
    inner: UnsafeCell<[u32; 2]>,
}

unsafe impl Sync for Spinlock {}

impl Spinlock {
    /// Matches `SPINLOCK_INITIALIZER` (`owner = 0xB33FFFFF`, `count = 0`).
    pub const fn new() -> Self {
        Self {
            inner: UnsafeCell::new([0xB33F_FFFF, 0]),
        }
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub fn enter(&self) {
        #[cfg(openmac_has_idf_bindings)]
        unsafe {
            crate::raw::xPortEnterCriticalTimeout(
                self.inner.get() as *mut crate::raw::portMUX_TYPE,
                -1,
            );
        }
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub fn exit(&self) {
        #[cfg(openmac_has_idf_bindings)]
        unsafe {
            crate::raw::vPortExitCritical(self.inner.get() as *mut crate::raw::portMUX_TYPE);
        }
    }
}

#[inline(always)]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub fn delay_us(us: u32) {
    #[cfg(openmac_has_idf_bindings)]
    unsafe {
        crate::raw::esp_rom_delay_us(us);
    }
    #[cfg(not(openmac_has_idf_bindings))]
    let _ = us;
}

#[cfg(not(openmac_has_idf_bindings))]
mod host_time {
    use core::sync::atomic::{AtomicI64, Ordering};
    static MOCK_TIME_US: AtomicI64 = AtomicI64::new(0);

    pub fn set(us: i64) {
        MOCK_TIME_US.store(us, Ordering::Relaxed);
    }

    pub fn get() -> i64 {
        MOCK_TIME_US.load(Ordering::Relaxed)
    }
}

#[cfg(not(openmac_has_idf_bindings))]
pub fn mock_set_time_us(us: i64) {
    host_time::set(us);
}

#[inline(always)]
pub fn time_us() -> i64 {
    #[cfg(openmac_has_idf_bindings)]
    unsafe {
        crate::raw::esp_timer_get_time()
    }
    #[cfg(not(openmac_has_idf_bindings))]
    {
        host_time::get()
    }
}
