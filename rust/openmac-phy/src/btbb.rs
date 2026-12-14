//! Pure-Rust replacement for `components/esp_phy/src/btbb_init.c`.

use core::sync::atomic::{AtomicU8, Ordering};
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    fn bt_bb_v2_init_cmplx(print_ver: u8);
}

static BTBB_LOCK: Spinlock = Spinlock::new();
static BTBB_REF: AtomicU8 = AtomicU8::new(0);

#[no_mangle]
pub unsafe extern "C" fn esp_btbb_enable() {
    if !(sdkconfig::CONFIG_BT_ENABLED || sdkconfig::CONFIG_IEEE802154_ENABLED) {
        return;
    }
    BTBB_LOCK.enter();
    let prev = BTBB_REF.fetch_add(1, Ordering::Relaxed);
    if prev == 0 {
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        bt_bb_v2_init_cmplx(1);
    }
    BTBB_LOCK.exit();
}

#[no_mangle]
pub unsafe extern "C" fn esp_btbb_disable() {
    if !(sdkconfig::CONFIG_BT_ENABLED || sdkconfig::CONFIG_IEEE802154_ENABLED) {
        return;
    }
    BTBB_LOCK.enter();
    let cur = BTBB_REF.load(Ordering::Relaxed);
    if cur > 0 {
        BTBB_REF.store(cur - 1, Ordering::Relaxed);
    }
    BTBB_LOCK.exit();
}
