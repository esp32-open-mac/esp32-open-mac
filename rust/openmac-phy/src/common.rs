//! Pure-Rust replacement for `components/esp_phy/src/phy_common.c`.

use core::cell::UnsafeCell;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use core::ffi::c_void;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use openmac_idf_sys::raw as idf;
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;

#[repr(transparent)]
struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}
impl<T> SyncCell<T> {
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }
    #[inline(always)]
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    fn phy_param_track_tot(en_wifi: bool, en_ble_154: bool);
    fn ant_dft_cfg(default_ant: bool);
    fn ant_tx_cfg(ant0: u8);
    fn ant_rx_cfg(auto_en: bool, ant0: u8, ant1: u8);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_PHY_MODEM_FLAG: AtomicU16 = AtomicU16::new(0);

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_PHY_ANT_NEED_UPDATE_FLAG: AtomicBool = AtomicBool::new(false);

static S_PLL_TS_LOCK: Spinlock = Spinlock::new();
static S_WIFI_PREV_TS: SyncCell<i64> = SyncCell::new(0);
static S_BT_PREV_TS: SyncCell<i64> = SyncCell::new(0);

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
static S_PLL_TIMER: SyncCell<idf::esp_timer_handle_t> = SyncCell::new(ptr::null_mut());

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
static S_PHY_ANT_GPIO_CFG: SyncCell<idf::esp_phy_ant_gpio_config_t> =
    SyncCell::new(unsafe { core::mem::zeroed() });
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
static S_PHY_ANT_CFG: SyncCell<idf::esp_phy_ant_config_t> =
    SyncCell::new(unsafe { core::mem::zeroed() });

const PHY_MODEM_WIFI: u32 = 1;
const PHY_MODEM_BT: u32 = 2;
const PHY_MODEM_IEEE802154: u32 = 4;

const PHY_TRACK_PLL_PERIOD_US: i64 = sdkconfig::CONFIG_ESP_PHY_PLL_TRACK_PERIOD_MS * 1000;

#[no_mangle]
pub extern "C" fn phy_enabled_modem_contains(modem: u32) -> bool {
    (S_PHY_MODEM_FLAG.load(Ordering::Relaxed) as u32 & modem) != 0
}

#[no_mangle]
pub extern "C" fn phy_set_modem_flag(modem: u32) {
    S_PHY_MODEM_FLAG.fetch_or(modem as u16, Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn phy_clr_modem_flag(modem: u32) {
    S_PHY_MODEM_FLAG.fetch_and(!(modem as u16), Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn phy_get_modem_flag() -> u32 {
    S_PHY_MODEM_FLAG.load(Ordering::Relaxed) as u32
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub extern "C" fn phy_ant_need_update() -> bool {
    S_PHY_ANT_NEED_UPDATE_FLAG.load(Ordering::Relaxed)
}

#[no_mangle]
pub extern "C" fn phy_ant_clr_update_flag() {
    S_PHY_ANT_NEED_UPDATE_FLAG.store(false, Ordering::Relaxed);
}

unsafe fn phy_track_pll_internal() {
    if sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
        return;
    }
    let mut wifi_track = false;
    let mut ble_track = false;
    let now = openmac_idf_sys::rtos::time_us();

    S_PLL_TS_LOCK.enter();
    if sdkconfig::CONFIG_ESP_WIFI_ENABLED && phy_enabled_modem_contains(PHY_MODEM_WIFI) {
        wifi_track = true;
        *S_WIFI_PREV_TS.get() = now;
    }
    if (sdkconfig::CONFIG_IEEE802154_ENABLED || sdkconfig::CONFIG_BT_ENABLED)
        && phy_enabled_modem_contains(PHY_MODEM_BT | PHY_MODEM_IEEE802154)
    {
        ble_track = true;
        *S_BT_PREV_TS.get() = now;
    }
    S_PLL_TS_LOCK.exit();

    if wifi_track || ble_track {
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        phy_param_track_tot(wifi_track, ble_track);
    }
}

#[no_mangle]
pub unsafe extern "C" fn phy_track_pll() {
    if sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
        return;
    }
    let now = openmac_idf_sys::rtos::time_us();
    S_PLL_TS_LOCK.enter();
    let wifi_prev = *S_WIFI_PREV_TS.get();
    let bt_prev = *S_BT_PREV_TS.get();
    S_PLL_TS_LOCK.exit();

    let mut need = false;
    if sdkconfig::CONFIG_ESP_WIFI_ENABLED && phy_enabled_modem_contains(PHY_MODEM_WIFI) {
        need |= (now - wifi_prev) > PHY_TRACK_PLL_PERIOD_US;
    }
    if (sdkconfig::CONFIG_IEEE802154_ENABLED || sdkconfig::CONFIG_BT_ENABLED)
        && phy_enabled_modem_contains(PHY_MODEM_BT | PHY_MODEM_IEEE802154)
    {
        need |= (now - bt_prev) > PHY_TRACK_PLL_PERIOD_US;
    }
    if need {
        phy_track_pll_internal();
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe extern "C" fn phy_track_pll_timer_callback(_arg: *mut c_void) {
    let mut lock = crate::init::phy_get_lock();
    idf::_lock_acquire(&mut lock);
    phy_track_pll_internal();
    idf::_lock_release(&mut lock);
}

#[no_mangle]
pub unsafe extern "C" fn phy_track_pll_init() {
    if sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
        return;
    }
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let mut args: idf::esp_timer_create_args_t = core::mem::zeroed();
        args.callback = Some(phy_track_pll_timer_callback);
        args.name = b"phy-track-pll-timer\0".as_ptr() as *const core::ffi::c_char;
        let err = idf::esp_timer_create(&args, S_PLL_TIMER.get());
        assert!(err == 0, "esp_timer_create(phy-track-pll-timer) failed");
        let err = idf::esp_timer_start_periodic(*S_PLL_TIMER.get(), PHY_TRACK_PLL_PERIOD_US as u64);
        assert!(err == 0, "esp_timer_start_periodic(phy-track-pll) failed");
    }
}

#[no_mangle]
pub unsafe extern "C" fn phy_track_pll_deinit() {
    if sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
        return;
    }
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let t = *S_PLL_TIMER.get();
        if !t.is_null() {
            let _ = idf::esp_timer_stop(t);
            let _ = idf::esp_timer_delete(t);
            *S_PLL_TIMER.get() = ptr::null_mut();
        }
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn phy_ant_update() {
    let cfg = &*S_PHY_ANT_CFG.get();
    let ant0 = cfg.enabled_ant0() as u8;
    let ant1 = cfg.enabled_ant1() as u8;

    let (rx_ant0, rx_ant1, rx_auto) = match cfg.rx_ant_mode {
        idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_ANT0 => (ant0, ant0, false),
        idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_ANT1 => (ant1, ant1, false),
        idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_AUTO => (ant0, ant1, true),
        _ => (ant0, ant0, false),
    };
    let tx_ant0 = match cfg.tx_ant_mode {
        idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_ANT1 => ant1,
        _ => ant0,
    };
    let def_ant = cfg.rx_ant_default == idf::esp_phy_ant_t_ESP_PHY_ANT_ANT1;

    ant_dft_cfg(def_ant);
    ant_tx_cfg(tx_ant0);
    ant_rx_cfg(rx_auto, rx_ant0, rx_ant1);
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[no_mangle]
pub unsafe extern "C" fn phy_ant_update() {}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn esp_phy_set_ant_gpio(
    config: *mut idf::esp_phy_ant_gpio_config_t,
) -> idf::esp_err_t {
    if config.is_null() {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    let cfg = &*config;
    for i in 0..4usize {
        if cfg.gpio_cfg[i].gpio_select() == 1
            && idf::esp_gpio_is_reserved(cfg.gpio_cfg[i].gpio_num() as u64)
        {
            return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
        }
    }
    for i in 0..4usize {
        if cfg.gpio_cfg[i].gpio_select() == 1 {
            let io_num = cfg.gpio_cfg[i].gpio_num() as u32;
            let mut io_conf: idf::gpio_config_t = core::mem::zeroed();
            io_conf.intr_type = idf::gpio_int_type_t_GPIO_INTR_DISABLE;
            io_conf.mode = idf::gpio_mode_t_GPIO_MODE_OUTPUT;
            io_conf.pin_bit_mask = 1u64 << io_num;
            let _ = idf::gpio_config(&io_conf);
            idf::esp_rom_gpio_connect_out_signal(io_num, idf::ANT_SEL0_IDX + (i as u32), false, false);
        }
    }
    *S_PHY_ANT_GPIO_CFG.get() = *cfg;
    idf::ESP_OK as idf::esp_err_t
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn esp_phy_get_ant_gpio(
    config: *mut idf::esp_phy_ant_gpio_config_t,
) -> idf::esp_err_t {
    if config.is_null() {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    *config = *S_PHY_ANT_GPIO_CFG.get();
    idf::ESP_OK as idf::esp_err_t
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn esp_phy_set_ant(
    config: *mut idf::esp_phy_ant_config_t,
) -> idf::esp_err_t {
    if config.is_null() {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    let cfg = &*config;
    if cfg.rx_ant_mode >= idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_MAX
        || cfg.tx_ant_mode >= idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_MAX
        || cfg.rx_ant_default >= idf::esp_phy_ant_t_ESP_PHY_ANT_MAX
    {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    if cfg.tx_ant_mode == idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_AUTO
        && cfg.rx_ant_mode != idf::esp_phy_ant_mode_t_ESP_PHY_ANT_MODE_AUTO
    {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    *S_PHY_ANT_CFG.get() = *cfg;
    if phy_get_modem_flag() == 0 {
        S_PHY_ANT_NEED_UPDATE_FLAG.store(true, Ordering::Relaxed);
    } else {
        phy_ant_update();
    }
    idf::ESP_OK as idf::esp_err_t
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn esp_phy_get_ant(
    config: *mut idf::esp_phy_ant_config_t,
) -> idf::esp_err_t {
    if config.is_null() {
        return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
    }
    *config = *S_PHY_ANT_CFG.get();
    idf::ESP_OK as idf::esp_err_t
}
