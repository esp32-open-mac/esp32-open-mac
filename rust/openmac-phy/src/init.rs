//! Pure-Rust replacement for `components/esp_phy/src/phy_init.c`.

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use openmac_idf_sys::mmio;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use openmac_idf_sys::raw as idf;
use openmac_idf_sys::rtos::{delay_us, Spinlock};
use openmac_idf_sys::{sdkconfig, IS_ESP32, IS_ESP32S3};

use crate::common::*;
use crate::init_data::phy_init_data;
use crate::{EspPhyCalibrationData, EspPhyInitData, ESP_CAL_DATA_CHECK_FAIL, PHY_RF_CAL_FULL, PHY_RF_CAL_NONE};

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
    fn get_phy_version_str() -> *mut c_char;
    fn phy_init_param_set(param: u8);
    fn phy_get_rf_cal_version() -> u32;
    fn register_chipv7_phy(
        init_data: *const EspPhyInitData,
        cal_data: *mut EspPhyCalibrationData,
        cal_mode: u32,
    ) -> i32;
    fn phy_wakeup_init();
    fn phy_close_rf();
    #[cfg(openmac_target_esp32s3)]
    fn phy_xpd_tsens();
    #[cfg(openmac_target_esp32)]
    fn coex_bt_high_prio();
    #[cfg(openmac_target_esp32s3)]
    fn phy_bbpll_en_usb(en: bool);
    fn calloc(nmemb: usize, size: usize) -> *mut core::ffi::c_void;
    fn free(ptr: *mut core::ffi::c_void);
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_PHY_INT_MUX: Spinlock = Spinlock::new();

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_BT_PD_COUNT: AtomicI32 = AtomicI32::new(0);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_BT_PD_LOCK: Spinlock = Spinlock::new();

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
static S_PHY_ACCESS_LOCK: SyncCell<idf::_lock_t> = SyncCell::new(ptr::null_mut());
#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
static S_PHY_ACCESS_LOCK: SyncCell<*mut core::ffi::c_void> = SyncCell::new(ptr::null_mut());

static S_IS_PHY_CALIBRATED: AtomicBool = AtomicBool::new(false);
static S_PHY_RF_EN_TS_LOCK: Spinlock = Spinlock::new();
static S_PHY_RF_EN_TS: SyncCell<i64> = SyncCell::new(0);

#[inline(always)]
unsafe fn phy_lock_acquire() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::_lock_acquire(S_PHY_ACCESS_LOCK.get());
}

#[inline(always)]
unsafe fn phy_lock_release() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::_lock_release(S_PHY_ACCESS_LOCK.get());
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub extern "C" fn phy_enter_critical() -> u32 {
    S_PHY_INT_MUX.enter();
    0
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub extern "C" fn phy_exit_critical(_level: u32) {
    S_PHY_INT_MUX.exit();
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_rf_get_on_ts() -> i64 {
    S_PHY_RF_EN_TS_LOCK.enter();
    let ts = *S_PHY_RF_EN_TS.get();
    S_PHY_RF_EN_TS_LOCK.exit();
    ts
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn esp_phy_common_clock_enable() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::wifi_bt_common_module_enable();
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn esp_phy_common_clock_disable() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::wifi_bt_common_module_disable();
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn esp_wifi_bt_power_domain_on() {
    S_WIFI_BT_PD_LOCK.enter();
    let prev = S_WIFI_BT_PD_COUNT.fetch_add(1, Ordering::Relaxed);
    if prev == 0 {
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            mmio::clear_bits32(idf::RTC_CNTL_DIG_PWC_REG, idf::OPENMAC_RTC_CNTL_WIFI_FORCE_PD);
            delay_us(10);
            idf::wifi_bt_common_module_enable();
            mmio::set_bits32(
                openmac_idf_sys::MODEM_RST_EN_REG,
                idf::OPENMAC_MODEM_RESET_FIELD_WHEN_PU,
            );
            mmio::clear_bits32(
                openmac_idf_sys::MODEM_RST_EN_REG,
                idf::OPENMAC_MODEM_RESET_FIELD_WHEN_PU,
            );
            mmio::clear_bits32(idf::RTC_CNTL_DIG_ISO_REG, idf::OPENMAC_RTC_CNTL_WIFI_FORCE_ISO);
            idf::wifi_bt_common_module_disable();
        }
        #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
        let _ = (mmio::read32, delay_us);
    }
    S_WIFI_BT_PD_LOCK.exit();
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_bt_power_domain_off() {
    S_WIFI_BT_PD_LOCK.enter();
    let prev = S_WIFI_BT_PD_COUNT.fetch_sub(1, Ordering::Relaxed);
    if prev == 1 {
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            mmio::set_bits32(idf::RTC_CNTL_DIG_ISO_REG, idf::OPENMAC_RTC_CNTL_WIFI_FORCE_ISO);
            mmio::set_bits32(idf::RTC_CNTL_DIG_PWC_REG, idf::OPENMAC_RTC_CNTL_WIFI_FORCE_PD);
        }
    }
    S_WIFI_BT_PD_LOCK.exit();
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_power_domain_on() {
    esp_wifi_bt_power_domain_on();
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_power_domain_off() {
    esp_wifi_bt_power_domain_off();
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_modem_init() {}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_modem_deinit() {}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_get_init_data() -> *const EspPhyInitData {
    &phy_init_data as *const EspPhyInitData
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_release_init_data(_init_data: *const EspPhyInitData) {}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
const PHY_NAMESPACE: &[u8] = b"phy\0";
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
const PHY_CAL_VERSION_KEY: &[u8] = b"cal_version\0";
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
const PHY_CAL_MAC_KEY: &[u8] = b"cal_mac\0";
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
const PHY_CAL_DATA_KEY: &[u8] = b"cal_data\0";

#[no_mangle]
pub unsafe extern "C" fn esp_phy_load_cal_data_from_nvs(
    out_cal_data: *mut EspPhyCalibrationData,
) -> i32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        if out_cal_data.is_null() {
            return idf::ESP_ERR_INVALID_ARG as i32;
        }
        let mut handle: idf::nvs_handle_t = 0;
        let err = idf::nvs_open(
            PHY_NAMESPACE.as_ptr() as *const c_char,
            idf::nvs_open_mode_t_NVS_READONLY,
            &mut handle,
        );
        if err != 0 {
            return err;
        }
        let res = load_cal_data_from_nvs_handle(handle, out_cal_data);
        idf::nvs_close(handle);
        res
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = out_cal_data;
        -1
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
unsafe fn load_cal_data_from_nvs_handle(
    handle: idf::nvs_handle_t,
    out_cal_data: *mut EspPhyCalibrationData,
) -> i32 {
    let mut cal_data_version: u32 = 0;
    let err = idf::nvs_get_u32(
        handle,
        PHY_CAL_VERSION_KEY.as_ptr() as *const c_char,
        &mut cal_data_version,
    );
    if err != 0 {
        return err;
    }
    let cal_format_version = phy_get_rf_cal_version() & !(1u32 << 16);
    if cal_data_version != cal_format_version {
        return idf::ESP_FAIL;
    }

    let mut cal_data_mac = [0u8; 6];
    let mut length = cal_data_mac.len();
    let err = idf::nvs_get_blob(
        handle,
        PHY_CAL_MAC_KEY.as_ptr() as *const c_char,
        cal_data_mac.as_mut_ptr() as *mut core::ffi::c_void,
        &mut length,
    );
    if err != 0 {
        return err;
    }
    if length != 6 {
        return idf::ESP_ERR_INVALID_SIZE as i32;
    }
    let mut sta_mac = [0u8; 6];
    let err = idf::esp_efuse_mac_get_default(sta_mac.as_mut_ptr());
    assert!(err == 0, "esp_efuse_mac_get_default failed");
    if sta_mac != cal_data_mac {
        return idf::ESP_FAIL;
    }

    let mut data_len = core::mem::size_of::<EspPhyCalibrationData>();
    let err = idf::nvs_get_blob(
        handle,
        PHY_CAL_DATA_KEY.as_ptr() as *const c_char,
        out_cal_data as *mut core::ffi::c_void,
        &mut data_len,
    );
    if err != 0 {
        return err;
    }
    if data_len != core::mem::size_of::<EspPhyCalibrationData>() {
        return idf::ESP_ERR_INVALID_SIZE as i32;
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_store_cal_data_to_nvs(
    cal_data: *const EspPhyCalibrationData,
) -> i32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        if cal_data.is_null() {
            return idf::ESP_ERR_INVALID_ARG as i32;
        }
        let mut handle: idf::nvs_handle_t = 0;
        let err = idf::nvs_open(
            PHY_NAMESPACE.as_ptr() as *const c_char,
            idf::nvs_open_mode_t_NVS_READWRITE,
            &mut handle,
        );
        if err != 0 {
            return err;
        }
        let mut err = idf::nvs_set_blob(
            handle,
            PHY_CAL_DATA_KEY.as_ptr() as *const c_char,
            cal_data as *const core::ffi::c_void,
            core::mem::size_of::<EspPhyCalibrationData>(),
        );
        if err == 0 {
            let mut sta_mac = [0u8; 6];
            let m_err = idf::esp_efuse_mac_get_default(sta_mac.as_mut_ptr());
            assert!(m_err == 0, "esp_efuse_mac_get_default failed");
            err = idf::nvs_set_blob(
                handle,
                PHY_CAL_MAC_KEY.as_ptr() as *const c_char,
                sta_mac.as_ptr() as *const core::ffi::c_void,
                6,
            );
        }
        if err == 0 {
            let cal_format_version = phy_get_rf_cal_version() & !(1u32 << 16);
            err = idf::nvs_set_u32(
                handle,
                PHY_CAL_VERSION_KEY.as_ptr() as *const c_char,
                cal_format_version,
            );
        }
        if err == 0 {
            err = idf::nvs_commit(handle);
        }
        idf::nvs_close(handle);
        err
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = cal_data;
        -1
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_erase_cal_data_in_nvs() -> i32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let mut handle: idf::nvs_handle_t = 0;
        let mut err = idf::nvs_open(
            PHY_NAMESPACE.as_ptr() as *const c_char,
            idf::nvs_open_mode_t_NVS_READWRITE,
            &mut handle,
        );
        if err != 0 {
            return err;
        }
        err = idf::nvs_erase_all(handle);
        if err == 0 {
            err = idf::nvs_commit(handle);
        }
        idf::nvs_close(handle);
        err
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_load_cal_and_init() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let _ver = get_phy_version_str();
        if IS_ESP32S3 || IS_ESP32 {
            phy_init_param_set(1);
        }

        let cal_data = calloc(1, core::mem::size_of::<EspPhyCalibrationData>())
            as *mut EspPhyCalibrationData;
        assert!(!cal_data.is_null(), "failed to allocate RF calibration data");

        let init_data = esp_phy_get_init_data();
        assert!(!init_data.is_null(), "failed to obtain PHY init data");

        #[cfg(openmac_target_esp32s3)]
        if sdkconfig::CONFIG_ESP_PHY_ENABLE_USB {
            phy_bbpll_en_usb(true);
        }

        if sdkconfig::CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE {
            let mut cal_mode = sdkconfig::CONFIG_ESP_PHY_CALIBRATION_MODE as u32;
            if idf::esp_rom_get_reset_reason(0) == idf::OPENMAC_RESET_REASON_CORE_DEEP_SLEEP {
                cal_mode = PHY_RF_CAL_NONE;
            }
            let err = esp_phy_load_cal_data_from_nvs(cal_data);
            if err != 0 {
                cal_mode = PHY_RF_CAL_FULL;
            }
            let mut sta_mac = [0u8; 6];
            let m_err = idf::esp_efuse_mac_get_default(sta_mac.as_mut_ptr());
            assert!(m_err == 0);
            (*cal_data).mac = sta_mac;

            let ret = register_chipv7_phy(init_data, cal_data, cal_mode);
            if cal_mode != PHY_RF_CAL_NONE && (err != 0 || ret == ESP_CAL_DATA_CHECK_FAIL) {
                let _ = esp_phy_store_cal_data_to_nvs(cal_data);
            }
        } else {
            let _ = register_chipv7_phy(init_data, cal_data, PHY_RF_CAL_FULL);
        }

        esp_phy_release_init_data(init_data);

        let _ = idf::esp_deep_sleep_register_phy_hook(Some(phy_close_rf));
        #[cfg(openmac_target_esp32s3)]
        {
            let _ = idf::esp_deep_sleep_register_phy_hook(Some(phy_xpd_tsens));
        }
        free(cal_data as *mut core::ffi::c_void);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = (ESP_CAL_DATA_CHECK_FAIL, PHY_RF_CAL_FULL, PHY_RF_CAL_NONE, IS_ESP32, IS_ESP32S3);
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_enable(modem: u32) {
    phy_lock_acquire();
    if phy_get_modem_flag() == 0 {
        if IS_ESP32 {
            let now = openmac_idf_sys::rtos::time_us();
            S_PHY_RF_EN_TS_LOCK.enter();
            *S_PHY_RF_EN_TS.get() = now;
            S_PHY_RF_EN_TS_LOCK.exit();
        }
        esp_phy_common_clock_enable();
        if !S_IS_PHY_CALIBRATED.load(Ordering::Acquire) {
            esp_phy_load_cal_and_init();
            S_IS_PHY_CALIBRATED.store(true, Ordering::Release);
        } else {
            #[cfg(any(target_arch = "xtensa", target_os = "none"))]
            phy_wakeup_init();
        }
        #[cfg(all(any(target_arch = "xtensa", target_os = "none"), openmac_target_esp32))]
        coex_bt_high_prio();
        if !IS_ESP32 && !sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
            phy_track_pll_init();
        }
        if phy_ant_need_update() {
            phy_ant_update();
            phy_ant_clr_update_flag();
        }
    }
    phy_set_modem_flag(modem);
    if !IS_ESP32 && !sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
        phy_track_pll();
    }
    phy_lock_release();
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_disable(modem: u32) {
    phy_lock_acquire();
    let saved_modem = phy_get_modem_flag();
    phy_clr_modem_flag(modem);
    if saved_modem == modem {
        if !IS_ESP32 && !sdkconfig::CONFIG_ESP_PHY_DISABLE_PLL_TRACK {
            phy_track_pll_deinit();
        }
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            phy_close_rf();
            #[cfg(openmac_target_esp32s3)]
            phy_xpd_tsens();
        }
        esp_phy_common_clock_disable();
    }
    phy_lock_release();
}

#[no_mangle]
pub extern "C" fn esp_phy_update_country_info(_country: *const c_char) -> i32 {
    0
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
#[no_mangle]
pub unsafe extern "C" fn phy_get_lock() -> idf::_lock_t {
    *S_PHY_ACCESS_LOCK.get()
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
#[no_mangle]
pub unsafe extern "C" fn phy_get_lock() -> *mut core::ffi::c_void {
    *S_PHY_ACCESS_LOCK.get()
}
