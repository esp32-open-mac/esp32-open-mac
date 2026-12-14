//! Pure-Rust replacement for `components/esp_phy/src/phy_override.c`.

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
use openmac_idf_sys::raw as idf;
use openmac_idf_sys::sdkconfig;

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_ADC_XPD_FLAG: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_PWDET_XPD_FLAG: AtomicBool = AtomicBool::new(false);
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static S_WIFI_TSENS_XPD_FLAG: AtomicBool = AtomicBool::new(false);

#[no_mangle]
pub extern "C" fn include_esp_phy_override() {}

#[no_mangle]
pub unsafe extern "C" fn set_xpd_sar(en: bool) {
    if S_WIFI_ADC_XPD_FLAG.swap(en, Ordering::Relaxed) == en {
        return;
    }
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        if en {
            idf::sar_periph_ctrl_pwdet_power_acquire();
        } else {
            idf::sar_periph_ctrl_pwdet_power_release();
        }
    }
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_i2c_enter_critical() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::regi2c_enter_critical();
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_i2c_exit_critical() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    idf::regi2c_exit_critical();
}

#[no_mangle]
pub unsafe extern "C" fn phy_set_pwdet_power(en: bool) {
    if sdkconfig::CONFIG_SOC_TEMP_SENSOR_SUPPORTED {
        if S_WIFI_PWDET_XPD_FLAG.swap(en, Ordering::Relaxed) == en {
            return;
        }
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            if en {
                idf::sar_periph_ctrl_pwdet_power_acquire();
            } else {
                idf::sar_periph_ctrl_pwdet_power_release();
            }
        }
    }
}

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn phy_set_tsens_power(en: bool) {
    if sdkconfig::CONFIG_SOC_TEMP_SENSOR_SUPPORTED {
        if S_WIFI_TSENS_XPD_FLAG.swap(en, Ordering::Relaxed) == en {
            return;
        }
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            if en {
                idf::temperature_sensor_power_acquire();
            } else {
                idf::temperature_sensor_power_release();
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn phy_get_tsens_value() -> i16 {
    if sdkconfig::CONFIG_SOC_TEMP_SENSOR_SUPPORTED {
        #[cfg(any(target_arch = "xtensa", target_os = "none"))]
        {
            return idf::temp_sensor_get_raw_value(core::ptr::null_mut());
        }
    }
    0
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_efuse_get_mac(mac: *mut u8) {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        idf::efuse_hal_get_mac(mac);
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = mac;
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_phy_efuse_get_chip_ver_pkg() -> u32 {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        idf::efuse_hal_get_chip_ver_pkg()
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        0
    }
}
