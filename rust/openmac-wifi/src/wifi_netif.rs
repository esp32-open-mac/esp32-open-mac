use crate::bindings;
use crate::platform;
use crate::wifi_api::{
    esp_wifi_get_mac, esp_wifi_internal_free_rx_buffer, esp_wifi_internal_reg_rxcb,
    esp_wifi_internal_tx,
};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use openmac_idf_sys::sdkconfig;

const MAX_IFS: usize = bindings::wifi_interface_t_WIFI_IF_MAX as usize;

#[repr(C)]
pub struct wifi_netif_driver {
    pub base: bindings::esp_netif_driver_base_t,
    pub wifi_if: bindings::wifi_interface_t,
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static S_WIFI_RXCBS: SyncCell<[bindings::esp_netif_receive_t; MAX_IFS]> =
    SyncCell(UnsafeCell::new([None; MAX_IFS]));
static S_WIFI_NETIFS: SyncCell<[*mut bindings::esp_netif_t; MAX_IFS]> =
    SyncCell(UnsafeCell::new([ptr::null_mut(); MAX_IFS]));

unsafe extern "C" fn wifi_sta_receive(
    buffer: *mut c_void,
    len: u16,
    eb: *mut c_void,
) -> bindings::esp_err_t {
    let idx = bindings::wifi_interface_t_WIFI_IF_STA as usize;
    let cb = (*S_WIFI_RXCBS.0.get())[idx];
    let netif = (*S_WIFI_NETIFS.0.get())[idx];
    if let Some(f) = cb {
        if !netif.is_null() {
            return f(netif, buffer, len as usize, eb);
        }
    }
    esp_wifi_internal_free_rx_buffer(buffer);
    bindings::OPENMAC_ESP_FAIL
}

unsafe extern "C" fn wifi_ap_receive(
    buffer: *mut c_void,
    len: u16,
    eb: *mut c_void,
) -> bindings::esp_err_t {
    let idx = bindings::wifi_interface_t_WIFI_IF_AP as usize;
    let cb = (*S_WIFI_RXCBS.0.get())[idx];
    let netif = (*S_WIFI_NETIFS.0.get())[idx];
    if let Some(f) = cb {
        if !netif.is_null() {
            return f(netif, buffer, len as usize, eb);
        }
    }
    esp_wifi_internal_free_rx_buffer(buffer);
    bindings::OPENMAC_ESP_FAIL
}

unsafe extern "C" fn wifi_free(_h: *mut c_void, buffer: *mut c_void) {
    if !buffer.is_null() {
        esp_wifi_internal_free_rx_buffer(buffer);
    }
}

unsafe extern "C" fn wifi_transmit(
    h: *mut c_void,
    buffer: *mut c_void,
    len: usize,
) -> bindings::esp_err_t {
    let driver = h as *mut wifi_netif_driver;
    if driver.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    esp_wifi_internal_tx((*driver).wifi_if, buffer, len as u16)
}

unsafe extern "C" fn wifi_transmit_wrap(
    h: *mut c_void,
    buffer: *mut c_void,
    len: usize,
    _netstack_buf: *mut c_void,
) -> bindings::esp_err_t {
    wifi_transmit(h, buffer, len)
}

unsafe extern "C" fn wifi_driver_start(
    esp_netif: *mut bindings::esp_netif_t,
    args: *mut c_void,
) -> bindings::esp_err_t {
    let driver = args as *mut wifi_netif_driver;
    (*driver).base.netif = esp_netif;
    let driver_ifconfig = bindings::esp_netif_driver_ifconfig_t {
        handle: driver as *mut c_void,
        transmit: Some(wifi_transmit),
        transmit_wrap: Some(wifi_transmit_wrap),
        driver_free_rx_buffer: Some(wifi_free),
        driver_set_mac_filter: None,
    };
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        bindings::esp_netif_set_driver_config(esp_netif, &driver_ifconfig)
    }
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    {
        let _ = driver_ifconfig;
        bindings::OPENMAC_ESP_OK
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_destroy_if_driver(h: bindings::wifi_netif_driver_t) {
    let drv = h as *mut wifi_netif_driver;
    if !drv.is_null() {
        let wifi_if = (*drv).wifi_if;
        esp_wifi_internal_reg_rxcb(wifi_if, None);
        if (wifi_if as usize) < MAX_IFS {
            (*S_WIFI_NETIFS.0.get())[wifi_if as usize] = ptr::null_mut();
            (*S_WIFI_RXCBS.0.get())[wifi_if as usize] = None;
        }
    }
    platform::free_ptr(drv as *mut c_void);
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_create_if_driver(
    wifi_if: bindings::wifi_interface_t,
) -> bindings::wifi_netif_driver_t {
    if (wifi_if as usize) >= MAX_IFS {
        return ptr::null_mut();
    }
    let driver = platform::calloc_zeroed(core::mem::size_of::<wifi_netif_driver>())
        as *mut wifi_netif_driver;
    if driver.is_null() {
        return ptr::null_mut();
    }
    (*driver).wifi_if = wifi_if;
    (*driver).base.post_attach = Some(wifi_driver_start);
    driver as bindings::wifi_netif_driver_t
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_if_mac(
    ifx: bindings::wifi_netif_driver_t,
    mac: *mut u8,
) -> bindings::esp_err_t {
    let drv = ifx as *mut wifi_netif_driver;
    if drv.is_null() || mac.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    esp_wifi_get_mac((*drv).wifi_if, mac)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_is_if_ready_when_started(
    ifx: bindings::wifi_netif_driver_t,
) -> bool {
    if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        let drv = ifx as *mut wifi_netif_driver;
        !drv.is_null() && (*drv).wifi_if == bindings::wifi_interface_t_WIFI_IF_AP
    } else {
        false
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_register_if_rxcb(
    ifx: bindings::wifi_netif_driver_t,
    fn_cb: bindings::esp_netif_receive_t,
    arg: *mut c_void,
) -> bindings::esp_err_t {
    let drv = ifx as *mut wifi_netif_driver;
    if drv.is_null() || fn_cb.is_none() || arg.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if (*drv).base.netif as *mut c_void != arg {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let wifi_interface = (*drv).wifi_if;
    let rxcb: bindings::wifi_rxcb_t = match wifi_interface {
        bindings::wifi_interface_t_WIFI_IF_STA => Some(wifi_sta_receive),
        bindings::wifi_interface_t_WIFI_IF_AP if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT => {
            Some(wifi_ap_receive)
        }
        _ => return bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED,
    };

    (*S_WIFI_RXCBS.0.get())[wifi_interface as usize] = fn_cb;
    (*S_WIFI_NETIFS.0.get())[wifi_interface as usize] = (*drv).base.netif;

    let ret = esp_wifi_internal_reg_rxcb(wifi_interface, rxcb);
    if ret != bindings::OPENMAC_ESP_OK {
        return bindings::OPENMAC_ESP_ERR_INVALID_STATE;
    }
    bindings::OPENMAC_ESP_OK
}
