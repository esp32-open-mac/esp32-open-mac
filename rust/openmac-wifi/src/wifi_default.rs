use crate::bindings;
use crate::wifi_api::{
    esp_wifi_internal_reg_netstack_buf_cb, esp_wifi_internal_set_sta_ip, esp_wifi_stop,
};
use crate::wifi_init::WIFI_EVENT;
use crate::wifi_netif::{
    esp_wifi_create_if_driver, esp_wifi_destroy_if_driver, esp_wifi_get_if_mac,
    esp_wifi_is_if_ready_when_started, esp_wifi_register_if_rxcb,
};
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use openmac_idf_sys::sdkconfig;

const MAX_IFS: usize = bindings::wifi_interface_t_WIFI_IF_MAX as usize;

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static S_WIFI_NETIFS: SyncCell<[*mut bindings::esp_netif_t; MAX_IFS]> =
    SyncCell(UnsafeCell::new([ptr::null_mut(); MAX_IFS]));
static S_DEFAULT_HANDLERS_SET: SyncCell<bool> = SyncCell(UnsafeCell::new(false));

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
mod netif_sys {
    use crate::bindings;
    use core::ffi::{c_char, c_void};

    pub unsafe fn get_io_driver(netif: *mut bindings::esp_netif_t) -> bindings::wifi_netif_driver_t {
        bindings::esp_netif_get_io_driver(netif) as bindings::wifi_netif_driver_t
    }
    pub unsafe fn receive_fn() -> bindings::esp_netif_receive_t {
        Some(bindings::esp_netif_receive)
    }
    pub unsafe fn buf_ref_fn() -> bindings::wifi_netstack_buf_ref_cb_t {
        Some(bindings::esp_netif_netstack_buf_ref)
    }
    pub unsafe fn buf_free_fn() -> bindings::wifi_netstack_buf_free_cb_t {
        Some(bindings::esp_netif_netstack_buf_free)
    }
    pub unsafe fn set_mac(netif: *mut bindings::esp_netif_t, mac: *mut u8) -> bindings::esp_err_t {
        bindings::esp_netif_set_mac(netif, mac)
    }
    pub unsafe fn action_start(netif: *mut c_void, base: bindings::esp_event_base_t, id: i32, data: *mut c_void) {
        bindings::esp_netif_action_start(netif, base, id, data);
    }
    pub unsafe fn action_stop(netif: *mut c_void, base: bindings::esp_event_base_t, id: i32, data: *mut c_void) {
        bindings::esp_netif_action_stop(netif, base, id, data);
    }
    pub unsafe fn action_connected(netif: *mut c_void, base: bindings::esp_event_base_t, id: i32, data: *mut c_void) {
        bindings::esp_netif_action_connected(netif, base, id, data);
    }
    pub unsafe fn action_disconnected(netif: *mut c_void, base: bindings::esp_event_base_t, id: i32, data: *mut c_void) {
        bindings::esp_netif_action_disconnected(netif, base, id, data);
    }
    pub unsafe fn action_got_ip(netif: *mut c_void, base: bindings::esp_event_base_t, id: i32, data: *mut c_void) {
        bindings::esp_netif_action_got_ip(netif, base, id, data);
    }
    pub unsafe fn ip_event_base() -> bindings::esp_event_base_t {
        bindings::IP_EVENT
    }
    pub unsafe fn event_handler_register(
        base: bindings::esp_event_base_t,
        id: i32,
        handler: bindings::esp_event_handler_t,
        arg: *mut c_void,
    ) -> bindings::esp_err_t {
        bindings::esp_event_handler_register(base, id, handler, arg)
    }
    pub unsafe fn event_handler_unregister(
        base: bindings::esp_event_base_t,
        id: i32,
        handler: bindings::esp_event_handler_t,
    ) -> bindings::esp_err_t {
        bindings::esp_event_handler_unregister(base, id, handler)
    }
    pub unsafe fn register_shutdown_handler(handle: bindings::shutdown_handler_t) -> bindings::esp_err_t {
        bindings::esp_register_shutdown_handler(handle)
    }
    pub unsafe fn unregister_shutdown_handler(handle: bindings::shutdown_handler_t) -> bindings::esp_err_t {
        bindings::esp_unregister_shutdown_handler(handle)
    }
    pub unsafe fn set_driver_config(
        netif: *mut bindings::esp_netif_t,
        cfg: *const bindings::esp_netif_driver_ifconfig_t,
    ) -> bindings::esp_err_t {
        bindings::esp_netif_set_driver_config(netif, cfg)
    }
    pub unsafe fn attach(netif: *mut bindings::esp_netif_t, driver: *mut c_void) -> bindings::esp_err_t {
        bindings::esp_netif_attach(netif, driver)
    }
    pub unsafe fn new_netif(cfg: *const bindings::esp_netif_config_t) -> *mut bindings::esp_netif_t {
        bindings::esp_netif_new(cfg)
    }
    pub unsafe fn destroy_netif(netif: *mut bindings::esp_netif_t) {
        bindings::esp_netif_destroy(netif);
    }
    pub unsafe fn inherent_sta_cfg() -> *const bindings::esp_netif_inherent_config_t {
        &bindings::_g_esp_netif_inherent_sta_config
    }
    pub unsafe fn inherent_ap_cfg() -> *const bindings::esp_netif_inherent_config_t {
        #[cfg(openmac_softap_support)]
        {
            &bindings::_g_esp_netif_inherent_ap_config
        }
        #[cfg(not(openmac_softap_support))]
        {
            core::ptr::null()
        }
    }
    pub unsafe fn netstack_sta() -> *const bindings::esp_netif_netstack_config_t {
        bindings::_g_esp_netif_netstack_default_wifi_sta
    }
    pub unsafe fn netstack_ap() -> *const bindings::esp_netif_netstack_config_t {
        #[cfg(openmac_softap_support)]
        {
            bindings::_g_esp_netif_netstack_default_wifi_ap
        }
        #[cfg(not(openmac_softap_support))]
        {
            core::ptr::null()
        }
    }
    pub unsafe fn dhcps_stop(netif: *mut bindings::esp_netif_t) -> bindings::esp_err_t {
        bindings::esp_netif_dhcps_stop(netif)
    }
    pub unsafe fn dhcpc_stop(netif: *mut bindings::esp_netif_t) -> bindings::esp_err_t {
        bindings::esp_netif_dhcpc_stop(netif)
    }
    pub unsafe fn get_handle_from_ifkey(key: *const c_char) -> *mut bindings::esp_netif_t {
        bindings::esp_netif_get_handle_from_ifkey(key)
    }
    pub unsafe fn dhcps_get_clients_by_mac(
        netif: *mut bindings::esp_netif_t,
        num: core::ffi::c_int,
        pair: *mut bindings::esp_netif_pair_mac_ip_t,
    ) -> bindings::esp_err_t {
        bindings::esp_netif_dhcps_get_clients_by_mac(netif, num, pair)
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
mod netif_sys {
    use crate::bindings;
    use core::ffi::{c_char, c_void};
    use core::ptr;

    pub unsafe fn get_io_driver(_netif: *mut bindings::esp_netif_t) -> bindings::wifi_netif_driver_t {
        ptr::null_mut()
    }
    pub unsafe fn receive_fn() -> bindings::esp_netif_receive_t { None }
    pub unsafe fn buf_ref_fn() -> bindings::wifi_netstack_buf_ref_cb_t { None }
    pub unsafe fn buf_free_fn() -> bindings::wifi_netstack_buf_free_cb_t { None }
    pub unsafe fn set_mac(_netif: *mut bindings::esp_netif_t, _mac: *mut u8) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn action_start(_netif: *mut c_void, _base: bindings::esp_event_base_t, _id: i32, _data: *mut c_void) {}
    pub unsafe fn action_stop(_netif: *mut c_void, _base: bindings::esp_event_base_t, _id: i32, _data: *mut c_void) {}
    pub unsafe fn action_connected(_netif: *mut c_void, _base: bindings::esp_event_base_t, _id: i32, _data: *mut c_void) {}
    pub unsafe fn action_disconnected(_netif: *mut c_void, _base: bindings::esp_event_base_t, _id: i32, _data: *mut c_void) {}
    pub unsafe fn action_got_ip(_netif: *mut c_void, _base: bindings::esp_event_base_t, _id: i32, _data: *mut c_void) {}
    pub unsafe fn ip_event_base() -> bindings::esp_event_base_t { c"IP_EVENT".as_ptr() }
    pub unsafe fn event_handler_register(
        _base: bindings::esp_event_base_t,
        _id: i32,
        _handler: bindings::esp_event_handler_t,
        _arg: *mut c_void,
    ) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn event_handler_unregister(
        _base: bindings::esp_event_base_t,
        _id: i32,
        _handler: bindings::esp_event_handler_t,
    ) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn register_shutdown_handler(_handle: bindings::shutdown_handler_t) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn unregister_shutdown_handler(_handle: bindings::shutdown_handler_t) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn set_driver_config(
        _netif: *mut bindings::esp_netif_t,
        _cfg: *const bindings::esp_netif_driver_ifconfig_t,
    ) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn attach(_netif: *mut bindings::esp_netif_t, _driver: *mut c_void) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn new_netif(_cfg: *const bindings::esp_netif_config_t) -> *mut bindings::esp_netif_t {
        ptr::null_mut()
    }
    pub unsafe fn destroy_netif(_netif: *mut bindings::esp_netif_t) {}
    pub unsafe fn inherent_sta_cfg() -> *const bindings::esp_netif_inherent_config_t { ptr::null() }
    pub unsafe fn inherent_ap_cfg() -> *const bindings::esp_netif_inherent_config_t { ptr::null() }
    pub unsafe fn netstack_sta() -> *const bindings::esp_netif_netstack_config_t { ptr::null() }
    pub unsafe fn netstack_ap() -> *const bindings::esp_netif_netstack_config_t { ptr::null() }
    pub unsafe fn dhcps_stop(_netif: *mut bindings::esp_netif_t) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn dhcpc_stop(_netif: *mut bindings::esp_netif_t) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
    pub unsafe fn get_handle_from_ifkey(_key: *const c_char) -> *mut bindings::esp_netif_t {
        ptr::null_mut()
    }
    pub unsafe fn dhcps_get_clients_by_mac(
        _netif: *mut bindings::esp_netif_t,
        _num: core::ffi::c_int,
        _pair: *mut bindings::esp_netif_pair_mac_ip_t,
    ) -> bindings::esp_err_t {
        bindings::OPENMAC_ESP_OK
    }
}

unsafe extern "C" fn wifi_stop_shutdown_cb() {
    let _ = esp_wifi_stop();
}

unsafe fn wifi_start_netif(
    esp_netif: *mut bindings::esp_netif_t,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let mut mac = [0u8; 6];
    let driver = netif_sys::get_io_driver(esp_netif);
    if driver.is_null() {
        return;
    }
    if esp_wifi_get_if_mac(driver, mac.as_mut_ptr()) != bindings::OPENMAC_ESP_OK {
        return;
    }
    if esp_wifi_is_if_ready_when_started(driver) {
        esp_wifi_register_if_rxcb(driver, netif_sys::receive_fn(), esp_netif as *mut c_void);
    }
    esp_wifi_internal_reg_netstack_buf_cb(netif_sys::buf_ref_fn(), netif_sys::buf_free_fn());
    netif_sys::set_mac(esp_netif, mac.as_mut_ptr());
    netif_sys::action_start(esp_netif as *mut c_void, base, event_id, data);
}

unsafe extern "C" fn wifi_default_action_sta_start(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_STA as usize];
    if !netif.is_null() {
        wifi_start_netif(netif, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_sta_stop(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_STA as usize];
    if !netif.is_null() {
        netif_sys::action_stop(netif as *mut c_void, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_sta_connected(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let esp_netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_STA as usize];
    if !esp_netif.is_null() {
        let driver = netif_sys::get_io_driver(esp_netif);
        if !driver.is_null() && !esp_wifi_is_if_ready_when_started(driver) {
            esp_wifi_register_if_rxcb(driver, netif_sys::receive_fn(), esp_netif as *mut c_void);
        }
        netif_sys::action_connected(esp_netif as *mut c_void, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_sta_disconnected(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_STA as usize];
    if !netif.is_null() {
        netif_sys::action_disconnected(netif as *mut c_void, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_ap_start(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_AP as usize];
    if !netif.is_null() {
        wifi_start_netif(netif, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_ap_stop(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_AP as usize];
    if !netif.is_null() {
        netif_sys::action_stop(netif as *mut c_void, base, event_id, data);
    }
}

unsafe extern "C" fn wifi_default_action_sta_got_ip(
    _arg: *mut c_void,
    base: bindings::esp_event_base_t,
    event_id: i32,
    data: *mut c_void,
) {
    let netif = (*S_WIFI_NETIFS.0.get())[bindings::wifi_interface_t_WIFI_IF_STA as usize];
    if !netif.is_null() {
        esp_wifi_internal_set_sta_ip();
        netif_sys::action_got_ip(netif as *mut c_void, base, event_id, data);
    }
}

unsafe fn clear_default_wifi_handlers() -> bindings::esp_err_t {
    let wifi_ev = WIFI_EVENT.0;
    netif_sys::event_handler_unregister(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_START as i32,
        Some(wifi_default_action_sta_start),
    );
    netif_sys::event_handler_unregister(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_STOP as i32,
        Some(wifi_default_action_sta_stop),
    );
    netif_sys::event_handler_unregister(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_CONNECTED as i32,
        Some(wifi_default_action_sta_connected),
    );
    netif_sys::event_handler_unregister(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32,
        Some(wifi_default_action_sta_disconnected),
    );
    if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        netif_sys::event_handler_unregister(
            wifi_ev,
            bindings::wifi_event_t_WIFI_EVENT_AP_START as i32,
            Some(wifi_default_action_ap_start),
        );
        netif_sys::event_handler_unregister(
            wifi_ev,
            bindings::wifi_event_t_WIFI_EVENT_AP_STOP as i32,
            Some(wifi_default_action_ap_stop),
        );
    }
    netif_sys::event_handler_unregister(
        netif_sys::ip_event_base(),
        bindings::ip_event_t_IP_EVENT_STA_GOT_IP as i32,
        Some(wifi_default_action_sta_got_ip),
    );
    netif_sys::unregister_shutdown_handler(Some(wifi_stop_shutdown_cb));
    *S_DEFAULT_HANDLERS_SET.0.get() = false;
    bindings::OPENMAC_ESP_OK
}

unsafe fn set_default_wifi_handlers() -> bindings::esp_err_t {
    if *S_DEFAULT_HANDLERS_SET.0.get() {
        return bindings::OPENMAC_ESP_OK;
    }
    let wifi_ev = WIFI_EVENT.0;
    let mut err = netif_sys::event_handler_register(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_START as i32,
        Some(wifi_default_action_sta_start),
        ptr::null_mut(),
    );
    if err != bindings::OPENMAC_ESP_OK {
        clear_default_wifi_handlers();
        return err;
    }
    err = netif_sys::event_handler_register(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_STOP as i32,
        Some(wifi_default_action_sta_stop),
        ptr::null_mut(),
    );
    if err != bindings::OPENMAC_ESP_OK {
        clear_default_wifi_handlers();
        return err;
    }
    err = netif_sys::event_handler_register(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_CONNECTED as i32,
        Some(wifi_default_action_sta_connected),
        ptr::null_mut(),
    );
    if err != bindings::OPENMAC_ESP_OK {
        clear_default_wifi_handlers();
        return err;
    }
    err = netif_sys::event_handler_register(
        wifi_ev,
        bindings::wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32,
        Some(wifi_default_action_sta_disconnected),
        ptr::null_mut(),
    );
    if err != bindings::OPENMAC_ESP_OK {
        clear_default_wifi_handlers();
        return err;
    }
    if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        err = netif_sys::event_handler_register(
            wifi_ev,
            bindings::wifi_event_t_WIFI_EVENT_AP_START as i32,
            Some(wifi_default_action_ap_start),
            ptr::null_mut(),
        );
        if err != bindings::OPENMAC_ESP_OK {
            clear_default_wifi_handlers();
            return err;
        }
        err = netif_sys::event_handler_register(
            wifi_ev,
            bindings::wifi_event_t_WIFI_EVENT_AP_STOP as i32,
            Some(wifi_default_action_ap_stop),
            ptr::null_mut(),
        );
        if err != bindings::OPENMAC_ESP_OK {
            clear_default_wifi_handlers();
            return err;
        }
    }
    err = netif_sys::event_handler_register(
        netif_sys::ip_event_base(),
        bindings::ip_event_t_IP_EVENT_STA_GOT_IP as i32,
        Some(wifi_default_action_sta_got_ip),
        ptr::null_mut(),
    );
    if err != bindings::OPENMAC_ESP_OK {
        clear_default_wifi_handlers();
        return err;
    }
    err = netif_sys::register_shutdown_handler(Some(wifi_stop_shutdown_cb));
    if err != bindings::OPENMAC_ESP_OK && err != bindings::OPENMAC_ESP_ERR_INVALID_STATE {
        clear_default_wifi_handlers();
        return err;
    }
    *S_DEFAULT_HANDLERS_SET.0.get() = true;
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_default_wifi_sta_handlers() -> bindings::esp_err_t {
    set_default_wifi_handlers()
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_default_wifi_ap_handlers() -> bindings::esp_err_t {
    set_default_wifi_handlers()
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_default_wifi_nan_handlers() -> bindings::esp_err_t {
    set_default_wifi_handlers()
}

unsafe fn disconnect_and_destroy(esp_netif: *mut bindings::esp_netif_t) -> bindings::esp_err_t {
    let driver = netif_sys::get_io_driver(esp_netif);
    let driver_ifconfig: bindings::esp_netif_driver_ifconfig_t = core::mem::zeroed();
    let ret = netif_sys::set_driver_config(esp_netif, &driver_ifconfig);
    esp_wifi_destroy_if_driver(driver);
    ret
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_clear_default_wifi_driver_and_handlers(
    esp_netif: *mut c_void,
) -> bindings::esp_err_t {
    let netifs = &mut *S_WIFI_NETIFS.0.get();
    for slot in netifs.iter_mut() {
        if *slot as *mut c_void == esp_netif {
            *slot = ptr::null_mut();
        }
    }
    if netifs.iter().all(|p| p.is_null()) {
        clear_default_wifi_handlers();
    }
    disconnect_and_destroy(esp_netif as *mut bindings::esp_netif_t)
}

unsafe fn esp_netif_attach_wifi(
    esp_netif: *mut bindings::esp_netif_t,
    wifi_if: bindings::wifi_interface_t,
) -> bindings::esp_err_t {
    let valid_if = wifi_if == bindings::wifi_interface_t_WIFI_IF_STA
        || (sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT
            && wifi_if == bindings::wifi_interface_t_WIFI_IF_AP);
    if esp_netif.is_null() || !valid_if {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    (*S_WIFI_NETIFS.0.get())[wifi_if as usize] = esp_netif;
    let driver = esp_wifi_create_if_driver(wifi_if);
    if driver.is_null() {
        return bindings::OPENMAC_ESP_FAIL;
    }
    netif_sys::attach(esp_netif, driver as *mut c_void)
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_attach_wifi_station(
    esp_netif: *mut bindings::esp_netif_t,
) -> bindings::esp_err_t {
    esp_netif_attach_wifi(esp_netif, bindings::wifi_interface_t_WIFI_IF_STA)
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_attach_wifi_ap(
    esp_netif: *mut bindings::esp_netif_t,
) -> bindings::esp_err_t {
    esp_netif_attach_wifi(esp_netif, bindings::wifi_interface_t_WIFI_IF_AP)
}

#[repr(C)]
struct RawEspNetifConfig {
    base: *const bindings::esp_netif_inherent_config_t,
    driver: *const bindings::esp_netif_driver_ifconfig_t,
    stack: *const bindings::esp_netif_netstack_config_t,
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_create_default_wifi_ap() -> *mut bindings::esp_netif_t {
    if !sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        return ptr::null_mut();
    }
    let cfg = RawEspNetifConfig {
        base: netif_sys::inherent_ap_cfg(),
        driver: ptr::null(),
        stack: netif_sys::netstack_ap(),
    };
    let netif = netif_sys::new_netif(&cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif.is_null());
    assert_eq!(esp_netif_attach_wifi_ap(netif), bindings::OPENMAC_ESP_OK);
    assert_eq!(esp_wifi_set_default_wifi_ap_handlers(), bindings::OPENMAC_ESP_OK);
    netif
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_create_default_wifi_sta() -> *mut bindings::esp_netif_t {
    let cfg = RawEspNetifConfig {
        base: netif_sys::inherent_sta_cfg(),
        driver: ptr::null(),
        stack: netif_sys::netstack_sta(),
    };
    let netif = netif_sys::new_netif(&cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif.is_null());
    assert_eq!(esp_netif_attach_wifi_station(netif), bindings::OPENMAC_ESP_OK);
    assert_eq!(esp_wifi_set_default_wifi_sta_handlers(), bindings::OPENMAC_ESP_OK);
    netif
}

#[no_mangle]
pub extern "C" fn esp_netif_create_default_wifi_nan() -> *mut bindings::esp_netif_t {
    ptr::null_mut()
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_create_default_wifi_mesh() -> *mut bindings::esp_netif_t {
    let mut base_cfg = *netif_sys::inherent_sta_cfg();
    base_cfg.if_key = c"OPENMAC_MESH".as_ptr();
    base_cfg.if_desc = c"openmac_mesh".as_ptr();
    let cfg = RawEspNetifConfig {
        base: &base_cfg,
        driver: ptr::null(),
        stack: netif_sys::netstack_sta(),
    };
    let netif = netif_sys::new_netif(&cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif.is_null());
    assert_eq!(esp_netif_attach_wifi_station(netif), bindings::OPENMAC_ESP_OK);
    assert_eq!(esp_wifi_set_default_wifi_sta_handlers(), bindings::OPENMAC_ESP_OK);
    netif
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_destroy_default_wifi(esp_netif: *mut c_void) {
    if !esp_netif.is_null() {
        esp_wifi_clear_default_wifi_driver_and_handlers(esp_netif);
        netif_sys::destroy_netif(esp_netif as *mut bindings::esp_netif_t);
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_create_wifi(
    wifi_if: bindings::wifi_interface_t,
    esp_netif_config: *const bindings::esp_netif_inherent_config_t,
) -> *mut bindings::esp_netif_t {
    let stack = if wifi_if == bindings::wifi_interface_t_WIFI_IF_STA {
        netif_sys::netstack_sta()
    } else if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT
        && wifi_if == bindings::wifi_interface_t_WIFI_IF_AP
    {
        netif_sys::netstack_ap()
    } else {
        return ptr::null_mut();
    };

    let cfg = RawEspNetifConfig {
        base: esp_netif_config,
        driver: ptr::null(),
        stack,
    };
    let netif = netif_sys::new_netif(&cfg as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif.is_null());
    let _ = esp_netif_attach_wifi(netif, wifi_if);
    netif
}

#[no_mangle]
pub unsafe extern "C" fn esp_netif_create_default_wifi_mesh_netifs(
    p_netif_sta: *mut *mut bindings::esp_netif_t,
    p_netif_ap: *mut *mut bindings::esp_netif_t,
) -> bindings::esp_err_t {
    if !sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        return bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED;
    }

    let mut netif_cfg = *netif_sys::inherent_ap_cfg();
    netif_cfg.flags = (netif_cfg.flags as u32 & !(bindings::esp_netif_flags_ESP_NETIF_DHCP_SERVER as u32))
        as bindings::esp_netif_flags_t;
    let cfg_ap = RawEspNetifConfig {
        base: &netif_cfg,
        driver: ptr::null(),
        stack: netif_sys::netstack_ap(),
    };
    let netif_ap = netif_sys::new_netif(&cfg_ap as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif_ap.is_null());
    assert_eq!(esp_netif_attach_wifi_ap(netif_ap), bindings::OPENMAC_ESP_OK);
    assert_eq!(esp_wifi_set_default_wifi_ap_handlers(), bindings::OPENMAC_ESP_OK);
    if sdkconfig::CONFIG_LWIP_DHCPS {
        assert_eq!(netif_sys::dhcps_stop(netif_ap), bindings::OPENMAC_ESP_OK);
    }

    netif_cfg = *netif_sys::inherent_sta_cfg();
    netif_cfg.flags = (netif_cfg.flags as u32 & !(bindings::esp_netif_flags_ESP_NETIF_DHCP_CLIENT as u32))
        as bindings::esp_netif_flags_t;
    let cfg_sta = RawEspNetifConfig {
        base: &netif_cfg,
        driver: ptr::null(),
        stack: netif_sys::netstack_sta(),
    };
    let netif_sta = netif_sys::new_netif(&cfg_sta as *const RawEspNetifConfig as *const bindings::esp_netif_config_t);
    assert!(!netif_sta.is_null());
    assert_eq!(esp_netif_attach_wifi_station(netif_sta), bindings::OPENMAC_ESP_OK);
    assert_eq!(esp_wifi_set_default_wifi_sta_handlers(), bindings::OPENMAC_ESP_OK);
    assert_eq!(netif_sys::dhcpc_stop(netif_sta), bindings::OPENMAC_ESP_OK);

    if !p_netif_sta.is_null() {
        *p_netif_sta = netif_sta;
    }
    if !p_netif_ap.is_null() {
        *p_netif_ap = netif_ap;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_ap_get_sta_list_with_ip(
    wifi_sta_list: *const bindings::wifi_sta_list_t,
    wifi_sta_ip_mac_list: *mut bindings::wifi_sta_mac_ip_list_t,
) -> bindings::esp_err_t {
    if !sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT {
        return bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED;
    }
    if wifi_sta_list.is_null() || wifi_sta_ip_mac_list.is_null() {
        return bindings::OPENMAC_ESP_ERR_ESP_NETIF_INVALID_PARAMS;
    }
    let ap = netif_sys::get_handle_from_ifkey(c"WIFI_AP_DEF".as_ptr());
    if ap.is_null() {
        return bindings::OPENMAC_ESP_ERR_ESP_NETIF_IF_NOT_READY;
    }
    let max_conn = bindings::OPENMAC_ESP_WIFI_MAX_CONN_NUM as i32;
    let mut num = (*wifi_sta_list).num;
    if num > max_conn {
        num = max_conn;
    }
    if num < 0 {
        num = 0;
    }
    (*wifi_sta_ip_mac_list).num = num;
    for i in 0..num as usize {
        (*wifi_sta_ip_mac_list).sta[i].mac = (*wifi_sta_list).sta[i].mac;
        (*wifi_sta_ip_mac_list).sta[i].ip.addr = 0;
    }
    if sdkconfig::CONFIG_LWIP_DHCPS {
        netif_sys::dhcps_get_clients_by_mac(ap, num, (*wifi_sta_ip_mac_list).sta.as_mut_ptr())
    } else {
        bindings::OPENMAC_ESP_OK
    }
}
