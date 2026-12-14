//! Port of `main/mac.c` — ESP-NETIF bridge, MAC address init, IP/Wi-Fi event handlers, and ICMP ping.

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use crate::app_config;
    use crate::bindings;
    use crate::ota_server::device::openmac_ota_notify_ip_up;
    use crate::util::{
        calloc, copy_str_to_c, esp_error_check, ip4_octets, printf, snprintf, SyncCell,
    };
    use core::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use core::mem;
    use core::ptr;
    use openmac_idf_sys::sdkconfig;

    const TAG: *const c_char = c"mac".as_ptr();
    const OPENMAC_NETIF_SLOTS: usize = 3; // 0 = STA_1, 1 = AP_2, 2 = MESH_1

    extern "C" {
        static mut iface_1_mac_addr: [u8; 6];
        static mut iface_2_mac_addr: [u8; 6];

        fn openmac_wifi_deliver_rx_internal(
            interface: bindings::rs_mac_interface_type_t,
            buffer: *mut c_void,
            len: usize,
        ) -> bindings::esp_err_t;
        fn c_transmit_data_frame(
            interface: bindings::rs_mac_interface_type_t,
            frame: *mut c_void,
            len: usize,
        );
        fn c_recycle_mac_rx_frame(buffer: *mut c_void);
        fn openmac_coex_set_mesh_connected(connected: bool);
    }

    #[repr(C)]
    struct openmac_netif_driver_t {
        base: bindings::esp_netif_driver_base_t,
        interface_type: bindings::rs_mac_interface_type_t,
        started: bool,
    }

    #[repr(C)]
    struct RawEspNetifConfig {
        base: *const bindings::esp_netif_inherent_config_t,
        driver: *const bindings::esp_netif_driver_ifconfig_t,
        stack: *const bindings::esp_netif_netstack_config_t,
    }

    static S_NETIF_DRIVERS: SyncCell<[*mut openmac_netif_driver_t; OPENMAC_NETIF_SLOTS]> =
        SyncCell::new([ptr::null_mut(); OPENMAC_NETIF_SLOTS]);
    static S_STA_NETIF: SyncCell<*mut bindings::esp_netif_t> = SyncCell::new(ptr::null_mut());
    static S_AP_NETIF: SyncCell<*mut bindings::esp_netif_t> = SyncCell::new(ptr::null_mut());
    static S_MESH_NETIF: SyncCell<*mut bindings::esp_netif_t> = SyncCell::new(ptr::null_mut());
    static S_PING_HDL: SyncCell<bindings::esp_ping_handle_t> = SyncCell::new(ptr::null_mut());
    static S_MACS_INITED: SyncCell<bool> = SyncCell::new(false);
    static S_NETIFS_STARTED: SyncCell<bool> = SyncCell::new(false);

    fn iface_to_slot(interface: bindings::rs_mac_interface_type_t) -> c_int {
        match interface {
            bindings::rs_mac_interface_type_t_STA_1_MAC_INTERFACE_TYPE
            | bindings::rs_mac_interface_type_t_STA_2_MAC_INTERFACE_TYPE => 0,
            bindings::rs_mac_interface_type_t_AP_1_MAC_INTERFACE_TYPE
            | bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE => 1,
            bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE => 2,
            _ => -1,
        }
    }

    unsafe extern "C" fn openmac_ping_on_success(
        hdl: bindings::esp_ping_handle_t,
        _args: *mut c_void,
    ) {
        let mut seqno: u16 = 0;
        let mut ttl: u8 = 0;
        let mut elapsed_time: u32 = 0;
        let mut recv_len: u32 = 0;
        let mut target_addr: bindings::ip_addr_t = mem::zeroed();

        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_SEQNO,
            &mut seqno as *mut _ as *mut c_void,
            mem::size_of::<u16>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_TTL,
            &mut ttl as *mut _ as *mut c_void,
            mem::size_of::<u8>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_IPADDR,
            &mut target_addr as *mut _ as *mut c_void,
            mem::size_of::<bindings::ip_addr_t>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_SIZE,
            &mut recv_len as *mut _ as *mut c_void,
            mem::size_of::<u32>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_TIMEGAP,
            &mut elapsed_time as *mut _ as *mut c_void,
            mem::size_of::<u32>() as u32,
        );

        let ip_str = bindings::ipaddr_ntoa(&target_addr);
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: ping reply: %lu bytes from %s icmp_seq=%u ttl=%u time=%lu ms\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            recv_len as c_ulong,
            ip_str,
            seqno as c_uint,
            ttl as c_uint,
            elapsed_time as c_ulong,
        );
    }

    unsafe extern "C" fn openmac_ping_on_timeout(
        hdl: bindings::esp_ping_handle_t,
        _args: *mut c_void,
    ) {
        let mut seqno: u16 = 0;
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_SEQNO,
            &mut seqno as *mut _ as *mut c_void,
            mem::size_of::<u16>() as u32,
        );
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_WARN,
            TAG,
            c"W (%lu) %s: ping timeout: icmp_seq=%u\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            seqno as c_uint,
        );
    }

    unsafe extern "C" fn openmac_ping_on_end(
        hdl: bindings::esp_ping_handle_t,
        _args: *mut c_void,
    ) {
        let mut transmitted: u32 = 0;
        let mut received: u32 = 0;
        let mut total_time_ms: u32 = 0;

        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_REQUEST,
            &mut transmitted as *mut _ as *mut c_void,
            mem::size_of::<u32>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_REPLY,
            &mut received as *mut _ as *mut c_void,
            mem::size_of::<u32>() as u32,
        );
        bindings::esp_ping_get_profile(
            hdl,
            bindings::esp_ping_profile_t_ESP_PING_PROF_DURATION,
            &mut total_time_ms as *mut _ as *mut c_void,
            mem::size_of::<u32>() as u32,
        );

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: ping summary: tx=%lu rx=%lu time=%lu ms\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            transmitted as c_ulong,
            received as c_ulong,
            total_time_ms as c_ulong,
        );
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ping_stop() {
        let hdl = *S_PING_HDL.get();
        if !hdl.is_null() {
            bindings::esp_ping_stop(hdl);
            bindings::esp_ping_delete_session(hdl);
            *S_PING_HDL.get() = ptr::null_mut();
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ping_host(
        target_ip: *const c_char,
        count: u32,
        interval_ms: u32,
    ) -> bindings::esp_err_t {
        if target_ip.is_null() || *target_ip == 0 {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }

        openmac_ping_stop();

        let mut target: bindings::ip_addr_t = mem::zeroed();
        if bindings::ipaddr_aton(target_ip, &mut target) == 0 {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: invalid ping target: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                target_ip,
            );
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }

        let mut cfg: bindings::esp_ping_config_t = mem::zeroed();
        cfg.target_addr = target;
        cfg.count = count;
        cfg.interval_ms = if interval_ms >= 50 { interval_ms } else { 500 };
        cfg.timeout_ms = 2000;
        cfg.data_size = 64;
        cfg.tos = 0;
        cfg.ttl = bindings::APP_IP_DEFAULT_TTL;
        cfg.task_stack_size = 4096;
        cfg.task_prio = 5;
        cfg.interface = 0;

        let drivers = &*S_NETIF_DRIVERS.get();
        let sta_netif = *S_STA_NETIF.get();
        let mesh_netif = *S_MESH_NETIF.get();

        let mut out_netif: *mut bindings::esp_netif_t = ptr::null_mut();
        if !drivers[0].is_null()
            && (*drivers[0]).started
            && !sta_netif.is_null()
            && bindings::esp_netif_is_netif_up(sta_netif)
        {
            out_netif = sta_netif;
        } else if !drivers[2].is_null()
            && (*drivers[2]).started
            && !mesh_netif.is_null()
            && bindings::esp_netif_is_netif_up(mesh_netif)
        {
            out_netif = mesh_netif;
        }
        if !out_netif.is_null() {
            let idx = bindings::esp_netif_get_netif_impl_index(out_netif);
            if idx > 0 {
                cfg.interface = idx as u32;
            }
        }

        let cbs = bindings::esp_ping_callbacks_t {
            cb_args: ptr::null_mut(),
            on_ping_success: Some(openmac_ping_on_success),
            on_ping_timeout: Some(openmac_ping_on_timeout),
            on_ping_end: Some(openmac_ping_on_end),
        };

        let mut hdl: bindings::esp_ping_handle_t = ptr::null_mut();
        let err = bindings::esp_ping_new_session(&cfg, &cbs, &mut hdl);
        if err != bindings::APP_ESP_OK {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: esp_ping_new_session failed: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
            *S_PING_HDL.get() = ptr::null_mut();
            return err;
        }
        *S_PING_HDL.get() = hdl;

        let err = bindings::esp_ping_start(hdl);
        if err != bindings::APP_ESP_OK {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: esp_ping_start failed: %s\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                bindings::esp_err_to_name(err),
            );
            bindings::esp_ping_delete_session(hdl);
            *S_PING_HDL.get() = ptr::null_mut();
            return err;
        }

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: started ping to %s (count=%lu, interval=%lu ms)\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            target_ip,
            cfg.count as c_ulong,
            cfg.interval_ms as c_ulong,
        );
        bindings::APP_ESP_OK
    }

    unsafe extern "C" fn openmac_ip_event_handler(
        _arg: *mut c_void,
        event_base: bindings::esp_event_base_t,
        event_id: i32,
        event_data: *mut c_void,
    ) {
        if event_base != bindings::IP_EVENT {
            return;
        }

        if event_id == bindings::ip_event_t_IP_EVENT_STA_GOT_IP as i32 {
            let event = event_data as *const bindings::ip_event_got_ip_t;
            if event.is_null() {
                return;
            }
            let mesh_netif = *S_MESH_NETIF.get();
            let label = if (*event).esp_netif == mesh_netif {
                c"mesh".as_ptr()
            } else {
                c"sta".as_ptr()
            };
            let mut dns_info: bindings::esp_netif_dns_info_t = mem::zeroed();
            bindings::esp_netif_get_dns_info(
                (*event).esp_netif,
                bindings::esp_netif_dns_type_t_ESP_NETIF_DNS_MAIN,
                &mut dns_info,
            );
            let (ip0, ip1, ip2, ip3) = ip4_octets((*event).ip_info.ip.addr);
            let (nm0, nm1, nm2, nm3) = ip4_octets((*event).ip_info.netmask.addr);
            let (gw0, gw1, gw2, gw3) = ip4_octets((*event).ip_info.gw.addr);
            let (dn0, dn1, dn2, dn3) = ip4_octets(dns_info.ip.u_addr.ip4.addr);
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_INFO,
                TAG,
                c"I (%lu) %s: %s got IP: %u.%u.%u.%u mask %u.%u.%u.%u gw %u.%u.%u.%u dns %u.%u.%u.%u\n"
                    .as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                label,
                ip0, ip1, ip2, ip3,
                nm0, nm1, nm2, nm3,
                gw0, gw1, gw2, gw3,
                dn0, dn1, dn2, dn3,
            );
            openmac_ota_notify_ip_up();
            if (*event).esp_netif == mesh_netif
                && !sdkconfig::CONFIG_OPENMAC_MESH_PING_TARGET.is_empty()
            {
                let mut target_buf = [0u8; 64];
                let target_c =
                    copy_str_to_c(sdkconfig::CONFIG_OPENMAC_MESH_PING_TARGET, &mut target_buf);
                openmac_ping_host(
                    target_c,
                    sdkconfig::CONFIG_OPENMAC_MESH_PING_COUNT as u32,
                    sdkconfig::CONFIG_OPENMAC_MESH_PING_INTERVAL_MS as u32,
                );
            }
        } else if event_id == bindings::ip_event_t_IP_EVENT_STA_LOST_IP as i32 {
            let event = event_data as *const bindings::ip_event_got_ip_t;
            let mesh_netif = *S_MESH_NETIF.get();
            let label = if !event.is_null() && (*event).esp_netif == mesh_netif {
                c"mesh".as_ptr()
            } else {
                c"sta".as_ptr()
            };
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_WARN,
                TAG,
                c"W (%lu) %s: %s lost IP\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                label,
            );
            if event.is_null() || (*event).esp_netif == mesh_netif {
                openmac_ping_stop();
            }
        } else if event_id == bindings::ip_event_t_IP_EVENT_AP_STAIPASSIGNED as i32 {
            let event = event_data as *const bindings::ip_event_ap_staipassigned_t;
            if !event.is_null() {
                let (ip0, ip1, ip2, ip3) = ip4_octets((*event).ip.addr);
                let m = (*event).mac;
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: AP DHCP assigned IP %u.%u.%u.%u to %02x:%02x:%02x:%02x:%02x:%02x\n"
                        .as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    ip0, ip1, ip2, ip3,
                    m[0] as c_uint, m[1] as c_uint, m[2] as c_uint,
                    m[3] as c_uint, m[4] as c_uint, m[5] as c_uint,
                );
            }
        }
    }

    unsafe extern "C" fn openmac_wifi_event_handler(
        _arg: *mut c_void,
        event_base: bindings::esp_event_base_t,
        event_id: i32,
        event_data: *mut c_void,
    ) {
        if event_base != openmac_wifi::WIFI_EVENT.0 {
            return;
        }

        let drivers = &*S_NETIF_DRIVERS.get();
        let sta_netif = *S_STA_NETIF.get();

        match event_id as u32 {
            bindings::wifi_event_t_WIFI_EVENT_STA_START => {
                if !sta_netif.is_null() && !drivers[0].is_null() {
                    openmac_netif_set_mesh_active(false);
                    if !(*drivers[0]).started {
                        bindings::esp_netif_action_start(
                            sta_netif as *mut c_void,
                            event_base,
                            event_id,
                            event_data,
                        );
                        (*drivers[0]).started = true;
                    }
                }
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: WIFI_EVENT_STA_START\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                );
            }
            bindings::wifi_event_t_WIFI_EVENT_STA_STOP => {
                if !sta_netif.is_null() && !drivers[0].is_null() && (*drivers[0]).started {
                    bindings::esp_netif_action_stop(
                        sta_netif as *mut c_void,
                        event_base,
                        event_id,
                        event_data,
                    );
                    (*drivers[0]).started = false;
                }
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: WIFI_EVENT_STA_STOP\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                );
            }
            bindings::wifi_event_t_WIFI_EVENT_STA_CONNECTED => {
                if !event_data.is_null() {
                    let ev = event_data as *const bindings::wifi_event_sta_connected_t;
                    let b = (*ev).bssid;
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_INFO,
                        TAG,
                        c"I (%lu) %s: WIFI_EVENT_STA_CONNECTED bssid=%02x:%02x:%02x:%02x:%02x:%02x ch=%u aid=%u auth=%d\n"
                            .as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        b[0] as c_uint, b[1] as c_uint, b[2] as c_uint,
                        b[3] as c_uint, b[4] as c_uint, b[5] as c_uint,
                        (*ev).channel as c_uint,
                        (*ev).aid as c_uint,
                        (*ev).authmode as c_int,
                    );
                }
            }
            bindings::wifi_event_t_WIFI_EVENT_STA_DISCONNECTED => {
                if !event_data.is_null() {
                    let ev = event_data as *const bindings::wifi_event_sta_disconnected_t;
                    let b = (*ev).bssid;
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_WARN,
                        TAG,
                        c"W (%lu) %s: WIFI_EVENT_STA_DISCONNECTED bssid=%02x:%02x:%02x:%02x:%02x:%02x reason=%u rssi=%d\n"
                            .as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        b[0] as c_uint, b[1] as c_uint, b[2] as c_uint,
                        b[3] as c_uint, b[4] as c_uint, b[5] as c_uint,
                        (*ev).reason as c_uint,
                        (*ev).rssi as c_int,
                    );
                }
            }
            bindings::wifi_event_t_WIFI_EVENT_AP_START => {
                openmac_netif_set_mesh_active(false);
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: WIFI_EVENT_AP_START\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                );
            }
            bindings::wifi_event_t_WIFI_EVENT_AP_STOP => {
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: WIFI_EVENT_AP_STOP\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                );
            }
            bindings::wifi_event_t_WIFI_EVENT_AP_STACONNECTED => {
                if !event_data.is_null() {
                    let ev = event_data as *const bindings::wifi_event_ap_staconnected_t;
                    let m = (*ev).mac;
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_INFO,
                        TAG,
                        c"I (%lu) %s: WIFI_EVENT_AP_STACONNECTED mac=%02x:%02x:%02x:%02x:%02x:%02x aid=%u\n"
                            .as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        m[0] as c_uint, m[1] as c_uint, m[2] as c_uint,
                        m[3] as c_uint, m[4] as c_uint, m[5] as c_uint,
                        (*ev).aid as c_uint,
                    );
                }
            }
            bindings::wifi_event_t_WIFI_EVENT_AP_STADISCONNECTED => {
                if !event_data.is_null() {
                    let ev = event_data as *const bindings::wifi_event_ap_stadisconnected_t;
                    let m = (*ev).mac;
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_INFO,
                        TAG,
                        c"I (%lu) %s: WIFI_EVENT_AP_STADISCONNECTED mac=%02x:%02x:%02x:%02x:%02x:%02x aid=%u reason=%u\n"
                            .as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        m[0] as c_uint, m[1] as c_uint, m[2] as c_uint,
                        m[3] as c_uint, m[4] as c_uint, m[5] as c_uint,
                        (*ev).aid as c_uint,
                        (*ev).reason as c_uint,
                    );
                }
            }
            bindings::wifi_event_t_WIFI_EVENT_SCAN_DONE => {
                if !event_data.is_null() {
                    let ev = event_data as *const bindings::wifi_event_sta_scan_done_t;
                    bindings::esp_log_write(
                        bindings::esp_log_level_t_ESP_LOG_INFO,
                        TAG,
                        c"I (%lu) %s: WIFI_EVENT_SCAN_DONE status=%lu count=%u\n".as_ptr(),
                        bindings::esp_log_timestamp() as c_ulong,
                        TAG,
                        (*ev).status as c_ulong,
                        (*ev).number as c_uint,
                    );
                }
            }
            _ => {}
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_init_mac_addresses() {
        if *S_MACS_INITED.get() {
            return;
        }
        esp_error_check(
            bindings::esp_read_mac(
                ptr::addr_of_mut!(iface_1_mac_addr) as *mut u8,
                bindings::esp_mac_type_t_ESP_MAC_WIFI_STA,
            ),
            c"esp_read_mac(STA)".as_ptr(),
        );
        esp_error_check(
            bindings::esp_read_mac(
                ptr::addr_of_mut!(iface_2_mac_addr) as *mut u8,
                bindings::esp_mac_type_t_ESP_MAC_WIFI_SOFTAP,
            ),
            c"esp_read_mac(SOFTAP)".as_ptr(),
        );
        *S_MACS_INITED.get() = true;
        let m1 = *ptr::addr_of!(iface_1_mac_addr);
        let m2 = *ptr::addr_of!(iface_2_mac_addr);
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: eFuse MACs: iface_1=%02x:%02x:%02x:%02x:%02x:%02x, iface_2=%02x:%02x:%02x:%02x:%02x:%02x\n"
                .as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            m1[0] as c_uint, m1[1] as c_uint, m1[2] as c_uint,
            m1[3] as c_uint, m1[4] as c_uint, m1[5] as c_uint,
            m2[0] as c_uint, m2[1] as c_uint, m2[2] as c_uint,
            m2[3] as c_uint, m2[4] as c_uint, m2[5] as c_uint,
        );
    }

    unsafe extern "C" fn openmac_netif_transmit(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
    ) -> bindings::esp_err_t {
        let driver = h as *mut openmac_netif_driver_t;
        if driver.is_null() {
            return bindings::APP_ESP_FAIL;
        }
        let slot = iface_to_slot((*driver).interface_type);
        let drivers = &*S_NETIF_DRIVERS.get();
        if slot >= 0 && drivers[slot as usize] == driver {
            c_transmit_data_frame((*driver).interface_type, buffer, len);
            return bindings::APP_ESP_OK;
        }
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_ERROR,
            TAG,
            c"E (%lu) %s: netif_tx: unknown driver handle %p\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            h,
        );
        bindings::APP_ESP_FAIL
    }

    unsafe extern "C" fn openmac_netif_transmit_wrap(
        h: *mut c_void,
        buffer: *mut c_void,
        len: usize,
        _netstack_buf: *mut c_void,
    ) -> bindings::esp_err_t {
        openmac_netif_transmit(h, buffer, len)
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_set_mesh_active(active: bool) {
        let mesh_netif = *S_MESH_NETIF.get();
        let drivers = &*S_NETIF_DRIVERS.get();
        if mesh_netif.is_null() || drivers[2].is_null() {
            return;
        }
        if active && !(*drivers[2]).started {
            bindings::esp_netif_action_start(
                mesh_netif as *mut c_void,
                ptr::null(),
                0,
                ptr::null_mut(),
            );
            (*drivers[2]).started = true;
        } else if !active && (*drivers[2]).started {
            openmac_ping_stop();
            bindings::esp_netif_action_disconnected(
                mesh_netif as *mut c_void,
                ptr::null(),
                0,
                ptr::null_mut(),
            );
            bindings::esp_netif_action_stop(
                mesh_netif as *mut c_void,
                ptr::null(),
                0,
                ptr::null_mut(),
            );
            (*drivers[2]).started = false;
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_up(interface: bindings::rs_mac_interface_type_t) {
        let slot = iface_to_slot(interface);
        let drivers = &*S_NETIF_DRIVERS.get();
        if slot < 0 || drivers[slot as usize].is_null() || (*drivers[slot as usize]).base.netif.is_null() {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_WARN,
                TAG,
                c"W (%lu) %s: trying to bring up inactive vif %d\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                interface as c_int,
            );
            return;
        }

        let drv = drivers[slot as usize];
        if !(*drv).started {
            bindings::esp_netif_action_start(
                (*drv).base.netif as *mut c_void,
                ptr::null(),
                0,
                ptr::null_mut(),
            );
            (*drv).started = true;
        }
        bindings::esp_netif_action_connected(
            (*drv).base.netif as *mut c_void,
            ptr::null(),
            0,
            ptr::null_mut(),
        );
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: netif vif %d link up\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            interface as c_int,
        );

        if interface == bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE {
            openmac_coex_set_mesh_connected(true);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_down(interface: bindings::rs_mac_interface_type_t) {
        let slot = iface_to_slot(interface);
        let drivers = &*S_NETIF_DRIVERS.get();
        if slot < 0 || drivers[slot as usize].is_null() || (*drivers[slot as usize]).base.netif.is_null() {
            return;
        }

        let drv = drivers[slot as usize];
        if interface == bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE {
            openmac_ping_stop();
            openmac_coex_set_mesh_connected(false);
        }
        if interface == bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE
            || interface == bindings::rs_mac_interface_type_t_AP_1_MAC_INTERFACE_TYPE
        {
            if (*drv).started {
                bindings::esp_netif_action_stop(
                    (*drv).base.netif as *mut c_void,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                );
                (*drv).started = false;
            }
        } else {
            bindings::esp_netif_action_disconnected(
                (*drv).base.netif as *mut c_void,
                ptr::null(),
                0,
                ptr::null_mut(),
            );
        }
        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: netif vif %d link down\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            interface as c_int,
        );
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_receive(
        interface: bindings::rs_mac_interface_type_t,
        buffer: *mut c_void,
        len: usize,
    ) {
        assert!(!buffer.is_null());

        let slot = iface_to_slot(interface);
        let drivers = &*S_NETIF_DRIVERS.get();
        if slot >= 0 && !drivers[slot as usize].is_null() && (*drivers[slot as usize]).started {
            bindings::esp_netif_receive(
                (*drivers[slot as usize]).base.netif,
                buffer,
                len,
                buffer,
            );
            return;
        }
        let _ = openmac_wifi_deliver_rx_internal(interface, buffer, len);
    }

    unsafe extern "C" fn openmac_free(_h: *mut c_void, buffer: *mut c_void) {
        c_recycle_mac_rx_frame(buffer);
    }

    unsafe extern "C" fn openmac_driver_start(
        esp_netif: *mut bindings::esp_netif_t,
        args: *mut c_void,
    ) -> bindings::esp_err_t {
        let driver = args as *mut openmac_netif_driver_t;
        (*driver).base.netif = esp_netif;
        let mut driver_ifconfig: bindings::esp_netif_driver_ifconfig_t = mem::zeroed();
        driver_ifconfig.handle = driver as *mut c_void;
        driver_ifconfig.transmit = Some(openmac_netif_transmit);
        driver_ifconfig.transmit_wrap = Some(openmac_netif_transmit_wrap);
        driver_ifconfig.driver_free_rx_buffer = Some(openmac_free);
        bindings::esp_netif_set_driver_config(esp_netif, &driver_ifconfig)
    }

    unsafe fn openmac_create_if_driver(
        iface: bindings::rs_mac_interface_type_t,
    ) -> *mut openmac_netif_driver_t {
        let driver = calloc(1, mem::size_of::<openmac_netif_driver_t>()) as *mut openmac_netif_driver_t;
        if driver.is_null() {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_ERROR,
                TAG,
                c"E (%lu) %s: no memory to create wifi interface handle\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
            );
            return ptr::null_mut();
        }
        (*driver).interface_type = iface;
        (*driver).base.post_attach = Some(openmac_driver_start);
        driver
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_start() -> bindings::esp_err_t {
        if *S_NETIFS_STARTED.get() {
            return bindings::APP_ESP_OK;
        }

        let m1 = *ptr::addr_of!(iface_1_mac_addr);
        let mut hostname = [0 as c_char; 32];
        snprintf(
            hostname.as_mut_ptr(),
            hostname.len(),
            c"esp32-openmac-%02x%02x".as_ptr(),
            m1[4] as c_uint,
            m1[5] as c_uint,
        );

        let drivers = &mut *S_NETIF_DRIVERS.get();

        // 1. STA netif (slot 0)
        if bindings::esp_netif_get_handle_from_ifkey(c"WIFI_STA_DEF".as_ptr()).is_null() {
            let mut base_cfg_sta = bindings::_g_esp_netif_inherent_sta_config;
            base_cfg_sta.if_desc = c"openmac_sta".as_ptr();
            let cfg_sta = RawEspNetifConfig {
                base: &base_cfg_sta,
                driver: ptr::null(),
                stack: bindings::_g_esp_netif_netstack_default_wifi_sta,
            };
            let sta_netif = bindings::esp_netif_new(
                &cfg_sta as *const RawEspNetifConfig as *const bindings::esp_netif_config_t,
            );
            assert!(!sta_netif.is_null());
            *S_STA_NETIF.get() = sta_netif;

            let sta_drv = openmac_create_if_driver(
                bindings::rs_mac_interface_type_t_STA_1_MAC_INTERFACE_TYPE,
            );
            if sta_drv.is_null() {
                return bindings::APP_ESP_ERR_NO_MEM;
            }
            drivers[0] = sta_drv;
            esp_error_check(
                bindings::esp_netif_attach(sta_netif, sta_drv as *mut c_void),
                c"esp_netif_attach(sta)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_hostname(sta_netif, hostname.as_ptr()),
                c"esp_netif_set_hostname(sta)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_mac(
                    sta_netif,
                    ptr::addr_of_mut!(iface_1_mac_addr) as *mut u8,
                ),
                c"esp_netif_set_mac(sta)".as_ptr(),
            );
        }

        // 2. AP netif with DHCP server (slot 1)
        if sdkconfig::CONFIG_ESP_WIFI_SOFTAP_SUPPORT
            && bindings::esp_netif_get_handle_from_ifkey(c"WIFI_AP_DEF".as_ptr()).is_null()
        {
            let mut base_cfg_ap = bindings::_g_esp_netif_inherent_ap_config;
            base_cfg_ap.if_desc = c"openmac_ap".as_ptr();
            let cfg_ap = RawEspNetifConfig {
                base: &base_cfg_ap,
                driver: ptr::null(),
                stack: bindings::_g_esp_netif_netstack_default_wifi_ap,
            };
            let ap_netif = bindings::esp_netif_new(
                &cfg_ap as *const RawEspNetifConfig as *const bindings::esp_netif_config_t,
            );
            assert!(!ap_netif.is_null());
            *S_AP_NETIF.get() = ap_netif;

            let ap_drv = openmac_create_if_driver(
                bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE,
            );
            if ap_drv.is_null() {
                return bindings::APP_ESP_ERR_NO_MEM;
            }
            drivers[1] = ap_drv;
            esp_error_check(
                bindings::esp_netif_attach(ap_netif, ap_drv as *mut c_void),
                c"esp_netif_attach(ap)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_hostname(ap_netif, c"esp32-open-mac-ap".as_ptr()),
                c"esp_netif_set_hostname(ap)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_mac(
                    ap_netif,
                    ptr::addr_of_mut!(iface_2_mac_addr) as *mut u8,
                ),
                c"esp_netif_set_mac(ap)".as_ptr(),
            );
        }

        // 3. Mesh netif (slot 2)
        if bindings::esp_netif_get_handle_from_ifkey(c"OPENMAC_MESH".as_ptr()).is_null() {
            let mut base_cfg_mesh = bindings::_g_esp_netif_inherent_sta_config;
            base_cfg_mesh.if_key = c"OPENMAC_MESH".as_ptr();
            base_cfg_mesh.if_desc = c"openmac_mesh".as_ptr();
            let cfg_mesh = RawEspNetifConfig {
                base: &base_cfg_mesh,
                driver: ptr::null(),
                stack: bindings::_g_esp_netif_netstack_default_wifi_sta,
            };
            let mesh_netif = bindings::esp_netif_new(
                &cfg_mesh as *const RawEspNetifConfig as *const bindings::esp_netif_config_t,
            );
            assert!(!mesh_netif.is_null());
            *S_MESH_NETIF.get() = mesh_netif;

            let mesh_drv = openmac_create_if_driver(
                bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE,
            );
            if mesh_drv.is_null() {
                return bindings::APP_ESP_ERR_NO_MEM;
            }
            drivers[2] = mesh_drv;
            esp_error_check(
                bindings::esp_netif_attach(mesh_netif, mesh_drv as *mut c_void),
                c"esp_netif_attach(mesh)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_hostname(mesh_netif, hostname.as_ptr()),
                c"esp_netif_set_hostname(mesh)".as_ptr(),
            );
            esp_error_check(
                bindings::esp_netif_set_mac(
                    mesh_netif,
                    ptr::addr_of_mut!(iface_1_mac_addr) as *mut u8,
                ),
                c"esp_netif_set_mac(mesh)".as_ptr(),
            );

            if sdkconfig::CONFIG_OPENMAC_MESH_STATIC_IP {
                let _ = bindings::esp_netif_dhcpc_stop(mesh_netif);
                let mut ip_buf = [0u8; 32];
                let mut nm_buf = [0u8; 32];
                let mut gw_buf = [0u8; 32];
                let ip_c = copy_str_to_c(sdkconfig::CONFIG_OPENMAC_MESH_IP, &mut ip_buf);
                let nm_c = copy_str_to_c(sdkconfig::CONFIG_OPENMAC_MESH_NETMASK, &mut nm_buf);
                let gw_c = copy_str_to_c(app_config::CONFIG_OPENMAC_MESH_GATEWAY, &mut gw_buf);

                let mut ip_info: bindings::esp_netif_ip_info_t = mem::zeroed();
                ip_info.ip.addr = bindings::ipaddr_addr(ip_c);
                ip_info.netmask.addr = bindings::ipaddr_addr(nm_c);
                ip_info.gw.addr = bindings::ipaddr_addr(gw_c);
                esp_error_check(
                    bindings::esp_netif_set_ip_info(mesh_netif, &ip_info),
                    c"esp_netif_set_ip_info(mesh)".as_ptr(),
                );
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: mesh netif static IP: %s (gw %s, mask %s)\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                    ip_c,
                    gw_c,
                    nm_c,
                );
            } else {
                bindings::esp_log_write(
                    bindings::esp_log_level_t_ESP_LOG_INFO,
                    TAG,
                    c"I (%lu) %s: mesh netif using DHCP client\n".as_ptr(),
                    bindings::esp_log_timestamp() as c_ulong,
                    TAG,
                );
            }
        }

        esp_error_check(
            bindings::esp_event_handler_register(
                bindings::IP_EVENT,
                bindings::ip_event_t_IP_EVENT_STA_GOT_IP as i32,
                Some(openmac_ip_event_handler),
                ptr::null_mut(),
            ),
            c"esp_event_handler_register(GOT_IP)".as_ptr(),
        );
        esp_error_check(
            bindings::esp_event_handler_register(
                bindings::IP_EVENT,
                bindings::ip_event_t_IP_EVENT_STA_LOST_IP as i32,
                Some(openmac_ip_event_handler),
                ptr::null_mut(),
            ),
            c"esp_event_handler_register(LOST_IP)".as_ptr(),
        );
        esp_error_check(
            bindings::esp_event_handler_register(
                bindings::IP_EVENT,
                bindings::ip_event_t_IP_EVENT_AP_STAIPASSIGNED as i32,
                Some(openmac_ip_event_handler),
                ptr::null_mut(),
            ),
            c"esp_event_handler_register(AP_STAIPASSIGNED)".as_ptr(),
        );
        esp_error_check(
            bindings::esp_event_handler_register(
                openmac_wifi::WIFI_EVENT.0,
                bindings::APP_ESP_EVENT_ANY_ID,
                Some(openmac_wifi_event_handler),
                ptr::null_mut(),
            ),
            c"esp_event_handler_register(WIFI_EVENT)".as_ptr(),
        );

        if sdkconfig::CONFIG_OPENMAC_MODE_MESH {
            openmac_netif_set_mesh_active(true);
        }
        *S_NETIFS_STARTED.get() = true;
        bindings::APP_ESP_OK
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_netif_print_status() {
        let mut ip: bindings::esp_netif_ip_info_t = mem::zeroed();
        let drivers = &*S_NETIF_DRIVERS.get();
        let mesh_netif = *S_MESH_NETIF.get();
        let sta_netif = *S_STA_NETIF.get();
        let ap_netif = *S_AP_NETIF.get();

        if !mesh_netif.is_null() && !drivers[2].is_null() && (*drivers[2]).started {
            bindings::esp_netif_get_ip_info(mesh_netif, &mut ip);
            let (i0, i1, i2, i3) = ip4_octets(ip.ip.addr);
            let (g0, g1, g2, g3) = ip4_octets(ip.gw.addr);
            printf(
                c"mesh netif: up=%d ip=%u.%u.%u.%u gw=%u.%u.%u.%u\n".as_ptr(),
                bindings::esp_netif_is_netif_up(mesh_netif) as c_int,
                i0, i1, i2, i3,
                g0, g1, g2, g3,
            );
        }
        if !sta_netif.is_null() && !drivers[0].is_null() && (*drivers[0]).started {
            bindings::esp_netif_get_ip_info(sta_netif, &mut ip);
            let (i0, i1, i2, i3) = ip4_octets(ip.ip.addr);
            let (g0, g1, g2, g3) = ip4_octets(ip.gw.addr);
            printf(
                c"sta netif:  up=%d ip=%u.%u.%u.%u gw=%u.%u.%u.%u\n".as_ptr(),
                bindings::esp_netif_is_netif_up(sta_netif) as c_int,
                i0, i1, i2, i3,
                g0, g1, g2, g3,
            );
        }
        if !ap_netif.is_null() && !drivers[1].is_null() && (*drivers[1]).started {
            bindings::esp_netif_get_ip_info(ap_netif, &mut ip);
            let (i0, i1, i2, i3) = ip4_octets(ip.ip.addr);
            printf(
                c"ap netif:   up=%d ip=%u.%u.%u.%u\n".as_ptr(),
                bindings::esp_netif_is_netif_up(ap_netif) as c_int,
                i0, i1, i2, i3,
            );
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_mesh_set_dhcp(enable: bool) -> bindings::esp_err_t {
        let mesh_netif = *S_MESH_NETIF.get();
        if mesh_netif.is_null() {
            return bindings::APP_ESP_ERR_INVALID_STATE;
        }
        if enable {
            let zero: bindings::esp_netif_ip_info_t = mem::zeroed();
            let _ = bindings::esp_netif_dhcpc_stop(mesh_netif);
            let _ = bindings::esp_netif_set_ip_info(mesh_netif, &zero);
            let mut err = bindings::esp_netif_dhcpc_start(mesh_netif);
            if err == bindings::APP_ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED {
                err = bindings::APP_ESP_OK;
            }
            return err;
        }
        let mut err = bindings::esp_netif_dhcpc_stop(mesh_netif);
        if err == bindings::APP_ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED {
            err = bindings::APP_ESP_OK;
        }
        err
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_mesh_set_static_ip(
        ip_str: *const c_char,
        mask_str: *const c_char,
        gw_str: *const c_char,
    ) -> bindings::esp_err_t {
        let mesh_netif = *S_MESH_NETIF.get();
        if mesh_netif.is_null() {
            return bindings::APP_ESP_ERR_INVALID_STATE;
        }
        if ip_str.is_null() || mask_str.is_null() || gw_str.is_null() {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }
        let mut ip: bindings::ip4_addr_t = mem::zeroed();
        let mut mask: bindings::ip4_addr_t = mem::zeroed();
        let mut gw: bindings::ip4_addr_t = mem::zeroed();
        if bindings::ip4addr_aton(ip_str, &mut ip) == 0
            || bindings::ip4addr_aton(mask_str, &mut mask) == 0
            || bindings::ip4addr_aton(gw_str, &mut gw) == 0
        {
            return bindings::APP_ESP_ERR_INVALID_ARG;
        }
        let err = bindings::esp_netif_dhcpc_stop(mesh_netif);
        if err != bindings::APP_ESP_OK
            && err != bindings::APP_ESP_ERR_ESP_NETIF_DHCP_ALREADY_STOPPED
        {
            return err;
        }
        let mut ip_info: bindings::esp_netif_ip_info_t = mem::zeroed();
        ip_info.ip.addr = ip.addr;
        ip_info.netmask.addr = mask.addr;
        ip_info.gw.addr = gw.addr;
        bindings::esp_netif_set_ip_info(mesh_netif, &ip_info)
    }
}

#[cfg(openmac_has_app_bindings)]
pub use device::*;
