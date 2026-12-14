//! Port of `main/main.c` — hardware task launcher, built-in TCP/UDP iperf,
//! interactive UART/remote bench CLI, and `app_main` entry point.

#[cfg(openmac_has_app_bindings)]
pub mod device {
    use crate::bindings;
    use crate::mac::device::{
        openmac_init_mac_addresses, openmac_mesh_set_dhcp, openmac_mesh_set_static_ip,
        openmac_netif_print_status, openmac_netif_set_mesh_active, openmac_netif_start,
        openmac_ping_host,
    };
    use crate::ota_server::device::{
        openmac_ota_confirm_valid, openmac_ota_print_status, openmac_ota_server_start,
    };
    use crate::util::{
        atoi, calloc, esp_error_check, free, get_errno, getchar, malloc, pd_ms_to_ticks, printf,
        strcmp, strlen, SyncCell,
    };
    use core::ffi::{c_char, c_double, c_int, c_uint, c_ulong, c_ulonglong, c_void};
    use core::mem;
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};
    use openmac_csi::{aquila_filter_mode_t, aquila_sweep_mode_t, AQCI_DEFAULT_UDP_PORT};
    use openmac_idf_sys::sdkconfig;

    const TAG: *const c_char = c"main".as_ptr();
    const OPENMAC_IPERF_PORT: u16 = 5001;
    const OPENMAC_IPERF_BUFSZ: usize = 1460;

    extern "C" {
        fn wifi_hardware_task(pv_arguments: *mut c_void);
        fn get_phy_version_str() -> *const c_char;

        fn esp_wifi_init(config: *const bindings::wifi_init_config_t) -> bindings::esp_err_t;
        fn esp_wifi_start() -> bindings::esp_err_t;
        fn esp_wifi_stop() -> bindings::esp_err_t;
        fn esp_wifi_connect() -> bindings::esp_err_t;
        fn esp_wifi_disconnect() -> bindings::esp_err_t;
        fn esp_wifi_set_mode(mode: bindings::wifi_mode_t) -> bindings::esp_err_t;
        fn esp_wifi_get_mode(mode: *mut bindings::wifi_mode_t) -> bindings::esp_err_t;
        fn esp_wifi_set_config(
            interface: bindings::wifi_interface_t,
            conf: *mut bindings::wifi_config_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_set_channel(
            primary: u8,
            second: bindings::wifi_second_chan_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_get_channel(
            primary: *mut u8,
            second: *mut bindings::wifi_second_chan_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_get_mac(
            ifx: bindings::wifi_interface_t,
            mac: *mut u8,
        ) -> bindings::esp_err_t;
        fn esp_wifi_deauth_sta(aid: u16) -> bindings::esp_err_t;
        fn esp_wifi_scan_start(
            config: *const bindings::wifi_scan_config_t,
            block: bool,
        ) -> bindings::esp_err_t;
        fn esp_wifi_scan_get_ap_records(
            number: *mut u16,
            ap_records: *mut bindings::wifi_ap_record_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_sta_get_ap_info(
            ap_info: *mut bindings::wifi_ap_record_t,
        ) -> bindings::esp_err_t;
        fn esp_wifi_ap_get_sta_list(sta: *mut bindings::wifi_sta_list_t) -> bindings::esp_err_t;
        fn openmac_wifi_set_mesh_mode(
            mesh_id: *const c_char,
            passphrase: *const c_char,
            is_root: bool,
        ) -> bindings::esp_err_t;

        fn aquila_stream_start(udp_ip: *const c_char, udp_port: u16) -> bindings::esp_err_t;
        fn aquila_stream_stop() -> bindings::esp_err_t;
        fn aquila_stream_print_status();
        fn aquila_stream_request_dump(count: u32);
        fn aquila_stream_set_gain_lock(enable: bool, gain_idx: c_int) -> bindings::esp_err_t;
        fn aquila_stream_set_sweep(mode: aquila_sweep_mode_t) -> bindings::esp_err_t;
        fn aquila_stream_set_loop_ccw(ccw: bool);
        fn aquila_stream_send_probe(ht40: bool, count: u32) -> bindings::esp_err_t;
        fn aquila_stream_set_rate_limit(peer_ms: u32, global_ms: u32);
        fn aquila_stream_set_filter(mode: aquila_filter_mode_t);
        fn aquila_stream_set_beacon_ms(interval_ms: u32);

        #[cfg(openmac_coex_ble_self_test)]
        fn openmac_coex_ble_test_start();
    }

    static S_HW_TASK_STARTED: AtomicBool = AtomicBool::new(false);

    #[no_mangle]
    pub unsafe extern "C" fn openmac_ensure_hw_started() {
        if S_HW_TASK_STARTED.swap(true, Ordering::AcqRel) {
            return;
        }
        openmac_init_mac_addresses();
        let task_ok = bindings::xTaskCreatePinnedToCore(
            Some(wifi_hardware_task),
            c"wifi_hardware".as_ptr(),
            6144,
            ptr::null_mut(),
            23,
            ptr::null_mut(),
            0,
        );
        assert_eq!(task_ok, bindings::APP_PD_PASS);
    }

    /* ======================================================================
     * Built-in TCP/UDP iperf and interactive CLI
     * ====================================================================== */

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct openmac_iperf_cfg_t {
        is_server: bool,
        is_udp: bool,
        duration_s: u32,
        dst_ip: bindings::in_addr,
    }

    static S_IPERF_TASK: SyncCell<bindings::TaskHandle_t> = SyncCell::new(ptr::null_mut());
    static S_IPERF_ABORT: AtomicBool = AtomicBool::new(false);

    unsafe fn iperf_report_interval(sec_idx: u32, bytes: u64, dt_us: i64) {
        let secs: c_double = if dt_us > 0 {
            (dt_us as c_double) / 1_000_000.0
        } else {
            1.0
        };
        let mbps: c_double = ((bytes as c_double) * 8.0) / (secs * 1_000_000.0);
        printf(
            c"[%2u-%2u s] %llu bytes  %.2f Mbps\n".as_ptr(),
            sec_idx as c_uint,
            (sec_idx + 1) as c_uint,
            bytes as c_ulonglong,
            mbps,
        );
    }

    unsafe fn iperf_report_summary(total_bytes: u64, total_us: i64) {
        let total_s: c_double = if total_us > 0 {
            (total_us as c_double) / 1_000_000.0
        } else {
            0.001
        };
        let mbps: c_double = ((total_bytes as c_double) * 8.0) / (total_s * 1_000_000.0);
        printf(
            c"[SUM] %llu bytes in %.2f s  %.2f Mbps\n".as_ptr(),
            total_bytes as c_ulonglong,
            total_s,
            mbps,
        );
    }

    unsafe extern "C" fn openmac_iperf_task(arg: *mut c_void) {
        let cfg = *(arg as *const openmac_iperf_cfg_t);
        free(arg);

        let buf = malloc(OPENMAC_IPERF_BUFSZ) as *mut u8;
        if buf.is_null() {
            printf(c"iperf: out of memory\n".as_ptr());
            *S_IPERF_TASK.get() = ptr::null_mut();
            bindings::vTaskDelete(ptr::null_mut());
            return;
        }
        for i in 0..OPENMAC_IPERF_BUFSZ {
            *buf.add(i) = b'0' + ((i % 10) as u8);
        }

        let mut tv: bindings::timeval = mem::zeroed();
        tv.tv_sec = 1;

        let mut total_bytes: u64 = 0;
        let mut interval_bytes: u64 = 0;
        let mut start_us: i64 = bindings::esp_timer_get_time();
        let mut last_report_us: i64 = start_us;
        let mut sec_idx: u32 = 0;
        let mut have_traffic = false;

        'done: {
            if cfg.is_server && !cfg.is_udp {
                let listen_fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_STREAM,
                    bindings::APP_IPPROTO_TCP,
                );
                if listen_fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let opt: c_int = 1;
                let _ = bindings::lwip_setsockopt(
                    listen_fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_REUSEADDR,
                    &opt as *const _ as *const c_void,
                    mem::size_of::<c_int>() as bindings::socklen_t,
                );
                let _ = bindings::lwip_setsockopt(
                    listen_fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut addr: bindings::sockaddr_in = mem::zeroed();
                addr.sin_family = bindings::APP_AF_INET as _;
                addr.sin_port = OPENMAC_IPERF_PORT.to_be();
                addr.sin_addr.s_addr = bindings::APP_INADDR_ANY.to_be();

                if bindings::lwip_bind(
                    listen_fd,
                    &addr as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                    || bindings::lwip_listen(listen_fd, 1) != 0
                {
                    printf(
                        c"iperf: tcp bind/listen failed (%d)\n".as_ptr(),
                        get_errno(),
                    );
                    bindings::lwip_close(listen_fd);
                    break 'done;
                }

                printf(
                    c"iperf: TCP server listening on port %d\n".as_ptr(),
                    OPENMAC_IPERF_PORT as c_int,
                );
                let mut client_fd: c_int = -1;
                let wait_start_us = bindings::esp_timer_get_time();
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut peer: bindings::sockaddr_in = mem::zeroed();
                    let mut peer_len =
                        mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t;
                    client_fd = bindings::lwip_accept(
                        listen_fd,
                        &mut peer as *mut _ as *mut bindings::sockaddr,
                        &mut peer_len,
                    );
                    if client_fd >= 0 {
                        let peer_ip = bindings::ip4addr_ntoa(
                            &peer.sin_addr as *const _ as *const bindings::ip4_addr_t,
                        );
                        printf(
                            c"iperf: TCP client %s:%u connected\n".as_ptr(),
                            peer_ip,
                            u16::from_be(peer.sin_port) as c_uint,
                        );
                        break;
                    }
                    let e = get_errno();
                    if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                        printf(c"iperf: accept failed (%d)\n".as_ptr(), e);
                        break;
                    }
                    if cfg.duration_s > 0
                        && (bindings::esp_timer_get_time() - wait_start_us)
                            >= (cfg.duration_s as i64) * 1_000_000
                    {
                        printf(c"iperf: server timed out waiting for client\n".as_ptr());
                        break;
                    }
                }
                bindings::lwip_close(listen_fd);

                if client_fd >= 0 {
                    let _ = bindings::lwip_setsockopt(
                        client_fd,
                        bindings::APP_SOL_SOCKET,
                        bindings::APP_SO_RCVTIMEO,
                        &tv as *const _ as *const c_void,
                        mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                    );
                    start_us = bindings::esp_timer_get_time();
                    last_report_us = start_us;
                    have_traffic = true;
                    while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                        let n = bindings::lwip_recv(
                            client_fd,
                            buf as *mut c_void,
                            OPENMAC_IPERF_BUFSZ,
                            0,
                        );
                        let now_us = bindings::esp_timer_get_time();
                        if n > 0 {
                            total_bytes += n as u64;
                            interval_bytes += n as u64;
                        } else if n == 0 {
                            break;
                        } else {
                            let e = get_errno();
                            if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                                printf(c"iperf: recv error (%d)\n".as_ptr(), e);
                                break;
                            }
                        }
                        if now_us - last_report_us >= 1_000_000 {
                            iperf_report_interval(
                                sec_idx,
                                interval_bytes,
                                now_us - last_report_us,
                            );
                            sec_idx += 1;
                            interval_bytes = 0;
                            last_report_us = now_us;
                        }
                        if cfg.duration_s > 0
                            && (now_us - start_us) >= (cfg.duration_s as i64) * 1_000_000
                        {
                            break;
                        }
                    }
                    bindings::lwip_close(client_fd);
                }
            } else if cfg.is_server && cfg.is_udp {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_DGRAM,
                    bindings::APP_IPPROTO_UDP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let _ = bindings::lwip_setsockopt(
                    fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_RCVTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut addr: bindings::sockaddr_in = mem::zeroed();
                addr.sin_family = bindings::APP_AF_INET as _;
                addr.sin_port = OPENMAC_IPERF_PORT.to_be();
                addr.sin_addr.s_addr = bindings::APP_INADDR_ANY.to_be();

                if bindings::lwip_bind(
                    fd,
                    &addr as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                {
                    printf(c"iperf: udp bind failed (%d)\n".as_ptr(), get_errno());
                    bindings::lwip_close(fd);
                    break 'done;
                }

                printf(
                    c"iperf: UDP server listening on port %d\n".as_ptr(),
                    OPENMAC_IPERF_PORT as c_int,
                );
                let wait_start_us = bindings::esp_timer_get_time();
                let mut last_rx_us = wait_start_us;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let n = bindings::lwip_recvfrom(
                        fd,
                        buf as *mut c_void,
                        OPENMAC_IPERF_BUFSZ,
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    );
                    let now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        if !have_traffic {
                            have_traffic = true;
                            start_us = now_us;
                            last_report_us = now_us;
                        }
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                        last_rx_us = now_us;
                    } else if n < 0 {
                        let e = get_errno();
                        if e != bindings::APP_EAGAIN && e != bindings::APP_EWOULDBLOCK {
                            printf(c"iperf: recvfrom error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if have_traffic {
                        if now_us - last_report_us >= 1_000_000 {
                            iperf_report_interval(
                                sec_idx,
                                interval_bytes,
                                now_us - last_report_us,
                            );
                            sec_idx += 1;
                            interval_bytes = 0;
                            last_report_us = now_us;
                        }
                        if now_us - last_rx_us >= 3_000_000 {
                            break;
                        }
                        if cfg.duration_s > 0
                            && (now_us - start_us) >= (cfg.duration_s as i64) * 1_000_000
                        {
                            break;
                        }
                    } else if cfg.duration_s > 0
                        && (now_us - wait_start_us) >= (cfg.duration_s as i64) * 1_000_000
                    {
                        printf(c"iperf: UDP server timed out waiting for packets\n".as_ptr());
                        break;
                    }
                }
                bindings::lwip_close(fd);
            } else if !cfg.is_server && !cfg.is_udp {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_STREAM,
                    bindings::APP_IPPROTO_TCP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }
                let _ = bindings::lwip_setsockopt(
                    fd,
                    bindings::APP_SOL_SOCKET,
                    bindings::APP_SO_SNDTIMEO,
                    &tv as *const _ as *const c_void,
                    mem::size_of::<bindings::timeval>() as bindings::socklen_t,
                );

                let mut dst: bindings::sockaddr_in = mem::zeroed();
                dst.sin_family = bindings::APP_AF_INET as _;
                dst.sin_port = OPENMAC_IPERF_PORT.to_be();
                dst.sin_addr = cfg.dst_ip;

                let dst_str = bindings::ip4addr_ntoa(
                    &dst.sin_addr as *const _ as *const bindings::ip4_addr_t,
                );
                printf(
                    c"iperf: TCP client -> %s:%d for %u s\n".as_ptr(),
                    dst_str,
                    OPENMAC_IPERF_PORT as c_int,
                    cfg.duration_s as c_uint,
                );
                if bindings::lwip_connect(
                    fd,
                    &dst as *const _ as *const bindings::sockaddr,
                    mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                ) != 0
                {
                    printf(c"iperf: connect failed (%d)\n".as_ptr(), get_errno());
                    bindings::lwip_close(fd);
                    break 'done;
                }

                start_us = bindings::esp_timer_get_time();
                last_report_us = start_us;
                have_traffic = true;
                let limit_us = (cfg.duration_s as i64) * 1_000_000;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut now_us = bindings::esp_timer_get_time();
                    if now_us - start_us >= limit_us {
                        break;
                    }
                    let n =
                        bindings::lwip_send(fd, buf as *const c_void, OPENMAC_IPERF_BUFSZ, 0);
                    now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                    } else {
                        let e = get_errno();
                        if e == bindings::APP_EAGAIN
                            || e == bindings::APP_EWOULDBLOCK
                            || e == bindings::APP_ENOMEM
                        {
                            bindings::vTaskDelay(pd_ms_to_ticks(5));
                        } else {
                            printf(c"iperf: send error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if now_us - last_report_us >= 1_000_000 {
                        iperf_report_interval(sec_idx, interval_bytes, now_us - last_report_us);
                        sec_idx += 1;
                        interval_bytes = 0;
                        last_report_us = now_us;
                    }
                }
                bindings::lwip_close(fd);
            } else {
                let fd = bindings::lwip_socket(
                    bindings::APP_AF_INET,
                    bindings::APP_SOCK_DGRAM,
                    bindings::APP_IPPROTO_UDP,
                );
                if fd < 0 {
                    printf(c"iperf: socket failed (%d)\n".as_ptr(), get_errno());
                    break 'done;
                }

                let mut dst: bindings::sockaddr_in = mem::zeroed();
                dst.sin_family = bindings::APP_AF_INET as _;
                dst.sin_port = OPENMAC_IPERF_PORT.to_be();
                dst.sin_addr = cfg.dst_ip;

                let dst_str = bindings::ip4addr_ntoa(
                    &dst.sin_addr as *const _ as *const bindings::ip4_addr_t,
                );
                printf(
                    c"iperf: UDP client -> %s:%d for %u s\n".as_ptr(),
                    dst_str,
                    OPENMAC_IPERF_PORT as c_int,
                    cfg.duration_s as c_uint,
                );

                start_us = bindings::esp_timer_get_time();
                last_report_us = start_us;
                have_traffic = true;
                let mut seq: u32 = 0;
                let limit_us = (cfg.duration_s as i64) * 1_000_000;
                while !S_IPERF_ABORT.load(Ordering::Relaxed) {
                    let mut now_us = bindings::esp_timer_get_time();
                    if now_us - start_us >= limit_us {
                        break;
                    }
                    let net_seq = seq.to_be();
                    seq = seq.wrapping_add(1);
                    let elapsed = now_us - start_us;
                    let net_sec = ((elapsed / 1_000_000) as u32).to_be();
                    let net_usec = ((elapsed % 1_000_000) as u32).to_be();
                    ptr::copy_nonoverlapping(&net_seq.to_ne_bytes()[0], buf, 4);
                    ptr::copy_nonoverlapping(&net_sec.to_ne_bytes()[0], buf.add(4), 4);
                    ptr::copy_nonoverlapping(&net_usec.to_ne_bytes()[0], buf.add(8), 4);

                    let n = bindings::lwip_sendto(
                        fd,
                        buf as *const c_void,
                        OPENMAC_IPERF_BUFSZ,
                        0,
                        &dst as *const _ as *const bindings::sockaddr,
                        mem::size_of::<bindings::sockaddr_in>() as bindings::socklen_t,
                    );
                    now_us = bindings::esp_timer_get_time();
                    if n > 0 {
                        total_bytes += n as u64;
                        interval_bytes += n as u64;
                    } else {
                        let e = get_errno();
                        if e == bindings::APP_ENOMEM
                            || e == bindings::APP_ENOBUFS
                            || e == bindings::APP_EAGAIN
                            || e == bindings::APP_EWOULDBLOCK
                        {
                            bindings::vTaskDelay(pd_ms_to_ticks(2));
                        } else {
                            printf(c"iperf: sendto error (%d)\n".as_ptr(), e);
                            break;
                        }
                    }
                    if now_us - last_report_us >= 1_000_000 {
                        iperf_report_interval(sec_idx, interval_bytes, now_us - last_report_us);
                        sec_idx += 1;
                        interval_bytes = 0;
                        last_report_us = now_us;
                    }
                }
                bindings::lwip_close(fd);
            }

            if have_traffic {
                let end_us = bindings::esp_timer_get_time();
                if interval_bytes > 0 {
                    iperf_report_interval(sec_idx, interval_bytes, end_us - last_report_us);
                }
                iperf_report_summary(total_bytes, end_us - start_us);
            }
        }

        free(buf as *mut c_void);
        *S_IPERF_TASK.get() = ptr::null_mut();
        bindings::vTaskDelete(ptr::null_mut());
    }

    #[inline]
    fn is_ascii_space(b: u8) -> bool {
        matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
    }

    unsafe fn split_args(line: *mut c_char, argv: &mut [*mut c_char; 8]) -> usize {
        let mut argc = 0usize;
        let mut p = line;
        while *p != 0 && argc < argv.len() {
            while *p != 0 && is_ascii_space(*p as u8) {
                p = p.add(1);
            }
            if *p == 0 {
                break;
            }
            argv[argc] = p;
            argc += 1;
            while *p != 0 && !is_ascii_space(*p as u8) {
                p = p.add(1);
            }
            if *p != 0 {
                *p = 0;
                p = p.add(1);
            }
        }
        argc
    }

    unsafe fn copy_cstr_trunc(dst: *mut u8, dst_cap: usize, src: *const c_char) {
        if dst_cap == 0 {
            return;
        }
        let len = strlen(src).min(dst_cap - 1);
        ptr::copy_nonoverlapping(src as *const u8, dst, len);
        *dst.add(len) = 0;
    }

    unsafe fn cli_print_help() {
        printf(
            c"OpenMAC CLI commands:\n\
  help\n\
  status\n\
  mac\n\
  mode <mesh [ch]|sta|ap|apsta>\n\
  start | stop\n\
  sta <ssid> [pass|-] [open|wpa2|wpa3|auto]\n\
  connect | disconnect\n\
  ap <ssid> [pass]\n\
  deauth [aid]\n\
  scan [ch]\n\
  chan <1..13> [20|40+|40-]\n\
  csa <1..13> [20|40+|40-]\n\
  mesh <id> [pass|-] [root|nonroot]\n\
  dhcp <on|off>\n\
  ip <addr> <mask> <gw>\n\
  ping <ip> [count]\n\
  iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n\
  csi on [ip] [port] | off | status | dump [n]\n\
  csi gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off\n\
  csi rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms> | probe [ht20|ht40] [n]\n\
  ota status | confirm\n\
  reboot\n"
                .as_ptr(),
        );
    }

    unsafe fn cli_handle_line(line: *mut c_char) {
        let mut argv = [ptr::null_mut(); 8];
        let argc = split_args(line, &mut argv);
        if argc == 0 {
            return;
        }

        if strcmp(argv[0], c"help".as_ptr()) == 0 {
            cli_print_help();
        } else if strcmp(argv[0], c"status".as_ptr()) == 0 {
            let mut ch: u8 = 0;
            let mut sec: bindings::wifi_second_chan_t =
                bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
            let _ = esp_wifi_get_channel(&mut ch, &mut sec);
            let mut mode: bindings::wifi_mode_t = bindings::wifi_mode_t_WIFI_MODE_NULL;
            let _ = esp_wifi_get_mode(&mut mode);
            printf(
                c"mode=%d ch=%u sec=%d\n".as_ptr(),
                mode as c_int,
                ch as c_uint,
                sec as c_int,
            );
            let mut ap_info: bindings::wifi_ap_record_t = mem::zeroed();
            if esp_wifi_sta_get_ap_info(&mut ap_info) == bindings::APP_ESP_OK {
                printf(
                    c"sta connected: ssid=%s bssid=%02x:%02x:%02x:%02x:%02x:%02x rssi=%d auth=%d ht40=%d\n"
                        .as_ptr(),
                    ap_info.ssid.as_ptr() as *const c_char,
                    ap_info.bssid[0] as c_uint,
                    ap_info.bssid[1] as c_uint,
                    ap_info.bssid[2] as c_uint,
                    ap_info.bssid[3] as c_uint,
                    ap_info.bssid[4] as c_uint,
                    ap_info.bssid[5] as c_uint,
                    ap_info.rssi as c_int,
                    ap_info.authmode as c_int,
                    if ap_info.bandwidth == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
                        1
                    } else {
                        0
                    },
                );
            }
            let mut sta_list: bindings::wifi_sta_list_t = mem::zeroed();
            if esp_wifi_ap_get_sta_list(&mut sta_list) == bindings::APP_ESP_OK && sta_list.num > 0 {
                printf(c"ap clients (%d):\n".as_ptr(), sta_list.num);
                for i in 0..(sta_list.num as usize) {
                    let s = &sta_list.sta[i];
                    printf(
                        c"  [%d] %02x:%02x:%02x:%02x:%02x:%02x rssi=%d\n".as_ptr(),
                        i as c_int,
                        s.mac[0] as c_uint,
                        s.mac[1] as c_uint,
                        s.mac[2] as c_uint,
                        s.mac[3] as c_uint,
                        s.mac[4] as c_uint,
                        s.mac[5] as c_uint,
                        s.rssi as c_int,
                    );
                }
            }
            openmac_netif_print_status();
        } else if strcmp(argv[0], c"mac".as_ptr()) == 0 {
            let mut m1 = [0u8; 6];
            let mut m2 = [0u8; 6];
            let _ = esp_wifi_get_mac(bindings::wifi_interface_t_WIFI_IF_STA, m1.as_mut_ptr());
            let _ = esp_wifi_get_mac(bindings::wifi_interface_t_WIFI_IF_AP, m2.as_mut_ptr());
            printf(
                c"sta/mesh=%02x:%02x:%02x:%02x:%02x:%02x ap=%02x:%02x:%02x:%02x:%02x:%02x\n"
                    .as_ptr(),
                m1[0] as c_uint, m1[1] as c_uint, m1[2] as c_uint,
                m1[3] as c_uint, m1[4] as c_uint, m1[5] as c_uint,
                m2[0] as c_uint, m2[1] as c_uint, m2[2] as c_uint,
                m2[3] as c_uint, m2[4] as c_uint, m2[5] as c_uint,
            );
        } else if strcmp(argv[0], c"mode".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"mesh".as_ptr()) == 0 {
                let mut mesh_ch = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;
                if argc >= 3 {
                    let parsed_ch = atoi(argv[2]);
                    if !(1..=13).contains(&parsed_ch) {
                        printf(c"invalid mesh channel: %s\n".as_ptr(), argv[2]);
                        return;
                    }
                    mesh_ch = parsed_ch as u8;
                }
                let mesh_sec = if sdkconfig::CONFIG_OPENMAC_HT40_ENABLE {
                    if mesh_ch <= 9 {
                        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE
                    } else {
                        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW
                    }
                } else {
                    bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE
                };
                let _ = esp_wifi_stop();
                openmac_netif_set_mesh_active(true);
                let _ = esp_wifi_set_channel(mesh_ch, mesh_sec);
                let _ = openmac_wifi_set_mesh_mode(ptr::null(), ptr::null(), false);
                let _ = esp_wifi_start();
            } else if strcmp(argv[1], c"sta".as_ptr()) == 0
                || strcmp(argv[1], c"ap".as_ptr()) == 0
                || strcmp(argv[1], c"apsta".as_ptr()) == 0
            {
                let target = if strcmp(argv[1], c"ap".as_ptr()) == 0 {
                    bindings::wifi_mode_t_WIFI_MODE_AP
                } else if strcmp(argv[1], c"apsta".as_ptr()) == 0 {
                    bindings::wifi_mode_t_WIFI_MODE_APSTA
                } else {
                    bindings::wifi_mode_t_WIFI_MODE_STA
                };
                let _ = esp_wifi_stop();
                openmac_netif_set_mesh_active(false);
                let _ = esp_wifi_set_mode(target);
                let _ = esp_wifi_start();
            } else {
                printf(c"unknown mode: %s\n".as_ptr(), argv[1]);
            }
        } else if strcmp(argv[0], c"start".as_ptr()) == 0 {
            let _ = esp_wifi_start();
        } else if strcmp(argv[0], c"stop".as_ptr()) == 0 {
            let _ = esp_wifi_stop();
        } else if strcmp(argv[0], c"sta".as_ptr()) == 0 && argc >= 2 {
            let mut cfg: bindings::wifi_config_t = mem::zeroed();
            copy_cstr_trunc(cfg.sta.ssid.as_mut_ptr(), cfg.sta.ssid.len(), argv[1]);
            if argc >= 3 && strcmp(argv[2], c"-".as_ptr()) != 0 {
                copy_cstr_trunc(
                    cfg.sta.password.as_mut_ptr(),
                    cfg.sta.password.len(),
                    argv[2],
                );
            }
            cfg.sta.pmf_cfg.capable = true;
            if argc >= 4 {
                cfg.sta.threshold.authmode = if strcmp(argv[3], c"open".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN
                } else if strcmp(argv[3], c"wpa2".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK
                } else if strcmp(argv[3], c"wpa3".as_ptr()) == 0 {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK
                } else {
                    bindings::wifi_auth_mode_t_WIFI_AUTH_WPA_WPA2_PSK
                };
            }
            let err = esp_wifi_set_config(bindings::wifi_interface_t_WIFI_IF_STA, &mut cfg);
            printf(
                c"esp_wifi_set_config(STA): %s\n".as_ptr(),
                bindings::esp_err_to_name(err),
            );
        } else if strcmp(argv[0], c"connect".as_ptr()) == 0 {
            printf(
                c"esp_wifi_connect: %s\n".as_ptr(),
                bindings::esp_err_to_name(esp_wifi_connect()),
            );
        } else if strcmp(argv[0], c"disconnect".as_ptr()) == 0 {
            printf(
                c"esp_wifi_disconnect: %s\n".as_ptr(),
                bindings::esp_err_to_name(esp_wifi_disconnect()),
            );
        } else if strcmp(argv[0], c"ap".as_ptr()) == 0 && argc >= 2 {
            let mut cfg: bindings::wifi_config_t = mem::zeroed();
            copy_cstr_trunc(cfg.ap.ssid.as_mut_ptr(), cfg.ap.ssid.len(), argv[1]);
            cfg.ap.ssid_len = strlen(cfg.ap.ssid.as_ptr() as *const c_char) as u8;
            cfg.ap.max_connection = 8;
            cfg.ap.beacon_interval = 100;
            if argc >= 3 && strlen(argv[2]) >= 8 {
                copy_cstr_trunc(
                    cfg.ap.password.as_mut_ptr(),
                    cfg.ap.password.len(),
                    argv[2],
                );
                cfg.ap.authmode = bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK;
            } else {
                cfg.ap.authmode = bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN;
            }
            let err = esp_wifi_set_config(bindings::wifi_interface_t_WIFI_IF_AP, &mut cfg);
            printf(
                c"esp_wifi_set_config(AP): %s\n".as_ptr(),
                bindings::esp_err_to_name(err),
            );
        } else if strcmp(argv[0], c"deauth".as_ptr()) == 0 {
            let aid: u16 = if argc >= 2 { atoi(argv[1]) as u16 } else { 0 };
            printf(
                c"esp_wifi_deauth_sta(%u): %s\n".as_ptr(),
                aid as c_uint,
                bindings::esp_err_to_name(esp_wifi_deauth_sta(aid)),
            );
        } else if strcmp(argv[0], c"scan".as_ptr()) == 0 {
            let mut sc: bindings::wifi_scan_config_t = mem::zeroed();
            sc.scan_type = bindings::wifi_scan_type_t_WIFI_SCAN_TYPE_ACTIVE;
            if argc >= 2 {
                sc.channel = atoi(argv[1]) as u8;
            }
            let err = esp_wifi_scan_start(&sc, true);
            if err == bindings::APP_ESP_OK {
                let mut n: u16 = 16;
                let mut recs: [bindings::wifi_ap_record_t; 16] = mem::zeroed();
                if esp_wifi_scan_get_ap_records(&mut n, recs.as_mut_ptr()) == bindings::APP_ESP_OK {
                    printf(c"scan results (%u):\n".as_ptr(), n as c_uint);
                    for i in 0..(n as usize) {
                        let r = &recs[i];
                        printf(
                            c"  [%u] ch=%2u rssi=%4d auth=%d ht40=%d ssid=%s (%02x:%02x:%02x:%02x:%02x:%02x)\n"
                                .as_ptr(),
                            i as c_uint,
                            r.primary as c_uint,
                            r.rssi as c_int,
                            r.authmode as c_int,
                            if r.bandwidth == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
                                1
                            } else {
                                0
                            },
                            r.ssid.as_ptr() as *const c_char,
                            r.bssid[0] as c_uint,
                            r.bssid[1] as c_uint,
                            r.bssid[2] as c_uint,
                            r.bssid[3] as c_uint,
                            r.bssid[4] as c_uint,
                            r.bssid[5] as c_uint,
                        );
                    }
                }
            } else {
                printf(
                    c"scan failed: %s\n".as_ptr(),
                    bindings::esp_err_to_name(err),
                );
            }
        } else if (strcmp(argv[0], c"chan".as_ptr()) == 0 || strcmp(argv[0], c"csa".as_ptr()) == 0)
            && argc >= 2
        {
            let ch = atoi(argv[1]) as u8;
            let mut sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
            if argc >= 3 {
                if strcmp(argv[2], c"40+".as_ptr()) == 0 {
                    sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE;
                } else if strcmp(argv[2], c"40-".as_ptr()) == 0 {
                    sec = bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW;
                }
            }
            printf(
                c"%s(%u, %d): %s\n".as_ptr(),
                argv[0],
                ch as c_uint,
                sec as c_int,
                bindings::esp_err_to_name(esp_wifi_set_channel(ch, sec)),
            );
        } else if strcmp(argv[0], c"mesh".as_ptr()) == 0 && argc >= 2 {
            let pass = if argc >= 3 && strcmp(argv[2], c"-".as_ptr()) != 0 {
                argv[2] as *const c_char
            } else {
                c"".as_ptr()
            };
            let is_root = argc >= 4 && strcmp(argv[3], c"root".as_ptr()) == 0;
            let _ = openmac_wifi_set_mesh_mode(argv[1], pass, is_root);
            printf(
                c"updated mesh config id=%s root=%d\n".as_ptr(),
                argv[1],
                if is_root { 1 } else { 0 },
            );
        } else if strcmp(argv[0], c"dhcp".as_ptr()) == 0 && argc >= 2 {
            let enable = if strcmp(argv[1], c"on".as_ptr()) == 0 {
                true
            } else if strcmp(argv[1], c"off".as_ptr()) == 0 {
                false
            } else {
                printf(c"usage: dhcp <on|off>\n".as_ptr());
                return;
            };
            printf(
                c"mesh dhcp %s: %s\n".as_ptr(),
                argv[1],
                bindings::esp_err_to_name(openmac_mesh_set_dhcp(enable)),
            );
        } else if strcmp(argv[0], c"ip".as_ptr()) == 0 && argc >= 4 {
            printf(
                c"mesh ip %s/%s gw %s: %s\n".as_ptr(),
                argv[1],
                argv[2],
                argv[3],
                bindings::esp_err_to_name(openmac_mesh_set_static_ip(argv[1], argv[2], argv[3])),
            );
        } else if strcmp(argv[0], c"ping".as_ptr()) == 0 && argc >= 2 {
            let cnt: u32 = if argc >= 3 { atoi(argv[2]) as u32 } else { 5 };
            printf(
                c"ping %s: %s\n".as_ptr(),
                argv[1],
                bindings::esp_err_to_name(openmac_ping_host(argv[1], cnt, 500)),
            );
        } else if strcmp(argv[0], c"iperf".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"stop".as_ptr()) == 0 {
                if !(*S_IPERF_TASK.get()).is_null() {
                    S_IPERF_ABORT.store(true, Ordering::Relaxed);
                    printf(c"iperf stopping\n".as_ptr());
                } else {
                    printf(c"iperf not running\n".as_ptr());
                }
                return;
            }
            if !(*S_IPERF_TASK.get()).is_null() {
                printf(c"iperf already running (use 'iperf stop')\n".as_ptr());
                return;
            }
            let cfg =
                calloc(1, mem::size_of::<openmac_iperf_cfg_t>()) as *mut openmac_iperf_cfg_t;
            if cfg.is_null() {
                printf(c"iperf: out of memory\n".as_ptr());
                return;
            }
            let mut have_mode = false;
            let mut have_dur = false;
            let mut i = 1usize;
            while i < argc {
                if strcmp(argv[i], c"-s".as_ptr()) == 0 {
                    (*cfg).is_server = true;
                    have_mode = true;
                } else if strcmp(argv[i], c"-c".as_ptr()) == 0 && i + 1 < argc {
                    i += 1;
                    (*cfg).is_server = false;
                    if bindings::ip4addr_aton(
                        argv[i],
                        &mut (*cfg).dst_ip as *mut _ as *mut bindings::ip4_addr_t,
                    ) == 0
                    {
                        printf(c"iperf: invalid ip '%s'\n".as_ptr(), argv[i]);
                        free(cfg as *mut c_void);
                        return;
                    }
                    have_mode = true;
                } else if strcmp(argv[i], c"-u".as_ptr()) == 0 {
                    (*cfg).is_udp = true;
                } else if strcmp(argv[i], c"-t".as_ptr()) == 0 && i + 1 < argc {
                    i += 1;
                    let sec = atoi(argv[i]);
                    if sec <= 0 {
                        printf(c"iperf: invalid duration\n".as_ptr());
                        free(cfg as *mut c_void);
                        return;
                    }
                    (*cfg).duration_s = sec as u32;
                    have_dur = true;
                } else {
                    printf(c"usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n".as_ptr());
                    free(cfg as *mut c_void);
                    return;
                }
                i += 1;
            }
            if !have_mode {
                printf(c"usage: iperf <-s|-c <ip>> [-u] [-t <sec>] | iperf stop\n".as_ptr());
                free(cfg as *mut c_void);
                return;
            }
            if !(*cfg).is_server && !have_dur {
                (*cfg).duration_s = 10;
            }
            S_IPERF_ABORT.store(false, Ordering::Relaxed);
            if bindings::xTaskCreatePinnedToCore(
                Some(openmac_iperf_task),
                c"openmac_iperf".as_ptr(),
                4096,
                cfg as *mut c_void,
                4,
                S_IPERF_TASK.get(),
                bindings::APP_TSK_NO_AFFINITY,
            ) != bindings::APP_PD_PASS
            {
                *S_IPERF_TASK.get() = ptr::null_mut();
                free(cfg as *mut c_void);
                printf(c"iperf: failed to start task\n".as_ptr());
            }
        } else if strcmp(argv[0], c"csi".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"on".as_ptr()) == 0 {
                let ip = if argc >= 3 {
                    argv[2] as *const c_char
                } else {
                    ptr::null()
                };
                let port: u16 = if argc >= 4 {
                    atoi(argv[3]) as u16
                } else {
                    AQCI_DEFAULT_UDP_PORT
                };
                printf(
                    c"csi on: %s\n".as_ptr(),
                    bindings::esp_err_to_name(aquila_stream_start(ip, port)),
                );
            } else if strcmp(argv[1], c"off".as_ptr()) == 0 {
                printf(
                    c"csi off: %s\n".as_ptr(),
                    bindings::esp_err_to_name(aquila_stream_stop()),
                );
            } else if strcmp(argv[1], c"status".as_ptr()) == 0 {
                aquila_stream_print_status();
            } else if strcmp(argv[1], c"dump".as_ptr()) == 0 {
                let n: u32 = if argc >= 3 { atoi(argv[2]) as u32 } else { 5 };
                aquila_stream_request_dump(n);
            } else if strcmp(argv[1], c"gain".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"auto".as_ptr()) == 0 {
                    let _ = aquila_stream_set_gain_lock(false, 0);
                } else if strcmp(argv[2], c"lock".as_ptr()) == 0 && argc >= 4 {
                    let _ = aquila_stream_set_gain_lock(true, atoi(argv[3]));
                } else {
                    printf(c"usage: csi gain lock <idx>|auto\n".as_ptr());
                }
            } else if strcmp(argv[1], c"sweep".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"ht20".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_HT20);
                } else if strcmp(argv[2], c"ht40".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_HT40);
                } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                    let _ = aquila_stream_set_sweep(aquila_sweep_mode_t::AQUILA_SWEEP_OFF);
                } else {
                    printf(c"usage: csi sweep ht20|ht40|off\n".as_ptr());
                }
            } else if strcmp(argv[1], c"loop".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"on".as_ptr()) == 0 {
                    aquila_stream_set_loop_ccw(true);
                } else if strcmp(argv[2], c"off".as_ptr()) == 0 {
                    aquila_stream_set_loop_ccw(false);
                } else {
                    printf(c"usage: csi loop on|off\n".as_ptr());
                }
            } else if strcmp(argv[1], c"probe".as_ptr()) == 0 {
                let ht40 = argc >= 3 && strcmp(argv[2], c"ht40".as_ptr()) == 0;
                let cnt: u32 = if argc >= 4 { atoi(argv[3]) as u32 } else { 4 };
                let _ = aquila_stream_send_probe(ht40, cnt);
            } else if strcmp(argv[1], c"rate".as_ptr()) == 0 && argc >= 3 {
                let peer_ms = atoi(argv[2]) as u32;
                let global_ms = if argc >= 4 {
                    atoi(argv[3]) as u32
                } else {
                    peer_ms / 2
                };
                aquila_stream_set_rate_limit(peer_ms, global_ms);
            } else if strcmp(argv[1], c"filter".as_ptr()) == 0 && argc >= 3 {
                if strcmp(argv[2], c"probe".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_PROBE);
                } else if strcmp(argv[2], c"ht".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_HT);
                } else if strcmp(argv[2], c"all".as_ptr()) == 0 {
                    aquila_stream_set_filter(aquila_filter_mode_t::AQUILA_FILTER_ALL);
                } else {
                    printf(c"usage: csi filter probe|ht|all\n".as_ptr());
                }
            } else if strcmp(argv[1], c"beacon".as_ptr()) == 0 && argc >= 3 {
                aquila_stream_set_beacon_ms(atoi(argv[2]) as u32);
            } else {
                printf(
                    c"usage: csi on [ip] [port] | off | status | dump [n] | gain lock <idx>|auto | sweep ht20|ht40|off | loop on|off | rate <peer_ms> [global_ms] | filter probe|ht|all | beacon <ms>\n"
                        .as_ptr(),
                );
            }
        } else if strcmp(argv[0], c"ota".as_ptr()) == 0 && argc >= 2 {
            if strcmp(argv[1], c"status".as_ptr()) == 0 {
                openmac_ota_print_status();
            } else if strcmp(argv[1], c"confirm".as_ptr()) == 0 {
                printf(
                    c"ota confirm: %s\n".as_ptr(),
                    bindings::esp_err_to_name(openmac_ota_confirm_valid()),
                );
            } else {
                printf(c"usage: ota status | confirm\n".as_ptr());
            }
        } else if strcmp(argv[0], c"reboot".as_ptr()) == 0 {
            printf(c"rebooting...\n".as_ptr());
            bindings::vTaskDelay(pd_ms_to_ticks(100));
            bindings::esp_restart();
        } else {
            printf(c"unknown command '%s' (type 'help')\n".as_ptr(), argv[0]);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_cli_exec_line(line: *const c_char) {
        if !sdkconfig::CONFIG_OPENMAC_BENCH_CLI {
            return;
        }
        if line.is_null() || *line == 0 {
            return;
        }
        let mut copy = [0 as c_char; 160];
        copy_cstr_trunc(copy.as_mut_ptr() as *mut u8, copy.len(), line);
        cli_handle_line(copy.as_mut_ptr());
    }

    unsafe extern "C" fn openmac_cli_task(_arg: *mut c_void) {
        let mut buf = [0 as c_char; 160];
        let mut pos = 0usize;

        loop {
            let ch = getchar();
            if ch < 0 {
                bindings::vTaskDelay(pd_ms_to_ticks(50));
                continue;
            }
            let b = ch as u8;
            if b == b'\r' || b == b'\n' {
                buf[pos] = 0;
                if pos > 0 {
                    cli_handle_line(buf.as_mut_ptr());
                    pos = 0;
                }
            } else if b == 0x08 || b == 0x7f {
                if pos > 0 {
                    pos -= 1;
                }
            } else if pos + 1 < buf.len() {
                buf[pos] = b as c_char;
                pos += 1;
            }
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn app_main() {
        let mut ret = bindings::nvs_flash_init();
        if ret == bindings::APP_ESP_ERR_NVS_NO_FREE_PAGES
            || ret == bindings::APP_ESP_ERR_NVS_NEW_VERSION_FOUND
        {
            bindings::esp_log_write(
                bindings::esp_log_level_t_ESP_LOG_WARN,
                TAG,
                c"W (%lu) %s: erasing NVS flash partition (err=0x%x)\n".as_ptr(),
                bindings::esp_log_timestamp() as c_ulong,
                TAG,
                ret as c_uint,
            );
            esp_error_check(bindings::nvs_flash_erase(), c"nvs_flash_erase()".as_ptr());
            ret = bindings::nvs_flash_init();
        }
        esp_error_check(ret, c"nvs_flash_init()".as_ptr());

        bindings::esp_log_write(
            bindings::esp_log_level_t_ESP_LOG_INFO,
            TAG,
            c"I (%lu) %s: esp32-open-mac starting (PHY version: %s)\n".as_ptr(),
            bindings::esp_log_timestamp() as c_ulong,
            TAG,
            get_phy_version_str(),
        );

        esp_error_check(bindings::esp_netif_init(), c"esp_netif_init()".as_ptr());
        esp_error_check(
            bindings::esp_event_loop_create_default(),
            c"esp_event_loop_create_default()".as_ptr(),
        );

        openmac_init_mac_addresses();
        esp_error_check(openmac_netif_start(), c"openmac_netif_start()".as_ptr());

        let mut wifi_cfg: bindings::wifi_init_config_t = mem::zeroed();
        wifi_cfg.magic = openmac_wifi::bindings::OPENMAC_WIFI_INIT_CONFIG_MAGIC;
        esp_error_check(esp_wifi_init(&wifi_cfg), c"esp_wifi_init(&wifi_cfg)".as_ptr());

        if !sdkconfig::CONFIG_OPENMAC_MODE_MESH {
            esp_error_check(esp_wifi_start(), c"esp_wifi_start()".as_ptr());
            if (sdkconfig::CONFIG_OPENMAC_MODE_STA || sdkconfig::CONFIG_OPENMAC_MODE_APSTA)
                && sdkconfig::CONFIG_OPENMAC_STA_AUTO_CONNECT
                && !sdkconfig::CONFIG_OPENMAC_STA_SSID.is_empty()
            {
                esp_error_check(esp_wifi_connect(), c"esp_wifi_connect()".as_ptr());
            }
        }

        #[cfg(openmac_coex_ble_self_test)]
        {
            openmac_coex_ble_test_start();
        }

        if sdkconfig::CONFIG_OPENMAC_OTA_ENABLE {
            esp_error_check(
                openmac_ota_server_start(),
                c"openmac_ota_server_start()".as_ptr(),
            );
        }

        if sdkconfig::CONFIG_OPENMAC_BENCH_CLI {
            let cli_ok = bindings::xTaskCreatePinnedToCore(
                Some(openmac_cli_task),
                c"openmac_cli".as_ptr(),
                4096,
                ptr::null_mut(),
                4,
                ptr::null_mut(),
                bindings::APP_TSK_NO_AFFINITY,
            );
            assert_eq!(cli_ok, bindings::APP_PD_PASS);
        }
    }
}

#[cfg(openmac_has_app_bindings)]
pub use device::*;
