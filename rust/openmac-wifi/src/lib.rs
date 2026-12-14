#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types, non_snake_case, non_upper_case_globals)]

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_csi;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate openmac_hal;
#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate rust_crate;

pub mod bindings {
    #![allow(
        warnings,
        non_camel_case_types,
        non_snake_case,
        non_upper_case_globals,
        dead_code,
        clippy::all
    )]
    include!(concat!(env!("OUT_DIR"), "/wifi_bindings.rs"));
}

pub mod platform {
    use crate::bindings;
    use core::ffi::{c_char, c_void};

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct rs_wifi_scan_record_t {
        pub bssid: [u8; 6],
        pub ssid: [u8; 33],
        pub channel: u8,
        pub second_chan: u8,
        pub rssi: i8,
        pub authmode: u32,
        pub ht_capable: u8,
        pub ht40_capable: u8,
    }

    impl rs_wifi_scan_record_t {
        pub const fn zeroed() -> Self {
            Self {
                bssid: [0; 6],
                ssid: [0; 33],
                channel: 0,
                second_chan: 0,
                rssi: 0,
                authmode: 0,
                ht_capable: 0,
                ht40_capable: 0,
            }
        }
    }

    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    mod imp {
        use super::*;
        use core::ptr;
        use core::sync::atomic::{AtomicPtr, Ordering};
        use openmac_idf_sys::raw as idf;
        use openmac_idf_sys::rtos;

        static SCAN_DONE_SEM: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

        extern "C" {
            static mut iface_1_mac_addr: [u8; 6];
            static mut iface_2_mac_addr: [u8; 6];

            fn calloc(nmemb: usize, size: usize) -> *mut c_void;
            fn free(ptr: *mut c_void);

            fn openmac_ensure_hw_started();

            fn openmac_csi_set_config(config: *const bindings::wifi_csi_config_t) -> bindings::esp_err_t;
            fn openmac_csi_register_cb(cb: bindings::wifi_csi_cb_t, ctx: *mut c_void) -> bindings::esp_err_t;
            fn openmac_csi_set_enable(enable: bool) -> bindings::esp_err_t;

            fn c_push_mac_command(cmd: *const bindings::rs_mac_cmd_t) -> bool;
            fn c_recycle_mac_rx_frame(buffer: *mut u8);
            fn c_transmit_data_frame(
                interface: bindings::rs_mac_interface_type_t,
                frame: *mut u8,
                len: usize,
            );
            fn rs_get_smart_frame(size_hint: usize) -> *mut bindings::rs_smart_frame_t;
            fn rs_tx_smart_frame(frame: *mut bindings::rs_smart_frame_t);

            fn rs_mac_get_scan_ap_num() -> u16;
            fn rs_mac_get_scan_records(out_records: *mut rs_wifi_scan_record_t, max_count: u16) -> u16;
            fn rs_mac_sta_get_ap_info(out_record: *mut rs_wifi_scan_record_t) -> bool;
            fn rs_mac_sta_get_rssi(out_rssi: *mut i8) -> bool;
            fn rs_mac_get_channel(out_primary: *mut u8, out_bw: *mut bindings::rs_chan_bw_t) -> bool;
            fn rs_mac_ap_get_sta_count() -> u8;
            fn rs_mac_ap_get_sta_mac(idx: u8, out_mac: *mut u8, out_rssi: *mut i8) -> bool;
        }

        #[inline(always)]
        pub fn pd_ms_to_ticks(ms: u32) -> u32 {
            let hz = idf::configTICK_RATE_HZ as u64;
            (((ms as u64) * hz) / 1000) as u32
        }

        pub unsafe fn iface_1_mac_ptr() -> *mut [u8; 6] {
            core::ptr::addr_of_mut!(iface_1_mac_addr)
        }

        pub unsafe fn iface_2_mac_ptr() -> *mut [u8; 6] {
            core::ptr::addr_of_mut!(iface_2_mac_addr)
        }

        pub unsafe fn ensure_hw_started() {
            openmac_ensure_hw_started();
        }

        pub unsafe fn esp_read_mac(mac: *mut u8, mac_type: bindings::esp_mac_type_t) -> bindings::esp_err_t {
            bindings::esp_read_mac(mac, mac_type)
        }

        pub unsafe fn esp_event_post(
            base: bindings::esp_event_base_t,
            event_id: i32,
            data: *const c_void,
            len: usize,
            ticks_to_wait: u32,
        ) -> bindings::esp_err_t {
            bindings::esp_event_post(base, event_id, data, len, ticks_to_wait)
        }

        pub unsafe fn esp_log_level_set(tag: *const c_char, level: bindings::esp_log_level_t) {
            bindings::esp_log_level_set(tag, level);
        }

        pub unsafe fn esp_timer_get_time() -> i64 {
            rtos::time_us()
        }

        pub unsafe fn scan_sem_ensure() {
            if SCAN_DONE_SEM.load(Ordering::Acquire).is_null() {
                let sem = idf::xQueueGenericCreate(1, 0, rtos::QUEUE_TYPE_BINARY_SEMAPHORE) as *mut c_void;
                if !sem.is_null() {
                    let _ = SCAN_DONE_SEM.compare_exchange(
                        ptr::null_mut(),
                        sem,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
        }

        pub unsafe fn scan_sem_take(timeout_ms: u32) -> bool {
            let sem = SCAN_DONE_SEM.load(Ordering::Acquire) as idf::SemaphoreHandle_t;
            if sem.is_null() {
                return false;
            }
            let ticks = if timeout_ms == 0 { 0 } else { pd_ms_to_ticks(timeout_ms) };
            idf::xQueueSemaphoreTake(sem, ticks) == rtos::PD_TRUE
        }

        pub unsafe fn scan_sem_give() {
            let sem = SCAN_DONE_SEM.load(Ordering::Acquire) as idf::QueueHandle_t;
            if !sem.is_null() {
                let _ = idf::xQueueGenericSend(sem, ptr::null(), 0, rtos::QUEUE_SEND_TO_BACK);
            }
        }

        pub unsafe fn push_mac_command(cmd: *const bindings::rs_mac_cmd_t) -> bool {
            c_push_mac_command(cmd)
        }

        pub unsafe fn recycle_mac_rx_frame(buffer: *mut u8) {
            c_recycle_mac_rx_frame(buffer);
        }

        pub unsafe fn transmit_data_frame(
            interface: bindings::rs_mac_interface_type_t,
            frame: *mut u8,
            len: usize,
        ) {
            c_transmit_data_frame(interface, frame, len);
        }

        pub unsafe fn get_smart_frame(size_hint: usize) -> *mut bindings::rs_smart_frame_t {
            rs_get_smart_frame(size_hint)
        }

        pub unsafe fn tx_smart_frame(frame: *mut bindings::rs_smart_frame_t) {
            rs_tx_smart_frame(frame);
        }

        pub unsafe fn mac_get_scan_ap_num() -> u16 {
            rs_mac_get_scan_ap_num()
        }

        pub unsafe fn mac_get_scan_records(out_records: *mut rs_wifi_scan_record_t, max_count: u16) -> u16 {
            rs_mac_get_scan_records(out_records, max_count)
        }

        pub unsafe fn mac_sta_get_ap_info(out_record: *mut rs_wifi_scan_record_t) -> bool {
            rs_mac_sta_get_ap_info(out_record)
        }

        pub unsafe fn mac_sta_get_rssi(out_rssi: *mut i8) -> bool {
            rs_mac_sta_get_rssi(out_rssi)
        }

        pub unsafe fn mac_get_channel(
            out_primary: *mut u8,
            out_bw: *mut bindings::rs_chan_bw_t,
        ) -> bool {
            rs_mac_get_channel(out_primary, out_bw)
        }

        pub unsafe fn mac_ap_get_sta_count() -> u8 {
            rs_mac_ap_get_sta_count()
        }

        pub unsafe fn mac_ap_get_sta_mac(idx: u8, out_mac: *mut u8, out_rssi: *mut i8) -> bool {
            rs_mac_ap_get_sta_mac(idx, out_mac, out_rssi)
        }

        pub unsafe fn csi_set_config(config: *const bindings::wifi_csi_config_t) -> bindings::esp_err_t {
            openmac_csi_set_config(config)
        }

        pub unsafe fn csi_register_cb(
            cb: bindings::wifi_csi_cb_t,
            ctx: *mut c_void,
        ) -> bindings::esp_err_t {
            openmac_csi_register_cb(cb, ctx)
        }

        pub unsafe fn csi_set_enable(enable: bool) -> bindings::esp_err_t {
            openmac_csi_set_enable(enable)
        }

        pub unsafe fn calloc_zeroed(size: usize) -> *mut c_void {
            calloc(1, size)
        }

        pub unsafe fn free_ptr(ptr: *mut c_void) {
            free(ptr);
        }
    }

    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    pub mod host {
        use super::*;
        use core::cell::UnsafeCell;
        use core::ptr;
        use std::sync::Mutex;

        pub struct MockState {
            pub hw_started_calls: u32,
            pub cmds: [bindings::rs_mac_cmd_t; 32],
            pub cmd_count: usize,
            pub push_cmd_ok: bool,
            pub auto_complete_scan: bool,
            pub last_event_id: i32,
            pub event_posts: u32,
            pub last_log_tag: [u8; 32],
            pub last_log_level: bindings::esp_log_level_t,
            pub scan_recs: [rs_wifi_scan_record_t; 4],
            pub scan_count: u16,
            pub sta_connected: bool,
            pub sta_ap: rs_wifi_scan_record_t,
            pub sta_rssi: i8,
            pub cur_channel: u8,
            pub cur_bw: bindings::rs_chan_bw_t,
            pub ap_sta_count: u8,
            pub ap_sta_macs: [[u8; 6]; 2],
            pub ap_sta_rssis: [i8; 2],
            pub recycled_rx: u32,
            pub tx_data_calls: u32,
            pub sem_count: u32,
            pub timer_us: i64,
        }

        impl MockState {
            pub fn new() -> Self {
                Self {
                    hw_started_calls: 0,
                    cmds: [unsafe { core::mem::zeroed() }; 32],
                    cmd_count: 0,
                    push_cmd_ok: true,
                    auto_complete_scan: false,
                    last_event_id: 0,
                    event_posts: 0,
                    last_log_tag: [0; 32],
                    last_log_level: bindings::esp_log_level_t_ESP_LOG_NONE,
                    scan_recs: [rs_wifi_scan_record_t::zeroed(); 4],
                    scan_count: 0,
                    sta_connected: false,
                    sta_ap: rs_wifi_scan_record_t::zeroed(),
                    sta_rssi: -127,
                    cur_channel: 1,
                    cur_bw: bindings::rs_chan_bw_t_RS_BW_20,
                    ap_sta_count: 0,
                    ap_sta_macs: [[0; 6]; 2],
                    ap_sta_rssis: [0; 2],
                    recycled_rx: 0,
                    tx_data_calls: 0,
                    sem_count: 0,
                    timer_us: 424242,
                }
            }
        }

        struct SyncCell<T>(UnsafeCell<T>);
        unsafe impl<T> Sync for SyncCell<T> {}

        static HOST_IFACE_1_MAC: SyncCell<[u8; 6]> = SyncCell(UnsafeCell::new([0; 6]));
        static HOST_IFACE_2_MAC: SyncCell<[u8; 6]> = SyncCell(UnsafeCell::new([0; 6]));
        static SMART_BUF: SyncCell<[u8; 1600]> = SyncCell(UnsafeCell::new([0; 1600]));
        static SMART_FRAME: SyncCell<bindings::rs_smart_frame_t> = SyncCell(UnsafeCell::new(
            bindings::rs_smart_frame_t {
                payload: ptr::null_mut(),
                payload_length: 0,
                payload_size: 1600,
                rate: 0,
                flags: 0,
                crypto_key_slot: 0,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: ptr::null_mut(),
            },
        ));

        static MOCK: Mutex<Option<MockState>> = Mutex::new(None);

        pub fn with_mock<R>(f: impl FnOnce(&mut MockState) -> R) -> R {
            let mut guard = MOCK.lock().unwrap();
            let state = guard.get_or_insert_with(MockState::new);
            f(state)
        }

        pub fn reset_mocks() {
            let mut guard = MOCK.lock().unwrap();
            *guard = Some(MockState::new());
            unsafe {
                *HOST_IFACE_1_MAC.0.get() = [0; 6];
                *HOST_IFACE_2_MAC.0.get() = [0; 6];
            }
        }

        pub fn pd_ms_to_ticks(ms: u32) -> u32 {
            ms
        }

        pub unsafe fn iface_1_mac_ptr() -> *mut [u8; 6] {
            HOST_IFACE_1_MAC.0.get()
        }

        pub unsafe fn iface_2_mac_ptr() -> *mut [u8; 6] {
            HOST_IFACE_2_MAC.0.get()
        }

        pub unsafe fn ensure_hw_started() {
            with_mock(|m| m.hw_started_calls += 1);
        }

        pub unsafe fn esp_read_mac(mac: *mut u8, mac_type: bindings::esp_mac_type_t) -> bindings::esp_err_t {
            const STA_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
            const AP_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
            if mac.is_null() {
                return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
            }
            let src = if mac_type == bindings::esp_mac_type_t_ESP_MAC_WIFI_SOFTAP {
                &AP_MAC
            } else {
                &STA_MAC
            };
            ptr::copy_nonoverlapping(src.as_ptr(), mac, 6);
            bindings::OPENMAC_ESP_OK
        }

        pub unsafe fn esp_event_post(
            _base: bindings::esp_event_base_t,
            event_id: i32,
            _data: *const c_void,
            _len: usize,
            _ticks_to_wait: u32,
        ) -> bindings::esp_err_t {
            with_mock(|m| {
                m.last_event_id = event_id;
                m.event_posts += 1;
            });
            bindings::OPENMAC_ESP_OK
        }

        pub unsafe fn esp_log_level_set(tag: *const c_char, level: bindings::esp_log_level_t) {
            with_mock(|m| {
                if !tag.is_null() {
                    m.last_log_tag = [0; 32];
                    let mut i = 0;
                    while i < 31 {
                        let b = *tag.add(i) as u8;
                        if b == 0 {
                            break;
                        }
                        m.last_log_tag[i] = b;
                        i += 1;
                    }
                }
                m.last_log_level = level;
            });
        }

        pub unsafe fn esp_timer_get_time() -> i64 {
            with_mock(|m| m.timer_us)
        }

        pub unsafe fn scan_sem_ensure() {}

        pub unsafe fn scan_sem_take(_timeout_ms: u32) -> bool {
            with_mock(|m| {
                if m.sem_count > 0 {
                    m.sem_count -= 1;
                    true
                } else {
                    false
                }
            })
        }

        pub unsafe fn scan_sem_give() {
            with_mock(|m| {
                m.sem_count = 1;
            });
        }

        pub unsafe fn push_mac_command(cmd: *const bindings::rs_mac_cmd_t) -> bool {
            if cmd.is_null() {
                return false;
            }
            let c = *cmd;
            let (ok, should_complete_scan) = with_mock(|m| {
                if !m.push_cmd_ok {
                    return (false, false);
                }
                if m.cmd_count < m.cmds.len() {
                    m.cmds[m.cmd_count] = c;
                    m.cmd_count += 1;
                }
                if c.cmd == bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SET_CHANNEL {
                    m.cur_channel = c.channel;
                    m.cur_bw = c.bw;
                }
                let complete = c.cmd == bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SCAN_START
                    && m.auto_complete_scan;
                (true, complete)
            });
            if should_complete_scan {
                crate::wifi_api::openmac_wifi_post_event(
                    bindings::wifi_event_t_WIFI_EVENT_SCAN_DONE as i32,
                    ptr::null(),
                    0,
                );
            }
            ok
        }

        pub unsafe fn recycle_mac_rx_frame(_buffer: *mut u8) {
            with_mock(|m| m.recycled_rx += 1);
        }

        pub unsafe fn transmit_data_frame(
            _interface: bindings::rs_mac_interface_type_t,
            _frame: *mut u8,
            _len: usize,
        ) {
            with_mock(|m| m.tx_data_calls += 1);
        }

        pub unsafe fn get_smart_frame(_size_hint: usize) -> *mut bindings::rs_smart_frame_t {
            let sf = &mut *SMART_FRAME.0.get();
            sf.payload = (*SMART_BUF.0.get()).as_mut_ptr();
            sf.payload_length = 0;
            sf.payload_size = 1600;
            sf as *mut _
        }

        pub unsafe fn tx_smart_frame(_frame: *mut bindings::rs_smart_frame_t) {}

        pub unsafe fn mac_get_scan_ap_num() -> u16 {
            with_mock(|m| m.scan_count)
        }

        pub unsafe fn mac_get_scan_records(
            out_records: *mut rs_wifi_scan_record_t,
            max_count: u16,
        ) -> u16 {
            with_mock(|m| {
                let n = m.scan_count.min(max_count).min(m.scan_recs.len() as u16);
                for i in 0..n as usize {
                    *out_records.add(i) = m.scan_recs[i];
                }
                n
            })
        }

        pub unsafe fn mac_sta_get_ap_info(out_record: *mut rs_wifi_scan_record_t) -> bool {
            if out_record.is_null() {
                return false;
            }
            with_mock(|m| {
                if !m.sta_connected {
                    return false;
                }
                *out_record = m.sta_ap;
                true
            })
        }

        pub unsafe fn mac_sta_get_rssi(out_rssi: *mut i8) -> bool {
            if out_rssi.is_null() {
                return false;
            }
            with_mock(|m| {
                if !m.sta_connected {
                    return false;
                }
                *out_rssi = m.sta_rssi;
                true
            })
        }

        pub unsafe fn mac_get_channel(
            out_primary: *mut u8,
            out_bw: *mut bindings::rs_chan_bw_t,
        ) -> bool {
            with_mock(|m| {
                if !out_primary.is_null() {
                    *out_primary = m.cur_channel;
                }
                if !out_bw.is_null() {
                    *out_bw = m.cur_bw;
                }
                true
            })
        }

        pub unsafe fn mac_ap_get_sta_count() -> u8 {
            with_mock(|m| m.ap_sta_count)
        }

        pub unsafe fn mac_ap_get_sta_mac(idx: u8, out_mac: *mut u8, out_rssi: *mut i8) -> bool {
            if out_mac.is_null() {
                return false;
            }
            with_mock(|m| {
                if idx >= m.ap_sta_count || (idx as usize) >= m.ap_sta_macs.len() {
                    return false;
                }
                ptr::copy_nonoverlapping(m.ap_sta_macs[idx as usize].as_ptr(), out_mac, 6);
                if !out_rssi.is_null() {
                    *out_rssi = m.ap_sta_rssis[idx as usize];
                }
                true
            })
        }

        pub unsafe fn csi_set_config(_config: *const bindings::wifi_csi_config_t) -> bindings::esp_err_t {
            bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED
        }

        pub unsafe fn csi_register_cb(
            _cb: bindings::wifi_csi_cb_t,
            _ctx: *mut c_void,
        ) -> bindings::esp_err_t {
            bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED
        }

        pub unsafe fn csi_set_enable(_enable: bool) -> bindings::esp_err_t {
            bindings::OPENMAC_ESP_ERR_NOT_SUPPORTED
        }

        extern "C" {
            fn calloc(nmemb: usize, size: usize) -> *mut c_void;
            fn free(ptr: *mut c_void);
        }

        pub unsafe fn calloc_zeroed(size: usize) -> *mut c_void {
            calloc(1, size)
        }

        pub unsafe fn free_ptr(ptr: *mut c_void) {
            free(ptr);
        }
    }

    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    pub use imp::*;
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    pub use host::*;
}

pub mod wifi_api;
pub mod wifi_default;
pub mod wifi_init;
pub mod wifi_netif;

pub use wifi_api::*;
pub use wifi_default::*;
pub use wifi_init::*;
pub use wifi_netif::*;
