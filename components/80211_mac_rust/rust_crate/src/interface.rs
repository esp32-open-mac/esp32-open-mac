//! Pure-Rust replacement for `80211_mac_interface.c` (plus host stubs for `cargo test`).

use core::ffi::{c_char, c_void};
use core::ptr;

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub mod device {
    use super::*;
    use crate::ffi::sys::*;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use openmac_idf_sys::raw as idf;
    use openmac_idf_sys::rtos::{self, Spinlock};
    use openmac_idf_sys::sdkconfig;

    const IEEE80211_MAX_FRAME_LEN: usize = 2352;
    const IEEE80211_MAX_PAYLOAD_LEN: usize = 2304;
    const NUM_TX_SMART_FRAME_BUFFERS: usize = 8;
    const NUM_TX_STATUS_BUFFERS: usize = 16;
    const NUM_RX_BUFFERS: usize = 8;
    const MAC_EVENT_QUEUE_DEPTH: u32 = 64;
    const MAC_CMD_QUEUE_DEPTH: u32 = 16;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RustMacEventQueueItem {
        ptr: *mut c_void,
        event_type: rs_event_type_t,
        len: usize,
    }

    #[derive(Clone, Copy)]
    struct SmartFrameTracker {
        frame: *mut rs_smart_frame_t,
        in_use: bool,
    }

    #[derive(Clone, Copy)]
    struct TxStatusTracker {
        status: rs_tx_status_t,
        in_use: bool,
    }

    #[derive(Clone, Copy)]
    struct MacRxFrame {
        buffer: *mut u8,
        in_use: bool,
        buffersize: usize,
    }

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

    static RUST_MAC_EVENT_QUEUE: SyncCell<idf::QueueHandle_t> = SyncCell::new(ptr::null_mut());
    static MAC_CMD_QUEUE: SyncCell<idf::QueueHandle_t> = SyncCell::new(ptr::null_mut());
    static SMART_FRAME_LIST: SyncCell<[SmartFrameTracker; NUM_TX_SMART_FRAME_BUFFERS]> =
        SyncCell::new(
            [SmartFrameTracker {
                frame: ptr::null_mut(),
                in_use: false,
            }; NUM_TX_SMART_FRAME_BUFFERS],
        );
    static TX_STATUS_POOL: SyncCell<[TxStatusTracker; NUM_TX_STATUS_BUFFERS]> = SyncCell::new(
        [TxStatusTracker {
            status: rs_tx_status_t {
                peer_mac: [0; 6],
                rate: 0,
                flags: 0,
                retry_count: 0,
                acked: false,
                tx_ctx: ptr::null_mut(),
            },
            in_use: false,
        }; NUM_TX_STATUS_BUFFERS],
    );
    static MAC_RX_FRAME_LIST: SyncCell<[MacRxFrame; NUM_RX_BUFFERS]> = SyncCell::new(
        [MacRxFrame {
            buffer: ptr::null_mut(),
            in_use: false,
            buffersize: 0,
        }; NUM_RX_BUFFERS],
    );

    static SMART_FRAME_MUX: Spinlock = Spinlock::new();
    static TX_STATUS_MUX: Spinlock = Spinlock::new();
    static RX_FRAME_MUX: Spinlock = Spinlock::new();
    static RX_QUEUE_DROP_COUNT: AtomicU32 = AtomicU32::new(0);
    static NETIF_TX_OOM_DROPS: AtomicU32 = AtomicU32::new(0);
    static OPERATING_MODE: AtomicU32 = AtomicU32::new(rs_operating_mode_t::RS_MODE_MESH as u32);
    static INIT_DONE: AtomicBool = AtomicBool::new(false);

    extern "C" {
        static iface_1_mac_addr: [u8; 6];
        static iface_2_mac_addr: [u8; 6];

        fn malloc(size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
        fn abort() -> !;

        fn openmac_netif_receive(interface: rs_mac_interface_type_t, buffer: *mut c_void, len: usize);
        fn openmac_netif_up(interface: rs_mac_interface_type_t);
        fn openmac_netif_down(interface: rs_mac_interface_type_t);

        fn transmit_80211_frame(frame: *mut rs_smart_frame_t) -> bool;
        fn openmac_hw_transmit_ampdu_batch(batch: *const rs_tx_ampdu_batch_t) -> bool;
        fn openmac_hw_dma_get_hw_crypto_status(item: *const dma_list_item) -> rs_rx_hw_crypto_status_t;
        fn request_channel_change(channel: u8);
        fn openmac_hw_change_channel_ex(primary_channel: u8, bw: rs_chan_bw_t);
        fn filters_set_scanning_mode(interface: u8, own_mac: *const u8);
        fn filters_set_client_mode(interface: u8, own_mac: *const u8, bssid: *const u8);
        fn filters_set_ap_mode(interface: u8, bssid: *const u8);
        fn filters_set_mesh_mode(interface: u8, own_mac: *const u8);
        fn openmac_hw_crypto_set_key(
            slot: u8,
            mac: *const u8,
            cipher: rs_key_cipher_t,
            key: *const u8,
            is_pairwise: bool,
        ) -> bool;
        fn openmac_hw_crypto_clear_key(slot: u8);
        fn openmac_hw_ba_rx_setup(peer_mac: *const u8, tid: u8, ssn: u16, win_size: u8) -> bool;
        fn openmac_hw_ba_rx_teardown(peer_mac: *const u8, tid: u8);
        fn openmac_hw_set_operating_mode(mode: rs_operating_mode_t);
        fn request_tx_pwctrl_background();
        fn request_coex_tbtt();

        fn openmac_wifi_get_runtime_cfg(out_cfg: *mut rs_openmac_cfg_t) -> bool;
        fn openmac_wifi_post_event(event_id: i32, data: *const c_void, len: usize);

        fn rust_mac_task();
    }

    #[inline(always)]
    fn pd_ms_to_ticks(ms: u32) -> idf::TickType_t {
        let hz = idf::configTICK_RATE_HZ as u64;
        (((ms as u64) * hz) / 1000) as idf::TickType_t
    }

    unsafe fn assert_internal_dma_ptr(ptr: *const c_void) {
        assert!(!ptr.is_null());
        let addr = ptr as u32;
        assert!((addr & 0x3) == 0);
        #[cfg(openmac_target_esp32s3)]
        assert!((addr & 0xfff0_0000) == 0x3fc0_0000);
        #[cfg(openmac_target_esp32)]
        assert!((addr & 0xfff0_0000) == 0x3ff0_0000);
    }

    unsafe fn reset_smart_frame_metadata(frame: *mut rs_smart_frame_t) {
        (*frame).payload_length = 0;
        (*frame).rate = 0;
        (*frame).flags = RS_TX_FLAG_NONE as u8;
        (*frame).crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE as u8;
        (*frame).tid = 0;
        (*frame).tx_retries_limit = 7;
        (*frame).tx_ctx = ptr::null_mut();
    }

    #[no_mangle]
    pub unsafe extern "C" fn interface_init() {
        if INIT_DONE.load(Ordering::Acquire) {
            return;
        }

        let ev_q = idf::xQueueGenericCreate(
            MAC_EVENT_QUEUE_DEPTH,
            core::mem::size_of::<RustMacEventQueueItem>() as u32,
            rtos::QUEUE_TYPE_BASE,
        );
        assert!(!ev_q.is_null());
        *RUST_MAC_EVENT_QUEUE.get() = ev_q;

        let cmd_q = idf::xQueueGenericCreate(
            MAC_CMD_QUEUE_DEPTH,
            core::mem::size_of::<rs_mac_cmd_t>() as u32,
            rtos::QUEUE_TYPE_BASE,
        );
        assert!(!cmd_q.is_null());
        *MAC_CMD_QUEUE.get() = cmd_q;

        let dma_caps = idf::MALLOC_CAP_DMA | idf::MALLOC_CAP_INTERNAL;
        let smart_list = &mut *SMART_FRAME_LIST.get();
        for slot in smart_list.iter_mut() {
            let payload = idf::heap_caps_malloc(IEEE80211_MAX_FRAME_LEN, dma_caps) as *mut u8;
            assert_internal_dma_ptr(payload as *const c_void);
            let smart_frame = idf::heap_caps_malloc(
                core::mem::size_of::<rs_smart_frame_t>(),
                dma_caps,
            ) as *mut rs_smart_frame_t;
            assert!(!smart_frame.is_null());
            (*smart_frame).payload = payload;
            (*smart_frame).payload_size = IEEE80211_MAX_FRAME_LEN;
            reset_smart_frame_metadata(smart_frame);
            slot.frame = smart_frame;
            slot.in_use = false;
        }

        let status_pool = &mut *TX_STATUS_POOL.get();
        for s in status_pool.iter_mut() {
            s.in_use = false;
        }

        let rx_list = &mut *MAC_RX_FRAME_LIST.get();
        for slot in rx_list.iter_mut() {
            let buffer = idf::heap_caps_malloc(IEEE80211_MAX_PAYLOAD_LEN, dma_caps) as *mut u8;
            assert_internal_dma_ptr(buffer as *const c_void);
            slot.buffer = buffer;
            slot.buffersize = IEEE80211_MAX_PAYLOAD_LEN;
            slot.in_use = false;
        }

        INIT_DONE.store(true, Ordering::Release);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_next_mac_event_raw(
        ms_to_wait: u32,
        event_type: *mut rs_event_type_t,
        out_ptr: *mut *mut c_void,
        len: *mut usize,
    ) -> bool {
        let q = *RUST_MAC_EVENT_QUEUE.get();
        if q.is_null() || event_type.is_null() || out_ptr.is_null() || len.is_null() {
            return false;
        }
        let mut item = RustMacEventQueueItem {
            ptr: ptr::null_mut(),
            event_type: rs_event_type_t::EVENT_TYPE_PHY_RX_DATA,
            len: 0,
        };
        if idf::xQueueReceive(q, &mut item as *mut _ as *mut c_void, pd_ms_to_ticks(ms_to_wait)) != 0 {
            *event_type = item.event_type;
            *out_ptr = item.ptr;
            *len = item.len;
            return true;
        }
        false
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_mac_event_queue_depth() -> u32 {
        let q = *RUST_MAC_EVENT_QUEUE.get();
        if q.is_null() {
            return 0;
        }
        idf::uxQueueMessagesWaiting(q)
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_time_us() -> i64 {
        idf::esp_timer_get_time()
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_task_yield_or_delay(ms: u32) {
        if ms == 0 {
            idf::vPortYield();
        } else {
            let ticks = pd_ms_to_ticks(ms);
            idf::vTaskDelay(if ticks > 0 { ticks } else { 1 });
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_task_delay_ms(ms: u32) {
        rs_task_yield_or_delay(ms);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_mac_rx_frame(size_required: usize) -> *mut u8 {
        let mut found = ptr::null_mut();
        RX_FRAME_MUX.enter();
        for slot in (*MAC_RX_FRAME_LIST.get()).iter_mut() {
            if !slot.in_use && slot.buffersize >= size_required {
                slot.in_use = true;
                found = slot.buffer;
                break;
            }
        }
        RX_FRAME_MUX.exit();
        found
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_rx_mac_frame(
        interface: rs_mac_interface_type_t,
        frame: *mut u8,
        len: usize,
    ) {
        openmac_netif_receive(interface, frame as *mut c_void, len);
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_recycle_mac_rx_frame(buffer: *mut u8) {
        let mut recycled = false;
        RX_FRAME_MUX.enter();
        for slot in (*MAC_RX_FRAME_LIST.get()).iter_mut() {
            if slot.buffer == buffer {
                slot.in_use = false;
                recycled = true;
                break;
            }
        }
        RX_FRAME_MUX.exit();
        if !recycled {
            abort();
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_smart_frame(size_required: usize) -> *mut rs_smart_frame_t {
        let mut found = ptr::null_mut();
        SMART_FRAME_MUX.enter();
        for slot in (*SMART_FRAME_LIST.get()).iter_mut() {
            if !slot.in_use && !slot.frame.is_null() && (*slot.frame).payload_size >= size_required {
                slot.in_use = true;
                reset_smart_frame_metadata(slot.frame);
                found = slot.frame;
                break;
            }
        }
        SMART_FRAME_MUX.exit();
        found
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_recycle_tx_smart_frame(frame: *mut rs_smart_frame_t) {
        if frame.is_null() {
            return;
        }
        let mut recycled = false;
        SMART_FRAME_MUX.enter();
        for slot in (*SMART_FRAME_LIST.get()).iter_mut() {
            if slot.frame == frame {
                slot.in_use = false;
                recycled = true;
                break;
            }
        }
        SMART_FRAME_MUX.exit();
        if !recycled {
            abort();
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_recycle_tx_smart_frame(frame: *mut rs_smart_frame_t) {
        c_recycle_tx_smart_frame(frame);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_transmit_80211_frame(frame: *mut rs_smart_frame_t) -> bool {
        transmit_80211_frame(frame)
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_tx_smart_frame(frame: *mut rs_smart_frame_t) {
        if !transmit_80211_frame(frame) {
            c_recycle_tx_smart_frame(frame);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_transmit_ampdu_batch(batch: *const rs_tx_ampdu_batch_t) -> bool {
        openmac_hw_transmit_ampdu_batch(batch)
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_post_tx_status(status: *const rs_tx_status_t) {
        let q = *RUST_MAC_EVENT_QUEUE.get();
        if status.is_null() || q.is_null() {
            return;
        }
        let mut slot_ptr: *mut rs_tx_status_t = ptr::null_mut();
        TX_STATUS_MUX.enter();
        for slot in (*TX_STATUS_POOL.get()).iter_mut() {
            if !slot.in_use {
                slot.in_use = true;
                slot.status = *status;
                slot_ptr = &mut slot.status;
                break;
            }
        }
        TX_STATUS_MUX.exit();
        if slot_ptr.is_null() {
            return;
        }
        let item = RustMacEventQueueItem {
            ptr: slot_ptr as *mut c_void,
            event_type: rs_event_type_t::EVENT_TYPE_PHY_TX_STATUS,
            len: core::mem::size_of::<rs_tx_status_t>(),
        };
        if idf::xQueueGenericSend(
            q,
            &item as *const _ as *const c_void,
            0,
            rtos::QUEUE_SEND_TO_BACK,
        ) != rtos::PD_TRUE
        {
            rs_recycle_tx_status(slot_ptr);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_recycle_tx_status(status: *mut rs_tx_status_t) {
        if status.is_null() {
            return;
        }
        TX_STATUS_MUX.enter();
        for slot in (*TX_STATUS_POOL.get()).iter_mut() {
            if core::ptr::eq(&slot.status, status) {
                slot.in_use = false;
                break;
            }
        }
        TX_STATUS_MUX.exit();
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_dma_get_hw_crypto_status(
        item: *const dma_list_item,
    ) -> rs_rx_hw_crypto_status_t {
        openmac_hw_dma_get_hw_crypto_status(item)
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_hand_rx_to_mac_stack(item: *mut dma_list_item) {
        if item.is_null() {
            return;
        }
        let q = *RUST_MAC_EVENT_QUEUE.get();
        if q.is_null() {
            rs_recycle_dma_item(item);
            return;
        }
        let ev = RustMacEventQueueItem {
            ptr: item as *mut c_void,
            event_type: rs_event_type_t::EVENT_TYPE_PHY_RX_DATA,
            len: 0,
        };
        if idf::xQueueGenericSend(
            q,
            &ev as *const _ as *const c_void,
            0,
            rtos::QUEUE_SEND_TO_BACK,
        ) != rtos::PD_TRUE
        {
            RX_QUEUE_DROP_COUNT.fetch_add(1, Ordering::Relaxed);
            rs_recycle_dma_item(item);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_mark_iface_up(interface: rs_mac_interface_type_t) {
        openmac_netif_up(interface);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_mark_iface_down(interface: rs_mac_interface_type_t) {
        openmac_netif_down(interface);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_recycle_mac_tx_data(data: *mut u8) {
        free(data as *mut c_void);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_change_channel(channel: u8) {
        request_channel_change(channel);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_change_channel_ex(primary_channel: u8, bw: rs_chan_bw_t) {
        openmac_hw_change_channel_ex(primary_channel, bw);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_filters_set_scanning(interface: u8, own_mac: *const u8) {
        filters_set_scanning_mode(interface, own_mac);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_filters_set_client_with_bssid(
        interface: u8,
        own_addr: *const u8,
        bssid: *const u8,
    ) {
        filters_set_client_mode(interface, own_addr, bssid);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_filters_set_ap_mode(interface: u8, addr: *const u8) {
        filters_set_ap_mode(interface, addr);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_filters_set_mesh_mode(interface: u8, own_addr: *const u8) {
        filters_set_mesh_mode(interface, own_addr);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_hw_crypto_set_key(
        slot: u8,
        mac: *const u8,
        cipher: rs_key_cipher_t,
        key: *const u8,
        is_pairwise: bool,
    ) -> bool {
        openmac_hw_crypto_set_key(slot, mac, cipher, key, is_pairwise)
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_hw_crypto_clear_key(slot: u8) {
        openmac_hw_crypto_clear_key(slot);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_hw_ba_rx_setup(
        peer_mac: *const u8,
        tid: u8,
        ssn: u16,
        win_size: u8,
    ) -> bool {
        openmac_hw_ba_rx_setup(peer_mac, tid, ssn, win_size)
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_hw_ba_rx_teardown(peer_mac: *const u8, tid: u8) {
        openmac_hw_ba_rx_teardown(peer_mac, tid);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_set_operating_mode(mode: rs_operating_mode_t) {
        OPERATING_MODE.store(mode as u32, Ordering::Relaxed);
        openmac_hw_set_operating_mode(mode);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_iface_mac(iface: rs_mac_interface_type_t, out_mac: *mut u8) {
        if out_mac.is_null() {
            return;
        }
        let src = match iface {
            rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE
            | rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
            | rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE => iface_2_mac_addr.as_ptr(),
            _ => iface_1_mac_addr.as_ptr(),
        };
        ptr::copy_nonoverlapping(src, out_mac, 6);
    }

    fn copy_cfg_bytes(dst: &mut [u8], dst_len: &mut u8, src: &str) {
        let bytes = src.as_bytes();
        let n = bytes.len().min(dst.len());
        dst[..n].copy_from_slice(&bytes[..n]);
        *dst_len = n as u8;
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_get_runtime_cfg(out_cfg: *mut rs_openmac_cfg_t) {
        if out_cfg.is_null() {
            return;
        }
        ptr::write_bytes(out_cfg, 0, 1);
        if openmac_wifi_get_runtime_cfg(out_cfg) {
            return;
        }
        let cfg = &mut *out_cfg;
        cfg.mode = if sdkconfig::CONFIG_OPENMAC_MODE_MESH {
            rs_operating_mode_t::RS_MODE_MESH
        } else if sdkconfig::CONFIG_OPENMAC_MODE_AP {
            rs_operating_mode_t::RS_MODE_AP
        } else if sdkconfig::CONFIG_OPENMAC_MODE_APSTA {
            rs_operating_mode_t::RS_MODE_APSTA
        } else {
            rs_operating_mode_t::RS_MODE_STA
        };
        cfg.channel = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;
        cfg.bandwidth = if sdkconfig::CONFIG_OPENMAC_HT40_ENABLE {
            rs_chan_bw_t::RS_BW_40_ABOVE
        } else {
            rs_chan_bw_t::RS_BW_20
        };
        cfg.ht_enabled = sdkconfig::CONFIG_OPENMAC_HT_ENABLE;
        cfg.ampdu_enabled = sdkconfig::CONFIG_OPENMAC_AMPDU_ENABLE;
        cfg.hw_crypto_enabled = sdkconfig::CONFIG_OPENMAC_HW_CRYPTO_ENABLE;
        copy_cfg_bytes(&mut cfg.mesh_id, &mut cfg.mesh_id_len, sdkconfig::CONFIG_OPENMAC_MESH_ID);
        copy_cfg_bytes(
            &mut cfg.mesh_passphrase,
            &mut cfg.mesh_passphrase_len,
            sdkconfig::CONFIG_OPENMAC_MESH_PASSPHRASE,
        );
        cfg.mesh_sae_enable = sdkconfig::CONFIG_OPENMAC_MESH_SAE_ENABLE;
        cfg.mesh_h2e_enable = sdkconfig::CONFIG_OPENMAC_MESH_H2E;
        cfg.mesh_pmf_enable = sdkconfig::CONFIG_OPENMAC_MESH_PMF_ENABLE;
        cfg.mesh_beacon_interval_tu = sdkconfig::CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU as u16;
        cfg.ap_beacon_interval_tu = 100;
        cfg.ap_max_connections = 8;
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_push_mac_command(cmd: *const rs_mac_cmd_t) -> bool {
        let q = *MAC_CMD_QUEUE.get();
        if cmd.is_null() || q.is_null() {
            return false;
        }
        idf::xQueueGenericSend(
            q,
            cmd as *const c_void,
            pd_ms_to_ticks(10),
            rtos::QUEUE_SEND_TO_BACK,
        ) == rtos::PD_TRUE
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_poll_mac_command(out_cmd: *mut rs_mac_cmd_t) -> bool {
        let q = *MAC_CMD_QUEUE.get();
        if out_cmd.is_null() || q.is_null() {
            return false;
        }
        idf::xQueueReceive(q, out_cmd as *mut c_void, 0) == rtos::PD_TRUE
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_post_wifi_event(event_id: i32, data: *const c_void, len: usize) {
        openmac_wifi_post_event(event_id, data, len);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_log(level: u8, tag: *const c_char, msg: *const c_char) {
        let safe_tag = if tag.is_null() { c"rust_mac".as_ptr() } else { tag };
        let safe_msg = if msg.is_null() { c"".as_ptr() } else { msg };
        let (idf_lvl, fmt) = match level {
            0 | 1 => (idf::esp_log_level_t_ESP_LOG_ERROR, c"E (%s) %s\n".as_ptr()),
            2 => (idf::esp_log_level_t_ESP_LOG_WARN, c"W (%s) %s\n".as_ptr()),
            3 => (idf::esp_log_level_t_ESP_LOG_INFO, c"I (%s) %s\n".as_ptr()),
            4 => (idf::esp_log_level_t_ESP_LOG_DEBUG, c"D (%s) %s\n".as_ptr()),
            _ => (idf::esp_log_level_t_ESP_LOG_VERBOSE, c"V (%s) %s\n".as_ptr()),
        };
        idf::esp_log_write(idf_lvl, safe_tag, fmt, safe_tag, safe_msg);
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_request_tx_pwctrl_background() {
        request_tx_pwctrl_background();
    }

    #[no_mangle]
    pub unsafe extern "C" fn rs_notify_coex_tbtt() {
        request_coex_tbtt();
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_transmit_data_frame(
        interface: rs_mac_interface_type_t,
        frame: *mut u8,
        len: usize,
    ) {
        let q = *RUST_MAC_EVENT_QUEUE.get();
        if q.is_null() || frame.is_null() || len == 0 {
            return;
        }
        if idf::uxQueueSpacesAvailable(q) == 0 {
            return;
        }
        let queued_buffer = malloc(1 + len) as *mut u8;
        if queued_buffer.is_null() {
            NETIF_TX_OOM_DROPS.fetch_add(1, Ordering::Relaxed);
            return;
        }
        *queued_buffer = interface as u8;
        ptr::copy_nonoverlapping(frame, queued_buffer.add(1), len);
        let ev = RustMacEventQueueItem {
            ptr: queued_buffer as *mut c_void,
            event_type: rs_event_type_t::EVENT_TYPE_MAC_TX_DATA_FRAME,
            len: len + 1,
        };
        if idf::xQueueGenericSend(
            q,
            &ev as *const _ as *const c_void,
            0,
            rtos::QUEUE_SEND_TO_BACK,
        ) != rtos::PD_TRUE
        {
            rs_recycle_mac_tx_data(queued_buffer);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn c_mac_task() {
        interface_init();
        rust_mac_task();
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use device::*;

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod host_stubs {
    use super::*;
    use crate::ffi::sys::*;

    #[no_mangle]
    pub static mut iface_1_mac_addr: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
    #[no_mangle]
    pub static mut iface_2_mac_addr: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

    #[no_mangle]
    pub extern "C" fn rs_get_time_us() -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0)
    }

    #[no_mangle]
    pub extern "C" fn rs_task_yield_or_delay(_ms: u32) {}
    #[no_mangle]
    pub extern "C" fn rs_task_delay_ms(_ms: u32) {}
    #[no_mangle]
    pub extern "C" fn rs_log(_level: u8, _tag: *const c_char, _msg: *const c_char) {}
    #[no_mangle]
    pub extern "C" fn rs_mac_event_queue_depth() -> u32 { 0 }
    #[no_mangle]
    pub extern "C" fn rs_get_next_mac_event_raw(
        _ms_to_wait: u32,
        _event_type: *mut rs_event_type_t,
        _ptr: *mut *mut c_void,
        _len: *mut usize,
    ) -> bool {
        false
    }
    #[no_mangle]
    pub extern "C" fn rs_get_smart_frame(_size_hint: usize) -> *mut rs_smart_frame_t {
        ptr::null_mut()
    }
    #[no_mangle]
    pub extern "C" fn rs_tx_smart_frame(_frame: *mut rs_smart_frame_t) {}
    #[no_mangle]
    pub extern "C" fn rs_transmit_80211_frame(_frame: *mut rs_smart_frame_t) -> bool { false }
    #[no_mangle]
    pub extern "C" fn rs_transmit_ampdu_batch(_batch: *const rs_tx_ampdu_batch_t) -> bool { false }
    #[no_mangle]
    pub extern "C" fn rs_recycle_tx_smart_frame(_frame: *mut rs_smart_frame_t) {}
    #[no_mangle]
    pub extern "C" fn rs_recycle_tx_status(_status: *mut rs_tx_status_t) {}
    #[no_mangle]
    pub extern "C" fn rs_rx_mac_frame(_iface: rs_mac_interface_type_t, _frame: *mut u8, _len: usize) {}
    #[no_mangle]
    pub extern "C" fn rs_recycle_dma_item(_item: *mut dma_list_item) {}
    #[no_mangle]
    pub extern "C" fn rs_dma_get_hw_crypto_status(_item: *const dma_list_item) -> rs_rx_hw_crypto_status_t {
        rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
    }
    #[no_mangle]
    pub extern "C" fn rs_mark_iface_up(_iface: rs_mac_interface_type_t) {}
    #[no_mangle]
    pub extern "C" fn rs_mark_iface_down(_iface: rs_mac_interface_type_t) {}
    #[no_mangle]
    pub extern "C" fn rs_recycle_mac_tx_data(_frame: *mut u8) {}
    #[no_mangle]
    pub extern "C" fn rs_get_mac_rx_frame(_size_required: usize) -> *mut u8 { ptr::null_mut() }
    #[no_mangle]
    pub extern "C" fn rs_change_channel(_channel: u8) {}
    #[no_mangle]
    pub extern "C" fn rs_change_channel_ex(_primary_channel: u8, _bw: rs_chan_bw_t) {}
    #[no_mangle]
    pub extern "C" fn rs_filters_set_scanning(_iface: u8, _own_addr: *const u8) {}
    #[no_mangle]
    pub extern "C" fn rs_filters_set_client_with_bssid(_iface: u8, _own_addr: *const u8, _bssid: *const u8) {}
    #[no_mangle]
    pub extern "C" fn rs_filters_set_ap_mode(_iface: u8, _bssid: *const u8) {}
    #[no_mangle]
    pub extern "C" fn rs_filters_set_mesh_mode(_iface: u8, _own_addr: *const u8) {}
    #[no_mangle]
    pub extern "C" fn rs_hw_crypto_set_key(
        _slot: u8,
        _mac: *const u8,
        _cipher: rs_key_cipher_t,
        _key: *const u8,
        _is_pairwise: bool,
    ) -> bool {
        false
    }
    #[no_mangle]
    pub extern "C" fn rs_hw_crypto_clear_key(_slot: u8) {}
    #[no_mangle]
    pub extern "C" fn rs_hw_ba_rx_setup(_peer_mac: *const u8, _tid: u8, _ssn: u16, _win_size: u8) -> bool {
        false
    }
    #[no_mangle]
    pub extern "C" fn rs_hw_ba_rx_teardown(_peer_mac: *const u8, _tid: u8) {}
    #[no_mangle]
    pub extern "C" fn rs_set_operating_mode(_mode: rs_operating_mode_t) {}
    #[no_mangle]
    pub unsafe extern "C" fn rs_get_iface_mac(iface: rs_mac_interface_type_t, out_mac: *mut u8) {
        if out_mac.is_null() {
            return;
        }
        let src = match iface {
            rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE
            | rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
            | rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE => core::ptr::addr_of!(iface_2_mac_addr) as *const u8,
            _ => core::ptr::addr_of!(iface_1_mac_addr) as *const u8,
        };
        ptr::copy_nonoverlapping(src, out_mac, 6);
    }
    #[no_mangle]
    pub unsafe extern "C" fn rs_get_runtime_cfg(out_cfg: *mut rs_openmac_cfg_t) {
        if !out_cfg.is_null() {
            ptr::write_bytes(out_cfg, 0, 1);
        }
    }
    #[no_mangle]
    pub extern "C" fn rs_poll_mac_command(_out_cmd: *mut rs_mac_cmd_t) -> bool { false }
    #[no_mangle]
    pub extern "C" fn rs_post_wifi_event(_event_id: i32, _data: *const c_void, _len: usize) {}
    #[no_mangle]
    pub extern "C" fn rs_request_tx_pwctrl_background() {}
    #[no_mangle]
    pub extern "C" fn rs_notify_coex_tbtt() {}
}
