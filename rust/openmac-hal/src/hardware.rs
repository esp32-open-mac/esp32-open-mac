//! Pure-Rust replacement for `main/hardware.c` (ESP32 / ESP32-S3 Wi-Fi MAC DMA & hardware task).

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

use openmac_idf_sys::mmio;
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;
use openmac_idf_sys::IS_ESP32S3;

use rust_crate::ffi::{
    dma_list_item, rs_chan_bw_t, rs_key_cipher_t, rs_operating_mode_t, rs_rx_hw_crypto_status_t,
    rs_smart_frame_t, rs_tx_ampdu_batch_t, rs_tx_status_t, wifi_promiscuous_pkt_openmac_t,
    NUM_VIRTUAL_INTERFACES, RS_AMPDU_MAX_SUBFRAMES, RS_TX_FLAG_AMPDU, RS_TX_FLAG_HT40,
    RS_TX_FLAG_HW_ENCRYPT, RS_TX_FLAG_NO_ACK, RS_TX_FLAG_REPORT_STATUS,
};

use crate::hwinit::{hal_mac_tsf_reset_openmac, hwinit};
use crate::regs::*;

const AMPDU_MAX_SUBFRAMES: usize = RS_AMPDU_MAX_SUBFRAMES as usize;
const NUM_VIFS: u8 = NUM_VIRTUAL_INTERFACES as u8;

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

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub static mut iface_1_mac_addr: [u8; 6] = [0; 6];

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub static mut iface_2_mac_addr: [u8; 6] = [0; 6];

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HardwareQueueEntryType {
    Rx = 0,
    Tx = 1,
    ChangeChannel = 2,
    TxPwctrl = 3,
    CoexStart = 4,
    CoexSchm = 5,
    CoexTbtt = 6,
    CoexStatus = 7,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RxQueueEntry {
    pub interrupt_received: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TxQueueEntry {
    pub packet: *mut u8,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ChangeChannelQueueEntry {
    pub channel: u8,
    pub bw: rs_chan_bw_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CoexStatusQueueEntry {
    pub connected: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union HardwareQueueContent {
    pub rx: RxQueueEntry,
    pub tx: TxQueueEntry,
    pub change_channel: ChangeChannelQueueEntry,
    pub coex_status: CoexStatusQueueEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HardwareQueueEntry {
    pub entry_type: HardwareQueueEntryType,
    pub content: HardwareQueueContent,
}

unsafe impl Send for HardwareQueueEntry {}

impl HardwareQueueEntry {
    #[inline(always)]
    const fn zeroed(entry_type: HardwareQueueEntryType) -> Self {
        Self {
            entry_type,
            content: HardwareQueueContent {
                rx: RxQueueEntry {
                    interrupt_received: 0,
                },
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Target / Host platform abstraction for FreeRTOS, PHY, CSI, Coex, & Rust MAC
// ---------------------------------------------------------------------------

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
mod platform {
    use super::*;
    use openmac_idf_sys::raw as idf;
    use openmac_idf_sys::rtos::{PD_FALSE, PD_TRUE, QUEUE_SEND_TO_BACK, QUEUE_TYPE_BASE};

    extern "C" {
        pub fn chip_v7_set_chan(channel: u8, bw: u8);
        pub fn chip_v7_set_chan_nomac(channel: u8, bw: u8);
        pub fn ram_disable_wifi_agc();
        pub fn ram_enable_wifi_agc();
        pub fn disable_wifi_agc();
        pub fn enable_wifi_agc();
        pub fn tx_pwctrl_background(a: i32, b: i32);
        pub fn phy_s3_reapply_rx_gain();

        pub fn c_recycle_tx_smart_frame(frame: *mut rs_smart_frame_t);
        pub fn c_post_tx_status(status: *const rs_tx_status_t);
        pub fn c_hand_rx_to_mac_stack(item: *mut dma_list_item);
        pub fn c_mac_task();

        fn xTaskCreatePinnedToCore(
            px_task_code: Option<unsafe extern "C" fn(*mut c_void)>,
            pc_name: *const core::ffi::c_char,
            us_stack_depth: u32,
            pv_parameters: *mut c_void,
            ux_priority: u32,
            px_created_task: *mut idf::TaskHandle_t,
            x_core_id: i32,
        ) -> i32;
    }

    pub type QueueHandle = idf::QueueHandle_t;
    pub type SemaphoreHandle = idf::SemaphoreHandle_t;

    #[inline(always)]
    pub fn ms_to_ticks(ms: u32) -> idf::TickType_t {
        let hz = idf::configTICK_RATE_HZ as u64;
        (((ms as u64) * hz + 999) / 1000) as idf::TickType_t
    }

    #[inline(always)]
    pub unsafe fn queue_create(len: u32, item_size: u32) -> QueueHandle {
        idf::xQueueGenericCreate(len, item_size, QUEUE_TYPE_BASE)
    }

    #[inline(always)]
    pub unsafe fn sem_create_counting(max: u32, init: u32) -> SemaphoreHandle {
        idf::xQueueCreateCountingSemaphore(max, init)
    }

    #[inline(always)]
    pub unsafe fn queue_send_to_back(q: QueueHandle, item: *const c_void, ticks: u32) -> bool {
        idf::xQueueGenericSend(q, item, ticks, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn queue_send_from_isr(
        q: QueueHandle,
        item: *const c_void,
        hptw: *mut i32,
    ) -> bool {
        idf::xQueueGenericSendFromISR(q, item, hptw, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    pub unsafe fn queue_receive(q: QueueHandle, buf: *mut c_void, ticks: u32) -> bool {
        idf::xQueueReceive(q, buf, ticks) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn sem_take_from_isr(s: SemaphoreHandle, hptw: *mut i32) -> bool {
        idf::xQueueReceiveFromISR(s, ptr::null_mut(), hptw) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn sem_give_from_isr(s: SemaphoreHandle, hptw: *mut i32) -> bool {
        idf::xQueueGiveFromISR(s, hptw) == PD_TRUE
    }

    #[inline(always)]
    pub unsafe fn sem_give(s: SemaphoreHandle) -> bool {
        idf::xQueueGenericSend(s, ptr::null(), 0, QUEUE_SEND_TO_BACK) == PD_TRUE
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn in_isr_context() -> bool {
        idf::xPortInIsrContext() != 0
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn yield_from_isr(hptw: i32) {
        if hptw != PD_FALSE {
            idf::_frxt_setup_switch();
        }
    }

    #[inline(always)]
    pub unsafe fn task_delay_ms(ms: u32) {
        idf::vTaskDelay(ms_to_ticks(ms));
    }

    #[inline(always)]
    pub unsafe fn time_us() -> i64 {
        idf::esp_timer_get_time()
    }

    #[inline(always)]
    pub unsafe fn dma_malloc(size: usize) -> *mut u8 {
        idf::heap_caps_malloc(size, idf::MALLOC_CAP_DMA | idf::MALLOC_CAP_INTERNAL) as *mut u8
    }

    #[inline(always)]
    pub unsafe fn setup_wifi_interrupt(handler: unsafe extern "C" fn(*mut c_void)) {
        if let Some(pwr_src) = openmac_idf_sys::WIFI_PWR_INTR_SOURCE {
            idf::esp_rom_route_intr_matrix(0, pwr_src, idf::ETS_WMAC_INUM);
        }
        idf::esp_rom_route_intr_matrix(
            0,
            idf::periph_interrupt_t_ETS_WIFI_MAC_INTR_SOURCE,
            idf::ETS_WMAC_INUM,
        );
        idf::xt_set_interrupt_handler(
            idf::ETS_WMAC_INUM as i32,
            Some(handler),
            ptr::null_mut(),
        );
        idf::xt_ints_on(1u32 << idf::ETS_WMAC_INUM);
    }

    #[inline(always)]
    pub unsafe fn start_mac_task() {
        let mac_task_stack: u32 = if IS_ESP32S3 { 24576 } else { 16384 };
        let fn_ptr: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(c_mac_task as *const ());
        let res = xTaskCreatePinnedToCore(
            Some(fn_ptr),
            b"rs_wifi\0".as_ptr() as *const core::ffi::c_char,
            mac_task_stack,
            ptr::null_mut(),
            22,
            ptr::null_mut(),
            0,
        );
        assert!(res == PD_TRUE, "xTaskCreatePinnedToCore(rs_wifi) failed");
    }

    #[inline(always)]
    pub unsafe fn phy_set_chan_and_agc(primary_channel: u8, phy_bw: u8, init_mac_fn: unsafe fn()) {
        if IS_ESP32S3 {
            chip_v7_set_chan(primary_channel, phy_bw);
            ram_disable_wifi_agc();
            init_mac_fn();
            ram_enable_wifi_agc();
            phy_s3_reapply_rx_gain();
            openmac_csi::csi::openmac_csi_reapply_hw_config();
        } else {
            chip_v7_set_chan_nomac(primary_channel, phy_bw);
            disable_wifi_agc();
            init_mac_fn();
            enable_wifi_agc();
        }
    }

    #[inline(always)]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe fn csi_isr_latch_rx_gain() {
        openmac_csi::csi::openmac_csi_isr_latch_rx_gain();
    }

    #[inline(always)]
    pub unsafe fn csi_note_tx_us(ts: i64) {
        openmac_csi::csi::openmac_csi_note_tx_us(ts);
    }

    #[inline(always)]
    pub unsafe fn csi_process_rx_dma_item(
        item: *mut dma_list_item,
        ch: u8,
        bw: rs_chan_bw_t,
    ) {
        openmac_csi::csi::openmac_csi_process_rx_dma_item(item, ch, bw);
    }

    #[inline(always)]
    pub unsafe fn coex_init(ch: u8) {
        openmac_coex::openmac_coex_init(ch);
    }
    #[inline(always)]
    pub unsafe fn coex_on_channel_change(ch: u8) {
        openmac_coex::openmac_coex_on_channel_change(ch);
    }
    #[inline(always)]
    pub unsafe fn coex_tx_prepare(slot: u32, frame: *const u8, len: usize, out_evt: *mut u8) {
        openmac_coex::openmac_coex_tx_prepare(slot, frame, len, out_evt);
    }
    #[inline(always)]
    pub unsafe fn coex_tx_complete(evt: u8) {
        openmac_coex::openmac_coex_tx_complete(evt);
    }
    #[inline(always)]
    pub unsafe fn coex_handle_start_event() {
        openmac_coex::openmac_coex_handle_start_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_schm_event() {
        openmac_coex::openmac_coex_handle_schm_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_tbtt_event() {
        openmac_coex::openmac_coex_handle_tbtt_event();
    }
    #[inline(always)]
    pub unsafe fn coex_handle_status_event(connected: bool) {
        openmac_coex::openmac_coex_handle_status_event(connected);
    }
    #[inline(always)]
    pub unsafe fn coex_watchdog_tick(now_us: i64) {
        openmac_coex::openmac_coex_watchdog_tick(now_us);
    }

    #[inline(always)]
    pub fn log_msg(level: u8, msg: &str) {
        rust_crate::ffi::log_msg(level, "hardware", msg);
    }
}

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod platform {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    pub type QueueHandle = *mut c_void;
    pub type SemaphoreHandle = *mut c_void;

    #[derive(Default)]
    pub struct HostMockState {
        pub queue: VecDeque<HardwareQueueEntry>,
        pub queue_cap: usize,
        pub time_us: i64,
        pub phy_set_chan_calls: u32,
        pub phy_last_chan: u8,
        pub phy_last_bw: u8,
        pub agc_disable_calls: u32,
        pub agc_enable_calls: u32,
        pub coex_chan_calls: u32,
        pub coex_last_chan: u8,
    }

    pub static HOST_MOCK: Mutex<HostMockState> = Mutex::new(HostMockState {
        queue: VecDeque::new(),
        queue_cap: 32,
        time_us: 100_000,
        phy_set_chan_calls: 0,
        phy_last_chan: 0,
        phy_last_bw: 0,
        agc_disable_calls: 0,
        agc_enable_calls: 0,
        coex_chan_calls: 0,
        coex_last_chan: 0,
    });

    static DUMMY_QUEUE_TOKEN: AtomicU32 = AtomicU32::new(1);
    static DUMMY_SEM_TOKEN: AtomicU32 = AtomicU32::new(1);

    pub fn host_reset_mock(queue_cap: usize, time_us: i64) {
        let mut st = HOST_MOCK.lock().unwrap();
        st.queue.clear();
        st.queue_cap = queue_cap;
        st.time_us = time_us;
        st.phy_set_chan_calls = 0;
        st.phy_last_chan = 0;
        st.phy_last_bw = 0;
        st.agc_disable_calls = 0;
        st.agc_enable_calls = 0;
        st.coex_chan_calls = 0;
        st.coex_last_chan = 0;
    }

    pub fn ms_to_ticks(ms: u32) -> u32 {
        ms
    }

    pub unsafe fn queue_create(len: u32, _item_size: u32) -> QueueHandle {
        let mut st = HOST_MOCK.lock().unwrap();
        st.queue.clear();
        st.queue_cap = len as usize;
        &DUMMY_QUEUE_TOKEN as *const AtomicU32 as *mut c_void
    }

    pub unsafe fn sem_create_counting(_max: u32, _init: u32) -> SemaphoreHandle {
        &DUMMY_SEM_TOKEN as *const AtomicU32 as *mut c_void
    }

    pub unsafe fn queue_send_to_back(q: QueueHandle, item: *const c_void, _ticks: u32) -> bool {
        if q.is_null() || item.is_null() {
            return false;
        }
        let mut st = HOST_MOCK.lock().unwrap();
        if st.queue.len() >= st.queue_cap {
            return false;
        }
        st.queue.push_back(*(item as *const HardwareQueueEntry));
        true
    }

    pub unsafe fn queue_send_from_isr(
        q: QueueHandle,
        item: *const c_void,
        hptw: *mut i32,
    ) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        queue_send_to_back(q, item, 0)
    }

    pub unsafe fn queue_receive(q: QueueHandle, buf: *mut c_void, _ticks: u32) -> bool {
        if q.is_null() || buf.is_null() {
            return false;
        }
        let mut st = HOST_MOCK.lock().unwrap();
        if let Some(entry) = st.queue.pop_front() {
            *(buf as *mut HardwareQueueEntry) = entry;
            true
        } else {
            false
        }
    }

    pub unsafe fn sem_take_from_isr(_s: SemaphoreHandle, hptw: *mut i32) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        true
    }

    pub unsafe fn sem_give_from_isr(_s: SemaphoreHandle, hptw: *mut i32) -> bool {
        if !hptw.is_null() {
            *hptw = 0;
        }
        true
    }

    pub unsafe fn sem_give(_s: SemaphoreHandle) -> bool {
        true
    }

    pub unsafe fn in_isr_context() -> bool {
        false
    }

    pub unsafe fn yield_from_isr(_hptw: i32) {}
    pub unsafe fn task_delay_ms(_ms: u32) {}

    pub unsafe fn time_us() -> i64 {
        HOST_MOCK.lock().unwrap().time_us
    }

    pub unsafe fn dma_malloc(size: usize) -> *mut u8 {
        let layout = std::alloc::Layout::from_size_align(size.max(4), 4).unwrap();
        std::alloc::alloc_zeroed(layout)
    }

    pub unsafe fn setup_wifi_interrupt(_handler: unsafe extern "C" fn(*mut c_void)) {}
    pub unsafe fn start_mac_task() {}

    pub unsafe fn phy_set_chan_and_agc(primary_channel: u8, phy_bw: u8, init_mac_fn: unsafe fn()) {
        {
            let mut st = HOST_MOCK.lock().unwrap();
            st.phy_set_chan_calls += 1;
            st.phy_last_chan = primary_channel;
            st.phy_last_bw = phy_bw;
            st.agc_disable_calls += 1;
        }
        init_mac_fn();
        {
            let mut st = HOST_MOCK.lock().unwrap();
            st.agc_enable_calls += 1;
        }
    }

    pub unsafe fn tx_pwctrl_background(_a: i32, _b: i32) {}
    pub unsafe fn c_recycle_tx_smart_frame(_frame: *mut rs_smart_frame_t) {}
    pub unsafe fn c_post_tx_status(_status: *const rs_tx_status_t) {}
    pub unsafe fn c_hand_rx_to_mac_stack(_item: *mut dma_list_item) {}
    pub unsafe fn csi_isr_latch_rx_gain() {}
    pub unsafe fn csi_note_tx_us(_ts: i64) {}
    pub unsafe fn csi_process_rx_dma_item(
        _item: *mut dma_list_item,
        _ch: u8,
        _bw: rs_chan_bw_t,
    ) {
    }
    pub unsafe fn coex_init(_ch: u8) {}
    pub unsafe fn coex_on_channel_change(ch: u8) {
        let mut st = HOST_MOCK.lock().unwrap();
        st.coex_chan_calls += 1;
        st.coex_last_chan = ch;
    }
    pub unsafe fn coex_tx_prepare(
        _slot: u32,
        _frame: *const u8,
        _len: usize,
        out_evt: *mut u8,
    ) {
        if !out_evt.is_null() {
            *out_evt = 0;
        }
    }
    pub unsafe fn coex_tx_complete(_evt: u8) {}
    pub unsafe fn coex_handle_start_event() {}
    pub unsafe fn coex_handle_schm_event() {}
    pub unsafe fn coex_handle_tbtt_event() {}
    pub unsafe fn coex_handle_status_event(_connected: bool) {}
    pub unsafe fn coex_watchdog_tick(_now_us: i64) {}
    pub fn log_msg(_level: u8, _msg: &str) {}
}

// ---------------------------------------------------------------------------
// Hardware state
// ---------------------------------------------------------------------------

static TX_QUEUE_RESOURCES: SyncCell<platform::SemaphoreHandle> = SyncCell::new(ptr::null_mut());
static RX_QUEUE_RESOURCES: SyncCell<platform::SemaphoreHandle> = SyncCell::new(ptr::null_mut());
static HARDWARE_EVENT_QUEUE: SyncCell<platform::QueueHandle> = SyncCell::new(ptr::null_mut());

static RX_CHAIN_BEGIN: SyncCell<*mut dma_list_item> = SyncCell::new(ptr::null_mut());
static RX_CHAIN_LAST: SyncCell<*mut dma_list_item> = SyncCell::new(ptr::null_mut());
static RX_CHAIN_MUX: Spinlock = Spinlock::new();

static INTERRUPT_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_SUBMIT_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_COMPLETE_COUNT: AtomicU32 = AtomicU32::new(0);
static RX_FRAME_COUNT: AtomicU32 = AtomicU32::new(0);
static TX_TIMEOUT_RECLAIM_COUNT: AtomicU32 = AtomicU32::new(0);
static S_HW_READY: AtomicBool = AtomicBool::new(false);

const DEFAULT_MODE_U8: u8 = if sdkconfig::CONFIG_OPENMAC_MODE_MESH {
    rs_operating_mode_t::RS_MODE_MESH as u8
} else {
    rs_operating_mode_t::RS_MODE_STA as u8
};
static S_OPERATING_MODE: AtomicU8 = AtomicU8::new(DEFAULT_MODE_U8);

static S_CURRENT_CHANNEL: AtomicU8 = AtomicU8::new(1);
static S_CURRENT_BW: AtomicU8 = AtomicU8::new(rs_chan_bw_t::RS_BW_20 as u8);
static S_HT40_CTRL_SAVED: AtomicBool = AtomicBool::new(false);
static S_HT40_CTRL_DEFAULT: AtomicU32 = AtomicU32::new(0);

#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct TxHardwareSlot {
    dma: [dma_list_item; AMPDU_MAX_SUBFRAMES * 2],
    ampdu_hdr: [[u32; 2]; AMPDU_MAX_SUBFRAMES],
    frames: [*mut rs_smart_frame_t; AMPDU_MAX_SUBFRAMES],
    frame_count: u8,
    peer_mac: [u8; 6],
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    retries_limit: u8,
    retries_done: u8,
    report_status: bool,
    tx_ctx: *mut c_void,
    tx_start_us: i64,
    coex_req_event: u8,
    in_use: bool,
    hw_armed: bool,
}

impl TxHardwareSlot {
    const fn zeroed() -> Self {
        Self {
            dma: [dma_list_item {
                _bitfield_align_1: [],
                _bitfield_1: rust_crate::ffi::__BindgenBitfieldUnit::new([0; 4]),
                packet: ptr::null_mut(),
                next: ptr::null_mut(),
            }; AMPDU_MAX_SUBFRAMES * 2],
            ampdu_hdr: [[0; 2]; AMPDU_MAX_SUBFRAMES],
            frames: [ptr::null_mut(); AMPDU_MAX_SUBFRAMES],
            frame_count: 0,
            peer_mac: [0; 6],
            rate: 0,
            flags: 0,
            crypto_key_slot: 0,
            retries_limit: 0,
            retries_done: 0,
            report_status: false,
            tx_ctx: ptr::null_mut(),
            tx_start_us: 0,
            coex_req_event: 0,
            in_use: false,
            hw_armed: false,
        }
    }
}

#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
static TX_SLOTS: SyncCell<[TxHardwareSlot; TX_SLOT_CNT]> =
    SyncCell::new([TxHardwareSlot::zeroed(); TX_SLOT_CNT]);
static TX_SLOTS_MUX: Spinlock = Spinlock::new();
static S_AMPDU_STAGE: SyncCell<[[*mut u8; AMPDU_MAX_SUBFRAMES]; TX_SLOT_CNT]> =
    SyncCell::new([[ptr::null_mut(); AMPDU_MAX_SUBFRAMES]; TX_SLOT_CNT]);
static S_TX_SLOTS_FULL_COUNT: AtomicU32 = AtomicU32::new(0);
static S_TX_BA_RETRY_COUNT: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct HwCryptoSlotEntry {
    mac: [u8; 6],
    cipher: rs_key_cipher_t,
    is_pairwise: bool,
    active: bool,
}

impl HwCryptoSlotEntry {
    const fn zeroed() -> Self {
        Self {
            mac: [0; 6],
            cipher: rs_key_cipher_t::RS_KEY_CIPHER_NONE,
            is_pairwise: false,
            active: false,
        }
    }
}

static S_HW_CRYPTO_SLOTS: SyncCell<[HwCryptoSlotEntry; HW_CRYPTO_MAX_SLOTS]> =
    SyncCell::new([HwCryptoSlotEntry::zeroed(); HW_CRYPTO_MAX_SLOTS]);
static S_HW_CRYPTO_ACTIVE_MASK: SyncCell<u32> = SyncCell::new(0);
static S_HW_CRYPTO_MUX: Spinlock = Spinlock::new();

#[derive(Clone, Copy)]
pub struct HwBaRxSession {
    pub peer_mac: [u8; 6],
    pub tid: u8,
    pub ssn: u16,
    pub win_size: u8,
    pub active: bool,
}

impl HwBaRxSession {
    const fn zeroed() -> Self {
        Self {
            peer_mac: [0; 6],
            tid: 0,
            ssn: 0,
            win_size: 0,
            active: false,
        }
    }
}

static S_BA_RX_SESSIONS: SyncCell<[HwBaRxSession; HW_BA_RX_MAX_SESSIONS]> =
    SyncCell::new([HwBaRxSession::zeroed(); HW_BA_RX_MAX_SESSIONS]);
static S_BA_RX_ACTIVE_COUNT: SyncCell<u8> = SyncCell::new(0);
static S_RX_BA_IF_IDX: AtomicU8 = AtomicU8::new(0);
static S_BA_RX_MUX: Spinlock = Spinlock::new();

// ---------------------------------------------------------------------------
// Register address helpers
// ---------------------------------------------------------------------------

#[inline(always)]
const fn tx_plcp0_addr(slot: u32) -> u32 {
    MAC_TX_PLCP0_BASE - MAC_TX_PLCP0_STRIDE * slot
}

#[inline(always)]
const fn tx_config_addr(slot: u32) -> u32 {
    WIFI_TX_CONFIG_BASE - WIFI_TX_CONFIG_STRIDE * slot
}

#[inline(always)]
const fn tx_plcp1_addr(slot: u32) -> u32 {
    MAC_TX_PLCP1_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_plcp2_addr(slot: u32) -> u32 {
    MAC_TX_PLCP2_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ht_sig_addr(slot: u32) -> u32 {
    MAC_TX_HT_SIG_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ht_unknown_addr(slot: u32) -> u32 {
    MAC_TX_HT_UNKNOWN_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_pti_addr(slot: u32) -> u32 {
    MAC_TX_PTI_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_duration_addr(slot: u32) -> u32 {
    MAC_TX_DURATION_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_pmd_addr(slot: u32) -> u32 {
    MAC_TX_PMD_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_bm1_addr(slot: u32) -> u32 {
    MAC_TX_BA_BM1_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_bm0_addr(slot: u32) -> u32 {
    MAC_TX_BA_BM0_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
const fn tx_ba_hdr_addr(slot: u32) -> u32 {
    MAC_TX_BA_HDR_BASE - MAC_TX_SLOT_STRIDE * slot
}

#[inline(always)]
fn mode_from_u8(v: u8) -> rs_operating_mode_t {
    match v {
        0 => rs_operating_mode_t::RS_MODE_MESH,
        1 => rs_operating_mode_t::RS_MODE_STA,
        2 => rs_operating_mode_t::RS_MODE_AP,
        _ => rs_operating_mode_t::RS_MODE_APSTA,
    }
}

#[inline(always)]
fn bw_from_u8(v: u8) -> rs_chan_bw_t {
    match v {
        1 => rs_chan_bw_t::RS_BW_40_ABOVE,
        2 => rs_chan_bw_t::RS_BW_40_BELOW,
        _ => rs_chan_bw_t::RS_BW_20,
    }
}

#[inline(always)]
fn assert_dma_internal_ptr<T>(ptr: *const T) {
    assert!(!ptr.is_null(), "DMA pointer is null");
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        let addr = ptr as usize as u32;
        assert!((addr & 0x3) == 0, "DMA pointer unaligned");
        assert!(
            (addr & DMA_SRAM_ADDR_MASK) == DMA_SRAM_ADDR_PREFIX,
            "DMA pointer not in internal SRAM"
        );
    }
}

// ---------------------------------------------------------------------------
// Hardware RX Block Ack table
// ---------------------------------------------------------------------------

unsafe fn hw_ba_rx_program_slot(
    slot: u8,
    peer_mac: *const u8,
    tid: u8,
    ssn: u16,
    win_size: u8,
    if_idx: u8,
) {
    if (slot as usize) >= HW_BA_RX_HW_SLOTS || peer_mac.is_null() {
        return;
    }
    let mac = core::slice::from_raw_parts(peer_mac, 6);
    let base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (slot as u32) * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    let mac_lo = (mac[0] as u32)
        | ((mac[1] as u32) << 8)
        | ((mac[2] as u32) << 16)
        | ((mac[3] as u32) << 24);
    let mac_hi = (mac[4] as u32) | ((mac[5] as u32) << 8) | (((if_idx as u32) & 0x03) << 16);
    let ssn_win = ((ssn as u32) & 0x0fff) | (((win_size as u32) & 0x7f) << 13);
    let ctrl = 0xc000_0005u32 | (((tid as u32) & 0x0f) << 12);

    mmio::write32(base, mmio::read32(base) & 0x7fff_ffff);
    mmio::write32(base + 0x08, mac_lo);
    mmio::write32(base + 0x04, mac_hi);
    mmio::write32(base + 0x0c, ssn_win);
    mmio::write32(base + 0x10, 0);
    mmio::write32(base + 0x14, 0);
    mmio::write32(base, ctrl);
}

unsafe fn hw_ba_rx_clear_slot(slot: u8) {
    if (slot as usize) >= HW_BA_RX_HW_SLOTS {
        return;
    }
    let base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (slot as u32) * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    mmio::write32(base, mmio::read32(base) & 0x7fff_ffff);
    mmio::write32(base + 0x10, 0);
    mmio::write32(base + 0x14, 0);
    mmio::write32(base, mmio::read32(base) | 0x8000_0000);
    mmio::write32(base, 0);
}

// ---------------------------------------------------------------------------
// Channel & event queue requests
// ---------------------------------------------------------------------------

fn validate_channel_bw(primary_channel: u8, bw: rs_chan_bw_t) -> bool {
    if primary_channel < 1 || primary_channel > 13 {
        return false;
    }
    match bw {
        rs_chan_bw_t::RS_BW_20 => true,
        rs_chan_bw_t::RS_BW_40_ABOVE => primary_channel <= 9,
        rs_chan_bw_t::RS_BW_40_BELOW => primary_channel >= 5,
        #[allow(unreachable_patterns)]
        _ => false,
    }
}

fn validate_channel_bw_raw(primary_channel: u8, bw_raw: u32) -> Option<rs_chan_bw_t> {
    let bw = match bw_raw {
        0 => rs_chan_bw_t::RS_BW_20,
        1 => rs_chan_bw_t::RS_BW_40_ABOVE,
        2 => rs_chan_bw_t::RS_BW_40_BELOW,
        _ => return None,
    };
    if validate_channel_bw(primary_channel, bw) {
        Some(bw)
    } else {
        None
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_change_channel_ex(primary_channel: u8, bw: u32) {
    let Some(bw) = validate_channel_bw_raw(primary_channel, bw) else {
        platform::log_msg(1, "ignoring invalid channel/bw combination");
        return;
    };
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        platform::log_msg(2, "channel change requested before hardware queue init");
        return;
    }
    let msg = HardwareQueueEntry {
        entry_type: HardwareQueueEntryType::ChangeChannel,
        content: HardwareQueueContent {
            change_channel: ChangeChannelQueueEntry {
                channel: primary_channel,
                bw,
            },
        },
    };
    if !platform::queue_send_to_back(
        q,
        &msg as *const HardwareQueueEntry as *const c_void,
        platform::ms_to_ticks(50),
    ) {
        platform::log_msg(1, "queueing channel change request failed");
    }
}

#[no_mangle]
pub unsafe extern "C" fn request_channel_change(channel: u8) {
    openmac_hw_change_channel_ex(channel, rs_chan_bw_t::RS_BW_20 as u32);
}

#[no_mangle]
pub unsafe extern "C" fn request_tx_pwctrl_background() {
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        return;
    }
    let msg = HardwareQueueEntry::zeroed(HardwareQueueEntryType::TxPwctrl);
    let _ = platform::queue_send_to_back(q, &msg as *const HardwareQueueEntry as *const c_void, 0);
}

unsafe fn post_coex_event(msg: &HardwareQueueEntry) {
    let q = *HARDWARE_EVENT_QUEUE.get();
    if q.is_null() {
        return;
    }
    if platform::in_isr_context() {
        let mut hptw: i32 = 0;
        let _ = platform::queue_send_from_isr(
            q,
            msg as *const HardwareQueueEntry as *const c_void,
            &mut hptw,
        );
        platform::yield_from_isr(hptw);
    } else {
        let _ = platform::queue_send_to_back(
            q,
            msg as *const HardwareQueueEntry as *const c_void,
            0,
        );
    }
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_start() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexStart,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_schm() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexSchm,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_tbtt() {
    post_coex_event(&HardwareQueueEntry::zeroed(
        HardwareQueueEntryType::CoexTbtt,
    ));
}

#[no_mangle]
pub unsafe extern "C" fn request_coex_mesh_status(connected: bool) {
    let msg = HardwareQueueEntry {
        entry_type: HardwareQueueEntryType::CoexStatus,
        content: HardwareQueueContent {
            coex_status: CoexStatusQueueEntry { connected },
        },
    };
    post_coex_event(&msg);
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_wait_ready(timeout_ms: u32) -> bool {
    let deadline_us = platform::time_us() + (timeout_ms as i64) * 1000;
    while !S_HW_READY.load(Ordering::Acquire) {
        if platform::time_us() >= deadline_us {
            return false;
        }
        platform::task_delay_ms(10);
    }
    true
}

// ---------------------------------------------------------------------------
// Operating mode & HW crypto key table
// ---------------------------------------------------------------------------

unsafe fn refresh_hw_crypto_ctrl_locked() {
    let mode = mode_from_u8(S_OPERATING_MODE.load(Ordering::Relaxed));
    let mask = *S_HW_CRYPTO_ACTIVE_MASK.get();
    if mode == rs_operating_mode_t::RS_MODE_MESH || mask == 0 {
        mmio::write32(WIFI_CRYPTO_CTRL_REG, 0);
    } else {
        mmio::write32(WIFI_CRYPTO_CTRL_REG, mask);
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_set_operating_mode(mode: rs_operating_mode_t) {
    S_OPERATING_MODE.store(mode as u8, Ordering::Release);
    if mode != rs_operating_mode_t::RS_MODE_MESH {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_HW_CRYPTO_MUX.enter();
    refresh_hw_crypto_ctrl_locked();
    S_HW_CRYPTO_MUX.exit();
}

#[no_mangle]
pub extern "C" fn openmac_hw_get_operating_mode() -> rs_operating_mode_t {
    mode_from_u8(S_OPERATING_MODE.load(Ordering::Acquire))
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_set_key(
    slot: u8,
    mac: *const u8,
    cipher: rs_key_cipher_t,
    key: *const u8,
    is_pairwise: bool,
) -> bool {
    if (slot as usize) >= HW_CRYPTO_MAX_SLOTS || mac.is_null() || key.is_null() {
        return false;
    }
    if cipher != rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128 {
        return false;
    }

    let mac_s = core::slice::from_raw_parts(mac, 6);
    let key_s = core::slice::from_raw_parts(key, 16);

    let mac_lo = (mac_s[0] as u32)
        | ((mac_s[1] as u32) << 8)
        | ((mac_s[2] as u32) << 16)
        | ((mac_s[3] as u32) << 24);
    let mac_hi_ctrl = (mac_s[4] as u32)
        | ((mac_s[5] as u32) << 8)
        | (3u32 << 16)
        | (if is_pairwise { 1u32 << 20 } else { 0 })
        | (1u32 << 24);

    let mut key_words = [0u32; 4];
    for i in 0..4usize {
        let base = i * 4;
        key_words[i] = (key_s[base] as u32)
            | ((key_s[base + 1] as u32) << 8)
            | ((key_s[base + 2] as u32) << 16)
            | ((key_s[base + 3] as u32) << 24);
    }

    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;

    S_HW_CRYPTO_MUX.enter();
    mmio::write32(slot_base, mac_lo);
    mmio::write32(slot_base + 0x04, mac_hi_ctrl);
    mmio::write32(slot_base + 0x08, key_words[0]);
    mmio::write32(slot_base + 0x0c, key_words[1]);
    mmio::write32(slot_base + 0x10, key_words[2]);
    mmio::write32(slot_base + 0x14, key_words[3]);
    mmio::write32(slot_base + 0x18, 0);
    mmio::write32(slot_base + 0x1c, 0);

    let entry = &mut (*S_HW_CRYPTO_SLOTS.get())[slot as usize];
    entry.mac.copy_from_slice(mac_s);
    entry.cipher = cipher;
    entry.is_pairwise = is_pairwise;
    entry.active = true;
    *S_HW_CRYPTO_ACTIVE_MASK.get() |= 1u32 << slot;
    refresh_hw_crypto_ctrl_locked();
    S_HW_CRYPTO_MUX.exit();

    for w in &mut key_words {
        ptr::write_volatile(w, 0);
    }
    true
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_crypto_clear_key(slot: u8) {
    if (slot as usize) >= HW_CRYPTO_MAX_SLOTS {
        return;
    }
    let slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + (slot as u32) * WIFI_CRYPTO_KEY_SLOT_STRIDE;

    S_HW_CRYPTO_MUX.enter();
    let mut off = 0u32;
    while off < WIFI_CRYPTO_KEY_SLOT_STRIDE {
        mmio::write32(slot_base + off, 0);
        off += 4;
    }
    (*S_HW_CRYPTO_SLOTS.get())[slot as usize] = HwCryptoSlotEntry::zeroed();
    *S_HW_CRYPTO_ACTIVE_MASK.get() &= !(1u32 << slot);
    refresh_hw_crypto_ctrl_locked();
    S_HW_CRYPTO_MUX.exit();
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_dma_get_hw_crypto_status(
    item: *const dma_list_item,
) -> rs_rx_hw_crypto_status_t {
    if item.is_null() || (*item).packet.is_null() {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }
    let pkt = &*(*item).packet;
    if pkt.rx_ctrl.sig_len() < 24 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }

    let pl = pkt.payload.as_ptr();
    let fc0 = *pl;
    let fc1 = *pl.add(1);
    if (fc1 & 0x40) == 0 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
    }

    let rx_state = pkt.rx_ctrl.rx_state() as u8;
    let ftype = (fc0 >> 2) & 0x03;
    let is_mc = (*pl.add(4) & 0x01) != 0;
    let is_4addr = (fc1 & 0x03) == 0x03;

    if rx_state == 0 {
        if openmac_hw_get_operating_mode() == rs_operating_mode_t::RS_MODE_MESH
            || is_4addr
            || ftype != 2
            || is_mc
        {
            return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE;
        }
        let ta = core::slice::from_raw_parts(pl.add(10), 6);
        let mut hw_key_matched = false;
        S_HW_CRYPTO_MUX.enter();
        if *S_HW_CRYPTO_ACTIVE_MASK.get() != 0 {
            let slots = &*S_HW_CRYPTO_SLOTS.get();
            for s in slots.iter() {
                if s.active && s.is_pairwise && s.mac == ta {
                    hw_key_matched = true;
                    break;
                }
            }
        }
        S_HW_CRYPTO_MUX.exit();
        return if hw_key_matched {
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK
        } else {
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE
        };
    }

    if rx_state == 0x40 || rx_state == 0x44 || rx_state == 0x05 || rx_state == 0x10 {
        return rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS;
    }

    rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_MIC_ERR
}

// ---------------------------------------------------------------------------
// Hardware RX Block Ack setup / teardown
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_ba_rx_setup(
    peer_mac: *const u8,
    tid: u8,
    ssn: u16,
    win_size: u8,
) -> bool {
    if peer_mac.is_null() || tid >= 8 || win_size == 0 || win_size > 64 {
        return false;
    }
    let peer = core::slice::from_raw_parts(peer_mac, 6);

    let mut stored = false;
    let mut hw_slot: Option<usize> = None;

    S_BA_RX_MUX.enter();
    let sessions = &mut *S_BA_RX_SESSIONS.get();
    let mut free_idx: Option<usize> = None;
    for (i, s) in sessions.iter_mut().enumerate() {
        if s.active && s.tid == tid && s.peer_mac == peer {
            s.ssn = ssn & 0x0fff;
            s.win_size = win_size;
            stored = true;
            hw_slot = Some(i);
            break;
        }
        if !s.active && free_idx.is_none() {
            free_idx = Some(i);
        }
    }
    if !stored {
        if let Some(idx) = free_idx {
            let s = &mut sessions[idx];
            s.peer_mac.copy_from_slice(peer);
            s.tid = tid;
            s.ssn = ssn & 0x0fff;
            s.win_size = win_size;
            s.active = true;
            *S_BA_RX_ACTIVE_COUNT.get() += 1;
            stored = true;
            hw_slot = Some(idx);
        }
    }

    if stored {
        if let Some(slot) = hw_slot {
            if slot < HW_BA_RX_HW_SLOTS {
                hw_ba_rx_program_slot(
                    slot as u8,
                    peer_mac,
                    tid,
                    ssn & 0x0fff,
                    win_size,
                    S_RX_BA_IF_IDX.load(Ordering::Relaxed),
                );
            }
        }
        mmio::set_bits32(WIFI_MAC_RX_AGG_CTRL, 1 << 27);
        let mut win_cfg = mmio::read32(WIFI_MAC_BA_WIN_CFG);
        let max_win = if win_size > 63 { 63u32 } else { win_size as u32 };
        let cur_win = (win_cfg >> 8) & 0x3f;
        if max_win > cur_win {
            win_cfg = (win_cfg & !(0x3f << 8)) | (max_win << 8);
        }
        mmio::write32(WIFI_MAC_BA_WIN_CFG, win_cfg | 126);
    }
    S_BA_RX_MUX.exit();

    stored
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_ba_rx_teardown(peer_mac: *const u8, tid: u8) {
    if peer_mac.is_null() || tid >= 8 {
        return;
    }
    let peer = core::slice::from_raw_parts(peer_mac, 6);

    S_BA_RX_MUX.enter();
    let sessions = &mut *S_BA_RX_SESSIONS.get();
    for (i, s) in sessions.iter_mut().enumerate() {
        if s.active && s.tid == tid && s.peer_mac == peer {
            if i < HW_BA_RX_HW_SLOTS {
                hw_ba_rx_clear_slot(i as u8);
            }
            *s = HwBaRxSession::zeroed();
            let cnt = &mut *S_BA_RX_ACTIVE_COUNT.get();
            if *cnt > 0 {
                *cnt -= 1;
            }
            break;
        }
    }
    S_BA_RX_MUX.exit();
}

// ---------------------------------------------------------------------------
// TX DMA slot programming, A-MPDU staging, & completion/reclaim
// ---------------------------------------------------------------------------

unsafe fn setup_tx_ampdu_stage() {
    if IS_ESP32S3 {
        let stage = &mut *S_AMPDU_STAGE.get();
        for s in 0..TX_SLOT_CNT {
            for i in 0..AMPDU_MAX_SUBFRAMES {
                if stage[s][i].is_null() {
                    stage[s][i] = platform::dma_malloc(AMPDU_STAGE_BUF_SIZE);
                }
            }
        }
    }
}

unsafe fn program_tx_slot_hw(slot: u32, backoff_slots: u32) {
    let sl = &mut (*TX_SLOTS.get())[slot as usize];
    let count = sl.frame_count as usize;
    let mut rate = sl.rate;
    let flags = sl.flags;
    let crypto_key_slot = sl.crypto_key_slot;

    let mut is_ampdu = ((flags & (RS_TX_FLAG_AMPDU as u8)) != 0) || (count > 1);
    if count == 1 && sl.retries_done > 0 && (flags & (RS_TX_FLAG_AMPDU as u8)) != 0 {
        is_ampdu = false;
    }
    if is_ampdu && rate < 0x10 {
        rate = 0x10;
    }

    let is_ht: u32 = if (0x10..=0x1f).contains(&rate) { 1 } else { 0 };
    let is_short_gi: u32 = if (0x18..=0x1f).contains(&rate) { 1 } else { 0 };
    let mcs = rate & 0x07;
    let is_ht40: u32 = if is_ht != 0 && (flags & (RS_TX_FLAG_HT40 as u8)) != 0 {
        1
    } else {
        0
    };
    let hw_key_slot: u32 = if (flags & (RS_TX_FLAG_HW_ENCRYPT as u8)) != 0
        && (crypto_key_slot as usize) < HW_CRYPTO_MAX_SLOTS
    {
        crypto_key_slot as u32
    } else {
        0
    };
    let no_ack = (flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;

    let mut total_len: u32 = 0;
    for i in 0..count {
        total_len += (*sl.frames[i]).payload_length as u32;
    }

    let hdr_len: u16 = if IS_ESP32S3 { 8 } else { 4 };

    if is_ampdu && is_ht != 0 {
        let stage = &*S_AMPDU_STAGE.get();
        let mut can_stage = true;
        for i in 0..count {
            let f = &*sl.frames[i];
            if stage[slot as usize][i].is_null()
                || (f.payload_length + hdr_len as usize) > AMPDU_STAGE_BUF_SIZE
            {
                can_stage = false;
                break;
            }
        }
        if can_stage {
            for i in 0..count {
                let f = &*sl.frames[i];
                let buf = stage[slot as usize][i];
                let next_ptr = if (i + 1) < count {
                    &mut sl.dma[i + 1] as *mut dma_list_item
                } else {
                    ptr::null_mut()
                };
                let tx_item = &mut sl.dma[i];
                assert_dma_internal_ptr(tx_item);
                assert_dma_internal_ptr(buf);

                let hdr0: u32 = if IS_ESP32S3 {
                    (f.payload_length as u32) & 0x3fff
                } else {
                    (f.payload_length as u32) & 0xfff
                };
                ptr::write_bytes(buf, 0, hdr_len as usize);
                ptr::copy_nonoverlapping(hdr0.to_le_bytes().as_ptr(), buf, 4);
                ptr::copy_nonoverlapping(f.payload, buf.add(hdr_len as usize), f.payload_length);

                ptr::write_bytes(tx_item, 0, 1);
                tx_item.set_owner(1);
                tx_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
                tx_item.set__unknown(0x20);
                let len = hdr_len + (f.payload_length as u16);
                tx_item.set_length(len);
                tx_item.set_size(len + 32);
                tx_item.packet = buf as *mut wifi_promiscuous_pkt_openmac_t;
                tx_item.next = next_ptr;
            }
        } else {
            for i in 0..count {
                let f = &*sl.frames[i];
                let hdr_ptr = sl.ampdu_hdr[i].as_mut_ptr();
                assert_dma_internal_ptr(hdr_ptr);
                sl.ampdu_hdr[i][0] = if IS_ESP32S3 {
                    (f.payload_length as u32) & 0x3fff
                } else {
                    (f.payload_length as u32) & 0xfff
                };
                sl.ampdu_hdr[i][1] = 0;

                let pay_ptr = &mut sl.dma[i * 2 + 1] as *mut dma_list_item;
                let next_hdr = if (i + 1) < count {
                    &mut sl.dma[(i + 1) * 2] as *mut dma_list_item
                } else {
                    ptr::null_mut()
                };

                {
                    let hdr_item = &mut sl.dma[i * 2];
                    assert_dma_internal_ptr(hdr_item);
                    ptr::write_bytes(hdr_item, 0, 1);
                    hdr_item.set_owner(1);
                    hdr_item.set_has_data(0);
                    hdr_item.set__unknown(0x20);
                    hdr_item.set_length(hdr_len);
                    hdr_item.set_size(hdr_len + 8);
                    hdr_item.packet = hdr_ptr as *mut wifi_promiscuous_pkt_openmac_t;
                    hdr_item.next = pay_ptr;
                }
                {
                    let pay_item = &mut sl.dma[i * 2 + 1];
                    assert_dma_internal_ptr(pay_item);
                    ptr::write_bytes(pay_item, 0, 1);
                    pay_item.set_owner(1);
                    pay_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
                    pay_item.set_length(f.payload_length as u16);
                    pay_item.set_size((f.payload_length as u16) + 32);
                    pay_item.packet = f.payload as *mut wifi_promiscuous_pkt_openmac_t;
                    pay_item.next = next_hdr;
                }
            }
        }
    } else {
        for i in 0..count {
            let f = &*sl.frames[i];
            let next_ptr = if (i + 1) < count {
                &mut sl.dma[i + 1] as *mut dma_list_item
            } else {
                ptr::null_mut()
            };
            let tx_item = &mut sl.dma[i];
            assert_dma_internal_ptr(tx_item);

            ptr::write_bytes(tx_item, 0, 1);
            tx_item.set_owner(1);
            tx_item.set_has_data(if (i + 1) == count { 1 } else { 0 });
            tx_item.set_length(f.payload_length as u16);
            tx_item.set_size((f.payload_length as u16) + 32);
            tx_item.packet = f.payload as *mut wifi_promiscuous_pkt_openmac_t;
            tx_item.next = next_ptr;
        }
    }

    let head_item = &sl.dma[0] as *const dma_list_item;

    let mut plcp_total_len = total_len;
    if is_ampdu && is_ht != 0 {
        let mut ampdu_len: u32 = 0;
        for i in 0..count {
            ampdu_len += 4 + ((*sl.frames[i]).payload_length as u32);
            if (i + 1) < count {
                ampdu_len = (ampdu_len + 3) & !3;
            }
        }
        plcp_total_len = ampdu_len;
    }

    let ack_wait_bit = if no_ack {
        0
    } else if is_ampdu {
        MAC_TX_PLCP0_BA_WAIT_BIT
    } else {
        MAC_TX_PLCP0_ACK_WAIT_BIT
    };

    mmio::write32(
        tx_plcp0_addr(slot),
        ((head_item as usize as u32) & 0x000f_ffff)
            | 0x0020_0000
            | (if is_ht == 0 { 0x0040_0000 } else { 0 })
            | ack_wait_bit,
    );

    let plcp1_len = plcp_total_len & 0xfff;
    let plcp1_base = plcp1_len
        | ((rate & 0x1f) << 12)
        | ((hw_key_slot & 0x1f) << 17)
        | ((is_ht & 0x1) << 25);
    if IS_ESP32S3 {
        mmio::write32(tx_plcp1_addr(slot), plcp1_base);
        mmio::write32(
            tx_plcp2_addr(slot),
            if is_ampdu && is_ht != 0 { 1 } else { 0 },
        );
        let rate_class: u32 = if rate <= 0x1f {
            if rate >= 0x10 {
                if mcs < 3 { 11 } else { 9 }
            } else if rate < 8 {
                rate
            } else {
                11
            }
        } else {
            0
        };
        let pti = mmio::read32(tx_pti_addr(slot));
        mmio::write32(
            tx_pti_addr(slot),
            (pti & 0xff3f_c020) | ((rate_class & 0xff) << 6) | 0x20 | (1 << 22),
        );
    } else {
        mmio::write32(tx_plcp1_addr(slot), 0x1000_0000 | plcp1_base);
        mmio::write32(
            tx_plcp2_addr(slot),
            (if is_ampdu && is_ht != 0 { 0x10 } else { 0 }) | 0x20,
        );
    }

    mmio::write32(tx_duration_addr(slot), 0);

    if IS_ESP32S3 {
        mmio::write32(
            tx_ht_unknown_addr(slot),
            (plcp_total_len & 0x7_ffff)
                | (if is_ampdu && count > 1 { 2 << 22 } else { 1 << 22 })
                | ((rate & 0x7) << 28),
        );
    }

    if is_ht != 0 {
        let ht_len = plcp_total_len.min(0xffff);
        let ht_sig = mcs
            | (is_ht40 << 7)
            | ((ht_len & 0xffff) << 8)
            | (1 << 24)
            | (1 << 25)
            | (1 << 26)
            | ((if is_ampdu { 1 } else { 0 }) << 27)
            | (is_short_gi << 31);
        mmio::write32(tx_ht_sig_addr(slot), ht_sig);
        if !IS_ESP32S3 {
            mmio::write32(
                tx_ht_unknown_addr(slot),
                (ht_len & 0xffff) | (if is_ampdu && count > 1 { 0x0009_0000 } else { 0x0005_0000 }),
            );
        }
    }

    let mut tx_cfg = mmio::read32(tx_config_addr(slot));
    tx_cfg &= 0xf000_0000;
    tx_cfg |= WIFI_TX_CONFIG_TX_EN_BIT
        | ((backoff_slots & 0x3ff) << WIFI_TX_CONFIG_BACKOFF_SHIFT)
        | WIFI_TX_CONFIG_DEFAULT_TIMEOUT;
    mmio::write32(tx_config_addr(slot), tx_cfg);
}

unsafe fn submit_tx_frames(
    frames: *const *mut rs_smart_frame_t,
    count: u8,
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    _tid: u8,
    raw_retries_limit: u8,
    tx_ctx: *mut c_void,
) -> bool {
    if frames.is_null() || count == 0 || (count as usize) > AMPDU_MAX_SUBFRAMES {
        return false;
    }

    for i in 0..(count as usize) {
        let f = *frames.add(i);
        if f.is_null()
            || (*f).payload.is_null()
            || (*f).payload_length == 0
            || (*f).payload_length > (*f).payload_size
            || (*f).payload_length > 4063
        {
            return false;
        }
        assert_dma_internal_ptr((*f).payload);
    }

    let mut retries_limit = if raw_retries_limit != 0 {
        raw_retries_limit
    } else {
        HW_DEFAULT_TX_RETRIES
    };
    if retries_limit > HW_MAX_TX_RETRIES {
        retries_limit = HW_MAX_TX_RETRIES;
    }

    let mut peer_mac = [0u8; 6];
    let f0 = &**frames;
    if f0.payload_length >= 10 {
        ptr::copy_nonoverlapping(f0.payload.add(4), peer_mac.as_mut_ptr(), 6);
    }

    let mut slot = TX_SLOT_CNT;
    TX_SLOTS_MUX.enter();
    let slots = &mut *TX_SLOTS.get();
    for i in 0..TX_SLOT_CNT {
        if !slots[i].in_use {
            slot = i;
            slots[i].in_use = true;
            slots[i].frame_count = count;
            for k in 0..AMPDU_MAX_SUBFRAMES {
                slots[i].frames[k] = if k < (count as usize) {
                    *frames.add(k)
                } else {
                    ptr::null_mut()
                };
            }
            slots[i].peer_mac = peer_mac;
            slots[i].rate = rate;
            slots[i].flags = flags;
            slots[i].crypto_key_slot = crypto_key_slot;
            slots[i].retries_limit = retries_limit;
            slots[i].retries_done = 0;
            slots[i].report_status = (flags & (RS_TX_FLAG_REPORT_STATUS as u8)) != 0;
            slots[i].tx_ctx = tx_ctx;
            slots[i].tx_start_us = platform::time_us();
            slots[i].coex_req_event = 0;
            slots[i].hw_armed = false;
            break;
        }
    }
    TX_SLOTS_MUX.exit();

    if slot == TX_SLOT_CNT {
        S_TX_SLOTS_FULL_COUNT.fetch_add(1, Ordering::Relaxed);
        return false;
    }

    let mut coex_req_evt: u8 = 0;
    platform::coex_tx_prepare(slot as u32, f0.payload, f0.payload_length, &mut coex_req_evt);
    if coex_req_evt != 0 {
        TX_SLOTS_MUX.enter();
        (*TX_SLOTS.get())[slot].coex_req_event = coex_req_evt;
        TX_SLOTS_MUX.exit();
    }

    program_tx_slot_hw(slot as u32, 3);

    TX_SLOTS_MUX.enter();
    mmio::write32(WIFI_TXQ_CLR_STATE_ERROR, tx_slot_err_mask(slot as u32));
    mmio::write32(WIFI_TXQ_CLR_STATE_COMPLETE, 1u32 << slot);
    let now = platform::time_us();
    (*TX_SLOTS.get())[slot].tx_start_us = now;
    (*TX_SLOTS.get())[slot].hw_armed = true;
    mmio::set_bits32(tx_plcp0_addr(slot as u32), 0xc000_0000);
    TX_SLOTS_MUX.exit();

    platform::csi_note_tx_us(now);
    TX_SUBMIT_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}

#[no_mangle]
pub unsafe extern "C" fn transmit_80211_frame(frame: *mut rs_smart_frame_t) -> bool {
    if frame.is_null() {
        return false;
    }
    let single = [frame];
    submit_tx_frames(
        single.as_ptr(),
        1,
        (*frame).rate,
        (*frame).flags,
        (*frame).crypto_key_slot,
        (*frame).tid,
        (*frame).tx_retries_limit,
        (*frame).tx_ctx,
    )
}

#[no_mangle]
pub unsafe extern "C" fn openmac_hw_transmit_ampdu_batch(
    batch: *const rs_tx_ampdu_batch_t,
) -> bool {
    if batch.is_null() || (*batch).count == 0 || ((*batch).count as usize) > AMPDU_MAX_SUBFRAMES {
        return false;
    }
    let b = &*batch;
    let flags = b.flags | (RS_TX_FLAG_AMPDU as u8);
    let mut retries_limit = HW_DEFAULT_TX_RETRIES;
    if !b.frames[0].is_null() && (*b.frames[0]).tx_retries_limit != 0 {
        retries_limit = (*b.frames[0]).tx_retries_limit;
    }

    if submit_tx_frames(
        b.frames.as_ptr(),
        b.count,
        b.rate,
        flags,
        b.crypto_key_slot,
        b.tid,
        retries_limit,
        b.tx_ctx,
    ) {
        return true;
    }

    for i in 0..(b.count as usize) {
        if !b.frames[i].is_null() {
            platform::c_recycle_tx_smart_frame(b.frames[i]);
        }
    }
    false
}

// ---------------------------------------------------------------------------
// MAC pause/resume & channel switching
// ---------------------------------------------------------------------------

unsafe fn deinit_mac() {
    if IS_ESP32S3 {
        mmio::set_bits32(MAC_CTRL_REG, 0x00ff_1000);
        while (mmio::read32(MAC_CTRL_REG) & 0x6000) != 0 {}
    } else {
        mmio::set_bits32(MAC_CTRL_REG, 0x17ff);
        while (mmio::read32(MAC_CTRL_REG) & 0x2000) != 0 {}
    }
}

unsafe fn init_mac() {
    if IS_ESP32S3 {
        mmio::clear_bits32(MAC_CTRL_REG, 0x00ff_1000);
    } else {
        mmio::clear_bits32(MAC_CTRL_REG, !0xffff_e800);
    }
}

pub unsafe fn change_channel_to_ex(primary_channel: u8, bw: rs_chan_bw_t) {
    if !validate_channel_bw(primary_channel, bw) {
        platform::log_msg(1, "ignoring invalid channel/bw");
        return;
    }

    let phy_bw: u8 = match bw {
        rs_chan_bw_t::RS_BW_40_ABOVE => 1,
        rs_chan_bw_t::RS_BW_40_BELOW => 0xff,
        _ => 0,
    };

    deinit_mac();

    if !S_HT40_CTRL_SAVED.load(Ordering::Relaxed) {
        S_HT40_CTRL_DEFAULT.store(
            mmio::read32(WIFI_MAC_HT40_CTRL) | WIFI_MAC_HT_MODE_BIT,
            Ordering::Relaxed,
        );
        S_HT40_CTRL_SAVED.store(true, Ordering::Relaxed);
    }
    let def = S_HT40_CTRL_DEFAULT.load(Ordering::Relaxed);
    let ht40_val = match bw {
        rs_chan_bw_t::RS_BW_20 => def,
        rs_chan_bw_t::RS_BW_40_ABOVE => (def | WIFI_MAC_HT40_EN_BIT) & !WIFI_MAC_HT40_SEC_BELOW_BIT,
        rs_chan_bw_t::RS_BW_40_BELOW => def | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT,
        #[allow(unreachable_patterns)]
        _ => def,
    };
    mmio::write32(WIFI_MAC_HT40_CTRL, ht40_val);

    platform::phy_set_chan_and_agc(primary_channel, phy_bw, init_mac);

    S_CURRENT_CHANNEL.store(primary_channel, Ordering::Relaxed);
    S_CURRENT_BW.store(bw as u8, Ordering::Relaxed);
    platform::coex_on_channel_change(primary_channel);
}

// ---------------------------------------------------------------------------
// TX completion & stuck-slot reclaim
// ---------------------------------------------------------------------------

unsafe fn release_and_report_tx_slot(snap: &TxHardwareSlot, acked: bool, retry_count: u8) {
    if snap.coex_req_event != 0 {
        platform::coex_tx_complete(snap.coex_req_event);
    }
    if snap.report_status {
        let st = rs_tx_status_t {
            peer_mac: snap.peer_mac,
            rate: snap.rate,
            flags: snap.flags,
            retry_count,
            acked,
            tx_ctx: snap.tx_ctx,
        };
        platform::c_post_tx_status(&st);
    }
    let n = (snap.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
    for i in 0..n {
        if !snap.frames[i].is_null() {
            platform::c_recycle_tx_smart_frame(snap.frames[i]);
        }
    }
}

static PWCTRL_CTR: AtomicU8 = AtomicU8::new(0);

pub unsafe fn process_tx_complete() {
    loop {
        let mask = mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK;
        if mask == 0 {
            break;
        }
        let slot = mask.trailing_zeros();
        mmio::set_bits32(WIFI_TXQ_CLR_STATE_COMPLETE, 1u32 << slot);

        let err = mmio::read32(WIFI_TXQ_GET_STATE_ERROR);
        let slot_err_mask = tx_slot_err_mask(slot);
        let slot_had_err = (err & slot_err_mask) != 0;
        if slot_had_err {
            mmio::write32(WIFI_TXQ_CLR_STATE_ERROR, slot_err_mask);
        }

        if (slot as usize) < TX_SLOT_CNT {
            let pmd = mmio::read32(tx_pmd_addr(slot));
            let pmd_status = mac_tx_pmd_status(pmd);
            let mut snap = TxHardwareSlot::zeroed();
            let mut done_frames = [ptr::null_mut::<rs_smart_frame_t>(); AMPDU_MAX_SUBFRAMES];
            let mut done_count: usize = 0;
            let mut had_frame = false;
            let mut retrying = false;
            let mut ack_failed = false;

            TX_SLOTS_MUX.enter();
            let sl = &mut (*TX_SLOTS.get())[slot as usize];
            if sl.in_use && sl.hw_armed {
                let no_ack = (sl.flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;
                let is_ampdu_slot =
                    sl.frame_count > 1 || (sl.flags & (RS_TX_FLAG_AMPDU as u8)) != 0;
                let mut tx_failed = slot_had_err || (!no_ack && pmd_status != 0);

                let mut ba_partial_retry = false;
                if !tx_failed && !no_ack && is_ampdu_slot && sl.frame_count > 0 {
                    let ba_hdr = mmio::read32(tx_ba_hdr_addr(slot));
                    let ba_bm0 = mmio::read32(tx_ba_bm0_addr(slot));
                    let ba_bm1 = mmio::read32(tx_ba_bm1_addr(slot));
                    let ba_bm = ((ba_bm1 as u64) << 32) | (ba_bm0 as u64);
                    let ba_ssn = (ba_hdr & 0x0fff) as u16;

                    if ba_bm != 0 {
                        let mut keep_cnt: usize = 0;
                        let mut keep_frames =
                            [ptr::null_mut::<rs_smart_frame_t>(); AMPDU_MAX_SUBFRAMES];
                        let n = (sl.frame_count as usize).min(AMPDU_MAX_SUBFRAMES);
                        for i in 0..n {
                            let f = sl.frames[i];
                            let mut sub_acked = true;
                            if !f.is_null() && !(*f).payload.is_null() && (*f).payload_length >= 24
                            {
                                let seq_raw = (*(*f).payload.add(22) as u16)
                                    | ((*(*f).payload.add(23) as u16) << 8);
                                let seq = seq_raw >> 4;
                                let diff = seq.wrapping_sub(ba_ssn) & 0x0fff;
                                if diff < 64 {
                                    sub_acked = ((ba_bm >> diff) & 1) != 0;
                                } else {
                                    let behind = ba_ssn.wrapping_sub(seq) & 0x0fff;
                                    sub_acked = behind > 0 && behind < 2048;
                                }
                            }
                            if sub_acked {
                                done_frames[done_count] = f;
                                done_count += 1;
                            } else {
                                keep_frames[keep_cnt] = f;
                                keep_cnt += 1;
                            }
                        }

                        if keep_cnt > 0 {
                            if sl.retries_done < sl.retries_limit {
                                ba_partial_retry = true;
                                sl.frame_count = keep_cnt as u8;
                                for k in 0..AMPDU_MAX_SUBFRAMES {
                                    sl.frames[k] = if k < keep_cnt {
                                        keep_frames[k]
                                    } else {
                                        ptr::null_mut()
                                    };
                                }
                            } else {
                                done_count = 0;
                                tx_failed = true;
                            }
                        } else {
                            done_count = 0;
                        }
                    }
                }

                if (tx_failed && !slot_had_err && !no_ack && sl.retries_done < sl.retries_limit)
                    || ba_partial_retry
                {
                    sl.retries_done += 1;
                    let cw_exp = ((sl.retries_done as u32) + 3).min(8);
                    let cw_mask = (1u32 << cw_exp) - 1;
                    let backoff = ((platform::time_us() as u32)
                        ^ (slot * 37)
                        ^ ((sl.retries_done as u32) * 13))
                        & cw_mask;
                    if ba_partial_retry {
                        S_TX_BA_RETRY_COUNT.fetch_add(1, Ordering::Relaxed);
                        program_tx_slot_hw(slot, backoff);
                    } else {
                        let cfg = mmio::read32(tx_config_addr(slot));
                        let cfg = (cfg & !WIFI_TX_CONFIG_BACKOFF_MASK)
                            | ((backoff & 0x3ff) << WIFI_TX_CONFIG_BACKOFF_SHIFT);
                        mmio::write32(tx_config_addr(slot), cfg);
                    }
                    sl.tx_start_us = platform::time_us();
                    mmio::set_bits32(tx_plcp0_addr(slot), 0xc000_0000);
                    retrying = true;
                } else {
                    ack_failed = tx_failed;
                    snap = *sl;
                    had_frame = snap.frame_count > 0;
                    sl.in_use = false;
                    sl.hw_armed = false;
                    sl.frame_count = 0;
                    sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
                    sl.tx_start_us = 0;
                    sl.coex_req_event = 0;
                    sl.report_status = false;
                    sl.tx_ctx = ptr::null_mut();
                }
            }
            TX_SLOTS_MUX.exit();

            for i in 0..done_count {
                if !done_frames[i].is_null() {
                    platform::c_recycle_tx_smart_frame(done_frames[i]);
                }
            }

            if retrying {
                continue;
            }

            if had_frame {
                TX_COMPLETE_COUNT.fetch_add(1, Ordering::Relaxed);
                let no_ack = (snap.flags & (RS_TX_FLAG_NO_ACK as u8)) != 0;
                let acked = !ack_failed && !no_ack;
                release_and_report_tx_slot(&snap, acked, snap.retries_done);
            }
        }

        let ctr = PWCTRL_CTR.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if (ctr & 0x3) == 0 {
            platform::tx_pwctrl_background(1, 0);
        }
    }
}

pub unsafe fn reclaim_tx_errors_and_timeouts(_force_err_check: bool) {
    let err = mmio::read32(WIFI_TXQ_GET_STATE_ERROR);
    let complete_mask = mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK;
    let now_us = platform::time_us();

    for slot in 0..(TX_SLOT_CNT as u32) {
        let slot_bit = 1u32 << slot;
        let slot_err_mask = tx_slot_err_mask(slot);
        if (complete_mask & slot_bit) != 0 {
            continue;
        }

        let mut snap = TxHardwareSlot::zeroed();
        let mut timed_out = false;
        let mut hw_err_idle = false;
        let mut had_frame = false;

        TX_SLOTS_MUX.enter();
        let sl = &mut (*TX_SLOTS.get())[slot as usize];
        if sl.in_use && sl.hw_armed {
            let age_us = now_us - sl.tx_start_us;
            let plcp_idle = (mmio::read32(tx_plcp0_addr(slot)) & 0xc000_0000) == 0;

            if ((err & slot_err_mask) != 0 && (plcp_idle || (err & (1u32 << (16 + slot))) != 0))
                || (err != 0 && age_us > 10_000 && plcp_idle)
            {
                hw_err_idle = true;
            } else if age_us > TX_SLOT_TIMEOUT_US {
                timed_out = true;
            }

            if timed_out || hw_err_idle {
                mmio::clear_bits32(tx_plcp0_addr(slot), 0xc000_0000);
                mmio::write32(WIFI_TXQ_CLR_STATE_ERROR, slot_err_mask);
                snap = *sl;
                had_frame = snap.frame_count > 0;
                sl.in_use = false;
                sl.hw_armed = false;
                sl.frame_count = 0;
                sl.frames = [ptr::null_mut(); AMPDU_MAX_SUBFRAMES];
                sl.tx_start_us = 0;
                sl.coex_req_event = 0;
                sl.report_status = false;
                sl.tx_ctx = ptr::null_mut();
            }
        } else if !sl.in_use && (err & slot_err_mask) != 0 {
            mmio::write32(WIFI_TXQ_CLR_STATE_ERROR, slot_err_mask);
        }
        TX_SLOTS_MUX.exit();

        if had_frame {
            let cnt = TX_TIMEOUT_RECLAIM_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
            if cnt <= 3 || (cnt % 50) == 0 {
                platform::log_msg(
                    2,
                    if timed_out {
                        "reclaimed stuck tx slot (timeout)"
                    } else {
                        "reclaimed stuck tx slot (hw_err)"
                    },
                );
            }
            release_and_report_tx_slot(&snap, false, snap.retries_limit);
        } else if snap.coex_req_event != 0 {
            platform::coex_tx_complete(snap.coex_req_event);
        }
    }
}

// ---------------------------------------------------------------------------
// Wi-Fi MAC ISR & RX DMA ring
// ---------------------------------------------------------------------------

#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
pub unsafe extern "C" fn wifi_interrupt_handler(_args: *mut c_void) {
    INTERRUPT_COUNT.fetch_add(1, Ordering::Relaxed);

    let mut cause = mmio::read32(WIFI_DMA_INT_STATUS);
    let pwr_cause = mmio::read32(WIFI_PWR_INT_STATUS);
    if pwr_cause != 0 {
        mmio::write32(WIFI_PWR_INT_CLR, pwr_cause);
    }
    if cause == 0 {
        return;
    }
    mmio::write32(WIFI_DMA_INT_CLR, cause);

    if IS_ESP32S3 && (cause & (1 << 3)) != 0 {
        platform::csi_isr_latch_rx_gain();
        cause &= !(1 << 3);
        if cause == 0 {
            return;
        }
    }

    let rx_sem = *RX_QUEUE_RESOURCES.get();
    if platform::sem_take_from_isr(rx_sem, ptr::null_mut()) {
        let queue_entry = HardwareQueueEntry {
            entry_type: HardwareQueueEntryType::Rx,
            content: HardwareQueueContent {
                rx: RxQueueEntry {
                    interrupt_received: cause,
                },
            },
        };
        let mut hptw: i32 = 0;
        let q = *HARDWARE_EVENT_QUEUE.get();
        if !platform::queue_send_from_isr(
            q,
            &queue_entry as *const HardwareQueueEntry as *const c_void,
            &mut hptw,
        ) {
            let _ = platform::sem_give_from_isr(rx_sem, &mut hptw);
        }
        platform::yield_from_isr(hptw);
    }
}

pub unsafe fn setup_interrupt() {
    platform::setup_wifi_interrupt(wifi_interrupt_handler);
}

#[inline(always)]
unsafe fn set_rx_base_address(item: *mut dma_list_item) {
    mmio::write32(WIFI_BASE_RX_DSCR, item as usize as u32);
}

#[inline(always)]
unsafe fn update_rx_chain() {
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x1);
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    while (mmio::read32(WIFI_MAC_BITMASK_084) & 0x1) != 0 {}
    #[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x1);
}

unsafe fn setup_rx_chain() {
    let mut prev: *mut dma_list_item = ptr::null_mut();
    RX_CHAIN_MUX.enter();
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    *RX_CHAIN_BEGIN.get() = ptr::null_mut();
    *RX_CHAIN_LAST.get() = ptr::null_mut();

    for _ in 0..RX_BUFFER_AMOUNT {
        let item = platform::dma_malloc(core::mem::size_of::<dma_list_item>()) as *mut dma_list_item;
        assert_dma_internal_ptr(item);

        let packet = platform::dma_malloc(RX_BUFFER_SIZE);
        assert_dma_internal_ptr(packet);

        ptr::write_bytes(item, 0, 1);
        (*item).set_has_data(0);
        (*item).set_owner(1);
        (*item).set_size(RX_BUFFER_SIZE as u16);
        (*item).set_length(RX_BUFFER_SIZE as u16);
        (*item).packet = packet as *mut wifi_promiscuous_pkt_openmac_t;
        (*item).next = prev;
        prev = item;
        if (*RX_CHAIN_LAST.get()).is_null() {
            *RX_CHAIN_LAST.get() = item;
        }
    }
    *RX_CHAIN_BEGIN.get() = prev;
    set_rx_base_address(prev);
    update_rx_chain();
    RX_CHAIN_MUX.exit();
}

pub unsafe fn recover_rx_chain() {
    RX_CHAIN_MUX.enter();
    mmio::clear_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() {
        set_rx_base_address(begin);
        update_rx_chain();
        mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    }
    RX_CHAIN_MUX.exit();
}

#[cfg_attr(any(target_arch = "xtensa", target_os = "none"), no_mangle)]
pub unsafe extern "C" fn rs_recycle_dma_item(item: *mut dma_list_item) {
    if item.is_null() {
        return;
    }
    let sz = (*item).size();
    (*item).set_length(sz);
    (*item).set_has_data(0);
    (*item).set_owner(1);
    (*item).next = ptr::null_mut();

    RX_CHAIN_MUX.enter();
    let begin = *RX_CHAIN_BEGIN.get();
    if !begin.is_null() {
        let last = *RX_CHAIN_LAST.get();
        (*last).next = item;
        update_rx_chain();
        if mmio::read32(WIFI_NEXT_RX_DSCR) == WIFI_NEXT_RX_DSCR_IDLE {
            let last_dscr: *mut dma_list_item = if IS_ESP32S3 {
                let last_off = mmio::read32(WIFI_LAST_RX_DSCR) & 0x000f_ffff;
                if last_off != 0 {
                    ((mmio::read32(WIFI_RX_DSCR_UPPER_BITS) & 0xfff0_0000) | last_off) as usize
                        as *mut dma_list_item
                } else {
                    ptr::null_mut()
                }
            } else {
                mmio::read32(WIFI_LAST_RX_DSCR) as usize as *mut dma_list_item
            };

            if last_dscr.is_null() {
                set_rx_base_address(begin);
            } else if item != last_dscr {
                if !(*last_dscr).next.is_null() {
                    set_rx_base_address((*last_dscr).next);
                } else {
                    set_rx_base_address(item);
                }
            }
        }
        *RX_CHAIN_LAST.get() = item;
    } else {
        *RX_CHAIN_BEGIN.get() = item;
        *RX_CHAIN_LAST.get() = item;
        set_rx_base_address(item);
        update_rx_chain();
        mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    }
    RX_CHAIN_MUX.exit();
}

pub unsafe fn should_accept_rx_frame(pkt: *const wifi_promiscuous_pkt_openmac_t) -> bool {
    if pkt.is_null() || (*pkt).rx_ctrl.sig_len() < 24 {
        return false;
    }

    let pl = (*pkt).payload.as_ptr();
    let sig_len = (*pkt).rx_ctrl.sig_len() as u16;
    let fc0 = *pl;
    let fc1 = *pl.add(1);
    let ftype = (fc0 >> 2) & 0x03;
    let stype = (fc0 >> 4) & 0x0f;
    let to_from_ds = fc1 & 0x03;
    let ra = core::slice::from_raw_parts(pl.add(4), 6);

    let is_mc = (ra[0] & 0x01) != 0;
    let ra_match_1 = ra == &*ptr::addr_of!(iface_1_mac_addr);
    let ra_match_2 = ra == &*ptr::addr_of!(iface_2_mac_addr);
    let mode = openmac_hw_get_operating_mode();

    let ra_ok = match mode {
        rs_operating_mode_t::RS_MODE_MESH | rs_operating_mode_t::RS_MODE_STA => {
            is_mc || ra_match_1
        }
        _ => is_mc || ra_match_1 || ra_match_2,
    };

    if !ra_ok {
        return false;
    }

    if ftype == 1 {
        if stype == 8 || stype == 9 {
            return sig_len >= 24 && !is_mc;
        }
        return false;
    }

    if sig_len < 28 {
        return false;
    }

    if ftype == 0 {
        return true;
    }

    if ftype == 2 {
        if mode == rs_operating_mode_t::RS_MODE_MESH {
            if is_mc {
                return to_from_ds == 0x02 || to_from_ds == 0x03;
            }
            return to_from_ds == 0x03;
        }
        return to_from_ds != 0x03;
    }

    false
}

pub unsafe fn handle_rx_messages() {
    let mut received = 0usize;
    while received < RX_BUFFER_AMOUNT {
        let mut current: *mut dma_list_item = ptr::null_mut();
        RX_CHAIN_MUX.enter();
        let begin = *RX_CHAIN_BEGIN.get();
        if !begin.is_null() && (*begin).has_data() != 0 {
            current = begin;
            let next = (*current).next;
            *RX_CHAIN_BEGIN.get() = next;
            if next.is_null() {
                *RX_CHAIN_LAST.get() = ptr::null_mut();
            }
            (*current).next = ptr::null_mut();
        }
        RX_CHAIN_MUX.exit();

        if current.is_null() {
            break;
        }
        received += 1;

        platform::csi_process_rx_dma_item(
            current,
            S_CURRENT_CHANNEL.load(Ordering::Relaxed),
            bw_from_u8(S_CURRENT_BW.load(Ordering::Relaxed)),
        );

        if !should_accept_rx_frame((*current).packet) {
            rs_recycle_dma_item(current);
            continue;
        }

        RX_FRAME_COUNT.fetch_add(1, Ordering::Relaxed);
        platform::c_hand_rx_to_mac_stack(current);
    }
}

// ---------------------------------------------------------------------------
// Hardware MAC / BSSID / RX policy filters
// ---------------------------------------------------------------------------

unsafe fn set_enable_mac_addr_filter(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let addr = WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + 8 * (slot as u32);
    if enable {
        mmio::set_bits32(addr, 0x1_0000);
    } else {
        mmio::clear_bits32(addr, 0x1_0000);
    }
}

unsafe fn set_mac_addr_filter(slot: u8, addr: *const u8) {
    assert!(slot <= 1);
    assert!(!addr.is_null());
    let a = core::slice::from_raw_parts(addr, 6);
    let s = slot as u32;
    mmio::write32(
        WIFI_MAC_ADDR_SLOT_0 + s * 8,
        (a[0] as u32) | ((a[1] as u32) << 8) | ((a[2] as u32) << 16) | ((a[3] as u32) << 24),
    );
    mmio::write32(
        WIFI_MAC_ADDR_SLOT_0 + s * 8 + 4,
        (a[4] as u32) | ((a[5] as u32) << 8),
    );
    mmio::write32(WIFI_MAC_ADDR_SLOT_0 + s * 8 + 32, !0u32);
    mmio::set_bits32(WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + s * 8, 0xffff);
}

unsafe fn set_enable_bssid_filter(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let reg = WIFI_BSSID_FILTER_ADDR_SLOT_0 + ((slot as u32) * 2 + 9) * 4;
    if enable {
        mmio::set_bits32(reg, 0x1_0000);
    } else {
        mmio::clear_bits32(reg, 0x1_0000);
    }
}

#[no_mangle]
pub unsafe extern "C" fn set_bssid_filter(slot: u8, addr: *const u8) {
    assert!(slot <= 1);
    assert!(!addr.is_null());
    let a = core::slice::from_raw_parts(addr, 6);
    let base = WIFI_BSSID_FILTER_ADDR_SLOT_0 + (slot as u32) * 8;
    mmio::clear_bits32(base + 36, 0x1_0000);
    mmio::write32(
        base,
        (a[0] as u32) | ((a[1] as u32) << 8) | ((a[2] as u32) << 16) | ((a[3] as u32) << 24),
    );
    mmio::write32(base + 4, (a[4] as u32) | ((a[5] as u32) << 8));
    mmio::write32(base + 32, !0u32);
    mmio::write32(base + 36, 0xffff);
    mmio::set_bits32(base + 36, 0x1_0000);
}

#[no_mangle]
pub unsafe extern "C" fn set_some_kind_of_rx_policy(slot: u8, enable: bool) {
    assert!(slot <= 1);
    let reg = WIFI_RX_POLICY_SLOT_0 + 4 * (slot as u32);
    if enable {
        mmio::set_bits32(reg, 0x110);
    } else {
        mmio::clear_bits32(reg, 0x110);
    }
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_scanning_mode(interface: u8, own_mac: *const u8) {
    if interface >= NUM_VIFS || own_mac.is_null() {
        return;
    }
    if openmac_hw_get_operating_mode() != rs_operating_mode_t::RS_MODE_MESH {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, true);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_client_mode(
    interface: u8,
    own_mac: *const u8,
    bssid: *const u8,
) {
    if interface >= NUM_VIFS || own_mac.is_null() || bssid.is_null() {
        return;
    }
    if openmac_hw_get_operating_mode() != rs_operating_mode_t::RS_MODE_MESH {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, bssid);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, false);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_ap_mode(interface: u8, bssid: *const u8) {
    if interface >= NUM_VIFS || bssid.is_null() {
        return;
    }
    if openmac_hw_get_operating_mode() != rs_operating_mode_t::RS_MODE_MESH {
        mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, bssid);
    set_bssid_filter(interface, bssid);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    set_some_kind_of_rx_policy(interface, false);

    hal_mac_tsf_reset_openmac(1);
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn filters_set_mesh_mode(interface: u8, own_mac: *const u8) {
    if interface >= NUM_VIFS || own_mac.is_null() {
        return;
    }
    S_RX_BA_IF_IDX.store(interface & 0x03, Ordering::Relaxed);
    set_mac_addr_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    mmio::clear_bits32(WIFI_RX_POLICY_SLOT_0 + 4 * (interface as u32), 0x02);
    set_some_kind_of_rx_policy(interface, true);
    mmio::set_bits32(WIFI_RX_SNIFFER_CTRL, 1 << 15);
    mmio::clear_bits32(WIFI_RX_SNIFFER_CTRL, 0x0f);
    mmio::set_bits32(WIFI_RX_SNIFFER_CTRL, 0xe0);
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
}

// ---------------------------------------------------------------------------
// Main hardware FreeRTOS task
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "C" fn wifi_hardware_task(_pv_arguments: *mut c_void) {
    let init_channel: u8 = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;

    let q = platform::queue_create(
        (RX_BUFFER_AMOUNT + 16) as u32,
        core::mem::size_of::<HardwareQueueEntry>() as u32,
    );
    assert!(!q.is_null());
    *HARDWARE_EVENT_QUEUE.get() = q;

    let rx_sem = platform::sem_create_counting(RX_BUFFER_AMOUNT as u32, RX_BUFFER_AMOUNT as u32);
    assert!(!rx_sem.is_null());
    *RX_QUEUE_RESOURCES.get() = rx_sem;

    let tx_sem = platform::sem_create_counting(16, 16);
    assert!(!tx_sem.is_null());
    *TX_QUEUE_RESOURCES.get() = tx_sem;

    setup_tx_ampdu_stage();

    hwinit();
    platform::coex_init(init_channel);
    setup_interrupt();
    setup_rx_chain();

    set_enable_mac_addr_filter(0, false);
    set_enable_bssid_filter(0, false);
    set_enable_mac_addr_filter(1, false);
    set_enable_bssid_filter(1, false);
    set_some_kind_of_rx_policy(0, false);
    set_some_kind_of_rx_policy(1, false);

    change_channel_to_ex(init_channel, rs_chan_bw_t::RS_BW_20);
    mmio::set_bits32(WIFI_MAC_BITMASK_084, 0x8000_0000);
    S_HW_READY.store(true, Ordering::Release);

    platform::log_msg(3, "Wi-Fi hardware ready");
    platform::start_mac_task();

    let mut last_stats_us = platform::time_us();

    loop {
        let mut queue_entry = HardwareQueueEntry::zeroed(HardwareQueueEntryType::Rx);
        if platform::queue_receive(
            q,
            &mut queue_entry as *mut HardwareQueueEntry as *mut c_void,
            platform::ms_to_ticks(50),
        ) {
            match queue_entry.entry_type {
                HardwareQueueEntryType::Rx => {
                    let cause = queue_entry.content.rx.interrupt_received;
                    if (cause & 0x60_0000) != 0 {
                        platform::log_msg(1, "fatal MAC DMA error, recovering RX chain");
                        recover_rx_chain();
                    }
                    if (cause & 0x0100_4024) != 0 {
                        handle_rx_messages();
                    }
                    if (cause & (0x80 | 0x8_0000 | 0x100)) != 0 {
                        process_tx_complete();
                    }
                    if (cause & (0x8_0000 | 0x100)) != 0 {
                        reclaim_tx_errors_and_timeouts(true);
                    }
                    let _ = platform::sem_give(rx_sem);
                }
                HardwareQueueEntryType::Tx => {
                    let _ = platform::sem_give(tx_sem);
                }
                HardwareQueueEntryType::ChangeChannel => {
                    let cc = queue_entry.content.change_channel;
                    change_channel_to_ex(cc.channel, cc.bw);
                }
                HardwareQueueEntryType::TxPwctrl => {
                    platform::tx_pwctrl_background(1, 0);
                }
                HardwareQueueEntryType::CoexStart => {
                    platform::coex_handle_start_event();
                }
                HardwareQueueEntryType::CoexSchm => {
                    platform::coex_handle_schm_event();
                }
                HardwareQueueEntryType::CoexTbtt => {
                    platform::coex_handle_tbtt_event();
                }
                HardwareQueueEntryType::CoexStatus => {
                    platform::coex_handle_status_event(queue_entry.content.coex_status.connected);
                }
            }
        } else {
            if (mmio::read32(WIFI_TXQ_GET_STATE_COMPLETE) & TX_SLOT_MASK) != 0 {
                process_tx_complete();
            }
            reclaim_tx_errors_and_timeouts(false);
        }

        let now_us = platform::time_us();
        platform::coex_watchdog_tick(now_us);
        if now_us - last_stats_us >= 5_000_000 {
            last_stats_us = now_us;
        }
    }
}

// ---------------------------------------------------------------------------
// Host test inspection helpers
// ---------------------------------------------------------------------------

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub mod host_test {
    use super::*;

    pub unsafe fn init_event_queue(cap: u32) {
        let q = platform::queue_create(cap, core::mem::size_of::<HardwareQueueEntry>() as u32);
        *HARDWARE_EVENT_QUEUE.get() = q;
    }

    pub unsafe fn pop_event_queue() -> Option<HardwareQueueEntry> {
        let q = *HARDWARE_EVENT_QUEUE.get();
        let mut entry = HardwareQueueEntry::zeroed(HardwareQueueEntryType::Rx);
        if platform::queue_receive(q, &mut entry as *mut HardwareQueueEntry as *mut c_void, 0) {
            Some(entry)
        } else {
            None
        }
    }

    pub unsafe fn reset_crypto_state() {
        *S_HW_CRYPTO_SLOTS.get() = [HwCryptoSlotEntry::zeroed(); HW_CRYPTO_MAX_SLOTS];
        *S_HW_CRYPTO_ACTIVE_MASK.get() = 0;
    }

    pub unsafe fn reset_ba_state() {
        *S_BA_RX_SESSIONS.get() = [HwBaRxSession::zeroed(); HW_BA_RX_MAX_SESSIONS];
        *S_BA_RX_ACTIVE_COUNT.get() = 0;
    }

    pub unsafe fn ba_rx_active_count() -> u8 {
        *S_BA_RX_ACTIVE_COUNT.get()
    }

    pub unsafe fn ba_rx_session(idx: usize) -> HwBaRxSession {
        (*S_BA_RX_SESSIONS.get())[idx]
    }

    pub fn reset_ht40_saved() {
        S_HT40_CTRL_SAVED.store(false, Ordering::Relaxed);
        S_HT40_CTRL_DEFAULT.store(0, Ordering::Relaxed);
    }
}
