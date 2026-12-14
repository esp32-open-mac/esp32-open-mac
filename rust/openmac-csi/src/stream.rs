//! Pure-Rust replacement for `main/aquila_stream.c` (AQCI v1.1 wire encoder, rate limiter, UDP streamer).

use core::ptr;

use crate::csi::openmac_csi_packet_t;

pub const AQCI_WIRE_MAJOR: u8 = 1;
pub const AQCI_WIRE_MINOR_DIRECTED: u8 = 1;
pub const AQCI_MSG_TYPE_CSI: u8 = 1;
pub const AQCI_SC_FORMAT_INT8_IQ: u8 = 1;
pub const AQCI_BAND_2G4: u8 = 0;
pub const AQCI_FLAG_FIRST_WORD_INV: u8 = 0x01;
pub const AQCI_FLAG_LOOP_CCW: u8 = 0x02;

pub const AQCI_HEADER_LEN: usize = 16;
pub const AQCI_BODY_FIXED_LEN: usize = 28;
pub const AQCI_PREFIX_LEN: usize = AQCI_HEADER_LEN + AQCI_BODY_FIXED_LEN;
pub const AQCI_DIRECTED_TRAILER_LEN: usize = 16;
pub const AQCI_MAX_DATAGRAM_LEN: usize = 1472;
pub const AQCI_MAX_DIRECTED_SC: u16 = 706;
pub const AQCI_DEFAULT_UDP_PORT: u16 = 9100;

pub const AQUILA_RL_MAX_PEERS: usize = 8;
pub const AQUILA_DEFAULT_PEER_MIN_US: u32 = 40_000;
pub const AQUILA_DEFAULT_GLOBAL_MIN_US: u32 = 15_000;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum aquila_sweep_mode_t {
    AQUILA_SWEEP_OFF = 0,
    AQUILA_SWEEP_HT20 = 1,
    AQUILA_SWEEP_HT40 = 2,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum aquila_filter_mode_t {
    AQUILA_FILTER_ALL = 0,
    AQUILA_FILTER_HT = 1,
    AQUILA_FILTER_PROBE = 2,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct aquila_aqci_v11_frame_t {
    pub node_id: u16,
    pub boot_epoch: u16,
    pub sequence: u64,
    pub device_time_us: u64,
    pub band: u8,
    pub channel: u8,
    pub bandwidth_mhz: u8,
    pub subcarrier_offset: i16,
    pub n_subcarriers: u16,
    pub rssi_dbm: i8,
    pub noise_floor_dbm: i8,
    pub phy_flags: u16,
    pub first_word_invalid: bool,
    pub loop_ccw: bool,
    pub i_q: *const i8,
    pub tx_node_id: u16,
    pub rx_gain_db_q4: i16,
    pub cfo_hz: i32,
    pub relay_turnaround_us: u32,
    pub sweep_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct aquila_rl_entry_t {
    pub tx_node_id: u16,
    pub last_sent_us: i64,
    pub used: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct aquila_rate_limiter_t {
    pub peers: [aquila_rl_entry_t; AQUILA_RL_MAX_PEERS],
    pub last_global_us: i64,
    pub peer_min_us: u32,
    pub global_min_us: u32,
}

#[inline(always)]
unsafe fn write_le16(dst: *mut u8, v: u16) {
    let b = v.to_le_bytes();
    ptr::copy_nonoverlapping(b.as_ptr(), dst, 2);
}

#[inline(always)]
unsafe fn write_le32(dst: *mut u8, v: u32) {
    let b = v.to_le_bytes();
    ptr::copy_nonoverlapping(b.as_ptr(), dst, 4);
}

#[inline(always)]
unsafe fn write_le64(dst: *mut u8, v: u64) {
    let b = v.to_le_bytes();
    ptr::copy_nonoverlapping(b.as_ptr(), dst, 8);
}

#[no_mangle]
pub unsafe extern "C" fn aquila_node_id_from_mac(mac: *const u8) -> u16 {
    if mac.is_null() {
        return 0;
    }
    ((*mac.add(4) as u16) << 8) | (*mac.add(5) as u16)
}

#[no_mangle]
pub unsafe extern "C" fn aquila_encode_aqci_v11(
    frame: *const aquila_aqci_v11_frame_t,
    out_buf: *mut u8,
    out_cap: usize,
) -> usize {
    if frame.is_null() || out_buf.is_null() {
        return 0;
    }
    let f = &*frame;
    if f.i_q.is_null() || f.n_subcarriers == 0 {
        return 0;
    }

    let n = f.n_subcarriers.min(AQCI_MAX_DIRECTED_SC);
    let iq_bytes = (n as usize) * 2;
    let payload_len = AQCI_BODY_FIXED_LEN + iq_bytes;
    let total_len = AQCI_HEADER_LEN + payload_len + AQCI_DIRECTED_TRAILER_LEN;
    if total_len > out_cap || total_len > AQCI_MAX_DATAGRAM_LEN {
        return 0;
    }

    *out_buf.add(0) = b'A';
    *out_buf.add(1) = b'Q';
    *out_buf.add(2) = b'C';
    *out_buf.add(3) = b'I';
    *out_buf.add(4) = AQCI_WIRE_MAJOR;
    *out_buf.add(5) = AQCI_WIRE_MINOR_DIRECTED;
    *out_buf.add(6) = AQCI_MSG_TYPE_CSI;
    *out_buf.add(7) = AQCI_SC_FORMAT_INT8_IQ;
    write_le16(out_buf.add(8), f.node_id);
    write_le16(out_buf.add(10), payload_len as u16);
    *out_buf.add(12) = f.band;
    *out_buf.add(13) = f.channel;
    *out_buf.add(14) = f.bandwidth_mhz;
    let mut flags = 0u8;
    if f.first_word_invalid {
        flags |= AQCI_FLAG_FIRST_WORD_INV;
    }
    if f.loop_ccw {
        flags |= AQCI_FLAG_LOOP_CCW;
    }
    *out_buf.add(15) = flags;

    write_le64(out_buf.add(16), f.sequence);
    write_le64(out_buf.add(24), f.device_time_us);
    write_le16(out_buf.add(32), f.boot_epoch);
    write_le16(out_buf.add(34), f.subcarrier_offset as u16);
    write_le16(out_buf.add(36), n);
    *out_buf.add(38) = f.rssi_dbm as u8;
    *out_buf.add(39) = f.noise_floor_dbm as u8;
    write_le16(out_buf.add(40), f.phy_flags);
    write_le16(out_buf.add(42), 0);

    ptr::copy_nonoverlapping(f.i_q as *const u8, out_buf.add(AQCI_PREFIX_LEN), iq_bytes);

    let tr = out_buf.add(AQCI_PREFIX_LEN + iq_bytes);
    write_le16(tr.add(0), f.tx_node_id);
    write_le16(tr.add(2), f.rx_gain_db_q4 as u16);
    write_le32(tr.add(4), f.cfo_hz as u32);
    write_le32(tr.add(8), f.relay_turnaround_us);
    write_le32(tr.add(12), f.sweep_id);

    total_len
}

#[no_mangle]
pub unsafe extern "C" fn aquila_select_csi_slice(
    pkt: *const openmac_csi_packet_t,
    out_iq: *mut *const i8,
    out_n_sc: *mut u16,
    out_sc_offset: *mut i16,
    out_bw_mhz: *mut u8,
) {
    if pkt.is_null() || (*pkt).csi_len < 2 {
        if !out_iq.is_null() { *out_iq = ptr::null(); }
        if !out_n_sc.is_null() { *out_n_sc = 0; }
        if !out_sc_offset.is_null() { *out_sc_offset = 0; }
        if !out_bw_mhz.is_null() { *out_bw_mhz = 20; }
        return;
    }
    let p = &*pkt;
    let mut iq = p.csi_buf.as_ptr();
    let mut n_sc = p.csi_len / 2;
    let mut sc_off = -((n_sc / 2) as i16);
    let mut bw_mhz = if p.cwb { 40u8 } else { 20u8 };

    if p.sig_mode == 1 && p.cwb {
        if p.csi_len >= 384 {
            iq = p.csi_buf.as_ptr().add(128);
            n_sc = 128;
            sc_off = -64;
            bw_mhz = 40;
        } else if p.csi_len == 256 {
            iq = p.csi_buf.as_ptr();
            n_sc = 128;
            sc_off = -64;
            bw_mhz = 40;
        }
    } else if p.sig_mode == 1 && !p.cwb {
        if p.csi_len >= 256 {
            iq = p.csi_buf.as_ptr().add(128);
            n_sc = 64;
            sc_off = -32;
            bw_mhz = 20;
        } else if p.csi_len == 128 {
            iq = p.csi_buf.as_ptr();
            n_sc = 64;
            sc_off = -32;
            bw_mhz = 20;
        }
    } else if p.csi_len == 128 {
        iq = p.csi_buf.as_ptr();
        n_sc = 64;
        sc_off = -32;
        bw_mhz = 20;
    }

    if !out_iq.is_null() { *out_iq = iq; }
    if !out_n_sc.is_null() { *out_n_sc = n_sc; }
    if !out_sc_offset.is_null() { *out_sc_offset = sc_off; }
    if !out_bw_mhz.is_null() { *out_bw_mhz = bw_mhz; }
}

#[no_mangle]
pub unsafe extern "C" fn aquila_rl_init(
    rl: *mut aquila_rate_limiter_t,
    peer_min_us: u32,
    global_min_us: u32,
) {
    if rl.is_null() {
        return;
    }
    *rl = aquila_rate_limiter_t::default();
    (*rl).peer_min_us = peer_min_us;
    (*rl).global_min_us = global_min_us;
}

#[no_mangle]
pub unsafe extern "C" fn aquila_rl_allow(
    rl: *mut aquila_rate_limiter_t,
    tx_node_id: u16,
    now_us: i64,
) -> bool {
    if rl.is_null() {
        return true;
    }
    let rl = &mut *rl;
    if rl.global_min_us > 0
        && rl.last_global_us > 0
        && (now_us - rl.last_global_us) < (rl.global_min_us as i64)
    {
        return false;
    }

    let mut free_idx: Option<usize> = None;
    let mut oldest_idx = 0usize;
    for i in 0..AQUILA_RL_MAX_PEERS {
        if rl.peers[i].used && rl.peers[i].tx_node_id == tx_node_id {
            if rl.peer_min_us > 0
                && (now_us - rl.peers[i].last_sent_us) < (rl.peer_min_us as i64)
            {
                return false;
            }
            rl.peers[i].last_sent_us = now_us;
            rl.last_global_us = now_us;
            return true;
        }
        if !rl.peers[i].used && free_idx.is_none() {
            free_idx = Some(i);
        }
        if rl.peers[i].used && rl.peers[i].last_sent_us < rl.peers[oldest_idx].last_sent_us {
            oldest_idx = i;
        }
    }

    let slot = free_idx.unwrap_or(oldest_idx);
    rl.peers[slot].tx_node_id = tx_node_id;
    rl.peers[slot].last_sent_us = now_us;
    rl.peers[slot].used = true;
    rl.last_global_us = now_us;
    true
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub mod device {
    use super::*;
    use crate::csi::{openmac_csi_is_enabled, openmac_csi_register_ext_cb, OPENMAC_CSI_MAX_BYTES};
    use core::cell::UnsafeCell;
    use core::ffi::{c_char, c_int, c_void};
    use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use openmac_idf_sys::raw as idf;
    use openmac_idf_sys::rtos::{self, Spinlock};
    use rust_crate::ffi::sys::{
        c_recycle_tx_smart_frame, rs_chan_bw_t, rs_get_smart_frame, rs_smart_frame_t,
        RS_CRYPTO_KEY_SLOT_NONE, RS_TX_FLAG_HT40, RS_TX_FLAG_NO_ACK,
    };

    const AQUILA_RING_SLOTS: usize = 4;
    const AQUILA_SWEEP_DWELL_MS: i64 = 40;

    #[derive(Clone, Copy)]
    struct RingSlot {
        pkt: openmac_csi_packet_t,
        sweep_id: u32,
        loop_ccw: bool,
    }

    impl RingSlot {
        const fn zeroed() -> Self {
            Self {
                pkt: openmac_csi_packet_t::zeroed(),
                sweep_id: 0,
                loop_ccw: false,
            }
        }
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

    static RING: SyncCell<[RingSlot; AQUILA_RING_SLOTS]> =
        SyncCell::new([RingSlot::zeroed(); AQUILA_RING_SLOTS]);
    static RING_HEAD: AtomicU32 = AtomicU32::new(0);
    static RING_TAIL: AtomicU32 = AtomicU32::new(0);
    static RING_MUX: Spinlock = Spinlock::new();

    static STREAM_TASK: SyncCell<idf::TaskHandle_t> = SyncCell::new(ptr::null_mut());
    static STREAM_RUNNING: AtomicBool = AtomicBool::new(false);
    static LOOP_CCW: AtomicBool = AtomicBool::new(false);
    static SWEEP_MODE: AtomicU32 = AtomicU32::new(aquila_sweep_mode_t::AQUILA_SWEEP_OFF as u32);
    static SWEEP_ID: AtomicU32 = AtomicU32::new(0);
    static DUMP_REMAINING: AtomicU32 = AtomicU32::new(0);

    static UDP_FD: SyncCell<c_int> = SyncCell::new(-1);
    static UDP_DST: SyncCell<[u8; core::mem::size_of::<idf::sockaddr_in>()]> =
        SyncCell::new([0; core::mem::size_of::<idf::sockaddr_in>()]);
    static UDP_ENABLED: AtomicBool = AtomicBool::new(false);

    static SEQ_COUNTER: SyncCell<u64> = SyncCell::new(0);
    static RX_TOTAL: AtomicU32 = AtomicU32::new(0);
    static RING_DROPS: AtomicU32 = AtomicU32::new(0);
    static RATE_DROPS: AtomicU32 = AtomicU32::new(0);
    static UDP_SENT: AtomicU32 = AtomicU32::new(0);
    static FILTER_MODE: AtomicU32 = AtomicU32::new(aquila_filter_mode_t::AQUILA_FILTER_ALL as u32);
    static BEACON_INTERVAL_MS: AtomicU32 = AtomicU32::new(0);
    static PEER_MIN_US: AtomicU32 = AtomicU32::new(AQUILA_DEFAULT_PEER_MIN_US);
    static GLOBAL_MIN_US: AtomicU32 = AtomicU32::new(AQUILA_DEFAULT_GLOBAL_MIN_US);
    static RL: SyncCell<aquila_rate_limiter_t> = SyncCell::new(aquila_rate_limiter_t {
        peers: [aquila_rl_entry_t {
            tx_node_id: 0,
            last_sent_us: 0,
            used: false,
        }; AQUILA_RL_MAX_PEERS],
        last_global_us: 0,
        peer_min_us: AQUILA_DEFAULT_PEER_MIN_US,
        global_min_us: AQUILA_DEFAULT_GLOBAL_MIN_US,
    });

    static TASK_SLOT: SyncCell<RingSlot> = SyncCell::new(RingSlot::zeroed());
    static WIRE_BUF: SyncCell<[u8; AQCI_PREFIX_LEN + OPENMAC_CSI_MAX_BYTES + AQCI_DIRECTED_TRAILER_LEN]> =
        SyncCell::new([0u8; AQCI_PREFIX_LEN + OPENMAC_CSI_MAX_BYTES + AQCI_DIRECTED_TRAILER_LEN]);

    extern "C" {
        static iface_1_mac_addr: [u8; 6];
        fn transmit_80211_frame(frame: *mut rs_smart_frame_t) -> bool;
        fn openmac_hw_change_channel_ex(primary_channel: u8, bw: rs_chan_bw_t);
        fn esp_wifi_set_csi_config(config: *const idf::wifi_csi_config_t) -> idf::esp_err_t;
        fn esp_wifi_set_csi(en: bool) -> idf::esp_err_t;
        fn phy_s3_force_rx_gain(enable: bool, gain_idx: c_int);
        fn phy_s3_get_rx_gain() -> u8;
        fn phy_s3_get_max_rx_gain() -> u8;
        fn phy_s3_is_rx_gain_forced(out_gain_idx: *mut u8) -> bool;
        fn printf(fmt: *const c_char, ...) -> c_int;
        fn xTaskCreatePinnedToCore(
            pv_task_code: Option<unsafe extern "C" fn(*mut c_void)>,
            pc_name: *const c_char,
            us_stack_depth: u32,
            pv_parameters: *mut c_void,
            ux_priority: u32,
            pv_created_task: *mut idf::TaskHandle_t,
            x_core_id: i32,
        ) -> i32;
    }

    #[inline(always)]
    fn pd_ms_to_ticks(ms: u32) -> idf::TickType_t {
        let hz = idf::configTICK_RATE_HZ as u64;
        (((ms as u64) * hz) / 1000) as idf::TickType_t
    }

    unsafe fn send_one_probe_frame(ht40: bool, seq_idx: u32) -> bool {
        let f = rs_get_smart_frame(32);
        if f.is_null() {
            return false;
        }
        let p = (*f).payload;
        ptr::write_bytes(p, 0, 32);
        *p.add(0) = 0x48;
        *p.add(1) = 0x00;
        ptr::write_bytes(p.add(4), 0xff, 6);
        ptr::copy_nonoverlapping(iface_1_mac_addr.as_ptr(), p.add(10), 6);
        ptr::copy_nonoverlapping(iface_1_mac_addr.as_ptr(), p.add(16), 6);
        *p.add(22) = ((seq_idx & 0x0f) << 4) as u8;
        *p.add(23) = ((seq_idx >> 4) & 0xff) as u8;
        (*f).payload_length = 28;
        (*f).rate = 0x10;
        (*f).flags = (RS_TX_FLAG_NO_ACK as u8) | if ht40 { RS_TX_FLAG_HT40 as u8 } else { 0 };
        (*f).crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE as u8;
        if transmit_80211_frame(f) {
            return true;
        }
        c_recycle_tx_smart_frame(f);
        false
    }

    const HT20_HOPS: [(u8, rs_chan_bw_t); 5] = [
        (1, rs_chan_bw_t::RS_BW_20),
        (4, rs_chan_bw_t::RS_BW_20),
        (7, rs_chan_bw_t::RS_BW_20),
        (10, rs_chan_bw_t::RS_BW_20),
        (13, rs_chan_bw_t::RS_BW_20),
    ];

    const HT40_HOPS: [(u8, rs_chan_bw_t); 3] = [
        (5, rs_chan_bw_t::RS_BW_40_BELOW),
        (9, rs_chan_bw_t::RS_BW_40_BELOW),
        (13, rs_chan_bw_t::RS_BW_40_BELOW),
    ];

    unsafe extern "C" fn aquila_csi_ext_callback(_ctx: *mut c_void, pkt: *const openmac_csi_packet_t) {
        if pkt.is_null() || !STREAM_RUNNING.load(Ordering::Relaxed) {
            return;
        }
        let p = &*pkt;
        let fmode = FILTER_MODE.load(Ordering::Relaxed);
        if fmode == aquila_filter_mode_t::AQUILA_FILTER_HT as u32 && p.sig_mode != 1 {
            return;
        }
        if fmode == aquila_filter_mode_t::AQUILA_FILTER_PROBE as u32
            && (p.sig_mode != 1 || p.frame_ctrl0 != 0x48)
        {
            return;
        }

        RING_MUX.enter();
        let head = RING_HEAD.load(Ordering::Relaxed) as usize;
        let tail = RING_TAIL.load(Ordering::Relaxed) as usize;
        let next_head = (head + 1) % AQUILA_RING_SLOTS;
        if next_head == tail {
            RING_DROPS.fetch_add(1, Ordering::Relaxed);
            RING_MUX.exit();
            return;
        }
        let ring = &mut *RING.get();
        ring[head].pkt = *p;
        ring[head].sweep_id = SWEEP_ID.load(Ordering::Relaxed);
        ring[head].loop_ccw = LOOP_CCW.load(Ordering::Relaxed);
        RING_HEAD.store(next_head as u32, Ordering::Release);
        RX_TOTAL.fetch_add(1, Ordering::Relaxed);
        RING_MUX.exit();

        let task = *STREAM_TASK.get();
        if !task.is_null() {
            idf::xTaskGenericNotify(task, 0, 0, idf::eNotifyAction_eIncrement, ptr::null_mut());
        }
    }

    unsafe fn pop_ring_slot(out: *mut RingSlot) -> bool {
        let mut got = false;
        RING_MUX.enter();
        let tail = RING_TAIL.load(Ordering::Relaxed) as usize;
        let head = RING_HEAD.load(Ordering::Acquire) as usize;
        if tail != head {
            *out = (*RING.get())[tail];
            RING_TAIL.store(((tail + 1) % AQUILA_RING_SLOTS) as u32, Ordering::Release);
            got = true;
        }
        RING_MUX.exit();
        got
    }

    unsafe fn print_aqci_dump(
        slot: &RingSlot,
        frame: &aquila_aqci_v11_frame_t,
        wire_buf: &[u8],
    ) {
        let p = &slot.pkt;
        let mut non_zero = 0i32;
        let total_iq = (frame.n_subcarriers as usize) * 2;
        for i in 0..total_iq {
            if *frame.i_q.add(i) != 0 {
                non_zero += 1;
            }
        }
        let dir = if frame.loop_ccw { c"CCW".as_ptr() } else { c"CW".as_ptr() };
        printf(
            c"CSI seq=%llu ch=%u bw=%uMHz sig=%u mcs=%u raw_len=%u n_sc=%u nz=%d/%u rssi=%d nf=%d gain_q4=%d cfo=%ldHz hw_ts=%luus turn=%luus sweep=%lu dir=%s tx=%02x:%02x:%02x:%02x:%02x:%02x\n".as_ptr(),
            frame.sequence,
            frame.channel as u32,
            frame.bandwidth_mhz as u32,
            p.sig_mode as u32,
            p.mcs as u32,
            p.csi_len as u32,
            frame.n_subcarriers as u32,
            non_zero,
            total_iq as u32,
            frame.rssi_dbm as i32,
            frame.noise_floor_dbm as i32,
            frame.rx_gain_db_q4 as i32,
            frame.cfo_hz as core::ffi::c_long,
            p.hw_timestamp_us as core::ffi::c_ulong,
            frame.relay_turnaround_us as core::ffi::c_ulong,
            frame.sweep_id as core::ffi::c_ulong,
            dir,
            p.tx_mac[0] as u32, p.tx_mac[1] as u32, p.tx_mac[2] as u32,
            p.tx_mac[3] as u32, p.tx_mac[4] as u32, p.tx_mac[5] as u32,
        );
        printf(c"AQCI_HEX ".as_ptr());
        for &b in wire_buf {
            printf(c"%02x".as_ptr(), b as u32);
        }
        printf(c"\n".as_ptr());
    }

    unsafe extern "C" fn aquila_stream_task(_arg: *mut c_void) {
        let mut hop_idx = 0u32;
        let mut beacon_seq = 0u32;
        let mut last_hop_us = idf::esp_timer_get_time();
        let mut last_beacon_us = last_hop_us;

        while STREAM_RUNNING.load(Ordering::Relaxed) {
            let _ = idf::ulTaskGenericNotifyTake(0, rtos::PD_TRUE, pd_ms_to_ticks(5));

            let slot = &mut *TASK_SLOT.get();
            let wire_buf = &mut *WIRE_BUF.get();
            while pop_ring_slot(slot) {
                let mut iq: *const i8 = ptr::null();
                let mut n_sc = 0u16;
                let mut sc_off = 0i16;
                let mut bw_mhz = 20u8;
                aquila_select_csi_slice(&slot.pkt, &mut iq, &mut n_sc, &mut sc_off, &mut bw_mhz);
                if iq.is_null() || n_sc == 0 {
                    continue;
                }

                let seq = *SEQ_COUNTER.get();
                *SEQ_COUNTER.get() = seq.wrapping_add(1);

                let frame = aquila_aqci_v11_frame_t {
                    node_id: aquila_node_id_from_mac(iface_1_mac_addr.as_ptr()),
                    boot_epoch: 1,
                    sequence: seq,
                    device_time_us: slot.pkt.device_time_us,
                    band: AQCI_BAND_2G4,
                    channel: slot.pkt.channel,
                    bandwidth_mhz: bw_mhz,
                    subcarrier_offset: sc_off,
                    n_subcarriers: n_sc,
                    rssi_dbm: slot.pkt.rssi,
                    noise_floor_dbm: slot.pkt.noise_floor,
                    phy_flags: slot.pkt.phy_flags,
                    first_word_invalid: slot.pkt.first_word_invalid,
                    loop_ccw: slot.loop_ccw,
                    i_q: iq,
                    tx_node_id: aquila_node_id_from_mac(slot.pkt.tx_mac.as_ptr()),
                    rx_gain_db_q4: slot.pkt.rx_gain_db_q4,
                    cfo_hz: slot.pkt.cfo_hz,
                    relay_turnaround_us: slot.pkt.relay_turnaround_us,
                    sweep_id: slot.sweep_id,
                };

                let wire_len = aquila_encode_aqci_v11(&frame, wire_buf.as_mut_ptr(), wire_buf.len());
                if wire_len == 0 {
                    continue;
                }

                let fd = *UDP_FD.get();
                if UDP_ENABLED.load(Ordering::Relaxed) && fd >= 0 {
                    if aquila_rl_allow(RL.get(), frame.tx_node_id, idf::esp_timer_get_time()) {
                        let sent = idf::lwip_sendto(
                            fd,
                            wire_buf.as_ptr() as *const c_void,
                            wire_len,
                            0,
                            UDP_DST.get() as *const idf::sockaddr,
                            core::mem::size_of::<idf::sockaddr_in>() as idf::socklen_t,
                        );
                        if sent == wire_len as isize {
                            UDP_SENT.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        RATE_DROPS.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let rem = DUMP_REMAINING.load(Ordering::Relaxed);
                if rem > 0 {
                    DUMP_REMAINING.store(rem - 1, Ordering::Relaxed);
                    print_aqci_dump(slot, &frame, &wire_buf[..wire_len]);
                }
            }

            let b_ms = BEACON_INTERVAL_MS.load(Ordering::Relaxed);
            if b_ms > 0 {
                let now_us = idf::esp_timer_get_time();
                if (now_us - last_beacon_us) >= (b_ms as i64) * 1000 {
                    last_beacon_us = now_us;
                    let _ = send_one_probe_frame(false, beacon_seq);
                    beacon_seq = beacon_seq.wrapping_add(1);
                }
            }

            let mode = SWEEP_MODE.load(Ordering::Relaxed);
            if mode != aquila_sweep_mode_t::AQUILA_SWEEP_OFF as u32 {
                let now_us = idf::esp_timer_get_time();
                if (now_us - last_hop_us) >= AQUILA_SWEEP_DWELL_MS * 1000 {
                    last_hop_us = now_us;
                    if mode == aquila_sweep_mode_t::AQUILA_SWEEP_HT20 as u32 {
                        let idx = (hop_idx % 5) as usize;
                        if idx == 0 {
                            SWEEP_ID.fetch_add(1, Ordering::Relaxed);
                        }
                        let (ch, bw) = HT20_HOPS[idx];
                        openmac_hw_change_channel_ex(ch, bw);
                        hop_idx = hop_idx.wrapping_add(1);
                    } else if mode == aquila_sweep_mode_t::AQUILA_SWEEP_HT40 as u32 {
                        let idx = (hop_idx % 3) as usize;
                        if idx == 0 {
                            SWEEP_ID.fetch_add(1, Ordering::Relaxed);
                        }
                        let (ch, bw) = HT40_HOPS[idx];
                        openmac_hw_change_channel_ex(ch, bw);
                        hop_idx = hop_idx.wrapping_add(1);
                    }
                }
            }
        }

        let fd = *UDP_FD.get();
        if fd >= 0 {
            idf::lwip_close(fd);
            *UDP_FD.get() = -1;
        }
        UDP_ENABLED.store(false, Ordering::Relaxed);
        *STREAM_TASK.get() = ptr::null_mut();
        idf::vTaskDelete(ptr::null_mut());
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_start(
        udp_ip: *const c_char,
        mut udp_port: u16,
    ) -> idf::esp_err_t {
        if udp_port == 0 {
            udp_port = AQCI_DEFAULT_UDP_PORT;
        }
        let old_fd = *UDP_FD.get();
        if old_fd >= 0 {
            idf::lwip_close(old_fd);
            *UDP_FD.get() = -1;
        }
        UDP_ENABLED.store(false, Ordering::Relaxed);

        if !udp_ip.is_null() && *udp_ip != 0 {
            let mut addr: idf::in_addr = core::mem::zeroed();
            if idf::ip4addr_aton(udp_ip, &mut addr as *mut _ as *mut _) == 0 {
                return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
            }
            let fd = idf::lwip_socket(
                idf::AF_INET as c_int,
                idf::SOCK_DGRAM as c_int,
                idf::IPPROTO_UDP as c_int,
            );
            if fd < 0 {
                return idf::ESP_FAIL as idf::esp_err_t;
            }
            let dst = UDP_DST.get() as *mut idf::sockaddr_in;
            ptr::write_bytes(dst, 0, 1);
            (*dst).sin_family = idf::AF_INET as _;
            (*dst).sin_port = udp_port.to_be();
            (*dst).sin_addr = addr;
            *UDP_FD.get() = fd;
            UDP_ENABLED.store(true, Ordering::Relaxed);
        }

        let cfg = idf::wifi_csi_config_t {
            lltf_en: true,
            htltf_en: true,
            stbc_htltf2_en: false,
            ltf_merge_en: false,
            channel_filter_en: false,
            manu_scale: false,
            shift: 0,
            dump_ack_en: false,
        };
        let err = esp_wifi_set_csi_config(&cfg);
        if err != idf::ESP_OK as idf::esp_err_t {
            return err;
        }

        aquila_rl_init(
            RL.get(),
            PEER_MIN_US.load(Ordering::Relaxed),
            GLOBAL_MIN_US.load(Ordering::Relaxed),
        );
        STREAM_RUNNING.store(true, Ordering::Release);
        if (*STREAM_TASK.get()).is_null() {
            let ok = xTaskCreatePinnedToCore(
                Some(aquila_stream_task),
                c"aquila_csi".as_ptr(),
                4096,
                ptr::null_mut(),
                4,
                STREAM_TASK.get(),
                0x7fff_ffff, // tskNO_AFFINITY
            );
            if ok != rtos::PD_TRUE {
                STREAM_RUNNING.store(false, Ordering::Release);
                return idf::ESP_ERR_NO_MEM as idf::esp_err_t;
            }
        }

        openmac_csi_register_ext_cb(Some(aquila_csi_ext_callback), ptr::null_mut());
        esp_wifi_set_csi(true)
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_stop() -> idf::esp_err_t {
        let _ = esp_wifi_set_csi(false);
        openmac_csi_register_ext_cb(None, ptr::null_mut());
        SWEEP_MODE.store(aquila_sweep_mode_t::AQUILA_SWEEP_OFF as u32, Ordering::Relaxed);
        BEACON_INTERVAL_MS.store(0, Ordering::Relaxed);
        DUMP_REMAINING.store(0, Ordering::Relaxed);
        STREAM_RUNNING.store(false, Ordering::Release);
        let task = *STREAM_TASK.get();
        if !task.is_null() {
            idf::xTaskGenericNotify(task, 0, 0, idf::eNotifyAction_eIncrement, ptr::null_mut());
        }
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_gain_lock(
        enable: bool,
        gain_idx: c_int,
    ) -> idf::esp_err_t {
        if !openmac_idf_sys::IS_ESP32S3 {
            return idf::ESP_ERR_NOT_SUPPORTED as idf::esp_err_t;
        }
        phy_s3_force_rx_gain(enable, gain_idx);
        let cur = phy_s3_get_rx_gain();
        let max_g = phy_s3_get_max_rx_gain();
        printf(
            c"csi gain: %s (idx=%u, max=%u)\n".as_ptr(),
            if enable { c"locked".as_ptr() } else { c"auto".as_ptr() },
            cur as u32,
            max_g as u32,
        );
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_sweep(mode: aquila_sweep_mode_t) -> idf::esp_err_t {
        SWEEP_MODE.store(mode as u32, Ordering::Relaxed);
        let name = match mode {
            aquila_sweep_mode_t::AQUILA_SWEEP_HT20 => c"ht20 (5-hop: 1,4,7,10,13)".as_ptr(),
            aquila_sweep_mode_t::AQUILA_SWEEP_HT40 => c"ht40 (3-hop: 5-,9-,13-)".as_ptr(),
            aquila_sweep_mode_t::AQUILA_SWEEP_OFF => c"off".as_ptr(),
        };
        printf(c"csi sweep: %s\n".as_ptr(), name);
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_loop_ccw(ccw: bool) {
        LOOP_CCW.store(ccw, Ordering::Relaxed);
        printf(
            c"csi loop: %s\n".as_ptr(),
            if ccw { c"CCW (flags|=0x02)".as_ptr() } else { c"CW (flags&=~0x02)".as_ptr() },
        );
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_rate_limit(peer_ms: u32, global_ms: u32) {
        let p_us = peer_ms * 1000;
        let g_us = global_ms * 1000;
        PEER_MIN_US.store(p_us, Ordering::Relaxed);
        GLOBAL_MIN_US.store(g_us, Ordering::Relaxed);
        aquila_rl_init(RL.get(), p_us, g_us);
        printf(
            c"csi rate: peer_min=%lums global_min=%lums\n".as_ptr(),
            peer_ms as core::ffi::c_ulong,
            global_ms as core::ffi::c_ulong,
        );
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_filter(mode: aquila_filter_mode_t) {
        FILTER_MODE.store(mode as u32, Ordering::Relaxed);
        let name = match mode {
            aquila_filter_mode_t::AQUILA_FILTER_PROBE => c"probe".as_ptr(),
            aquila_filter_mode_t::AQUILA_FILTER_HT => c"ht".as_ptr(),
            aquila_filter_mode_t::AQUILA_FILTER_ALL => c"all".as_ptr(),
        };
        printf(c"csi filter: %s\n".as_ptr(), name);
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_ht_only(ht_only: bool) {
        aquila_stream_set_filter(if ht_only {
            aquila_filter_mode_t::AQUILA_FILTER_HT
        } else {
            aquila_filter_mode_t::AQUILA_FILTER_ALL
        });
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_set_beacon_ms(mut interval_ms: u32) {
        if interval_ms > 0 && interval_ms < 10 {
            interval_ms = 10;
        }
        BEACON_INTERVAL_MS.store(interval_ms, Ordering::Relaxed);
        printf(c"csi beacon: %lu ms\n".as_ptr(), interval_ms as core::ffi::c_ulong);
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_request_dump(mut count: u32) {
        if count == 0 {
            count = 5;
        }
        DUMP_REMAINING.store(count, Ordering::Relaxed);
        printf(
            c"csi dump: armed for next %lu frame(s)\n".as_ptr(),
            count as core::ffi::c_ulong,
        );
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_send_probe(ht40: bool, mut count: u32) -> idf::esp_err_t {
        if count == 0 {
            count = 1;
        }
        if count > 32 {
            count = 32;
        }
        let mut sent = 0u32;
        for i in 0..count {
            if send_one_probe_frame(ht40, i) {
                sent += 1;
            }
            idf::vTaskDelay(pd_ms_to_ticks(15));
        }
        printf(
            c"csi probe: sent %lu/%lu %s MCS0 frame(s)\n".as_ptr(),
            sent as core::ffi::c_ulong,
            count as core::ffi::c_ulong,
            if ht40 { c"HT40".as_ptr() } else { c"HT20".as_ptr() },
        );
        if sent > 0 {
            idf::ESP_OK as idf::esp_err_t
        } else {
            idf::ESP_FAIL as idf::esp_err_t
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn aquila_stream_print_status() {
        let mut gain_idx = 0u8;
        let mut forced = false;
        if openmac_idf_sys::IS_ESP32S3 {
            forced = phy_s3_is_rx_gain_forced(&mut gain_idx);
            if !forced {
                gain_idx = phy_s3_get_rx_gain();
            }
        }
        let fname = match FILTER_MODE.load(Ordering::Relaxed) {
            x if x == aquila_filter_mode_t::AQUILA_FILTER_PROBE as u32 => c"probe".as_ptr(),
            x if x == aquila_filter_mode_t::AQUILA_FILTER_HT as u32 => c"ht".as_ptr(),
            _ => c"all".as_ptr(),
        };
        let free_dma = idf::heap_caps_get_free_size(idf::MALLOC_CAP_DMA | idf::MALLOC_CAP_INTERNAL);
        printf(
            c"csi status: enabled=%d rx=%lu drops=%lu rate_drops=%lu udp_sent=%lu filter=%s beacon=%lums rate=%lu/%lums sweep=%d sweep_id=%lu loop=%s gain=%s(%u) free_dma=%lu B\n".as_ptr(),
            if openmac_csi_is_enabled() { 1i32 } else { 0i32 },
            RX_TOTAL.load(Ordering::Relaxed) as core::ffi::c_ulong,
            RING_DROPS.load(Ordering::Relaxed) as core::ffi::c_ulong,
            RATE_DROPS.load(Ordering::Relaxed) as core::ffi::c_ulong,
            UDP_SENT.load(Ordering::Relaxed) as core::ffi::c_ulong,
            fname,
            BEACON_INTERVAL_MS.load(Ordering::Relaxed) as core::ffi::c_ulong,
            (PEER_MIN_US.load(Ordering::Relaxed) / 1000) as core::ffi::c_ulong,
            (GLOBAL_MIN_US.load(Ordering::Relaxed) / 1000) as core::ffi::c_ulong,
            SWEEP_MODE.load(Ordering::Relaxed) as i32,
            SWEEP_ID.load(Ordering::Relaxed) as core::ffi::c_ulong,
            if LOOP_CCW.load(Ordering::Relaxed) { c"CCW".as_ptr() } else { c"CW".as_ptr() },
            if forced { c"lock".as_ptr() } else { c"auto".as_ptr() },
            gain_idx as u32,
            free_dma as core::ffi::c_ulong,
        );
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use device::*;
