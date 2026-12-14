//! A-MPDU batching and Block Ack session/reordering engine (Milestone M3b).
//!
//! Provides fixed-capacity, `#![no_std]` Block Ack (BA) session state tracking,
//! ADDBA/DELBA/BAR/BA control handling, TX A-MPDU batch collection up to
//! `RS_AMPDU_MAX_SUBFRAMES` (8), and an RX Block Ack reordering scoreboard with
//! duplicate suppression, BAR advancement, and missing-frame aging flush.

use crate::ffi::sys;
use crate::types::{
    MacAddr, MacBackendIo, TxFrameRequest, RS_AMPDU_MAX_SUBFRAMES_USIZE, ZERO_MAC,
};

/// Maximum concurrent TX or RX Block Ack sessions tracked in `BaSessionTable`.
#[cfg(openmac_target_esp32)]
pub const MAX_BA_SESSIONS: usize = 4;
#[cfg(not(openmac_target_esp32))]
pub const MAX_BA_SESSIONS: usize = 8;

/// Maximum supported Block Ack reordering window size (8 MPDUs).
#[cfg(openmac_target_esp32)]
pub const MAX_BA_WIN_SIZE: usize = 8;
#[cfg(not(openmac_target_esp32))]
pub const MAX_BA_WIN_SIZE: usize = 8;

/// Default Block Ack window size negotiated when none is specified.
pub const DEFAULT_BA_WIN_SIZE: u8 = 8;

/// Maximum 802.11 MPDU/MSDU frame length buffered in TX/RX A-MPDU pools.
pub const MAX_AMPDU_FRAME_LEN: usize = 1600;

/// Total shared RX reordering buffer slots across active RX BA sessions.
#[cfg(openmac_target_esp32)]
pub const RX_REORDER_POOL_SIZE: usize = 8;
#[cfg(not(openmac_target_esp32))]
pub const RX_REORDER_POOL_SIZE: usize = 12;

/// Maximum concurrent `(peer_mac, tid)` TX A-MPDU batch queues.
#[cfg(openmac_target_esp32)]
pub const TX_AMPDU_QUEUE_COUNT: usize = 2;
#[cfg(not(openmac_target_esp32))]
pub const TX_AMPDU_QUEUE_COUNT: usize = 4;

/// Total shared TX A-MPDU subframe buffer slots across active TX queues.
#[cfg(openmac_target_esp32)]
pub const TX_AMPDU_POOL_SIZE: usize = 8;
#[cfg(not(openmac_target_esp32))]
pub const TX_AMPDU_POOL_SIZE: usize = 8;

/// 12-bit IEEE 802.11 sequence number modulus (`0..4096`).
pub const SEQ_MOD: u16 = 4096;
pub const SEQ_MASK: u16 = 0x0FFF;

/// Default timeout waiting for an ADDBA Response (500 ms).
pub const DEFAULT_ADDBA_TIMEOUT_US: i64 = 500_000;

/// Default aging timeout before flushing an incomplete RX reorder gap (100 ms).
pub const DEFAULT_REORDER_TIMEOUT_US: i64 = 100_000;

/// IEEE 802.11 status / reason codes used in BA management frames.
pub const BA_STATUS_SUCCESS: u16 = 0;
pub const BA_STATUS_DECLINED: u16 = 37;
pub const BA_REASON_END_BA: u16 = 37;
pub const BA_REASON_TIMEOUT: u16 = 39;

/// `0` denotes an empty reorder/queue slot; occupied slots store `pool_idx + 1`.
/// Using `0` as the sentinel allows `BaSessionTable` and `TxAmpduCollector` to
/// zero-initialise into `.bss` rather than `.data`.
const EMPTY_SLOT: u8 = 0;

const TX_FLAG_AMPDU: u8 = sys::RS_TX_FLAG_AMPDU as u8;

/// Modular 12-bit sequence number addition: `(a + b) mod 4096`.
#[inline]
pub const fn seq_add(a: u16, b: u16) -> u16 {
    a.wrapping_add(b) & SEQ_MASK
}

/// Modular 12-bit sequence number distance from `b` forward to `a`: `(a - b) mod 4096`.
#[inline]
pub const fn seq_sub(a: u16, b: u16) -> u16 {
    a.wrapping_sub(b) & SEQ_MASK
}

/// Returns `true` if `a` is strictly older than `b` in 12-bit modular space.
#[inline]
pub const fn seq_lt(a: u16, b: u16) -> bool {
    let d = seq_sub(b, a);
    d > 0 && d < (SEQ_MOD / 2)
}

/// Returns `true` if `a` is older than or equal to `b` in 12-bit modular space.
#[inline]
pub const fn seq_le(a: u16, b: u16) -> bool {
    seq_sub(b, a) < (SEQ_MOD / 2)
}

/// Returns `true` if `seq` falls inside `[win_start, win_start + win_size)`.
#[inline]
pub const fn seq_in_window(seq: u16, win_start: u16, win_size: u8) -> bool {
    seq_sub(seq, win_start) < win_size as u16
}

/// Encodes IEEE 802.11 Block Ack Parameter Set (`u16`).
#[inline]
pub const fn encode_ba_param_set(
    amsdu_supported: bool,
    immediate_ba: bool,
    tid: u8,
    win_size: u8,
) -> u16 {
    (if amsdu_supported { 1u16 } else { 0u16 })
        | (if immediate_ba { 1u16 << 1 } else { 0u16 })
        | (((tid as u16) & 0x0F) << 2)
        | (((win_size as u16) & 0x03FF) << 6)
}

/// Decodes IEEE 802.11 Block Ack Parameter Set into `(amsdu_supported, immediate_ba, tid, win_size)`.
#[inline]
pub const fn decode_ba_param_set(raw: u16) -> (bool, bool, u8, u8) {
    let amsdu = (raw & 0x01) != 0;
    let immediate = (raw & 0x02) != 0;
    let tid = ((raw >> 2) & 0x0F) as u8;
    let win = ((raw >> 6) & 0x03FF) as u8;
    (amsdu, immediate, tid, win)
}

/// Encodes IEEE 802.11 Starting Sequence Control (`(ssn << 4) | 0`).
#[inline]
pub const fn encode_ssc(ssn: u16) -> u16 {
    (ssn & SEQ_MASK) << 4
}

/// Decodes IEEE 802.11 Starting Sequence Control into 12-bit SSN.
#[inline]
pub const fn decode_ssc(ssc: u16) -> u16 {
    (ssc >> 4) & SEQ_MASK
}

/// Encodes IEEE 802.11 DELBA Parameter Set (`(tid << 12) | (initiator << 11)`).
#[inline]
pub const fn encode_delba_param_set(is_initiator: bool, tid: u8) -> u16 {
    (((tid as u16) & 0x0F) << 12) | (if is_initiator { 1u16 << 11 } else { 0u16 })
}

/// Decodes IEEE 802.11 DELBA Parameter Set into `(is_initiator, tid)`.
#[inline]
pub const fn decode_delba_param_set(raw: u16) -> (bool, u8) {
    let is_initiator = (raw & (1u16 << 11)) != 0;
    let tid = ((raw >> 12) & 0x0F) as u8;
    (is_initiator, tid)
}

/// Encodes Compressed BAR / BA Control (`Compressed Bitmap = 1`, `TID_INFO = tid`).
#[inline]
pub const fn encode_compressed_ba_control(tid: u8) -> u16 {
    (1u16 << 2) | (((tid as u16) & 0x0F) << 12)
}

/// Decodes Compressed BAR / BA Control, returning `Some(tid)` if Compressed Bitmap bit is set.
#[inline]
pub const fn decode_compressed_ba_control(ctrl: u16) -> Option<u8> {
    if (ctrl & (1u16 << 2)) == 0 {
        None
    } else {
        Some(((ctrl >> 12) & 0x0F) as u8)
    }
}

/// TX Originator Block Ack session state.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxBaState {
    Idle = 0,
    AddbaSent = 1,
    Established = 2,
    Disabled = 3,
}

/// RX Recipient Block Ack session state.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxBaState {
    Idle = 0,
    Established = 1,
}

/// Parameters emitted when initiating an ADDBA Request action frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaReqParams {
    pub peer_mac: MacAddr,
    pub tid: u8,
    pub dialog_token: u8,
    pub win_size: u8,
    pub ssn: u16,
    pub timeout_tu: u16,
    pub amsdu_supported: bool,
    pub immediate_ba: bool,
}

/// Parameters emitted when replying to an incoming ADDBA Request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaRespParams {
    pub peer_mac: MacAddr,
    pub tid: u8,
    pub dialog_token: u8,
    pub status_code: u16,
    pub win_size: u8,
    pub timeout_tu: u16,
    pub amsdu_supported: bool,
    pub immediate_ba: bool,
    pub should_setup_hw: bool,
}

/// Parameters describing a DELBA teardown frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DelbaParams {
    pub peer_mac: MacAddr,
    pub tid: u8,
    pub is_initiator: bool,
    pub reason_code: u16,
}

/// Parameters describing a Compressed Block Ack Request (BAR) frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarParams {
    pub peer_mac: MacAddr,
    pub tid: u8,
    pub ssn: u16,
}

/// Parameters describing a Compressed Block Ack (BA) response frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockAckParams {
    pub peer_mac: MacAddr,
    pub tid: u8,
    pub ssn: u16,
    pub bitmap: u64,
}

/// Summary produced when the TX originator processes an incoming Compressed BA bitmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaAckSummary {
    pub ssn: u16,
    pub bitmap: u64,
    pub acked_count: u8,
    pub missing_count: u8,
    pub missing_seqs: [u16; MAX_BA_WIN_SIZE],
}

/// Events emitted by `BaSessionTable::ampdu_tick()` for hardware/action-frame cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmpduTickEvent {
    RxSessionExpired { peer_mac: MacAddr, tid: u8 },
    TxSessionExpired { peer_mac: MacAddr, tid: u8 },
    TxAddbaTimedOut { peer_mac: MacAddr, tid: u8 },
}

/// Outcome of inserting a received MPDU into an RX reordering buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReorderOutcome {
    /// Delivered `count` in-order frame(s) via the delivery callback.
    Delivered { count: usize },
    /// Buffered out-of-order inside the active reorder window.
    Buffered,
    /// Dropped as a duplicate or stale sequence number.
    Duplicate,
    /// Dropped because no RX BA session exists for `(peer_mac, tid)`.
    NoSession,
    /// Dropped because frame length exceeds `MAX_AMPDU_FRAME_LEN`.
    DroppedTooLarge,
    /// Dropped because the shared reorder buffer pool is full.
    PoolExhausted,
}

#[derive(Clone, Copy)]
struct RxPoolSlot {
    occupied: bool,
    seq: u16,
    len: u16,
    data: [u8; MAX_AMPDU_FRAME_LEN],
}

impl RxPoolSlot {
    const fn empty() -> Self {
        Self {
            occupied: false,
            seq: 0,
            len: 0,
            data: [0u8; MAX_AMPDU_FRAME_LEN],
        }
    }
}

/// Fixed-capacity frame storage pool backing `RxReorderBuffer` windows.
pub struct RxReorderPool<const N: usize> {
    slots: [RxPoolSlot; N],
}

impl<const N: usize> Default for RxReorderPool<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RxReorderPool<N> {
    pub const fn new() -> Self {
        Self {
            slots: [RxPoolSlot::empty(); N],
        }
    }

    pub fn used_slots(&self) -> usize {
        let mut count = 0;
        for s in &self.slots {
            if s.occupied {
                count += 1;
            }
        }
        count
    }

    fn alloc(&mut self, seq: u16, payload: &[u8]) -> Option<u8> {
        if payload.len() > MAX_AMPDU_FRAME_LEN {
            return None;
        }
        let mut i = 0;
        while i < N && i < u8::MAX as usize {
            if !self.slots[i].occupied {
                self.slots[i].occupied = true;
                self.slots[i].seq = seq & SEQ_MASK;
                self.slots[i].len = payload.len() as u16;
                self.slots[i].data[..payload.len()].copy_from_slice(payload);
                return Some(i as u8);
            }
            i += 1;
        }
        None
    }

    #[inline]
    fn free(&mut self, pool_idx: u8) {
        let idx = pool_idx as usize;
        if idx < N {
            self.slots[idx].occupied = false;
            self.slots[idx].len = 0;
        }
    }
}

/// Fixed-capacity ring-window RX Block Ack reordering scoreboard (8 or 16 slots).
#[derive(Debug, Clone, Copy)]
pub struct RxReorderBuffer {
    win_start: u16,
    win_size: u8,
    head: u8,
    has_gap: bool,
    gap_since_us: i64,
    slots: [u8; MAX_BA_WIN_SIZE],
}

impl RxReorderBuffer {
    const fn empty() -> Self {
        Self {
            win_start: 0,
            win_size: 0,
            head: 0,
            has_gap: false,
            gap_since_us: 0,
            slots: [EMPTY_SLOT; MAX_BA_WIN_SIZE],
        }
    }

    pub const fn new(ssn: u16, win_size: u8) -> Self {
        let clamped_win = if win_size == 0 {
            1
        } else if win_size as usize > MAX_BA_WIN_SIZE {
            MAX_BA_WIN_SIZE as u8
        } else {
            win_size
        };
        Self {
            win_start: ssn & SEQ_MASK,
            win_size: clamped_win,
            head: 0,
            has_gap: false,
            gap_since_us: 0,
            slots: [EMPTY_SLOT; MAX_BA_WIN_SIZE],
        }
    }

    #[inline]
    pub const fn win_start(&self) -> u16 {
        self.win_start
    }

    #[inline]
    pub const fn win_size(&self) -> u8 {
        self.win_size
    }

    #[inline]
    pub const fn has_gap(&self) -> bool {
        self.has_gap
    }

    #[inline]
    fn ring_idx(&self, offset: usize) -> usize {
        (self.head as usize + offset) % MAX_BA_WIN_SIZE
    }

    #[inline]
    fn is_occupied(&self, offset: usize) -> bool {
        if offset >= self.win_size as usize {
            return false;
        }
        self.slots[self.ring_idx(offset)] != EMPTY_SLOT
    }

    fn any_buffered(&self) -> bool {
        let mut off = 0;
        while off < self.win_size as usize {
            if self.slots[self.ring_idx(off)] != EMPTY_SLOT {
                return true;
            }
            off += 1;
        }
        false
    }

    /// Releases all buffered frames back to `pool` without delivering them.
    pub fn clear<const N: usize>(&mut self, pool: &mut RxReorderPool<N>) {
        for slot in &mut self.slots {
            if *slot != EMPTY_SLOT {
                pool.free(*slot - 1);
                *slot = EMPTY_SLOT;
            }
        }
        self.head = 0;
        self.has_gap = false;
        self.gap_since_us = 0;
    }

    fn advance_one<const N: usize, F: FnMut(u16, &[u8])>(
        &mut self,
        pool: &mut RxReorderPool<N>,
        deliver: &mut F,
    ) -> bool {
        let r = self.head as usize;
        let slot_val = self.slots[r];
        let delivered = if slot_val != EMPTY_SLOT {
            self.slots[r] = EMPTY_SLOT;
            let pool_idx = slot_val - 1;
            let p = pool_idx as usize;
            if p < N && pool.slots[p].occupied {
                let len = pool.slots[p].len as usize;
                let seq = pool.slots[p].seq;
                deliver(seq, &pool.slots[p].data[..len]);
                pool.free(pool_idx);
                true
            } else {
                false
            }
        } else {
            false
        };
        self.head = ((self.head as usize + 1) % MAX_BA_WIN_SIZE) as u8;
        self.win_start = seq_add(self.win_start, 1);
        delivered
    }

    fn flush_contiguous<const N: usize, F: FnMut(u16, &[u8])>(
        &mut self,
        pool: &mut RxReorderPool<N>,
        deliver: &mut F,
    ) -> usize {
        let mut count = 0;
        let mut steps = 0;
        while steps < self.win_size as usize {
            let r = self.head as usize;
            if self.slots[r] == EMPTY_SLOT {
                break;
            }
            if self.advance_one(pool, deliver) {
                count += 1;
            }
            steps += 1;
        }
        count
    }

    fn refresh_gap_timer(&mut self, now_us: i64, moved_win: bool) {
        if self.any_buffered() {
            if !self.has_gap || moved_win {
                self.has_gap = true;
                self.gap_since_us = now_us;
            }
        } else {
            self.has_gap = false;
            self.gap_since_us = 0;
        }
    }

    /// Inserts an incoming MPDU with sequence number `seq` into the reorder buffer,
    /// delivering any newly contiguous frames in strict ascending sequence order.
    pub fn insert<const N: usize, F: FnMut(u16, &[u8])>(
        &mut self,
        pool: &mut RxReorderPool<N>,
        seq: u16,
        payload: &[u8],
        now_us: i64,
        mut deliver: F,
    ) -> ReorderOutcome {
        let seq = seq & SEQ_MASK;
        if payload.len() > MAX_AMPDU_FRAME_LEN {
            return ReorderOutcome::DroppedTooLarge;
        }

        let diff = seq_sub(seq, self.win_start);
        if diff >= (SEQ_MOD / 2) {
            return ReorderOutcome::Duplicate;
        }

        if diff == 0 {
            // Exact expected frame: deliver immediately without touching the pool.
            deliver(seq, payload);
            let old_slot = self.slots[self.head as usize];
            if old_slot != EMPTY_SLOT {
                pool.free(old_slot - 1);
                self.slots[self.head as usize] = EMPTY_SLOT;
            }
            self.head = ((self.head as usize + 1) % MAX_BA_WIN_SIZE) as u8;
            self.win_start = seq_add(self.win_start, 1);

            let flushed = self.flush_contiguous(pool, &mut deliver);
            self.refresh_gap_timer(now_us, true);
            return ReorderOutcome::Delivered { count: 1 + flushed };
        }

        if diff < self.win_size as u16 {
            let r = self.ring_idx(diff as usize);
            if self.slots[r] != EMPTY_SLOT {
                return ReorderOutcome::Duplicate;
            }

            let pool_idx = match pool.alloc(seq, payload) {
                Some(idx) => idx,
                None => return ReorderOutcome::PoolExhausted,
            };
            self.slots[r] = pool_idx + 1;
            if !self.has_gap {
                self.has_gap = true;
                self.gap_since_us = now_us;
            }
            return ReorderOutcome::Buffered;
        }

        // Frame is ahead of the current window: advance window per IEEE 802.11 §10.24.7.6.2.
        let mut delivered_count = 0usize;
        let advance = (diff as usize).saturating_sub(self.win_size as usize - 1);
        let steps_to_flush = advance.min(self.win_size as usize);
        let mut s = 0;
        while s < steps_to_flush {
            if self.advance_one(pool, &mut deliver) {
                delivered_count += 1;
            }
            s += 1;
        }
        if advance > steps_to_flush {
            self.win_start = seq_add(self.win_start, (advance - steps_to_flush) as u16);
        }

        let new_diff = seq_sub(seq, self.win_start);
        if new_diff == 0 {
            deliver(seq, payload);
            self.head = ((self.head as usize + 1) % MAX_BA_WIN_SIZE) as u8;
            self.win_start = seq_add(self.win_start, 1);
            delivered_count += 1 + self.flush_contiguous(pool, &mut deliver);
            self.refresh_gap_timer(now_us, true);
            return ReorderOutcome::Delivered {
                count: delivered_count,
            };
        }

        let r = self.ring_idx(new_diff as usize);
        if self.slots[r] == EMPTY_SLOT {
            let pool_idx = match pool.alloc(seq, payload) {
                Some(idx) => idx,
                None => {
                    self.refresh_gap_timer(now_us, true);
                    return if delivered_count > 0 {
                        ReorderOutcome::Delivered {
                            count: delivered_count,
                        }
                    } else {
                        ReorderOutcome::PoolExhausted
                    };
                }
            };
            self.slots[r] = pool_idx + 1;
        }

        delivered_count += self.flush_contiguous(pool, &mut deliver);
        self.refresh_gap_timer(now_us, true);

        if delivered_count > 0 {
            ReorderOutcome::Delivered {
                count: delivered_count,
            }
        } else {
            ReorderOutcome::Buffered
        }
    }

    /// Processes a Compressed Block Ack Request (`bar_ssn`), advancing `win_start`
    /// if `bar_ssn` is ahead and returning `(ba_ssn, ba_bitmap, delivered_count)`.
    pub fn process_bar<const N: usize, F: FnMut(u16, &[u8])>(
        &mut self,
        pool: &mut RxReorderPool<N>,
        bar_ssn: u16,
        now_us: i64,
        mut deliver: F,
    ) -> (u16, u64, usize) {
        let bar_ssn = bar_ssn & SEQ_MASK;
        let fwd = seq_sub(bar_ssn, self.win_start);
        let mut delivered = 0usize;

        if fwd > 0 && fwd < (SEQ_MOD / 2) {
            let steps = (fwd as usize).min(self.win_size as usize);
            let mut s = 0;
            while s < steps {
                if self.advance_one(pool, &mut deliver) {
                    delivered += 1;
                }
                s += 1;
            }
            if (fwd as usize) > steps {
                self.win_start = seq_add(self.win_start, (fwd as usize - steps) as u16);
            }
            delivered += self.flush_contiguous(pool, &mut deliver);
            self.refresh_gap_timer(now_us, true);
        }

        let (ba_ssn, bitmap) = self.build_ba_bitmap(bar_ssn);
        (ba_ssn, bitmap, delivered)
    }

    /// Builds a 64-bit Compressed Block Ack `(ssn, bitmap)` anchored at `anchor_ssn`
    /// when within 64 sequence numbers behind `win_start`, or at `win_start` otherwise.
    pub fn build_ba_bitmap(&self, anchor_ssn: u16) -> (u16, u64) {
        let anchor_ssn = anchor_ssn & SEQ_MASK;
        let ahead = seq_sub(self.win_start, anchor_ssn);
        let (ba_ssn, base_off) = if ahead < 64 {
            (anchor_ssn, ahead as usize)
        } else {
            (self.win_start, 0usize)
        };

        let mut bitmap = 0u64;
        // All frames strictly before `win_start` have already been received/delivered.
        let mut b = 0;
        while b < base_off && b < 64 {
            bitmap |= 1u64 << b;
            b += 1;
        }
        let mut off = 0;
        while off < self.win_size as usize {
            let bit = base_off + off;
            if bit >= 64 {
                break;
            }
            if self.is_occupied(off) {
                bitmap |= 1u64 << bit;
            }
            off += 1;
        }
        (ba_ssn, bitmap)
    }

    /// Flushes missing-frame gaps that have aged beyond `timeout_us`.
    pub fn flush_aged<const N: usize, F: FnMut(u16, &[u8])>(
        &mut self,
        pool: &mut RxReorderPool<N>,
        now_us: i64,
        timeout_us: i64,
        mut deliver: F,
    ) -> usize {
        if !self.has_gap || now_us.saturating_sub(self.gap_since_us) < timeout_us {
            return 0;
        }

        let mut first_occ: Option<usize> = None;
        let mut off = 0;
        while off < self.win_size as usize {
            if self.is_occupied(off) {
                first_occ = Some(off);
                break;
            }
            off += 1;
        }

        let Some(skip) = first_occ else {
            self.has_gap = false;
            self.gap_since_us = 0;
            return 0;
        };

        let mut delivered = 0usize;
        let mut s = 0;
        while s < skip {
            if self.advance_one(pool, &mut deliver) {
                delivered += 1;
            }
            s += 1;
        }
        delivered += self.flush_contiguous(pool, &mut deliver);
        self.refresh_gap_timer(now_us, true);
        delivered
    }
}

#[derive(Debug, Clone, Copy)]
struct TxBaSession {
    active: bool,
    peer_mac: MacAddr,
    tid: u8,
    state: TxBaState,
    dialog_token: u8,
    win_size: u8,
    ssn: u16,
    next_seq: u16,
    timeout_tu: u16,
    last_activity_us: i64,
    state_entered_us: i64,
}

impl TxBaSession {
    const fn empty() -> Self {
        Self {
            active: false,
            peer_mac: ZERO_MAC,
            tid: 0,
            state: TxBaState::Idle,
            dialog_token: 0,
            win_size: 0,
            ssn: 0,
            next_seq: 0,
            timeout_tu: 0,
            last_activity_us: 0,
            state_entered_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RxBaSession {
    active: bool,
    peer_mac: MacAddr,
    tid: u8,
    state: RxBaState,
    timeout_tu: u16,
    last_activity_us: i64,
    reorder: RxReorderBuffer,
}

impl RxBaSession {
    const fn empty() -> Self {
        Self {
            active: false,
            peer_mac: ZERO_MAC,
            tid: 0,
            state: RxBaState::Idle,
            timeout_tu: 0,
            last_activity_us: 0,
            reorder: RxReorderBuffer::empty(),
        }
    }
}

/// Fixed-capacity Block Ack session manager and RX reordering engine.
pub struct BaSessionTable {
    tx_sessions: [TxBaSession; MAX_BA_SESSIONS],
    rx_sessions: [RxBaSession; MAX_BA_SESSIONS],
    rx_pool: RxReorderPool<RX_REORDER_POOL_SIZE>,
    next_dialog_token: u8,
    fallback_seq: u16,
    reorder_timeout_us: i64,
    addba_timeout_us: i64,
}

impl Default for BaSessionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl BaSessionTable {
    pub const fn new() -> Self {
        Self {
            tx_sessions: [TxBaSession::empty(); MAX_BA_SESSIONS],
            rx_sessions: [RxBaSession::empty(); MAX_BA_SESSIONS],
            rx_pool: RxReorderPool::new(),
            next_dialog_token: 0,
            fallback_seq: 0,
            reorder_timeout_us: 0,
            addba_timeout_us: 0,
        }
    }

    /// Resets the entire table in-place with zero stack allocation.
    pub fn clear(&mut self) {
        // SAFETY: All fields of `BaSessionTable` (including `#[repr(u8)]` enums
        // `TxBaState::Idle == 0` and `RxBaState::Idle == 0`, and `EMPTY_SLOT == 0`)
        // are valid when zero-initialised.
        unsafe {
            core::ptr::write_bytes(self as *mut Self, 0, 1);
        }
    }

    #[inline]
    const fn effective_reorder_timeout_us(&self) -> i64 {
        if self.reorder_timeout_us <= 0 {
            DEFAULT_REORDER_TIMEOUT_US
        } else {
            self.reorder_timeout_us
        }
    }

    #[inline]
    const fn effective_addba_timeout_us(&self) -> i64 {
        if self.addba_timeout_us <= 0 {
            DEFAULT_ADDBA_TIMEOUT_US
        } else {
            self.addba_timeout_us
        }
    }

    pub fn set_reorder_timeout_us(&mut self, timeout_us: i64) {
        self.reorder_timeout_us = timeout_us.max(1_000);
    }

    pub fn set_addba_timeout_us(&mut self, timeout_us: i64) {
        self.addba_timeout_us = timeout_us.max(10_000);
    }

    fn alloc_dialog_token(&mut self) -> u8 {
        let tok = if self.next_dialog_token == 0 {
            1
        } else {
            self.next_dialog_token
        };
        self.next_dialog_token = tok.wrapping_add(1);
        if self.next_dialog_token == 0 {
            self.next_dialog_token = 1;
        }
        tok
    }

    fn find_tx_idx(&self, peer_mac: &MacAddr, tid: u8) -> Option<usize> {
        let mut i = 0;
        while i < MAX_BA_SESSIONS {
            if self.tx_sessions[i].active
                && self.tx_sessions[i].peer_mac == *peer_mac
                && self.tx_sessions[i].tid == tid
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_or_alloc_tx_idx(&mut self, peer_mac: &MacAddr, tid: u8) -> Option<usize> {
        if let Some(idx) = self.find_tx_idx(peer_mac, tid) {
            return Some(idx);
        }
        let mut i = 0;
        while i < MAX_BA_SESSIONS {
            if !self.tx_sessions[i].active {
                self.tx_sessions[i] = TxBaSession::empty();
                self.tx_sessions[i].active = true;
                self.tx_sessions[i].peer_mac = *peer_mac;
                self.tx_sessions[i].tid = tid;
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_rx_idx(&self, peer_mac: &MacAddr, tid: u8) -> Option<usize> {
        let mut i = 0;
        while i < MAX_BA_SESSIONS {
            if self.rx_sessions[i].active
                && self.rx_sessions[i].peer_mac == *peer_mac
                && self.rx_sessions[i].tid == tid
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn find_or_alloc_rx_idx(&mut self, peer_mac: &MacAddr, tid: u8) -> Option<usize> {
        if let Some(idx) = self.find_rx_idx(peer_mac, tid) {
            return Some(idx);
        }
        let mut i = 0;
        while i < MAX_BA_SESSIONS {
            if !self.rx_sessions[i].active {
                self.rx_sessions[i] = RxBaSession::empty();
                self.rx_sessions[i].active = true;
                self.rx_sessions[i].peer_mac = *peer_mac;
                self.rx_sessions[i].tid = tid;
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Returns the current TX originator BA state for `(peer_mac, tid)`.
    pub fn tx_state(&self, peer_mac: &MacAddr, tid: u8) -> TxBaState {
        self.find_tx_idx(peer_mac, tid)
            .map_or(TxBaState::Idle, |idx| self.tx_sessions[idx].state)
    }

    /// Returns `true` when TX BA is `Established` for `(peer_mac, tid)`.
    #[inline]
    pub fn is_tx_ba_established(&self, peer_mac: &MacAddr, tid: u8) -> bool {
        self.tx_state(peer_mac, tid) == TxBaState::Established
    }

    /// Returns the negotiated TX BA window size if `Established`.
    pub fn tx_win_size(&self, peer_mac: &MacAddr, tid: u8) -> Option<u8> {
        self.find_tx_idx(peer_mac, tid).and_then(|idx| {
            let s = &self.tx_sessions[idx];
            if s.state == TxBaState::Established {
                Some(s.win_size)
            } else {
                None
            }
        })
    }

    /// Returns the current RX recipient BA state for `(peer_mac, tid)`.
    pub fn rx_state(&self, peer_mac: &MacAddr, tid: u8) -> RxBaState {
        self.find_rx_idx(peer_mac, tid)
            .map_or(RxBaState::Idle, |idx| self.rx_sessions[idx].state)
    }

    /// Returns the current RX reorder window start (`win_start`) if established.
    pub fn rx_win_start(&self, peer_mac: &MacAddr, tid: u8) -> Option<u16> {
        self.find_rx_idx(peer_mac, tid).and_then(|idx| {
            if self.rx_sessions[idx].state == RxBaState::Established {
                Some(self.rx_sessions[idx].reorder.win_start())
            } else {
                None
            }
        })
    }

    /// Returns the next 12-bit TX sequence number (`0..4096`) for `(peer_mac, tid)`
    /// without advancing it.
    pub fn next_tx_seq(&self, peer_mac: &MacAddr, tid: u8) -> u16 {
        if tid >= 8 || (peer_mac[0] & 0x01) != 0 {
            return self.fallback_seq;
        }
        self.find_tx_idx(peer_mac, tid)
            .map_or(0, |idx| self.tx_sessions[idx].next_seq)
    }

    /// Assigns the next 12-bit TX sequence number (`0..4096`) for `(peer_mac, tid)`.
    pub fn assign_tx_seq(&mut self, peer_mac: &MacAddr, tid: u8) -> u16 {
        if tid >= 8 || (peer_mac[0] & 0x01) != 0 {
            let seq = self.fallback_seq;
            self.fallback_seq = seq_add(self.fallback_seq, 1);
            return seq;
        }
        if let Some(idx) = self.find_or_alloc_tx_idx(peer_mac, tid) {
            let seq = self.tx_sessions[idx].next_seq;
            self.tx_sessions[idx].next_seq = seq_add(seq, 1);
            seq
        } else {
            let seq = self.fallback_seq;
            self.fallback_seq = seq_add(self.fallback_seq, 1);
            seq
        }
    }

    /// Assigns a non-QoS / management 12-bit sequence number (`0..4096`).
    pub fn assign_mgmt_seq(&mut self) -> u16 {
        let seq = self.fallback_seq;
        self.fallback_seq = seq_add(self.fallback_seq, 1);
        seq
    }

    /// Initiates a TX originator ADDBA handshake for `(peer_mac, tid)`.
    pub fn initiate_addba(
        &mut self,
        peer_mac: MacAddr,
        tid: u8,
        requested_win_size: u8,
        timeout_tu: u16,
        now_us: i64,
    ) -> Option<AddbaReqParams> {
        if tid >= 8 || peer_mac == ZERO_MAC || (peer_mac[0] & 0x01) != 0 {
            return None;
        }
        let token = self.alloc_dialog_token();
        let idx = self.find_or_alloc_tx_idx(&peer_mac, tid)?;
        if self.tx_sessions[idx].state != TxBaState::Idle {
            return None;
        }

        let win_size = requested_win_size.clamp(1, MAX_BA_WIN_SIZE as u8);
        let ssn = self.tx_sessions[idx].next_seq;

        let sess = &mut self.tx_sessions[idx];
        sess.state = TxBaState::AddbaSent;
        sess.dialog_token = token;
        sess.win_size = win_size;
        sess.ssn = ssn;
        sess.timeout_tu = timeout_tu;
        sess.last_activity_us = now_us;
        sess.state_entered_us = now_us;

        Some(AddbaReqParams {
            peer_mac,
            tid,
            dialog_token: token,
            win_size,
            ssn,
            timeout_tu,
            amsdu_supported: false,
            immediate_ba: true,
        })
    }

    /// Processes an incoming ADDBA Response for a pending TX BA session.
    pub fn handle_addba_response(
        &mut self,
        peer_mac: &MacAddr,
        tid: u8,
        dialog_token: u8,
        status_code: u16,
        negotiated_win_size: u8,
        timeout_tu: u16,
        now_us: i64,
    ) -> bool {
        let Some(idx) = self.find_tx_idx(&peer_mac, tid) else {
            return false;
        };
        let sess = &mut self.tx_sessions[idx];
        if sess.state != TxBaState::AddbaSent || sess.dialog_token != dialog_token {
            return false;
        }

        sess.last_activity_us = now_us;
        sess.state_entered_us = now_us;

        if status_code == BA_STATUS_SUCCESS && negotiated_win_size > 0 {
            sess.state = TxBaState::Established;
            sess.win_size = negotiated_win_size.min(sess.win_size).clamp(1, MAX_BA_WIN_SIZE as u8);
            if timeout_tu != 0 {
                sess.timeout_tu = timeout_tu;
            }
            true
        } else {
            sess.state = TxBaState::Disabled;
            false
        }
    }

    /// Re-enables a `Disabled` TX BA session back to `Idle` so ADDBA can be retried.
    pub fn reset_disabled_tx(&mut self, peer_mac: &MacAddr, tid: u8) -> bool {
        if let Some(idx) = self.find_tx_idx(peer_mac, tid) {
            if self.tx_sessions[idx].state == TxBaState::Disabled {
                self.tx_sessions[idx].state = TxBaState::Idle;
                return true;
            }
        }
        false
    }

    /// Processes an incoming ADDBA Request from `peer_mac` for `tid`, establishing
    /// the RX BA session and initialising its reorder buffer at `ssn`.
    pub fn handle_addba_request(
        &mut self,
        peer_mac: MacAddr,
        tid: u8,
        dialog_token: u8,
        ssn: u16,
        requested_win_size: u8,
        timeout_tu: u16,
        now_us: i64,
    ) -> AddbaRespParams {
        if tid >= 8 || peer_mac == ZERO_MAC || (peer_mac[0] & 0x01) != 0 {
            return AddbaRespParams {
                peer_mac,
                tid,
                dialog_token,
                status_code: BA_STATUS_DECLINED,
                win_size: 0,
                timeout_tu: 0,
                amsdu_supported: false,
                immediate_ba: true,
                should_setup_hw: false,
            };
        }

        let Some(idx) = self.find_or_alloc_rx_idx(&peer_mac, tid) else {
            return AddbaRespParams {
                peer_mac,
                tid,
                dialog_token,
                status_code: BA_STATUS_DECLINED,
                win_size: 0,
                timeout_tu: 0,
                amsdu_supported: false,
                immediate_ba: true,
                should_setup_hw: false,
            };
        };

        let win_size = if requested_win_size == 0 {
            DEFAULT_BA_WIN_SIZE
        } else {
            requested_win_size.clamp(1, MAX_BA_WIN_SIZE as u8)
        };

        // Release any previous reorder slots if peer is re-establishing the session.
        self.rx_sessions[idx].reorder.clear(&mut self.rx_pool);
        self.rx_sessions[idx].state = RxBaState::Established;
        self.rx_sessions[idx].timeout_tu = timeout_tu;
        self.rx_sessions[idx].last_activity_us = now_us;
        self.rx_sessions[idx].reorder = RxReorderBuffer::new(ssn & SEQ_MASK, win_size);

        AddbaRespParams {
            peer_mac,
            tid,
            dialog_token,
            status_code: BA_STATUS_SUCCESS,
            win_size,
            timeout_tu,
            amsdu_supported: false,
            immediate_ba: true,
            should_setup_hw: true,
        }
    }

    /// Handles an incoming DELBA frame. Per IEEE 802.11, `is_initiator == true`
    /// tears down our RX recipient session; `is_initiator == false` tears down our TX originator session.
    /// Returns `true` if a matching session was active and torn down (and RX HW teardown is needed when `is_initiator == true`).
    pub fn handle_delba_rx(&mut self, peer_mac: &MacAddr, tid: u8, is_initiator: bool) -> bool {
        if is_initiator {
            self.teardown_rx(peer_mac, tid)
        } else {
            self.teardown_tx(peer_mac, tid)
        }
    }

    /// Tears down the TX originator BA session for `(peer_mac, tid)` back to `Idle`.
    pub fn teardown_tx(&mut self, peer_mac: &MacAddr, tid: u8) -> bool {
        if let Some(idx) = self.find_tx_idx(peer_mac, tid) {
            let was_established = self.tx_sessions[idx].state != TxBaState::Idle;
            let next_seq = self.tx_sessions[idx].next_seq;
            self.tx_sessions[idx] = TxBaSession::empty();
            self.tx_sessions[idx].active = true;
            self.tx_sessions[idx].peer_mac = *peer_mac;
            self.tx_sessions[idx].tid = tid;
            self.tx_sessions[idx].next_seq = next_seq;
            was_established
        } else {
            false
        }
    }

    /// Tears down the RX recipient BA session for `(peer_mac, tid)` and frees buffered slots.
    pub fn teardown_rx(&mut self, peer_mac: &MacAddr, tid: u8) -> bool {
        if let Some(idx) = self.find_rx_idx(peer_mac, tid) {
            let was_established = self.rx_sessions[idx].state == RxBaState::Established;
            self.rx_sessions[idx].reorder.clear(&mut self.rx_pool);
            self.rx_sessions[idx] = RxBaSession::empty();
            was_established
        } else {
            false
        }
    }

    /// Tears down all TX and RX BA sessions associated with `peer_mac`.
    pub fn remove_peer(&mut self, peer_mac: &MacAddr) {
        for s in &mut self.tx_sessions {
            if s.active && s.peer_mac == *peer_mac {
                *s = TxBaSession::empty();
            }
        }
        for s in &mut self.rx_sessions {
            if s.active && s.peer_mac == *peer_mac {
                s.reorder.clear(&mut self.rx_pool);
                *s = RxBaSession::empty();
            }
        }
    }

    /// Processes an incoming Compressed Block Ack (`BA`) bitmap for TX originator tracking.
    pub fn process_tx_ba_bitmap(
        &mut self,
        peer_mac: &MacAddr,
        tid: u8,
        ssn: u16,
        bitmap: u64,
        now_us: i64,
    ) -> Option<BaAckSummary> {
        let idx = self.find_tx_idx(peer_mac, tid)?;
        let sess = &mut self.tx_sessions[idx];
        if sess.state != TxBaState::Established {
            return None;
        }
        sess.last_activity_us = now_us;

        let win = sess.win_size.min(MAX_BA_WIN_SIZE as u8);
        let mut acked_count = 0u8;
        let mut missing_count = 0u8;
        let mut missing_seqs = [0u16; MAX_BA_WIN_SIZE];

        let mut i = 0u8;
        while i < win {
            if (bitmap & (1u64 << i)) != 0 {
                acked_count = acked_count.saturating_add(1);
            } else {
                missing_seqs[missing_count as usize] = seq_add(ssn, i as u16);
                missing_count = missing_count.saturating_add(1);
            }
            i += 1;
        }

        Some(BaAckSummary {
            ssn: ssn & SEQ_MASK,
            bitmap,
            acked_count,
            missing_count,
            missing_seqs,
        })
    }

    /// Feeds an incoming QoS Data MPDU into the peer's RX Block Ack reorder buffer.
    /// In-order frames are delivered immediately via `deliver(seq, payload)`.
    pub fn receive_mpdu<F: FnMut(u16, &[u8])>(
        &mut self,
        peer_mac: &MacAddr,
        tid: u8,
        seq: u16,
        payload: &[u8],
        now_us: i64,
        deliver: F,
    ) -> ReorderOutcome {
        let Some(idx) = self.find_rx_idx(peer_mac, tid) else {
            return ReorderOutcome::NoSession;
        };
        if self.rx_sessions[idx].state != RxBaState::Established {
            return ReorderOutcome::NoSession;
        }
        self.rx_sessions[idx].last_activity_us = now_us;
        self.rx_sessions[idx]
            .reorder
            .insert(&mut self.rx_pool, seq, payload, now_us, deliver)
    }

    /// Processes an incoming Compressed Block Ack Request (`BAR`), advancing the RX
    /// window if needed and returning a `BlockAckParams` response plus delivered frame count.
    pub fn handle_bar<F: FnMut(u16, &[u8])>(
        &mut self,
        peer_mac: &MacAddr,
        tid: u8,
        bar_ssn: u16,
        now_us: i64,
        deliver: F,
    ) -> Option<(BlockAckParams, usize)> {
        let idx = self.find_rx_idx(peer_mac, tid)?;
        if self.rx_sessions[idx].state != RxBaState::Established {
            return None;
        }
        self.rx_sessions[idx].last_activity_us = now_us;
        let (ba_ssn, bitmap, delivered) = self.rx_sessions[idx].reorder.process_bar(
            &mut self.rx_pool,
            bar_ssn,
            now_us,
            deliver,
        );
        Some((
            BlockAckParams {
                peer_mac: *peer_mac,
                tid,
                ssn: ba_ssn,
                bitmap,
            },
            delivered,
        ))
    }

    /// Periodic tick advancing aged RX reorder gaps, expiring stale BA sessions,
    /// and timing out unanswered ADDBA Requests.
    pub fn ampdu_tick<D, E>(
        &mut self,
        now_us: i64,
        mut on_deliver: D,
        mut on_event: E,
    ) -> usize
    where
        D: FnMut(&MacAddr, u8, u16, &[u8]),
        E: FnMut(AmpduTickEvent),
    {
        let mut total_delivered = 0usize;
        let reorder_timeout = self.effective_reorder_timeout_us();
        let addba_timeout = self.effective_addba_timeout_us();

        let mut i = 0;
        while i < MAX_BA_SESSIONS {
            if self.rx_sessions[i].active && self.rx_sessions[i].state == RxBaState::Established {
                let peer = self.rx_sessions[i].peer_mac;
                let tid = self.rx_sessions[i].tid;

                let delivered = self.rx_sessions[i].reorder.flush_aged(
                    &mut self.rx_pool,
                    now_us,
                    reorder_timeout,
                    |seq, payload| on_deliver(&peer, tid, seq, payload),
                );
                total_delivered += delivered;

                let tu = self.rx_sessions[i].timeout_tu;
                if tu > 0 {
                    let expire_us = (tu as i64) * 1024;
                    if now_us.saturating_sub(self.rx_sessions[i].last_activity_us) >= expire_us {
                        self.rx_sessions[i].reorder.clear(&mut self.rx_pool);
                        self.rx_sessions[i] = RxBaSession::empty();
                        on_event(AmpduTickEvent::RxSessionExpired {
                            peer_mac: peer,
                            tid,
                        });
                    }
                }
            }

            if self.tx_sessions[i].active {
                let peer = self.tx_sessions[i].peer_mac;
                let tid = self.tx_sessions[i].tid;
                match self.tx_sessions[i].state {
                    TxBaState::AddbaSent => {
                        if now_us.saturating_sub(self.tx_sessions[i].state_entered_us)
                            >= addba_timeout
                        {
                            self.tx_sessions[i].state = TxBaState::Idle;
                            on_event(AmpduTickEvent::TxAddbaTimedOut {
                                peer_mac: peer,
                                tid,
                            });
                        }
                    }
                    TxBaState::Established => {
                        let tu = self.tx_sessions[i].timeout_tu;
                        if tu > 0 {
                            let expire_us = (tu as i64) * 1024;
                            if now_us.saturating_sub(self.tx_sessions[i].last_activity_us)
                                >= expire_us
                            {
                                let next_seq = self.tx_sessions[i].next_seq;
                                self.tx_sessions[i] = TxBaSession::empty();
                                self.tx_sessions[i].active = true;
                                self.tx_sessions[i].peer_mac = peer;
                                self.tx_sessions[i].tid = tid;
                                self.tx_sessions[i].next_seq = next_seq;
                                on_event(AmpduTickEvent::TxSessionExpired {
                                    peer_mac: peer,
                                    tid,
                                });
                            }
                        }
                    }
                    TxBaState::Idle | TxBaState::Disabled => {}
                }
            }
            i += 1;
        }

        total_delivered
    }

    /// Returns the number of RX reorder pool slots currently occupied.
    pub fn rx_pool_used(&self) -> usize {
        self.rx_pool.used_slots()
    }
}

/// Outcome returned by `TxAmpduCollector::submit_frame()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxSubmitOutcome {
    /// Sent immediately as a single MPDU via `MacBackendIo::tx_80211`.
    SentSingle,
    /// Queued in the `(peer_mac, tid)` A-MPDU batch (current queue length).
    Queued(usize),
    /// Queue reached batch size and flushed `count` subframes.
    FlushedBatch(usize),
}

#[derive(Clone, Copy)]
struct TxPoolSlot {
    in_use: bool,
    len: u16,
    tx_ctx: usize,
    data: [u8; MAX_AMPDU_FRAME_LEN],
}

impl TxPoolSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            len: 0,
            tx_ctx: 0,
            data: [0u8; MAX_AMPDU_FRAME_LEN],
        }
    }
}

#[derive(Clone, Copy)]
struct TxAmpduQueue {
    active: bool,
    peer_mac: MacAddr,
    tid: u8,
    count: u8,
    rate: u32,
    flags: u8,
    crypto_key_slot: u8,
    tx_retries_limit: u8,
    created_us: i64,
    slots: [u8; RS_AMPDU_MAX_SUBFRAMES_USIZE],
}

impl TxAmpduQueue {
    const fn empty() -> Self {
        Self {
            active: false,
            peer_mac: ZERO_MAC,
            tid: 0,
            count: 0,
            rate: 0,
            flags: 0,
            crypto_key_slot: 0,
            tx_retries_limit: 0,
            created_us: 0,
            slots: [EMPTY_SLOT; RS_AMPDU_MAX_SUBFRAMES_USIZE],
        }
    }
}

/// Fixed-capacity TX A-MPDU batch collector queuing up to `RS_AMPDU_MAX_SUBFRAMES`
/// (8) QoS data subframes per `(peer_mac, tid)` before invoking `MacBackendIo::tx_ampdu_batch`.
pub struct TxAmpduCollector {
    queues: [TxAmpduQueue; TX_AMPDU_QUEUE_COUNT],
    pool: [TxPoolSlot; TX_AMPDU_POOL_SIZE],
}

impl Default for TxAmpduCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl TxAmpduCollector {
    pub const fn new() -> Self {
        Self {
            queues: [TxAmpduQueue::empty(); TX_AMPDU_QUEUE_COUNT],
            pool: [TxPoolSlot::empty(); TX_AMPDU_POOL_SIZE],
        }
    }

    /// Resets all pending queues and frame pool slots in-place with zero stack allocation.
    pub fn clear(&mut self) {
        // SAFETY: All fields of `TxAmpduCollector` (including `EMPTY_SLOT == 0`)
        // are valid when zero-initialised.
        unsafe {
            core::ptr::write_bytes(self as *mut Self, 0, 1);
        }
    }

    pub fn queued_count(&self, peer_mac: &MacAddr, tid: u8) -> usize {
        self.find_queue(peer_mac, tid)
            .map_or(0, |idx| self.queues[idx].count as usize)
    }

    pub fn total_queued(&self) -> usize {
        let mut total = 0;
        for q in &self.queues {
            if q.active {
                total += q.count as usize;
            }
        }
        total
    }

    fn find_queue(&self, peer_mac: &MacAddr, tid: u8) -> Option<usize> {
        let mut i = 0;
        while i < TX_AMPDU_QUEUE_COUNT {
            if self.queues[i].active
                && self.queues[i].peer_mac == *peer_mac
                && self.queues[i].tid == tid
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    fn alloc_pool_slot(&mut self, payload: &[u8], tx_ctx: usize) -> Option<u8> {
        if payload.len() > MAX_AMPDU_FRAME_LEN {
            return None;
        }
        let mut i = 0;
        while i < TX_AMPDU_POOL_SIZE {
            if !self.pool[i].in_use {
                self.pool[i].in_use = true;
                self.pool[i].len = payload.len() as u16;
                self.pool[i].tx_ctx = tx_ctx;
                self.pool[i].data[..payload.len()].copy_from_slice(payload);
                return Some(i as u8);
            }
            i += 1;
        }
        None
    }

    fn free_pool_slot(&mut self, idx: u8) {
        let i = idx as usize;
        if i < TX_AMPDU_POOL_SIZE {
            self.pool[i].in_use = false;
            self.pool[i].len = 0;
        }
    }

    fn oldest_active_queue(&self) -> Option<usize> {
        let mut oldest_idx: Option<usize> = None;
        let mut oldest_ts = i64::MAX;
        let mut i = 0;
        while i < TX_AMPDU_QUEUE_COUNT {
            if self.queues[i].active && self.queues[i].count > 0 && self.queues[i].created_us < oldest_ts {
                oldest_ts = self.queues[i].created_us;
                oldest_idx = Some(i);
            }
            i += 1;
        }
        oldest_idx
    }

    fn flush_queue_idx<IO: MacBackendIo>(&mut self, q_idx: usize, io: &mut IO) -> Result<usize, ()> {
        if q_idx >= TX_AMPDU_QUEUE_COUNT || !self.queues[q_idx].active || self.queues[q_idx].count == 0 {
            return Ok(0);
        }

        let count = self.queues[q_idx].count as usize;
        let tid = self.queues[q_idx].tid;
        let base_flags = self.queues[q_idx].flags & !TX_FLAG_AMPDU;
        let crypto_key_slot = self.queues[q_idx].crypto_key_slot;
        let rate = self.queues[q_idx].rate;
        let tx_retries_limit = self.queues[q_idx].tx_retries_limit;
        let slot_indices = self.queues[q_idx].slots;

        let res = if count == 1 {
            let p_idx = (slot_indices[0] - 1) as usize;
            let slot = &self.pool[p_idx];
            io.tx_80211(TxFrameRequest {
                payload: &slot.data[..slot.len as usize],
                rate,
                flags: base_flags,
                crypto_key_slot,
                tid,
                tx_retries_limit,
                tx_ctx: slot.tx_ctx,
            })
        } else {
            let ampdu_flags = base_flags | TX_FLAG_AMPDU;
            let mut reqs = [TxFrameRequest {
                payload: &[],
                rate,
                flags: ampdu_flags,
                crypto_key_slot,
                tid,
                tx_retries_limit,
                tx_ctx: 0,
            }; RS_AMPDU_MAX_SUBFRAMES_USIZE];

            let mut last_ctx = 0usize;
            let mut k = 0;
            while k < count {
                let p_idx = (slot_indices[k] - 1) as usize;
                let slot = &self.pool[p_idx];
                reqs[k] = TxFrameRequest {
                    payload: &slot.data[..slot.len as usize],
                    rate,
                    flags: ampdu_flags,
                    crypto_key_slot,
                    tid,
                    tx_retries_limit,
                    tx_ctx: slot.tx_ctx,
                };
                last_ctx = slot.tx_ctx;
                k += 1;
            }

            io.tx_ampdu_batch(
                &reqs[..count],
                tid,
                ampdu_flags,
                crypto_key_slot,
                rate,
                last_ctx,
            )
        };

        let mut k = 0;
        while k < count {
            if slot_indices[k] != EMPTY_SLOT {
                self.free_pool_slot(slot_indices[k] - 1);
            }
            k += 1;
        }
        self.queues[q_idx] = TxAmpduQueue::empty();

        res.map(|()| count)
    }

    /// Submits a frame for transmission:
    /// - When `is_qos_data` is true, `peer_mac` is unicast, and `ba_table` has an
    ///   `Established` TX BA session for `(peer_mac, tid)`, buffers up to
    ///   `RS_AMPDU_MAX_SUBFRAMES` (8) subframes and auto-flushes via `tx_ampdu_batch`.
    /// - Otherwise falls back immediately to single-MPDU `tx_80211`.
    pub fn submit_frame<IO: MacBackendIo>(
        &mut self,
        ba_table: &BaSessionTable,
        io: &mut IO,
        peer_mac: MacAddr,
        tid: u8,
        is_qos_data: bool,
        req: TxFrameRequest<'_>,
        now_us: i64,
    ) -> Result<TxSubmitOutcome, ()> {
        let can_ampdu = is_qos_data
            && tid < 8
            && (peer_mac[0] & 0x01) == 0
            && req.payload.len() <= MAX_AMPDU_FRAME_LEN
            && ba_table.is_tx_ba_established(&peer_mac, tid);

        if !can_ampdu {
            let mut single = req;
            single.flags &= !TX_FLAG_AMPDU;
            io.tx_80211(single)?;
            return Ok(TxSubmitOutcome::SentSingle);
        }

        let norm_flags = req.flags & !TX_FLAG_AMPDU;

        // Flush existing queue if TX parameters changed so batch headers match every subframe.
        if let Some(q_idx) = self.find_queue(&peer_mac, tid) {
            let q = &self.queues[q_idx];
            if q.rate != req.rate
                || q.crypto_key_slot != req.crypto_key_slot
                || (q.flags & !TX_FLAG_AMPDU) != norm_flags
            {
                let _ = self.flush_queue_idx(q_idx, io);
            }
        }

        // Ensure a pool slot is available; flush oldest queue if pool is full.
        let pool_idx = match self.alloc_pool_slot(req.payload, req.tx_ctx) {
            Some(idx) => idx,
            None => {
                if let Some(oldest) = self.oldest_active_queue() {
                    let _ = self.flush_queue_idx(oldest, io);
                }
                match self.alloc_pool_slot(req.payload, req.tx_ctx) {
                    Some(idx) => idx,
                    None => {
                        let mut single = req;
                        single.flags &= !TX_FLAG_AMPDU;
                        io.tx_80211(single)?;
                        return Ok(TxSubmitOutcome::SentSingle);
                    }
                }
            }
        };

        let q_idx = if let Some(idx) = self.find_queue(&peer_mac, tid) {
            idx
        } else {
            let mut free_q: Option<usize> = None;
            let mut i = 0;
            while i < TX_AMPDU_QUEUE_COUNT {
                if !self.queues[i].active {
                    free_q = Some(i);
                    break;
                }
                i += 1;
            }
            let idx = match free_q {
                Some(i) => i,
                None => {
                    let victim = self.oldest_active_queue().unwrap_or(0);
                    let _ = self.flush_queue_idx(victim, io);
                    victim
                }
            };
            self.queues[idx] = TxAmpduQueue {
                active: true,
                peer_mac,
                tid,
                count: 0,
                rate: req.rate,
                flags: norm_flags,
                crypto_key_slot: req.crypto_key_slot,
                tx_retries_limit: req.tx_retries_limit,
                created_us: now_us,
                slots: [EMPTY_SLOT; RS_AMPDU_MAX_SUBFRAMES_USIZE],
            };
            idx
        };

        let c = self.queues[q_idx].count as usize;
        self.queues[q_idx].slots[c] = pool_idx + 1;
        self.queues[q_idx].count += 1;

        let max_batch = ba_table
            .tx_win_size(&peer_mac, tid)
            .map_or(RS_AMPDU_MAX_SUBFRAMES_USIZE, |w| {
                (w as usize).clamp(1, RS_AMPDU_MAX_SUBFRAMES_USIZE)
            });

        if self.queues[q_idx].count as usize >= max_batch {
            let flushed = self.flush_queue_idx(q_idx, io)?;
            Ok(TxSubmitOutcome::FlushedBatch(flushed))
        } else {
            Ok(TxSubmitOutcome::Queued(self.queues[q_idx].count as usize))
        }
    }

    /// Flushes any pending batch for `(peer_mac, tid)`.
    pub fn flush_queue<IO: MacBackendIo>(
        &mut self,
        peer_mac: &MacAddr,
        tid: u8,
        io: &mut IO,
    ) -> Result<usize, ()> {
        if let Some(idx) = self.find_queue(peer_mac, tid) {
            self.flush_queue_idx(idx, io)
        } else {
            Ok(0)
        }
    }

    /// Flushes all pending queues (e.g. at the end of a MAC event-loop tick).
    pub fn flush_all<IO: MacBackendIo>(&mut self, io: &mut IO) -> usize {
        let mut total = 0;
        let mut i = 0;
        while i < TX_AMPDU_QUEUE_COUNT {
            if self.queues[i].active && self.queues[i].count > 0 {
                if let Ok(n) = self.flush_queue_idx(i, io) {
                    total += n;
                }
            }
            i += 1;
        }
        total
    }

    /// Flushes queues whose oldest subframe has waited at least `max_age_us`.
    pub fn flush_expired<IO: MacBackendIo>(
        &mut self,
        now_us: i64,
        max_age_us: i64,
        io: &mut IO,
    ) -> usize {
        let mut total = 0;
        let mut i = 0;
        while i < TX_AMPDU_QUEUE_COUNT {
            if self.queues[i].active
                && self.queues[i].count > 0
                && now_us.saturating_sub(self.queues[i].created_us) >= max_age_us
            {
                if let Ok(n) = self.flush_queue_idx(i, io) {
                    total += n;
                }
            }
            i += 1;
        }
        total
    }

    /// Drops any pending TX subframes queued for `peer_mac` (e.g. on disconnect).
    pub fn remove_peer(&mut self, peer_mac: &MacAddr) {
        for q in &mut self.queues {
            if q.active && q.peer_mac == *peer_mac {
                let mut k = 0;
                while k < q.count as usize {
                    let slot_val = q.slots[k];
                    if slot_val != EMPTY_SLOT {
                        let s = (slot_val - 1) as usize;
                        if s < TX_AMPDU_POOL_SIZE {
                            self.pool[s].in_use = false;
                            self.pool[s].len = 0;
                        }
                    }
                    k += 1;
                }
                *q = TxAmpduQueue::empty();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ChannelBandwidth, KeyCipher, OperatingMode};

    const PEER_1: MacAddr = [0x02, 0x10, 0x20, 0x30, 0x40, 0x50];
    const PEER_2: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];

    struct MockIo {
        single_tx_count: usize,
        batch_tx_count: usize,
        last_batch_len: usize,
        last_batch_flags: u8,
        last_single_flags: u8,
        total_subframes_in_batches: usize,
    }

    impl MockIo {
        fn new() -> Self {
            Self {
                single_tx_count: 0,
                batch_tx_count: 0,
                last_batch_len: 0,
                last_batch_flags: 0,
                last_single_flags: 0,
                total_subframes_in_batches: 0,
            }
        }
    }

    impl MacBackendIo for MockIo {
        fn now_us(&self) -> i64 { 0 }
        fn fill_random(&mut self, _out: &mut [u8]) -> Result<(), ()> { Ok(()) }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            self.single_tx_count += 1;
            self.last_single_flags = req.flags;
            Ok(())
        }
        fn tx_ampdu_batch(
            &mut self,
            requests: &[TxFrameRequest<'_>],
            _tid: u8,
            flags: u8,
            _crypto_key_slot: u8,
            _rate: u32,
            _tx_ctx: usize,
        ) -> Result<(), ()> {
            self.batch_tx_count += 1;
            self.last_batch_len = requests.len();
            self.last_batch_flags = flags;
            self.total_subframes_in_batches += requests.len();
            Ok(())
        }
        fn rx_to_netif(&mut self, _i: sys::rs_mac_interface_type_t, _e: &[u8]) -> Result<(), ()> { Ok(()) }
        fn mark_iface_up(&mut self, _i: sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _i: sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, _ch: u8, _bw: ChannelBandwidth) {}
        fn set_operating_mode(&mut self, _m: OperatingMode) {}
        fn filters_set_scanning(&mut self, _s: u8, _o: &MacAddr) {}
        fn filters_set_client(&mut self, _s: u8, _o: &MacAddr, _b: &MacAddr) {}
        fn filters_set_ap(&mut self, _s: u8, _b: &MacAddr) {}
        fn filters_set_mesh(&mut self, _s: u8, _o: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, _s: u8, _m: &MacAddr, _c: KeyCipher, _k: &[u8; 16], _p: bool) -> bool { true }
        fn hw_crypto_clear_key(&mut self, _s: u8) {}
        fn hw_ba_rx_setup(&mut self, _m: &MacAddr, _t: u8, _s: u16, _w: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _m: &MacAddr, _t: u8) {}
        fn get_iface_mac(&self, _i: sys::rs_mac_interface_type_t) -> MacAddr { PEER_1 }
        fn post_wifi_event(&mut self, _id: i32, _d: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _lvl: u8, _tag: &str, _msg: &str) {}
    }

    #[test]
    fn addba_and_delba_state_transitions() {
        let mut ba = BaSessionTable::new();
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Idle);
        assert!(!ba.is_tx_ba_established(&PEER_1, 0));

        // Sequence number wraps cleanly at 4096.
        for _ in 0..4095 {
            ba.assign_tx_seq(&PEER_1, 0);
        }
        assert_eq!(ba.assign_tx_seq(&PEER_1, 0), 4095);
        assert_eq!(ba.assign_tx_seq(&PEER_1, 0), 0);

        assert_eq!(ba.next_tx_seq(&PEER_1, 0), 1);
        let req = ba.initiate_addba(PEER_1, 0, 16, 100, 10_000).unwrap();
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::AddbaSent);
        assert_eq!(req.win_size, MAX_BA_WIN_SIZE as u8);
        assert_eq!(req.ssn, 1);

        // Wrong dialog token is ignored.
        assert!(!ba.handle_addba_response(&PEER_1, 0, req.dialog_token.wrapping_add(1), 0, 8, 0, 11_000));
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::AddbaSent);

        // Success with peer clamping window to 8 establishes TX BA.
        assert!(ba.handle_addba_response(&PEER_1, 0, req.dialog_token, BA_STATUS_SUCCESS, 8, 0, 12_000));
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Established);
        assert_eq!(ba.tx_win_size(&PEER_1, 0), Some(8));

        // Declined ADDBA transitions to Disabled (tested on TID 1).
        let req2 = ba.initiate_addba(PEER_1, 1, 8, 0, 13_000).unwrap();
        assert!(!ba.handle_addba_response(&PEER_1, 1, req2.dialog_token, BA_STATUS_DECLINED, 0, 0, 14_000));
        assert_eq!(ba.tx_state(&PEER_1, 1), TxBaState::Disabled);
        assert!(ba.reset_disabled_tx(&PEER_1, 1));
        assert_eq!(ba.tx_state(&PEER_1, 1), TxBaState::Idle);

        // DELBA from recipient (initiator == false) tears down TX session.
        assert!(ba.handle_delba_rx(&PEER_1, 0, false));
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Idle);

        // Incoming ADDBA Request establishes RX session and DELBA from initiator tears it down.
        let resp = ba.handle_addba_request(PEER_2, 0, 5, 100, 16, 0, 15_000);
        assert_eq!(resp.status_code, BA_STATUS_SUCCESS);
        assert!(resp.should_setup_hw);
        assert_eq!(ba.rx_state(&PEER_2, 0), RxBaState::Established);
        assert!(ba.handle_delba_rx(&PEER_2, 0, true));
        assert_eq!(ba.rx_state(&PEER_2, 0), RxBaState::Idle);
    }

    #[test]
    fn tx_ampdu_collector_batches_and_falls_back_cleanly() {
        let mut ba = BaSessionTable::new();
        let mut io = MockIo::new();
        let mut tx = TxAmpduCollector::new();

        let payload = [0xAAu8; 64];
        let req = TxFrameRequest {
            payload: &payload,
            rate: 0x15,
            flags: sys::RS_TX_FLAG_REPORT_STATUS as u8,
            crypto_key_slot: 0xFF,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 1,
        };

        // Without established BA, QoS data falls back to single MPDU TX.
        assert_eq!(
            tx.submit_frame(&ba, &mut io, PEER_1, 0, true, req, 1_000).unwrap(),
            TxSubmitOutcome::SentSingle
        );
        assert_eq!(io.single_tx_count, 1);
        assert_eq!(io.last_single_flags & TX_FLAG_AMPDU, 0);

        // Establish TX BA with win_size = 8.
        let addba = ba.initiate_addba(PEER_1, 0, 8, 0, 2_000).unwrap();
        assert!(ba.handle_addba_response(&PEER_1, 0, addba.dialog_token, 0, 8, 0, 3_000));

        // Non-QoS / management frame still bypasses A-MPDU batching.
        assert_eq!(
            tx.submit_frame(&ba, &mut io, PEER_1, 0, false, req, 4_000).unwrap(),
            TxSubmitOutcome::SentSingle
        );
        assert_eq!(io.single_tx_count, 2);

        // Enqueue 8 QoS data subframes -> auto-flushes as one 8-subframe A-MPDU batch.
        for i in 0..7 {
            let mut r = req;
            r.tx_ctx = i + 10;
            assert_eq!(
                tx.submit_frame(&ba, &mut io, PEER_1, 0, true, r, 5_000 + i as i64).unwrap(),
                TxSubmitOutcome::Queued(i + 1)
            );
        }
        assert_eq!(io.batch_tx_count, 0);

        let mut r8 = req;
        r8.tx_ctx = 17;
        assert_eq!(
            tx.submit_frame(&ba, &mut io, PEER_1, 0, true, r8, 5_010).unwrap(),
            TxSubmitOutcome::FlushedBatch(8)
        );
        assert_eq!(io.batch_tx_count, 1);
        assert_eq!(io.last_batch_len, 8);
        assert_ne!(io.last_batch_flags & TX_FLAG_AMPDU, 0);
        assert_eq!(tx.total_queued(), 0);

        // Partial batch of 3 frames flushes cleanly on flush_all().
        for i in 0..3 {
            tx.submit_frame(&ba, &mut io, PEER_1, 0, true, req, 6_000 + i).unwrap();
        }
        assert_eq!(tx.flush_all(&mut io), 3);
        assert_eq!(io.batch_tx_count, 2);
        assert_eq!(io.last_batch_len, 3);
        assert_eq!(io.total_subframes_in_batches, 11);
    }

    #[test]
    fn rx_reorder_handles_out_of_order_wrap_and_duplicates() {
        let mut ba = BaSessionTable::new();
        let resp = ba.handle_addba_request(PEER_1, 0, 1, 4094, 8, 0, 1_000);
        assert_eq!(resp.status_code, BA_STATUS_SUCCESS);

        let mut delivered = [0u16; 16];
        let mut del_len = 0usize;

        // Out-of-order frames 4095, 0, 1 arrive before 4094 -> all buffered.
        for seq in [4095u16, 0, 1] {
            let p = [(seq & 0xFF) as u8; 32];
            let res = ba.receive_mpdu(&PEER_1, 0, seq, &p, 2_000, |_, _| {});
            assert_eq!(res, ReorderOutcome::Buffered);
        }

        // Duplicate buffered frame 0 -> dropped.
        assert_eq!(
            ba.receive_mpdu(&PEER_1, 0, 0, &[0u8; 32], 2_500, |_, _| {}),
            ReorderOutcome::Duplicate
        );

        // Frame 4094 arrives -> delivers 4094, 4095, 0, 1 in exact sequence order.
        let res = ba.receive_mpdu(&PEER_1, 0, 4094, &[0xFEu8; 32], 3_000, |seq, data| {
            assert_eq!(data.len(), 32);
            delivered[del_len] = seq;
            del_len += 1;
        });
        assert_eq!(res, ReorderOutcome::Delivered { count: 4 });
        assert_eq!(&delivered[..del_len], &[4094, 4095, 0, 1]);
        assert_eq!(ba.rx_win_start(&PEER_1, 0), Some(2));
        assert_eq!(ba.rx_pool_used(), 0);

        // Old duplicate 4095 -> dropped.
        assert_eq!(
            ba.receive_mpdu(&PEER_1, 0, 4095, &[0u8; 32], 3_500, |_, _| {}),
            ReorderOutcome::Duplicate
        );
    }

    #[test]
    fn rx_bar_advancement_and_compressed_ba_bitmap() {
        let mut ba = BaSessionTable::new();
        ba.handle_addba_request(PEER_1, 0, 2, 10, 8, 0, 1_000);

        // Receive 10 (in-order -> win_start=11), skip 11, receive 12, 14.
        ba.receive_mpdu(&PEER_1, 0, 10, b"f10", 2_000, |_, _| {});
        assert_eq!(ba.rx_win_start(&PEER_1, 0), Some(11));
        ba.receive_mpdu(&PEER_1, 0, 12, b"f12", 2_100, |_, _| {});
        ba.receive_mpdu(&PEER_1, 0, 14, b"f14", 2_200, |_, _| {});

        // BAR with SSN=10 yields bitmap anchored at 10: bit0(10)=1, bit1(11)=0, bit2(12)=1, bit4(14)=1.
        let (ack1, del1) = ba.handle_bar(&PEER_1, 0, 10, 2_500, |_, _| {}).unwrap();
        assert_eq!(del1, 0);
        assert_eq!(ack1.ssn, 10);
        assert_eq!(ack1.bitmap, 0b10101);

        // BAR advancing SSN to 12 flushes gap at 11, delivers contiguous 12, moves win_start=13!
        let mut seqs = [0u16; 4];
        let mut n = 0usize;
        let (ack2, del2) = ba
            .handle_bar(&PEER_1, 0, 12, 3_000, |s, _| {
                seqs[n] = s;
                n += 1;
            })
            .unwrap();
        assert_eq!(del2, 1);
        assert_eq!(&seqs[..n], &[12]);
        assert_eq!(ba.rx_win_start(&PEER_1, 0), Some(13));
        // Anchored at 12: bit0(12)=1 (delivered), bit1(13)=0 (missing), bit2(14)=1 (buffered).
        assert_eq!(ack2.ssn, 12);
        assert_eq!(ack2.bitmap, 0b101);
    }

    #[test]
    fn rx_aging_timeout_flushes_stuck_reorder_gap() {
        let mut ba = BaSessionTable::new();
        ba.set_reorder_timeout_us(50_000);
        ba.handle_addba_request(PEER_1, 0, 3, 20, 8, 0, 1_000);

        // Missing seq 20; 21 and 22 buffered at t=2_000.
        ba.receive_mpdu(&PEER_1, 0, 21, b"p21", 2_000, |_, _| {});
        ba.receive_mpdu(&PEER_1, 0, 22, b"p22", 2_500, |_, _| {});
        assert_eq!(ba.rx_pool_used(), 2);

        let mut delivered = [0u16; 4];
        let mut n = 0usize;

        // Before 50 ms timeout -> nothing flushed.
        let count_early = ba.ampdu_tick(
            40_000,
            |_, _, s, _| {
                delivered[n] = s;
                n += 1;
            },
            |_| {},
        );
        assert_eq!(count_early, 0);
        assert_eq!(ba.rx_pool_used(), 2);

        // After 50 ms timeout -> missing seq 20 skipped, 21 & 22 flushed in order!
        let count_aged = ba.ampdu_tick(
            52_000,
            |_, _, s, _| {
                delivered[n] = s;
                n += 1;
            },
            |_| {},
        );
        assert_eq!(count_aged, 2);
        assert_eq!(&delivered[..n], &[21, 22]);
        assert_eq!(ba.rx_win_start(&PEER_1, 0), Some(23));
        assert_eq!(ba.rx_pool_used(), 0);
    }

    #[test]
    fn wire_codec_round_trips_and_tx_ba_bitmap_summary() {
        let param = encode_ba_param_set(false, true, 5, 16);
        assert_eq!(decode_ba_param_set(param), (false, true, 5, 16));

        let ssc = encode_ssc(2047);
        assert_eq!(decode_ssc(ssc), 2047);

        let delba = encode_delba_param_set(true, 3);
        assert_eq!(decode_delba_param_set(delba), (true, 3));

        let ctrl = encode_compressed_ba_control(6);
        assert_eq!(decode_compressed_ba_control(ctrl), Some(6));

        let mut ba = BaSessionTable::new();
        let req = ba.initiate_addba(PEER_1, 0, 8, 0, 1_000).unwrap();
        assert!(ba.handle_addba_response(&PEER_1, 0, req.dialog_token, 0, 8, 0, 2_000));

        // Bitmap 0b1101_0111 -> missing bits 3 and 5 -> seqs 103 and 105.
        let summary = ba
            .process_tx_ba_bitmap(&PEER_1, 0, 100, 0b1101_0111, 3_000)
            .unwrap();
        assert_eq!(summary.acked_count, 6);
        assert_eq!(summary.missing_count, 2);
        assert_eq!(&summary.missing_seqs[..2], &[103, 105]);
    }

    #[test]
    fn rx_reorder_advances_window_when_frame_arrives_ahead_of_window() {
        let mut ba = BaSessionTable::new();
        ba.handle_addba_request(PEER_1, 0, 4, 0, 8, 0, 1_000);

        // Buffer 1 and 2 behind missing 0.
        assert_eq!(
            ba.receive_mpdu(&PEER_1, 0, 1, b"m1", 2_000, |_, _| {}),
            ReorderOutcome::Buffered
        );
        assert_eq!(
            ba.receive_mpdu(&PEER_1, 0, 2, b"m2", 2_100, |_, _| {}),
            ReorderOutcome::Buffered
        );

        // Frame 9 arrives ahead of [0..8): target_start = 9 + 1 - 8 = 2,
        // so slot 0 (empty) is skipped, buffered 1 & 2 flush in order, and win_start becomes 3.
        let mut out = [0u16; 8];
        let mut n = 0usize;
        let res = ba.receive_mpdu(&PEER_1, 0, 9, b"m9", 3_000, |seq, _| {
            out[n] = seq;
            n += 1;
        });
        assert_eq!(res, ReorderOutcome::Delivered { count: 2 });
        assert_eq!(&out[..n], &[1, 2]);
        assert_eq!(ba.rx_win_start(&PEER_1, 0), Some(3));
        assert_eq!(ba.rx_pool_used(), 1);
    }

    #[test]
    fn ampdu_tick_expires_stale_addba_and_inactive_sessions() {
        let mut ba = BaSessionTable::new();
        ba.set_addba_timeout_us(50_000);

        // Unanswered ADDBA times out after 50 ms.
        assert!(ba.initiate_addba(PEER_1, 0, 8, 10, 1_000).is_some());
        let mut events = [AmpduTickEvent::TxAddbaTimedOut { peer_mac: ZERO_MAC, tid: 0 }; 4];
        let mut ev_n = 0usize;
        ba.ampdu_tick(60_000, |_, _, _, _| {}, |ev| {
            events[ev_n] = ev;
            ev_n += 1;
        });
        assert_eq!(ev_n, 1);
        assert_eq!(events[0], AmpduTickEvent::TxAddbaTimedOut { peer_mac: PEER_1, tid: 0 });
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Idle);

        // Active TX & RX sessions with timeout_tu = 10 (~10.24 ms) expire when idle.
        let req = ba.initiate_addba(PEER_1, 0, 8, 10, 100_000).unwrap();
        assert!(ba.handle_addba_response(&PEER_1, 0, req.dialog_token, 0, 8, 10, 101_000));
        ba.handle_addba_request(PEER_2, 1, 7, 50, 8, 10, 101_000);

        ev_n = 0;
        ba.ampdu_tick(120_000, |_, _, _, _| {}, |ev| {
            events[ev_n] = ev;
            ev_n += 1;
        });
        assert_eq!(ev_n, 2);
        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Idle);
        assert_eq!(ba.rx_state(&PEER_2, 1), RxBaState::Idle);
    }

    #[test]
    fn tx_ampdu_collector_flushes_on_rate_change_and_separates_peers() {
        let mut ba = BaSessionTable::new();
        let mut io = MockIo::new();
        let mut tx = TxAmpduCollector::new();

        for peer in [PEER_1, PEER_2] {
            let r = ba.initiate_addba(peer, 0, 8, 0, 1_000).unwrap();
            assert!(ba.handle_addba_response(&peer, 0, r.dialog_token, 0, 8, 0, 2_000));
        }

        let payload = [0x55u8; 48];
        let req1 = TxFrameRequest {
            payload: &payload,
            rate: 0x14,
            flags: 0,
            crypto_key_slot: 0xFF,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 1,
        };
        let mut req2 = req1;
        req2.rate = 0x13;

        // Queue 2 frames at MCS4 for PEER_1, plus 2 frames for PEER_2.
        tx.submit_frame(&ba, &mut io, PEER_1, 0, true, req1, 3_000).unwrap();
        tx.submit_frame(&ba, &mut io, PEER_1, 0, true, req1, 3_100).unwrap();
        tx.submit_frame(&ba, &mut io, PEER_2, 0, true, req1, 3_200).unwrap();
        tx.submit_frame(&ba, &mut io, PEER_2, 0, true, req1, 3_300).unwrap();
        assert_eq!(tx.queued_count(&PEER_1, 0), 2);
        assert_eq!(tx.queued_count(&PEER_2, 0), 2);

        // Changing rate for PEER_1 flushes the MCS4 batch of 2 before queuing MCS3.
        tx.submit_frame(&ba, &mut io, PEER_1, 0, true, req2, 3_400).unwrap();
        assert_eq!(io.batch_tx_count, 1);
        assert_eq!(io.last_batch_len, 2);
        assert_eq!(tx.queued_count(&PEER_1, 0), 1);
        assert_eq!(tx.queued_count(&PEER_2, 0), 2);

        tx.remove_peer(&PEER_2);
        assert_eq!(tx.queued_count(&PEER_2, 0), 0);
        // Single remaining frame for PEER_1 flushes via single-MPDU tx_80211.
        assert_eq!(tx.flush_all(&mut io), 1);
        assert_eq!(io.single_tx_count, 1);
    }

    #[test]
    fn clear_resets_tables_in_place_without_stack_temporaries() {
        let mut ba = BaSessionTable::new();
        let mut tx = TxAmpduCollector::new();
        let mut io = MockIo::new();

        ba.assign_tx_seq(&PEER_1, 0);
        ba.assign_tx_seq(&PEER_1, 0);
        assert_eq!(ba.next_tx_seq(&PEER_1, 0), 2);

        let req = ba.initiate_addba(PEER_1, 0, 8, 0, 1_000).unwrap();
        assert_eq!(req.ssn, 2);
        assert!(ba.handle_addba_response(&PEER_1, 0, req.dialog_token, 0, 8, 0, 2_000));
        ba.handle_addba_request(PEER_1, 0, 1, 10, 8, 0, 2_000);
        ba.receive_mpdu(&PEER_1, 0, 11, b"ooo", 2_500, |_, _| {});
        assert_eq!(ba.rx_pool_used(), 1);

        let payload = [0x11u8; 32];
        let f = TxFrameRequest {
            payload: &payload,
            rate: 0x15,
            flags: 0,
            crypto_key_slot: 0xFF,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 1,
        };
        tx.submit_frame(&ba, &mut io, PEER_1, 0, true, f, 3_000).unwrap();
        assert_eq!(tx.total_queued(), 1);

        ba.clear();
        tx.clear();

        assert_eq!(ba.tx_state(&PEER_1, 0), TxBaState::Idle);
        assert_eq!(ba.rx_state(&PEER_1, 0), RxBaState::Idle);
        assert_eq!(ba.rx_pool_used(), 0);
        assert_eq!(ba.next_tx_seq(&PEER_1, 0), 0);
        assert_eq!(tx.total_queued(), 0);
    }
}
