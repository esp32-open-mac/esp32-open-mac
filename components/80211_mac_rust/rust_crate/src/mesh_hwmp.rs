//! IEEE 802.11s HWMP reactive/proactive RANN routing and path recovery (Milestone M4a).
//!
//! Pure `#![no_std]`, zero heap allocation, ported and completed from `components/openmac_mesh/`.

#![allow(dead_code)]

use crate::crypto::ccmp_encrypt_frame;
use crate::frame::{
    BufWriter, MacHeader, MeshActionFrame, PerrDest, PerrIe, PrepIe, PreqIe, PreqTarget, RannIe,
    ACTION_MESH_HWMP_PATH_SEL, PERR_MAX_DESTS, PREQ_FLAG_PROACTIVE_PREP, PREQ_MAX_TARGETS,
    PREQ_TARGET_FLAG_TO, PREQ_TARGET_FLAG_USN, REASON_MESH_NO_FORWARDING_PATH,
    REASON_MESH_PEERING_CANCELLED,
};
use crate::mesh_peering::MeshPeering;
use crate::rate::{bcast_rate, mgmt_rate};
use crate::types::{
    MacAddr, MacBackendIo, TxFrameRequest, BROADCAST_MAC, RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};
use crate::ffi;

pub const MESH_HWMP_MAX_PATHS: usize = 32;
pub const MESH_HWMP_MAX_PENDING_PER_PATH: usize = 4;
pub const MESH_HWMP_PENDING_POOL_SIZE: usize = 8;
pub const MESH_HWMP_PREQ_CACHE_SIZE: usize = 32;
pub const MESH_HWMP_RANN_CACHE_SIZE: usize = 8;
pub const MESH_HWMP_MAX_METRIC: u32 = 0x00FF_FFFF;
pub const MESH_HWMP_DEFAULT_TTL: u8 = 31;
pub const MESH_HWMP_PATH_TIMEOUT_US: i64 = 5_120_000;
pub const MESH_HWMP_PREQ_RETRY_US: i64 = 500_000;
pub const MESH_HWMP_PREQ_MAX_RETRIES: u8 = 3;
pub const MESH_HWMP_MAX_PAYLOAD_LEN: usize = 1520;
pub const MESH_HWMP_DEFAULT_RANN_INTERVAL_US: i64 = 5_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MeshRootMode {
    NonRoot = 0,
    RannRoot = 1,
    ProactivePreqRoot = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshPath {
    pub in_use: bool,
    pub valid: bool,
    pub resolving: bool,
    pub sn_valid: bool,
    pub dst: MacAddr,
    pub next_hop: MacAddr,
    pub sn: u32,
    pub metric: u32,
    pub hop_count: u8,
    pub expiry_us: i64,
    pub last_preq_us: i64,
    pub last_used_us: i64,
    pub preq_retries: u8,
}

impl MeshPath {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            valid: false,
            resolving: false,
            sn_valid: false,
            dst: ZERO_MAC,
            next_hop: ZERO_MAC,
            sn: 0,
            metric: 0,
            hop_count: 0,
            expiry_us: 0,
            last_preq_us: 0,
            last_used_us: 0,
            preq_retries: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct PendingPacket {
    pub in_use: bool,
    pub path_idx: u8,
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub ethertype: u16,
    pub payload: [u8; MESH_HWMP_MAX_PAYLOAD_LEN],
    pub payload_len: usize,
    pub queued_us: i64,
}

impl PendingPacket {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            path_idx: 0,
            dst_mac: ZERO_MAC,
            src_mac: ZERO_MAC,
            ethertype: 0,
            payload: [0; MESH_HWMP_MAX_PAYLOAD_LEN],
            payload_len: 0,
            queued_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct PreqCacheEntry {
    valid: bool,
    orig_addr: MacAddr,
    preq_id: u32,
    orig_sn: u32,
    metric: u32,
}

impl PreqCacheEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            orig_addr: ZERO_MAC,
            preq_id: 0,
            orig_sn: 0,
            metric: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RannCacheEntry {
    valid: bool,
    root_addr: MacAddr,
    hwmp_seqno: u32,
    metric: u32,
    last_reg_seqno: u32,
}

impl RannCacheEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            root_addr: ZERO_MAC,
            hwmp_seqno: 0,
            metric: 0,
            last_reg_seqno: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshHwmpStats {
    pub preq_tx: u32,
    pub preq_rx: u32,
    pub preq_dup_dropped: u32,
    pub prep_tx: u32,
    pub prep_rx: u32,
    pub perr_tx: u32,
    pub perr_rx: u32,
    pub rann_tx: u32,
    pub rann_rx: u32,
    pub pending_queued: u32,
    pub pending_flushed: u32,
    pub pending_dropped: u32,
    pub pmf_errors: u32,
}

#[inline]
fn sn_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
fn sn_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}

#[inline]
fn sat_add_metric(a: u32, b: u32) -> u32 {
    (a as u64 + b as u64).clamp(1, MESH_HWMP_MAX_METRIC as u64) as u32
}

pub struct MeshHwmp {
    pub root_mode: MeshRootMode,
    pub rann_interval_us: i64,
    last_root_announce_us: i64,
    own_hwmp_seqno: u32,
    own_preq_id: u32,
    paths: [MeshPath; MESH_HWMP_MAX_PATHS],
    pending_pool: [PendingPacket; MESH_HWMP_PENDING_POOL_SIZE],
    preq_cache: [PreqCacheEntry; MESH_HWMP_PREQ_CACHE_SIZE],
    preq_cache_head: usize,
    rann_cache: [RannCacheEntry; MESH_HWMP_RANN_CACHE_SIZE],
    rann_cache_head: usize,
    pub stats: MeshHwmpStats,
}

impl MeshHwmp {
    pub const fn empty() -> Self {
        const EMPTY_PATH: MeshPath = MeshPath::empty();
        const EMPTY_PENDING: PendingPacket = PendingPacket::empty();
        const EMPTY_PREQ: PreqCacheEntry = PreqCacheEntry::empty();
        const EMPTY_RANN: RannCacheEntry = RannCacheEntry::empty();
        Self {
            root_mode: MeshRootMode::NonRoot,
            rann_interval_us: MESH_HWMP_DEFAULT_RANN_INTERVAL_US,
            last_root_announce_us: 0,
            own_hwmp_seqno: 1,
            own_preq_id: 0,
            paths: [EMPTY_PATH; MESH_HWMP_MAX_PATHS],
            pending_pool: [EMPTY_PENDING; MESH_HWMP_PENDING_POOL_SIZE],
            preq_cache: [EMPTY_PREQ; MESH_HWMP_PREQ_CACHE_SIZE],
            preq_cache_head: 0,
            rann_cache: [EMPTY_RANN; MESH_HWMP_RANN_CACHE_SIZE],
            rann_cache_head: 0,
            stats: MeshHwmpStats {
                preq_tx: 0,
                preq_rx: 0,
                preq_dup_dropped: 0,
                prep_tx: 0,
                prep_rx: 0,
                perr_tx: 0,
                perr_rx: 0,
                rann_tx: 0,
                rann_rx: 0,
                pending_queued: 0,
                pending_flushed: 0,
                pending_dropped: 0,
                pmf_errors: 0,
            },
        }
    }

    pub fn init(&mut self, root_mode: MeshRootMode, rann_interval_ms: u32, now_us: i64) {
        *self = Self::empty();
        self.root_mode = root_mode;
        self.rann_interval_us = if rann_interval_ms == 0 {
            MESH_HWMP_DEFAULT_RANN_INTERVAL_US
        } else {
            (rann_interval_ms as i64) * 1_000
        };
        self.last_root_announce_us = now_us;
        self.own_hwmp_seqno = 1;
    }

    pub fn lookup(&self, peering: &MeshPeering, dst_mac: &MacAddr, now_us: i64) -> Option<&MeshPath> {
        for p in &self.paths {
            if p.in_use && p.valid && p.dst == *dst_mac {
                if now_us > p.expiry_us {
                    return None;
                }
                if !peering.is_estab(&p.next_hop) {
                    return None;
                }
                return Some(p);
            }
        }
        None
    }

    pub fn mark_path_used(&mut self, dst_mac: &MacAddr, now_us: i64) {
        for p in &mut self.paths {
            if p.in_use && p.valid && p.dst == *dst_mac {
                p.last_used_us = now_us;
                return;
            }
        }
    }

    fn find_or_alloc_path_idx(
        &mut self,
        dst_mac: &MacAddr,
        create: bool,
        now_us: i64,
    ) -> Option<usize> {
        let mut free_idx: Option<usize> = None;
        let mut evict_idx: Option<usize> = None;

        for (i, p) in self.paths.iter().enumerate() {
            if p.in_use {
                if p.dst == *dst_mac {
                    return Some(i);
                }
                if !p.valid && !p.resolving && evict_idx.is_none() {
                    evict_idx = Some(i);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        if !create {
            return None;
        }

        let idx = if let Some(i) = free_idx.or(evict_idx) {
            i
        } else {
            let mut best = 0usize;
            for i in 1..MESH_HWMP_MAX_PATHS {
                if self.paths[i].expiry_us < self.paths[best].expiry_us {
                    best = i;
                }
            }
            self.drop_pending_for_path(best as u8);
            best
        };

        self.paths[idx] = MeshPath::empty();
        self.paths[idx].in_use = true;
        self.paths[idx].dst = *dst_mac;
        self.paths[idx].expiry_us = now_us.saturating_add(MESH_HWMP_PATH_TIMEOUT_US);
        Some(idx)
    }

    fn drop_pending_for_path(&mut self, path_idx: u8) {
        for pkt in &mut self.pending_pool {
            if pkt.in_use && pkt.path_idx == path_idx {
                pkt.in_use = false;
                self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
            }
        }
    }

    fn has_pending_for_path(&self, path_idx: u8) -> bool {
        self.pending_pool
            .iter()
            .any(|pkt| pkt.in_use && pkt.path_idx == path_idx)
    }

    /// Drains any pending TX packets whose target path has now resolved.
    pub fn drain_ready_pending<F>(&mut self, now_us: i64, mut on_flush: F)
    where
        F: FnMut(&PendingPacket, &MacAddr),
    {
        loop {
            let mut best_i: Option<usize> = None;
            for (i, pkt) in self.pending_pool.iter().enumerate() {
                if !pkt.in_use {
                    continue;
                }
                let pi = pkt.path_idx as usize;
                if pi >= MESH_HWMP_MAX_PATHS || !self.paths[pi].in_use || !self.paths[pi].valid {
                    continue;
                }
                let replace = match best_i {
                    None => true,
                    Some(bi) => pkt.queued_us < self.pending_pool[bi].queued_us,
                };
                if replace {
                    best_i = Some(i);
                }
            }
            let Some(idx) = best_i else {
                break;
            };
            let pi = self.pending_pool[idx].path_idx as usize;
            let next_hop = self.paths[pi].next_hop;
            self.paths[pi].last_used_us = now_us;
            on_flush(&self.pending_pool[idx], &next_hop);
            self.pending_pool[idx].in_use = false;
            self.stats.pending_flushed = self.stats.pending_flushed.saturating_add(1);
        }
    }

    pub fn update_path(
        &mut self,
        peering: &MeshPeering,
        dst_mac: &MacAddr,
        next_hop: &MacAddr,
        sn: u32,
        sn_valid: bool,
        metric: u32,
        hop_count: u8,
        lifetime_us: i64,
        now_us: i64,
    ) -> bool {
        if *dst_mac == peering.cfg.own_mac || !peering.is_estab(next_hop) {
            return false;
        }
        let Some(idx) = self.find_or_alloc_path_idx(dst_mac, true, now_us) else {
            return false;
        };

        let p = &mut self.paths[idx];
        let mut should_update = false;
        if !p.valid || now_us > p.expiry_us {
            should_update = true;
        } else if sn_valid && !p.sn_valid {
            should_update = true;
        } else if sn_valid && p.sn_valid {
            if sn_gt(sn, p.sn) || (sn == p.sn && metric < p.metric) {
                should_update = true;
            } else if sn == p.sn && metric == p.metric && p.next_hop == *next_hop {
                let lt = if lifetime_us > 0 {
                    lifetime_us
                } else {
                    MESH_HWMP_PATH_TIMEOUT_US
                };
                p.expiry_us = now_us.saturating_add(lt);
                return true;
            }
        } else if !sn_valid && metric < p.metric {
            should_update = true;
        }

        if !should_update {
            return false;
        }

        let lt = if lifetime_us > 0 {
            lifetime_us
        } else {
            MESH_HWMP_PATH_TIMEOUT_US
        };
        p.valid = true;
        p.resolving = false;
        p.next_hop = *next_hop;
        if sn_valid {
            p.sn = sn;
            p.sn_valid = true;
        }
        p.metric = metric.max(1);
        p.hop_count = hop_count;
        p.expiry_us = now_us.saturating_add(lt);
        p.preq_retries = 0;
        true
    }

    pub fn queue_pending(
        &mut self,
        path_dst: &MacAddr,
        eth_dst: &MacAddr,
        eth_src: &MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
    ) -> bool {
        if payload.len() > MESH_HWMP_MAX_PAYLOAD_LEN {
            return false;
        }
        let Some(path_idx) = self.find_or_alloc_path_idx(path_dst, true, now_us) else {
            return false;
        };

        let mut path_cnt = 0usize;
        let mut oldest_path_slot: Option<usize> = None;
        let mut free_slot: Option<usize> = None;
        let mut oldest_global_slot: Option<usize> = None;

        for (i, pkt) in self.pending_pool.iter().enumerate() {
            if !pkt.in_use {
                if free_slot.is_none() {
                    free_slot = Some(i);
                }
                continue;
            }
            if oldest_global_slot.is_none_or(|g| pkt.queued_us < self.pending_pool[g].queued_us) {
                oldest_global_slot = Some(i);
            }
            if pkt.path_idx as usize == path_idx {
                path_cnt += 1;
                if oldest_path_slot.is_none_or(|o| pkt.queued_us < self.pending_pool[o].queued_us) {
                    oldest_path_slot = Some(i);
                }
            }
        }

        let dst_slot = if path_cnt >= MESH_HWMP_MAX_PENDING_PER_PATH {
            let Some(s) = oldest_path_slot else {
                return false;
            };
            self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
            s
        } else if let Some(s) = free_slot {
            s
        } else {
            let Some(s) = oldest_global_slot else {
                return false;
            };
            self.stats.pending_dropped = self.stats.pending_dropped.saturating_add(1);
            s
        };

        let pkt = &mut self.pending_pool[dst_slot];
        pkt.in_use = true;
        pkt.path_idx = path_idx as u8;
        pkt.dst_mac = *eth_dst;
        pkt.src_mac = *eth_src;
        pkt.ethertype = ethertype;
        pkt.payload[..payload.len()].copy_from_slice(payload);
        pkt.payload_len = payload.len();
        pkt.queued_us = now_us;
        self.stats.pending_queued = self.stats.pending_queued.saturating_add(1);
        true
    }

    fn send_action<IO: MacBackendIo>(
        &self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        plain: &[u8],
        io: &mut IO,
    ) -> bool {
        let is_bcast = ra == BROADCAST_MAC;
        let rate_dec = if is_bcast { bcast_rate() } else { mgmt_rate() };
        let flags = if is_bcast {
            ffi::sys::RS_TX_FLAG_NO_ACK as u8
        } else {
            ffi::sys::RS_TX_FLAG_NONE as u8
        };

        if peering.cfg.sae_enabled {
            if is_bcast {
                peering.own_mgtk_tx_pn = peering.own_mgtk_tx_pn.saturating_add(1);
                let pn = peering.own_mgtk_tx_pn;
                let mut enc = [0u8; 512];
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &peering.own_mgtk,
                    pn,
                    peering.own_mgtk_key_id,
                    &plain[..24],
                    &plain[24..],
                    &mut enc,
                ) else {
                    return false;
                };
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &enc[..enc_len],
                        rate: rate_dec.phy_rate,
                        flags,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid: 0,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }

            let Some(peer) = peering.find_peer_mut(&ra) else {
                return false;
            };
            if peer.mpm_state != crate::mesh_peering::MpmState::Estab || !peer.has_mtk {
                return false;
            }
            peer.mgmt_tx_pn = peer.mgmt_tx_pn.saturating_add(1);
            let pn = peer.mgmt_tx_pn;
            let mut enc = [0u8; 512];
            let Ok(enc_len) =
                ccmp_encrypt_frame(&peer.mtk, pn, 0, &plain[..24], &plain[24..], &mut enc)
            else {
                return false;
            };
            return io
                .tx_80211(TxFrameRequest {
                    payload: &enc[..enc_len],
                    rate: rate_dec.phy_rate,
                    flags,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid: 0,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                })
                .is_ok();
        }

        if !is_bcast && !peering.is_estab(&ra) {
            return false;
        }
        io.tx_80211(TxFrameRequest {
            payload: plain,
            rate: rate_dec.phy_rate,
            flags,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        })
        .is_ok()
    }

    fn send_preq<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        preq: &PreqIe,
        io: &mut IO,
    ) -> bool {
        let mut frame = [0u8; 512];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if MeshActionFrame::build_preq(&mut w, ra, peering.cfg.own_mac, seq, preq).is_err() {
                return false;
            }
            w.len()
        };
        if self.send_action(peering, ra, &frame[..len], io) {
            self.stats.preq_tx = self.stats.preq_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn send_prep<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        prep: &PrepIe,
        io: &mut IO,
    ) -> bool {
        let mut frame = [0u8; 256];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if MeshActionFrame::build_prep(&mut w, ra, peering.cfg.own_mac, seq, prep).is_err() {
                return false;
            }
            w.len()
        };
        if self.send_action(peering, ra, &frame[..len], io) {
            self.stats.prep_tx = self.stats.prep_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn send_perr<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        perr: &PerrIe,
        io: &mut IO,
    ) -> bool {
        let mut frame = [0u8; 512];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if MeshActionFrame::build_perr(&mut w, ra, peering.cfg.own_mac, seq, perr).is_err() {
                return false;
            }
            w.len()
        };
        if self.send_action(peering, ra, &frame[..len], io) {
            self.stats.perr_tx = self.stats.perr_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn send_rann<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        rann: &RannIe,
        io: &mut IO,
    ) -> bool {
        let mut frame = [0u8; 128];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if MeshActionFrame::build_rann(&mut w, ra, peering.cfg.own_mac, seq, rann).is_err() {
                return false;
            }
            w.len()
        };
        if self.send_action(peering, ra, &frame[..len], io) {
            self.stats.rann_tx = self.stats.rann_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn trigger_preq<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        dst_mac: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if *dst_mac == peering.cfg.own_mac || peering.estab_count() == 0 {
            return false;
        }
        let Some(idx) = self.find_or_alloc_path_idx(dst_mac, true, now_us) else {
            return false;
        };

        if self.paths[idx].resolving
            && now_us.saturating_sub(self.paths[idx].last_preq_us) < 100_000
        {
            return true;
        }

        self.paths[idx].resolving = true;
        self.paths[idx].last_preq_us = now_us;

        self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
        self.own_preq_id = self.own_preq_id.wrapping_add(1);

        let mut targets = [PreqTarget::default(); PREQ_MAX_TARGETS];
        targets[0] = PreqTarget {
            flags: PREQ_TARGET_FLAG_TO
                | if self.paths[idx].sn_valid {
                    0
                } else {
                    PREQ_TARGET_FLAG_USN
                },
            target_addr: *dst_mac,
            target_hwmp_seqno: if self.paths[idx].sn_valid {
                self.paths[idx].sn
            } else {
                0
            },
        };

        let preq = PreqIe {
            flags: 0,
            hop_count: 0,
            ttl: MESH_HWMP_DEFAULT_TTL,
            preq_id: self.own_preq_id,
            orig_addr: peering.cfg.own_mac,
            orig_hwmp_seqno: self.own_hwmp_seqno,
            orig_ext_addr: None,
            lifetime: 5000,
            metric: 0,
            target_count: 1,
            targets,
        };
        self.send_preq(peering, BROADCAST_MAC, &preq, io)
    }

    /// Broadcasts a proactive RANN (Root Announcement) when configured as `MeshRootMode::RannRoot`,
    /// or a proactive PREQ when configured as `MeshRootMode::ProactivePreqRoot`.
    pub fn send_root_announcement<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        io: &mut IO,
    ) -> bool {
        if peering.estab_count() == 0 {
            return false;
        }
        match self.root_mode {
            MeshRootMode::NonRoot => false,
            MeshRootMode::RannRoot => {
                self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
                let interval_tu = (self.rann_interval_us / 1024).clamp(1, u32::MAX as i64) as u32;
                let rann = RannIe {
                    flags: 0,
                    hop_count: 0,
                    ttl: MESH_HWMP_DEFAULT_TTL,
                    root_addr: peering.cfg.own_mac,
                    hwmp_seqno: self.own_hwmp_seqno,
                    interval: interval_tu,
                    metric: 0,
                };
                self.send_rann(peering, BROADCAST_MAC, &rann, io)
            }
            MeshRootMode::ProactivePreqRoot => {
                self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
                self.own_preq_id = self.own_preq_id.wrapping_add(1);
                let mut targets = [PreqTarget::default(); PREQ_MAX_TARGETS];
                targets[0] = PreqTarget {
                    flags: PREQ_TARGET_FLAG_TO | PREQ_TARGET_FLAG_USN,
                    target_addr: BROADCAST_MAC,
                    target_hwmp_seqno: 0,
                };
                let preq = PreqIe {
                    flags: PREQ_FLAG_PROACTIVE_PREP,
                    hop_count: 0,
                    ttl: MESH_HWMP_DEFAULT_TTL,
                    preq_id: self.own_preq_id,
                    orig_addr: peering.cfg.own_mac,
                    orig_hwmp_seqno: self.own_hwmp_seqno,
                    orig_ext_addr: None,
                    lifetime: 5000,
                    metric: 0,
                    target_count: 1,
                    targets,
                };
                self.send_preq(peering, BROADCAST_MAC, &preq, io)
            }
        }
    }

    fn preq_cache_check_and_update(
        &mut self,
        orig_addr: &MacAddr,
        preq_id: u32,
        orig_sn: u32,
        total_metric: u32,
    ) -> bool {
        for e in &mut self.preq_cache {
            if e.valid && e.preq_id == preq_id && e.orig_addr == *orig_addr {
                if sn_gt(orig_sn, e.orig_sn) || (orig_sn == e.orig_sn && total_metric < e.metric)
                {
                    e.orig_sn = orig_sn;
                    e.metric = total_metric;
                    return true;
                }
                return false;
            }
        }

        let slot = &mut self.preq_cache[self.preq_cache_head];
        self.preq_cache_head = (self.preq_cache_head + 1) % MESH_HWMP_PREQ_CACHE_SIZE;
        *slot = PreqCacheEntry {
            valid: true,
            orig_addr: *orig_addr,
            preq_id,
            orig_sn,
            metric: total_metric,
        };
        true
    }

    fn rann_cache_check_and_update(
        &mut self,
        root_addr: &MacAddr,
        hwmp_seqno: u32,
        total_metric: u32,
    ) -> (bool, bool) {
        // Returns (accepted, needs_registration_preq)
        for e in &mut self.rann_cache {
            if e.valid && e.root_addr == *root_addr {
                if sn_gt(hwmp_seqno, e.hwmp_seqno) {
                    e.hwmp_seqno = hwmp_seqno;
                    e.metric = total_metric;
                    let need_reg = e.last_reg_seqno != hwmp_seqno;
                    if need_reg {
                        e.last_reg_seqno = hwmp_seqno;
                    }
                    return (true, need_reg);
                }
                if hwmp_seqno == e.hwmp_seqno && total_metric < e.metric {
                    e.metric = total_metric;
                    let need_reg = e.last_reg_seqno != hwmp_seqno;
                    if need_reg {
                        e.last_reg_seqno = hwmp_seqno;
                    }
                    return (true, need_reg);
                }
                return (false, false);
            }
        }

        let slot = &mut self.rann_cache[self.rann_cache_head];
        self.rann_cache_head = (self.rann_cache_head + 1) % MESH_HWMP_RANN_CACHE_SIZE;
        *slot = RannCacheEntry {
            valid: true,
            root_addr: *root_addr,
            hwmp_seqno,
            metric: total_metric,
            last_reg_seqno: hwmp_seqno,
        };
        (true, true)
    }

    fn handle_preq<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        link_metric: u32,
        preq: &PreqIe,
        now_us: i64,
        io: &mut IO,
    ) {
        self.stats.preq_rx = self.stats.preq_rx.saturating_add(1);
        if preq.ttl == 0 || preq.target_count == 0 || preq.orig_addr == peering.cfg.own_mac {
            return;
        }

        let total_metric = sat_add_metric(preq.metric, link_metric);
        let lifetime_us = if preq.lifetime > 0 {
            (preq.lifetime as i64) * 1024
        } else {
            MESH_HWMP_PATH_TIMEOUT_US
        };

        if !self.preq_cache_check_and_update(
            &preq.orig_addr,
            preq.preq_id,
            preq.orig_hwmp_seqno,
            total_metric,
        ) {
            self.stats.preq_dup_dropped = self.stats.preq_dup_dropped.saturating_add(1);
            return;
        }

        if preq.orig_addr != hdr.addr2 && self.lookup(peering, &hdr.addr2, now_us).is_none() {
            self.update_path(
                peering,
                &hdr.addr2,
                &hdr.addr2,
                0,
                false,
                link_metric,
                1,
                lifetime_us,
                now_us,
            );
        }

        self.update_path(
            peering,
            &preq.orig_addr,
            &hdr.addr2,
            preq.orig_hwmp_seqno,
            true,
            total_metric,
            preq.hop_count.saturating_add(1),
            lifetime_us,
            now_us,
        );

        let is_proactive = (preq.flags & PREQ_FLAG_PROACTIVE_PREP) != 0;
        if is_proactive {
            self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
            let prep = PrepIe {
                flags: 0,
                hop_count: 0,
                ttl: MESH_HWMP_DEFAULT_TTL,
                target_addr: peering.cfg.own_mac,
                target_hwmp_seqno: self.own_hwmp_seqno,
                target_ext_addr: None,
                lifetime: if preq.lifetime > 0 { preq.lifetime } else { 5000 },
                metric: 0,
                orig_addr: preq.orig_addr,
                orig_hwmp_seqno: preq.orig_hwmp_seqno,
            };
            self.send_prep(peering, hdr.addr2, &prep, io);
        }

        let mut fwd = *preq;
        fwd.hop_count = fwd.hop_count.saturating_add(1);
        fwd.ttl = fwd.ttl.saturating_sub(1);
        fwd.metric = total_metric;

        let mut fwd_targets = 0usize;
        let tcnt = (preq.target_count as usize).min(PREQ_MAX_TARGETS);
        for i in 0..tcnt {
            let t = preq.targets[i];
            if t.target_addr == peering.cfg.own_mac {
                if (t.flags & PREQ_TARGET_FLAG_USN) != 0
                    || !sn_gt(self.own_hwmp_seqno, t.target_hwmp_seqno)
                {
                    self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
                    if sn_gt(t.target_hwmp_seqno, self.own_hwmp_seqno) {
                        self.own_hwmp_seqno = t.target_hwmp_seqno.wrapping_add(1);
                    }
                }
                let prep = PrepIe {
                    flags: 0,
                    hop_count: 0,
                    ttl: MESH_HWMP_DEFAULT_TTL,
                    target_addr: peering.cfg.own_mac,
                    target_hwmp_seqno: self.own_hwmp_seqno,
                    target_ext_addr: None,
                    lifetime: if preq.lifetime > 0 { preq.lifetime } else { 5000 },
                    metric: 0,
                    orig_addr: preq.orig_addr,
                    orig_hwmp_seqno: preq.orig_hwmp_seqno,
                };
                self.send_prep(peering, hdr.addr2, &prep, io);
            } else if t.target_addr == BROADCAST_MAC {
                if fwd.ttl > 0 && fwd_targets < PREQ_MAX_TARGETS {
                    fwd.targets[fwd_targets] = t;
                    fwd_targets += 1;
                }
            } else {
                let mut replied_intermediate = false;
                if (t.flags & PREQ_TARGET_FLAG_TO) == 0 {
                    if let Some(tp) = self.lookup(peering, &t.target_addr, now_us) {
                        if tp.sn_valid
                            && ((t.flags & PREQ_TARGET_FLAG_USN) != 0
                                || sn_ge(tp.sn, t.target_hwmp_seqno))
                        {
                            let prep = PrepIe {
                                flags: 0,
                                hop_count: tp.hop_count,
                                ttl: MESH_HWMP_DEFAULT_TTL,
                                target_addr: t.target_addr,
                                target_hwmp_seqno: tp.sn,
                                target_ext_addr: None,
                                lifetime: if preq.lifetime > 0 { preq.lifetime } else { 5000 },
                                metric: tp.metric,
                                orig_addr: preq.orig_addr,
                                orig_hwmp_seqno: preq.orig_hwmp_seqno,
                            };
                            self.send_prep(peering, hdr.addr2, &prep, io);
                            replied_intermediate = true;
                        }
                    }
                }
                if !replied_intermediate && fwd.ttl > 0 && fwd_targets < PREQ_MAX_TARGETS {
                    fwd.targets[fwd_targets] = t;
                    fwd_targets += 1;
                }
            }
        }

        if fwd.ttl > 0 && fwd_targets > 0 {
            fwd.target_count = fwd_targets as u8;
            self.send_preq(peering, BROADCAST_MAC, &fwd, io);
        }
    }

    fn handle_prep<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        link_metric: u32,
        prep: &PrepIe,
        now_us: i64,
        io: &mut IO,
    ) {
        self.stats.prep_rx = self.stats.prep_rx.saturating_add(1);
        if prep.ttl == 0 || prep.target_addr == peering.cfg.own_mac {
            return;
        }

        let total_metric = sat_add_metric(prep.metric, link_metric);
        let lifetime_us = if prep.lifetime > 0 {
            (prep.lifetime as i64) * 1024
        } else {
            MESH_HWMP_PATH_TIMEOUT_US
        };

        self.update_path(
            peering,
            &prep.target_addr,
            &hdr.addr2,
            prep.target_hwmp_seqno,
            true,
            total_metric,
            prep.hop_count.saturating_add(1),
            lifetime_us,
            now_us,
        );

        if prep.orig_addr != peering.cfg.own_mac && prep.ttl > 1 {
            if let Some(orig_nh) = self
                .lookup(peering, &prep.orig_addr, now_us)
                .map(|p| p.next_hop)
            {
                let mut fwd = *prep;
                fwd.hop_count = fwd.hop_count.saturating_add(1);
                fwd.ttl = fwd.ttl.saturating_sub(1);
                fwd.metric = total_metric;
                self.send_prep(peering, orig_nh, &fwd, io);
            }
        }
    }

    fn handle_perr<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        perr: &PerrIe,
        now_us: i64,
        io: &mut IO,
    ) {
        self.stats.perr_rx = self.stats.perr_rx.saturating_add(1);
        if perr.ttl == 0 || perr.num_dests == 0 {
            return;
        }

        let mut fwd = PerrIe {
            ttl: perr.ttl.saturating_sub(1),
            num_dests: 0,
            dests: [PerrDest::default(); PERR_MAX_DESTS],
        };

        let n = (perr.num_dests as usize).min(PERR_MAX_DESTS);
        for i in 0..n {
            let d = perr.dests[i];
            if let Some(idx) = self.find_or_alloc_path_idx(&d.dest_addr, false, now_us) {
                let p = &mut self.paths[idx];
                if p.valid && p.next_hop == hdr.addr2 {
                    if !p.sn_valid || d.dest_hwmp_seqno == 0 || sn_ge(d.dest_hwmp_seqno, p.sn) {
                        p.valid = false;
                        p.resolving = false;
                        if d.dest_hwmp_seqno != 0 {
                            p.sn = d.dest_hwmp_seqno;
                            p.sn_valid = true;
                        }
                        if fwd.ttl > 0 && (fwd.num_dests as usize) < PERR_MAX_DESTS {
                            fwd.dests[fwd.num_dests as usize] = d;
                            fwd.num_dests += 1;
                        }
                    }
                }
            }
        }

        if fwd.ttl > 0 && fwd.num_dests > 0 && peering.estab_count() > 0 {
            self.send_perr(peering, BROADCAST_MAC, &fwd, io);
        }
    }

    fn handle_rann<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        link_metric: u32,
        rann: &RannIe,
        now_us: i64,
        io: &mut IO,
    ) {
        self.stats.rann_rx = self.stats.rann_rx.saturating_add(1);
        if rann.ttl == 0 || rann.root_addr == peering.cfg.own_mac {
            return;
        }

        let total_metric = sat_add_metric(rann.metric, link_metric);
        let (accepted, need_reg_preq) =
            self.rann_cache_check_and_update(&rann.root_addr, rann.hwmp_seqno, total_metric);
        if !accepted {
            return;
        }

        let lifetime_us = ((rann.interval as i64) * 1024 * 2).max(MESH_HWMP_PATH_TIMEOUT_US);
        self.update_path(
            peering,
            &rann.root_addr,
            &hdr.addr2,
            rann.hwmp_seqno,
            true,
            total_metric,
            rann.hop_count.saturating_add(1),
            lifetime_us,
            now_us,
        );

        if rann.ttl > 1 {
            let fwd_rann = RannIe {
                flags: rann.flags,
                hop_count: rann.hop_count.saturating_add(1),
                ttl: rann.ttl.saturating_sub(1),
                root_addr: rann.root_addr,
                hwmp_seqno: rann.hwmp_seqno,
                interval: rann.interval,
                metric: total_metric,
            };
            self.send_rann(peering, BROADCAST_MAC, &fwd_rann, io);
        }

        if need_reg_preq {
            self.own_hwmp_seqno = self.own_hwmp_seqno.wrapping_add(1).max(1);
            self.own_preq_id = self.own_preq_id.wrapping_add(1);
            let mut targets = [PreqTarget::default(); PREQ_MAX_TARGETS];
            targets[0] = PreqTarget {
                flags: PREQ_TARGET_FLAG_TO,
                target_addr: rann.root_addr,
                target_hwmp_seqno: rann.hwmp_seqno,
            };
            let reg_preq = PreqIe {
                flags: 0,
                hop_count: 0,
                ttl: MESH_HWMP_DEFAULT_TTL,
                preq_id: self.own_preq_id,
                orig_addr: peering.cfg.own_mac,
                orig_hwmp_seqno: self.own_hwmp_seqno,
                orig_ext_addr: None,
                lifetime: 5000,
                metric: 0,
                target_count: 1,
                targets,
            };
            self.send_preq(peering, hdr.addr2, &reg_preq, io);
        }
    }

    pub fn rx_action_body<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        let Some(peer_metric) = peering
            .find_peer(&hdr.addr2)
            .filter(|p| p.mpm_state == crate::mesh_peering::MpmState::Estab)
            .map(|p| if p.airtime_metric > 0 { p.airtime_metric } else { 100 })
        else {
            return;
        };

        let Ok(act) = MeshActionFrame::parse_body(body) else {
            return;
        };
        if act.action_code != ACTION_MESH_HWMP_PATH_SEL {
            return;
        }

        if let Some(ref preq) = act.preq {
            self.handle_preq(peering, hdr, peer_metric, preq, now_us, io);
        }
        if let Some(ref prep) = act.prep {
            self.handle_prep(peering, hdr, peer_metric, prep, now_us, io);
        }
        if let Some(ref perr) = act.perr {
            self.handle_perr(peering, hdr, perr, now_us, io);
        }
        if let Some(ref rann) = act.rann {
            self.handle_rann(peering, hdr, peer_metric, rann, now_us, io);
        }
    }

    /// Emits a PERR with `REASON_MESH_NO_FORWARDING_PATH` when unicast forwarding fails due to missing path.
    pub fn send_perr_no_path<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        unreachable_dst: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) {
        if peering.estab_count() == 0 {
            return;
        }
        let sn = if let Some(idx) = self.find_or_alloc_path_idx(unreachable_dst, false, now_us) {
            let p = &mut self.paths[idx];
            if p.sn_valid {
                p.sn = p.sn.wrapping_add(1);
                p.sn
            } else {
                0
            }
        } else {
            0
        };

        let mut dests = [PerrDest::default(); PERR_MAX_DESTS];
        dests[0] = PerrDest {
            flags: 0,
            dest_addr: *unreachable_dst,
            dest_hwmp_seqno: sn,
            dest_ext_addr: None,
            reason_code: REASON_MESH_NO_FORWARDING_PATH,
        };
        let perr = PerrIe {
            ttl: MESH_HWMP_DEFAULT_TTL,
            num_dests: 1,
            dests,
        };
        self.send_perr(peering, BROADCAST_MAC, &perr, io);
    }

    /// Handles consecutive TX failures reported by `PeerRateTable`: invalidates all paths via
    /// `next_hop`, emits PERR, and triggers recovery PREQ for active flows.
    pub fn on_tx_link_failure<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        next_hop: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) {
        let mut perr = PerrIe {
            ttl: MESH_HWMP_DEFAULT_TTL,
            num_dests: 0,
            dests: [PerrDest::default(); PERR_MAX_DESTS],
        };
        let mut recover_dsts = [ZERO_MAC; PERR_MAX_DESTS];
        let mut recover_cnt = 0usize;

        for idx in 0..MESH_HWMP_MAX_PATHS {
            if !self.paths[idx].in_use || !self.paths[idx].valid {
                continue;
            }
            let has_pending = self.has_pending_for_path(idx as u8);
            let p = &mut self.paths[idx];
            if p.next_hop == *next_hop || p.dst == *next_hop {
                let had_active_flow = has_pending
                    || (p.last_used_us > 0
                        && now_us.saturating_sub(p.last_used_us) < MESH_HWMP_PATH_TIMEOUT_US);
                p.valid = false;
                p.resolving = false;
                if p.sn_valid {
                    p.sn = p.sn.wrapping_add(1);
                }
                if (perr.num_dests as usize) < PERR_MAX_DESTS {
                    perr.dests[perr.num_dests as usize] = PerrDest {
                        flags: 0,
                        dest_addr: p.dst,
                        dest_hwmp_seqno: if p.sn_valid { p.sn } else { 0 },
                        dest_ext_addr: None,
                        reason_code: REASON_MESH_NO_FORWARDING_PATH,
                    };
                    perr.num_dests += 1;
                }
                if had_active_flow && p.dst != *next_hop && recover_cnt < PERR_MAX_DESTS {
                    recover_dsts[recover_cnt] = p.dst;
                    recover_cnt += 1;
                }
            }
        }

        if perr.num_dests > 0 && peering.estab_count() > 0 {
            self.send_perr(peering, BROADCAST_MAC, &perr, io);
        }
        for dst in recover_dsts.iter().take(recover_cnt) {
            self.trigger_preq(peering, dst, now_us, io);
        }
    }

    pub fn on_peer_lost<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        peer_mac: &MacAddr,
        io: &mut IO,
    ) {
        let mut perr = PerrIe {
            ttl: MESH_HWMP_DEFAULT_TTL,
            num_dests: 0,
            dests: [PerrDest::default(); PERR_MAX_DESTS],
        };
        for p in &mut self.paths {
            if !p.in_use || !p.valid {
                continue;
            }
            if p.next_hop == *peer_mac || p.dst == *peer_mac {
                p.valid = false;
                p.resolving = false;
                if p.sn_valid {
                    p.sn = p.sn.wrapping_add(1);
                }
                if (perr.num_dests as usize) < PERR_MAX_DESTS {
                    perr.dests[perr.num_dests as usize] = PerrDest {
                        flags: 0,
                        dest_addr: p.dst,
                        dest_hwmp_seqno: if p.sn_valid { p.sn } else { 0 },
                        dest_ext_addr: None,
                        reason_code: REASON_MESH_PEERING_CANCELLED,
                    };
                    perr.num_dests += 1;
                }
            }
        }
        if perr.num_dests > 0 && peering.estab_count() > 0 {
            self.send_perr(peering, BROADCAST_MAC, &perr, io);
        }
    }

    pub fn tick<IO: MacBackendIo>(&mut self, peering: &mut MeshPeering, now_us: i64, io: &mut IO) {
        if self.root_mode != MeshRootMode::NonRoot
            && peering.estab_count() > 0
            && now_us.saturating_sub(self.last_root_announce_us) >= self.rann_interval_us
        {
            self.last_root_announce_us = now_us;
            self.send_root_announcement(peering, io);
        }

        for i in 0..MESH_HWMP_MAX_PATHS {
            if !self.paths[i].in_use {
                continue;
            }
            if self.paths[i].valid && now_us > self.paths[i].expiry_us {
                self.paths[i].valid = false;
            }
            if self.paths[i].resolving
                && now_us.saturating_sub(self.paths[i].last_preq_us) >= MESH_HWMP_PREQ_RETRY_US
            {
                if self.paths[i].preq_retries >= MESH_HWMP_PREQ_MAX_RETRIES {
                    self.paths[i].resolving = false;
                    self.paths[i].preq_retries = 0;
                    self.drop_pending_for_path(i as u8);
                } else {
                    self.paths[i].preq_retries += 1;
                    let dst = self.paths[i].dst;
                    self.trigger_preq(peering, &dst, now_us, io);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_peering::MeshPeeringConfig;
    use crate::types::{ChannelBandwidth, KeyCipher, OperatingMode, RxCryptoStatus, RxFrameMeta};

    struct MockIo {
        tx: std::vec::Vec<(std::vec::Vec<u8>, u32)>,
        seed: u64,
    }

    impl MockIo {
        fn new() -> Self {
            Self { tx: std::vec::Vec::new(), seed: 42 }
        }
    }

    impl MacBackendIo for MockIo {
        fn now_us(&self) -> i64 { 0 }
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
            for b in out.iter_mut() {
                self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            self.tx.push((req.payload.to_vec(), req.rate));
            Ok(())
        }
        fn tx_ampdu_batch(&mut self, _: &[TxFrameRequest<'_>], _: u8, _: u8, _: u8, _: u32, _: usize) -> Result<(), ()> { Ok(()) }
        fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, _: &[u8]) -> Result<(), ()> { Ok(()) }
        fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, _: u8, _: &MacAddr, _: KeyCipher, _: &[u8; 16], _: bool) -> bool { true }
        fn hw_crypto_clear_key(&mut self, _: u8) {}
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: ffi::sys::rs_mac_interface_type_t) -> MacAddr { ZERO_MAC }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn open_peering(mac: MacAddr, io: &mut MockIo) -> MeshPeering {
        let mut p = MeshPeering::empty();
        let mut cfg = MeshPeeringConfig::default();
        cfg.own_mac = mac;
        cfg.sae_enabled = false;
        cfg.mesh_id[..4].copy_from_slice(b"mesh");
        cfg.mesh_id_len = 4;
        assert!(p.init(cfg, 0, io));
        p
    }

    fn force_estab(p: &mut MeshPeering, peer_mac: MacAddr, io: &mut MockIo) {
        let rx_meta = RxFrameMeta {
            rssi: -50,
            rate: 0x0B,
            mcs: 0,
            sig_mode: 0,
            cwb: false,
            sgi: false,
            channel: 1,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        let mut b = MeshPeering::empty();
        let mut cfg = MeshPeeringConfig::default();
        cfg.own_mac = peer_mac;
        cfg.sae_enabled = false;
        cfg.mesh_id[..4].copy_from_slice(b"mesh");
        cfg.mesh_id_len = 4;
        b.init(cfg, 0, io);
        let mut io2 = MockIo::new();
        b.send_beacon(100, &mut io2);
        for _ in 0..4 {
            for (f, _) in io2.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                p.rx_mgmt_frame(&h, hl, &f, &f[hl..], &rx_meta, 200, io);
            }
            for (f, _) in io.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                b.rx_mgmt_frame(&h, hl, &f, &f[hl..], &rx_meta, 300, &mut io2);
            }
        }
        assert!(p.is_estab(&peer_mac));
    }

    #[test]
    fn rann_broadcast_and_registration_preq() {
        let mac_r = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_n = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut io_r = MockIo::new();
        let mut io_n = MockIo::new();

        let mut pr = open_peering(mac_r, &mut io_r);
        let mut pn = open_peering(mac_n, &mut io_n);
        force_estab(&mut pr, mac_n, &mut io_r);
        force_estab(&mut pn, mac_r, &mut io_n);

        let mut hr = MeshHwmp::empty();
        let mut hn = MeshHwmp::empty();
        hr.init(MeshRootMode::RannRoot, 5000, 0);
        hn.init(MeshRootMode::NonRoot, 5000, 0);

        // Root announces RANN after 5000 ms
        hr.tick(&mut pr, 5_000_000, &mut io_r);
        assert_eq!(hr.stats.rann_tx, 1);

        for (f, _) in io_r.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            hn.rx_action_body(&mut pn, &h, &f[hl..], 5_001_000, &mut io_n);
        }
        assert_eq!(hn.stats.rann_rx, 1);
        assert!(hn.lookup(&pn, &mac_r, 5_001_000).is_some());
        // Node forwarded RANN + emitted registration PREQ
        assert_eq!(hn.stats.rann_tx, 1);
        assert_eq!(hn.stats.preq_tx, 1);

        // Root receives registration PREQ and emits PREP
        for (f, _) in io_n.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            if h.addr1 == mac_r || h.addr1 == BROADCAST_MAC {
                hr.rx_action_body(&mut pr, &h, &f[hl..], 5_002_000, &mut io_r);
            }
        }
        assert!(hr.lookup(&pr, &mac_n, 5_002_000).is_some());
        assert_eq!(hr.stats.prep_tx, 1);
    }

    #[test]
    fn tx_link_failure_emits_perr_and_recovery_preq() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mac_c = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let mac_d = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];

        let mut io = MockIo::new();
        let mut pa = open_peering(mac_a, &mut io);
        force_estab(&mut pa, mac_b, &mut io);
        force_estab(&mut pa, mac_d, &mut io);

        let mut ha = MeshHwmp::empty();
        ha.init(MeshRootMode::NonRoot, 5000, 0);
        assert!(ha.update_path(&pa, &mac_c, &mac_b, 1, true, 100, 2, 5_000_000, 1_000));
        ha.mark_path_used(&mac_c, 2_000);

        ha.on_tx_link_failure(&mut pa, &mac_b, 3_000, &mut io);
        assert!(ha.lookup(&pa, &mac_c, 3_000).is_none());
        assert_eq!(ha.stats.perr_tx, 1);
        assert_eq!(ha.stats.preq_tx, 1);
    }
}
