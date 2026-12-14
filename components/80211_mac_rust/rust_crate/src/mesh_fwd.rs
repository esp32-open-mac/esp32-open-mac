//! IEEE 802.11s 3/4-address forwarding, HW CCMP-128 offload/fallback, and PXU/PXUC proxy engine (Milestone M4a).
//!
//! Pure `#![no_std]`, zero heap allocation, ported and completed from `components/openmac_mesh/`.

#![allow(dead_code)]

use crate::ampdu::{BaSessionTable, TxAmpduCollector};
use crate::crypto::{ccmp_decrypt_frame, ccmp_encrypt_frame};
use crate::ffi;
use crate::frame::{
    ccmp_parse_hdr, write_hw_ccmp_tx_frame, BufReader, BufWriter, LlcSnap, MacHeader,
    MeshActionFrame, MeshControl, PxuIe, PxucIe, ACTION_CAT_MESH, ACTION_MESH_PROXY_UPDATE,
    ACTION_MESH_PROXY_UPDATE_CONFIRM, CCMP_HDR_LEN, CCMP_MIC_LEN, FC_STYPE_ACTION,
    FC_STYPE_DATA, FC_STYPE_QOS_DATA, MESH_CTRL_AE_1ADDR, MESH_CTRL_AE_2ADDR, MESH_CTRL_AE_NONE,
    PXU_FLAG_DELETE, PXU_MAX_ADDRS, QOS_MESH_CTRL_PRESENT, QOS_TID_MASK,
};
use crate::mesh_hwmp::{MeshHwmp, PendingPacket};
use crate::mesh_peering::{MeshPeering, MpmState};
use crate::rate::{bcast_rate, mgmt_rate, PeerRateTable};
use crate::types::{
    KeyCipher, MacAddr, MacBackendIo, RxCryptoStatus, TxFrameRequest, BROADCAST_MAC,
    RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const MESH_FWD_MAX_PROXY_ENTRIES: usize = 32;
pub const MESH_FWD_MAX_LOCAL_PROXIES: usize = 16;
pub const MESH_FWD_RMC_CACHE_SIZE: usize = 64;
pub const MESH_FWD_DEFAULT_TTL: u8 = 31;
pub const MESH_FWD_PROXY_TIMEOUT_US: i64 = 300_000_000;
pub const MESH_FWD_MAX_PAYLOAD_LEN: usize = 1520;
pub const HW_CRYPTO_SLOTS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshProxyEntry {
    pub in_use: bool,
    pub ext_mac: MacAddr,
    pub mesh_addr: MacAddr,
    pub last_seen_us: i64,
}

impl MeshProxyEntry {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ext_mac: ZERO_MAC,
            mesh_addr: ZERO_MAC,
            last_seen_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct LocalProxyEntry {
    in_use: bool,
    ext_mac: MacAddr,
    last_seen_us: i64,
}

impl LocalProxyEntry {
    const fn empty() -> Self {
        Self {
            in_use: false,
            ext_mac: ZERO_MAC,
            last_seen_us: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RmcEntry {
    valid: bool,
    orig_addr: MacAddr,
    seqno: u32,
}

impl RmcEntry {
    const fn empty() -> Self {
        Self {
            valid: false,
            orig_addr: ZERO_MAC,
            seqno: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshFwdStats {
    pub tx_unicast: u32,
    pub tx_multicast: u32,
    pub tx_queued: u32,
    pub tx_dropped_no_peer: u32,
    pub rx_delivered: u32,
    pub rx_decrypt_errors: u32,
    pub rx_dup_dropped: u32,
    pub rx_ttl_dropped: u32,
    pub fwd_tx: u32,
    pub fwd_ttl_dropped: u32,
    pub fwd_no_path: u32,
    pub pxu_tx: u32,
    pub pxu_rx: u32,
    pub pxuc_tx: u32,
    pub pxuc_rx: u32,
    pub proxy_expired: u32,
    pub proxy_purged: u32,
}

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

pub struct MeshFwd {
    own_mesh_seqno: u32,
    pxu_seqno: u8,
    pub use_hw_crypto_for_mesh_data: bool,
    hw_key_slots: [Option<MacAddr>; HW_CRYPTO_SLOTS],
    proxy_table: [MeshProxyEntry; MESH_FWD_MAX_PROXY_ENTRIES],
    local_proxies: [LocalProxyEntry; MESH_FWD_MAX_LOCAL_PROXIES],
    rmc: [RmcEntry; MESH_FWD_RMC_CACHE_SIZE],
    rmc_head: usize,
    pub stats: MeshFwdStats,
}

impl MeshFwd {
    pub const fn empty() -> Self {
        const EMPTY_PROXY: MeshProxyEntry = MeshProxyEntry::empty();
        const EMPTY_LOCAL: LocalProxyEntry = LocalProxyEntry::empty();
        const EMPTY_RMC: RmcEntry = RmcEntry::empty();
        Self {
            own_mesh_seqno: 0,
            pxu_seqno: 0,
            use_hw_crypto_for_mesh_data: false,
            hw_key_slots: [None; HW_CRYPTO_SLOTS],
            proxy_table: [EMPTY_PROXY; MESH_FWD_MAX_PROXY_ENTRIES],
            local_proxies: [EMPTY_LOCAL; MESH_FWD_MAX_LOCAL_PROXIES],
            rmc: [EMPTY_RMC; MESH_FWD_RMC_CACHE_SIZE],
            rmc_head: 0,
            stats: MeshFwdStats {
                tx_unicast: 0,
                tx_multicast: 0,
                tx_queued: 0,
                tx_dropped_no_peer: 0,
                rx_delivered: 0,
                rx_decrypt_errors: 0,
                rx_dup_dropped: 0,
                rx_ttl_dropped: 0,
                fwd_tx: 0,
                fwd_ttl_dropped: 0,
                fwd_no_path: 0,
                pxu_tx: 0,
                pxu_rx: 0,
                pxuc_tx: 0,
                pxuc_rx: 0,
                proxy_expired: 0,
                proxy_purged: 0,
            },
        }
    }

    pub fn init(&mut self, use_hw_crypto_for_mesh_data: bool) {
        *self = Self::empty();
        self.use_hw_crypto_for_mesh_data = use_hw_crypto_for_mesh_data;
    }

    fn rmc_check_and_insert(&mut self, orig_addr: &MacAddr, seqno: u32) -> bool {
        for e in &self.rmc {
            if e.valid && e.seqno == seqno && e.orig_addr == *orig_addr {
                return true;
            }
        }
        self.rmc[self.rmc_head] = RmcEntry {
            valid: true,
            orig_addr: *orig_addr,
            seqno,
        };
        self.rmc_head = (self.rmc_head + 1) % MESH_FWD_RMC_CACHE_SIZE;
        false
    }

    pub fn hw_slot_for_peer(&self, peer_mac: &MacAddr) -> Option<u8> {
        self.hw_key_slots
            .iter()
            .position(|s| *s == Some(*peer_mac))
            .map(|i| i as u8)
    }

    /// Allocates a hardware CCMP-128 key slot (`0..15`) when a peer reaches `ESTAB`.
    /// Falls back transparently to software CCMP-128 if slots are exhausted or disabled.
    pub fn on_peer_estab<IO: MacBackendIo>(
        &mut self,
        peering: &MeshPeering,
        peer_mac: &MacAddr,
        hw_crypto_enabled: bool,
        io: &mut IO,
    ) {
        if !hw_crypto_enabled || !peering.cfg.sae_enabled {
            return;
        }
        let Some(peer) = peering.find_peer(peer_mac) else {
            return;
        };
        if !peer.has_mtk {
            return;
        }
        if let Some(existing) = self.hw_slot_for_peer(peer_mac) {
            if !io.hw_crypto_set_key(
                existing,
                peer_mac,
                KeyCipher::Ccmp128,
                peer.mtk.as_bytes(),
                true,
            ) {
                self.hw_key_slots[existing as usize] = None;
            }
            return;
        }
        if let Some(free) = self.hw_key_slots.iter().position(|s| s.is_none()) {
            if io.hw_crypto_set_key(
                free as u8,
                peer_mac,
                KeyCipher::Ccmp128,
                peer.mtk.as_bytes(),
                true,
            ) {
                self.hw_key_slots[free] = Some(*peer_mac);
            }
        }
    }

    /// Releases hardware crypto slot and purges remote proxy entries on peer loss.
    pub fn on_peer_lost<IO: MacBackendIo>(&mut self, peer_mac: &MacAddr, io: &mut IO) {
        for (idx, slot) in self.hw_key_slots.iter_mut().enumerate() {
            if *slot == Some(*peer_mac) {
                io.hw_crypto_clear_key(idx as u8);
                *slot = None;
            }
        }
        self.proxy_purge_mesh_addr(peer_mac);
    }

    pub fn proxy_set(&mut self, ext_mac: &MacAddr, mesh_addr: &MacAddr, now_us: i64) -> bool {
        if *ext_mac == ZERO_MAC || is_mcast_mac(ext_mac) {
            return false;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = i64::MAX;

        for (i, e) in self.proxy_table.iter_mut().enumerate() {
            if e.in_use {
                if e.ext_mac == *ext_mac {
                    e.mesh_addr = *mesh_addr;
                    e.last_seen_us = now_us;
                    return true;
                }
                if e.last_seen_us < oldest_ts {
                    oldest_ts = e.last_seen_us;
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let idx = free_idx.unwrap_or(oldest_idx);
        self.proxy_table[idx] = MeshProxyEntry {
            in_use: true,
            ext_mac: *ext_mac,
            mesh_addr: *mesh_addr,
            last_seen_us: now_us,
        };
        true
    }

    pub fn proxy_lookup(&self, ext_mac: &MacAddr, now_us: i64) -> Option<MacAddr> {
        for e in &self.proxy_table {
            if e.in_use && e.ext_mac == *ext_mac {
                if now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                    return None;
                }
                return Some(e.mesh_addr);
            }
        }
        None
    }

    pub fn proxy_remove(&mut self, ext_mac: &MacAddr, mesh_addr: &MacAddr) -> bool {
        let mut removed = false;
        for e in &mut self.proxy_table {
            if e.in_use && e.ext_mac == *ext_mac && e.mesh_addr == *mesh_addr {
                *e = MeshProxyEntry::empty();
                removed = true;
            }
        }
        removed
    }

    pub fn proxy_purge_mesh_addr(&mut self, mesh_addr: &MacAddr) -> usize {
        let mut count = 0usize;
        for e in &mut self.proxy_table {
            if e.in_use && e.mesh_addr == *mesh_addr {
                *e = MeshProxyEntry::empty();
                count += 1;
                self.stats.proxy_purged = self.stats.proxy_purged.saturating_add(1);
            }
        }
        count
    }

    fn learn_local_proxy(&mut self, ext_mac: &MacAddr, now_us: i64) -> bool {
        if *ext_mac == ZERO_MAC || is_mcast_mac(ext_mac) {
            return false;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = i64::MAX;
        for (i, e) in self.local_proxies.iter_mut().enumerate() {
            if e.in_use {
                if e.ext_mac == *ext_mac {
                    e.last_seen_us = now_us;
                    return false; // Already announced
                }
                if e.last_seen_us < oldest_ts {
                    oldest_ts = e.last_seen_us;
                    oldest_idx = i;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.unwrap_or(oldest_idx);
        self.local_proxies[idx] = LocalProxyEntry {
            in_use: true,
            ext_mac: *ext_mac,
            last_seen_us: now_us,
        };
        true
    }

    fn send_mesh_action_frame<IO: MacBackendIo>(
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
            if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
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

    pub fn send_pxu<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ext_mac: &MacAddr,
        delete: bool,
        io: &mut IO,
    ) -> bool {
        if peering.estab_count() == 0 {
            return false;
        }
        self.pxu_seqno = self.pxu_seqno.wrapping_add(1);
        let mut addrs = [ZERO_MAC; PXU_MAX_ADDRS];
        addrs[0] = *ext_mac;
        let pxu = PxuIe {
            flags: if delete { PXU_FLAG_DELETE } else { 0 },
            seqno: self.pxu_seqno,
            proxy_addr: peering.cfg.own_mac,
            num_proxied: 1,
            proxied_addrs: addrs,
        };

        let mut plain = [0u8; 128];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut plain);
            let hdr = MacHeader::mgmt(
                FC_STYPE_ACTION,
                BROADCAST_MAC,
                peering.cfg.own_mac,
                peering.cfg.own_mac,
                seq,
            );
            if hdr.write(&mut w).is_err()
                || w.write_u8(ACTION_CAT_MESH).is_err()
                || w.write_u8(ACTION_MESH_PROXY_UPDATE).is_err()
                || pxu.write(&mut w).is_err()
            {
                return false;
            }
            w.len()
        };
        if self.send_mesh_action_frame(peering, BROADCAST_MAC, &plain[..len], io) {
            self.stats.pxu_tx = self.stats.pxu_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn remove_local_proxy<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ext_mac: &MacAddr,
        io: &mut IO,
    ) -> bool {
        let mut found = false;
        for e in &mut self.local_proxies {
            if e.in_use && e.ext_mac == *ext_mac {
                *e = LocalProxyEntry::empty();
                found = true;
            }
        }
        if found {
            self.send_pxu(peering, ext_mac, true, io);
        }
        found
    }

    fn send_pxuc<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        ra: MacAddr,
        pxuc: &PxucIe,
        io: &mut IO,
    ) -> bool {
        let mut plain = [0u8; 96];
        let seq = peering.next_seq_num();
        let len = {
            let mut w = BufWriter::new(&mut plain);
            let hdr = MacHeader::mgmt(
                FC_STYPE_ACTION,
                ra,
                peering.cfg.own_mac,
                peering.cfg.own_mac,
                seq,
            );
            if hdr.write(&mut w).is_err()
                || w.write_u8(ACTION_CAT_MESH).is_err()
                || w.write_u8(ACTION_MESH_PROXY_UPDATE_CONFIRM).is_err()
                || pxuc.write(&mut w).is_err()
            {
                return false;
            }
            w.len()
        };
        if self.send_mesh_action_frame(peering, ra, &plain[..len], io) {
            self.stats.pxuc_tx = self.stats.pxuc_tx.saturating_add(1);
            true
        } else {
            false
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
        if !peering.is_estab(&hdr.addr2) {
            return;
        }
        let Ok(act) = MeshActionFrame::parse_body(body) else {
            return;
        };
        if act.action_code == ACTION_MESH_PROXY_UPDATE {
            let Some(ref pxu) = act.pxu else {
                return;
            };
            self.stats.pxu_rx = self.stats.pxu_rx.saturating_add(1);
            let count = (pxu.num_proxied as usize).min(PXU_MAX_ADDRS);
            let is_del = (pxu.flags & PXU_FLAG_DELETE) != 0;
            for i in 0..count {
                let addr = pxu.proxied_addrs[i];
                if is_del {
                    self.proxy_remove(&addr, &pxu.proxy_addr);
                } else if pxu.proxy_addr != peering.cfg.own_mac {
                    self.proxy_set(&addr, &pxu.proxy_addr, now_us);
                }
            }
            let pxuc = PxucIe {
                flags: pxu.flags,
                seqno: pxu.seqno,
                proxy_addr: pxu.proxy_addr,
            };
            self.send_pxuc(peering, hdr.addr2, &pxuc, io);
        } else if act.action_code == ACTION_MESH_PROXY_UPDATE_CONFIRM {
            if act.pxuc.is_some() {
                self.stats.pxuc_rx = self.stats.pxuc_rx.saturating_add(1);
            }
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_and_emit_mesh_data<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        mut ba: Option<&mut BaSessionTable>,
        ampdu_tx: &mut TxAmpduCollector,
        ra: MacAddr,
        da: MacAddr,
        sa: MacAddr,
        ctrl: &MeshControl,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return false;
        }
        let is_mcast = is_mcast_mac(&ra);
        let tid: u8 = 0;

        let seq_num = match ba.as_deref_mut() {
            Some(b) => {
                if is_mcast {
                    b.assign_mgmt_seq()
                } else {
                    b.assign_tx_seq(&ra, tid)
                }
            }
            None => peering.next_seq_num(),
        };

        let mut hdr = if is_mcast {
            MacHeader::data_3addr(
                Some(tid),
                false,
                true,
                da,
                peering.cfg.own_mac,
                sa,
                seq_num,
            )
        } else {
            MacHeader::data_4addr(
                Some(QOS_MESH_CTRL_PRESENT | (tid as u16)),
                ra,
                peering.cfg.own_mac,
                da,
                sa,
                seq_num,
            )
        };
        if let Some(ref mut q) = hdr.qos_ctrl {
            *q |= QOS_MESH_CTRL_PRESENT;
        }
        hdr.protected_frame = peering.cfg.sae_enabled;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };

        let mut plain_body = [0u8; 18 + 8 + MESH_FWD_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            let llc = LlcSnap { ethertype };
            if ctrl.write(&mut pw).is_err()
                || llc.write(&mut pw).is_err()
                || pw.write_bytes(payload).is_err()
            {
                return false;
            }
            pw.len()
        };

        let mut tx_buf =
            [0u8; 32 + CCMP_HDR_LEN + 18 + 8 + MESH_FWD_MAX_PAYLOAD_LEN + CCMP_MIC_LEN];

        if is_mcast {
            let rate_dec = bcast_rate();
            let flags = ffi::sys::RS_TX_FLAG_NO_ACK as u8;
            if !peering.cfg.sae_enabled {
                tx_buf[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
                tx_buf[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &tx_buf[..hdr_len + plain_len],
                        rate: rate_dec.phy_rate,
                        flags,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }

            peering.own_mgtk_tx_pn = peering.own_mgtk_tx_pn.saturating_add(1);
            let pn = peering.own_mgtk_tx_pn;
            let Ok(enc_len) = ccmp_encrypt_frame(
                &peering.own_mgtk,
                pn,
                peering.own_mgtk_key_id,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut tx_buf,
            ) else {
                return false;
            };
            return io
                .tx_80211(TxFrameRequest {
                    payload: &tx_buf[..enc_len],
                    rate: rate_dec.phy_rate,
                    flags,
                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                    tid,
                    tx_retries_limit: 7,
                    tx_ctx: 0,
                })
                .is_ok();
        }

        // Unicast 4-address Mesh Data: dynamic rate selection + A-MPDU batching
        let rate_dec = rates.select_rate(&ra, now_us);
        let mut flags = ffi::sys::RS_TX_FLAG_REPORT_STATUS as u8;
        if rate_dec.ht40 {
            flags |= ffi::sys::RS_TX_FLAG_HT40 as u8;
        }

        let (tx_len, crypto_key_slot) = if !peering.cfg.sae_enabled {
            tx_buf[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            tx_buf[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            (hdr_len + plain_len, RS_CRYPTO_KEY_SLOT_NONE_U8)
        } else {
            let hw_slot = if self.use_hw_crypto_for_mesh_data {
                self.hw_slot_for_peer(&ra)
            } else {
                None
            };

            let (key_copy, pn) = {
                let Some(peer) = peering.find_peer_mut(&ra) else {
                    return false;
                };
                if peer.mpm_state != MpmState::Estab || !peer.has_mtk {
                    return false;
                }
                peer.tx_pn = peer.tx_pn.saturating_add(1);
                (peer.mtk.clone(), peer.tx_pn)
            };

            if let Some(slot) = hw_slot {
                let Ok(hw_len) =
                    write_hw_ccmp_tx_frame(&mut tx_buf, &hdr, pn, 0, &plain_body[..plain_len])
                else {
                    return false;
                };
                flags |= ffi::sys::RS_TX_FLAG_HW_ENCRYPT as u8;
                (hw_len, slot)
            } else {
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &key_copy,
                    pn,
                    0,
                    &hdr_buf[..hdr_len],
                    &plain_body[..plain_len],
                    &mut tx_buf,
                ) else {
                    return false;
                };
                (enc_len, RS_CRYPTO_KEY_SLOT_NONE_U8)
            }
        };

        let req = TxFrameRequest {
            payload: &tx_buf[..tx_len],
            rate: rate_dec.phy_rate,
            flags,
            crypto_key_slot,
            tid,
            tx_retries_limit: 7,
            tx_ctx: 0,
        };
        if let Some(b) = ba {
            ampdu_tx
                .submit_frame(b, io, ra, tid, true, req, now_us)
                .is_ok()
        } else {
            io.tx_80211(req).is_ok()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_unicast_via_next_hop<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        dst_mac: &MacAddr,
        src_mac: &MacAddr,
        ethertype: u16,
        payload: &[u8],
        next_hop: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let mesh_dst = self.proxy_lookup(dst_mac, now_us).unwrap_or(*dst_mac);
        let local_src = *src_mac == peering.cfg.own_mac;
        let direct_dst = *dst_mac == mesh_dst;

        self.own_mesh_seqno = self.own_mesh_seqno.wrapping_add(1);
        let seqno = self.own_mesh_seqno;
        let (ae_mode, addr5, addr6) = if local_src && direct_dst {
            (MESH_CTRL_AE_NONE, ZERO_MAC, ZERO_MAC)
        } else {
            (MESH_CTRL_AE_2ADDR, *dst_mac, *src_mac)
        };
        let ctrl = MeshControl {
            flags: ae_mode,
            ae_mode,
            ttl: MESH_FWD_DEFAULT_TTL,
            seqno,
            addr5,
            addr6,
        };
        self.rmc_check_and_insert(&peering.cfg.own_mac, seqno);

        if self.build_and_emit_mesh_data(
            peering, rates, Some(ba), ampdu_tx, *next_hop, mesh_dst, peering.cfg.own_mac, &ctrl,
            ethertype, payload, now_us, io,
        ) {
            self.stats.tx_unicast = self.stats.tx_unicast.saturating_add(1);
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_flushed_packet<IO: MacBackendIo>(
        &mut self,
        pkt: &PendingPacket,
        next_hop: &MacAddr,
        peering: &mut MeshPeering,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        self.send_unicast_via_next_hop(
            peering,
            rates,
            ba,
            ampdu_tx,
            &pkt.dst_mac,
            &pkt.src_mac,
            pkt.ethertype,
            &pkt.payload[..pkt.payload_len],
            next_hop,
            now_us,
            io,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tx_eth<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hwmp: &mut MeshHwmp,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        dst_mac: &MacAddr,
        src_mac: &MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return false;
        }
        if peering.estab_count() == 0 {
            self.stats.tx_dropped_no_peer = self.stats.tx_dropped_no_peer.saturating_add(1);
            return false;
        }

        // Learn non-mesh local source MACs and advertise via PXU
        if *src_mac != peering.cfg.own_mac && self.learn_local_proxy(src_mac, now_us) {
            self.send_pxu(peering, src_mac, false, io);
        }

        if is_mcast_mac(dst_mac) {
            let local_src = *src_mac == peering.cfg.own_mac;
            let ae_mode = if local_src {
                MESH_CTRL_AE_NONE
            } else {
                MESH_CTRL_AE_1ADDR
            };
            self.own_mesh_seqno = self.own_mesh_seqno.wrapping_add(1);
            let seqno = self.own_mesh_seqno;
            let ctrl = MeshControl {
                flags: ae_mode,
                ae_mode,
                ttl: MESH_FWD_DEFAULT_TTL,
                seqno,
                addr5: if local_src { ZERO_MAC } else { *src_mac },
                addr6: ZERO_MAC,
            };
            self.rmc_check_and_insert(&peering.cfg.own_mac, seqno);

            if self.build_and_emit_mesh_data(
                peering,
                rates,
                Some(ba),
                ampdu_tx,
                *dst_mac,
                *dst_mac,
                peering.cfg.own_mac,
                &ctrl,
                ethertype,
                payload,
                now_us,
                io,
            ) {
                self.stats.tx_multicast = self.stats.tx_multicast.saturating_add(1);
                return true;
            }
            return false;
        }

        let mesh_dst = self.proxy_lookup(dst_mac, now_us).unwrap_or(*dst_mac);
        if let Some(next_hop) = hwmp.lookup(peering, &mesh_dst, now_us).map(|p| p.next_hop) {
            hwmp.mark_path_used(&mesh_dst, now_us);
            return self.send_unicast_via_next_hop(
                peering, rates, ba, ampdu_tx, dst_mac, src_mac, ethertype, payload, &next_hop,
                now_us, io,
            );
        }

        if hwmp.queue_pending(&mesh_dst, dst_mac, src_mac, ethertype, payload, now_us) {
            self.stats.tx_queued = self.stats.tx_queued.saturating_add(1);
            hwmp.trigger_preq(peering, &mesh_dst, now_us, io);
            return true;
        }
        false
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn rx_data_frame<IO: MacBackendIo>(
        &mut self,
        peering: &mut MeshPeering,
        hwmp: &mut MeshHwmp,
        rates: &mut PeerRateTable,
        ba: Option<&mut BaSessionTable>,
        ampdu_tx: &mut TxAmpduCollector,
        frame: &[u8],
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        if hw_crypto_status == RxCryptoStatus::HwMicErr {
            self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
            return;
        }

        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };
        if hdr.frame_type != crate::frame::FrameType::Data
            || (hdr.subtype != FC_STYPE_QOS_DATA && hdr.subtype != FC_STYPE_DATA)
            || hdr.addr2 == peering.cfg.own_mac
        {
            return;
        }

        let own_mac = peering.cfg.own_mac;
        let sae_enabled = peering.cfg.sae_enabled;

        let is_ra_mcast = is_mcast_mac(&hdr.addr1);
        let (mesh_da, mesh_sa) = if is_ra_mcast {
            if hdr.to_ds || !hdr.from_ds || hdr.addr4.is_some() {
                return;
            }
            (hdr.addr1, hdr.addr3)
        } else {
            let Some(a4) = hdr.addr4 else {
                return;
            };
            if !hdr.to_ds || !hdr.from_ds || hdr.addr1 != own_mac {
                return;
            }
            (hdr.addr3, a4)
        };

        let Some(rx_peer) = peering.find_peer_mut(&hdr.addr2) else {
            return;
        };
        if rx_peer.mpm_state != MpmState::Estab {
            return;
        }

        let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
        let mut plain_buf = [0u8; 18 + 8 + MESH_FWD_MAX_PAYLOAD_LEN];
        let plain: &[u8] = if sae_enabled {
            if !hdr.protected_frame {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }

            if hw_crypto_status == RxCryptoStatus::HwOk {
                if frame.len() < hdr_len + CCMP_HDR_LEN + CCMP_MIC_LEN {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; CCMP_HDR_LEN];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + CCMP_HDR_LEN]);
                let Ok((pn, _)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                let replay = if is_ra_mcast {
                    &mut rx_peer.peer_mgtk_rx_replay[tid as usize]
                } else {
                    &mut rx_peer.rx_replay[tid as usize]
                };
                if replay.check(pn).is_err() {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                replay.commit(pn);
                &frame[hdr_len + CCMP_HDR_LEN..frame.len() - CCMP_MIC_LEN]
            } else {
                let (key, replay) = if is_ra_mcast {
                    if !rx_peer.has_peer_mgtk {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                    (
                        &rx_peer.peer_mgtk,
                        &mut rx_peer.peer_mgtk_rx_replay[tid as usize],
                    )
                } else {
                    if !rx_peer.has_mtk {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                    (&rx_peer.mtk, &mut rx_peer.rx_replay[tid as usize])
                };

                let Ok(info) = ccmp_decrypt_frame(key, Some(replay), frame, &mut plain_buf) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                &plain_buf[..info.plain_len]
            }
        } else {
            if hdr.protected_frame {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
            &frame[hdr_len..]
        };

        if let Some(q) = hdr.qos_ctrl {
            if (q & QOS_MESH_CTRL_PRESENT) == 0 {
                return;
            }
        }

        let mut pb = BufReader::new(plain);
        let (Ok(mut ctrl), Ok(llc)) = (MeshControl::parse(&mut pb), LlcSnap::parse(&mut pb)) else {
            return;
        };

        if ctrl.ttl == 0 {
            self.stats.rx_ttl_dropped = self.stats.rx_ttl_dropped.saturating_add(1);
            return;
        }
        if self.rmc_check_and_insert(&mesh_sa, ctrl.seqno) {
            self.stats.rx_dup_dropped = self.stats.rx_dup_dropped.saturating_add(1);
            return;
        }

        rx_peer.last_seen_us = now_us;

        if ctrl.ae_mode == MESH_CTRL_AE_1ADDR {
            self.proxy_set(&ctrl.addr5, &mesh_sa, now_us);
        } else if ctrl.ae_mode == MESH_CTRL_AE_2ADDR {
            self.proxy_set(&ctrl.addr6, &mesh_sa, now_us);
        }

        let (eth_dst, eth_src) = match ctrl.ae_mode {
            MESH_CTRL_AE_1ADDR => (mesh_da, ctrl.addr5),
            MESH_CTRL_AE_2ADDR => (ctrl.addr5, ctrl.addr6),
            _ => (mesh_da, mesh_sa),
        };

        let payload = pb.remaining_slice();
        if payload.len() > MESH_FWD_MAX_PAYLOAD_LEN {
            return;
        }

        let is_da_mcast = is_mcast_mac(&mesh_da);
        let is_for_me = mesh_da == peering.cfg.own_mac;

        if is_for_me || is_da_mcast {
            let mut eth = [0u8; 14 + MESH_FWD_MAX_PAYLOAD_LEN];
            eth[0..6].copy_from_slice(&eth_dst);
            eth[6..12].copy_from_slice(&eth_src);
            eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
            eth[14..14 + payload.len()].copy_from_slice(payload);
            let _ = io.rx_to_netif(
                ffi::sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                &eth[..14 + payload.len()],
            );
            self.stats.rx_delivered = self.stats.rx_delivered.saturating_add(1);
        }

        let is_from_me = mesh_sa == peering.cfg.own_mac;
        if (is_da_mcast || !is_for_me) && !is_from_me {
            if ctrl.ttl <= 1 {
                self.stats.fwd_ttl_dropped = self.stats.fwd_ttl_dropped.saturating_add(1);
                return;
            }
            ctrl.ttl -= 1;

            if is_da_mcast {
                if self.build_and_emit_mesh_data(
                    peering, rates, ba, ampdu_tx, mesh_da, mesh_da, mesh_sa, &ctrl,
                    llc.ethertype, payload, now_us, io,
                ) {
                    self.stats.fwd_tx = self.stats.fwd_tx.saturating_add(1);
                }
            } else if let Some(next_hop) = hwmp.lookup(peering, &mesh_da, now_us).map(|p| p.next_hop)
            {
                hwmp.mark_path_used(&mesh_da, now_us);
                if self.build_and_emit_mesh_data(
                    peering, rates, ba, ampdu_tx, next_hop, mesh_da, mesh_sa, &ctrl,
                    llc.ethertype, payload, now_us, io,
                ) {
                    self.stats.fwd_tx = self.stats.fwd_tx.saturating_add(1);
                }
            } else {
                self.stats.fwd_no_path = self.stats.fwd_no_path.saturating_add(1);
                hwmp.send_perr_no_path(peering, &mesh_da, now_us, io);
            }
        }
    }

    pub fn tick(&mut self, now_us: i64) {
        for e in &mut self.proxy_table {
            if e.in_use && now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                *e = MeshProxyEntry::empty();
                self.stats.proxy_expired = self.stats.proxy_expired.saturating_add(1);
            }
        }
        for e in &mut self.local_proxies {
            if e.in_use && now_us.saturating_sub(e.last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US {
                *e = LocalProxyEntry::empty();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_peering::MeshPeeringConfig;
    use crate::types::{ChannelBandwidth, OperatingMode, RxFrameMeta};

    struct MockIo {
        tx: std::vec::Vec<std::vec::Vec<u8>>,
        rx_eth: std::vec::Vec<std::vec::Vec<u8>>,
        hw_keys: [Option<MacAddr>; 16],
        seed: u64,
    }

    impl MockIo {
        fn new() -> Self {
            Self {
                tx: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                hw_keys: [None; 16],
                seed: 77,
            }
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
            self.tx.push(req.payload.to_vec());
            Ok(())
        }
        fn tx_ampdu_batch(&mut self, reqs: &[TxFrameRequest<'_>], _: u8, _: u8, _: u8, _: u32, _: usize) -> Result<(), ()> {
            for r in reqs {
                self.tx.push(r.payload.to_vec());
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push(eth.to_vec());
            Ok(())
        }
        fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, _: u8, _: ChannelBandwidth) {}
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, _: &[u8; 16], _: bool) -> bool {
            self.hw_keys[slot as usize] = Some(*mac);
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: ffi::sys::rs_mac_interface_type_t) -> MacAddr { ZERO_MAC }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn setup_pair() -> (MeshPeering, MeshPeering, MockIo, MockIo) {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut io_a = MockIo::new();
        let mut io_b = MockIo::new();
        let mut pa = MeshPeering::empty();
        let mut pb = MeshPeering::empty();
        for (p, mac, io) in [(&mut pa, mac_a, &mut io_a), (&mut pb, mac_b, &mut io_b)] {
            let mut cfg = MeshPeeringConfig::default();
            cfg.own_mac = mac;
            cfg.sae_enabled = false;
            cfg.mesh_id[..4].copy_from_slice(b"mesh");
            cfg.mesh_id_len = 4;
            p.init(cfg, 0, io);
        }
        pb.send_beacon(100, &mut io_b);
        let meta = RxFrameMeta {
            rssi: -50, rate: 0x0B, mcs: 0, sig_mode: 0, cwb: false, sgi: false,
            channel: 1, secondary_channel: 0, filter_match: 0, timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        };
        for _ in 0..4 {
            for f in io_b.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                pa.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 200, &mut io_a);
            }
            for f in io_a.tx.drain(..) {
                let (h, hl) = MacHeader::parse(&f).unwrap();
                pb.rx_mgmt_frame(&h, hl, &f, &f[hl..], &meta, 300, &mut io_b);
            }
        }
        assert!(pa.is_estab(&mac_b));
        assert!(pb.is_estab(&mac_a));
        (pa, pb, io_a, io_b)
    }

    #[test]
    fn pxu_pxuc_proxy_learning_expiry_and_purge() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let _mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let ext_mac = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];

        let (mut pa, mut pb, mut io_a, mut io_b) = setup_pair();
        let mut ha = MeshHwmp::empty();
        let mut hb = MeshHwmp::empty();
        ha.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        hb.init(crate::mesh_hwmp::MeshRootMode::NonRoot, 5000, 0);
        let mut fa = MeshFwd::empty();
        let mut fb = MeshFwd::empty();
        fa.init(false);
        fb.init(false);
        let mut ra = PeerRateTable::new();
        let mut ba = BaSessionTable::new();
        let mut aa = TxAmpduCollector::new();

        // Node A sends multicast Ethernet frame on behalf of external MAC -> triggers PXU
        assert!(fa.tx_eth(&mut pa, &mut ha, &mut ra, &mut ba, &mut aa, &BROADCAST_MAC, &ext_mac, 0x0800, b"hi", 1_000, &mut io_a));
        assert_eq!(fa.stats.pxu_tx, 1);

        // Node B receives PXU -> learns proxy & replies with PXUC
        for f in io_a.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            if h.subtype == FC_STYPE_ACTION {
                fb.rx_action_body(&mut pb, &h, &f[hl..], 2_000, &mut io_b);
            }
        }
        assert_eq!(fb.stats.pxu_rx, 1);
        assert_eq!(fb.stats.pxuc_tx, 1);
        assert_eq!(fb.proxy_lookup(&ext_mac, 2_000), Some(mac_a));

        // Node A receives PXUC
        for f in io_b.tx.drain(..) {
            let (h, hl) = MacHeader::parse(&f).unwrap();
            if h.subtype == FC_STYPE_ACTION {
                fa.rx_action_body(&mut pa, &h, &f[hl..], 3_000, &mut io_a);
            }
        }
        assert_eq!(fa.stats.pxuc_rx, 1);

        // Peer loss purges proxy entries for mac_a
        fb.on_peer_lost(&mac_a, &mut io_b);
        assert_eq!(fb.proxy_lookup(&ext_mac, 3_000), None);
        assert_eq!(fb.stats.proxy_purged, 1);

        // Proxy expiry removes stale entries after MESH_FWD_PROXY_TIMEOUT_US
        assert!(fb.proxy_set(&ext_mac, &mac_a, 10_000));
        fb.tick(10_000 + MESH_FWD_PROXY_TIMEOUT_US + 1);
        assert_eq!(fb.proxy_lookup(&ext_mac, 10_000 + MESH_FWD_PROXY_TIMEOUT_US + 1), None);
        assert_eq!(fb.stats.proxy_expired, 1);
    }
}
