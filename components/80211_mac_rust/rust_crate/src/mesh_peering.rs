//! IEEE 802.11s SAE/AMPE/MPM/PMF/HT/CSA mesh peering state machine (Milestone M4a).
//!
//! Pure `#![no_std]`, zero heap allocation, ported and completed from `components/openmac_mesh/`.

#![allow(dead_code)]

use crate::crypto::{
    aes_siv_decrypt, aes_siv_encrypt, ampe_derive_aek, ampe_derive_mtk, bip_cmac_128_sign,
    bip_cmac_128_verify, ccmp_decrypt_frame, ccmp_encrypt_frame, ct_eq, fill_random, hmac_sha256,
    zeroize, CryptoError, Key16, Key32, ReplayCounter, SaeCommitData, SaeConfirmData, SaeContext,
    SaeState, SecretBytes, AES_SIV_IV_LEN,
};
use crate::ffi;
use crate::frame::{
    AuthFrame, BeaconFrame, BufWriter, CsaIe, DeauthFrame, ExtCsaIe, ExtRatesIe, HtCapIe, HtOpIe,
    MacHeader, MeshActionFrame, MeshConfigIe, MeshCsaParamsIe, MeshIdIe, MeshSelfProtFrame,
    MpmIe, ProbeReqFrame, RsnIe, RsnxIe, SaeCommitFrame, SaeConfirmFrame, SecondaryChanOffset,
    SpectrumCsaAction, SsidIe, SuppRatesIe, AmpeBody, AmpeIgtk, AmpeMgtk, ACTION_MESH_CSA,
    ACTION_PEERING_CLOSE, ACTION_PEERING_CONFIRM, ACTION_PEERING_OPEN, AKM_SAE, CAP_PRIVACY,
    CAP_SHORT_PREAMBLE, CAP_SHORT_SLOT_TIME, CAP_SPECTRUM_MGMT, CIPHER_BIP_CMAC_128,
    CIPHER_CCMP_128, EID_AMPE, EID_MIC, FC_STYPE_ACTION, MESH_CFG_AUTH_NONE,
    MESH_CFG_AUTH_SAE, MESH_CFG_CAP_ACCEPT_PEERINGS, MESH_CFG_CAP_FORWARDING,
    MESH_CFG_CONGESTION_NONE, MESH_CFG_METRIC_AIRTIME, MESH_CFG_PATH_SEL_HWMP,
    MESH_CFG_SYNC_NEIGHBOR_OFFSET, MESH_ID_MAX_LEN, MESH_MPM_PROTO_AMPE, MESH_MPM_PROTO_MPM,
    MIC_LEN, NONCE_LEN, REASON_MESH_MAX_RETRIES, REASON_UNSPECIFIED, RSN_CAP_MFPC, RSN_CAP_MFPR,
    SAE_GROUP_P256, SAE_MAX_TOKEN_LEN, STATUS_ANTI_CLOGGING_TOKEN_REQ,
    STATUS_SAE_HASH_TO_ELEMENT, STATUS_SUCCESS, STATUS_UNSPECIFIED_FAILURE,
    STATUS_UNSUPPORTED_GROUP, write_ie_raw,
};
use crate::rate::{
    bitrate_kbps, bcast_rate, mgmt_rate, PeerRateCaps, PHY_RATE_11M_L, PHY_RATE_11M_S,
    PHY_RATE_12M, PHY_RATE_18M, PHY_RATE_1M_L, PHY_RATE_24M, PHY_RATE_2M_L, PHY_RATE_2M_S,
    PHY_RATE_36M, PHY_RATE_48M, PHY_RATE_54M, PHY_RATE_5M_L, PHY_RATE_5M_S, PHY_RATE_6M,
    PHY_RATE_9M, PHY_RATE_MCS0_LGI,
};
use crate::types::{
    ChannelBandwidth, MacAddr, MacBackendIo, RxFrameMeta, TxFrameRequest, BROADCAST_MAC,
    RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const MESH_MAX_PEERS: usize = 16;
pub const MESH_SAE_MAX_SYNC: u8 = 5;
pub const MESH_PASSPHRASE_MAX_LEN: usize = 64;

pub const MESH_SAE_RETRY_US: i64 = 500_000;
pub const MESH_MPM_RETRY_US: i64 = 500_000;
pub const MESH_MPM_HOLDING_US: i64 = 2_000_000;
pub const MESH_PEER_IDLE_TIMEOUT_US: i64 = 60_000_000;
pub const MESH_PEER_MAX_RETRIES: u8 = 5;
pub const MESH_ANTI_CLOGGING_THRESHOLD: u8 = 5;

const SUPP_RATES: [u8; 8] = [0x82, 0x84, 0x8B, 0x96, 0x8C, 0x12, 0x98, 0x24];
const EXT_RATES: [u8; 4] = [0xB0, 0x48, 0x60, 0x6C];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MpmState {
    Idle,
    OpnSnt,
    CnfRcvd,
    OpnRcvd,
    Estab,
    Holding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeeringEvent {
    PeerEstablished {
        peer_mac: MacAddr,
        rate_caps: PeerRateCaps,
        rssi: i8,
    },
    PeerLost {
        peer_mac: MacAddr,
    },
    ChannelSwitched {
        channel: u8,
        bandwidth: ChannelBandwidth,
    },
}

#[derive(Debug, Clone)]
pub struct MeshPeeringConfig {
    pub own_mac: MacAddr,
    pub mesh_id: [u8; MESH_ID_MAX_LEN],
    pub mesh_id_len: usize,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    pub beacon_interval_tu: u16,
    pub sae_enabled: bool,
    pub h2e_enabled: bool,
    pub pmf_enabled: bool,
    pub pmf_required: bool,
    pub passphrase: [u8; MESH_PASSPHRASE_MAX_LEN],
    pub passphrase_len: usize,
    pub anti_clogging_enabled: bool,
    pub accepting_peerings: bool,
}

impl Drop for MeshPeeringConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.passphrase);
    }
}

impl Default for MeshPeeringConfig {
    fn default() -> Self {
        Self {
            own_mac: ZERO_MAC,
            mesh_id: [0; MESH_ID_MAX_LEN],
            mesh_id_len: 0,
            channel: 1,
            bandwidth: ChannelBandwidth::Bw20,
            ht_enabled: true,
            ampdu_enabled: true,
            beacon_interval_tu: 100,
            sae_enabled: true,
            h2e_enabled: true,
            pmf_enabled: true,
            pmf_required: false,
            passphrase: [0; MESH_PASSPHRASE_MAX_LEN],
            passphrase_len: 0,
            anti_clogging_enabled: false,
            accepting_peerings: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChannelSwitchState {
    pub active: bool,
    pub mode: u8,
    pub target_channel: u8,
    pub target_bw: u8, // 0=Bw20, 1=Bw40Above, 2=Bw40Below
    pub remaining_count: u8,
    pub precedence: u16,
    pub reason_code: u16,
    pub last_tbtt_us: i64,
}

impl ChannelSwitchState {
    pub const fn bandwidth(&self) -> ChannelBandwidth {
        match self.target_bw {
            1 => ChannelBandwidth::Bw40Above,
            2 => ChannelBandwidth::Bw40Below,
            _ => ChannelBandwidth::Bw20,
        }
    }

    pub const fn set_bandwidth(&mut self, bw: ChannelBandwidth) {
        self.target_bw = match bw {
            ChannelBandwidth::Bw20 => 0,
            ChannelBandwidth::Bw40Above => 1,
            ChannelBandwidth::Bw40Below => 2,
        };
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshPeeringStats {
    pub beacons_tx: u32,
    pub beacons_rx: u32,
    pub probes_rx: u32,
    pub sae_commits_tx: u32,
    pub sae_commits_rx: u32,
    pub sae_confirms_tx: u32,
    pub sae_confirms_rx: u32,
    pub sae_auth_failures: u32,
    pub mpm_opens_tx: u32,
    pub mpm_opens_rx: u32,
    pub mpm_confirms_tx: u32,
    pub mpm_confirms_rx: u32,
    pub mpm_closes_tx: u32,
    pub mpm_closes_rx: u32,
    pub unauth_mpm_rejected: u32,
    pub ampe_decrypt_errors: u32,
    pub pmf_decrypt_errors: u32,
    pub csa_rx: u32,
    pub csa_executed: u32,
}

pub struct MeshPeer {
    pub in_use: bool,
    pub mac: MacAddr,
    pub sae: SaeContext,
    pub reauth_sae: SaeContext,
    pub has_reauth_sae: bool,
    pub mpm_state: MpmState,
    pub local_link_id: u16,
    pub peer_link_id: u16,
    pub aid: u16,
    pub local_nonce: [u8; NONCE_LEN],
    pub peer_nonce: [u8; NONCE_LEN],
    pub has_peer_nonce: bool,
    pub aek: Key32,
    pub has_aek: bool,
    pub mtk: Key16,
    pub has_mtk: bool,
    pub tx_pn: u64,
    pub rx_replay: [ReplayCounter; 16],
    pub mgmt_tx_pn: u64,
    pub mgmt_rx_replay: ReplayCounter,
    pub peer_mgtk: Key16,
    pub peer_mgtk_key_id: u8,
    pub peer_mgtk_rx_replay: [ReplayCounter; 16],
    pub peer_mgtk_rx_mgmt_replay: ReplayCounter,
    pub has_peer_mgtk: bool,
    pub peer_igtk: Key16,
    pub peer_igtk_key_id: u16,
    pub peer_igtk_rx_replay: ReplayCounter,
    pub has_peer_igtk: bool,
    pub pmf_active: bool,
    pub has_peer_rsn: bool,
    pub peer_h2e: bool,
    pub peer_accepting: bool,
    pub rate_caps: PeerRateCaps,
    pub last_seen_us: i64,
    pub last_tx_us: i64,
    pub state_enter_us: i64,
    pub sae_retries: u8,
    pub mpm_retries: u8,
    pub last_rssi: i8,
    pub last_rate_01mbps: u32,
    pub airtime_metric: u32,
    pub anti_clogging_token: [u8; SAE_MAX_TOKEN_LEN],
    pub anti_clogging_token_len: u8,
    pub has_anti_clogging_token: bool,
    pub csa_precedence: u16,
}

impl MeshPeer {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            mac: ZERO_MAC,
            sae: SaeContext::new(),
            reauth_sae: SaeContext::new(),
            has_reauth_sae: false,
            mpm_state: MpmState::Idle,
            local_link_id: 0,
            peer_link_id: 0,
            aid: 0,
            local_nonce: [0; NONCE_LEN],
            peer_nonce: [0; NONCE_LEN],
            has_peer_nonce: false,
            aek: Key32::zeroed(),
            has_aek: false,
            mtk: Key16::zeroed(),
            has_mtk: false,
            tx_pn: 0,
            rx_replay: [ReplayCounter::new(); 16],
            mgmt_tx_pn: 0,
            mgmt_rx_replay: ReplayCounter::new(),
            peer_mgtk: Key16::zeroed(),
            peer_mgtk_key_id: 0,
            peer_mgtk_rx_replay: [ReplayCounter::new(); 16],
            peer_mgtk_rx_mgmt_replay: ReplayCounter::new(),
            has_peer_mgtk: false,
            peer_igtk: Key16::zeroed(),
            peer_igtk_key_id: 0,
            peer_igtk_rx_replay: ReplayCounter::new(),
            has_peer_igtk: false,
            pmf_active: false,
            has_peer_rsn: false,
            peer_h2e: false,
            peer_accepting: false,
            rate_caps: PeerRateCaps {
                ht_capable: false,
                ht40_capable: false,
                sgi_20: false,
                sgi_40: false,
            },
            last_seen_us: 0,
            last_tx_us: 0,
            state_enter_us: 0,
            sae_retries: 0,
            mpm_retries: 0,
            last_rssi: -90,
            last_rate_01mbps: 60,
            airtime_metric: 200,
            anti_clogging_token: [0; SAE_MAX_TOKEN_LEN],
            anti_clogging_token_len: 0,
            has_anti_clogging_token: false,
            csa_precedence: 0,
        }
    }

    pub fn reset(&mut self) {
        self.sae.clear();
        self.reauth_sae.clear();
        zeroize(&mut self.local_nonce);
        zeroize(&mut self.peer_nonce);
        zeroize(self.aek.as_mut_bytes());
        zeroize(self.mtk.as_mut_bytes());
        zeroize(self.peer_mgtk.as_mut_bytes());
        zeroize(self.peer_igtk.as_mut_bytes());
        zeroize(&mut self.anti_clogging_token);
        *self = Self::empty();
    }
}

/// Event queue emitted by `MeshPeering` so `MeshNode` can react cleanly without callbacks.
pub const MAX_PEERING_EVENTS: usize = 16;

pub struct PeeringEventQueue {
    events: [Option<PeeringEvent>; MAX_PEERING_EVENTS],
    len: usize,
}

impl PeeringEventQueue {
    pub const fn new() -> Self {
        Self {
            events: [None; MAX_PEERING_EVENTS],
            len: 0,
        }
    }

    pub fn push(&mut self, ev: PeeringEvent) {
        if self.len < MAX_PEERING_EVENTS {
            self.events[self.len] = Some(ev);
            self.len += 1;
        }
    }

    pub fn drain(&mut self) -> impl Iterator<Item = PeeringEvent> + '_ {
        let count = self.len;
        self.len = 0;
        self.events[..count].iter_mut().filter_map(|e| e.take())
    }

    pub fn pop(&mut self) -> Option<PeeringEvent> {
        if self.len == 0 {
            return None;
        }
        let ev = self.events[0].take();
        for i in 1..self.len {
            self.events[i - 1] = self.events[i].take();
        }
        self.len -= 1;
        ev
    }
}

/// Validates a 2.4 GHz channel (`1..=13`) and bandwidth combination.
pub const fn validate_channel_bw(channel: u8, bw: ChannelBandwidth) -> bool {
    if channel < 1 || channel > 13 {
        return false;
    }
    match bw {
        ChannelBandwidth::Bw20 => true,
        ChannelBandwidth::Bw40Above => channel <= 9,
        ChannelBandwidth::Bw40Below => channel >= 5,
    }
}

/// Computes IEEE 802.11-2020 §13.10.2 airtime link metric in 0.01 TU units.
pub fn calc_airtime_metric(rate_01mbps: u32, err_permille: u32) -> u32 {
    let rate = if rate_01mbps == 0 { 60 } else { rate_01mbps };
    if err_permille >= 999 {
        return 0x00FF_FFFF;
    }
    let overhead: u64 = 75;
    let bt_scaled: u64 = 32 << 8;
    let base = overhead + (bt_scaled / (rate as u64));
    let metric = (base * 1000) / ((1000 - err_permille) as u64);
    metric.clamp(1, 0x00FF_FFFF) as u32
}

/// Converts a `wifi_phy_rate_t` code + HT40 flag into 0.1 Mbps units for airtime metric calculation.
pub const fn phy_rate_to_01mbps(phy_rate: u32, ht40: bool) -> u32 {
    bitrate_kbps(phy_rate, ht40) / 100
}

/// Converts `RxFrameMeta` into 0.1 Mbps units.
pub const fn rx_meta_to_01mbps(meta: &RxFrameMeta) -> u32 {
    if meta.sig_mode == 1 {
        let mcs = (meta.mcs & 0x07) as u32;
        let code = PHY_RATE_MCS0_LGI + mcs;
        bitrate_kbps(code, meta.cwb) / 100
    } else {
        match meta.rate as u32 {
            PHY_RATE_1M_L => 10,
            PHY_RATE_2M_L | PHY_RATE_2M_S => 20,
            PHY_RATE_5M_L | PHY_RATE_5M_S => 55,
            PHY_RATE_11M_L | PHY_RATE_11M_S => 110,
            PHY_RATE_6M => 60,
            PHY_RATE_9M => 90,
            PHY_RATE_12M => 120,
            PHY_RATE_18M => 180,
            PHY_RATE_24M => 240,
            PHY_RATE_36M => 360,
            PHY_RATE_48M => 480,
            PHY_RATE_54M => 540,
            _ => 60,
        }
    }
}

#[inline]
fn is_multicast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

#[inline]
fn extract_peer_rate_caps(ht_cap: Option<&HtCapIe>, ht_op: Option<&HtOpIe>) -> PeerRateCaps {
    match ht_cap {
        Some(hc) => {
            let ht40_cap =
                hc.supports_40mhz() && ht_op.map_or(true, |ho| ho.sta_chan_width_40mhz());
            PeerRateCaps {
                ht_capable: true,
                ht40_capable: ht40_cap,
                sgi_20: hc.sgi_20(),
                sgi_40: hc.sgi_40() && ht40_cap,
            }
        }
        None => PeerRateCaps::default(),
    }
}

fn operating_class_for_bw(bw: ChannelBandwidth) -> u8 {
    match bw {
        ChannelBandwidth::Bw20 => 81,
        ChannelBandwidth::Bw40Above => 83,
        ChannelBandwidth::Bw40Below => 84,
    }
}

fn infer_csa_bw(
    channel: u8,
    ext_csa: Option<&ExtCsaIe>,
    ht_op: Option<&HtOpIe>,
    fallback: ChannelBandwidth,
) -> ChannelBandwidth {
    if let Some(ec) = ext_csa {
        match ec.new_operating_class {
            83 if validate_channel_bw(channel, ChannelBandwidth::Bw40Above) => {
                return ChannelBandwidth::Bw40Above;
            }
            84 if validate_channel_bw(channel, ChannelBandwidth::Bw40Below) => {
                return ChannelBandwidth::Bw40Below;
            }
            81 => return ChannelBandwidth::Bw20,
            _ => {}
        }
    }
    if let Some(ho) = ht_op {
        if ho.sta_chan_width_40mhz() {
            match ho.secondary_chan_offset() {
                SecondaryChanOffset::Above
                    if validate_channel_bw(channel, ChannelBandwidth::Bw40Above) =>
                {
                    return ChannelBandwidth::Bw40Above;
                }
                SecondaryChanOffset::Below
                    if validate_channel_bw(channel, ChannelBandwidth::Bw40Below) =>
                {
                    return ChannelBandwidth::Bw40Below;
                }
                _ => {}
            }
        } else {
            return ChannelBandwidth::Bw20;
        }
    }
    if validate_channel_bw(channel, fallback) {
        fallback
    } else {
        ChannelBandwidth::Bw20
    }
}

fn sae_commit_from_frame(f: &SaeCommitFrame) -> SaeCommitData {
    SaeCommitData {
        status_code: f.status_code,
        group: f.group,
        is_h2e: f.is_h2e,
        token_len: f.token_len,
        token: f.token,
        has_scalar_elem: f.has_scalar_elem,
        scalar: f.scalar,
        element: f.element,
    }
}

fn sae_commit_to_frame(d: &SaeCommitData) -> SaeCommitFrame {
    SaeCommitFrame {
        status_code: d.status_code,
        group: d.group,
        is_h2e: d.is_h2e,
        token_len: d.token_len,
        token: d.token,
        has_scalar_elem: d.has_scalar_elem,
        scalar: d.scalar,
        element: d.element,
        rejected_groups_count: 0,
        rejected_groups: [0; 8],
    }
}

fn sae_confirm_from_frame(f: &SaeConfirmFrame) -> SaeConfirmData {
    SaeConfirmData {
        status_code: f.status_code,
        send_confirm: f.send_confirm,
        confirm: f.confirm,
    }
}

fn sae_confirm_to_frame(d: &SaeConfirmData) -> SaeConfirmFrame {
    SaeConfirmFrame {
        status_code: d.status_code,
        send_confirm: d.send_confirm,
        confirm: d.confirm,
    }
}

pub struct MeshPeering {
    pub cfg: MeshPeeringConfig,
    pub peers: [MeshPeer; MESH_MAX_PEERS],
    pub own_mgtk: Key16,
    pub own_mgtk_key_id: u8,
    pub own_mgtk_tx_pn: u64,
    pub own_igtk: Key16,
    pub own_igtk_key_id: u16,
    pub own_igtk_tx_ipn: u64,
    token_secret: Key32,
    tx_seq_num: u16,
    start_us: i64,
    pub csa: ChannelSwitchState,
    pub stats: MeshPeeringStats,
    pub events: PeeringEventQueue,
}

impl Drop for MeshPeering {
    fn drop(&mut self) {
        for p in &mut self.peers {
            p.reset();
        }
    }
}

impl MeshPeering {
    pub const fn empty() -> Self {
        const EMPTY_PEER: MeshPeer = MeshPeer::empty();
        Self {
            cfg: MeshPeeringConfig {
                own_mac: ZERO_MAC,
                mesh_id: [0; MESH_ID_MAX_LEN],
                mesh_id_len: 0,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                beacon_interval_tu: 100,
                sae_enabled: true,
                h2e_enabled: true,
                pmf_enabled: true,
                pmf_required: false,
                passphrase: [0; MESH_PASSPHRASE_MAX_LEN],
                passphrase_len: 0,
                anti_clogging_enabled: false,
                accepting_peerings: true,
            },
            peers: [EMPTY_PEER; MESH_MAX_PEERS],
            own_mgtk: Key16::zeroed(),
            own_mgtk_key_id: 1,
            own_mgtk_tx_pn: 0,
            own_igtk: Key16::zeroed(),
            own_igtk_key_id: 4,
            own_igtk_tx_ipn: 0,
            token_secret: Key32::zeroed(),
            tx_seq_num: 0,
            start_us: 0,
            csa: ChannelSwitchState {
                active: false,
                mode: 0,
                target_channel: 0,
                target_bw: 0,
                remaining_count: 0,
                precedence: 0,
                reason_code: 0,
                last_tbtt_us: 0,
            },
            stats: MeshPeeringStats {
                beacons_tx: 0,
                beacons_rx: 0,
                probes_rx: 0,
                sae_commits_tx: 0,
                sae_commits_rx: 0,
                sae_confirms_tx: 0,
                sae_confirms_rx: 0,
                sae_auth_failures: 0,
                mpm_opens_tx: 0,
                mpm_opens_rx: 0,
                mpm_confirms_tx: 0,
                mpm_confirms_rx: 0,
                mpm_closes_tx: 0,
                mpm_closes_rx: 0,
                unauth_mpm_rejected: 0,
                ampe_decrypt_errors: 0,
                pmf_decrypt_errors: 0,
                csa_rx: 0,
                csa_executed: 0,
            },
            events: PeeringEventQueue::new(),
        }
    }

    pub fn init<IO: MacBackendIo>(
        &mut self,
        cfg: MeshPeeringConfig,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if cfg.mesh_id_len > MESH_ID_MAX_LEN {
            return false;
        }
        if cfg.sae_enabled
            && (cfg.passphrase_len == 0 || cfg.passphrase_len > MESH_PASSPHRASE_MAX_LEN)
        {
            return false;
        }

        for p in &mut self.peers {
            p.reset();
        }
        self.cfg = cfg;
        if self.cfg.beacon_interval_tu == 0 {
            self.cfg.beacon_interval_tu = 100;
        }
        if !validate_channel_bw(self.cfg.channel, self.cfg.bandwidth) {
            self.cfg.channel = self.cfg.channel.clamp(1, 13);
            self.cfg.bandwidth = ChannelBandwidth::Bw20;
        }
        self.start_us = now_us;
        self.tx_seq_num = 0;
        self.csa = ChannelSwitchState::default();
        self.stats = MeshPeeringStats::default();
        self.events = PeeringEventQueue::new();

        self.own_mgtk_key_id = 1;
        self.own_mgtk_tx_pn = 0;
        self.own_igtk_key_id = 4;
        self.own_igtk_tx_ipn = 0;

        if io.fill_random(self.own_mgtk.as_mut_bytes()).is_err() {
            let _ = fill_random(self.own_mgtk.as_mut_bytes());
        }
        if io.fill_random(self.own_igtk.as_mut_bytes()).is_err() {
            let _ = fill_random(self.own_igtk.as_mut_bytes());
        }
        if io.fill_random(self.token_secret.as_mut_bytes()).is_err() {
            let _ = fill_random(self.token_secret.as_mut_bytes());
        }
        true
    }

    pub fn next_seq_num(&mut self) -> u16 {
        let seq = self.tx_seq_num;
        self.tx_seq_num = (self.tx_seq_num + 1) & 0x0FFF;
        seq
    }

    #[inline]
    pub const fn channel(&self) -> u8 {
        self.cfg.channel
    }

    #[inline]
    pub const fn bandwidth(&self) -> ChannelBandwidth {
        self.cfg.bandwidth
    }

    /// Returns `true` when an active Channel Switch Announcement requires muting data TX
    /// (`mode == 1` in the final switch window).
    #[inline]
    pub const fn is_data_tx_muted(&self) -> bool {
        self.csa.active && self.csa.mode == 1 && self.csa.remaining_count <= 1
    }

    pub fn find_peer(&self, mac: &MacAddr) -> Option<&MeshPeer> {
        self.peers.iter().find(|p| p.in_use && p.mac == *mac)
    }

    pub fn find_peer_mut(&mut self, mac: &MacAddr) -> Option<&mut MeshPeer> {
        self.peers.iter_mut().find(|p| p.in_use && p.mac == *mac)
    }

    pub fn is_estab(&self, mac: &MacAddr) -> bool {
        self.find_peer(mac)
            .is_some_and(|p| p.mpm_state == MpmState::Estab)
    }

    pub fn estab_count(&self) -> u8 {
        let mut cnt = 0u8;
        for p in &self.peers {
            if p.in_use && p.mpm_state == MpmState::Estab {
                cnt = cnt.saturating_add(1);
            }
        }
        cnt
    }

    /// Updates a peer's airtime metric from the rate controller's current rate and retry/failure stats.
    pub fn update_peer_metric(&mut self, mac: &MacAddr, rate_01mbps: u32, err_permille: u32) {
        if let Some(p) = self.find_peer_mut(mac) {
            if rate_01mbps > 0 {
                p.last_rate_01mbps = rate_01mbps;
            }
            p.airtime_metric = calc_airtime_metric(p.last_rate_01mbps, err_permille);
        }
    }

    fn alloc_or_find_peer_idx(&mut self, mac: &MacAddr, create: bool, now_us: i64) -> Option<usize> {
        if *mac == ZERO_MAC || is_multicast_mac(mac) || *mac == self.cfg.own_mac {
            return None;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idle_idx: Option<usize> = None;

        for (i, p) in self.peers.iter().enumerate() {
            if p.in_use {
                if p.mac == *mac {
                    return Some(i);
                }
                if p.sae.state == SaeState::Nothing && p.mpm_state == MpmState::Idle {
                    let replace = match oldest_idle_idx {
                        None => true,
                        Some(oi) => p.last_seen_us < self.peers[oi].last_seen_us,
                    };
                    if replace {
                        oldest_idle_idx = Some(i);
                    }
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        if !create {
            return None;
        }

        let idx = free_idx.or(oldest_idle_idx)?;
        self.peers[idx].reset();
        let p = &mut self.peers[idx];
        p.in_use = true;
        p.mac = *mac;
        p.aid = (idx + 1) as u16;
        p.last_seen_us = now_us;
        p.state_enter_us = now_us;
        p.last_rate_01mbps = 60;
        p.airtime_metric = calc_airtime_metric(60, 0);
        p.peer_accepting = true;
        Some(idx)
    }

    fn enter_mpm_state(&mut self, idx: usize, next_state: MpmState, now_us: i64) {
        let prev = self.peers[idx].mpm_state;
        self.peers[idx].mpm_state = next_state;
        self.peers[idx].state_enter_us = now_us;

        if prev != MpmState::Estab && next_state == MpmState::Estab {
            self.peers[idx].mpm_retries = 0;
            self.events.push(PeeringEvent::PeerEstablished {
                peer_mac: self.peers[idx].mac,
                rate_caps: self.peers[idx].rate_caps,
                rssi: self.peers[idx].last_rssi,
            });
        } else if prev == MpmState::Estab && next_state != MpmState::Estab {
            self.events.push(PeeringEvent::PeerLost {
                peer_mac: self.peers[idx].mac,
            });
        }
    }

    fn fill_local_rsn(&self) -> RsnIe {
        let mut rsn = RsnIe {
            version: 1,
            group_cipher: CIPHER_CCMP_128,
            pairwise_count: 1,
            pairwise_ciphers: [CIPHER_CCMP_128, 0, 0, 0],
            akm_count: 1,
            akm_suites: [AKM_SAE, 0, 0, 0],
            has_caps: true,
            rsn_caps: 0,
            pmkid_count: 0,
            pmkids: [[0; 16]; 2],
            group_mgmt_cipher: None,
        };
        if self.cfg.pmf_enabled {
            rsn.rsn_caps |= RSN_CAP_MFPC;
            if self.cfg.pmf_required {
                rsn.rsn_caps |= RSN_CAP_MFPR;
            }
            rsn.group_mgmt_cipher = Some(CIPHER_BIP_CMAC_128);
        }
        rsn
    }

    fn fill_local_mesh_cfg(&self) -> MeshConfigIe {
        let estab = self.estab_count().min(63);
        let cap = (if self.cfg.accepting_peerings {
            MESH_CFG_CAP_ACCEPT_PEERINGS
        } else {
            0
        }) | MESH_CFG_CAP_FORWARDING;
        MeshConfigIe {
            path_sel_proto: MESH_CFG_PATH_SEL_HWMP,
            path_sel_metric: MESH_CFG_METRIC_AIRTIME,
            congestion_ctrl: MESH_CFG_CONGESTION_NONE,
            sync_method: MESH_CFG_SYNC_NEIGHBOR_OFFSET,
            auth_proto: if self.cfg.sae_enabled {
                MESH_CFG_AUTH_SAE
            } else {
                MESH_CFG_AUTH_NONE
            },
            formation_info: estab << 1,
            capability: cap,
        }
    }

    fn local_ht_ies(&self) -> (Option<HtCapIe>, Option<HtOpIe>) {
        if !self.cfg.ht_enabled {
            return (None, None);
        }
        match self.cfg.bandwidth {
            ChannelBandwidth::Bw20 => (
                Some(HtCapIe::esp32_ht20()),
                Some(HtOpIe::new(self.cfg.channel, SecondaryChanOffset::None, false)),
            ),
            ChannelBandwidth::Bw40Above => (
                Some(HtCapIe::esp32_ht40()),
                Some(HtOpIe::new(self.cfg.channel, SecondaryChanOffset::Above, true)),
            ),
            ChannelBandwidth::Bw40Below => (
                Some(HtCapIe::esp32_ht40()),
                Some(HtOpIe::new(self.cfg.channel, SecondaryChanOffset::Below, true)),
            ),
        }
    }

    fn gen_nonzero_link_id<IO: MacBackendIo>(io: &mut IO) -> u16 {
        for _ in 0..8 {
            let mut b = [0u8; 2];
            if io.fill_random(&mut b).is_ok() || fill_random(&mut b).is_ok() {
                let id = u16::from_le_bytes(b);
                if id != 0 {
                    return id;
                }
            }
        }
        1
    }

    fn gen_random<IO: MacBackendIo>(io: &mut IO, out: &mut [u8]) {
        if io.fill_random(out).is_err() && fill_random(out).is_err() {
            out.fill(0xA5);
        }
    }

    fn tx_mgmt_frame<IO: MacBackendIo>(&self, io: &mut IO, frame: &[u8], is_bcast: bool) -> bool {
        let rate_dec = if is_bcast { bcast_rate() } else { mgmt_rate() };
        let flags = if is_bcast {
            ffi::sys::RS_TX_FLAG_NO_ACK as u8
        } else {
            ffi::sys::RS_TX_FLAG_NONE as u8
        };
        io.tx_80211(TxFrameRequest {
            payload: frame,
            rate: rate_dec.phy_rate,
            flags,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        })
        .is_ok()
    }

    pub fn build_beacon(
        &mut self,
        is_probe_resp: bool,
        ra: MacAddr,
        now_us: i64,
        out: &mut [u8],
    ) -> Option<usize> {
        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES.len() as u8;
        supp.rates[..SUPP_RATES.len()].copy_from_slice(&SUPP_RATES);

        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES.len() as u8;
        ext.rates[..EXT_RATES.len()].copy_from_slice(&EXT_RATES);

        let (ht_cap, ht_op) = self.local_ht_ies();
        let mesh_id = MeshIdIe::from_bytes(&self.cfg.mesh_id[..self.cfg.mesh_id_len]).ok()?;
        let mesh_config = self.fill_local_mesh_cfg();

        let (csa, ext_csa, mesh_csa_params) = if self.csa.active {
            let bw = self.csa.bandwidth();
            (
                Some(CsaIe {
                    channel_switch_mode: self.csa.mode,
                    new_channel: self.csa.target_channel,
                    channel_switch_count: self.csa.remaining_count,
                }),
                Some(ExtCsaIe {
                    channel_switch_mode: self.csa.mode,
                    new_operating_class: operating_class_for_bw(bw),
                    new_channel: self.csa.target_channel,
                    channel_switch_count: self.csa.remaining_count,
                }),
                Some(MeshCsaParamsIe {
                    ttl: 31,
                    flags: 0x01,
                    reason_code: self.csa.reason_code,
                    precedence: self.csa.precedence,
                }),
            )
        } else {
            (None, None, None)
        };

        let mut cap = CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE | CAP_SPECTRUM_MGMT;
        if self.cfg.sae_enabled {
            cap |= CAP_PRIVACY;
        }

        let bcn = BeaconFrame {
            timestamp: now_us.saturating_sub(self.start_us).max(0) as u64,
            beacon_interval: self.cfg.beacon_interval_tu,
            capability: cap,
            ssid: Some(SsidIe::default()), // Wildcard SSID for 802.11s
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            channel: Some(self.cfg.channel),
            tim: None,
            rsn: if self.cfg.sae_enabled {
                Some(self.fill_local_rsn())
            } else {
                None
            },
            rsnx: if self.cfg.sae_enabled && self.cfg.h2e_enabled {
                Some(RsnxIe::with_h2e())
            } else {
                None
            },
            ht_cap,
            ht_op,
            csa,
            ext_csa,
            mesh_id: Some(mesh_id),
            mesh_config: Some(mesh_config),
            mesh_csa_params,
        };

        let seq = self.next_seq_num();
        let mut w = BufWriter::new(out);
        bcn.build(&mut w, is_probe_resp, ra, self.cfg.own_mac, self.cfg.own_mac, seq)
            .ok()?;
        Some(w.len())
    }

    pub fn send_beacon<IO: MacBackendIo>(&mut self, now_us: i64, io: &mut IO) -> bool {
        let mut frame = [0u8; 640];
        let Some(len) = self.build_beacon(false, BROADCAST_MAC, now_us, &mut frame) else {
            return false;
        };
        if self.tx_mgmt_frame(io, &frame[..len], true) {
            self.stats.beacons_tx = self.stats.beacons_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn send_probe_req<IO: MacBackendIo>(&mut self, ra: MacAddr, io: &mut IO) -> bool {
        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES.len() as u8;
        supp.rates[..SUPP_RATES.len()].copy_from_slice(&SUPP_RATES);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES.len() as u8;
        ext.rates[..EXT_RATES.len()].copy_from_slice(&EXT_RATES);
        let (ht_cap, _) = self.local_ht_ies();
        let Ok(mesh_id) = MeshIdIe::from_bytes(&self.cfg.mesh_id[..self.cfg.mesh_id_len]) else {
            return false;
        };

        let req = ProbeReqFrame {
            ssid: Some(SsidIe::default()),
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            ht_cap,
            mesh_id: Some(mesh_id),
        };
        let mut frame = [0u8; 320];
        let seq = self.next_seq_num();
        let mut w = BufWriter::new(&mut frame);
        if req
            .build(&mut w, ra, self.cfg.own_mac, ra, seq)
            .is_err()
        {
            return false;
        }
        let len = w.len();
        self.tx_mgmt_frame(io, &frame[..len], is_multicast_mac(&ra))
    }

    fn send_sae_commit<IO: MacBackendIo>(
        &mut self,
        peer_mac: MacAddr,
        commit: &SaeCommitData,
        io: &mut IO,
    ) -> bool {
        let auth = AuthFrame::SaeCommit(sae_commit_to_frame(commit));
        let mut frame = [0u8; 320];
        let seq = self.next_seq_num();
        let mut w = BufWriter::new(&mut frame);
        if auth
            .build(&mut w, peer_mac, self.cfg.own_mac, self.cfg.own_mac, seq)
            .is_err()
        {
            return false;
        }
        let len = w.len();
        if self.tx_mgmt_frame(io, &frame[..len], false) {
            self.stats.sae_commits_tx = self.stats.sae_commits_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn send_sae_confirm<IO: MacBackendIo>(
        &mut self,
        peer_mac: MacAddr,
        confirm: &SaeConfirmData,
        io: &mut IO,
    ) -> bool {
        let auth = AuthFrame::SaeConfirm(sae_confirm_to_frame(confirm));
        let mut frame = [0u8; 128];
        let seq = self.next_seq_num();
        let mut w = BufWriter::new(&mut frame);
        if auth
            .build(&mut w, peer_mac, self.cfg.own_mac, self.cfg.own_mac, seq)
            .is_err()
        {
            return false;
        }
        let len = w.len();
        if self.tx_mgmt_frame(io, &frame[..len], false) {
            self.stats.sae_confirms_tx = self.stats.sae_confirms_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn send_self_prot<IO: MacBackendIo>(
        &mut self,
        idx: usize,
        action_code: u8,
        reason_code: u16,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let peer_mac = self.peers[idx].mac;
        if (action_code == ACTION_PEERING_OPEN || action_code == ACTION_PEERING_CONFIRM)
            && self.cfg.sae_enabled
            && (self.peers[idx].sae.state != SaeState::Accepted || !self.peers[idx].has_aek)
        {
            return false;
        }

        if (action_code == ACTION_PEERING_OPEN || action_code == ACTION_PEERING_CONFIRM)
            && self.peers[idx].local_link_id == 0
        {
            self.peers[idx].local_link_id = Self::gen_nonzero_link_id(io);
            Self::gen_random(io, &mut self.peers[idx].local_nonce);
        }

        let mut sp = MeshSelfProtFrame {
            action_code,
            ..Default::default()
        };
        let Ok(mesh_id) = MeshIdIe::from_bytes(&self.cfg.mesh_id[..self.cfg.mesh_id_len]) else {
            return false;
        };

        if action_code == ACTION_PEERING_OPEN || action_code == ACTION_PEERING_CONFIRM {
            sp.capability = CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE | CAP_SPECTRUM_MGMT;
            if self.cfg.sae_enabled {
                sp.capability |= CAP_PRIVACY;
            }
            sp.aid = self.peers[idx].aid;

            let mut supp = SuppRatesIe::default();
            supp.len = SUPP_RATES.len() as u8;
            supp.rates[..SUPP_RATES.len()].copy_from_slice(&SUPP_RATES);
            sp.supp_rates = Some(supp);

            let mut ext = ExtRatesIe::default();
            ext.len = EXT_RATES.len() as u8;
            ext.rates[..EXT_RATES.len()].copy_from_slice(&EXT_RATES);
            sp.ext_rates = Some(ext);

            let (ht_cap, ht_op) = self.local_ht_ies();
            sp.ht_cap = ht_cap;
            sp.ht_op = ht_op;

            sp.mesh_id = Some(mesh_id);
            sp.mesh_config = Some(self.fill_local_mesh_cfg());
            sp.mpm = Some(MpmIe {
                protocol_id: if self.cfg.sae_enabled {
                    MESH_MPM_PROTO_AMPE
                } else {
                    MESH_MPM_PROTO_MPM
                },
                local_link_id: self.peers[idx].local_link_id,
                peer_link_id: if action_code == ACTION_PEERING_CONFIRM {
                    Some(self.peers[idx].peer_link_id)
                } else {
                    None
                },
                reason_code: None,
                chosen_pmk: if self.cfg.sae_enabled {
                    Some(self.peers[idx].sae.pmkid)
                } else {
                    None
                },
            });
            if self.cfg.sae_enabled {
                sp.rsn = Some(self.fill_local_rsn());
            }
        } else if action_code == ACTION_PEERING_CLOSE {
            sp.mesh_id = Some(mesh_id);
            let local_id = if self.peers[idx].local_link_id != 0 {
                self.peers[idx].local_link_id
            } else {
                1
            };
            sp.mpm = Some(MpmIe {
                protocol_id: if self.cfg.sae_enabled {
                    MESH_MPM_PROTO_AMPE
                } else {
                    MESH_MPM_PROTO_MPM
                },
                local_link_id: local_id,
                peer_link_id: if self.peers[idx].peer_link_id != 0 {
                    Some(self.peers[idx].peer_link_id)
                } else {
                    None
                },
                reason_code: Some(reason_code),
                chosen_pmk: if self.cfg.sae_enabled && self.peers[idx].sae.state == SaeState::Accepted {
                    Some(self.peers[idx].sae.pmkid)
                } else {
                    None
                },
            });
        } else {
            return false;
        }

        let seq = self.next_seq_num();
        let mut frame = [0u8; 640];
        let mut w = BufWriter::new(&mut frame);
        let hdr = MacHeader::mgmt(FC_STYPE_ACTION, peer_mac, self.cfg.own_mac, self.cfg.own_mac, seq);
        if hdr.write(&mut w).is_err() || sp.write_prefix(&mut w).is_err() {
            return false;
        }

        let include_ampe = self.cfg.sae_enabled
            && self.peers[idx].sae.state == SaeState::Accepted
            && self.peers[idx].has_aek;

        if include_ampe {
            let mut ampe = AmpeBody {
                selected_pairwise_cipher: CIPHER_CCMP_128,
                local_nonce: self.peers[idx].local_nonce,
                peer_nonce: if self.peers[idx].has_peer_nonce {
                    self.peers[idx].peer_nonce
                } else {
                    [0u8; NONCE_LEN]
                },
                mgtk: None,
                igtk: None,
            };

            if action_code == ACTION_PEERING_OPEN {
                let mut key_rsc = [0u8; 8];
                for i in 0..6 {
                    key_rsc[i] = ((self.own_mgtk_tx_pn >> (i * 8)) & 0xFF) as u8;
                }
                ampe.mgtk = Some(AmpeMgtk {
                    mgtk: *self.own_mgtk.as_bytes(),
                    key_rsc,
                    key_expiration: 0xFFFF_FFFF,
                });
                if self.cfg.pmf_enabled
                    && (!self.peers[idx].has_peer_rsn || self.peers[idx].pmf_active)
                {
                    let mut ipn = [0u8; 6];
                    for i in 0..6 {
                        ipn[i] = ((self.own_igtk_tx_ipn >> (i * 8)) & 0xFF) as u8;
                    }
                    ampe.igtk = Some(AmpeIgtk {
                        key_id: self.own_igtk_key_id,
                        ipn,
                        igtk: *self.own_igtk.as_bytes(),
                    });
                }
            }

            let mut ampe_ie_plain = SecretBytes::<162>::zeroed();
            let ampe_body_len = {
                let mut aw = BufWriter::new(&mut ampe_ie_plain.0[2..]);
                if ampe.write(&mut aw).is_err() {
                    return false;
                }
                aw.len()
            };
            ampe_ie_plain.0[0] = EID_AMPE;
            ampe_ie_plain.0[1] = ampe_body_len as u8;
            let ampe_ie_len = 2 + ampe_body_len;

            let body_before_mic_len = w.len() - 24;
            let mut siv_out = SecretBytes::<178>::zeroed();
            let siv_len = {
                let written = w.written();
                let action_before_mic = &written[24..24 + body_before_mic_len];
                match aes_siv_encrypt(
                    self.peers[idx].aek.as_bytes(),
                    &[&self.cfg.own_mac, &peer_mac, action_before_mic],
                    &ampe_ie_plain.0[..ampe_ie_len],
                    &mut siv_out.0,
                ) {
                    Ok(l) => l,
                    Err(_) => return false,
                }
            };

            if write_ie_raw(&mut w, EID_MIC, &siv_out.0[..MIC_LEN]).is_err()
                || w.write_bytes(&siv_out.0[AES_SIV_IV_LEN..siv_len]).is_err()
            {
                return false;
            }
        }

        let len = w.len();
        let ok = self.tx_mgmt_frame(io, &frame[..len], false);
        if ok {
            self.peers[idx].last_tx_us = now_us;
            match action_code {
                ACTION_PEERING_OPEN => {
                    self.stats.mpm_opens_tx = self.stats.mpm_opens_tx.saturating_add(1);
                }
                ACTION_PEERING_CONFIRM => {
                    self.stats.mpm_confirms_tx = self.stats.mpm_confirms_tx.saturating_add(1);
                }
                ACTION_PEERING_CLOSE => {
                    self.stats.mpm_closes_tx = self.stats.mpm_closes_tx.saturating_add(1);
                }
                _ => {}
            }
        }
        ok
    }

    fn send_deauth<IO: MacBackendIo>(&mut self, idx: usize, reason_code: u16, io: &mut IO) -> bool {
        let peer_mac = self.peers[idx].mac;
        let seq = self.next_seq_num();
        let mut plain = [0u8; 64];
        let mut w = BufWriter::new(&mut plain);
        if DeauthFrame::build(
            &mut w,
            false,
            peer_mac,
            self.cfg.own_mac,
            self.cfg.own_mac,
            seq,
            reason_code,
        )
        .is_err()
        {
            return false;
        }
        let plain_len = w.len();

        if self.cfg.sae_enabled
            && self.peers[idx].mpm_state == MpmState::Estab
            && self.peers[idx].has_mtk
        {
            self.peers[idx].mgmt_tx_pn = self.peers[idx].mgmt_tx_pn.saturating_add(1);
            let pn = self.peers[idx].mgmt_tx_pn;
            let mut enc = [0u8; 96];
            if let Ok(enc_len) = ccmp_encrypt_frame(
                &self.peers[idx].mtk,
                pn,
                0,
                &plain[..24],
                &plain[24..plain_len],
                &mut enc,
            ) {
                return self.tx_mgmt_frame(io, &enc[..enc_len], false);
            }
            return false;
        }
        self.tx_mgmt_frame(io, &plain[..plain_len], false)
    }

    /// Broadcasts a PMF-protected (BIP-CMAC-128 MMIE) or open Deauthentication frame.
    pub fn send_bcast_deauth<IO: MacBackendIo>(&mut self, reason_code: u16, io: &mut IO) -> bool {
        let seq = self.next_seq_num();
        let mut buf = [0u8; 64];
        let base_len = {
            let mut w = BufWriter::new(&mut buf);
            if DeauthFrame::build(
                &mut w,
                false,
                BROADCAST_MAC,
                self.cfg.own_mac,
                self.cfg.own_mac,
                seq,
                reason_code,
            )
            .is_err()
            {
                return false;
            }
            w.len()
        };
        if self.cfg.sae_enabled && self.cfg.pmf_enabled {
            let total_len = base_len + 18;
            if total_len > buf.len() {
                return false;
            }
            self.own_igtk_tx_ipn = self.own_igtk_tx_ipn.saturating_add(1);
            let ipn = self.own_igtk_tx_ipn;
            if bip_cmac_128_sign(
                &self.own_igtk,
                self.own_igtk_key_id,
                ipn,
                &mut buf[..total_len],
                base_len,
            )
            .is_err()
            {
                return false;
            }
            return self.tx_mgmt_frame(io, &buf[..total_len], true);
        }
        self.tx_mgmt_frame(io, &buf[..base_len], true)
    }

    fn start_sae_commit<IO: MacBackendIo>(
        &mut self,
        idx: usize,
        use_h2e: bool,
        now_us: i64,
        io: &mut IO,
    ) {
        let peer_mac = self.peers[idx].mac;
        self.peers[idx].sae.clear();
        self.peers[idx].sae_retries = 0;
        self.peers[idx].has_anti_clogging_token = false;
        self.peers[idx].anti_clogging_token_len = 0;

        let pass = &self.cfg.passphrase[..self.cfg.passphrase_len];
        let mesh_id = &self.cfg.mesh_id[..self.cfg.mesh_id_len];
        let own_mac = self.cfg.own_mac;

        let commit = {
            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                io.fill_random(out)
                    .or_else(|_| fill_random(out))
            };
            self.peers[idx].sae.prepare_commit(
                &own_mac,
                &peer_mac,
                pass,
                mesh_id,
                use_h2e,
                &mut rng,
            )
        };
        let Ok(cmt) = commit else {
            return;
        };
        self.peers[idx].sae.state = SaeState::Committed;
        self.peers[idx].last_tx_us = now_us;
        self.peers[idx].state_enter_us = now_us;
        self.send_sae_commit(peer_mac, &cmt, io);
    }

    fn start_mpm_open<IO: MacBackendIo>(&mut self, idx: usize, now_us: i64, io: &mut IO) {
        if self.cfg.sae_enabled
            && (self.peers[idx].sae.state != SaeState::Accepted || !self.peers[idx].has_aek)
        {
            return;
        }
        if self.peers[idx].local_link_id == 0 {
            self.peers[idx].local_link_id = Self::gen_nonzero_link_id(io);
            Self::gen_random(io, &mut self.peers[idx].local_nonce);
        }
        self.peers[idx].mpm_retries = 0;
        self.enter_mpm_state(idx, MpmState::OpnSnt, now_us);
        self.send_self_prot(idx, ACTION_PEERING_OPEN, 0, now_us, io);
    }

    pub fn initiate<IO: MacBackendIo>(
        &mut self,
        peer_mac: &MacAddr,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let Some(idx) = self.alloc_or_find_peer_idx(peer_mac, true, now_us) else {
            return false;
        };
        if matches!(
            self.peers[idx].mpm_state,
            MpmState::Holding | MpmState::Estab
        ) {
            return true;
        }
        if self.cfg.sae_enabled {
            if self.peers[idx].sae.state == SaeState::Nothing {
                self.start_sae_commit(idx, self.cfg.h2e_enabled, now_us, io);
            } else if self.peers[idx].sae.state == SaeState::Accepted
                && self.peers[idx].mpm_state == MpmState::Idle
            {
                self.start_mpm_open(idx, now_us, io);
            }
        } else if self.peers[idx].mpm_state == MpmState::Idle {
            self.start_mpm_open(idx, now_us, io);
        }
        true
    }

    pub fn close_peer<IO: MacBackendIo>(
        &mut self,
        peer_mac: &MacAddr,
        reason_code: u16,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let Some(idx) = self.peers.iter().position(|p| p.in_use && p.mac == *peer_mac) else {
            return false;
        };
        if !matches!(self.peers[idx].mpm_state, MpmState::Idle | MpmState::Holding) {
            self.send_self_prot(idx, ACTION_PEERING_CLOSE, reason_code, now_us, io);
            self.enter_mpm_state(idx, MpmState::Holding, now_us);
        }
        true
    }

    fn rsn_matches_sae(&self, rsn: &RsnIe) -> Option<bool> {
        if rsn.group_cipher != CIPHER_CCMP_128 {
            return None;
        }
        if !rsn.contains_pairwise(CIPHER_CCMP_128) || !rsn.contains_akm(AKM_SAE) {
            return None;
        }
        let peer_mfpc = rsn.mfpc();
        let peer_mfpr = rsn.mfpr();
        if self.cfg.pmf_required && !peer_mfpc {
            return None;
        }
        if peer_mfpr && !self.cfg.pmf_enabled {
            return None;
        }
        Some(self.cfg.pmf_enabled && peer_mfpc)
    }

    fn mesh_id_matches(&self, id: &MeshIdIe) -> bool {
        id.len as usize == self.cfg.mesh_id_len
            && id.as_bytes() == &self.cfg.mesh_id[..self.cfg.mesh_id_len]
    }

    fn mesh_cfg_matches(&self, mcfg: &MeshConfigIe) -> bool {
        let expected_auth = if self.cfg.sae_enabled {
            MESH_CFG_AUTH_SAE
        } else {
            MESH_CFG_AUTH_NONE
        };
        mcfg.path_sel_proto == MESH_CFG_PATH_SEL_HWMP
            && mcfg.path_sel_metric == MESH_CFG_METRIC_AIRTIME
            && mcfg.auth_proto == expected_auth
    }

    /// Initiates or schedules a Channel Switch Announcement across the mesh.
    pub fn request_channel_switch<IO: MacBackendIo>(
        &mut self,
        channel: u8,
        bw: ChannelBandwidth,
        count: u8,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if !validate_channel_bw(channel, bw) {
            return false;
        }
        if count == 0 {
            self.apply_channel_switch(channel, bw, io);
            return true;
        }
        self.csa = ChannelSwitchState {
            active: true,
            mode: 1,
            target_channel: channel,
            target_bw: match bw {
                ChannelBandwidth::Bw20 => 0,
                ChannelBandwidth::Bw40Above => 1,
                ChannelBandwidth::Bw40Below => 2,
            },
            remaining_count: count,
            precedence: self.csa.precedence.wrapping_add(1).max(1),
            reason_code: REASON_UNSPECIFIED,
            last_tbtt_us: now_us,
        };
        self.broadcast_mcsa(io);
        true
    }

    fn apply_channel_switch<IO: MacBackendIo>(
        &mut self,
        channel: u8,
        bw: ChannelBandwidth,
        io: &mut IO,
    ) {
        if !validate_channel_bw(channel, bw) {
            return;
        }
        self.cfg.channel = channel;
        self.cfg.bandwidth = bw;
        self.csa.active = false;
        self.csa.remaining_count = 0;
        self.stats.csa_executed = self.stats.csa_executed.saturating_add(1);
        io.change_channel_ex(channel, bw);
        self.events.push(PeeringEvent::ChannelSwitched {
            channel,
            bandwidth: bw,
        });
    }

    fn broadcast_mcsa<IO: MacBackendIo>(&mut self, io: &mut IO) {
        if !self.csa.active || self.estab_count() == 0 {
            return;
        }
        let bw = self.csa.bandwidth();
        let csa_ie = CsaIe {
            channel_switch_mode: self.csa.mode,
            new_channel: self.csa.target_channel,
            channel_switch_count: self.csa.remaining_count,
        };
        let ext_csa_ie = ExtCsaIe {
            channel_switch_mode: self.csa.mode,
            new_operating_class: operating_class_for_bw(bw),
            new_channel: self.csa.target_channel,
            channel_switch_count: self.csa.remaining_count,
        };
        let mesh_params = MeshCsaParamsIe {
            ttl: 31,
            flags: 0x01,
            reason_code: self.csa.reason_code,
            precedence: self.csa.precedence,
        };

        let mut plain = [0u8; 128];
        let seq = self.next_seq_num();
        let plain_len = {
            let mut w = BufWriter::new(&mut plain);
            if MeshActionFrame::build_mcsa(
                &mut w,
                BROADCAST_MAC,
                self.cfg.own_mac,
                seq,
                &csa_ie,
                Some(&ext_csa_ie),
                &mesh_params,
            )
            .is_err()
            {
                return;
            }
            w.len()
        };

        if self.cfg.sae_enabled {
            self.own_mgtk_tx_pn = self.own_mgtk_tx_pn.saturating_add(1);
            let pn = self.own_mgtk_tx_pn;
            let mut enc = [0u8; 160];
            if let Ok(enc_len) = ccmp_encrypt_frame(
                &self.own_mgtk,
                pn,
                self.own_mgtk_key_id,
                &plain[..24],
                &plain[24..plain_len],
                &mut enc,
            ) {
                self.tx_mgmt_frame(io, &enc[..enc_len], true);
            }
        } else {
            self.tx_mgmt_frame(io, &plain[..plain_len], true);
        }
    }

    fn accept_csa_announcement<IO: MacBackendIo>(
        &mut self,
        csa: &CsaIe,
        ext_csa: Option<&ExtCsaIe>,
        mesh_params: Option<&MeshCsaParamsIe>,
        ht_op: Option<&HtOpIe>,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let bw = infer_csa_bw(csa.new_channel, ext_csa, ht_op, self.cfg.bandwidth);
        if !validate_channel_bw(csa.new_channel, bw) {
            return false;
        }
        let prec = mesh_params.map_or(0, |m| m.precedence);
        if self.csa.active
            && self.csa.target_channel == csa.new_channel
            && self.csa.bandwidth() == bw
            && csa.channel_switch_count >= self.csa.remaining_count
        {
            return false;
        }
        if self.csa.active && prec < self.csa.precedence {
            return false;
        }

        self.stats.csa_rx = self.stats.csa_rx.saturating_add(1);
        if csa.channel_switch_count == 0 {
            self.apply_channel_switch(csa.new_channel, bw, io);
            return true;
        }
        self.csa = ChannelSwitchState {
            active: true,
            mode: csa.channel_switch_mode,
            target_channel: csa.new_channel,
            target_bw: match bw {
                ChannelBandwidth::Bw20 => 0,
                ChannelBandwidth::Bw40Above => 1,
                ChannelBandwidth::Bw40Below => 2,
            },
            remaining_count: csa.channel_switch_count,
            precedence: prec,
            reason_code: mesh_params.map_or(0, |m| m.reason_code),
            last_tbtt_us: now_us,
        };
        true
    }

    fn handle_beacon_or_probe_resp<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        rx_ctrl: &RxFrameMeta,
        now_us: i64,
        io: &mut IO,
    ) {
        let Ok(bcn) = BeaconFrame::parse_body(body) else {
            return;
        };
        self.stats.beacons_rx = self.stats.beacons_rx.saturating_add(1);

        let (Some(ref mid), Some(ref mcfg)) = (bcn.mesh_id, bcn.mesh_config) else {
            return;
        };
        if !self.mesh_id_matches(mid) || !self.mesh_cfg_matches(mcfg) {
            return;
        }
        if let Some(ch) = bcn.channel {
            if self.cfg.channel != 0 && ch != self.cfg.channel {
                return;
            }
        }

        let pmf_active = if self.cfg.sae_enabled {
            let Some(ref rsn) = bcn.rsn else {
                return;
            };
            let Some(pmf) = self.rsn_matches_sae(rsn) else {
                return;
            };
            pmf
        } else {
            if bcn.rsn.is_some() || (bcn.capability & CAP_PRIVACY) != 0 {
                return;
            }
            false
        };

        let Some(idx) = self.alloc_or_find_peer_idx(&hdr.addr2, true, now_us) else {
            return;
        };

        let rate_01mbps = rx_meta_to_01mbps(rx_ctrl);
        let peer_caps = extract_peer_rate_caps(bcn.ht_cap.as_ref(), bcn.ht_op.as_ref());

        {
            let p = &mut self.peers[idx];
            p.last_seen_us = now_us;
            p.last_rssi = rx_ctrl.rssi;
            p.rate_caps = peer_caps;
            if rate_01mbps > 0 {
                p.last_rate_01mbps = rate_01mbps;
                p.airtime_metric = calc_airtime_metric(rate_01mbps, 0);
            }
            p.peer_accepting = (mcfg.capability & MESH_CFG_CAP_ACCEPT_PEERINGS) != 0;
            p.peer_h2e = bcn.rsnx.as_ref().is_some_and(|rx| rx.sae_h2e());
            if self.cfg.sae_enabled && p.mpm_state != MpmState::Estab {
                p.pmf_active = pmf_active;
                p.has_peer_rsn = true;
            }
        }

        // Process CSA IE in beacon from an established peer
        if self.peers[idx].mpm_state == MpmState::Estab {
            if let Some(ref csa_ie) = bcn.csa {
                self.accept_csa_announcement(
                    csa_ie,
                    bcn.ext_csa.as_ref(),
                    bcn.mesh_csa_params.as_ref(),
                    bcn.ht_op.as_ref(),
                    now_us,
                    io,
                );
            }
        }

        if !self.peers[idx].peer_accepting || self.peers[idx].mpm_state == MpmState::Holding {
            return;
        }

        if self.cfg.sae_enabled {
            if self.peers[idx].sae.state == SaeState::Nothing {
                let use_h2e = self.cfg.h2e_enabled && self.peers[idx].peer_h2e;
                self.start_sae_commit(idx, use_h2e, now_us, io);
            } else if self.peers[idx].sae.state == SaeState::Accepted
                && self.peers[idx].mpm_state == MpmState::Idle
            {
                self.start_mpm_open(idx, now_us, io);
            }
        } else if self.peers[idx].mpm_state == MpmState::Idle {
            self.start_mpm_open(idx, now_us, io);
        }
    }

    fn handle_probe_req<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        let Ok(req) = ProbeReqFrame::parse_body(body) else {
            return;
        };
        self.stats.probes_rx = self.stats.probes_rx.saturating_add(1);

        if let Some(ref mid) = req.mesh_id {
            if mid.len != 0 && !self.mesh_id_matches(mid) {
                return;
            }
        }
        if let Some(ref ssid) = req.ssid {
            if ssid.len != 0
                && (ssid.len as usize != self.cfg.mesh_id_len
                    || ssid.as_bytes() != &self.cfg.mesh_id[..self.cfg.mesh_id_len])
            {
                return;
            }
        }

        let mut resp = [0u8; 640];
        if let Some(len) = self.build_beacon(true, hdr.addr2, now_us, &mut resp) {
            self.tx_mgmt_frame(io, &resp[..len], false);
        }
    }

    fn compute_anti_clogging_token(&self, peer_mac: &MacAddr) -> Option<[u8; 32]> {
        hmac_sha256(self.token_secret.as_bytes(), peer_mac).ok()
    }

    fn count_active_sae_committed(&self) -> u8 {
        let mut cnt = 0u8;
        for p in &self.peers {
            if p.in_use && matches!(p.sae.state, SaeState::Committed | SaeState::Confirmed) {
                cnt = cnt.saturating_add(1);
            }
        }
        cnt
    }

    fn handle_sae_auth<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        if !self.cfg.sae_enabled {
            return;
        }
        let Ok(auth) = AuthFrame::parse_body(body) else {
            return;
        };

        match auth {
            AuthFrame::SaeCommit(commit_frame) => {
                self.stats.sae_commits_rx = self.stats.sae_commits_rx.saturating_add(1);
                let commit = sae_commit_from_frame(&commit_frame);

                if commit.status_code == STATUS_ANTI_CLOGGING_TOKEN_REQ {
                    if let Some(idx) = self
                        .peers
                        .iter()
                        .position(|p| p.in_use && p.mac == hdr.addr2)
                    {
                        if self.peers[idx].sae.state == SaeState::Committed && commit.token_len > 0
                        {
                            let tlen = commit.token_len as usize;
                            self.peers[idx].anti_clogging_token[..tlen]
                                .copy_from_slice(&commit.token[..tlen]);
                            self.peers[idx].anti_clogging_token_len = commit.token_len;
                            self.peers[idx].has_anti_clogging_token = true;

                            if let Ok(retry) = self.peers[idx]
                                .sae
                                .export_commit(Some(&commit.token[..tlen]))
                            {
                                self.peers[idx].last_seen_us = now_us;
                                self.peers[idx].last_tx_us = now_us;
                                let mac = self.peers[idx].mac;
                                self.send_sae_commit(mac, &retry, io);
                            }
                        }
                    }
                    return;
                }

                if commit.status_code == STATUS_UNSUPPORTED_GROUP {
                    if let Some(p) = self.find_peer_mut(&hdr.addr2) {
                        if p.sae.state != SaeState::Accepted {
                            p.sae.clear();
                        }
                    }
                    return;
                }

                if commit.status_code != STATUS_SUCCESS
                    && commit.status_code != STATUS_SAE_HASH_TO_ELEMENT
                {
                    return;
                }

                if commit.group != SAE_GROUP_P256 {
                    let rej = SaeCommitData {
                        status_code: STATUS_UNSUPPORTED_GROUP,
                        group: commit.group,
                        is_h2e: false,
                        token_len: 0,
                        token: [0; 64],
                        has_scalar_elem: false,
                        scalar: [0; 32],
                        element: [0; 64],
                    };
                    self.send_sae_commit(hdr.addr2, &rej, io);
                    return;
                }

                if commit.is_h2e && !self.cfg.h2e_enabled {
                    let rej = SaeCommitData {
                        status_code: STATUS_UNSPECIFIED_FAILURE,
                        group: commit.group,
                        is_h2e: false,
                        token_len: 0,
                        token: [0; 64],
                        has_scalar_elem: false,
                        scalar: [0; 32],
                        element: [0; 64],
                    };
                    self.send_sae_commit(hdr.addr2, &rej, io);
                    return;
                }

                let existing_idx = self
                    .peers
                    .iter()
                    .position(|p| p.in_use && p.mac == hdr.addr2);
                let need_token_check = self.cfg.anti_clogging_enabled
                    || (existing_idx.is_none()
                        && self.count_active_sae_committed() >= MESH_ANTI_CLOGGING_THRESHOLD);
                let existing_has_commit =
                    existing_idx.is_some_and(|i| self.peers[i].sae.state != SaeState::Nothing);

                if need_token_check && !existing_has_commit {
                    if let Some(expected) = self.compute_anti_clogging_token(&hdr.addr2) {
                        let tok_ok = commit.token_len as usize == expected.len()
                            && ct_eq(&commit.token[..expected.len()], &expected);
                        if !tok_ok {
                            let mut tok = [0u8; 64];
                            tok[..32].copy_from_slice(&expected);
                            let challenge = SaeCommitData {
                                status_code: STATUS_ANTI_CLOGGING_TOKEN_REQ,
                                group: SAE_GROUP_P256,
                                is_h2e: commit.is_h2e,
                                token_len: 32,
                                token: tok,
                                has_scalar_elem: false,
                                scalar: [0; 32],
                                element: [0; 64],
                            };
                            self.send_sae_commit(hdr.addr2, &challenge, io);
                            return;
                        }
                    }
                }

                let Some(idx) = (match existing_idx {
                    Some(i) => Some(i),
                    None => self.alloc_or_find_peer_idx(&hdr.addr2, true, now_us),
                }) else {
                    return;
                };
                self.peers[idx].last_seen_us = now_us;

                let pass = self.cfg.passphrase;
                let pass_len = self.cfg.passphrase_len;
                let mesh_id = self.cfg.mesh_id;
                let mesh_id_len = self.cfg.mesh_id_len;
                let own_mac = self.cfg.own_mac;
                let peer_mac = self.peers[idx].mac;

                match self.peers[idx].sae.state {
                    SaeState::Accepted => {
                        // Stage re-auth in temporary SAE context; never tear down ESTAB until Confirm verifies
                        let own_scalar = self.peers[idx].sae.own_scalar;
                        let own_elem = self.peers[idx].sae.own_element;
                        if ct_eq(&commit.scalar, &own_scalar) && ct_eq(&commit.element, &own_elem) {
                            return;
                        }

                        self.peers[idx].reauth_sae.clear();
                        self.peers[idx].has_reauth_sae = false;

                        let use_h2e = commit.is_h2e && self.cfg.h2e_enabled;
                        let own_cmt = {
                            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                                io.fill_random(out).or_else(|_| fill_random(out))
                            };
                            self.peers[idx].reauth_sae.prepare_commit(
                                &own_mac,
                                &peer_mac,
                                &pass[..pass_len],
                                &mesh_id[..mesh_id_len],
                                use_h2e,
                                &mut rng,
                            )
                        };
                        let Ok(own_cmt) = own_cmt else {
                            self.peers[idx].reauth_sae.clear();
                            return;
                        };
                        let (st, res) = self.peers[idx].reauth_sae.process_commit(&commit);
                        if st != STATUS_SUCCESS || res.is_err() {
                            self.peers[idx].reauth_sae.clear();
                            return;
                        }
                        self.peers[idx].reauth_sae.state = SaeState::Confirmed;
                        self.peers[idx].reauth_sae.sync = 0;
                        self.peers[idx].has_reauth_sae = true;
                        self.send_sae_commit(peer_mac, &own_cmt, io);
                        if let Ok(cfm) = self.peers[idx].reauth_sae.build_confirm(false) {
                            self.send_sae_confirm(peer_mac, &cfm, io);
                        }
                    }
                    SaeState::Nothing => {
                        let use_h2e = commit.is_h2e && self.cfg.h2e_enabled;
                        let own_cmt = {
                            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                                io.fill_random(out).or_else(|_| fill_random(out))
                            };
                            self.peers[idx].sae.prepare_commit(
                                &own_mac,
                                &peer_mac,
                                &pass[..pass_len],
                                &mesh_id[..mesh_id_len],
                                use_h2e,
                                &mut rng,
                            )
                        };
                        let Ok(own_cmt) = own_cmt else {
                            return;
                        };
                        let (st, res) = self.peers[idx].sae.process_commit(&commit);
                        if let Err(CryptoError::SilentDiscard) = res {
                            self.peers[idx].sae.clear();
                            return;
                        }
                        if st != STATUS_SUCCESS || res.is_err() {
                            let rej = SaeCommitData {
                                status_code: st,
                                group: commit.group,
                                is_h2e: false,
                                token_len: 0,
                                token: [0; 64],
                                has_scalar_elem: false,
                                scalar: [0; 32],
                                element: [0; 64],
                            };
                            self.send_sae_commit(peer_mac, &rej, io);
                            self.peers[idx].sae.clear();
                            return;
                        }
                        self.peers[idx].sae.state = SaeState::Confirmed;
                        self.peers[idx].sae.sync = 0;
                        self.peers[idx].state_enter_us = now_us;
                        self.peers[idx].last_tx_us = now_us;
                        self.send_sae_commit(peer_mac, &own_cmt, io);
                        if let Ok(cfm) = self.peers[idx].sae.build_confirm(false) {
                            self.send_sae_confirm(peer_mac, &cfm, io);
                        }
                    }
                    SaeState::Committed => {
                        // Downgrade H2E -> H&P if peer initiated/replied H&P
                        if self.peers[idx].sae.h2e && !commit.is_h2e {
                            self.peers[idx].sae.clear();
                            let hp_cmt = {
                                let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                                    io.fill_random(out).or_else(|_| fill_random(out))
                                };
                                self.peers[idx].sae.prepare_commit(
                                    &own_mac,
                                    &peer_mac,
                                    &pass[..pass_len],
                                    &mesh_id[..mesh_id_len],
                                    false,
                                    &mut rng,
                                )
                            };
                            if let Ok(cmt) = hp_cmt {
                                self.peers[idx].sae.state = SaeState::Committed;
                                self.send_sae_commit(peer_mac, &cmt, io);
                            } else {
                                return;
                            }
                        }

                        let (st, res) = self.peers[idx].sae.process_commit(&commit);
                        if let Err(CryptoError::SilentDiscard) = res {
                            return;
                        }
                        if st != STATUS_SUCCESS || res.is_err() {
                            self.peers[idx].sae.clear();
                            return;
                        }
                        self.peers[idx].sae.state = SaeState::Confirmed;
                        self.peers[idx].sae.sync = 0;
                        self.peers[idx].state_enter_us = now_us;
                        self.peers[idx].last_tx_us = now_us;
                        if let Ok(cfm) = self.peers[idx].sae.build_confirm(false) {
                            self.send_sae_confirm(peer_mac, &cfm, io);
                        }
                    }
                    SaeState::Confirmed => {
                        if self.peers[idx].sae.sync >= MESH_SAE_MAX_SYNC {
                            self.stats.sae_auth_failures =
                                self.stats.sae_auth_failures.saturating_add(1);
                            self.send_deauth(idx, REASON_UNSPECIFIED, io);
                            self.peers[idx].sae.clear();
                            return;
                        }
                        self.peers[idx].sae.sync = self.peers[idx].sae.sync.saturating_add(1);
                        let (st, res) = self.peers[idx].sae.process_commit(&commit);
                        if let Err(CryptoError::SilentDiscard) = res {
                            return;
                        }
                        if st != STATUS_SUCCESS || res.is_err() {
                            return;
                        }
                        let tok = if self.peers[idx].has_anti_clogging_token {
                            Some(
                                &self.peers[idx].anti_clogging_token
                                    [..self.peers[idx].anti_clogging_token_len as usize],
                            )
                        } else {
                            None
                        };
                        if let Ok(own_cmt) = self.peers[idx].sae.export_commit(tok) {
                            self.send_sae_commit(peer_mac, &own_cmt, io);
                        }
                        if let Ok(cfm) = self.peers[idx].sae.build_confirm(false) {
                            self.send_sae_confirm(peer_mac, &cfm, io);
                        }
                        self.peers[idx].last_tx_us = now_us;
                    }
                }
            }
            AuthFrame::SaeConfirm(confirm_frame) => {
                self.stats.sae_confirms_rx = self.stats.sae_confirms_rx.saturating_add(1);
                let Some(idx) = self
                    .peers
                    .iter()
                    .position(|p| p.in_use && p.mac == hdr.addr2)
                else {
                    return;
                };
                self.peers[idx].last_seen_us = now_us;
                let confirm = sae_confirm_from_frame(&confirm_frame);
                let peer_mac = self.peers[idx].mac;
                let own_mac = self.cfg.own_mac;

                if self.peers[idx].sae.state == SaeState::Confirmed {
                    if self.peers[idx].sae.verify_confirm(&confirm).is_ok() {
                        self.peers[idx].sae.sync = 0;
                        self.peers[idx].sae_retries = 0;
                        if let Ok(aek) = ampe_derive_aek(&self.peers[idx].sae.pmk, &own_mac, &peer_mac)
                        {
                            self.peers[idx].aek = aek;
                            self.peers[idx].has_aek = true;
                            if self.peers[idx].mpm_state == MpmState::Idle {
                                self.start_mpm_open(idx, now_us, io);
                            }
                        }
                    } else {
                        self.stats.sae_auth_failures =
                            self.stats.sae_auth_failures.saturating_add(1);
                        self.send_deauth(idx, REASON_UNSPECIFIED, io);
                        self.peers[idx].sae.clear();
                    }
                } else if self.peers[idx].sae.state == SaeState::Accepted {
                    if self.peers[idx].has_reauth_sae
                        && self.peers[idx].reauth_sae.state == SaeState::Confirmed
                    {
                        if self.peers[idx].reauth_sae.verify_confirm(&confirm).is_ok() {
                            // Promote reauth_sae to primary SAE context and restart MPM
                            let new_sae = core::mem::take(&mut self.peers[idx].reauth_sae);
                            self.peers[idx].sae.clear();
                            self.peers[idx].sae = new_sae;
                            self.peers[idx].sae.state = SaeState::Accepted;
                            self.peers[idx].sae.sync = 0;
                            self.peers[idx].sae_retries = 0;
                            self.peers[idx].has_reauth_sae = false;

                            if self.peers[idx].mpm_state != MpmState::Idle {
                                self.enter_mpm_state(idx, MpmState::Idle, now_us);
                            }
                            let p = &mut self.peers[idx];
                            p.local_link_id = 0;
                            p.peer_link_id = 0;
                            p.has_peer_nonce = false;
                            p.has_aek = false;
                            p.has_mtk = false;
                            p.tx_pn = 0;
                            p.rx_replay = [ReplayCounter::new(); 16];
                            p.mgmt_tx_pn = 0;
                            p.mgmt_rx_replay.reset();
                            p.has_peer_mgtk = false;
                            p.peer_mgtk_rx_replay = [ReplayCounter::new(); 16];
                            p.peer_mgtk_rx_mgmt_replay.reset();
                            p.has_peer_igtk = false;
                            p.peer_igtk_rx_replay.reset();
                            zeroize(p.aek.as_mut_bytes());
                            zeroize(p.mtk.as_mut_bytes());

                            if let Ok(aek) =
                                ampe_derive_aek(&self.peers[idx].sae.pmk, &own_mac, &peer_mac)
                            {
                                self.peers[idx].aek = aek;
                                self.peers[idx].has_aek = true;
                                self.start_mpm_open(idx, now_us, io);
                            }
                        } else {
                            self.stats.sae_auth_failures =
                                self.stats.sae_auth_failures.saturating_add(1);
                            self.peers[idx].reauth_sae.clear();
                            self.peers[idx].has_reauth_sae = false;
                        }
                        return;
                    }

                    if self.peers[idx].sae.verify_confirm(&confirm).is_ok()
                        && self.peers[idx].sae.sync < MESH_SAE_MAX_SYNC
                    {
                        self.peers[idx].sae.sync = self.peers[idx].sae.sync.saturating_add(1);
                        if let Ok(recfm) = self.peers[idx].sae.build_confirm(true) {
                            self.send_sae_confirm(peer_mac, &recfm, io);
                        }
                    }
                }
            }
            AuthFrame::Open { .. } => {}
        }
    }

    fn decrypt_and_parse_ampe(
        &mut self,
        idx: usize,
        hdr: &MacHeader,
        body: &[u8],
        sp: &MeshSelfProtFrame<'_>,
    ) -> Option<AmpeBody> {
        let (Some(mic), Some(cipher)) = (sp.mic, sp.ampe_ciphertext) else {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        };
        if cipher.len() < (2 + 68) || cipher.len() > 257 || !self.peers[idx].has_aek {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        }
        if let Some(ref mpm) = sp.mpm {
            if let Some(chosen) = mpm.chosen_pmk {
                if !ct_eq(&chosen, &self.peers[idx].sae.pmkid) {
                    self.stats.ampe_decrypt_errors =
                        self.stats.ampe_decrypt_errors.saturating_add(1);
                    return None;
                }
            }
        }

        let mut siv_in = SecretBytes::<273>::zeroed();
        let mut plain = SecretBytes::<257>::zeroed();
        siv_in.0[..AES_SIV_IV_LEN].copy_from_slice(&mic);
        siv_in.0[AES_SIV_IV_LEN..AES_SIV_IV_LEN + cipher.len()].copy_from_slice(cipher);

        let aad = &body[..sp.action_body_before_mic_len];
        let Ok(plain_len) = aes_siv_decrypt(
            self.peers[idx].aek.as_bytes(),
            &[&hdr.addr2, &hdr.addr1, aad],
            &siv_in.0[..AES_SIV_IV_LEN + cipher.len()],
            &mut plain.0,
        ) else {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        };

        if plain_len < 2 + 68
            || plain.0[0] != EID_AMPE
            || plain.0[1] < 68
            || 2 + (plain.0[1] as usize) > plain_len
        {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        }

        let Ok(ampe) = AmpeBody::parse(&plain.0[2..2 + plain.0[1] as usize]) else {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        };
        if ampe.selected_pairwise_cipher != CIPHER_CCMP_128 {
            self.stats.ampe_decrypt_errors = self.stats.ampe_decrypt_errors.saturating_add(1);
            return None;
        }
        Some(ampe)
    }

    fn apply_ampe_keys(p: &mut MeshPeer, ampe: &AmpeBody) {
        if !p.has_peer_nonce {
            p.peer_nonce = ampe.local_nonce;
            p.has_peer_nonce = true;
        }
        if let Some(ref m) = ampe.mgtk {
            if !p.has_peer_mgtk {
                p.peer_mgtk = Key16::new(m.mgtk);
                p.peer_mgtk_key_id = 1;
                let mut rsc_pn = 0u64;
                for i in 0..6 {
                    rsc_pn |= (m.key_rsc[i] as u64) << (i * 8);
                }
                let rc = if rsc_pn > 0 {
                    ReplayCounter::with_initial(rsc_pn)
                } else {
                    ReplayCounter::new()
                };
                p.peer_mgtk_rx_replay = [rc; 16];
                p.peer_mgtk_rx_mgmt_replay = rc;
                p.has_peer_mgtk = true;
            }
        }
        if let Some(ref ig) = ampe.igtk {
            if !p.has_peer_igtk {
                p.peer_igtk = Key16::new(ig.igtk);
                p.peer_igtk_key_id = ig.key_id;
                let mut ipn = 0u64;
                for i in 0..6 {
                    ipn |= (ig.ipn[i] as u64) << (i * 8);
                }
                p.peer_igtk_rx_replay = if ipn > 0 {
                    ReplayCounter::with_initial(ipn)
                } else {
                    ReplayCounter::new()
                };
                p.has_peer_igtk = true;
            }
        }
    }

    fn derive_peer_mtk_if_ready(&mut self, idx: usize) -> bool {
        if !self.cfg.sae_enabled {
            return true;
        }
        let p = &mut self.peers[idx];
        if p.has_mtk {
            return true;
        }
        if !p.has_peer_nonce || p.local_link_id == 0 || p.peer_link_id == 0 {
            return false;
        }
        let Ok(mtk) = ampe_derive_mtk(
            &p.sae.pmk,
            &p.local_nonce,
            &p.peer_nonce,
            p.local_link_id,
            p.peer_link_id,
            &self.cfg.own_mac,
            &p.mac,
        ) else {
            return false;
        };
        p.mtk = mtk;
        p.has_mtk = true;
        p.tx_pn = 0;
        p.rx_replay = [ReplayCounter::new(); 16];
        p.mgmt_tx_pn = 0;
        p.mgmt_rx_replay.reset();
        true
    }

    pub fn handle_self_prot_action<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        if hdr.protected_frame {
            return;
        }
        let Ok(sp) = MeshSelfProtFrame::parse_body(body) else {
            return;
        };
        let Some(idx) = self.alloc_or_find_peer_idx(&hdr.addr2, !self.cfg.sae_enabled, now_us)
        else {
            if self.cfg.sae_enabled && sp.action_code != ACTION_PEERING_CLOSE {
                self.stats.unauth_mpm_rejected = self.stats.unauth_mpm_rejected.saturating_add(1);
            }
            return;
        };

        if sp.action_code == ACTION_PEERING_CLOSE {
            self.stats.mpm_closes_rx = self.stats.mpm_closes_rx.saturating_add(1);
            if let Some(ref mid) = sp.mesh_id {
                if !self.mesh_id_matches(mid) {
                    return;
                }
            }
            if self.cfg.sae_enabled
                && (self.peers[idx].mpm_state == MpmState::Estab
                    || self.peers[idx].sae.state == SaeState::Accepted)
                && self.decrypt_and_parse_ampe(idx, hdr, body, &sp).is_none()
            {
                return;
            }
            if !matches!(
                self.peers[idx].mpm_state,
                MpmState::Idle | MpmState::Holding
            ) {
                let link_ok = sp.mpm.is_none_or(|m| {
                    m.peer_link_id
                        .is_none_or(|pid| pid == self.peers[idx].local_link_id)
                        || self.peers[idx].local_link_id == 0
                });
                if link_ok {
                    self.enter_mpm_state(idx, MpmState::Holding, now_us);
                }
            }
            return;
        }

        if self.cfg.sae_enabled
            && (self.peers[idx].sae.state != SaeState::Accepted || !self.peers[idx].has_aek)
        {
            self.stats.unauth_mpm_rejected = self.stats.unauth_mpm_rejected.saturating_add(1);
            return;
        }

        let (Some(ref mid), Some(ref mcfg), Some(ref mpm)) = (sp.mesh_id, sp.mesh_config, sp.mpm)
        else {
            return;
        };
        if !self.mesh_id_matches(mid)
            || !self.mesh_cfg_matches(mcfg)
            || mpm.local_link_id == 0
        {
            return;
        }

        let pmf_negotiated = if self.cfg.sae_enabled {
            let Some(ref rsn) = sp.rsn else {
                self.stats.unauth_mpm_rejected = self.stats.unauth_mpm_rejected.saturating_add(1);
                return;
            };
            let Some(pmf) = self.rsn_matches_sae(rsn) else {
                self.stats.unauth_mpm_rejected = self.stats.unauth_mpm_rejected.saturating_add(1);
                return;
            };
            pmf
        } else {
            false
        };

        self.peers[idx].last_seen_us = now_us;
        if sp.ht_cap.is_some() {
            self.peers[idx].rate_caps =
                extract_peer_rate_caps(sp.ht_cap.as_ref(), sp.ht_op.as_ref());
        }

        if sp.action_code == ACTION_PEERING_OPEN {
            self.stats.mpm_opens_rx = self.stats.mpm_opens_rx.saturating_add(1);
            if self.peers[idx].mpm_state == MpmState::Holding {
                return;
            }
            if self.peers[idx].mpm_state == MpmState::Estab {
                if !self.cfg.sae_enabled {
                    if self.peers[idx].peer_link_id != mpm.local_link_id {
                        self.peers[idx].local_link_id = Self::gen_nonzero_link_id(io);
                        self.peers[idx].peer_link_id = mpm.local_link_id;
                        self.enter_mpm_state(idx, MpmState::OpnRcvd, now_us);
                        self.send_self_prot(idx, ACTION_PEERING_OPEN, 0, now_us, io);
                        self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                        return;
                    }
                    self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                    return;
                }
                if mpm.local_link_id != self.peers[idx].peer_link_id {
                    return;
                }
                let Some(ampe) = self.decrypt_and_parse_ampe(idx, hdr, body, &sp) else {
                    return;
                };
                if !ct_eq(&ampe.local_nonce, &self.peers[idx].peer_nonce) {
                    self.stats.ampe_decrypt_errors =
                        self.stats.ampe_decrypt_errors.saturating_add(1);
                    return;
                }
                self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                return;
            }

            if self.peers[idx].peer_link_id != 0
                && mpm.local_link_id != self.peers[idx].peer_link_id
            {
                return;
            }

            if self.cfg.sae_enabled {
                let Some(ampe) = self.decrypt_and_parse_ampe(idx, hdr, body, &sp) else {
                    return;
                };
                if ampe.mgtk.is_none() || (pmf_negotiated && ampe.igtk.is_none()) {
                    self.stats.ampe_decrypt_errors =
                        self.stats.ampe_decrypt_errors.saturating_add(1);
                    return;
                }
                if self.peers[idx].has_peer_nonce
                    && !ct_eq(&ampe.local_nonce, &self.peers[idx].peer_nonce)
                {
                    self.stats.ampe_decrypt_errors =
                        self.stats.ampe_decrypt_errors.saturating_add(1);
                    return;
                }
                Self::apply_ampe_keys(&mut self.peers[idx], &ampe);
                self.peers[idx].pmf_active = pmf_negotiated;
            }

            self.peers[idx].peer_link_id = mpm.local_link_id;
            if self.peers[idx].local_link_id == 0 {
                self.peers[idx].local_link_id = Self::gen_nonzero_link_id(io);
                Self::gen_random(io, &mut self.peers[idx].local_nonce);
            }
            if !self.derive_peer_mtk_if_ready(idx) {
                return;
            }

            match self.peers[idx].mpm_state {
                MpmState::Idle => {
                    self.enter_mpm_state(idx, MpmState::OpnRcvd, now_us);
                    self.send_self_prot(idx, ACTION_PEERING_OPEN, 0, now_us, io);
                    self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                }
                MpmState::OpnSnt => {
                    self.enter_mpm_state(idx, MpmState::OpnRcvd, now_us);
                    self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                }
                MpmState::CnfRcvd => {
                    self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                    self.enter_mpm_state(idx, MpmState::Estab, now_us);
                }
                MpmState::OpnRcvd => {
                    self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                }
                MpmState::Estab | MpmState::Holding => {}
            }
        } else if sp.action_code == ACTION_PEERING_CONFIRM {
            self.stats.mpm_confirms_rx = self.stats.mpm_confirms_rx.saturating_add(1);
            if matches!(
                self.peers[idx].mpm_state,
                MpmState::Idle | MpmState::Holding | MpmState::Estab
            ) {
                return;
            }
            if mpm.peer_link_id != Some(self.peers[idx].local_link_id) {
                return;
            }
            if self.peers[idx].peer_link_id != 0
                && mpm.local_link_id != self.peers[idx].peer_link_id
            {
                return;
            }
            self.peers[idx].peer_link_id = mpm.local_link_id;

            if self.cfg.sae_enabled {
                let Some(ampe) = self.decrypt_and_parse_ampe(idx, hdr, body, &sp) else {
                    return;
                };
                if !ct_eq(&ampe.peer_nonce, &self.peers[idx].local_nonce) {
                    self.stats.ampe_decrypt_errors =
                        self.stats.ampe_decrypt_errors.saturating_add(1);
                    return;
                }
                if self.peers[idx].has_peer_nonce {
                    if !ct_eq(&ampe.local_nonce, &self.peers[idx].peer_nonce) {
                        self.stats.ampe_decrypt_errors =
                            self.stats.ampe_decrypt_errors.saturating_add(1);
                        return;
                    }
                } else {
                    Self::apply_ampe_keys(&mut self.peers[idx], &ampe);
                }
                self.peers[idx].pmf_active = pmf_negotiated;
                if !self.derive_peer_mtk_if_ready(idx) {
                    return;
                }
            }

            if self.peers[idx].mpm_state == MpmState::OpnSnt {
                self.enter_mpm_state(idx, MpmState::CnfRcvd, now_us);
            } else if self.peers[idx].mpm_state == MpmState::OpnRcvd {
                self.enter_mpm_state(idx, MpmState::Estab, now_us);
            }
        }
    }

    fn handle_deauth(
        &mut self,
        hdr: &MacHeader,
        frame: &[u8],
        hdr_len: usize,
        body: &[u8],
        now_us: i64,
    ) {
        let Some(idx) = self
            .peers
            .iter()
            .position(|p| p.in_use && p.mac == hdr.addr2)
        else {
            return;
        };
        let Ok(deauth) = DeauthFrame::parse_body(body) else {
            return;
        };

        let is_bcast = hdr.addr1 == BROADCAST_MAC;
        if self.peers[idx].mpm_state == MpmState::Estab {
            if !is_bcast {
                if self.cfg.sae_enabled && !hdr.protected_frame {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return;
                }
            } else if self.peers[idx].pmf_active {
                let p = &mut self.peers[idx];
                if !p.has_peer_igtk {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return;
                }
                let Some((_, mmie_body_off)) = deauth.mmie else {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return;
                };
                if bip_cmac_128_verify(
                    &p.peer_igtk,
                    p.peer_igtk_key_id,
                    Some(&mut p.peer_igtk_rx_replay),
                    frame,
                    hdr_len + mmie_body_off,
                )
                .is_err()
                {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return;
                }
            }
        }

        if self.peers[idx].mpm_state != MpmState::Idle {
            self.enter_mpm_state(idx, MpmState::Holding, now_us);
        }
        self.peers[idx].sae.clear();
    }

    pub fn handle_csa_action<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        is_mesh_cat: bool,
        body: &[u8],
        now_us: i64,
        io: &mut IO,
    ) {
        if !self.is_estab(&hdr.addr2) {
            return;
        }
        if is_mesh_cat {
            let Ok(act) = MeshActionFrame::parse_body(body) else {
                return;
            };
            if act.action_code != ACTION_MESH_CSA {
                return;
            }
            if let Some(ref csa_ie) = act.csa {
                self.accept_csa_announcement(
                    csa_ie,
                    act.ext_csa.as_ref(),
                    act.mesh_csa_params.as_ref(),
                    None,
                    now_us,
                    io,
                );
            }
        } else {
            let Ok(act) = SpectrumCsaAction::parse_body(body) else {
                return;
            };
            self.accept_csa_announcement(
                &act.csa,
                act.ext_csa.as_ref(),
                act.mesh_csa_params.as_ref(),
                None,
                now_us,
                io,
            );
        }
    }

    /// Decrypts a CCMP-128 protected management frame (unicast via MTK or broadcast via MGTK).
    pub fn decrypt_mgmt<'a>(
        &mut self,
        frame: &[u8],
        plain_out: &'a mut [u8],
    ) -> Option<(MacHeader, usize, &'a [u8])> {
        let (hdr, hdr_len) = MacHeader::parse(frame).ok()?;
        if hdr.frame_type != crate::frame::FrameType::Mgmt
            || !hdr.protected_frame
            || hdr.addr2 == self.cfg.own_mac
        {
            return None;
        }
        let is_mcast = is_multicast_mac(&hdr.addr1);
        if !is_mcast && hdr.addr1 != self.cfg.own_mac {
            return None;
        }
        let idx = self
            .peers
            .iter()
            .position(|p| p.in_use && p.mac == hdr.addr2 && p.mpm_state == MpmState::Estab)?;

        let p = &mut self.peers[idx];
        let info = if is_mcast {
            if !p.has_peer_mgtk {
                self.stats.pmf_decrypt_errors = self.stats.pmf_decrypt_errors.saturating_add(1);
                return None;
            }
            match ccmp_decrypt_frame(
                &p.peer_mgtk,
                Some(&mut p.peer_mgtk_rx_mgmt_replay),
                frame,
                plain_out,
            ) {
                Ok(i) => i,
                Err(_) => {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return None;
                }
            }
        } else {
            if !p.has_mtk {
                self.stats.pmf_decrypt_errors = self.stats.pmf_decrypt_errors.saturating_add(1);
                return None;
            }
            match ccmp_decrypt_frame(&p.mtk, Some(&mut p.mgmt_rx_replay), frame, plain_out) {
                Ok(i) => i,
                Err(_) => {
                    self.stats.pmf_decrypt_errors =
                        self.stats.pmf_decrypt_errors.saturating_add(1);
                    return None;
                }
            }
        };

        Some((hdr, hdr_len, &plain_out[..info.plain_len]))
    }

    pub fn rx_mgmt_frame<IO: MacBackendIo>(
        &mut self,
        hdr: &MacHeader,
        hdr_len: usize,
        raw_frame: &[u8],
        body: &[u8],
        rx_ctrl: &RxFrameMeta,
        now_us: i64,
        io: &mut IO,
    ) {
        if hdr.addr2 == self.cfg.own_mac {
            return;
        }
        let is_bcast = hdr.addr1 == BROADCAST_MAC;
        if !is_bcast && hdr.addr1 != self.cfg.own_mac {
            return;
        }
        match hdr.subtype {
            crate::frame::FC_STYPE_BEACON | crate::frame::FC_STYPE_PROBE_RESP => {
                self.handle_beacon_or_probe_resp(hdr, body, rx_ctrl, now_us, io);
            }
            crate::frame::FC_STYPE_PROBE_REQ => {
                self.handle_probe_req(hdr, body, now_us, io);
            }
            crate::frame::FC_STYPE_AUTH => {
                self.handle_sae_auth(hdr, body, now_us, io);
            }
            crate::frame::FC_STYPE_DEAUTH => {
                self.handle_deauth(hdr, raw_frame, hdr_len, body, now_us);
            }
            FC_STYPE_ACTION if body.len() >= 2 => match body[0] {
                crate::frame::ACTION_CAT_SELF_PROTECTED => {
                    self.handle_self_prot_action(hdr, body, now_us, io);
                }
                crate::frame::ACTION_CAT_SPECTRUM_MGMT => {
                    self.handle_csa_action(hdr, false, body, now_us, io);
                }
                crate::frame::ACTION_CAT_MESH if body[1] == ACTION_MESH_CSA => {
                    self.handle_csa_action(hdr, true, body, now_us, io);
                }
                _ => {}
            },
            _ => {}
        }
    }

    pub fn tick<IO: MacBackendIo>(&mut self, now_us: i64, io: &mut IO) {
        // CSA TBTT countdown
        if self.csa.active {
            let tbtt_us = (self.cfg.beacon_interval_tu as i64).max(1) * 1024;
            while self.csa.active && now_us.saturating_sub(self.csa.last_tbtt_us) >= tbtt_us {
                self.csa.last_tbtt_us += tbtt_us;
                if self.csa.remaining_count > 1 {
                    self.csa.remaining_count -= 1;
                } else {
                    let ch = self.csa.target_channel;
                    let bw = self.csa.bandwidth();
                    self.apply_channel_switch(ch, bw, io);
                    break;
                }
            }
        }

        for idx in 0..MESH_MAX_PEERS {
            if !self.peers[idx].in_use {
                continue;
            }
            let state = self.peers[idx].mpm_state;

            if state == MpmState::Holding {
                if now_us.saturating_sub(self.peers[idx].state_enter_us) >= MESH_MPM_HOLDING_US {
                    self.peers[idx].reset();
                }
                continue;
            }

            if state == MpmState::Estab {
                if now_us.saturating_sub(self.peers[idx].last_seen_us) >= MESH_PEER_IDLE_TIMEOUT_US
                {
                    self.send_self_prot(idx, ACTION_PEERING_CLOSE, REASON_UNSPECIFIED, now_us, io);
                    self.enter_mpm_state(idx, MpmState::Holding, now_us);
                }
                continue;
            }

            if self.peers[idx].sae.state == SaeState::Nothing && state == MpmState::Idle {
                if now_us.saturating_sub(self.peers[idx].last_seen_us) >= MESH_MPM_HOLDING_US {
                    self.peers[idx].reset();
                }
                continue;
            }

            if self.cfg.sae_enabled
                && matches!(
                    self.peers[idx].sae.state,
                    SaeState::Committed | SaeState::Confirmed
                )
            {
                if now_us.saturating_sub(self.peers[idx].last_tx_us) >= MESH_SAE_RETRY_US {
                    if self.peers[idx].sae_retries >= MESH_PEER_MAX_RETRIES {
                        self.stats.sae_auth_failures =
                            self.stats.sae_auth_failures.saturating_add(1);
                        self.peers[idx].reset();
                        continue;
                    }
                    self.peers[idx].sae_retries += 1;
                    self.peers[idx].last_tx_us = now_us;
                    let peer_mac = self.peers[idx].mac;
                    if self.peers[idx].sae.state == SaeState::Committed {
                        let tok = if self.peers[idx].has_anti_clogging_token {
                            Some(
                                &self.peers[idx].anti_clogging_token
                                    [..self.peers[idx].anti_clogging_token_len as usize],
                            )
                        } else {
                            None
                        };
                        if let Ok(cmt) = self.peers[idx].sae.export_commit(tok) {
                            self.send_sae_commit(peer_mac, &cmt, io);
                        }
                    } else if self.peers[idx].sae.state == SaeState::Confirmed
                        && self.peers[idx].sae.has_keys
                    {
                        if let Ok(cfm) = self.peers[idx].sae.build_confirm(false) {
                            self.send_sae_confirm(peer_mac, &cfm, io);
                        }
                    }
                }
                continue;
            }

            if matches!(
                state,
                MpmState::OpnSnt | MpmState::OpnRcvd | MpmState::CnfRcvd
            ) && now_us.saturating_sub(self.peers[idx].last_tx_us) >= MESH_MPM_RETRY_US
            {
                if self.peers[idx].mpm_retries >= MESH_PEER_MAX_RETRIES {
                    self.send_self_prot(
                        idx,
                        ACTION_PEERING_CLOSE,
                        REASON_MESH_MAX_RETRIES,
                        now_us,
                        io,
                    );
                    self.enter_mpm_state(idx, MpmState::Holding, now_us);
                    continue;
                }
                self.peers[idx].mpm_retries += 1;
                match state {
                    MpmState::OpnSnt | MpmState::CnfRcvd => {
                        self.send_self_prot(idx, ACTION_PEERING_OPEN, 0, now_us, io);
                    }
                    MpmState::OpnRcvd => {
                        self.send_self_prot(idx, ACTION_PEERING_OPEN, 0, now_us, io);
                        self.send_self_prot(idx, ACTION_PEERING_CONFIRM, 0, now_us, io);
                    }
                    _ => {}
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{KeyCipher, OperatingMode};

    struct TestIo {
        tx_frames: std::vec::Vec<std::vec::Vec<u8>>,
        seed: u64,
        channel: u8,
        bw: ChannelBandwidth,
    }

    impl TestIo {
        fn new(seed: u64) -> Self {
            Self {
                tx_frames: std::vec::Vec::new(),
                seed,
                channel: 1,
                bw: ChannelBandwidth::Bw20,
            }
        }
    }

    impl MacBackendIo for TestIo {
        fn now_us(&self) -> i64 { 0 }
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
            for b in out.iter_mut() {
                self.seed = self
                    .seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (self.seed >> 33) as u8;
            }
            Ok(())
        }
        fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
            self.tx_frames.push(req.payload.to_vec());
            Ok(())
        }
        fn tx_ampdu_batch(&mut self, _: &[TxFrameRequest<'_>], _: u8, _: u8, _: u8, _: u32, _: usize) -> Result<(), ()> { Ok(()) }
        fn rx_to_netif(&mut self, _: ffi::sys::rs_mac_interface_type_t, _: &[u8]) -> Result<(), ()> { Ok(()) }
        fn mark_iface_up(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: ffi::sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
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

    fn make_cfg(mac: MacAddr, h2e: bool) -> MeshPeeringConfig {
        let mut cfg = MeshPeeringConfig::default();
        cfg.own_mac = mac;
        cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
        cfg.mesh_id_len = 12;
        cfg.passphrase[..17].copy_from_slice(b"openmac-test-mesh");
        cfg.passphrase_len = 17;
        cfg.h2e_enabled = h2e;
        cfg.bandwidth = ChannelBandwidth::Bw40Above;
        cfg
    }

    #[test]
    fn peering_sae_h2e_and_anti_clogging_reach_estab() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let mut a = MeshPeering::empty();
        let mut b = MeshPeering::empty();
        let mut io_a = TestIo::new(111);
        let mut io_b = TestIo::new(222);

        let mut cfg_a = make_cfg(mac_a, true);
        cfg_a.anti_clogging_enabled = true;
        let cfg_b = make_cfg(mac_b, true);

        assert!(a.init(cfg_a, 1_000, &mut io_a));
        assert!(b.init(cfg_b, 1_000, &mut io_b));

        // B sends beacon, A discovers B and initiates SAE H2E, A challenges B on reverse or B initiates
        assert!(b.send_beacon(2_000, &mut io_b));
        let rx_meta = RxFrameMeta {
            rssi: -48,
            rate: PHY_RATE_MCS0_LGI as u8,
            mcs: 4,
            sig_mode: 1,
            cwb: true,
            sgi: true,
            channel: 1,
            secondary_channel: 1,
            filter_match: 0,
            timestamp_us: 2_000,
            hw_crypto: crate::types::RxCryptoStatus::None,
        };

        // Pump frames between A and B until both are ESTAB
        let mut t = 3_000i64;
        for _ in 0..8 {
            let frames_b: std::vec::Vec<_> = io_b.tx_frames.drain(..).collect();
            for f in frames_b {
                let (hdr, hlen) = MacHeader::parse(&f).unwrap();
                a.rx_mgmt_frame(&hdr, hlen, &f, &f[hlen..], &rx_meta, t, &mut io_a);
            }
            let frames_a: std::vec::Vec<_> = io_a.tx_frames.drain(..).collect();
            for f in frames_a {
                let (hdr, hlen) = MacHeader::parse(&f).unwrap();
                b.rx_mgmt_frame(&hdr, hlen, &f, &f[hlen..], &rx_meta, t, &mut io_b);
            }
            t += 10_000;
        }

        assert!(a.is_estab(&mac_b));
        assert!(b.is_estab(&mac_a));
        assert!(a.find_peer(&mac_b).unwrap().rate_caps.ht40_capable);
        assert!(a.find_peer(&mac_b).unwrap().pmf_active);
    }

    #[test]
    fn csa_tbtt_countdown_mutes_in_final_window_and_switches_channel() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut a = MeshPeering::empty();
        let mut io = TestIo::new(333);
        assert!(a.init(make_cfg(mac_a, true), 0, &mut io));

        assert!(!a.request_channel_switch(11, ChannelBandwidth::Bw40Above, 3, 0, &mut io));
        assert!(a.request_channel_switch(6, ChannelBandwidth::Bw40Below, 3, 0, &mut io));
        assert!(!a.is_data_tx_muted());

        let tbtt = 100 * 1024;
        a.tick(tbtt, &mut io); // count -> 2
        assert_eq!(a.csa.remaining_count, 2);
        assert!(!a.is_data_tx_muted());

        a.tick(tbtt * 2, &mut io); // count -> 1 (final switch window)
        assert_eq!(a.csa.remaining_count, 1);
        assert!(a.is_data_tx_muted());

        a.tick(tbtt * 3, &mut io); // count -> 0 (executes switch)
        assert!(!a.csa.active);
        assert!(!a.is_data_tx_muted());
        assert_eq!(a.cfg.channel, 6);
        assert_eq!(a.cfg.bandwidth, ChannelBandwidth::Bw40Below);
        assert_eq!(io.channel, 6);
        assert_eq!(io.bw, ChannelBandwidth::Bw40Below);
        assert_eq!(a.stats.csa_executed, 1);
    }
}
