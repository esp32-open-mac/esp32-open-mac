//! IEEE 802.11 Station (STA) MLME and data plane for Open, WPA2-PSK, and WPA3-SAE (Milestone M4b).
//!
//! Pure `#![no_std]`, zero heap allocation, integrating dynamic MCS rate control,
//! HT20/HT40 negotiation, A-MPDU / Block Ack, hardware CCMP-128 with software
//! fallback, and mandatory PMF (BIP-CMAC-128 + CCMP-128 management protection)
//! for WPA3-SAE.

#![allow(dead_code)]

use core::marker::PhantomData;

use crate::ampdu::{
    decode_ba_param_set, decode_delba_param_set, decode_ssc, encode_ba_param_set, encode_ssc,
    AmpduTickEvent, BaSessionTable, RxBaState, TxAmpduCollector, MAX_AMPDU_FRAME_LEN,
};
use crate::crypto::{
    bip_cmac_128_verify, ccmp_decrypt_frame, ccmp_encrypt_frame, fill_random, CryptoError, Key32,
    ReplayCounter,
};
use crate::ffi::{self, sys};
use crate::frame::{
    ccmp_parse_hdr, write_hw_ccmp_tx_frame, AssocReqFrame, AssocRespFrame, AuthFrame,
    BeaconFrame, BlockAckAction, BufReader, BufWriter, ControlFrame, DeauthFrame, ExtRatesIe,
    HtCapIe, HtOpIe, LlcSnap, MacHeader, ProbeReqFrame, RsnIe, RsnxIe, SecondaryChanOffset,
    SsidIe, SuppRatesIe, ACTION_CAT_BLOCK_ACK, AKM_PSK, AKM_SAE, CAP_PRIVACY,
    ETHERTYPE_PAE, FC_STYPE_ACTION, FC_STYPE_ASSOC_RESP, FC_STYPE_AUTH, FC_STYPE_BEACON,
    FC_STYPE_DATA, FC_STYPE_DEAUTH, FC_STYPE_DISASSOC, FC_STYPE_PROBE_RESP, FC_STYPE_QOS_DATA,
    FC_STYPE_REASSOC_RESP, FC_TYPE_CTRL, FC_TYPE_DATA, FC_TYPE_MGMT, QOS_TID_MASK,
    REASON_DEAUTH_LEAVING, STATUS_SUCCESS,
};
use crate::rate::{bcast_rate, mgmt_rate, PeerRateCaps, PeerRateTable, DEFAULT_LINK_FAIL_THRESHOLD};
use crate::rsna::{
    derive_wpa2_pmk, GtkKey, IgtkKey, Ptk, RsnaAkm, RsnaError, StaRsna, StaRsnaOutput,
    Wpa3AuthAction, Wpa3SaeSta,
};
use crate::types::{
    AuthMode, ChannelBandwidth, KeyCipher, MacAddr, MacBackendIo, OpenMacConfig, RxCryptoStatus,
    RxFrameMeta, TxFrameRequest, TxOutcome, BROADCAST_MAC, RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const STA_MAX_SCAN_RESULTS: usize = 16;
pub const STA_MAX_PAYLOAD_LEN: usize = 1520;

const SCAN_DWELL_US: i64 = 130_000;
const SCAN_SINGLE_DWELL_US: i64 = 150_000;
const SCAN_PROBE_DELAY_US: i64 = 25_000;
const SCAN_SECOND_PROBE_DELAY_US: i64 = 85_000;
const HANDSHAKE_RETRY_US: i64 = 500_000;
const HANDSHAKE_MAX_RETRIES: u8 = 5;
const BEACON_TIMEOUT_US: i64 = 6_000_000;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;

const SUPP_RATES_B: [u8; 4] = [0x82, 0x84, 0x8B, 0x96];
const EXT_RATES_G: [u8; 8] = [0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C];

// ESP-IDF `wifi_event_t` numeric IDs (from esp_wifi_types_generic.h).
pub const WIFI_EVENT_SCAN_DONE: i32 = 1;
pub const WIFI_EVENT_STA_START: i32 = 2;
pub const WIFI_EVENT_STA_STOP: i32 = 3;
pub const WIFI_EVENT_STA_CONNECTED: i32 = 4;
pub const WIFI_EVENT_STA_DISCONNECTED: i32 = 5;
pub const WIFI_EVENT_HOME_CHANNEL_CHANGE: i32 = 45;

// ESP-IDF `wifi_auth_mode_t` numeric IDs.
pub const IDF_AUTH_OPEN: u32 = 0;
pub const IDF_AUTH_WPA2_PSK: u32 = 3;
pub const IDF_AUTH_WPA3_PSK: u32 = 6;
pub const IDF_AUTH_WPA2_WPA3_PSK: u32 = 7;

// ESP-IDF `wifi_err_reason_t` numeric IDs.
pub const WIFI_REASON_UNSPECIFIED: u16 = 1;
pub const WIFI_REASON_DEAUTH_LEAVING: u16 = 3;
pub const WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT: u16 = 15;
pub const WIFI_REASON_BEACON_TIMEOUT: u16 = 200;
pub const WIFI_REASON_NO_AP_FOUND: u16 = 201;
pub const WIFI_REASON_AUTH_FAIL: u16 = 202;
pub const WIFI_REASON_ASSOC_FAIL: u16 = 203;
pub const WIFI_REASON_HANDSHAKE_TIMEOUT: u16 = 204;
pub const WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY: u16 = 210;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventScanDone {
    pub status: u32,
    pub number: u8,
    pub scan_id: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventStaConnected {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub bssid: [u8; 6],
    pub channel: u8,
    pub authmode: u32,
    pub aid: u16,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventStaDisconnected {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub bssid: [u8; 6],
    pub reason: u8,
    pub rssi: i8,
}

fn struct_as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe {
        core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>())
    }
}

pub fn auth_mode_to_idf(mode: AuthMode) -> u32 {
    match mode {
        AuthMode::Open => IDF_AUTH_OPEN,
        AuthMode::Wpa2Psk => IDF_AUTH_WPA2_PSK,
        AuthMode::Wpa3Sae => IDF_AUTH_WPA3_PSK,
        AuthMode::Wpa2Wpa3Psk => IDF_AUTH_WPA2_WPA3_PSK,
    }
}

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

pub fn extract_ht_rate_caps(ht_cap: Option<&HtCapIe>, ht_op: Option<&HtOpIe>) -> PeerRateCaps {
    let Some(cap) = ht_cap else {
        return PeerRateCaps::default();
    };
    let ht40 = cap.supports_40mhz()
        && ht_op.is_none_or(|op| op.sta_chan_width_40mhz() && op.secondary_chan_offset() != SecondaryChanOffset::None);
    PeerRateCaps {
        ht_capable: cap.mcs0_7_mask() != 0,
        ht40_capable: ht40,
        sgi_20: cap.sgi_20(),
        sgi_40: cap.sgi_40(),
    }
}

pub fn infer_ap_bandwidth(
    channel: u8,
    ht_op: Option<&HtOpIe>,
    local_bw: ChannelBandwidth,
) -> ChannelBandwidth {
    if local_bw == ChannelBandwidth::Bw20 {
        return ChannelBandwidth::Bw20;
    }
    let Some(op) = ht_op else {
        return ChannelBandwidth::Bw20;
    };
    if !op.sta_chan_width_40mhz() {
        return ChannelBandwidth::Bw20;
    }
    match op.secondary_chan_offset() {
        SecondaryChanOffset::Above if channel <= 9 => ChannelBandwidth::Bw40Above,
        SecondaryChanOffset::Below if channel >= 5 => ChannelBandwidth::Bw40Below,
        _ => ChannelBandwidth::Bw20,
    }
}

#[derive(Debug, Clone)]
pub struct StaConfig {
    pub own_mac: MacAddr,
    pub hw_filter_slot: u8,
    pub hw_crypto_slot: u8,
    pub netif_iface: sys::rs_mac_interface_type_t,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub passphrase: [u8; 64],
    pub passphrase_len: usize,
    pub bssid: MacAddr,
    pub bssid_set: bool,
    pub auth_mode: AuthMode,
    pub pmf_capable: bool,
    pub pmf_required: bool,
    pub auto_connect: bool,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    pub hw_crypto_enabled: bool,
    pub ba_win_size: u8,
    pub link_fail_threshold: u8,
}

impl Drop for StaConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.passphrase);
    }
}

impl Default for StaConfig {
    fn default() -> Self {
        Self {
            own_mac: ZERO_MAC,
            hw_filter_slot: 0,
            hw_crypto_slot: 0,
            netif_iface: sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
            ssid: [0; 32],
            ssid_len: 0,
            passphrase: [0; 64],
            passphrase_len: 0,
            bssid: ZERO_MAC,
            bssid_set: false,
            auth_mode: AuthMode::Open,
            pmf_capable: true,
            pmf_required: false,
            auto_connect: false,
            channel: 1,
            bandwidth: ChannelBandwidth::Bw20,
            ht_enabled: true,
            ampdu_enabled: true,
            hw_crypto_enabled: true,
            ba_win_size: 8,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
        }
    }
}

impl StaConfig {
    pub fn from_runtime(c: &OpenMacConfig, own_mac: MacAddr) -> Self {
        Self {
            own_mac,
            hw_filter_slot: 0,
            hw_crypto_slot: 0,
            netif_iface: sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
            ssid: c.sta_ssid,
            ssid_len: c.sta_ssid_len.min(32),
            passphrase: c.sta_passphrase,
            passphrase_len: c.sta_passphrase_len.min(64),
            bssid: c.sta_bssid,
            bssid_set: c.sta_bssid_set,
            auth_mode: c.sta_auth_mode,
            pmf_capable: c.sta_pmf_capable,
            pmf_required: c.sta_pmf_required,
            auto_connect: c.sta_auto_connect,
            channel: c.channel.clamp(1, 13),
            bandwidth: c.bandwidth,
            ht_enabled: c.ht_enabled,
            ampdu_enabled: c.ampdu_enabled,
            hw_crypto_enabled: c.hw_crypto_enabled,
            ba_win_size: 8,
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaState {
    Stopped,
    Idle,
    Scanning,
    Authenticating,
    Associating,
    FourWayHandshake,
    Connected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanResult {
    pub valid: bool,
    pub bssid: MacAddr,
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub channel: u8,
    pub secondary_channel: SecondaryChanOffset,
    pub rssi: i8,
    pub authmode: AuthMode,
    pub pmf_capable: bool,
    pub pmf_required: bool,
    pub sae_h2e: bool,
    pub ht_capable: bool,
    pub ht40_capable: bool,
    pub sgi_20: bool,
    pub sgi_40: bool,
    pub beacon_interval: u16,
    pub last_seen_us: i64,
}

impl ScanResult {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            bssid: ZERO_MAC,
            ssid: [0; 32],
            ssid_len: 0,
            channel: 0,
            secondary_channel: SecondaryChanOffset::None,
            rssi: -127,
            authmode: AuthMode::Open,
            pmf_capable: false,
            pmf_required: false,
            sae_h2e: false,
            ht_capable: false,
            ht40_capable: false,
            sgi_20: false,
            sgi_40: false,
            beacon_interval: 100,
            last_seen_us: 0,
        }
    }

    pub fn rate_caps(&self) -> PeerRateCaps {
        PeerRateCaps {
            ht_capable: self.ht_capable,
            ht40_capable: self.ht40_capable,
            sgi_20: self.sgi_20,
            sgi_40: self.sgi_40,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StaStats {
    pub scan_runs: u32,
    pub probe_req_tx: u32,
    pub beacons_rx: u32,
    pub auth_tx: u32,
    pub assoc_tx: u32,
    pub eapol_rx: u32,
    pub eapol_tx: u32,
    pub tx_data: u32,
    pub rx_data: u32,
    pub rx_decrypt_errors: u32,
    pub pmf_errors: u32,
    pub downgrade_rejects: u32,
    pub disconnects: u32,
    pub addba_tx: u32,
    pub addba_rx: u32,
    pub ba_rx_reordered: u32,
}

pub const BA_RX_SCRATCH_SLOTS: usize = 16;

/// Reusable scratch buffer for A-MPDU BA reordering so multi-kilobyte frames never sit on the task stack.
pub struct BaRxScratch {
    pub tagged: [u8; MAX_AMPDU_FRAME_LEN],
    pub mpdus: [([u8; MAX_AMPDU_FRAME_LEN], u16); BA_RX_SCRATCH_SLOTS],
}

impl BaRxScratch {
    pub const fn zeroed() -> Self {
        Self {
            tagged: [0u8; MAX_AMPDU_FRAME_LEN],
            mpdus: [([0u8; MAX_AMPDU_FRAME_LEN], 0u16); BA_RX_SCRATCH_SLOTS],
        }
    }
}

/// Compact Station MLME & data engine (shares `PeerRateTable`, `BaSessionTable`,
/// and `TxAmpduCollector` when hosted inside `MacRuntime`, or owned by `StaNode`).
pub struct StaCore<IO: MacBackendIo> {
    pub cfg: StaConfig,
    pub state: StaState,
    pub target_ap: ScanResult,
    pub has_target_ap: bool,
    pub active_channel: u8,
    pub active_bw: ChannelBandwidth,
    pub aid: u16,
    pub negotiated_akm: Option<RsnaAkm>,
    pub pmf_active: bool,
    pub port_authorized: bool,

    scan_results: [ScanResult; STA_MAX_SCAN_RESULTS],
    scan_count: usize,
    scan_active: bool,
    scan_is_active_probe: bool,
    scan_single_channel: Option<u8>,
    scan_current_ch: u8,
    scan_ch_started_us: i64,
    scan_probe_sent: bool,
    scan_second_probe_sent: bool,
    scan_id: u8,
    connect_after_scan: bool,
    scan_attempted_for_connect: bool,

    wpa2_pmk: Option<Key32>,
    sta_rsna: Option<StaRsna>,
    wpa3_sta: Option<Wpa3SaeSta>,
    ptk: Option<Ptk>,
    gtk: Option<GtkKey>,
    igtk: Option<IgtkKey>,
    hw_ptk_slot: Option<u8>,
    tx_pn: u64,
    rx_replay: [ReplayCounter; 16],
    gtk_rx_replay: [ReplayCounter; 16],
    mgmt_tx_pn: u64,
    mgmt_rx_replay: ReplayCounter,
    igtk_rx_replay: ReplayCounter,

    mgmt_seq: u16,
    state_entered_us: i64,
    last_tx_us: i64,
    last_beacon_rx_us: i64,
    retries: u8,
    last_rssi: i8,
    pub stats: StaStats,
    _io: PhantomData<IO>,
}

impl<IO: MacBackendIo> StaCore<IO> {
    pub const fn empty() -> Self {
        const EMPTY_SCAN: ScanResult = ScanResult::empty();
        Self {
            cfg: StaConfig {
                own_mac: ZERO_MAC,
                hw_filter_slot: 0,
                hw_crypto_slot: 0,
                netif_iface: sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
                ssid: [0; 32],
                ssid_len: 0,
                passphrase: [0; 64],
                passphrase_len: 0,
                bssid: ZERO_MAC,
                bssid_set: false,
                auth_mode: AuthMode::Open,
                pmf_capable: true,
                pmf_required: false,
                auto_connect: false,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                hw_crypto_enabled: true,
                ba_win_size: 8,
                link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
            },
            state: StaState::Stopped,
            target_ap: EMPTY_SCAN,
            has_target_ap: false,
            active_channel: 1,
            active_bw: ChannelBandwidth::Bw20,
            aid: 0,
            negotiated_akm: None,
            pmf_active: false,
            port_authorized: false,
            scan_results: [EMPTY_SCAN; STA_MAX_SCAN_RESULTS],
            scan_count: 0,
            scan_active: false,
            scan_is_active_probe: true,
            scan_single_channel: None,
            scan_current_ch: 1,
            scan_ch_started_us: 0,
            scan_probe_sent: false,
            scan_second_probe_sent: false,
            scan_id: 0,
            connect_after_scan: false,
            scan_attempted_for_connect: false,
            wpa2_pmk: None,
            sta_rsna: None,
            wpa3_sta: None,
            ptk: None,
            gtk: None,
            igtk: None,
            hw_ptk_slot: None,
            tx_pn: 0,
            rx_replay: [ReplayCounter::new(); 16],
            gtk_rx_replay: [ReplayCounter::new(); 16],
            mgmt_tx_pn: 0,
            mgmt_rx_replay: ReplayCounter::new(),
            igtk_rx_replay: ReplayCounter::new(),
            mgmt_seq: 0,
            state_entered_us: 0,
            last_tx_us: 0,
            last_beacon_rx_us: 0,
            retries: 0,
            last_rssi: -127,
            stats: StaStats {
                scan_runs: 0,
                probe_req_tx: 0,
                beacons_rx: 0,
                auth_tx: 0,
                assoc_tx: 0,
                eapol_rx: 0,
                eapol_tx: 0,
                tx_data: 0,
                rx_data: 0,
                rx_decrypt_errors: 0,
                pmf_errors: 0,
                downgrade_rejects: 0,
                disconnects: 0,
                addba_tx: 0,
                addba_rx: 0,
                ba_rx_reordered: 0,
            },
            _io: PhantomData,
        }
    }

    pub fn init(&mut self, cfg: StaConfig, now_us: i64, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        self.state = StaState::Idle;
        self.active_channel = self.cfg.channel.clamp(1, 13);
        self.active_bw = self.cfg.bandwidth;
        self.has_target_ap = false;
        self.target_ap = ScanResult::empty();
        self.aid = 0;
        self.negotiated_akm = None;
        self.pmf_active = false;
        self.port_authorized = false;
        self.scan_results = [ScanResult::empty(); STA_MAX_SCAN_RESULTS];
        self.scan_count = 0;
        self.scan_active = false;
        self.scan_probe_sent = false;
        self.scan_second_probe_sent = false;
        self.connect_after_scan = false;
        self.scan_attempted_for_connect = false;
        self.clear_keys_and_rsna();
        self.state_entered_us = now_us;
        self.last_tx_us = now_us;
        self.last_beacon_rx_us = now_us;
        self.retries = 0;
        self.last_rssi = -127;
        self.stats = StaStats::default();
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
    }

    pub fn update_config(&mut self, cfg: StaConfig, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
    }

    pub fn start(&mut self, now_us: i64, io: &mut IO) {
        if self.state == StaState::Stopped {
            self.state = StaState::Idle;
            self.state_entered_us = now_us;
        }
        io.filters_set_scanning(self.cfg.hw_filter_slot, &self.cfg.own_mac);
        io.post_wifi_event(WIFI_EVENT_STA_START, &[]);
    }

    pub fn stop(
        &mut self,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if matches!(
            self.state,
            StaState::Connected
                | StaState::FourWayHandshake
                | StaState::Associating
                | StaState::Authenticating
        ) {
            self.disconnect_internal(REASON_DEAUTH_LEAVING, true, now_us, io, rates, ba, ampdu_tx);
        }
        self.scan_active = false;
        self.connect_after_scan = false;
        self.state = StaState::Stopped;
        io.post_wifi_event(WIFI_EVENT_STA_STOP, &[]);
    }

    fn next_mgmt_seq(&mut self) -> u16 {
        let s = self.mgmt_seq;
        self.mgmt_seq = (self.mgmt_seq + 1) & 0x0FFF;
        s
    }

    fn clear_keys_and_rsna(&mut self) {
        self.wpa2_pmk = None;
        self.sta_rsna = None;
        self.wpa3_sta = None;
        self.ptk = None;
        self.gtk = None;
        self.igtk = None;
        self.tx_pn = 0;
        self.rx_replay = [ReplayCounter::new(); 16];
        self.gtk_rx_replay = [ReplayCounter::new(); 16];
        self.mgmt_tx_pn = 0;
        self.mgmt_rx_replay.reset();
        self.igtk_rx_replay.reset();
        self.port_authorized = false;
    }

    fn cleanup_connection_resources(
        &mut self,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if let Some(slot) = self.hw_ptk_slot.take() {
            io.hw_crypto_clear_key(slot);
        }
        if self.has_target_ap {
            let bssid = self.target_ap.bssid;
            rates.remove_peer(&bssid);
            ba.remove_peer(&bssid);
            ampdu_tx.remove_peer(&bssid);
            io.hw_ba_rx_teardown(&bssid, 0);
        }
        self.clear_keys_and_rsna();
    }

    pub fn scan_results(&self) -> &[ScanResult] {
        &self.scan_results[..self.scan_count]
    }

    pub fn scan_result_count(&self) -> usize {
        self.scan_count
    }

    pub fn is_scanning(&self) -> bool {
        self.scan_active
    }

    pub fn ap_info(&self) -> Option<&ScanResult> {
        if self.state == StaState::Connected && self.has_target_ap {
            Some(&self.target_ap)
        } else {
            None
        }
    }

    pub fn rssi(&self) -> i8 {
        if self.state == StaState::Connected {
            self.last_rssi
        } else {
            -127
        }
    }

    pub fn start_scan(
        &mut self,
        active: bool,
        target_channel: Option<u8>,
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        if self.state == StaState::Stopped {
            return false;
        }
        self.scan_results = [ScanResult::empty(); STA_MAX_SCAN_RESULTS];
        self.scan_count = 0;
        self.scan_active = true;
        self.scan_is_active_probe = active;
        self.scan_single_channel = target_channel.map(|c| c.clamp(1, 13));
        self.scan_current_ch = self.scan_single_channel.unwrap_or(1);
        self.scan_ch_started_us = now_us;
        self.scan_probe_sent = false;
        self.scan_second_probe_sent = false;
        self.scan_id = self.scan_id.wrapping_add(1);
        self.stats.scan_runs = self.stats.scan_runs.saturating_add(1);

        if self.state == StaState::Idle {
            self.state = StaState::Scanning;
        }

        // Queue channel switch and RX filter first; active Probe Requests are deferred
        // by `SCAN_PROBE_DELAY_US` inside `tick()` so `wifi_hardware_task` completes
        // `CHANGE_CHANNEL_ENTRY` before the Probe Request leaves the TX queue.
        io.change_channel_ex(self.scan_current_ch, ChannelBandwidth::Bw20);
        io.filters_set_scanning(self.cfg.hw_filter_slot, &self.cfg.own_mac);
        true
    }

    pub fn stop_scan(&mut self, io: &mut IO) {
        if !self.scan_active {
            return;
        }
        self.scan_active = false;
        self.scan_probe_sent = false;
        self.scan_second_probe_sent = false;
        self.connect_after_scan = false;
        if self.state == StaState::Scanning {
            self.state = StaState::Idle;
        }
        io.change_channel_ex(self.active_channel, self.active_bw);
        if self.has_target_ap && self.state == StaState::Connected {
            io.filters_set_client(self.cfg.hw_filter_slot, &self.cfg.own_mac, &self.target_ap.bssid);
        }
        self.post_scan_done(1, io);
    }

    fn post_scan_done(&self, status: u32, io: &mut IO) {
        let ev = WifiEventScanDone {
            status,
            number: self.scan_count as u8,
            scan_id: self.scan_id,
            _pad: [0; 2],
        };
        io.post_wifi_event(WIFI_EVENT_SCAN_DONE, struct_as_bytes(&ev));
    }

    fn send_probe_req(&mut self, io: &mut IO) {
        let ssid_bytes = if self.connect_after_scan && self.cfg.ssid_len > 0 {
            &self.cfg.ssid[..self.cfg.ssid_len]
        } else {
            &[]
        };
        let Ok(ssid_ie) = SsidIe::from_bytes(ssid_bytes) else {
            return;
        };
        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let ht_cap = if self.cfg.ht_enabled {
            Some(if self.cfg.bandwidth != ChannelBandwidth::Bw20 {
                HtCapIe::esp32_ht40()
            } else {
                HtCapIe::esp32_ht20()
            })
        } else {
            None
        };

        let req = ProbeReqFrame {
            ssid: Some(ssid_ie),
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            ht_cap,
            mesh_id: None,
        };
        let seq = self.next_mgmt_seq();
        let mut buf = [0u8; 256];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if req
                .build(&mut w, BROADCAST_MAC, self.cfg.own_mac, BROADCAST_MAC, seq)
                .is_err()
            {
                return;
            }
            w.len()
        };
        if io
            .tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NO_ACK as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 1,
                tx_ctx: 0,
            })
            .is_ok()
        {
            self.stats.probe_req_tx = self.stats.probe_req_tx.saturating_add(1);
        }
    }

    fn record_scan_result(&mut self, bssid: MacAddr, bcn: &BeaconFrame, rx_ctrl: &RxFrameMeta, now_us: i64) {
        let Some(ref ssid) = bcn.ssid else {
            return;
        };
        let ch = bcn.channel.unwrap_or(if rx_ctrl.channel >= 1 && rx_ctrl.channel <= 13 {
            rx_ctrl.channel
        } else if self.scan_active {
            self.scan_current_ch
        } else {
            self.active_channel
        });

        let (authmode, pmf_capable, pmf_required) = if let Some(ref rsn) = bcn.rsn {
            let has_sae = rsn.contains_akm(AKM_SAE);
            let has_psk = rsn.contains_akm(AKM_PSK);
            let am = if has_sae && has_psk {
                AuthMode::Wpa2Wpa3Psk
            } else if has_sae {
                AuthMode::Wpa3Sae
            } else {
                AuthMode::Wpa2Psk
            };
            (am, rsn.mfpc(), rsn.mfpr())
        } else if (bcn.capability & CAP_PRIVACY) != 0 {
            // Privacy without RSN IE indicates WEP/legacy; treat conservatively as WPA2-incompatible.
            (AuthMode::Wpa2Psk, false, false)
        } else {
            (AuthMode::Open, false, false)
        };

        let caps = extract_ht_rate_caps(bcn.ht_cap.as_ref(), bcn.ht_op.as_ref());
        let sec_off = bcn
            .ht_op
            .as_ref()
            .map_or(SecondaryChanOffset::None, |op| op.secondary_chan_offset());

        let rec = ScanResult {
            valid: true,
            bssid,
            ssid: ssid.ssid,
            ssid_len: ssid.len,
            channel: ch,
            secondary_channel: sec_off,
            rssi: rx_ctrl.rssi,
            authmode,
            pmf_capable,
            pmf_required,
            sae_h2e: bcn.rsnx.as_ref().is_some_and(|r| r.sae_h2e()),
            ht_capable: caps.ht_capable,
            ht40_capable: caps.ht40_capable,
            sgi_20: caps.sgi_20,
            sgi_40: caps.sgi_40,
            beacon_interval: bcn.beacon_interval,
            last_seen_us: now_us,
        };

        // Update existing entry if BSSID matches (preserving SSID if Beacon/ProbeResp had non-empty SSID).
        for slot in self.scan_results[..self.scan_count].iter_mut() {
            if slot.valid && slot.bssid == bssid {
                let mut updated = rec;
                if updated.ssid_len == 0 && slot.ssid_len > 0 {
                    updated.ssid = slot.ssid;
                    updated.ssid_len = slot.ssid_len;
                }
                *slot = updated;
                return;
            }
        }

        if self.scan_count < STA_MAX_SCAN_RESULTS {
            self.scan_results[self.scan_count] = rec;
            self.scan_count += 1;
            return;
        }

        // Evict weakest RSSI if the new AP has a stronger signal.
        let mut weakest_idx = 0usize;
        let mut weakest_rssi = i8::MAX;
        for (idx, slot) in self.scan_results.iter().enumerate() {
            if slot.rssi < weakest_rssi {
                weakest_rssi = slot.rssi;
                weakest_idx = idx;
            }
        }
        if rec.rssi > weakest_rssi {
            self.scan_results[weakest_idx] = rec;
        }
    }

    fn select_akm_for_ap(&self, ap: &ScanResult) -> Result<Option<RsnaAkm>, u16> {
        match self.cfg.auth_mode {
            AuthMode::Open => {
                if ap.authmode == AuthMode::Open {
                    Ok(None)
                } else {
                    Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY)
                }
            }
            AuthMode::Wpa2Psk => match ap.authmode {
                AuthMode::Wpa2Psk | AuthMode::Wpa2Wpa3Psk => {
                    if self.cfg.pmf_required && !ap.pmf_capable {
                        return Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY);
                    }
                    Ok(Some(RsnaAkm::Wpa2Psk))
                }
                _ => Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY),
            },
            AuthMode::Wpa3Sae => match ap.authmode {
                AuthMode::Wpa3Sae | AuthMode::Wpa2Wpa3Psk => {
                    // WPA3-SAE mandates PMF-Capable. Reject any AP lacking PMF support.
                    if !ap.pmf_capable {
                        return Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY);
                    }
                    Ok(Some(RsnaAkm::Wpa3Sae))
                }
                _ => Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY),
            },
            AuthMode::Wpa2Wpa3Psk => match ap.authmode {
                AuthMode::Wpa3Sae | AuthMode::Wpa2Wpa3Psk if ap.pmf_capable => {
                    Ok(Some(RsnaAkm::Wpa3Sae))
                }
                AuthMode::Wpa2Psk | AuthMode::Wpa2Wpa3Psk => {
                    if self.cfg.pmf_required && !ap.pmf_capable {
                        return Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY);
                    }
                    Ok(Some(RsnaAkm::Wpa2Psk))
                }
                _ => Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY),
            },
        }
    }

    fn find_matching_ap(&self) -> Result<Option<ScanResult>, u16> {
        let mut best: Option<ScanResult> = None;
        let mut saw_ssid_match_wrong_sec = false;

        for ap in self.scan_results[..self.scan_count].iter() {
            if !ap.valid {
                continue;
            }
            if self.cfg.bssid_set && ap.bssid != self.cfg.bssid {
                continue;
            }
            if self.cfg.ssid_len > 0
                && (ap.ssid_len as usize != self.cfg.ssid_len
                    || ap.ssid[..ap.ssid_len as usize] != self.cfg.ssid[..self.cfg.ssid_len])
            {
                continue;
            }
            match self.select_akm_for_ap(ap) {
                Ok(_) => {
                    if best.is_none_or(|b| ap.rssi > b.rssi) {
                        best = Some(*ap);
                    }
                }
                Err(_) => {
                    saw_ssid_match_wrong_sec = true;
                }
            }
        }

        if best.is_some() {
            Ok(best)
        } else if saw_ssid_match_wrong_sec {
            Err(WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY)
        } else {
            Ok(None)
        }
    }

    pub fn connect(
        &mut self,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if self.state == StaState::Stopped {
            return false;
        }
        if matches!(
            self.state,
            StaState::Connected
                | StaState::FourWayHandshake
                | StaState::Associating
                | StaState::Authenticating
        ) {
            self.cleanup_connection_resources(io, rates, ba, ampdu_tx);
            if self.state == StaState::Connected {
                io.mark_iface_down(self.cfg.netif_iface);
            }
        }

        self.scan_attempted_for_connect = false;
        match self.find_matching_ap() {
            Ok(Some(ap)) => self.begin_auth_with_ap(ap, now_us, io),
            Ok(None) => {
                // No matching AP seen yet: run an active scan first, then connect on completion.
                self.connect_after_scan = true;
                self.scan_attempted_for_connect = true;
                self.start_scan(true, None, now_us, io)
            }
            Err(reason) => {
                self.stats.downgrade_rejects = self.stats.downgrade_rejects.saturating_add(1);
                self.post_disconnected(self.cfg.bssid, reason, -127, io);
                false
            }
        }
    }

    fn begin_auth_with_ap(&mut self, ap: ScanResult, now_us: i64, io: &mut IO) -> bool {
        let Ok(akm) = self.select_akm_for_ap(&ap) else {
            self.stats.downgrade_rejects = self.stats.downgrade_rejects.saturating_add(1);
            self.post_disconnected(ap.bssid, WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY, ap.rssi, io);
            return false;
        };

        self.clear_keys_and_rsna();
        self.scan_active = false;
        self.connect_after_scan = false;
        self.target_ap = ap;
        self.has_target_ap = true;
        self.negotiated_akm = akm;
        self.pmf_active = match akm {
            Some(RsnaAkm::Wpa3Sae) => true,
            Some(RsnaAkm::Wpa2Psk) => self.cfg.pmf_capable && ap.pmf_capable,
            None => false,
        };
        self.last_rssi = ap.rssi;
        self.last_beacon_rx_us = now_us;

        let target_bw = if self.cfg.ht_enabled
            && self.cfg.bandwidth != ChannelBandwidth::Bw20
            && ap.ht40_capable
        {
            match ap.secondary_channel {
                SecondaryChanOffset::Above if ap.channel <= 9 => ChannelBandwidth::Bw40Above,
                SecondaryChanOffset::Below if ap.channel >= 5 => ChannelBandwidth::Bw40Below,
                _ => ChannelBandwidth::Bw20,
            }
        } else {
            ChannelBandwidth::Bw20
        };
        self.active_channel = ap.channel.clamp(1, 13);
        self.active_bw = target_bw;

        io.change_channel_ex(self.active_channel, self.active_bw);
        io.filters_set_client(self.cfg.hw_filter_slot, &self.cfg.own_mac, &ap.bssid);

        if akm == Some(RsnaAkm::Wpa2Psk) {
            let ssid = &ap.ssid[..ap.ssid_len as usize];
            let pass = &self.cfg.passphrase[..self.cfg.passphrase_len];
            let Ok(pmk) = derive_wpa2_pmk(pass, ssid) else {
                self.post_disconnected(ap.bssid, WIFI_REASON_AUTH_FAIL, ap.rssi, io);
                self.state = StaState::Idle;
                return false;
            };
            self.wpa2_pmk = Some(pmk);
        }

        self.state = StaState::Authenticating;
        self.state_entered_us = now_us;
        self.retries = 0;
        self.send_auth_step(now_us, io)
    }

    fn send_auth_step(&mut self, now_us: i64, io: &mut IO) -> bool {
        if !self.has_target_ap {
            return false;
        }
        let bssid = self.target_ap.bssid;
        let own_mac = self.cfg.own_mac;
        let seq = self.next_mgmt_seq();

        let auth = if self.negotiated_akm == Some(RsnaAkm::Wpa3Sae) {
            let ssid = &self.target_ap.ssid[..self.target_ap.ssid_len as usize];
            let pass = &self.cfg.passphrase[..self.cfg.passphrase_len];
            let mut wpa3 = Wpa3SaeSta::new(own_mac, bssid);
            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                io.fill_random(out).or_else(|_| fill_random(out))
            };
            let Ok(cmt) = wpa3.start_sae(pass, ssid, self.target_ap.sae_h2e, &mut rng) else {
                self.state = StaState::Idle;
                self.post_disconnected(bssid, WIFI_REASON_AUTH_FAIL, self.last_rssi, io);
                return false;
            };
            self.wpa3_sta = Some(wpa3);
            AuthFrame::SaeCommit(cmt)
        } else {
            AuthFrame::Open {
                auth_seq: 1,
                status_code: 0,
            }
        };

        let mut buf = [0u8; 256];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if auth.build(&mut w, bssid, own_mac, bssid, seq).is_err() {
                return false;
            }
            w.len()
        };

        self.last_tx_us = now_us;
        if io
            .tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        {
            self.stats.auth_tx = self.stats.auth_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn build_assoc_rsn_ie(&self) -> Option<RsnIe> {
        match self.negotiated_akm {
            None => None,
            Some(RsnaAkm::Wpa2Psk) => {
                let mfpc = self.pmf_active;
                let mfpr = self.cfg.pmf_required && mfpc;
                Some(RsnIe::wpa2_psk(mfpc, mfpr))
            }
            Some(RsnaAkm::Wpa3Sae) => {
                let pmkid = self.wpa3_sta.as_ref().map(|w| w.sae.pmkid);
                Some(RsnIe::wpa3_sae(pmkid))
            }
        }
    }

    fn send_assoc_req(&mut self, now_us: i64, io: &mut IO) -> bool {
        if !self.has_target_ap {
            return false;
        }
        let bssid = self.target_ap.bssid;
        let own_mac = self.cfg.own_mac;
        let Ok(ssid_ie) =
            SsidIe::from_bytes(&self.target_ap.ssid[..self.target_ap.ssid_len as usize])
        else {
            return false;
        };

        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let rsn = self.build_assoc_rsn_ie();
        let rsnx = if self.negotiated_akm == Some(RsnaAkm::Wpa3Sae) && self.target_ap.sae_h2e {
            Some(RsnxIe::with_h2e())
        } else {
            None
        };
        let ht_cap = if self.cfg.ht_enabled {
            Some(if self.active_bw != ChannelBandwidth::Bw20 {
                HtCapIe::esp32_ht40()
            } else {
                HtCapIe::esp32_ht20()
            })
        } else {
            None
        };

        let mut cap = crate::frame::CAP_ESS
            | crate::frame::CAP_SHORT_SLOT_TIME
            | crate::frame::CAP_SHORT_PREAMBLE;
        if self.negotiated_akm.is_some() {
            cap |= CAP_PRIVACY;
        }

        let req = AssocReqFrame {
            is_reassoc: false,
            capability: cap,
            listen_interval: 10,
            current_ap: None,
            ssid: Some(ssid_ie),
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            rsn,
            rsnx,
            ht_cap,
        };

        let seq = self.next_mgmt_seq();
        let mut buf = [0u8; 320];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if req.build(&mut w, bssid, own_mac, bssid, seq).is_err() {
                return false;
            }
            w.len()
        };

        self.last_tx_us = now_us;
        if io
            .tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        {
            self.stats.assoc_tx = self.stats.assoc_tx.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn disconnect(
        &mut self,
        reason: u16,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.disconnect_internal(reason, true, now_us, io, rates, ba, ampdu_tx);
    }

    #[allow(clippy::too_many_arguments)]
    fn disconnect_internal(
        &mut self,
        reason: u16,
        send_deauth_frame: bool,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        let was_connected = self.state == StaState::Connected;
        let had_ap = self.has_target_ap;
        let bssid = self.target_ap.bssid;
        let rssi = self.last_rssi;

        if send_deauth_frame && had_ap && self.state != StaState::Idle && self.state != StaState::Stopped {
            self.send_deauth_to_ap(reason, io);
        }

        self.cleanup_connection_resources(io, rates, ba, ampdu_tx);
        self.has_target_ap = false;
        self.aid = 0;
        self.negotiated_akm = None;
        self.pmf_active = false;
        self.connect_after_scan = false;

        if self.state != StaState::Stopped {
            self.state = StaState::Idle;
        }
        self.state_entered_us = now_us;

        if was_connected {
            io.mark_iface_down(self.cfg.netif_iface);
        }
        if had_ap {
            self.stats.disconnects = self.stats.disconnects.saturating_add(1);
            self.post_disconnected(bssid, reason, rssi, io);
        }
    }

    fn post_connected(&self, io: &mut IO) {
        let mut ev = WifiEventStaConnected {
            ssid: self.target_ap.ssid,
            ssid_len: self.target_ap.ssid_len,
            bssid: self.target_ap.bssid,
            channel: self.active_channel,
            authmode: auth_mode_to_idf(self.cfg.auth_mode),
            aid: self.aid,
            _pad: [0; 2],
        };
        if ev.ssid_len == 0 && self.cfg.ssid_len > 0 {
            ev.ssid = self.cfg.ssid;
            ev.ssid_len = self.cfg.ssid_len as u8;
        }
        io.post_wifi_event(WIFI_EVENT_STA_CONNECTED, struct_as_bytes(&ev));
    }

    fn post_disconnected(&self, bssid: MacAddr, reason: u16, rssi: i8, io: &mut IO) {
        let (ssid, ssid_len) = if self.has_target_ap && self.target_ap.ssid_len > 0 {
            (self.target_ap.ssid, self.target_ap.ssid_len)
        } else {
            (self.cfg.ssid, self.cfg.ssid_len as u8)
        };
        let ev = WifiEventStaDisconnected {
            ssid,
            ssid_len,
            bssid,
            reason: (reason & 0xFF) as u8,
            rssi,
        };
        io.post_wifi_event(WIFI_EVENT_STA_DISCONNECTED, struct_as_bytes(&ev));
    }

    fn send_mgmt_protected_or_open(&mut self, plain_frame: &[u8], io: &mut IO) -> bool {
        if plain_frame.len() < 24 {
            return false;
        }
        if self.pmf_active && self.port_authorized {
            if let Some(ref ptk) = self.ptk {
                self.mgmt_tx_pn = self.mgmt_tx_pn.saturating_add(1);
                let pn = self.mgmt_tx_pn;
                let mut enc = [0u8; 256];
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &ptk.tk,
                    pn,
                    0,
                    &plain_frame[..24],
                    &plain_frame[24..],
                    &mut enc,
                ) else {
                    return false;
                };
                return io
                    .tx_80211(TxFrameRequest {
                        payload: &enc[..enc_len],
                        rate: mgmt_rate().phy_rate,
                        flags: sys::RS_TX_FLAG_NONE as u8,
                        crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                        tid: 0,
                        tx_retries_limit: 7,
                        tx_ctx: 0,
                    })
                    .is_ok();
            }
        }
        io.tx_80211(TxFrameRequest {
            payload: plain_frame,
            rate: mgmt_rate().phy_rate,
            flags: sys::RS_TX_FLAG_NONE as u8,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0,
        })
        .is_ok()
    }

    fn send_deauth_to_ap(&mut self, reason_code: u16, io: &mut IO) {
        if !self.has_target_ap {
            return;
        }
        let bssid = self.target_ap.bssid;
        let seq = self.next_mgmt_seq();
        let mut buf = [0u8; 64];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if DeauthFrame::build(
                &mut w,
                false,
                bssid,
                self.cfg.own_mac,
                bssid,
                seq,
                reason_code,
            )
            .is_err()
            {
                return;
            }
            w.len()
        };
        let _ = self.send_mgmt_protected_or_open(&buf[..len], io);
    }

    fn send_eapol_frame(&mut self, eapol: &[u8], encrypt_with_ptk: bool, io: &mut IO) -> bool {
        if !self.has_target_ap || eapol.len() + 8 > STA_MAX_PAYLOAD_LEN {
            return false;
        }
        let bssid = self.target_ap.bssid;
        let seq = self.next_mgmt_seq();
        let mut hdr = MacHeader::data_3addr(None, true, false, bssid, self.cfg.own_mac, bssid, seq);
        hdr.protected_frame = encrypt_with_ptk;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };

        let mut plain_body = [0u8; 8 + 384];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap {
                ethertype: ETHERTYPE_PAE,
            })
            .write(&mut pw)
            .is_err()
                || pw.write_bytes(eapol).is_err()
            {
                return false;
            }
            pw.len()
        };

        let ok = if encrypt_with_ptk {
            let Some(ref ptk) = self.ptk else {
                return false;
            };
            self.tx_pn = self.tx_pn.saturating_add(1);
            let pn = self.tx_pn;
            let mut enc = [0u8; 32 + 8 + 8 + 384 + 8];
            let Ok(enc_len) = ccmp_encrypt_frame(
                &ptk.tk,
                pn,
                0,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut enc,
            ) else {
                return false;
            };
            io.tx_80211(TxFrameRequest {
                payload: &enc[..enc_len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        } else {
            let mut frame = [0u8; 32 + 8 + 384];
            frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            frame[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            io.tx_80211(TxFrameRequest {
                payload: &frame[..hdr_len + plain_len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok()
        };

        if ok {
            self.stats.eapol_tx = self.stats.eapol_tx.saturating_add(1);
        }
        ok
    }

    fn complete_connection(
        &mut self,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
    ) {
        self.state = StaState::Connected;
        self.port_authorized = true;
        self.state_entered_us = now_us;
        self.last_beacon_rx_us = now_us;

        let bssid = self.target_ap.bssid;
        let rate_caps = self.target_ap.rate_caps();
        let local_ht40 = self.cfg.ht_enabled && self.active_bw != ChannelBandwidth::Bw20;
        rates.upsert_peer(&bssid, rate_caps, self.last_rssi, local_ht40, now_us);

        io.mark_iface_up(self.cfg.netif_iface);
        self.post_connected(io);

        if self.cfg.ht_enabled && self.cfg.ampdu_enabled && rate_caps.ht_capable {
            if let Some(req) = ba.initiate_addba(bssid, 0, self.cfg.ba_win_size, 0, now_us) {
                let seq = self.next_mgmt_seq();
                let act = BlockAckAction::AddbaReq {
                    dialog_token: req.dialog_token,
                    ba_param_set: encode_ba_param_set(
                        req.amsdu_supported,
                        req.immediate_ba,
                        req.tid,
                        req.win_size,
                    ),
                    timeout: req.timeout_tu,
                    starting_seq_ctrl: encode_ssc(req.ssn),
                };
                let mut plain = [0u8; 64];
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut plain);
                    act.build(&mut w, bssid, self.cfg.own_mac, bssid, seq)
                        .map(|()| w.len())
                } {
                    if self.send_mgmt_protected_or_open(&plain[..len], io) {
                        self.stats.addba_tx = self.stats.addba_tx.saturating_add(1);
                    }
                }
            }
        }
    }

    fn handle_eapol_rx(
        &mut self,
        eapol: &[u8],
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.stats.eapol_rx = self.stats.eapol_rx.saturating_add(1);
        let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
            io.fill_random(out).or_else(|_| fill_random(out))
        };

        let out = if let Some(ref mut wpa3) = self.wpa3_sta {
            wpa3.on_rx_eapol(eapol, &mut rng)
        } else if let Some(ref mut rsna) = self.sta_rsna {
            rsna.on_rx_eapol(eapol, &mut rng)
        } else {
            return;
        };

        match out {
            Ok(StaRsnaOutput::SendM2 { frame }) => {
                self.last_tx_us = now_us;
                self.retries = 0;
                self.send_eapol_frame(frame.as_slice(), false, io);
            }
            Ok(StaRsnaOutput::SendM4AndInstall {
                frame,
                ptk,
                gtk,
                igtk,
            }) => {
                // Send M4 before enabling PTK encryption for TX data.
                self.send_eapol_frame(frame.as_slice(), false, io);

                if self.cfg.hw_crypto_enabled {
                    let slot = self.cfg.hw_crypto_slot;
                    if io.hw_crypto_set_key(
                        slot,
                        &self.target_ap.bssid,
                        KeyCipher::Ccmp128,
                        ptk.tk.as_bytes(),
                        true,
                    ) {
                        self.hw_ptk_slot = Some(slot);
                    }
                }
                self.ptk = Some(ptk);
                self.gtk = Some(gtk);
                self.igtk = igtk;
                self.tx_pn = 0;
                self.rx_replay = [ReplayCounter::new(); 16];
                self.gtk_rx_replay = [ReplayCounter::new(); 16];
                self.mgmt_tx_pn = 0;
                self.mgmt_rx_replay.reset();
                self.igtk_rx_replay.reset();

                self.complete_connection(now_us, io, rates, ba);
            }
            Ok(StaRsnaOutput::SendGroupM2AndUpdate { frame, gtk }) => {
                self.send_eapol_frame(frame.as_slice(), true, io);
                self.gtk = Some(gtk);
                self.gtk_rx_replay = [ReplayCounter::new(); 16];
            }
            Err(RsnaError::DowngradeRejected) => {
                self.stats.downgrade_rejects = self.stats.downgrade_rejects.saturating_add(1);
                self.disconnect_internal(
                    WIFI_REASON_AUTH_FAIL,
                    true,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
            }
            Err(RsnaError::MicMismatch) => {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
            }
            Err(_) => {}
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn deliver_data_mpdu(
        &mut self,
        frame: &[u8],
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if hw_crypto_status == RxCryptoStatus::HwMicErr {
            self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
            return;
        }
        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };
        if hdr.frame_type != crate::frame::FrameType::Data
            || (hdr.subtype != FC_STYPE_DATA && hdr.subtype != FC_STYPE_QOS_DATA)
            || !self.has_target_ap
            || hdr.addr2 != self.target_ap.bssid
            || hdr.to_ds
            || !hdr.from_ds
        {
            return;
        }

        let is_mcast = is_mcast_mac(&hdr.addr1);
        if !is_mcast && hdr.addr1 != self.cfg.own_mac {
            return;
        }
        // Drop reflected multicast frames that originated from our own MAC.
        if is_mcast && hdr.addr3 == self.cfg.own_mac {
            return;
        }

        let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
        let mut plain_buf = [0u8; 8 + STA_MAX_PAYLOAD_LEN];
        let plain: &[u8] = if hdr.protected_frame {
            if hw_crypto_status == RxCryptoStatus::HwOk {
                if frame.len() < hdr_len + 16 {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                let mut chdr = [0u8; 8];
                chdr.copy_from_slice(&frame[hdr_len..hdr_len + 8]);
                let Ok((pn, _)) = ccmp_parse_hdr(&chdr) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                let replay = if is_mcast {
                    &mut self.gtk_rx_replay[tid as usize]
                } else {
                    &mut self.rx_replay[tid as usize]
                };
                if replay.check(pn).is_err() {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                replay.commit(pn);
                &frame[hdr_len + 8..frame.len() - 8]
            } else {
                let dec_res = if is_mcast {
                    let Some(ref gtk) = self.gtk else {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    };
                    ccmp_decrypt_frame(
                        &gtk.key,
                        Some(&mut self.gtk_rx_replay[tid as usize]),
                        frame,
                        &mut plain_buf,
                    )
                } else {
                    let Some(ref ptk) = self.ptk else {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    };
                    ccmp_decrypt_frame(
                        &ptk.tk,
                        Some(&mut self.rx_replay[tid as usize]),
                        frame,
                        &mut plain_buf,
                    )
                };
                let Ok(info) = dec_res else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                &plain_buf[..info.plain_len]
            }
        } else {
            if self.negotiated_akm.is_some() && self.port_authorized {
                // Only allow unencrypted EAPOL if in handshake; reject plaintext IP when encrypted link is up.
                let mut check = BufReader::new(&frame[hdr_len..]);
                match LlcSnap::parse(&mut check) {
                    Ok(llc) if llc.ethertype == ETHERTYPE_PAE => {}
                    _ => {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
                        return;
                    }
                }
            }
            &frame[hdr_len..]
        };

        let mut pb = BufReader::new(plain);
        let Ok(llc) = LlcSnap::parse(&mut pb) else {
            return;
        };
        let payload = pb.remaining_slice();

        if llc.ethertype == ETHERTYPE_PAE && !is_mcast {
            if matches!(
                self.state,
                StaState::FourWayHandshake | StaState::Connected
            ) {
                self.handle_eapol_rx(payload, now_us, io, rates, ba, ampdu_tx);
            }
            return;
        }

        if !self.port_authorized || self.state != StaState::Connected {
            return;
        }
        if payload.len() > STA_MAX_PAYLOAD_LEN {
            return;
        }

        let mut eth = [0u8; 14 + STA_MAX_PAYLOAD_LEN];
        eth[0..6].copy_from_slice(&hdr.addr1);
        eth[6..12].copy_from_slice(&hdr.addr3);
        eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
        eth[14..14 + payload.len()].copy_from_slice(payload);
        if io
            .rx_to_netif(self.cfg.netif_iface, &eth[..14 + payload.len()])
            .is_ok()
        {
            self.stats.rx_data = self.stats.rx_data.saturating_add(1);
        }
    }

    fn handle_ba_action(&mut self, hdr: &MacHeader, body: &[u8], now_us: i64, io: &mut IO, ba: &mut BaSessionTable) {
        if self.state != StaState::Connected || !self.has_target_ap || hdr.addr2 != self.target_ap.bssid {
            return;
        }
        let Ok(act) = BlockAckAction::parse_body(body) else {
            return;
        };
        match act {
            BlockAckAction::AddbaReq {
                dialog_token,
                ba_param_set,
                timeout,
                starting_seq_ctrl,
            } => {
                let (_, _, tid, win_size) = decode_ba_param_set(ba_param_set);
                let ssn = decode_ssc(starting_seq_ctrl);
                let resp = ba.handle_addba_request(
                    hdr.addr2,
                    tid,
                    dialog_token,
                    ssn,
                    win_size,
                    timeout,
                    now_us,
                );
                if resp.should_setup_hw {
                    let _ = io.hw_ba_rx_setup(&hdr.addr2, resp.tid, ssn, resp.win_size);
                }
                self.stats.addba_rx = self.stats.addba_rx.saturating_add(1);
                let seq = self.next_mgmt_seq();
                let resp_act = BlockAckAction::AddbaResp {
                    dialog_token: resp.dialog_token,
                    status_code: resp.status_code,
                    ba_param_set: encode_ba_param_set(
                        resp.amsdu_supported,
                        resp.immediate_ba,
                        resp.tid,
                        resp.win_size,
                    ),
                    timeout: resp.timeout_tu,
                };
                let mut plain = [0u8; 64];
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut plain);
                    resp_act
                        .build(&mut w, hdr.addr2, self.cfg.own_mac, hdr.addr2, seq)
                        .map(|()| w.len())
                } {
                    let _ = self.send_mgmt_protected_or_open(&plain[..len], io);
                }
            }
            BlockAckAction::AddbaResp {
                dialog_token,
                status_code,
                ba_param_set,
                timeout,
            } => {
                let (_, _, tid, win_size) = decode_ba_param_set(ba_param_set);
                let _ = ba.handle_addba_response(
                    &hdr.addr2,
                    tid,
                    dialog_token,
                    status_code,
                    win_size,
                    timeout,
                    now_us,
                );
            }
            BlockAckAction::Delba { delba_param_set, .. } => {
                let (is_initiator, tid) = decode_delba_param_set(delba_param_set);
                if ba.handle_delba_rx(&hdr.addr2, tid, is_initiator) && is_initiator {
                    io.hw_ba_rx_teardown(&hdr.addr2, tid);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        scratch: &mut BaRxScratch,
    ) {
        self.on_rx_frame_tagged(
            frame,
            rx_ctrl,
            hw_crypto_status,
            now_us,
            io,
            rates,
            ba,
            ampdu_tx,
            scratch,
            0,
        );
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub fn on_rx_frame_tagged(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
        scratch: &mut BaRxScratch,
        iface_tag: u8,
    ) {
        if self.state == StaState::Stopped || frame.len() < 16 {
            return;
        }
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let ftype = ((fc >> 2) & 0x03) as u8;

        if ftype == FC_TYPE_CTRL {
            let Ok(ctrl) = ControlFrame::parse(frame) else {
                return;
            };
            match ctrl {
                ControlFrame::BlockAckReq { ra, ta, .. }
                    if ra == self.cfg.own_mac
                        && self.has_target_ap
                        && ta == self.target_ap.bssid =>
                {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let mut out_cnt = 0usize;
                    let ba_res = ba.handle_bar(&ta, tid, ssn, now_us, |_seq, mpdu| {
                        if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                            scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                            scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                            out_cnt += 1;
                        }
                    });
                    for idx in 0..out_cnt {
                        let mlen = scratch.mpdus[idx].1 as usize;
                        if mlen > 1 {
                            let st = match scratch.mpdus[idx].0[0] & 0x03 {
                                1 => RxCryptoStatus::HwOk,
                                2 => RxCryptoStatus::HwKeyMiss,
                                _ => RxCryptoStatus::None,
                            };
                            self.deliver_data_mpdu(
                                &scratch.mpdus[idx].0[1..mlen],
                                st,
                                now_us,
                                io,
                                rates,
                                ba,
                                ampdu_tx,
                            );
                        }
                    }
                    if let Some((ba_params, delivered)) = ba_res {
                        self.stats.ba_rx_reordered =
                            self.stats.ba_rx_reordered.saturating_add(delivered as u32);
                        let resp = ControlFrame::compressed_ba(
                            ta,
                            self.cfg.own_mac,
                            ba_params.tid,
                            ba_params.ssn,
                            ba_params.bitmap.to_le_bytes(),
                        );
                        let mut buf = [0u8; 32];
                        if let Ok(len) = {
                            let mut w = BufWriter::new(&mut buf);
                            resp.write(&mut w).map(|()| w.len())
                        } {
                            let _ = io.tx_80211(TxFrameRequest {
                                payload: &buf[..len],
                                rate: mgmt_rate().phy_rate,
                                flags: sys::RS_TX_FLAG_NONE as u8,
                                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                                tid: 0,
                                tx_retries_limit: 7,
                                tx_ctx: 0,
                            });
                        }
                    }
                }
                ControlFrame::BlockAck { ra, ta, bitmap, .. }
                    if ra == self.cfg.own_mac
                        && self.has_target_ap
                        && ta == self.target_ap.bssid =>
                {
                    let tid = ctrl.tid();
                    let ssn = ctrl.starting_seq_num();
                    let _ = ba.process_tx_ba_bitmap(
                        &ta,
                        tid,
                        ssn,
                        u64::from_le_bytes(bitmap),
                        now_us,
                    );
                }
                _ => {}
            }
            return;
        }

        if frame.len() < 24 {
            return;
        }
        let Ok((hdr, hdr_len)) = MacHeader::parse(frame) else {
            return;
        };

        if ftype == FC_TYPE_DATA {
            if hw_crypto_status == RxCryptoStatus::HwMicErr {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
            if !self.has_target_ap || hdr.addr2 != self.target_ap.bssid {
                return;
            }
            self.last_rssi = rx_ctrl.rssi;
            self.last_beacon_rx_us = now_us;
            rates.update_rx_rssi(&hdr.addr2, rx_ctrl.rssi, now_us);

            let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
            let is_mcast = is_mcast_mac(&hdr.addr1);
            if !is_mcast
                && hdr.addr1 == self.cfg.own_mac
                && hdr.qos_ctrl.is_some()
                && ba.rx_state(&hdr.addr2, tid) == RxBaState::Established
                && 1 + frame.len() <= MAX_AMPDU_FRAME_LEN
            {
                let st_bits = match hw_crypto_status {
                    RxCryptoStatus::HwOk => 1u8,
                    RxCryptoStatus::HwKeyMiss => 2u8,
                    _ => 0u8,
                };
                scratch.tagged[0] = ((iface_tag & 0x0F) << 4) | st_bits;
                scratch.tagged[1..1 + frame.len()].copy_from_slice(frame);

                let mut out_cnt = 0usize;
                let _ = ba.receive_mpdu(
                    &hdr.addr2,
                    tid,
                    hdr.seq_num,
                    &scratch.tagged[..1 + frame.len()],
                    now_us,
                    |_seq, mpdu| {
                        if out_cnt < scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                            scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                            scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                            out_cnt += 1;
                        }
                    },
                );
                for idx in 0..out_cnt {
                    let mlen = scratch.mpdus[idx].1 as usize;
                    if mlen > 1 {
                        let st = match scratch.mpdus[idx].0[0] & 0x03 {
                            1 => RxCryptoStatus::HwOk,
                            2 => RxCryptoStatus::HwKeyMiss,
                            _ => RxCryptoStatus::None,
                        };
                        self.deliver_data_mpdu(
                            &scratch.mpdus[idx].0[1..mlen],
                            st,
                            now_us,
                            io,
                            rates,
                            ba,
                            ampdu_tx,
                        );
                        self.stats.ba_rx_reordered = self.stats.ba_rx_reordered.saturating_add(1);
                    }
                }
            } else {
                self.deliver_data_mpdu(frame, hw_crypto_status, now_us, io, rates, ba, ampdu_tx);
            }
            return;
        }

        if ftype != FC_TYPE_MGMT || hdr.addr2 == self.cfg.own_mac {
            return;
        }

        match hdr.subtype {
            FC_STYPE_BEACON | FC_STYPE_PROBE_RESP => {
                if hdr.subtype == FC_STYPE_PROBE_RESP
                    && hdr.addr1 != BROADCAST_MAC
                    && hdr.addr1 != self.cfg.own_mac
                {
                    return;
                }
                let Ok(bcn) = BeaconFrame::parse_body(&frame[hdr_len..]) else {
                    return;
                };
                self.stats.beacons_rx = self.stats.beacons_rx.saturating_add(1);
                self.record_scan_result(hdr.addr2, &bcn, rx_ctrl, now_us);

                if self.has_target_ap && hdr.addr2 == self.target_ap.bssid {
                    self.last_rssi = rx_ctrl.rssi;
                    self.last_beacon_rx_us = now_us;
                    rates.update_rx_rssi(&hdr.addr2, rx_ctrl.rssi, now_us);
                }
            }
            FC_STYPE_AUTH if hdr.addr1 == self.cfg.own_mac => {
                if self.state != StaState::Authenticating
                    || !self.has_target_ap
                    || hdr.addr2 != self.target_ap.bssid
                {
                    return;
                }
                let body = &frame[hdr_len..];
                if self.negotiated_akm == Some(RsnaAkm::Wpa3Sae) {
                    let Some(ref mut wpa3) = self.wpa3_sta else {
                        return;
                    };
                    match wpa3.on_rx_auth_body(body) {
                        Ok(Wpa3AuthAction::SendSaeCommit(cmt)) => {
                            let seq = self.next_mgmt_seq();
                            let mut buf = [0u8; 256];
                            if let Ok(len) = {
                                let mut w = BufWriter::new(&mut buf);
                                AuthFrame::SaeCommit(cmt)
                                    .build(&mut w, hdr.addr2, self.cfg.own_mac, hdr.addr2, seq)
                                    .map(|()| w.len())
                            } {
                                let _ = io.tx_80211(TxFrameRequest {
                                    payload: &buf[..len],
                                    rate: mgmt_rate().phy_rate,
                                    flags: sys::RS_TX_FLAG_NONE as u8,
                                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                                    tid: 0,
                                    tx_retries_limit: 7,
                                    tx_ctx: 0,
                                });
                            }
                        }
                        Ok(Wpa3AuthAction::SendSaeConfirm(cfm)) => {
                            let seq = self.next_mgmt_seq();
                            let mut buf = [0u8; 128];
                            if let Ok(len) = {
                                let mut w = BufWriter::new(&mut buf);
                                AuthFrame::SaeConfirm(cfm)
                                    .build(&mut w, hdr.addr2, self.cfg.own_mac, hdr.addr2, seq)
                                    .map(|()| w.len())
                            } {
                                let _ = io.tx_80211(TxFrameRequest {
                                    payload: &buf[..len],
                                    rate: mgmt_rate().phy_rate,
                                    flags: sys::RS_TX_FLAG_NONE as u8,
                                    crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                                    tid: 0,
                                    tx_retries_limit: 7,
                                    tx_ctx: 0,
                                });
                            }
                        }
                        Ok(Wpa3AuthAction::SaeAccepted { .. }) => {
                            self.state = StaState::Associating;
                            self.state_entered_us = now_us;
                            self.retries = 0;
                            self.send_assoc_req(now_us, io);
                        }
                        Err(RsnaError::DowngradeRejected) => {
                            self.stats.downgrade_rejects =
                                self.stats.downgrade_rejects.saturating_add(1);
                            self.disconnect_internal(
                                WIFI_REASON_AUTH_FAIL,
                                false,
                                now_us,
                                io,
                                rates,
                                ba,
                                ampdu_tx,
                            );
                        }
                        Err(_) => {
                            self.disconnect_internal(
                                WIFI_REASON_AUTH_FAIL,
                                false,
                                now_us,
                                io,
                                rates,
                                ba,
                                ampdu_tx,
                            );
                        }
                    }
                } else {
                    let Ok(auth) = AuthFrame::parse_body(body) else {
                        return;
                    };
                    match auth {
                        AuthFrame::Open {
                            auth_seq: 2,
                            status_code: STATUS_SUCCESS,
                        } => {
                            self.state = StaState::Associating;
                            self.state_entered_us = now_us;
                            self.retries = 0;
                            self.send_assoc_req(now_us, io);
                        }
                        _ => {
                            self.disconnect_internal(
                                WIFI_REASON_AUTH_FAIL,
                                false,
                                now_us,
                                io,
                                rates,
                                ba,
                                ampdu_tx,
                            );
                        }
                    }
                }
            }
            FC_STYPE_ASSOC_RESP | FC_STYPE_REASSOC_RESP if hdr.addr1 == self.cfg.own_mac => {
                if self.state != StaState::Associating
                    || !self.has_target_ap
                    || hdr.addr2 != self.target_ap.bssid
                {
                    return;
                }
                let is_reassoc = hdr.subtype == FC_STYPE_REASSOC_RESP;
                let Ok(resp) = AssocRespFrame::parse_body(&frame[hdr_len..], is_reassoc) else {
                    return;
                };
                if resp.status_code != STATUS_SUCCESS {
                    self.disconnect_internal(
                        WIFI_REASON_ASSOC_FAIL,
                        false,
                        now_us,
                        io,
                        rates,
                        ba,
                        ampdu_tx,
                    );
                    return;
                }
                self.aid = resp.aid;
                if resp.ht_cap.is_some() {
                    let caps = extract_ht_rate_caps(resp.ht_cap.as_ref(), resp.ht_op.as_ref());
                    self.target_ap.ht_capable = caps.ht_capable;
                    self.target_ap.ht40_capable = caps.ht40_capable;
                    self.target_ap.sgi_20 = caps.sgi_20;
                    self.target_ap.sgi_40 = caps.sgi_40;
                }

                match self.negotiated_akm {
                    None => {
                        self.complete_connection(now_us, io, rates, ba);
                    }
                    Some(RsnaAkm::Wpa2Psk) => {
                        let Some(ref pmk) = self.wpa2_pmk else {
                            return;
                        };
                        let Some(rsn_ie) = self.build_assoc_rsn_ie() else {
                            return;
                        };
                        let mut rsn_buf = [0u8; 128];
                        let rsn_len = {
                            let mut w = BufWriter::new(&mut rsn_buf);
                            if rsn_ie.write(&mut w).is_err() {
                                return;
                            }
                            w.len()
                        };
                        let Ok(rsna) = StaRsna::new(
                            RsnaAkm::Wpa2Psk,
                            self.cfg.own_mac,
                            self.target_ap.bssid,
                            pmk.clone(),
                            None,
                            &rsn_buf[..rsn_len],
                            self.cfg.pmf_required && self.pmf_active,
                        ) else {
                            return;
                        };
                        self.sta_rsna = Some(rsna);
                        self.state = StaState::FourWayHandshake;
                        self.state_entered_us = now_us;
                        self.retries = 0;
                    }
                    Some(RsnaAkm::Wpa3Sae) => {
                        self.state = StaState::FourWayHandshake;
                        self.state_entered_us = now_us;
                        self.retries = 0;
                    }
                }
            }
            FC_STYPE_DEAUTH | FC_STYPE_DISASSOC => {
                if !self.has_target_ap || hdr.addr2 != self.target_ap.bssid {
                    return;
                }
                let is_bcast = hdr.addr1 == BROADCAST_MAC;
                if !is_bcast && hdr.addr1 != self.cfg.own_mac {
                    return;
                }

                let mut dec_buf = [0u8; 128];
                let (dec_frame, dec_hdr_len, body): (&[u8], usize, &[u8]) =
                    if self.pmf_active && self.port_authorized {
                        if is_bcast {
                            let body = &frame[hdr_len..];
                            let Ok(deauth) = DeauthFrame::parse_body(body) else {
                                return;
                            };
                            let Some(ref igtk) = self.igtk else {
                                self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                                return;
                            };
                            let Some((_, mmie_body_off)) = deauth.mmie else {
                                self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                                return;
                            };
                            if bip_cmac_128_verify(
                                &igtk.key,
                                igtk.key_id,
                                Some(&mut self.igtk_rx_replay),
                                frame,
                                hdr_len + mmie_body_off,
                            )
                            .is_err()
                            {
                                self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                                return;
                            }
                            (frame, hdr_len, body)
                        } else {
                            if !hdr.protected_frame {
                                self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                                return;
                            }
                            if hw_crypto_status == RxCryptoStatus::HwOk {
                                if frame.len() < hdr_len + 16 {
                                    self.stats.pmf_errors =
                                        self.stats.pmf_errors.saturating_add(1);
                                    return;
                                }
                                (frame, hdr_len, &frame[hdr_len + 8..frame.len() - 8])
                            } else {
                                let Some(ref ptk) = self.ptk else {
                                    self.stats.pmf_errors =
                                        self.stats.pmf_errors.saturating_add(1);
                                    return;
                                };
                                let Ok(info) = ccmp_decrypt_frame(
                                    &ptk.tk,
                                    Some(&mut self.mgmt_rx_replay),
                                    frame,
                                    &mut dec_buf,
                                ) else {
                                    self.stats.pmf_errors =
                                        self.stats.pmf_errors.saturating_add(1);
                                    return;
                                };
                                (frame, hdr_len, &dec_buf[..info.plain_len])
                            }
                        }
                    } else {
                        (frame, hdr_len, &frame[hdr_len..])
                    };

                let _ = (dec_frame, dec_hdr_len);
                let reason = DeauthFrame::parse_body(body)
                    .map_or(WIFI_REASON_UNSPECIFIED, |d| d.reason_code);
                self.disconnect_internal(reason, false, now_us, io, rates, ba, ampdu_tx);
            }
            FC_STYPE_ACTION if hdr.addr1 == self.cfg.own_mac => {
                if !self.has_target_ap || hdr.addr2 != self.target_ap.bssid {
                    return;
                }
                let mut dec_buf = [0u8; 160];
                let body = if hdr.protected_frame {
                    if hw_crypto_status == RxCryptoStatus::HwOk && frame.len() >= hdr_len + 16 {
                        &frame[hdr_len + 8..frame.len() - 8]
                    } else if let Some(ref ptk) = self.ptk {
                        let Ok(info) = ccmp_decrypt_frame(
                            &ptk.tk,
                            Some(&mut self.mgmt_rx_replay),
                            frame,
                            &mut dec_buf,
                        ) else {
                            self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                            return;
                        };
                        &dec_buf[..info.plain_len]
                    } else {
                        return;
                    }
                } else {
                    if self.pmf_active && self.port_authorized {
                        self.stats.pmf_errors = self.stats.pmf_errors.saturating_add(1);
                        return;
                    }
                    &frame[hdr_len..]
                };

                if !body.is_empty() && body[0] == ACTION_CAT_BLOCK_ACK {
                    self.handle_ba_action(&hdr, body, now_us, io, ba);
                }
            }
            _ => {}
        }
    }

    pub fn on_tx_ethernet(
        &mut self,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if self.state != StaState::Connected
            || !self.port_authorized
            || !self.has_target_ap
            || eth_frame.len() < 14
        {
            return false;
        }
        let payload = &eth_frame[14..];
        if payload.len() > STA_MAX_PAYLOAD_LEN {
            return false;
        }

        let mut dst_mac = ZERO_MAC;
        dst_mac.copy_from_slice(&eth_frame[0..6]);
        let ethertype = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);

        let bssid = self.target_ap.bssid;
        let tid: u8 = 0;
        let seq_num = ba.assign_tx_seq(&bssid, tid);
        let mut hdr = MacHeader::data_3addr(
            Some(tid),
            true,
            false,
            bssid,
            self.cfg.own_mac,
            dst_mac,
            seq_num,
        );
        hdr.protected_frame = self.negotiated_akm.is_some();

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };

        let mut plain_body = [0u8; 8 + STA_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err() || pw.write_bytes(payload).is_err() {
                return false;
            }
            pw.len()
        };

        let rate_dec = if is_mcast_mac(&dst_mac) {
            bcast_rate()
        } else {
            rates.select_rate(&bssid, now_us)
        };
        let mut flags = sys::RS_TX_FLAG_REPORT_STATUS as u8;
        if rate_dec.ht40 {
            flags |= sys::RS_TX_FLAG_HT40 as u8;
        }

        let ok = if self.negotiated_akm.is_none() {
            let mut frame = [0u8; 32 + 8 + STA_MAX_PAYLOAD_LEN];
            frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            frame[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            let req = TxFrameRequest {
                payload: &frame[..hdr_len + plain_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid,
                tx_retries_limit: 7,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, bssid, tid, true, req, now_us)
                .is_ok()
        } else if let Some(slot) = self.hw_ptk_slot {
            self.tx_pn = self.tx_pn.saturating_add(1);
            let mut hw_frame = [0u8; 32 + 8 + 8 + STA_MAX_PAYLOAD_LEN + 8];
            let Ok(hw_len) =
                write_hw_ccmp_tx_frame(&mut hw_frame, &hdr, self.tx_pn, 0, &plain_body[..plain_len])
            else {
                return false;
            };
            flags |= sys::RS_TX_FLAG_HW_ENCRYPT as u8;
            let req = TxFrameRequest {
                payload: &hw_frame[..hw_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: slot,
                tid,
                tx_retries_limit: 7,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, bssid, tid, true, req, now_us)
                .is_ok()
        } else {
            let Some(ref ptk) = self.ptk else {
                return false;
            };
            self.tx_pn = self.tx_pn.saturating_add(1);
            let mut enc = [0u8; 32 + 8 + 8 + STA_MAX_PAYLOAD_LEN + 8];
            let Ok(enc_len) = ccmp_encrypt_frame(
                &ptk.tk,
                self.tx_pn,
                0,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut enc,
            ) else {
                return false;
            };
            let req = TxFrameRequest {
                payload: &enc[..enc_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid,
                tx_retries_limit: 7,
                tx_ctx: 0,
            };
            ampdu_tx
                .submit_frame(ba, io, bssid, tid, true, req, now_us)
                .is_ok()
        };

        if ok {
            self.stats.tx_data = self.stats.tx_data.saturating_add(1);
        }
        ok
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, rates: &mut PeerRateTable) {
        if self.has_target_ap && status.peer_mac == self.target_ap.bssid {
            let _ = rates.record_tx_outcome(status, now_us);
        }
    }

    pub fn tick(
        &mut self,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if self.state == StaState::Stopped {
            return;
        }

        if self.scan_active {
            let elapsed = now_us.saturating_sub(self.scan_ch_started_us);
            let dwell_us = if self.scan_single_channel.is_some() {
                SCAN_SINGLE_DWELL_US
            } else {
                SCAN_DWELL_US
            };
            if elapsed >= dwell_us {
                let done = match self.scan_single_channel {
                    Some(_) => true,
                    None => self.scan_current_ch >= 13,
                };
                if done {
                    self.scan_active = false;
                    self.scan_probe_sent = false;
                    self.scan_second_probe_sent = false;
                    if self.state == StaState::Scanning {
                        self.state = StaState::Idle;
                    }
                    io.change_channel_ex(self.active_channel, self.active_bw);
                    if self.has_target_ap && self.state == StaState::Connected {
                        io.filters_set_client(
                            self.cfg.hw_filter_slot,
                            &self.cfg.own_mac,
                            &self.target_ap.bssid,
                        );
                    }
                    self.post_scan_done(0, io);

                    if self.connect_after_scan {
                        self.connect_after_scan = false;
                        match self.find_matching_ap() {
                            Ok(Some(ap)) => {
                                let _ = self.begin_auth_with_ap(ap, now_us, io);
                            }
                            Ok(None) => {
                                self.post_disconnected(
                                    self.cfg.bssid,
                                    WIFI_REASON_NO_AP_FOUND,
                                    -127,
                                    io,
                                );
                            }
                            Err(reason) => {
                                self.stats.downgrade_rejects =
                                    self.stats.downgrade_rejects.saturating_add(1);
                                self.post_disconnected(self.cfg.bssid, reason, -127, io);
                            }
                        }
                    }
                } else {
                    self.scan_current_ch += 1;
                    self.scan_ch_started_us = now_us;
                    self.scan_probe_sent = false;
                    self.scan_second_probe_sent = false;
                    io.change_channel_ex(self.scan_current_ch, ChannelBandwidth::Bw20);
                }
            } else if self.scan_is_active_probe {
                if !self.scan_probe_sent && elapsed >= SCAN_PROBE_DELAY_US {
                    self.scan_probe_sent = true;
                    self.send_probe_req(io);
                } else if self.scan_probe_sent
                    && !self.scan_second_probe_sent
                    && elapsed >= SCAN_SECOND_PROBE_DELAY_US
                {
                    self.scan_second_probe_sent = true;
                    self.send_probe_req(io);
                }
            }
        }

        match self.state {
            StaState::Authenticating => {
                if now_us.saturating_sub(self.last_tx_us) >= HANDSHAKE_RETRY_US {
                    if self.retries >= HANDSHAKE_MAX_RETRIES {
                        self.disconnect_internal(
                            WIFI_REASON_AUTH_FAIL,
                            false,
                            now_us,
                            io,
                            rates,
                            ba,
                            ampdu_tx,
                        );
                    } else {
                        self.retries += 1;
                        self.send_auth_step(now_us, io);
                    }
                }
            }
            StaState::Associating => {
                if now_us.saturating_sub(self.last_tx_us) >= HANDSHAKE_RETRY_US {
                    if self.retries >= HANDSHAKE_MAX_RETRIES {
                        self.disconnect_internal(
                            WIFI_REASON_ASSOC_FAIL,
                            false,
                            now_us,
                            io,
                            rates,
                            ba,
                            ampdu_tx,
                        );
                    } else {
                        self.retries += 1;
                        self.send_assoc_req(now_us, io);
                    }
                }
            }
            StaState::FourWayHandshake => {
                if now_us.saturating_sub(self.state_entered_us)
                    >= HANDSHAKE_RETRY_US * (HANDSHAKE_MAX_RETRIES as i64)
                {
                    self.disconnect_internal(
                        WIFI_REASON_HANDSHAKE_TIMEOUT,
                        true,
                        now_us,
                        io,
                        rates,
                        ba,
                        ampdu_tx,
                    );
                }
            }
            StaState::Connected => {
                if now_us.saturating_sub(self.last_beacon_rx_us) >= BEACON_TIMEOUT_US {
                    self.disconnect_internal(
                        WIFI_REASON_BEACON_TIMEOUT,
                        true,
                        now_us,
                        io,
                        rates,
                        ba,
                        ampdu_tx,
                    );
                }
            }
            _ => {}
        }
    }
}

/// Standalone STA node owning its own `PeerRateTable`, `BaSessionTable`, and `TxAmpduCollector`.
pub struct StaNode<IO: MacBackendIo> {
    pub core: StaCore<IO>,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    pub ba_scratch: BaRxScratch,
}

impl<IO: MacBackendIo> StaNode<IO> {
    pub const fn empty() -> Self {
        Self {
            core: StaCore::empty(),
            rates: PeerRateTable::new(),
            ba: BaSessionTable::new(),
            ampdu_tx: TxAmpduCollector::new(),
            ba_scratch: BaRxScratch::zeroed(),
        }
    }

    pub fn new(cfg: StaConfig) -> Self {
        let mut node = Self::empty();
        node.init(cfg, 0);
        node
    }

    pub fn init(&mut self, cfg: StaConfig, now_us: i64) {
        self.rates.clear();
        self.ba.clear();
        self.ampdu_tx.clear();
        self.core.init(cfg, now_us, &mut self.rates);
    }

    pub fn start(&mut self, now_us: i64, io: &mut IO) {
        self.core.start(now_us, io);
    }

    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        self.core
            .stop(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx);
    }

    pub fn start_scan(&mut self, active: bool, ch: Option<u8>, now_us: i64, io: &mut IO) -> bool {
        self.core.start_scan(active, ch, now_us, io)
    }

    pub fn stop_scan(&mut self, io: &mut IO) {
        self.core.stop_scan(io);
    }

    pub fn connect(&mut self, now_us: i64, io: &mut IO) -> bool {
        self.core
            .connect(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx)
    }

    pub fn disconnect(&mut self, reason: u16, now_us: i64, io: &mut IO) {
        self.core.disconnect(
            reason,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
        );
    }

    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        self.core.on_rx_frame(
            frame,
            rx_ctrl,
            hw_crypto_status,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
            &mut self.ba_scratch,
        );
    }

    pub fn on_tx_ethernet(&mut self, eth_frame: &[u8], now_us: i64, io: &mut IO) -> bool {
        self.core.on_tx_ethernet(
            eth_frame,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
        )
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64) {
        self.core.on_tx_status(status, now_us, &mut self.rates);
    }

    pub fn tick(&mut self, now_us: i64, io: &mut IO) {
        let _ = self.ampdu_tx.flush_expired(now_us, AMPDU_FLUSH_AGE_US, io);

        let mut out_cnt = 0usize;
        let mut expired = [(ZERO_MAC, 0u8); 8];
        let mut exp_cnt = 0usize;

        self.ba.ampdu_tick(
            now_us,
            |_peer, _tid, _seq, mpdu| {
                if out_cnt < self.ba_scratch.mpdus.len() && mpdu.len() <= MAX_AMPDU_FRAME_LEN {
                    self.ba_scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                    self.ba_scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                    out_cnt += 1;
                }
            },
            |ev| {
                if let AmpduTickEvent::RxSessionExpired { peer_mac, tid } = ev {
                    if exp_cnt < expired.len() {
                        expired[exp_cnt] = (peer_mac, tid);
                        exp_cnt += 1;
                    }
                }
            },
        );

        for idx in 0..out_cnt {
            let mlen = self.ba_scratch.mpdus[idx].1 as usize;
            if mlen > 1 {
                let st = match self.ba_scratch.mpdus[idx].0[0] & 0x03 {
                    1 => RxCryptoStatus::HwOk,
                    2 => RxCryptoStatus::HwKeyMiss,
                    _ => RxCryptoStatus::None,
                };
                self.core.deliver_data_mpdu(
                    &self.ba_scratch.mpdus[idx].0[1..mlen],
                    st,
                    now_us,
                    io,
                    &mut self.rates,
                    &mut self.ba,
                    &mut self.ampdu_tx,
                );
                self.core.stats.ba_rx_reordered = self.core.stats.ba_rx_reordered.saturating_add(1);
            }
        }
        for &(peer_mac, tid) in expired.iter().take(exp_cnt) {
            io.hw_ba_rx_teardown(&peer_mac, tid);
        }

        self.core
            .tick(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx);
    }

    pub fn scan_results(&self) -> &[ScanResult] {
        self.core.scan_results()
    }

    pub fn is_scanning(&self) -> bool {
        self.core.is_scanning()
    }

    pub fn ap_info(&self) -> Option<&ScanResult> {
        self.core.ap_info()
    }

    pub fn rssi(&self) -> i8 {
        self.core.rssi()
    }

    pub fn state(&self) -> StaState {
        self.core.state
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{bip_cmac_128_sign, Key16, SaeContext};
    use crate::frame::{SaeCommitFrame, SaeConfirmFrame, CAP_ESS, STATUS_ANTI_CLOGGING_TOKEN_REQ};
    use crate::rate::PHY_RATE_MCS0_LGI;
    use crate::rsna::{ApRsna, ApRsnaOutput, GtkKey, IgtkKey, RsnaAkm};
    use crate::types::OperatingMode;

    #[derive(Clone)]
    struct SimTx {
        payload: std::vec::Vec<u8>,
        rate: u32,
        flags: u8,
        crypto_key_slot: u8,
    }

    struct SimIo {
        own_mac: MacAddr,
        tx_queue: std::vec::Vec<SimTx>,
        rx_eth: std::vec::Vec<std::vec::Vec<u8>>,
        events: std::vec::Vec<(i32, std::vec::Vec<u8>)>,
        hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
        channel: u8,
        bw: ChannelBandwidth,
        channels_visited: std::vec::Vec<u8>,
        iface_up: bool,
        seed: u64,
    }

    impl SimIo {
        fn new(own_mac: MacAddr, seed: u64) -> Self {
            Self {
                own_mac,
                tx_queue: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                events: std::vec::Vec::new(),
                hw_keys: [None; 16],
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                channels_visited: std::vec::Vec::new(),
                iface_up: false,
                seed,
            }
        }
    }

    impl MacBackendIo for SimIo {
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
            self.tx_queue.push(SimTx {
                payload: req.payload.to_vec(),
                rate: req.rate,
                flags: req.flags,
                crypto_key_slot: req.crypto_key_slot,
            });
            Ok(())
        }
        fn tx_ampdu_batch(
            &mut self,
            requests: &[TxFrameRequest<'_>],
            _tid: u8,
            flags: u8,
            crypto_key_slot: u8,
            rate: u32,
            _tx_ctx: usize,
        ) -> Result<(), ()> {
            for req in requests {
                self.tx_queue.push(SimTx {
                    payload: req.payload.to_vec(),
                    rate,
                    flags,
                    crypto_key_slot,
                });
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, _: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push(eth.to_vec());
            Ok(())
        }
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) {
            self.iface_up = true;
        }
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) {
            self.iface_up = false;
        }
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
            self.channels_visited.push(ch);
        }
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, key: &[u8; 16], _: bool) -> bool {
            self.hw_keys[slot as usize] = Some((*mac, *key));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: sys::rs_mac_interface_type_t) -> MacAddr { self.own_mac }
        fn post_wifi_event(&mut self, event_id: i32, data: &[u8]) {
            self.events.push((event_id, data.to_vec()));
        }
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -45,
            rate: PHY_RATE_MCS0_LGI as u8,
            mcs: 4,
            sig_mode: 1,
            cwb: false,
            sgi: true,
            channel: ch,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        }
    }

    fn build_wpa3_beacon(ap_mac: MacAddr, ssid: &[u8], ch: u8) -> std::vec::Vec<u8> {
        let mut supp = SuppRatesIe::default();
        supp.len = 4;
        supp.rates[..4].copy_from_slice(&SUPP_RATES_B);
        let bcn = BeaconFrame {
            timestamp: 1000,
            beacon_interval: 100,
            capability: CAP_ESS | CAP_PRIVACY,
            ssid: Some(SsidIe::from_bytes(ssid).unwrap()),
            supp_rates: Some(supp),
            channel: Some(ch),
            rsn: Some(RsnIe::wpa3_sae(None)),
            rsnx: Some(RsnxIe::with_h2e()),
            ht_cap: Some(HtCapIe::esp32_ht20()),
            ht_op: Some(HtOpIe::new(ch, SecondaryChanOffset::None, false)),
            ..Default::default()
        };
        let mut buf = [0u8; 320];
        let mut w = BufWriter::new(&mut buf);
        bcn.build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 1).unwrap();
        w.written().to_vec()
    }

    #[test]
    fn sta_scan_across_channels_and_wpa3_sae_pmf_flow_and_downgrade_rejection() {
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x10, 0x01];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x20, 0x01];
        let ssid = b"jupiter-wpa3";
        let pass = b"strong-wpa3-secret";

        let mut cfg = StaConfig::default();
        cfg.own_mac = sta_mac;
        cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        cfg.ssid_len = ssid.len();
        cfg.passphrase[..pass.len()].copy_from_slice(pass);
        cfg.passphrase_len = pass.len();
        cfg.auth_mode = AuthMode::Wpa3Sae;
        cfg.pmf_capable = true;
        cfg.pmf_required = true;

        let mut sta = StaNode::new(cfg);
        let mut io = SimIo::new(sta_mac, 12345);
        let mut t = 10_000i64;
        sta.start(t, &mut io);

        // 1. Active scan across all 13 channels; AP responds on channel 6.
        assert!(sta.start_scan(true, None, t, &mut io));
        let bcn_ch6 = build_wpa3_beacon(ap_mac, ssid, 6);
        for _ in 0..15 {
            t += SCAN_DWELL_US + 1_000;
            if io.channel == 6 {
                sta.on_rx_frame(&bcn_ch6, &rx_meta(6), RxCryptoStatus::None, t, &mut io);
            }
            sta.tick(t, &mut io);
        }
        assert!(!sta.is_scanning());
        assert_eq!(sta.scan_results().len(), 1);
        assert_eq!(sta.scan_results()[0].channel, 6);
        assert_eq!(sta.scan_results()[0].authmode, AuthMode::Wpa3Sae);
        assert!(io.channels_visited.contains(&1) && io.channels_visited.contains(&13));
        assert!(io.events.iter().any(|(id, _)| *id == WIFI_EVENT_SCAN_DONE));

        // 2. Connect -> triggers SAE H2E Commit; test anti-clogging token retry & Confirm.
        io.tx_queue.clear();
        assert!(sta.connect(t, &mut io));
        assert_eq!(sta.state(), StaState::Authenticating);
        assert_eq!(io.channel, 6);

        let sta_cmt1 = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
            AuthFrame::SaeCommit(c) => c,
            _ => panic!("expected SAE Commit"),
        };
        assert!(sta_cmt1.is_h2e);

        // Mock authenticator sends anti-clogging token request first.
        let mut tok_frame = [0u8; 128];
        let tok_len = {
            let mut w = BufWriter::new(&mut tok_frame);
            let mut c = SaeCommitFrame {
                status_code: STATUS_ANTI_CLOGGING_TOKEN_REQ,
                group: 19,
                is_h2e: true,
                token_len: 8,
                ..Default::default()
            };
            c.token[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            AuthFrame::SaeCommit(c)
                .build(&mut w, sta_mac, ap_mac, ap_mac, 10)
                .unwrap();
            w.len()
        };
        sta.on_rx_frame(&tok_frame[..tok_len], &rx_meta(6), RxCryptoStatus::None, t, &mut io);
        let sta_cmt2 = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
            AuthFrame::SaeCommit(c) => c,
            _ => panic!("expected SAE Commit with token"),
        };
        assert_eq!(sta_cmt2.token_len, 8);

        // Mock authenticator completes SAE Group 19 H2E Commit + Confirm.
        let mut ap_sae = SaeContext::new();
        let mut ap_rng_seed = 98765u64;
        let mut ap_rng = |out: &mut [u8]| -> Result<(), CryptoError> {
            for b in out.iter_mut() {
                ap_rng_seed = ap_rng_seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (ap_rng_seed >> 33) as u8;
            }
            Ok(())
        };
        let ap_cmt = ap_sae
            .prepare_commit(&ap_mac, &sta_mac, pass, ssid, true, &mut ap_rng)
            .unwrap();
        let (st, res) = ap_sae.process_commit(&crate::crypto::SaeCommitData {
            status_code: sta_cmt2.status_code,
            group: sta_cmt2.group,
            is_h2e: sta_cmt2.is_h2e,
            token_len: sta_cmt2.token_len,
            token: sta_cmt2.token,
            has_scalar_elem: sta_cmt2.has_scalar_elem,
            scalar: sta_cmt2.scalar,
            element: sta_cmt2.element,
        });
        assert_eq!(st, STATUS_SUCCESS);
        res.unwrap();

        let mut ap_cmt_wire = [0u8; 256];
        let ap_cmt_len = {
            let mut w = BufWriter::new(&mut ap_cmt_wire);
            AuthFrame::SaeCommit(SaeCommitFrame {
                status_code: ap_cmt.status_code,
                group: ap_cmt.group,
                is_h2e: ap_cmt.is_h2e,
                has_scalar_elem: true,
                scalar: ap_cmt.scalar,
                element: ap_cmt.element,
                ..Default::default()
            })
            .build(&mut w, sta_mac, ap_mac, ap_mac, 11)
            .unwrap();
            w.len()
        };
        sta.on_rx_frame(&ap_cmt_wire[..ap_cmt_len], &rx_meta(6), RxCryptoStatus::None, t, &mut io);

        let sta_cfm = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
            AuthFrame::SaeConfirm(c) => c,
            _ => panic!("expected SAE Confirm"),
        };
        ap_sae
            .verify_confirm(&crate::crypto::SaeConfirmData {
                status_code: sta_cfm.status_code,
                send_confirm: sta_cfm.send_confirm,
                confirm: sta_cfm.confirm,
            })
            .unwrap();
        let ap_cfm = ap_sae.build_confirm(false).unwrap();
        let mut ap_cfm_wire = [0u8; 128];
        let ap_cfm_len = {
            let mut w = BufWriter::new(&mut ap_cfm_wire);
            AuthFrame::SaeConfirm(SaeConfirmFrame {
                status_code: ap_cfm.status_code,
                send_confirm: ap_cfm.send_confirm,
                confirm: ap_cfm.confirm,
            })
            .build(&mut w, sta_mac, ap_mac, ap_mac, 12)
            .unwrap();
            w.len()
        };
        sta.on_rx_frame(&ap_cfm_wire[..ap_cfm_len], &rx_meta(6), RxCryptoStatus::None, t, &mut io);
        assert_eq!(sta.state(), StaState::Associating);

        // Verify AssocReq contains WPA3 RSN IE (MFPC=1, MFPR=1) + PMKID + RSNX H2E + HT Cap.
        let assoc_tx = io.tx_queue.pop().unwrap();
        let assoc_req = AssocReqFrame::parse_body(&assoc_tx.payload[24..], false).unwrap();
        let rsn = assoc_req.rsn.unwrap();
        assert!(rsn.contains_akm(AKM_SAE));
        assert!(rsn.mfpc() && rsn.mfpr());
        assert_eq!(rsn.pmkid_count, 1);
        assert!(assoc_req.rsnx.unwrap().sae_h2e());
        assert!(assoc_req.ht_cap.is_some());

        // Mock AP sends AssocResp -> STA enters FourWayHandshake.
        let mut resp_wire = [0u8; 128];
        let resp_len = {
            let mut w = BufWriter::new(&mut resp_wire);
            AssocRespFrame {
                aid: 1,
                ht_cap: Some(HtCapIe::esp32_ht20()),
                ht_op: Some(HtOpIe::new(6, SecondaryChanOffset::None, false)),
                ..Default::default()
            }
            .build(&mut w, sta_mac, ap_mac, ap_mac, 13)
            .unwrap();
            w.len()
        };
        sta.on_rx_frame(&resp_wire[..resp_len], &rx_meta(6), RxCryptoStatus::None, t, &mut io);
        assert_eq!(sta.state(), StaState::FourWayHandshake);

        // 3. WPA3-SAE 4-way handshake (HMAC-SHA256-128 + GTK + IGTK).
        let mut ap_rsn_buf = [0u8; 128];
        let ap_rsn_len = {
            let mut w = BufWriter::new(&mut ap_rsn_buf);
            RsnIe::wpa3_sae(None).write(&mut w).unwrap();
            w.len()
        };
        let gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::new([0x44; 16]),
        };
        let igtk = IgtkKey {
            key_id: 4,
            ipn: [1, 0, 0, 0, 0, 0],
            key: Key16::new([0x55; 16]),
        };
        let mut ap_rsna = ApRsna::new(
            RsnaAkm::Wpa3Sae,
            ap_mac,
            sta_mac,
            ap_sae.pmk.clone(),
            &ap_rsn_buf[..ap_rsn_len],
            gtk,
            Some(igtk.clone()),
        )
        .unwrap();

        let wrap_eapol_from_ap = |eapol: &[u8], seq: u16| -> std::vec::Vec<u8> {
            let mut out = [0u8; 512];
            let mut w = BufWriter::new(&mut out);
            MacHeader::data_3addr(None, false, true, sta_mac, ap_mac, ap_mac, seq)
                .write(&mut w)
                .unwrap();
            LlcSnap {
                ethertype: ETHERTYPE_PAE,
            }
            .write(&mut w)
            .unwrap();
            w.write_bytes(eapol).unwrap();
            w.written().to_vec()
        };

        let m1 = ap_rsna.start_4way(&mut ap_rng).unwrap();
        sta.on_rx_frame(&wrap_eapol_from_ap(m1.as_slice(), 14), &rx_meta(6), RxCryptoStatus::None, t, &mut io);
        let m2_pkt = io.tx_queue.pop().unwrap();
        let (_, hlen) = MacHeader::parse(&m2_pkt.payload).unwrap();
        let m3 = match ap_rsna.on_rx_eapol(&m2_pkt.payload[hlen + 8..]).unwrap() {
            ApRsnaOutput::SendM3 { frame } => frame,
            _ => panic!("expected M3"),
        };
        sta.on_rx_frame(&wrap_eapol_from_ap(m3.as_slice(), 15), &rx_meta(6), RxCryptoStatus::None, t, &mut io);
        let m4_pkt = io.tx_queue.remove(0);
        let (_, hlen4) = MacHeader::parse(&m4_pkt.payload).unwrap();
        let ap_ptk = match ap_rsna.on_rx_eapol(&m4_pkt.payload[hlen4 + 8..]).unwrap() {
            ApRsnaOutput::Established { ptk } => ptk,
            _ => panic!("expected Established"),
        };

        assert_eq!(sta.state(), StaState::Connected);
        assert!(io.iface_up);
        assert!(io.hw_keys[0].is_some());

        // 4. Encrypted Data TX from STA -> AP decrypted with ap_ptk.tk.
        let eth = [
            0x02, 0x00, 0x00, 0x00, 0x20, 0x01, 0x02, 0x00, 0x00, 0x00, 0x10, 0x01, 0x08, 0x00,
            0xde, 0xad, 0xbe, 0xef,
        ];
        io.tx_queue.clear();
        assert!(sta.on_tx_ethernet(&eth, t + 100, &mut io));
        let tx_data = io.tx_queue.pop().unwrap();
        assert_ne!(tx_data.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8), 0);
        assert_eq!(tx_data.crypto_key_slot, 0);
        assert_eq!(ap_ptk.tk, sta.core.ptk.as_ref().unwrap().tk);

        // 5. PMF security check: unprotected unicast Deauth & forged broadcast Deauth MUST be rejected!
        let mut unprot_deauth = [0u8; 32];
        let ulen = {
            let mut w = BufWriter::new(&mut unprot_deauth);
            DeauthFrame::build(&mut w, false, sta_mac, ap_mac, ap_mac, 20, 3).unwrap();
            w.len()
        };
        sta.on_rx_frame(&unprot_deauth[..ulen], &rx_meta(6), RxCryptoStatus::None, t + 200, &mut io);
        assert_eq!(sta.state(), StaState::Connected);
        assert_eq!(sta.core.stats.pmf_errors, 1);

        // Valid BIP-CMAC-128 broadcast Deauth disconnects cleanly!
        let mut bcast_deauth = [0u8; 64];
        let base_len = {
            let mut w = BufWriter::new(&mut bcast_deauth);
            DeauthFrame::build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 21, 3).unwrap();
            w.len()
        };
        bip_cmac_128_sign(&igtk.key, igtk.key_id, 5, &mut bcast_deauth[..base_len + 18], base_len).unwrap();
        sta.on_rx_frame(
            &bcast_deauth[..base_len + 18],
            &rx_meta(6),
            RxCryptoStatus::None,
            t + 300,
            &mut io,
        );
        assert_eq!(sta.state(), StaState::Idle);
        assert!(!io.iface_up);
        assert!(sta.core.ptk.is_none());
    }

    #[test]
    fn sta_wpa3_rejects_wpa2_downgrade_ap() {
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x10, 0x02];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x20, 0x02];
        let ssid = b"downgrade-ap";

        let mut cfg = StaConfig::default();
        cfg.own_mac = sta_mac;
        cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        cfg.ssid_len = ssid.len();
        cfg.passphrase[..8].copy_from_slice(b"password");
        cfg.passphrase_len = 8;
        cfg.auth_mode = AuthMode::Wpa3Sae;

        let mut sta = StaNode::new(cfg);
        let mut io = SimIo::new(sta_mac, 999);
        sta.start(1_000, &mut io);

        // AP advertises WPA2-PSK without PMF or SAE.
        let bcn = BeaconFrame {
            timestamp: 100,
            beacon_interval: 100,
            capability: CAP_ESS | CAP_PRIVACY,
            ssid: Some(SsidIe::from_bytes(ssid).unwrap()),
            channel: Some(1),
            rsn: Some(RsnIe::wpa2_psk(false, false)),
            ..Default::default()
        };
        let mut buf = [0u8; 256];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            bcn.build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 1).unwrap();
            w.len()
        };
        sta.on_rx_frame(&buf[..len], &rx_meta(1), RxCryptoStatus::None, 2_000, &mut io);
        assert!(!sta.connect(3_000, &mut io));
        assert_eq!(sta.core.stats.downgrade_rejects, 1);
        assert_eq!(sta.state(), StaState::Idle);
    }

    #[test]
    fn sta_active_scan_defers_probe_req_until_after_channel_settle() {
        let sta_mac = [0x02, 0x00, 0x00, 0x00, 0x10, 0x09];
        let ap_mac = [0x02, 0x00, 0x00, 0x00, 0x20, 0x09];
        let ssid = b"openmac-ch6";

        let mut cfg = StaConfig::default();
        cfg.own_mac = sta_mac;
        cfg.auth_mode = AuthMode::Open;

        let mut sta = StaNode::new(cfg);
        let mut io = SimIo::new(sta_mac, 777);
        let t0 = 1_000_000i64;
        sta.start(t0, &mut io);
        io.tx_queue.clear();

        // Single-channel active scan on channel 6 queues channel switch first and emits
        // zero Probe Requests synchronously before the radio settles.
        assert!(sta.start_scan(true, Some(6), t0, &mut io));
        assert_eq!(io.channel, 6);
        assert_eq!(io.tx_queue.len(), 0);
        assert_eq!(sta.core.stats.probe_req_tx, 0);

        // Before SCAN_PROBE_DELAY_US (25 ms), still no Probe Request transmitted.
        sta.tick(t0 + 20_000, &mut io);
        assert_eq!(io.tx_queue.len(), 0);
        assert!(sta.is_scanning());

        // At 25 ms, Probe Request #1 is emitted on channel 6.
        sta.tick(t0 + 25_000, &mut io);
        assert_eq!(io.tx_queue.len(), 1);
        assert_eq!(sta.core.stats.probe_req_tx, 1);

        // At 85 ms, Probe Request #2 is emitted while single-channel dwell remains active past 135 ms.
        sta.tick(t0 + 85_000, &mut io);
        assert_eq!(io.tx_queue.len(), 2);
        assert_eq!(sta.core.stats.probe_req_tx, 2);

        // Simulate receiving an AP beacon at 110 ms (102.4 ms beacon interval after switch).
        let mut bcn = BeaconFrame::default();
        bcn.beacon_interval = 100;
        bcn.capability = CAP_ESS;
        bcn.ssid = Some(SsidIe::from_bytes(ssid).unwrap());
        bcn.channel = Some(6);
        let mut buf = [0u8; 256];
        let blen = {
            let mut w = BufWriter::new(&mut buf);
            bcn.build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 1)
                .unwrap();
            w.len()
        };
        sta.on_rx_frame(&buf[..blen], &rx_meta(6), RxCryptoStatus::None, t0 + 110_000, &mut io);

        sta.tick(t0 + 135_000, &mut io);
        assert!(sta.is_scanning());

        // At 150 ms (SCAN_SINGLE_DWELL_US), single-channel scan completes and records channel 6 AP.
        sta.tick(t0 + 150_000, &mut io);
        assert!(!sta.is_scanning());
        assert_eq!(sta.scan_results().len(), 1);
        assert_eq!(sta.scan_results()[0].channel, 6);
        assert!(io.events.iter().any(|(id, _)| *id == WIFI_EVENT_SCAN_DONE));
    }
}
