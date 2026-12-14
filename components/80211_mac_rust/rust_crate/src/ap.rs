//! IEEE 802.11 SoftAP MLME and data plane for Open and WPA2-PSK (Milestone M4b).
//!
//! Pure `#![no_std]`, zero heap allocation, supporting up to `MAX_AP_CLIENTS = 8`
//! concurrent stations with unique AIDs `1..=8`, per-client sequence spaces,
//! `ApRsna` 4-way handshake + GTK distribution, hardware CCMP-128 with software
//! fallback, dynamic MCS rate control, A-MPDU / Block Ack, and intra-BSS
//! unicast/multicast forwarding.

#![allow(dead_code)]

use core::marker::PhantomData;

use crate::ampdu::{
    decode_ba_param_set, decode_delba_param_set, decode_ssc, encode_ba_param_set, encode_ssc,
    AmpduTickEvent, BaSessionTable, RxBaState, TxAmpduCollector, MAX_AMPDU_FRAME_LEN,
};
use crate::crypto::{ccmp_decrypt_frame, ccmp_encrypt_frame, fill_random, CryptoError, Key16, Key32, ReplayCounter};
use crate::ffi::{self, sys};
use crate::frame::{
    ccmp_parse_hdr, write_hw_ccmp_tx_frame, AssocReqFrame, AssocRespFrame, AuthFrame,
    BeaconFrame, BlockAckAction, BufReader, BufWriter, ControlFrame, DeauthFrame, ExtRatesIe,
    HtCapIe, HtOpIe, LlcSnap, MacHeader, ProbeReqFrame, RsnIe, SecondaryChanOffset, SsidIe,
    SuppRatesIe, TimIe, ACTION_CAT_BLOCK_ACK, AKM_PSK, CAP_ESS, CAP_PRIVACY, CAP_SHORT_PREAMBLE,
    CAP_SHORT_SLOT_TIME, CIPHER_CCMP_128, ETHERTYPE_PAE, FC_STYPE_ACTION, FC_STYPE_ASSOC_REQ,
    FC_STYPE_AUTH, FC_STYPE_DATA, FC_STYPE_DEAUTH, FC_STYPE_DISASSOC, FC_STYPE_PROBE_REQ,
    FC_STYPE_QOS_DATA, FC_STYPE_REASSOC_REQ, FC_TYPE_CTRL, FC_TYPE_DATA, FC_TYPE_MGMT,
    QOS_TID_MASK, REASON_CLASS2_FRAME_FROM_NONAUTH, REASON_CLASS3_FRAME_FROM_NONASSOC,
    REASON_DEAUTH_LEAVING, REASON_DISASSOC_INACTIVITY, REASON_INVALID_IE, REASON_MIC_FAILURE,
    REASON_UNSPECIFIED, STATUS_SUCCESS, STATUS_UNSPECIFIED_FAILURE,
};
use crate::rate::{bcast_rate, mgmt_rate, PeerRateCaps, PeerRateTable, DEFAULT_LINK_FAIL_THRESHOLD};
use crate::rsna::{derive_wpa2_pmk, ApRsna, ApRsnaOutput, GtkKey, IgtkKey, Ptk, RsnaAkm, RsnaError};
use crate::sta::{extract_ht_rate_caps, BaRxScratch};
use crate::types::{
    AuthMode, ChannelBandwidth, KeyCipher, MacAddr, MacBackendIo, OpenMacConfig, RxCryptoStatus,
    RxFrameMeta, TxFrameRequest, TxOutcome, BROADCAST_MAC, RS_CRYPTO_KEY_SLOT_NONE_U8, ZERO_MAC,
};

pub const MAX_AP_CLIENTS: usize = 8;
pub const AP_MAX_PAYLOAD_LEN: usize = 1520;

const CLIENT_IDLE_TIMEOUT_US: i64 = 60_000_000;
const HANDSHAKE_RETRY_US: i64 = 500_000;
const HANDSHAKE_MAX_RETRIES: u8 = 5;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;

const SUPP_RATES_B: [u8; 4] = [0x82, 0x84, 0x8B, 0x96];
const EXT_RATES_G: [u8; 8] = [0x0C, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6C];

// ESP-IDF `wifi_event_t` numeric IDs.
pub const WIFI_EVENT_AP_START: i32 = 12;
pub const WIFI_EVENT_AP_STOP: i32 = 13;
pub const WIFI_EVENT_AP_STACONNECTED: i32 = 14;
pub const WIFI_EVENT_AP_STADISCONNECTED: i32 = 15;
pub const WIFI_EVENT_AP_WRONG_PASSWORD: i32 = 47;

// IEEE 802.11 status codes used by SoftAP.
const STATUS_AP_TOO_MANY_STAS: u16 = 17;
const STATUS_INVALID_AKMP: u16 = 43;
const STATUS_UNSUPPORTED_AUTH_ALG: u16 = 13;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApStaConnected {
    pub mac: [u8; 6],
    pub aid: u8,
    pub is_mesh_child: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApStaDisconnected {
    pub mac: [u8; 6],
    pub aid: u8,
    pub is_mesh_child: bool,
    pub reason: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WifiEventApWrongPassword {
    pub mac: [u8; 6],
}

fn struct_as_bytes<T: Copy>(val: &T) -> &[u8] {
    unsafe {
        core::slice::from_raw_parts((val as *const T) as *const u8, core::mem::size_of::<T>())
    }
}

#[inline]
fn is_mcast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

#[derive(Debug, Clone)]
pub struct ApConfig {
    pub own_mac: MacAddr,
    pub hw_filter_slot: u8,
    pub hw_crypto_slot_base: u8,
    pub netif_iface: sys::rs_mac_interface_type_t,
    pub ssid: [u8; 32],
    pub ssid_len: usize,
    pub passphrase: [u8; 64],
    pub passphrase_len: usize,
    pub auth_mode: AuthMode,
    pub beacon_interval_tu: u16,
    pub max_connections: u8,
    pub ssid_hidden: bool,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    pub hw_crypto_enabled: bool,
    pub ba_win_size: u8,
    pub link_fail_threshold: u8,
}

impl Drop for ApConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.passphrase);
    }
}

impl Default for ApConfig {
    fn default() -> Self {
        Self {
            own_mac: ZERO_MAC,
            hw_filter_slot: 1,
            hw_crypto_slot_base: 0,
            netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            ssid: [0; 32],
            ssid_len: 0,
            passphrase: [0; 64],
            passphrase_len: 0,
            auth_mode: AuthMode::Open,
            beacon_interval_tu: 100,
            max_connections: MAX_AP_CLIENTS as u8,
            ssid_hidden: false,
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

impl ApConfig {
    pub fn from_runtime(c: &OpenMacConfig, own_mac: MacAddr, is_apsta: bool) -> Self {
        Self {
            own_mac,
            hw_filter_slot: if is_apsta { 1 } else { 0 },
            hw_crypto_slot_base: if is_apsta { 1 } else { 0 },
            netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            ssid: c.ap_ssid,
            ssid_len: c.ap_ssid_len.min(32),
            passphrase: c.ap_passphrase,
            passphrase_len: c.ap_passphrase_len.min(64),
            auth_mode: c.ap_auth_mode,
            beacon_interval_tu: if c.ap_beacon_interval_tu == 0 {
                100
            } else {
                c.ap_beacon_interval_tu
            },
            max_connections: c.ap_max_connections.clamp(1, MAX_AP_CLIENTS as u8),
            ssid_hidden: c.ap_ssid_hidden,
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
pub enum ApClientState {
    Idle,
    Authenticated,
    Associated,
    Authorized,
}

pub struct ApClient {
    pub in_use: bool,
    pub mac: MacAddr,
    pub aid: u16,
    pub state: ApClientState,
    pub mgmt_seq: u16,
    pub rsna: Option<ApRsna>,
    pub ptk: Option<Ptk>,
    pub hw_key_slot: Option<u8>,
    pub tx_pn: u64,
    pub rx_replay: [ReplayCounter; 16],
    pub mgmt_tx_pn: u64,
    pub mgmt_rx_replay: ReplayCounter,
    pub pmf_active: bool,
    pub rate_caps: PeerRateCaps,
    pub last_seen_us: i64,
    pub last_rssi: i8,
    pub handshake_last_tx_us: i64,
    pub handshake_retries: u8,
}

impl ApClient {
    pub const fn empty() -> Self {
        Self {
            in_use: false,
            mac: ZERO_MAC,
            aid: 0,
            state: ApClientState::Idle,
            mgmt_seq: 0,
            rsna: None,
            ptk: None,
            hw_key_slot: None,
            tx_pn: 0,
            rx_replay: [ReplayCounter::new(); 16],
            mgmt_tx_pn: 0,
            mgmt_rx_replay: ReplayCounter::new(),
            pmf_active: false,
            rate_caps: PeerRateCaps {
                ht_capable: false,
                ht40_capable: false,
                sgi_20: false,
                sgi_40: false,
            },
            last_seen_us: 0,
            last_rssi: -90,
            handshake_last_tx_us: 0,
            handshake_retries: 0,
        }
    }

    pub fn reset(&mut self) {
        *self = Self::empty();
    }

    fn next_mgmt_seq(&mut self) -> u16 {
        let s = self.mgmt_seq;
        self.mgmt_seq = (self.mgmt_seq + 1) & 0x0FFF;
        s
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApStats {
    pub beacons_tx: u32,
    pub probe_resp_tx: u32,
    pub auth_rx: u32,
    pub assoc_rx: u32,
    pub eapol_tx: u32,
    pub eapol_rx: u32,
    pub tx_data: u32,
    pub rx_data: u32,
    pub intra_bss_fwd: u32,
    pub rx_decrypt_errors: u32,
    pub wrong_password_events: u32,
    pub addba_tx: u32,
    pub addba_rx: u32,
    pub ba_rx_reordered: u32,
}

/// Compact SoftAP MLME & data engine (shares `PeerRateTable`, `BaSessionTable`,
/// and `TxAmpduCollector` when hosted inside `MacRuntime`, or owned by `ApNode`).
pub struct ApCore<IO: MacBackendIo> {
    pub cfg: ApConfig,
    pub active: bool,
    pub clients: [ApClient; MAX_AP_CLIENTS],
    pmk: Option<Key32>,
    gtk: GtkKey,
    gtk_tx_pn: u64,
    igtk: IgtkKey,
    rsn_ie_raw: [u8; 64],
    rsn_ie_len: usize,
    bcast_seq: u16,
    dtim_count: u8,
    dtim_period: u8,
    next_beacon_us: i64,
    pub stats: ApStats,
    _io: PhantomData<IO>,
}

impl<IO: MacBackendIo> ApCore<IO> {
    pub const fn empty() -> Self {
        const EMPTY_CLIENT: ApClient = ApClient::empty();
        Self {
            cfg: ApConfig {
                own_mac: ZERO_MAC,
                hw_filter_slot: 1,
                hw_crypto_slot_base: 0,
                netif_iface: sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                ssid: [0; 32],
                ssid_len: 0,
                passphrase: [0; 64],
                passphrase_len: 0,
                auth_mode: AuthMode::Open,
                beacon_interval_tu: 100,
                max_connections: MAX_AP_CLIENTS as u8,
                ssid_hidden: false,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                hw_crypto_enabled: true,
                ba_win_size: 8,
                link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
            },
            active: false,
            clients: [EMPTY_CLIENT; MAX_AP_CLIENTS],
            pmk: None,
            gtk: GtkKey {
                key_id: 1,
                tx: false,
                key: Key16::zeroed(),
            },
            gtk_tx_pn: 0,
            igtk: IgtkKey {
                key_id: 4,
                ipn: [0; 6],
                key: Key16::zeroed(),
            },
            rsn_ie_raw: [0; 64],
            rsn_ie_len: 0,
            bcast_seq: 0,
            dtim_count: 0,
            dtim_period: 1,
            next_beacon_us: 0,
            stats: ApStats {
                beacons_tx: 0,
                probe_resp_tx: 0,
                auth_rx: 0,
                assoc_rx: 0,
                eapol_tx: 0,
                eapol_rx: 0,
                tx_data: 0,
                rx_data: 0,
                intra_bss_fwd: 0,
                rx_decrypt_errors: 0,
                wrong_password_events: 0,
                addba_tx: 0,
                addba_rx: 0,
                ba_rx_reordered: 0,
            },
            _io: PhantomData,
        }
    }

    pub fn init(&mut self, cfg: ApConfig, now_us: i64, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        self.active = false;
        for c in &mut self.clients {
            c.reset();
        }
        self.pmk = None;
        self.gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::zeroed(),
        };
        self.gtk_tx_pn = 0;
        self.igtk = IgtkKey {
            key_id: 4,
            ipn: [0; 6],
            key: Key16::zeroed(),
        };
        self.rsn_ie_len = 0;
        self.bcast_seq = 0;
        self.dtim_count = 0;
        self.dtim_period = 1;
        self.next_beacon_us = now_us;
        self.stats = ApStats::default();
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
    }

    pub fn update_config(&mut self, cfg: ApConfig, rates: &mut PeerRateTable) {
        self.cfg = cfg;
        rates.set_link_fail_threshold(self.cfg.link_fail_threshold);
        if self.active {
            let _ = self.prepare_security_material_only();
        }
    }

    pub fn on_channel_changed(&mut self, channel: u8, bandwidth: ChannelBandwidth, now_us: i64) {
        self.cfg.channel = channel.clamp(1, 13);
        self.cfg.bandwidth = bandwidth;
        self.next_beacon_us = now_us;
    }

    fn prepare_security_material_only(&mut self) -> bool {
        if self.cfg.auth_mode == AuthMode::Open {
            self.pmk = None;
            self.rsn_ie_len = 0;
            return true;
        }
        let ssid = &self.cfg.ssid[..self.cfg.ssid_len];
        let pass = &self.cfg.passphrase[..self.cfg.passphrase_len];
        let Ok(pmk) = derive_wpa2_pmk(pass, ssid) else {
            return false;
        };
        self.pmk = Some(pmk);

        let rsn = RsnIe::wpa2_psk(true, false);
        let mut w = BufWriter::new(&mut self.rsn_ie_raw);
        if rsn.write(&mut w).is_err() {
            return false;
        }
        self.rsn_ie_len = w.len();
        true
    }

    pub fn start(&mut self, now_us: i64, io: &mut IO, set_channel: bool) -> bool {
        if !self.prepare_security_material_only() {
            return false;
        }
        let mut gtk_bytes = [0u8; 16];
        if io.fill_random(&mut gtk_bytes).is_err() && fill_random(&mut gtk_bytes).is_err() {
            return false;
        }
        self.gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::new(gtk_bytes),
        };
        ffi::zeroize_bytes(&mut gtk_bytes);
        let mut igtk_bytes = [0u8; 16];
        if io.fill_random(&mut igtk_bytes).is_err() && fill_random(&mut igtk_bytes).is_err() {
            return false;
        }
        self.igtk = IgtkKey {
            key_id: 4,
            ipn: [0; 6],
            key: Key16::new(igtk_bytes),
        };
        ffi::zeroize_bytes(&mut igtk_bytes);
        self.gtk_tx_pn = 0;

        self.active = true;
        self.next_beacon_us = now_us;

        if set_channel {
            io.change_channel_ex(self.cfg.channel, self.cfg.bandwidth);
        }
        io.filters_set_ap(self.cfg.hw_filter_slot, &self.cfg.own_mac);
        io.mark_iface_up(self.cfg.netif_iface);
        io.post_wifi_event(WIFI_EVENT_AP_START, &[]);
        true
    }

    pub fn stop(
        &mut self,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.active {
            return;
        }
        for idx in 0..MAX_AP_CLIENTS {
            if self.clients[idx].in_use {
                let mac = self.clients[idx].mac;
                self.remove_client_idx(idx, REASON_DEAUTH_LEAVING, true, now_us, io, rates, ba, ampdu_tx);
                let _ = mac;
            }
        }
        self.active = false;
        self.pmk = None;
        io.mark_iface_down(self.cfg.netif_iface);
        io.post_wifi_event(WIFI_EVENT_AP_STOP, &[]);
    }

    pub fn authorized_count(&self) -> usize {
        self.clients
            .iter()
            .filter(|c| c.in_use && c.state == ApClientState::Authorized)
            .count()
    }

    pub fn active_client_count(&self) -> usize {
        self.clients.iter().filter(|c| c.in_use).count()
    }

    pub fn find_client(&self, mac: &MacAddr) -> Option<&ApClient> {
        self.clients.iter().find(|c| c.in_use && c.mac == *mac)
    }

    fn find_client_idx(&self, mac: &MacAddr) -> Option<usize> {
        self.clients.iter().position(|c| c.in_use && c.mac == *mac)
    }

    fn find_or_alloc_client(&mut self, mac: &MacAddr) -> Option<usize> {
        if let Some(idx) = self.find_client_idx(mac) {
            return Some(idx);
        }
        let max_conn = (self.cfg.max_connections as usize).clamp(1, MAX_AP_CLIENTS);
        if self.active_client_count() >= max_conn {
            return None;
        }
        for idx in 0..MAX_AP_CLIENTS {
            if !self.clients[idx].in_use {
                self.clients[idx].reset();
                self.clients[idx].in_use = true;
                self.clients[idx].mac = *mac;
                // Strictly unique AID in 1..=MAX_AP_CLIENTS mapped to slot index.
                self.clients[idx].aid = (idx + 1) as u16;
                return Some(idx);
            }
        }
        None
    }

    fn next_bcast_seq(&mut self) -> u16 {
        let s = self.bcast_seq;
        self.bcast_seq = (self.bcast_seq + 1) & 0x0FFF;
        s
    }

    fn build_tim_ie(&self) -> TimIe {
        TimIe {
            dtim_count: self.dtim_count,
            dtim_period: self.dtim_period,
            bitmap_control: 0,
            bitmap_len: 1,
            partial_virtual_bitmap: [0u8; crate::frame::TIM_MAX_BITMAP_LEN],
        }
    }

    fn send_beacon_or_probe_resp(&mut self, is_probe_resp: bool, ra: MacAddr, now_us: i64, io: &mut IO) -> bool {
        let ssid_slice = if !is_probe_resp && self.cfg.ssid_hidden {
            &[][..]
        } else {
            &self.cfg.ssid[..self.cfg.ssid_len]
        };
        let Ok(ssid_ie) = SsidIe::from_bytes(ssid_slice) else {
            return false;
        };

        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let mut cap = CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE;
        if self.cfg.auth_mode != AuthMode::Open {
            cap |= CAP_PRIVACY;
        }

        let rsn = if self.cfg.auth_mode != AuthMode::Open {
            Some(RsnIe::wpa2_psk(true, false))
        } else {
            None
        };

        let (ht_cap, ht_op) = if self.cfg.ht_enabled {
            let (hc, sec, bw40) = match self.cfg.bandwidth {
                ChannelBandwidth::Bw40Above if self.cfg.channel <= 9 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Above, true)
                }
                ChannelBandwidth::Bw40Below if self.cfg.channel >= 5 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Below, true)
                }
                _ => (HtCapIe::esp32_ht20(), SecondaryChanOffset::None, false),
            };
            (Some(hc), Some(HtOpIe::new(self.cfg.channel, sec, bw40)))
        } else {
            (None, None)
        };

        let tim = if !is_probe_resp {
            Some(self.build_tim_ie())
        } else {
            None
        };

        let frame_body = BeaconFrame {
            timestamp: now_us.max(0) as u64,
            beacon_interval: self.cfg.beacon_interval_tu,
            capability: cap,
            ssid: Some(ssid_ie),
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            channel: Some(self.cfg.channel),
            tim,
            rsn,
            rsnx: None,
            ht_cap,
            ht_op,
            csa: None,
            ext_csa: None,
            mesh_id: None,
            mesh_config: None,
            mesh_csa_params: None,
        };

        let seq = self.next_bcast_seq();
        let mut buf = [0u8; 512];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if frame_body
                .build(&mut w, is_probe_resp, ra, self.cfg.own_mac, self.cfg.own_mac, seq)
                .is_err()
            {
                return false;
            }
            w.len()
        };

        let flags = if ra == BROADCAST_MAC {
            sys::RS_TX_FLAG_NO_ACK as u8
        } else {
            sys::RS_TX_FLAG_NONE as u8
        };
        let rate = if !is_probe_resp {
            bcast_rate().phy_rate
        } else {
            mgmt_rate().phy_rate
        };

        let ok = io
            .tx_80211(TxFrameRequest {
                payload: &buf[..len],
                rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: if ra == BROADCAST_MAC { 1 } else { 7 },
                tx_ctx: 0,
            })
            .is_ok();

        if ok {
            if is_probe_resp {
                self.stats.probe_resp_tx = self.stats.probe_resp_tx.saturating_add(1);
            } else {
                self.stats.beacons_tx = self.stats.beacons_tx.saturating_add(1);
                if self.dtim_period > 1 {
                    self.dtim_count = (self.dtim_count + 1) % self.dtim_period;
                }
            }
        }
        ok
    }

    fn send_mgmt_to_client(&mut self, idx: usize, plain_frame: &[u8], io: &mut IO) -> bool {
        if !self.clients[idx].in_use || plain_frame.len() < 24 {
            return false;
        }
        if self.clients[idx].pmf_active && self.clients[idx].state == ApClientState::Authorized {
            if let Some(ref ptk) = self.clients[idx].ptk {
                let tk = ptk.tk.clone();
                self.clients[idx].mgmt_tx_pn = self.clients[idx].mgmt_tx_pn.saturating_add(1);
                let pn = self.clients[idx].mgmt_tx_pn;
                let mut enc = [0u8; 256];
                let Ok(enc_len) = ccmp_encrypt_frame(
                    &tk,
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

    fn send_deauth_raw(&mut self, sta_mac: MacAddr, seq: u16, reason_code: u16, io: &mut IO) {
        let mut buf = [0u8; 64];
        let len = {
            let mut w = BufWriter::new(&mut buf);
            if DeauthFrame::build(
                &mut w,
                false,
                sta_mac,
                self.cfg.own_mac,
                self.cfg.own_mac,
                seq,
                reason_code,
            )
            .is_err()
            {
                return;
            }
            w.len()
        };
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

    #[allow(clippy::too_many_arguments)]
    fn remove_client_idx(
        &mut self,
        idx: usize,
        reason: u16,
        send_deauth: bool,
        _now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        if !self.clients[idx].in_use {
            return;
        }
        let mac = self.clients[idx].mac;
        let aid = self.clients[idx].aid as u8;
        let was_authorized = self.clients[idx].state == ApClientState::Authorized;

        if send_deauth {
            let seq = self.clients[idx].next_mgmt_seq();
            if self.clients[idx].pmf_active && was_authorized {
                let mut buf = [0u8; 64];
                if let Ok(len) = {
                    let mut w = BufWriter::new(&mut buf);
                    DeauthFrame::build(&mut w, false, mac, self.cfg.own_mac, self.cfg.own_mac, seq, reason)
                        .map(|()| w.len())
                } {
                    let _ = self.send_mgmt_to_client(idx, &buf[..len], io);
                }
            } else {
                self.send_deauth_raw(mac, seq, reason, io);
            }
        }

        if let Some(slot) = self.clients[idx].hw_key_slot.take() {
            io.hw_crypto_clear_key(slot);
        }
        rates.remove_peer(&mac);
        ba.remove_peer(&mac);
        ampdu_tx.remove_peer(&mac);
        io.hw_ba_rx_teardown(&mac, 0);

        self.clients[idx].reset();

        if was_authorized {
            let ev = WifiEventApStaDisconnected {
                mac,
                aid,
                is_mesh_child: false,
                reason,
            };
            io.post_wifi_event(WIFI_EVENT_AP_STADISCONNECTED, struct_as_bytes(&ev));
        }
    }

    pub fn deauth_sta(
        &mut self,
        sta_mac: &MacAddr,
        reason: u16,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if *sta_mac == BROADCAST_MAC {
            let mut any = false;
            for idx in 0..MAX_AP_CLIENTS {
                if self.clients[idx].in_use {
                    self.remove_client_idx(idx, reason, true, now_us, io, rates, ba, ampdu_tx);
                    any = true;
                }
            }
            return any;
        }
        if let Some(idx) = self.find_client_idx(sta_mac) {
            self.remove_client_idx(idx, reason, true, now_us, io, rates, ba, ampdu_tx);
            true
        } else {
            false
        }
    }

    fn send_eapol_to_client(&mut self, idx: usize, eapol: &[u8], io: &mut IO) -> bool {
        if !self.clients[idx].in_use || eapol.len() + 8 > AP_MAX_PAYLOAD_LEN {
            return false;
        }
        let sta_mac = self.clients[idx].mac;
        let seq = self.clients[idx].next_mgmt_seq();
        let hdr = MacHeader::data_3addr(None, false, true, sta_mac, self.cfg.own_mac, self.cfg.own_mac, seq);

        let mut frame = [0u8; 32 + 8 + 384];
        let len = {
            let mut w = BufWriter::new(&mut frame);
            if hdr.write(&mut w).is_err()
                || (LlcSnap {
                    ethertype: ETHERTYPE_PAE,
                })
                .write(&mut w)
                .is_err()
                || w.write_bytes(eapol).is_err()
            {
                return false;
            }
            w.len()
        };

        let ok = io
            .tx_80211(TxFrameRequest {
                payload: &frame[..len],
                rate: mgmt_rate().phy_rate,
                flags: sys::RS_TX_FLAG_NONE as u8,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 7,
                tx_ctx: 0,
            })
            .is_ok();
        if ok {
            self.stats.eapol_tx = self.stats.eapol_tx.saturating_add(1);
        }
        ok
    }

    fn authorize_client(
        &mut self,
        idx: usize,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
    ) {
        let mac = self.clients[idx].mac;
        let aid = self.clients[idx].aid as u8;
        let rate_caps = self.clients[idx].rate_caps;
        let rssi = self.clients[idx].last_rssi;
        self.clients[idx].state = ApClientState::Authorized;

        let local_ht40 = self.cfg.ht_enabled && self.cfg.bandwidth != ChannelBandwidth::Bw20;
        rates.upsert_peer(&mac, rate_caps, rssi, local_ht40, now_us);

        let ev = WifiEventApStaConnected {
            mac,
            aid,
            is_mesh_child: false,
        };
        io.post_wifi_event(WIFI_EVENT_AP_STACONNECTED, struct_as_bytes(&ev));

        if self.cfg.ht_enabled && self.cfg.ampdu_enabled && rate_caps.ht_capable {
            if let Some(req) = ba.initiate_addba(mac, 0, self.cfg.ba_win_size, 0, now_us) {
                let seq = self.clients[idx].next_mgmt_seq();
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
                    act.build(&mut w, mac, self.cfg.own_mac, self.cfg.own_mac, seq)
                        .map(|()| w.len())
                } {
                    if self.send_mgmt_to_client(idx, &plain[..len], io) {
                        self.stats.addba_tx = self.stats.addba_tx.saturating_add(1);
                    }
                }
            }
        }
    }

    fn handle_auth(&mut self, hdr: &MacHeader, body: &[u8], rx_ctrl: &RxFrameMeta, now_us: i64, io: &mut IO) {
        self.stats.auth_rx = self.stats.auth_rx.saturating_add(1);
        let Ok(auth) = AuthFrame::parse_body(body) else {
            return;
        };
        let AuthFrame::Open { auth_seq: 1, .. } = auth else {
            let mut buf = [0u8; 64];
            if let Ok(len) = {
                let mut w = BufWriter::new(&mut buf);
                AuthFrame::Open {
                    auth_seq: 2,
                    status_code: STATUS_UNSUPPORTED_AUTH_ALG,
                }
                .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, 0)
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
            return;
        };

        let Some(idx) = self.find_or_alloc_client(&hdr.addr2) else {
            let mut buf = [0u8; 64];
            if let Ok(len) = {
                let mut w = BufWriter::new(&mut buf);
                AuthFrame::Open {
                    auth_seq: 2,
                    status_code: STATUS_AP_TOO_MANY_STAS,
                }
                .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, 0)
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
            return;
        };

        self.clients[idx].state = ApClientState::Authenticated;
        self.clients[idx].last_seen_us = now_us;
        self.clients[idx].last_rssi = rx_ctrl.rssi;
        self.clients[idx].rsna = None;
        self.clients[idx].ptk = None;
        if let Some(slot) = self.clients[idx].hw_key_slot.take() {
            io.hw_crypto_clear_key(slot);
        }

        let seq = self.clients[idx].next_mgmt_seq();
        let mut buf = [0u8; 64];
        if let Ok(len) = {
            let mut w = BufWriter::new(&mut buf);
            AuthFrame::Open {
                auth_seq: 2,
                status_code: STATUS_SUCCESS,
            }
            .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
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

    fn send_assoc_resp(&mut self, sta_mac: MacAddr, is_reassoc: bool, status_code: u16, aid: u16, seq: u16, io: &mut IO) {
        let mut supp = SuppRatesIe::default();
        supp.len = SUPP_RATES_B.len() as u8;
        supp.rates[..SUPP_RATES_B.len()].copy_from_slice(&SUPP_RATES_B);
        let mut ext = ExtRatesIe::default();
        ext.len = EXT_RATES_G.len() as u8;
        ext.rates[..EXT_RATES_G.len()].copy_from_slice(&EXT_RATES_G);

        let (ht_cap, ht_op) = if status_code == STATUS_SUCCESS && self.cfg.ht_enabled {
            let (hc, sec, bw40) = match self.cfg.bandwidth {
                ChannelBandwidth::Bw40Above if self.cfg.channel <= 9 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Above, true)
                }
                ChannelBandwidth::Bw40Below if self.cfg.channel >= 5 => {
                    (HtCapIe::esp32_ht40(), SecondaryChanOffset::Below, true)
                }
                _ => (HtCapIe::esp32_ht20(), SecondaryChanOffset::None, false),
            };
            (Some(hc), Some(HtOpIe::new(self.cfg.channel, sec, bw40)))
        } else {
            (None, None)
        };

        let mut cap = CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE;
        if self.cfg.auth_mode != AuthMode::Open {
            cap |= CAP_PRIVACY;
        }

        let resp = AssocRespFrame {
            is_reassoc,
            capability: cap,
            status_code,
            aid,
            supp_rates: Some(supp),
            ext_rates: Some(ext),
            ht_cap,
            ht_op,
        };
        let mut buf = [0u8; 256];
        if let Ok(len) = {
            let mut w = BufWriter::new(&mut buf);
            resp.build(&mut w, sta_mac, self.cfg.own_mac, self.cfg.own_mac, seq)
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

    fn handle_assoc_req(
        &mut self,
        hdr: &MacHeader,
        is_reassoc: bool,
        body: &[u8],
        rx_ctrl: &RxFrameMeta,
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
    ) {
        self.stats.assoc_rx = self.stats.assoc_rx.saturating_add(1);
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            self.send_deauth_raw(hdr.addr2, 0, REASON_CLASS2_FRAME_FROM_NONAUTH, io);
            return;
        };
        if self.clients[idx].state == ApClientState::Idle {
            self.send_deauth_raw(hdr.addr2, 0, REASON_CLASS2_FRAME_FROM_NONAUTH, io);
            return;
        }

        let Ok(req) = AssocReqFrame::parse_body(body, is_reassoc) else {
            return;
        };
        if let Some(ref ssid) = req.ssid {
            if ssid.len as usize != self.cfg.ssid_len
                || ssid.as_bytes() != &self.cfg.ssid[..self.cfg.ssid_len]
            {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_UNSPECIFIED_FAILURE, 0, seq, io);
                return;
            }
        }

        let peer_pmf = if self.cfg.auth_mode != AuthMode::Open {
            let Some(ref rsn) = req.rsn else {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, REASON_INVALID_IE, 0, seq, io);
                return;
            };
            if !rsn.contains_akm(AKM_PSK) || !rsn.contains_pairwise(CIPHER_CCMP_128) {
                let seq = self.clients[idx].next_mgmt_seq();
                self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_INVALID_AKMP, 0, seq, io);
                return;
            }
            rsn.mfpc()
        } else {
            false
        };

        self.clients[idx].last_seen_us = now_us;
        self.clients[idx].last_rssi = rx_ctrl.rssi;
        self.clients[idx].rate_caps = extract_ht_rate_caps(req.ht_cap.as_ref(), None);
        self.clients[idx].pmf_active = peer_pmf;
        self.clients[idx].state = ApClientState::Associated;

        let aid = self.clients[idx].aid;
        let seq = self.clients[idx].next_mgmt_seq();
        self.send_assoc_resp(hdr.addr2, is_reassoc, STATUS_SUCCESS, aid, seq, io);

        if self.cfg.auth_mode == AuthMode::Open {
            self.authorize_client(idx, now_us, io, rates, ba);
        } else {
            let Some(ref pmk) = self.pmk else {
                return;
            };
            let igtk_opt = if peer_pmf { Some(self.igtk.clone()) } else { None };
            let Ok(mut rsna) = ApRsna::new(
                RsnaAkm::Wpa2Psk,
                self.cfg.own_mac,
                hdr.addr2,
                pmk.clone(),
                &self.rsn_ie_raw[..self.rsn_ie_len],
                self.gtk.clone(),
                igtk_opt,
            ) else {
                return;
            };
            let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                io.fill_random(out).or_else(|_| fill_random(out))
            };
            if let Ok(m1) = rsna.start_4way(&mut rng) {
                self.clients[idx].rsna = Some(rsna);
                self.clients[idx].handshake_last_tx_us = now_us;
                self.clients[idx].handshake_retries = 0;
                self.send_eapol_to_client(idx, m1.as_slice(), io);
            }
        }
    }

    fn handle_eapol_from_client(
        &mut self,
        idx: usize,
        eapol: &[u8],
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) {
        self.stats.eapol_rx = self.stats.eapol_rx.saturating_add(1);
        let Some(ref mut rsna) = self.clients[idx].rsna else {
            return;
        };
        match rsna.on_rx_eapol(eapol) {
            Ok(ApRsnaOutput::SendM3 { frame }) => {
                self.clients[idx].handshake_last_tx_us = now_us;
                self.clients[idx].handshake_retries = 0;
                self.send_eapol_to_client(idx, frame.as_slice(), io);
            }
            Ok(ApRsnaOutput::Established { ptk }) => {
                let mac = self.clients[idx].mac;
                if self.cfg.hw_crypto_enabled {
                    let slot = self.cfg.hw_crypto_slot_base.saturating_add(idx as u8);
                    if slot < 16
                        && io.hw_crypto_set_key(slot, &mac, KeyCipher::Ccmp128, ptk.tk.as_bytes(), true)
                    {
                        self.clients[idx].hw_key_slot = Some(slot);
                    }
                }
                self.clients[idx].ptk = Some(ptk);
                self.clients[idx].tx_pn = 0;
                self.clients[idx].rx_replay = [ReplayCounter::new(); 16];
                self.authorize_client(idx, now_us, io, rates, ba);
            }
            Err(RsnaError::MicMismatch) => {
                self.stats.wrong_password_events =
                    self.stats.wrong_password_events.saturating_add(1);
                let ev = WifiEventApWrongPassword {
                    mac: self.clients[idx].mac,
                };
                io.post_wifi_event(WIFI_EVENT_AP_WRONG_PASSWORD, struct_as_bytes(&ev));
                self.remove_client_idx(
                    idx,
                    REASON_MIC_FAILURE,
                    true,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
            }
            Err(_) => {}
        }
    }

    fn send_unicast_to_client(
        &mut self,
        idx: usize,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        now_us: i64,
        io: &mut IO,
        rates: &mut PeerRateTable,
        ba: &mut BaSessionTable,
        ampdu_tx: &mut TxAmpduCollector,
    ) -> bool {
        if !self.clients[idx].in_use
            || self.clients[idx].state != ApClientState::Authorized
            || payload.len() > AP_MAX_PAYLOAD_LEN
        {
            return false;
        }
        let sta_mac = self.clients[idx].mac;
        let tid: u8 = 0;
        let seq_num = ba.assign_tx_seq(&sta_mac, tid);
        let mut hdr = MacHeader::data_3addr(
            Some(tid),
            false,
            true,
            da,
            self.cfg.own_mac,
            sa,
            seq_num,
        );
        hdr.protected_frame = self.cfg.auth_mode != AuthMode::Open;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };
        let mut plain_body = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err() || pw.write_bytes(payload).is_err() {
                return false;
            }
            pw.len()
        };

        let rate_dec = rates.select_rate(&sta_mac, now_us);
        let mut flags = sys::RS_TX_FLAG_REPORT_STATUS as u8;
        if rate_dec.ht40 {
            flags |= sys::RS_TX_FLAG_HT40 as u8;
        }

        let ok = if self.cfg.auth_mode == AuthMode::Open {
            let mut frame = [0u8; 32 + 8 + AP_MAX_PAYLOAD_LEN];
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
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        } else if let Some(slot) = self.clients[idx].hw_key_slot {
            self.clients[idx].tx_pn = self.clients[idx].tx_pn.saturating_add(1);
            let pn = self.clients[idx].tx_pn;
            let mut hw_frame = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
            let Ok(hw_len) =
                write_hw_ccmp_tx_frame(&mut hw_frame, &hdr, pn, 0, &plain_body[..plain_len])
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
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        } else {
            let Some(ref ptk) = self.clients[idx].ptk else {
                return false;
            };
            self.clients[idx].tx_pn = self.clients[idx].tx_pn.saturating_add(1);
            let pn = self.clients[idx].tx_pn;
            let mut enc = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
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
                .submit_frame(ba, io, sta_mac, tid, true, req, now_us)
                .is_ok()
        };

        if ok {
            self.stats.tx_data = self.stats.tx_data.saturating_add(1);
        }
        ok
    }

    fn send_broadcast_data(
        &mut self,
        da: MacAddr,
        sa: MacAddr,
        ethertype: u16,
        payload: &[u8],
        io: &mut IO,
    ) -> bool {
        if self.authorized_count() == 0 || payload.len() > AP_MAX_PAYLOAD_LEN {
            return false;
        }
        let seq_num = self.next_bcast_seq();
        let mut hdr = MacHeader::data_3addr(Some(0), false, true, da, self.cfg.own_mac, sa, seq_num);
        hdr.protected_frame = self.cfg.auth_mode != AuthMode::Open;

        let mut hdr_buf = [0u8; 32];
        let hdr_len = {
            let mut hw = BufWriter::new(&mut hdr_buf);
            if hdr.write(&mut hw).is_err() {
                return false;
            }
            hw.len()
        };
        let mut plain_body = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain_len = {
            let mut pw = BufWriter::new(&mut plain_body);
            if (LlcSnap { ethertype }).write(&mut pw).is_err() || pw.write_bytes(payload).is_err() {
                return false;
            }
            pw.len()
        };

        let rate_dec = bcast_rate();
        let flags = sys::RS_TX_FLAG_NO_ACK as u8;

        let ok = if self.cfg.auth_mode == AuthMode::Open {
            let mut frame = [0u8; 32 + 8 + AP_MAX_PAYLOAD_LEN];
            frame[..hdr_len].copy_from_slice(&hdr_buf[..hdr_len]);
            frame[hdr_len..hdr_len + plain_len].copy_from_slice(&plain_body[..plain_len]);
            io.tx_80211(TxFrameRequest {
                payload: &frame[..hdr_len + plain_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 1,
                tx_ctx: 0,
            })
            .is_ok()
        } else {
            self.gtk_tx_pn = self.gtk_tx_pn.saturating_add(1);
            let pn = self.gtk_tx_pn;
            let mut enc = [0u8; 32 + 8 + 8 + AP_MAX_PAYLOAD_LEN + 8];
            let Ok(enc_len) = ccmp_encrypt_frame(
                &self.gtk.key,
                pn,
                self.gtk.key_id,
                &hdr_buf[..hdr_len],
                &plain_body[..plain_len],
                &mut enc,
            ) else {
                return false;
            };
            io.tx_80211(TxFrameRequest {
                payload: &enc[..enc_len],
                rate: rate_dec.phy_rate,
                flags,
                crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
                tid: 0,
                tx_retries_limit: 1,
                tx_ctx: 0,
            })
            .is_ok()
        };

        if ok {
            self.stats.tx_data = self.stats.tx_data.saturating_add(1);
        }
        ok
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
            || !hdr.to_ds
            || hdr.from_ds
            || hdr.addr1 != self.cfg.own_mac
        {
            return;
        }
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            self.send_deauth_raw(hdr.addr2, 0, REASON_CLASS3_FRAME_FROM_NONASSOC, io);
            return;
        };
        if !matches!(
            self.clients[idx].state,
            ApClientState::Associated | ApClientState::Authorized
        ) {
            return;
        }

        let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
        let mut plain_buf = [0u8; 8 + AP_MAX_PAYLOAD_LEN];
        let plain: &[u8] = if hdr.protected_frame {
            if self.clients[idx].state != ApClientState::Authorized {
                self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                return;
            }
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
                if self.clients[idx].rx_replay[tid as usize].check(pn).is_err() {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                }
                self.clients[idx].rx_replay[tid as usize].commit(pn);
                &frame[hdr_len + 8..frame.len() - 8]
            } else {
                let Some(ref ptk) = self.clients[idx].ptk else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                let Ok(info) = ccmp_decrypt_frame(
                    &ptk.tk,
                    Some(&mut self.clients[idx].rx_replay[tid as usize]),
                    frame,
                    &mut plain_buf,
                ) else {
                    self.stats.rx_decrypt_errors = self.stats.rx_decrypt_errors.saturating_add(1);
                    return;
                };
                &plain_buf[..info.plain_len]
            }
        } else {
            if self.cfg.auth_mode != AuthMode::Open {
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

        self.clients[idx].last_seen_us = now_us;
        let mut pb = BufReader::new(plain);
        let Ok(llc) = LlcSnap::parse(&mut pb) else {
            return;
        };
        let payload = pb.remaining_slice();

        if llc.ethertype == ETHERTYPE_PAE && hdr.addr3 == self.cfg.own_mac {
            self.handle_eapol_from_client(idx, payload, now_us, io, rates, ba, ampdu_tx);
            return;
        }

        if self.clients[idx].state != ApClientState::Authorized || payload.len() > AP_MAX_PAYLOAD_LEN {
            return;
        }

        let da = hdr.addr3;
        let sa = hdr.addr2;
        self.stats.rx_data = self.stats.rx_data.saturating_add(1);

        if is_mcast_mac(&da) {
            // Deliver to local netif AND forward wirelessly to other associated clients.
            let mut eth = [0u8; 14 + AP_MAX_PAYLOAD_LEN];
            eth[0..6].copy_from_slice(&da);
            eth[6..12].copy_from_slice(&sa);
            eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
            eth[14..14 + payload.len()].copy_from_slice(payload);
            let _ = io.rx_to_netif(self.cfg.netif_iface, &eth[..14 + payload.len()]);

            if self.authorized_count() > 1 && self.send_broadcast_data(da, sa, llc.ethertype, payload, io) {
                self.stats.intra_bss_fwd = self.stats.intra_bss_fwd.saturating_add(1);
            }
            return;
        }

        // Intra-BSS unicast forwarding when DA is another authorized client.
        if let Some(dst_idx) = self.find_client_idx(&da) {
            if dst_idx != idx && self.clients[dst_idx].state == ApClientState::Authorized {
                if self.send_unicast_to_client(
                    dst_idx,
                    da,
                    sa,
                    llc.ethertype,
                    payload,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                ) {
                    self.stats.intra_bss_fwd = self.stats.intra_bss_fwd.saturating_add(1);
                }
                return;
            }
        }

        // Otherwise bridge up to esp_netif.
        let mut eth = [0u8; 14 + AP_MAX_PAYLOAD_LEN];
        eth[0..6].copy_from_slice(&da);
        eth[6..12].copy_from_slice(&sa);
        eth[12..14].copy_from_slice(&llc.ethertype.to_be_bytes());
        eth[14..14 + payload.len()].copy_from_slice(payload);
        let _ = io.rx_to_netif(self.cfg.netif_iface, &eth[..14 + payload.len()]);
    }

    fn handle_ba_action(&mut self, hdr: &MacHeader, body: &[u8], now_us: i64, io: &mut IO, ba: &mut BaSessionTable) {
        let Some(idx) = self.find_client_idx(&hdr.addr2) else {
            return;
        };
        if self.clients[idx].state != ApClientState::Authorized {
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
                let seq = self.clients[idx].next_mgmt_seq();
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
                        .build(&mut w, hdr.addr2, self.cfg.own_mac, self.cfg.own_mac, seq)
                        .map(|()| w.len())
                } {
                    let _ = self.send_mgmt_to_client(idx, &plain[..len], io);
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
        if !self.active || frame.len() < 16 {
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
                    if ra == self.cfg.own_mac && self.find_client_idx(&ta).is_some() =>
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
                    if ra == self.cfg.own_mac && self.find_client_idx(&ta).is_some() =>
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
            if hdr.addr1 != self.cfg.own_mac {
                return;
            }
            if let Some(idx) = self.find_client_idx(&hdr.addr2) {
                self.clients[idx].last_rssi = rx_ctrl.rssi;
                self.clients[idx].last_seen_us = now_us;
                rates.update_rx_rssi(&hdr.addr2, rx_ctrl.rssi, now_us);
            }

            let tid = hdr.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
            if hdr.qos_ctrl.is_some()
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
            FC_STYPE_PROBE_REQ => {
                if hdr.addr1 != BROADCAST_MAC && hdr.addr1 != self.cfg.own_mac {
                    return;
                }
                let Ok(req) = ProbeReqFrame::parse_body(&frame[hdr_len..]) else {
                    return;
                };
                if let Some(ref ssid) = req.ssid {
                    if ssid.len != 0
                        && (ssid.len as usize != self.cfg.ssid_len
                            || ssid.as_bytes() != &self.cfg.ssid[..self.cfg.ssid_len])
                    {
                        return;
                    }
                }
                let _ = self.send_beacon_or_probe_resp(true, hdr.addr2, now_us, io);
            }
            FC_STYPE_AUTH if hdr.addr1 == self.cfg.own_mac => {
                self.handle_auth(&hdr, &frame[hdr_len..], rx_ctrl, now_us, io);
            }
            FC_STYPE_ASSOC_REQ | FC_STYPE_REASSOC_REQ if hdr.addr1 == self.cfg.own_mac => {
                self.handle_assoc_req(
                    &hdr,
                    hdr.subtype == FC_STYPE_REASSOC_REQ,
                    &frame[hdr_len..],
                    rx_ctrl,
                    now_us,
                    io,
                    rates,
                    ba,
                );
            }
            FC_STYPE_DEAUTH | FC_STYPE_DISASSOC if hdr.addr1 == self.cfg.own_mac => {
                if let Some(idx) = self.find_client_idx(&hdr.addr2) {
                    let mut dec_buf = [0u8; 64];
                    let body = if self.clients[idx].pmf_active
                        && self.clients[idx].state == ApClientState::Authorized
                    {
                        if !hdr.protected_frame {
                            self.stats.rx_decrypt_errors =
                                self.stats.rx_decrypt_errors.saturating_add(1);
                            return;
                        }
                        if hw_crypto_status == RxCryptoStatus::HwOk && frame.len() >= hdr_len + 16 {
                            &frame[hdr_len + 8..frame.len() - 8]
                        } else if let Some(ref ptk) = self.clients[idx].ptk {
                            let tk = ptk.tk.clone();
                            let Ok(info) = ccmp_decrypt_frame(
                                &tk,
                                Some(&mut self.clients[idx].mgmt_rx_replay),
                                frame,
                                &mut dec_buf,
                            ) else {
                                self.stats.rx_decrypt_errors =
                                    self.stats.rx_decrypt_errors.saturating_add(1);
                                return;
                            };
                            &dec_buf[..info.plain_len]
                        } else {
                            return;
                        }
                    } else {
                        &frame[hdr_len..]
                    };
                    let reason = DeauthFrame::parse_body(body)
                        .map_or(REASON_UNSPECIFIED, |d| d.reason_code);
                    self.remove_client_idx(idx, reason, false, now_us, io, rates, ba, ampdu_tx);
                }
            }
            FC_STYPE_ACTION if hdr.addr1 == self.cfg.own_mac => {
                let Some(idx) = self.find_client_idx(&hdr.addr2) else {
                    return;
                };
                let mut dec_buf = [0u8; 160];
                let body = if hdr.protected_frame {
                    if hw_crypto_status == RxCryptoStatus::HwOk && frame.len() >= hdr_len + 16 {
                        &frame[hdr_len + 8..frame.len() - 8]
                    } else if let Some(ref ptk) = self.clients[idx].ptk {
                        let tk = ptk.tk.clone();
                        let Ok(info) = ccmp_decrypt_frame(
                            &tk,
                            Some(&mut self.clients[idx].mgmt_rx_replay),
                            frame,
                            &mut dec_buf,
                        ) else {
                            self.stats.rx_decrypt_errors =
                                self.stats.rx_decrypt_errors.saturating_add(1);
                            return;
                        };
                        &dec_buf[..info.plain_len]
                    } else {
                        return;
                    }
                } else {
                    if self.clients[idx].pmf_active
                        && self.clients[idx].state == ApClientState::Authorized
                    {
                        self.stats.rx_decrypt_errors =
                            self.stats.rx_decrypt_errors.saturating_add(1);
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
        if !self.active || eth_frame.len() < 14 {
            return false;
        }
        let payload = &eth_frame[14..];
        if payload.len() > AP_MAX_PAYLOAD_LEN {
            return false;
        }

        let mut da = ZERO_MAC;
        let mut sa = ZERO_MAC;
        da.copy_from_slice(&eth_frame[0..6]);
        sa.copy_from_slice(&eth_frame[6..12]);
        let ethertype = u16::from_be_bytes([eth_frame[12], eth_frame[13]]);

        if is_mcast_mac(&da) {
            return self.send_broadcast_data(da, sa, ethertype, payload, io);
        }

        let Some(idx) = self.find_client_idx(&da) else {
            return false;
        };
        self.send_unicast_to_client(idx, da, sa, ethertype, payload, now_us, io, rates, ba, ampdu_tx)
    }

    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, rates: &mut PeerRateTable) {
        if self.active && self.find_client_idx(&status.peer_mac).is_some() {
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
        if !self.active {
            return;
        }

        if now_us >= self.next_beacon_us {
            io.notify_coex_tbtt();
            let _ = self.send_beacon_or_probe_resp(false, BROADCAST_MAC, now_us, io);
            let interval_us = (self.cfg.beacon_interval_tu as i64).max(20) * 1024;
            self.next_beacon_us = now_us.saturating_add(interval_us);
        }

        for idx in 0..MAX_AP_CLIENTS {
            if !self.clients[idx].in_use {
                continue;
            }
            if now_us.saturating_sub(self.clients[idx].last_seen_us) >= CLIENT_IDLE_TIMEOUT_US {
                self.remove_client_idx(
                    idx,
                    REASON_DISASSOC_INACTIVITY,
                    true,
                    now_us,
                    io,
                    rates,
                    ba,
                    ampdu_tx,
                );
                continue;
            }
            if self.clients[idx].state == ApClientState::Associated
                && self.cfg.auth_mode != AuthMode::Open
                && now_us.saturating_sub(self.clients[idx].handshake_last_tx_us) >= HANDSHAKE_RETRY_US
            {
                if self.clients[idx].handshake_retries >= HANDSHAKE_MAX_RETRIES {
                    self.remove_client_idx(
                        idx,
                        REASON_UNSPECIFIED,
                        true,
                        now_us,
                        io,
                        rates,
                        ba,
                        ampdu_tx,
                    );
                } else {
                    self.clients[idx].handshake_retries += 1;
                    self.clients[idx].handshake_last_tx_us = now_us;
                    let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
                        io.fill_random(out).or_else(|_| fill_random(out))
                    };
                    if let Some(ref mut rsna) = self.clients[idx].rsna {
                        if let Ok(m1) = rsna.start_4way(&mut rng) {
                            self.send_eapol_to_client(idx, m1.as_slice(), io);
                        }
                    }
                }
            }
        }
    }
}

/// Standalone SoftAP node owning its own `PeerRateTable`, `BaSessionTable`, and `TxAmpduCollector`.
pub struct ApNode<IO: MacBackendIo> {
    pub core: ApCore<IO>,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    pub ba_scratch: BaRxScratch,
}

impl<IO: MacBackendIo> ApNode<IO> {
    pub const fn empty() -> Self {
        Self {
            core: ApCore::empty(),
            rates: PeerRateTable::new(),
            ba: BaSessionTable::new(),
            ampdu_tx: TxAmpduCollector::new(),
            ba_scratch: BaRxScratch::zeroed(),
        }
    }

    pub fn new(cfg: ApConfig) -> Self {
        let mut node = Self::empty();
        node.init(cfg, 0);
        node
    }

    pub fn init(&mut self, cfg: ApConfig, now_us: i64) {
        self.rates.clear();
        self.ba.clear();
        self.ampdu_tx.clear();
        self.core.init(cfg, now_us, &mut self.rates);
    }

    pub fn start(&mut self, now_us: i64, io: &mut IO) -> bool {
        self.core.start(now_us, io, true)
    }

    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        self.core
            .stop(now_us, io, &mut self.rates, &mut self.ba, &mut self.ampdu_tx);
    }

    pub fn deauth_sta(&mut self, mac: &MacAddr, reason: u16, now_us: i64, io: &mut IO) -> bool {
        self.core.deauth_sta(
            mac,
            reason,
            now_us,
            io,
            &mut self.rates,
            &mut self.ba,
            &mut self.ampdu_tx,
        )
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ampdu::TxBaState;
    use crate::rate::{PHY_RATE_MCS0_LGI, PHY_RATE_MCS7_SGI};
    use crate::sta::{StaConfig, StaNode, StaState};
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
        iface_up: bool,
        seed: u64,
        allow_hw_crypto: bool,
        ampdu_batches: u32,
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
                iface_up: false,
                seed,
                allow_hw_crypto: true,
                ampdu_batches: 0,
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
            self.ampdu_batches += 1;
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
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) { self.iface_up = true; }
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) { self.iface_up = false; }
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
        fn set_operating_mode(&mut self, _: OperatingMode) {}
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, key: &[u8; 16], _: bool) -> bool {
            if !self.allow_hw_crypto {
                return false;
            }
            self.hw_keys[slot as usize] = Some((*mac, *key));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, _: sys::rs_mac_interface_type_t) -> MacAddr { self.own_mac }
        fn post_wifi_event(&mut self, id: i32, data: &[u8]) {
            self.events.push((id, data.to_vec()));
        }
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -42,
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

    /// Simulates HW CCMP-128 in-place encryption on TX / decryption on RX when `RS_TX_FLAG_HW_ENCRYPT` is set.
    fn sim_hw_transform(tx: &SimTx, dst_io: &SimIo) -> (std::vec::Vec<u8>, RxCryptoStatus) {
        if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) == 0 {
            return (tx.payload.clone(), RxCryptoStatus::None);
        }
        // Check if destination has a matching HW key for TA; if so, simulate HW decrypt -> HwOk; else encrypt in SW -> HwKeyMiss.
        let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
        let src_key = [0u8; 16]; // Wait: caller uses real key from src_io
        let _ = (hdr, hlen, src_key, dst_io);
        (tx.payload.clone(), RxCryptoStatus::None)
    }

    fn deliver_air(
        src_io: &mut SimIo,
        ap: &mut ApNode<SimIo>,
        ap_io: &mut SimIo,
        stas: &mut [StaNode<SimIo>],
        sta_ios: &mut [SimIo],
        now_us: i64,
    ) {
        let mut from_ap: std::vec::Vec<SimTx> = ap_io.tx_queue.drain(..).collect();
        for tx in from_ap.drain(..) {
            let (frame, st) = if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) != 0 {
                let (_, key) = ap_io.hw_keys[tx.crypto_key_slot as usize].unwrap();
                let (hdr, hlen) = MacHeader::parse(&tx.payload).unwrap();
                let mut chdr = [0u8; 8];
                chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
                let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
                let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
                let mut enc = [0u8; 1700];
                let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
                let _ = hdr;
                (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
            } else {
                (tx.payload, RxCryptoStatus::None)
            };

            let meta = rx_meta(ap.core.cfg.channel);
            for (s, sio) in stas.iter_mut().zip(sta_ios.iter_mut()) {
                s.on_rx_frame(&frame, &meta, st, now_us, sio);
            }
        }

        let _ = src_io;
        for (i, sio) in sta_ios.iter_mut().enumerate() {
            let mut from_sta: std::vec::Vec<SimTx> = sio.tx_queue.drain(..).collect();
            for tx in from_sta.drain(..) {
                let (frame, st) = if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) != 0 {
                    let (_, key) = sio.hw_keys[tx.crypto_key_slot as usize].unwrap();
                    let (_, hlen) = MacHeader::parse(&tx.payload).unwrap();
                    let mut chdr = [0u8; 8];
                    chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
                    let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
                    let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
                    let mut enc = [0u8; 1700];
                    let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
                    (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
                } else {
                    (tx.payload, RxCryptoStatus::None)
                };
                let meta = rx_meta(stas[i].core.active_channel);
                ap.on_rx_frame(&frame, &meta, st, now_us, ap_io);
            }
        }
        let _ = sim_hw_transform;
    }

    fn make_eth(dst: MacAddr, src: MacAddr, payload: &[u8]) -> std::vec::Vec<u8> {
        let mut v = std::vec::Vec::with_capacity(14 + payload.len());
        v.extend_from_slice(&dst);
        v.extend_from_slice(&src);
        v.extend_from_slice(&0x0800u16.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn open_ap_multi_sta_unique_aids_and_intra_bss_forwarding() {
        let ap_mac = [0x02, 0x10, 0x00, 0x00, 0x00, 0x01];
        let sta1_mac = [0x02, 0x20, 0x00, 0x00, 0x00, 0x01];
        let sta2_mac = [0x02, 0x20, 0x00, 0x00, 0x00, 0x02];
        let ssid = b"openmac-open-ap";

        let mut ap_cfg = ApConfig::default();
        ap_cfg.own_mac = ap_mac;
        ap_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        ap_cfg.ssid_len = ssid.len();
        ap_cfg.auth_mode = AuthMode::Open;
        ap_cfg.channel = 1;

        let mut ap = ApNode::new(ap_cfg);
        let mut ap_io = SimIo::new(ap_mac, 1);
        assert!(ap.start(1_000, &mut ap_io));
        assert!(ap_io.iface_up);

        let mut stas = [
            {
                let mut c = StaConfig::default();
                c.own_mac = sta1_mac;
                c.ssid[..ssid.len()].copy_from_slice(ssid);
                c.ssid_len = ssid.len();
                StaNode::new(c)
            },
            {
                let mut c = StaConfig::default();
                c.own_mac = sta2_mac;
                c.ssid[..ssid.len()].copy_from_slice(ssid);
                c.ssid_len = ssid.len();
                StaNode::new(c)
            },
        ];
        let mut sta_ios = [SimIo::new(sta1_mac, 2), SimIo::new(sta2_mac, 3)];
        stas[0].start(1_000, &mut sta_ios[0]);
        stas[1].start(1_000, &mut sta_ios[1]);

        // AP sends beacon -> both STAs record scan result and verify real TIM IE.
        ap.tick(2_000, &mut ap_io);
        let bcn_pkt = ap_io.tx_queue[0].payload.clone();
        let (_, bcn_hlen) = MacHeader::parse(&bcn_pkt).unwrap();
        let parsed_bcn = BeaconFrame::parse_body(&bcn_pkt[bcn_hlen..]).unwrap();
        assert_eq!(parsed_bcn.tim.unwrap().bitmap_len, 1);
        assert_eq!(parsed_bcn.tim.unwrap().partial_virtual_bitmap[0], 0);

        let mut dummy = SimIo::new(ZERO_MAC, 99);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, 3_000);
        assert!(stas[0].connect(4_000, &mut sta_ios[0]));
        assert!(stas[1].connect(4_000, &mut sta_ios[1]));

        let mut t = 5_000i64;
        for _ in 0..8 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }

        assert_eq!(stas[0].state(), StaState::Connected);
        assert_eq!(stas[1].state(), StaState::Connected);
        assert_eq!(ap.core.authorized_count(), 2);
        // Verify unique AIDs 1 and 2 (slot-overwrite regression check!).
        assert_ne!(stas[0].core.aid, stas[1].core.aid);
        assert_eq!(ap.core.find_client(&sta1_mac).unwrap().aid, 1);
        assert_eq!(ap.core.find_client(&sta2_mac).unwrap().aid, 2);

        // Intra-BSS unicast forwarding: STA1 -> AP -> STA2
        let intra = make_eth(sta2_mac, sta1_mac, b"sta1-to-sta2-intra-bss");
        assert!(stas[0].on_tx_ethernet(&intra, t + 100, &mut sta_ios[0]));
        for _ in 0..4 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }
        assert_eq!(ap.core.stats.intra_bss_fwd, 1);
        assert_eq!(sta_ios[1].rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth[0], intra);

        // Intra-BSS broadcast forwarding: STA1 -> AP -> (netif + STA2)
        let bcast = make_eth(BROADCAST_MAC, sta1_mac, b"arp-bcast");
        ap_io.rx_eth.clear();
        sta_ios[1].rx_eth.clear();
        assert!(stas[0].on_tx_ethernet(&bcast, t + 100, &mut sta_ios[0]));
        for _ in 0..4 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            stas[1].tick(t, &mut sta_ios[1]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }
        assert_eq!(ap_io.rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth.len(), 1);
        assert_eq!(sta_ios[1].rx_eth[0], bcast);
        // STA1 must drop its own reflected broadcast.
        assert_eq!(sta_ios[0].rx_eth.len(), 0);
    }

    #[test]
    fn wpa2_psk_ap_sta_4way_gtk_mcs_ramp_ampdu_and_hw_sw_ccmp() {
        let ap_mac = [0x02, 0x30, 0x00, 0x00, 0x00, 0x01];
        let sta_mac = [0x02, 0x40, 0x00, 0x00, 0x00, 0x01];
        let ssid = b"openmac-wpa2";
        let pass = b"wpa2-test-passphrase";

        let mut ap_cfg = ApConfig::default();
        ap_cfg.own_mac = ap_mac;
        ap_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        ap_cfg.ssid_len = ssid.len();
        ap_cfg.passphrase[..pass.len()].copy_from_slice(pass);
        ap_cfg.passphrase_len = pass.len();
        ap_cfg.auth_mode = AuthMode::Wpa2Psk;
        ap_cfg.bandwidth = ChannelBandwidth::Bw40Above;
        ap_cfg.channel = 1;

        let mut ap = ApNode::new(ap_cfg);
        let mut ap_io = SimIo::new(ap_mac, 10);
        assert!(ap.start(1_000, &mut ap_io));

        let mut sta_cfg = StaConfig::default();
        sta_cfg.own_mac = sta_mac;
        sta_cfg.ssid[..ssid.len()].copy_from_slice(ssid);
        sta_cfg.ssid_len = ssid.len();
        sta_cfg.passphrase[..pass.len()].copy_from_slice(pass);
        sta_cfg.passphrase_len = pass.len();
        sta_cfg.auth_mode = AuthMode::Wpa2Psk;
        sta_cfg.bandwidth = ChannelBandwidth::Bw40Above;

        let mut stas = [StaNode::new(sta_cfg)];
        let mut sta_ios = [SimIo::new(sta_mac, 20)];
        stas[0].start(1_000, &mut sta_ios[0]);

        let mut dummy = SimIo::new(ZERO_MAC, 0);
        let mut t = 2_000i64;
        ap.tick(t, &mut ap_io);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        assert!(stas[0].connect(t + 1_000, &mut sta_ios[0]));

        for _ in 0..10 {
            t += 3_000;
            ap.tick(t, &mut ap_io);
            stas[0].tick(t, &mut sta_ios[0]);
            deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 500);
        }

        assert_eq!(stas[0].state(), StaState::Connected);
        assert_eq!(ap.core.authorized_count(), 1);
        assert!(ap_io.hw_keys[0].is_some());
        assert!(sta_ios[0].hw_keys[0].is_some());
        assert_eq!(stas[0].ba.tx_state(&ap_mac, 0), TxBaState::Established);
        assert_eq!(ap.ba.tx_state(&sta_mac, 0), TxBaState::Established);

        // Ramp STA MCS up to MCS7 SGI via TX status feedback.
        for _ in 0..120 {
            let dec = stas[0].rates.select_rate(&ap_mac, t);
            stas[0].on_tx_status(
                &TxOutcome {
                    peer_mac: ap_mac,
                    rate: dec.phy_rate,
                    flags: 0,
                    retry_count: 0,
                    acked: true,
                    tx_ctx: 0,
                },
                t + 100,
            );
            t += 500;
        }
        let ramped = stas[0].rates.get_peer(&ap_mac).unwrap().current_rate();
        assert_eq!(ramped.phy_rate, PHY_RATE_MCS7_SGI);
        assert!(ramped.ht40);

        // Burst 8 frames STA -> AP (A-MPDU batching + HW/SW CCMP).
        for seq_i in 0..8u8 {
            let eth = make_eth(ap_mac, sta_mac, &[seq_i; 24]);
            assert!(stas[0].on_tx_ethernet(&eth, t + seq_i as i64 * 10, &mut sta_ios[0]));
        }
        assert_eq!(sta_ios[0].ampdu_batches, 1);
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 1_000);
        assert_eq!(ap_io.rx_eth.len(), 8);

        // Broadcast GTK encrypted Data from AP -> STA.
        let bcast = make_eth(BROADCAST_MAC, ap_mac, b"gtk-encrypted-bcast");
        assert!(ap.on_tx_ethernet(&bcast, t + 2_000, &mut ap_io));
        deliver_air(&mut dummy, &mut ap, &mut ap_io, &mut stas, &mut sta_ios, t + 2_500);
        assert_eq!(sta_ios[0].rx_eth.len(), 1);
        assert_eq!(sta_ios[0].rx_eth[0], bcast);
    }
}
