#![allow(dead_code)]

use crate::ffi::{self, sys};

pub type MacAddr = [u8; 6];

pub const ZERO_MAC: MacAddr = [0x00; 6];
pub const BROADCAST_MAC: MacAddr = [0xFF; 6];
pub const RS_CRYPTO_KEY_SLOT_NONE_U8: u8 = sys::RS_CRYPTO_KEY_SLOT_NONE as u8;
pub const RS_AMPDU_MAX_SUBFRAMES_USIZE: usize = sys::RS_AMPDU_MAX_SUBFRAMES as usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatingMode {
    Mesh,
    Sta,
    Ap,
    ApSta,
}

impl From<OperatingMode> for sys::rs_operating_mode_t {
    fn from(val: OperatingMode) -> Self {
        match val {
            OperatingMode::Mesh => sys::rs_operating_mode_t::RS_MODE_MESH,
            OperatingMode::Sta => sys::rs_operating_mode_t::RS_MODE_STA,
            OperatingMode::Ap => sys::rs_operating_mode_t::RS_MODE_AP,
            OperatingMode::ApSta => sys::rs_operating_mode_t::RS_MODE_APSTA,
        }
    }
}

impl From<sys::rs_operating_mode_t> for OperatingMode {
    fn from(val: sys::rs_operating_mode_t) -> Self {
        match val {
            sys::rs_operating_mode_t::RS_MODE_MESH => OperatingMode::Mesh,
            sys::rs_operating_mode_t::RS_MODE_STA => OperatingMode::Sta,
            sys::rs_operating_mode_t::RS_MODE_AP => OperatingMode::Ap,
            sys::rs_operating_mode_t::RS_MODE_APSTA => OperatingMode::ApSta,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelBandwidth {
    Bw20,
    Bw40Above,
    Bw40Below,
}

impl From<ChannelBandwidth> for sys::rs_chan_bw_t {
    fn from(val: ChannelBandwidth) -> Self {
        match val {
            ChannelBandwidth::Bw20 => sys::rs_chan_bw_t::RS_BW_20,
            ChannelBandwidth::Bw40Above => sys::rs_chan_bw_t::RS_BW_40_ABOVE,
            ChannelBandwidth::Bw40Below => sys::rs_chan_bw_t::RS_BW_40_BELOW,
        }
    }
}

impl From<sys::rs_chan_bw_t> for ChannelBandwidth {
    fn from(val: sys::rs_chan_bw_t) -> Self {
        match val {
            sys::rs_chan_bw_t::RS_BW_20 => ChannelBandwidth::Bw20,
            sys::rs_chan_bw_t::RS_BW_40_ABOVE => ChannelBandwidth::Bw40Above,
            sys::rs_chan_bw_t::RS_BW_40_BELOW => ChannelBandwidth::Bw40Below,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Open,
    Wpa2Psk,
    Wpa3Sae,
    Wpa2Wpa3Psk,
}

impl From<sys::rs_auth_mode_t> for AuthMode {
    fn from(val: sys::rs_auth_mode_t) -> Self {
        match val {
            sys::rs_auth_mode_t::RS_AUTH_OPEN => AuthMode::Open,
            sys::rs_auth_mode_t::RS_AUTH_WPA2_PSK => AuthMode::Wpa2Psk,
            sys::rs_auth_mode_t::RS_AUTH_WPA3_SAE => AuthMode::Wpa3Sae,
            sys::rs_auth_mode_t::RS_AUTH_WPA2_WPA3_PSK => AuthMode::Wpa2Wpa3Psk,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCipher {
    None,
    Ccmp128,
    Tkip,
    BipCmac128,
}

impl From<KeyCipher> for sys::rs_key_cipher_t {
    fn from(val: KeyCipher) -> Self {
        match val {
            KeyCipher::None => sys::rs_key_cipher_t::RS_KEY_CIPHER_NONE,
            KeyCipher::Ccmp128 => sys::rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            KeyCipher::Tkip => sys::rs_key_cipher_t::RS_KEY_CIPHER_TKIP,
            KeyCipher::BipCmac128 => sys::rs_key_cipher_t::RS_KEY_CIPHER_BIP_CMAC_128,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxCryptoStatus {
    None,
    HwOk,
    HwKeyMiss,
    HwMicErr,
}

impl From<sys::rs_rx_hw_crypto_status_t> for RxCryptoStatus {
    fn from(val: sys::rs_rx_hw_crypto_status_t) -> Self {
        match val {
            sys::rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_NONE => RxCryptoStatus::None,
            sys::rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK => RxCryptoStatus::HwOk,
            sys::rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS => RxCryptoStatus::HwKeyMiss,
            sys::rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_MIC_ERR => RxCryptoStatus::HwMicErr,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOutcome {
    pub peer_mac: MacAddr,
    pub rate: u32,
    pub flags: u8,
    pub retry_count: u8,
    pub acked: bool,
    pub tx_ctx: usize,
}

impl From<&sys::rs_tx_status_t> for TxOutcome {
    fn from(s: &sys::rs_tx_status_t) -> Self {
        Self {
            peer_mac: s.peer_mac,
            rate: s.rate,
            flags: s.flags,
            retry_count: s.retry_count,
            acked: s.acked,
            tx_ctx: s.tx_ctx as usize,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateDecision {
    pub phy_rate: u32,
    pub ht40: bool,
    pub sgi: bool,
    pub mcs: Option<u8>,
}

impl Default for RateDecision {
    fn default() -> Self {
        Self {
            phy_rate: 0x0b, /* 6 Mbps OFDM baseline */
            ht40: false,
            sgi: false,
            mcs: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxFrameMeta {
    pub rssi: i8,
    pub rate: u8,
    pub mcs: u8,
    pub sig_mode: u8,
    pub cwb: bool,
    pub sgi: bool,
    pub channel: u8,
    pub secondary_channel: u8,
    pub filter_match: u8,
    pub timestamp_us: u32,
    pub hw_crypto: RxCryptoStatus,
}

#[derive(Debug, Clone, Copy)]
pub struct TxFrameRequest<'a> {
    pub payload: &'a [u8],
    pub rate: u32,
    pub flags: u8,
    pub crypto_key_slot: u8,
    pub tid: u8,
    pub tx_retries_limit: u8,
    pub tx_ctx: usize,
}

/// Hardware or software peer key material zeroised automatically on drop.
#[derive(Debug)]
pub struct PeerKeyInfo {
    pub slot: u8,
    pub cipher: KeyCipher,
    pub key: [u8; 16],
    pub pn: u64,
    pub is_pairwise: bool,
}

impl Drop for PeerKeyInfo {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.key);
        self.pn = 0;
    }
}

#[derive(Debug, Clone)]
pub struct OpenMacConfig {
    pub mode: OperatingMode,
    pub channel: u8,
    pub bandwidth: ChannelBandwidth,
    pub ht_enabled: bool,
    pub ampdu_enabled: bool,
    pub hw_crypto_enabled: bool,

    pub sta_ssid: [u8; 32],
    pub sta_ssid_len: usize,
    pub sta_passphrase: [u8; 64],
    pub sta_passphrase_len: usize,
    pub sta_bssid: MacAddr,
    pub sta_bssid_set: bool,
    pub sta_auth_mode: AuthMode,
    pub sta_pmf_capable: bool,
    pub sta_pmf_required: bool,
    pub sta_auto_connect: bool,

    pub ap_ssid: [u8; 32],
    pub ap_ssid_len: usize,
    pub ap_passphrase: [u8; 64],
    pub ap_passphrase_len: usize,
    pub ap_auth_mode: AuthMode,
    pub ap_beacon_interval_tu: u16,
    pub ap_max_connections: u8,
    pub ap_ssid_hidden: bool,

    pub mesh_id: [u8; 32],
    pub mesh_id_len: usize,
    pub mesh_passphrase: [u8; 64],
    pub mesh_passphrase_len: usize,
    pub mesh_sae_enable: bool,
    pub mesh_h2e_enable: bool,
    pub mesh_pmf_enable: bool,
    pub mesh_beacon_interval_tu: u16,
    pub mesh_is_root: bool,
}

impl Drop for OpenMacConfig {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.sta_passphrase);
        ffi::zeroize_bytes(&mut self.ap_passphrase);
        ffi::zeroize_bytes(&mut self.mesh_passphrase);
    }
}

impl Default for OpenMacConfig {
    fn default() -> Self {
        Self {
            mode: OperatingMode::Mesh,
            channel: 1,
            bandwidth: ChannelBandwidth::Bw20,
            ht_enabled: true,
            ampdu_enabled: true,
            hw_crypto_enabled: true,
            sta_ssid: [0; 32],
            sta_ssid_len: 0,
            sta_passphrase: [0; 64],
            sta_passphrase_len: 0,
            sta_bssid: ZERO_MAC,
            sta_bssid_set: false,
            sta_auth_mode: AuthMode::Open,
            sta_pmf_capable: true,
            sta_pmf_required: false,
            sta_auto_connect: false,
            ap_ssid: [0; 32],
            ap_ssid_len: 0,
            ap_passphrase: [0; 64],
            ap_passphrase_len: 0,
            ap_auth_mode: AuthMode::Open,
            ap_beacon_interval_tu: 100,
            ap_max_connections: 8,
            ap_ssid_hidden: false,
            mesh_id: [0; 32],
            mesh_id_len: 0,
            mesh_passphrase: [0; 64],
            mesh_passphrase_len: 0,
            mesh_sae_enable: true,
            mesh_h2e_enable: true,
            mesh_pmf_enable: true,
            mesh_beacon_interval_tu: 100,
            mesh_is_root: false,
        }
    }
}

impl From<&sys::rs_openmac_cfg_t> for OpenMacConfig {
    fn from(c: &sys::rs_openmac_cfg_t) -> Self {
        Self {
            mode: c.mode.into(),
            channel: c.channel.clamp(1, 13),
            bandwidth: c.bandwidth.into(),
            ht_enabled: c.ht_enabled,
            ampdu_enabled: c.ampdu_enabled,
            hw_crypto_enabled: c.hw_crypto_enabled,
            sta_ssid: c.sta_ssid,
            sta_ssid_len: (c.sta_ssid_len as usize).min(32),
            sta_passphrase: c.sta_passphrase,
            sta_passphrase_len: (c.sta_passphrase_len as usize).min(64),
            sta_bssid: c.sta_bssid,
            sta_bssid_set: c.sta_bssid_set,
            sta_auth_mode: c.sta_auth_mode.into(),
            sta_pmf_capable: c.sta_pmf_capable,
            sta_pmf_required: c.sta_pmf_required,
            sta_auto_connect: c.sta_auto_connect,
            ap_ssid: c.ap_ssid,
            ap_ssid_len: (c.ap_ssid_len as usize).min(32),
            ap_passphrase: c.ap_passphrase,
            ap_passphrase_len: (c.ap_passphrase_len as usize).min(64),
            ap_auth_mode: c.ap_auth_mode.into(),
            ap_beacon_interval_tu: c.ap_beacon_interval_tu,
            ap_max_connections: c.ap_max_connections,
            ap_ssid_hidden: c.ap_ssid_hidden,
            mesh_id: c.mesh_id,
            mesh_id_len: (c.mesh_id_len as usize).min(32),
            mesh_passphrase: c.mesh_passphrase,
            mesh_passphrase_len: (c.mesh_passphrase_len as usize).min(64),
            mesh_sae_enable: c.mesh_sae_enable,
            mesh_h2e_enable: c.mesh_h2e_enable,
            mesh_pmf_enable: c.mesh_pmf_enable,
            mesh_beacon_interval_tu: c.mesh_beacon_interval_tu,
            mesh_is_root: c.mesh_is_root,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacCommandKind {
    None,
    SetMode,
    Start,
    Stop,
    StaConnect,
    StaDisconnect,
    ScanStart,
    ScanStop,
    SetChannel,
    DeauthSta,
    UpdateCfg,
}

impl From<sys::rs_mac_cmd_type_t> for MacCommandKind {
    fn from(val: sys::rs_mac_cmd_type_t) -> Self {
        match val {
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_NONE => MacCommandKind::None,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_SET_MODE => MacCommandKind::SetMode,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_START => MacCommandKind::Start,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_STOP => MacCommandKind::Stop,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_STA_CONNECT => MacCommandKind::StaConnect,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_STA_DISCONNECT => MacCommandKind::StaDisconnect,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_SCAN_START => MacCommandKind::ScanStart,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_SCAN_STOP => MacCommandKind::ScanStop,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_SET_CHANNEL => MacCommandKind::SetChannel,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_DEAUTH_STA => MacCommandKind::DeauthSta,
            sys::rs_mac_cmd_type_t::RS_MAC_CMD_UPDATE_CFG => MacCommandKind::UpdateCfg,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacCommand {
    pub kind: MacCommandKind,
    pub mode: OperatingMode,
    pub channel: u8,
    pub bw: ChannelBandwidth,
    pub mac: MacAddr,
    pub reason_code: u16,
    pub active_scan: bool,
}

impl From<&sys::rs_mac_cmd_t> for MacCommand {
    fn from(c: &sys::rs_mac_cmd_t) -> Self {
        Self {
            kind: c.cmd.into(),
            mode: c.mode.into(),
            channel: c.channel,
            bw: c.bw.into(),
            mac: c.mac,
            reason_code: c.reason_code,
            active_scan: c.active_scan,
        }
    }
}

/// Platform abstraction trait implemented by `HardwareBackendIo` on ESP targets and
/// deterministic simulators in `cargo test`.
pub trait MacBackendIo {
    fn now_us(&self) -> i64;
    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()>;

    fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()>;
    fn tx_ampdu_batch(
        &mut self,
        requests: &[TxFrameRequest<'_>],
        tid: u8,
        flags: u8,
        crypto_key_slot: u8,
        rate: u32,
        tx_ctx: usize,
    ) -> Result<(), ()>;

    fn rx_to_netif(&mut self, iface: sys::rs_mac_interface_type_t, eth_frame: &[u8]) -> Result<(), ()>;
    fn mark_iface_up(&mut self, iface: sys::rs_mac_interface_type_t);
    fn mark_iface_down(&mut self, iface: sys::rs_mac_interface_type_t);

    fn change_channel_ex(&mut self, primary_channel: u8, bw: ChannelBandwidth);
    fn set_operating_mode(&mut self, mode: OperatingMode);
    fn filters_set_scanning(&mut self, hw_slot: u8, own_addr: &MacAddr);
    fn filters_set_client(&mut self, hw_slot: u8, own_addr: &MacAddr, bssid: &MacAddr);
    fn filters_set_ap(&mut self, hw_slot: u8, bssid: &MacAddr);
    fn filters_set_mesh(&mut self, hw_slot: u8, own_addr: &MacAddr);

    fn hw_crypto_set_key(
        &mut self,
        slot: u8,
        mac: &MacAddr,
        cipher: KeyCipher,
        key: &[u8; 16],
        is_pairwise: bool,
    ) -> bool;
    fn hw_crypto_clear_key(&mut self, slot: u8);

    fn hw_ba_rx_setup(&mut self, peer_mac: &MacAddr, tid: u8, ssn: u16, win_size: u8) -> bool;
    fn hw_ba_rx_teardown(&mut self, peer_mac: &MacAddr, tid: u8);

    fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr;
    fn post_wifi_event(&mut self, event_id: i32, data: &[u8]);
    fn notify_coex_tbtt(&mut self);
    fn log(&self, level: u8, tag: &str, msg: &str);
}

pub struct HardwareBackendIo;

const IEEE80211_FCS_LEN: usize = 4;

/// Copy an 802.11 MAC frame into a hardware smart frame buffer and append
/// 4 trailing zero bytes reserved for the hardware-computed CRC32 FCS.
unsafe fn populate_smart_frame(
    smart: *mut sys::rs_smart_frame_t,
    req: &TxFrameRequest<'_>,
) -> Result<(), ()> {
    if smart.is_null() || req.payload.is_empty() {
        return Err(());
    }
    let len = req.payload.len();
    let tx_len = len.checked_add(IEEE80211_FCS_LEN).ok_or(())?;
    let cap = (*smart).payload_size;
    if tx_len > cap || (*smart).payload.is_null() {
        return Err(());
    }
    core::ptr::copy_nonoverlapping(req.payload.as_ptr(), (*smart).payload, len);
    core::ptr::write_bytes((*smart).payload.add(len), 0, IEEE80211_FCS_LEN);
    (*smart).payload_length = tx_len;
    (*smart).rate = req.rate;
    (*smart).flags = req.flags;
    (*smart).crypto_key_slot = req.crypto_key_slot;
    (*smart).tid = req.tid;
    (*smart).tx_retries_limit = req.tx_retries_limit;
    (*smart).tx_ctx = req.tx_ctx as *mut core::ffi::c_void;
    Ok(())
}

impl MacBackendIo for HardwareBackendIo {
    fn now_us(&self) -> i64 {
        unsafe { sys::rs_get_time_us() }
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
        let rc = unsafe { sys::rs_crypto_fill_random(out.as_mut_ptr(), out.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        if req.payload.is_empty() {
            return Err(());
        }
        let tx_len = req.payload.len().checked_add(IEEE80211_FCS_LEN).ok_or(())?;
        let smart = unsafe { sys::rs_get_smart_frame(tx_len) };
        if smart.is_null() {
            return Err(());
        }
        unsafe {
            if populate_smart_frame(smart, &req).is_err() {
                sys::rs_recycle_tx_smart_frame(smart);
                return Err(());
            }
            if sys::rs_transmit_80211_frame(smart) {
                Ok(())
            } else {
                sys::rs_recycle_tx_smart_frame(smart);
                Err(())
            }
        }
    }

    fn tx_ampdu_batch(
        &mut self,
        requests: &[TxFrameRequest<'_>],
        tid: u8,
        flags: u8,
        crypto_key_slot: u8,
        rate: u32,
        tx_ctx: usize,
    ) -> Result<(), ()> {
        if requests.is_empty() || requests.len() > RS_AMPDU_MAX_SUBFRAMES_USIZE {
            return Err(());
        }
        let mut batch = sys::rs_tx_ampdu_batch_t {
            frames: [core::ptr::null_mut(); RS_AMPDU_MAX_SUBFRAMES_USIZE],
            count: 0,
            tid,
            flags,
            crypto_key_slot,
            rate,
            tx_ctx: tx_ctx as *mut core::ffi::c_void,
        };

        for (idx, req) in requests.iter().enumerate() {
            let Some(tx_len) = req.payload.len().checked_add(IEEE80211_FCS_LEN) else {
                for j in 0..idx {
                    unsafe { sys::rs_recycle_tx_smart_frame(batch.frames[j]) };
                }
                return Err(());
            };
            let smart = unsafe { sys::rs_get_smart_frame(tx_len) };
            if smart.is_null() {
                for j in 0..idx {
                    unsafe { sys::rs_recycle_tx_smart_frame(batch.frames[j]) };
                }
                return Err(());
            }
            unsafe {
                if populate_smart_frame(smart, req).is_err() {
                    sys::rs_recycle_tx_smart_frame(smart);
                    for j in 0..idx {
                        sys::rs_recycle_tx_smart_frame(batch.frames[j]);
                    }
                    return Err(());
                }
            }
            batch.frames[idx] = smart;
            batch.count += 1;
        }

        if unsafe { sys::rs_transmit_ampdu_batch(&batch) } {
            Ok(())
        } else {
            Err(())
        }
    }

    fn rx_to_netif(&mut self, iface: sys::rs_mac_interface_type_t, eth_frame: &[u8]) -> Result<(), ()> {
        if eth_frame.is_empty() {
            return Err(());
        }
        let buf = unsafe { sys::rs_get_mac_rx_frame(eth_frame.len()) };
        if buf.is_null() {
            return Err(());
        }
        unsafe {
            core::ptr::copy_nonoverlapping(eth_frame.as_ptr(), buf, eth_frame.len());
            sys::rs_rx_mac_frame(iface, buf, eth_frame.len());
        }
        Ok(())
    }

    fn mark_iface_up(&mut self, iface: sys::rs_mac_interface_type_t) {
        unsafe { sys::rs_mark_iface_up(iface) };
    }

    fn mark_iface_down(&mut self, iface: sys::rs_mac_interface_type_t) {
        unsafe { sys::rs_mark_iface_down(iface) };
    }

    fn change_channel_ex(&mut self, primary_channel: u8, bw: ChannelBandwidth) {
        unsafe { sys::rs_change_channel_ex(primary_channel, bw.into()) };
    }

    fn set_operating_mode(&mut self, mode: OperatingMode) {
        unsafe { sys::rs_set_operating_mode(mode.into()) };
    }

    fn filters_set_scanning(&mut self, hw_slot: u8, own_addr: &MacAddr) {
        unsafe { sys::rs_filters_set_scanning(hw_slot, own_addr.as_ptr()) };
    }

    fn filters_set_client(&mut self, hw_slot: u8, own_addr: &MacAddr, bssid: &MacAddr) {
        unsafe {
            sys::rs_filters_set_client_with_bssid(hw_slot, own_addr.as_ptr(), bssid.as_ptr())
        };
    }

    fn filters_set_ap(&mut self, hw_slot: u8, bssid: &MacAddr) {
        unsafe { sys::rs_filters_set_ap_mode(hw_slot, bssid.as_ptr()) };
    }

    fn filters_set_mesh(&mut self, hw_slot: u8, own_addr: &MacAddr) {
        unsafe { sys::rs_filters_set_mesh_mode(hw_slot, own_addr.as_ptr()) };
    }

    fn hw_crypto_set_key(
        &mut self,
        slot: u8,
        mac: &MacAddr,
        cipher: KeyCipher,
        key: &[u8; 16],
        is_pairwise: bool,
    ) -> bool {
        unsafe {
            sys::rs_hw_crypto_set_key(slot, mac.as_ptr(), cipher.into(), key.as_ptr(), is_pairwise)
        }
    }

    fn hw_crypto_clear_key(&mut self, slot: u8) {
        unsafe { sys::rs_hw_crypto_clear_key(slot) };
    }

    fn hw_ba_rx_setup(&mut self, peer_mac: &MacAddr, tid: u8, ssn: u16, win_size: u8) -> bool {
        unsafe { sys::rs_hw_ba_rx_setup(peer_mac.as_ptr(), tid, ssn, win_size) }
    }

    fn hw_ba_rx_teardown(&mut self, peer_mac: &MacAddr, tid: u8) {
        unsafe { sys::rs_hw_ba_rx_teardown(peer_mac.as_ptr(), tid) };
    }

    fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr {
        let mut mac = ZERO_MAC;
        unsafe { sys::rs_get_iface_mac(iface, mac.as_mut_ptr()) };
        mac
    }

    fn post_wifi_event(&mut self, event_id: i32, data: &[u8]) {
        let ptr = if data.is_empty() {
            core::ptr::null()
        } else {
            data.as_ptr() as *const core::ffi::c_void
        };
        unsafe { sys::rs_post_wifi_event(event_id, ptr, data.len()) };
    }

    fn notify_coex_tbtt(&mut self) {
        unsafe { sys::rs_notify_coex_tbtt() };
    }

    fn log(&self, level: u8, tag: &str, msg: &str) {
        ffi::log_msg(level, tag, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_frame_reserves_four_zero_fcs_tail_bytes() {
        let mut buf = [0xAAu8; 64];
        let mut smart = sys::rs_smart_frame_t {
            payload: buf.as_mut_ptr(),
            payload_length: 0,
            payload_size: 32,
            rate: 0,
            flags: 0,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: core::ptr::null_mut(),
        };

        let frame = [0x80u8, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let req = TxFrameRequest {
            payload: &frame,
            rate: 0x0b,
            flags: sys::RS_TX_FLAG_NO_ACK as u8,
            crypto_key_slot: RS_CRYPTO_KEY_SLOT_NONE_U8,
            tid: 0,
            tx_retries_limit: 7,
            tx_ctx: 0x1234,
        };

        unsafe {
            assert!(populate_smart_frame(&mut smart, &req).is_ok());
        }
        assert_eq!(smart.payload_length, frame.len() + 4);
        assert_eq!(&buf[..frame.len()], &frame);
        assert_eq!(&buf[frame.len()..frame.len() + 4], &[0, 0, 0, 0]);
        assert_eq!(smart.rate, 0x0b);
        assert_eq!(smart.flags, sys::RS_TX_FLAG_NO_ACK as u8);
        assert_eq!(smart.tx_ctx as usize, 0x1234);

        // Reject payload when payload + 4-byte FCS exceeds buffer capacity.
        let too_large = [0x55u8; 29];
        let req_overflow = TxFrameRequest {
            payload: &too_large,
            ..req
        };
        unsafe {
            assert!(populate_smart_frame(&mut smart, &req_overflow).is_err());
        }
    }
}
