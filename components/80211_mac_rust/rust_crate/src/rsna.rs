//! WPA2-PSK and WPA3-SAE RSNA 4-way handshake and EAPOL-Key codecs.
//!
//! Pure `#![no_std]`, zero heap allocation, with constant-time MIC verification
//! and automatic RAII zeroisation of all key material.

#![allow(dead_code)]

use crate::crypto::{
    aes_key_unwrap, aes_key_wrap, ct_eq, hmac_sha1_vec, hmac_sha256_vec, pbkdf2_hmac_sha1,
    prf_sha1, sha256_prf, zeroize, CryptoError, Key16, Key32, SaeCommitData, SaeConfirmData,
    SaeContext, SaeState, SecretBytes,
};
use crate::frame::{
    AuthFrame, BufReader, BufWriter, FrameError, RsnIe, SaeCommitFrame, SaeConfirmFrame,
    AKM_PSK, AKM_SAE, CIPHER_BIP_CMAC_128, CIPHER_CCMP_128, EID_RSN, STATUS_ANTI_CLOGGING_TOKEN_REQ,
    STATUS_SUCCESS, STATUS_UNSUPPORTED_GROUP,
};
use crate::types::MacAddr;

pub const EAPOL_PROTO_VER_1: u8 = 1;
pub const EAPOL_PROTO_VER_2: u8 = 2;
pub const EAPOL_TYPE_KEY: u8 = 3;
pub const EAPOL_KEY_DESC_RSN: u8 = 2;

pub const KEY_INFO_DESC_VER_MASK: u16 = 0x0007;
pub const KEY_INFO_DESC_VER_WPA2_AES: u16 = 2;
pub const KEY_INFO_DESC_VER_WPA3_SAE: u16 = 0;
pub const KEY_INFO_PAIRWISE: u16 = 0x0008;
pub const KEY_INFO_INSTALL: u16 = 0x0040;
pub const KEY_INFO_KEY_ACK: u16 = 0x0080;
pub const KEY_INFO_KEY_MIC: u16 = 0x0100;
pub const KEY_INFO_SECURE: u16 = 0x0200;
pub const KEY_INFO_ERROR: u16 = 0x0400;
pub const KEY_INFO_REQUEST: u16 = 0x0800;
pub const KEY_INFO_ENC_KEY_DATA: u16 = 0x1000;

pub const EAPOL_KEY_FIXED_LEN: usize = 95;
pub const EAPOL_HEADER_LEN: usize = 4;
pub const EAPOL_MIC_OFFSET: usize = 81;
pub const EAPOL_MIC_LEN: usize = 16;
pub const EAPOL_MAX_FRAME_LEN: usize = 384;

pub const KDE_EID: u8 = 0xDD;
pub const KDE_OUI_RSN: [u8; 3] = [0x00, 0x0F, 0xAC];
pub const KDE_TYPE_GTK: u8 = 1;
pub const KDE_TYPE_PMKID: u8 = 4;
pub const KDE_TYPE_IGTK: u8 = 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsnaError {
    MalformedFrame,
    BufferTooSmall,
    InvalidState,
    InvalidKeyInfo,
    ReplayDetected,
    MicMismatch,
    DowngradeRejected,
    MissingRequiredKey,
    SaeRejected(u16),
    Crypto(CryptoError),
}

impl From<FrameError> for RsnaError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::BufferTooSmall => RsnaError::BufferTooSmall,
            _ => RsnaError::MalformedFrame,
        }
    }
}

impl From<CryptoError> for RsnaError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::AuthFailed => RsnaError::MicMismatch,
            CryptoError::Replay => RsnaError::ReplayDetected,
            CryptoError::BufferTooSmall => RsnaError::BufferTooSmall,
            other => RsnaError::Crypto(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsnaAkm {
    Wpa2Psk,
    Wpa3Sae,
}

impl RsnaAkm {
    pub const fn expected_desc_version(&self) -> u16 {
        match self {
            Self::Wpa2Psk => KEY_INFO_DESC_VER_WPA2_AES,
            Self::Wpa3Sae => KEY_INFO_DESC_VER_WPA3_SAE,
        }
    }

    pub const fn suite_id(&self) -> u32 {
        match self {
            Self::Wpa2Psk => AKM_PSK,
            Self::Wpa3Sae => AKM_SAE,
        }
    }
}

/// Pairwise Transient Key (KCK || KEK || TK), automatically zeroised on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct Ptk {
    pub kck: Key16,
    pub kek: Key16,
    pub tk: Key16,
}

impl Ptk {
    pub const fn zeroed() -> Self {
        Self {
            kck: Key16::zeroed(),
            kek: Key16::zeroed(),
            tk: Key16::zeroed(),
        }
    }
}

impl core::fmt::Debug for Ptk {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Ptk([REDACTED])")
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct GtkKey {
    pub key_id: u8,
    pub tx: bool,
    pub key: Key16,
}

impl core::fmt::Debug for GtkKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GtkKey")
            .field("key_id", &self.key_id)
            .field("tx", &self.tx)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct IgtkKey {
    pub key_id: u16,
    pub ipn: [u8; 6],
    pub key: Key16,
}

impl core::fmt::Debug for IgtkKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IgtkKey")
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// Fixed-capacity EAPOL-Key wire frame buffer (zero heap allocation).
#[derive(Clone, Debug)]
pub struct EapolFrameBuf {
    pub data: [u8; EAPOL_MAX_FRAME_LEN],
    pub len: usize,
}

impl EapolFrameBuf {
    pub const fn empty() -> Self {
        Self {
            data: [0u8; EAPOL_MAX_FRAME_LEN],
            len: 0,
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Parsed EAPOL-Key frame view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EapolKeyFrame<'a> {
    pub protocol_version: u8,
    pub descriptor_type: u8,
    pub key_info: u16,
    pub key_length: u16,
    pub replay_counter: u64,
    pub key_nonce: [u8; 32],
    pub key_iv: [u8; 16],
    pub key_rsc: [u8; 8],
    pub key_id_reserved: [u8; 8],
    pub key_mic: [u8; 16],
    pub key_data: &'a [u8],
    pub raw_eapol: &'a [u8],
}

impl<'a> EapolKeyFrame<'a> {
    pub const fn desc_version(&self) -> u16 {
        self.key_info & KEY_INFO_DESC_VER_MASK
    }

    pub const fn is_pairwise(&self) -> bool {
        (self.key_info & KEY_INFO_PAIRWISE) != 0
    }

    pub const fn is_install(&self) -> bool {
        (self.key_info & KEY_INFO_INSTALL) != 0
    }

    pub const fn is_ack(&self) -> bool {
        (self.key_info & KEY_INFO_KEY_ACK) != 0
    }

    pub const fn is_mic(&self) -> bool {
        (self.key_info & KEY_INFO_KEY_MIC) != 0
    }

    pub const fn is_secure(&self) -> bool {
        (self.key_info & KEY_INFO_SECURE) != 0
    }

    pub const fn is_enc_key_data(&self) -> bool {
        (self.key_info & KEY_INFO_ENC_KEY_DATA) != 0
    }

    pub fn parse(raw_eapol: &'a [u8]) -> Result<Self, RsnaError> {
        let mut r = BufReader::new(raw_eapol);
        let protocol_version = r.read_u8()?;
        let packet_type = r.read_u8()?;
        let body_len = r.read_be16()? as usize;
        if packet_type != EAPOL_TYPE_KEY || body_len < EAPOL_KEY_FIXED_LEN {
            return Err(RsnaError::MalformedFrame);
        }
        if r.remaining() < body_len {
            return Err(RsnaError::MalformedFrame);
        }
        let total_len = EAPOL_HEADER_LEN + body_len;

        let descriptor_type = r.read_u8()?;
        if descriptor_type != EAPOL_KEY_DESC_RSN {
            return Err(RsnaError::MalformedFrame);
        }
        let key_info = r.read_be16()?;
        let key_length = r.read_be16()?;
        let replay_counter = r.read_be64()?;
        let key_nonce = r.read_array::<32>()?;
        let key_iv = r.read_array::<16>()?;
        let key_rsc = r.read_array::<8>()?;
        let key_id_reserved = r.read_array::<8>()?;
        let key_mic = r.read_array::<16>()?;
        let key_data_len = r.read_be16()? as usize;

        if EAPOL_KEY_FIXED_LEN + key_data_len > body_len {
            return Err(RsnaError::MalformedFrame);
        }
        let key_data = r.read_slice(key_data_len)?;

        Ok(Self {
            protocol_version,
            descriptor_type,
            key_info,
            key_length,
            replay_counter,
            key_nonce,
            key_iv,
            key_rsc,
            key_id_reserved,
            key_mic,
            key_data,
            raw_eapol: &raw_eapol[..total_len],
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EapolKeyBuild<'a> {
    pub protocol_version: u8,
    pub key_info: u16,
    pub key_length: u16,
    pub replay_counter: u64,
    pub key_nonce: [u8; 32],
    pub key_iv: [u8; 16],
    pub key_rsc: [u8; 8],
    pub key_data: &'a [u8],
}

pub fn build_eapol_key_frame(
    params: &EapolKeyBuild<'_>,
    kck_for_mic: Option<(&Key16, RsnaAkm)>,
) -> Result<EapolFrameBuf, RsnaError> {
    let body_len = EAPOL_KEY_FIXED_LEN + params.key_data.len();
    let total_len = EAPOL_HEADER_LEN + body_len;
    if total_len > EAPOL_MAX_FRAME_LEN || params.key_data.len() > u16::MAX as usize {
        return Err(RsnaError::BufferTooSmall);
    }

    let mut out = EapolFrameBuf::empty();
    {
        let mut w = BufWriter::new(&mut out.data);
        w.write_u8(params.protocol_version)?;
        w.write_u8(EAPOL_TYPE_KEY)?;
        w.write_be16(body_len as u16)?;
        w.write_u8(EAPOL_KEY_DESC_RSN)?;
        w.write_be16(params.key_info)?;
        w.write_be16(params.key_length)?;
        w.write_be64(params.replay_counter)?;
        w.write_bytes(&params.key_nonce)?;
        w.write_bytes(&params.key_iv)?;
        w.write_bytes(&params.key_rsc)?;
        w.write_zeros(8)?; // Key ID (reserved)
        w.write_zeros(EAPOL_MIC_LEN)?; // MIC placeholder
        w.write_be16(params.key_data.len() as u16)?;
        w.write_bytes(params.key_data)?;
        out.len = w.len();
    }

    if let Some((kck, akm)) = kck_for_mic {
        let mic = compute_eapol_mic(kck, akm, out.as_slice())?;
        out.data[EAPOL_MIC_OFFSET..EAPOL_MIC_OFFSET + EAPOL_MIC_LEN].copy_from_slice(&mic);
    }

    Ok(out)
}

pub fn compute_eapol_mic(
    kck: &Key16,
    akm: RsnaAkm,
    raw_eapol: &[u8],
) -> Result<[u8; EAPOL_MIC_LEN], RsnaError> {
    if raw_eapol.len() < EAPOL_HEADER_LEN + EAPOL_KEY_FIXED_LEN {
        return Err(RsnaError::MalformedFrame);
    }
    let zero_mic = [0u8; EAPOL_MIC_LEN];
    let prefix = &raw_eapol[..EAPOL_MIC_OFFSET];
    let suffix = &raw_eapol[EAPOL_MIC_OFFSET + EAPOL_MIC_LEN..];

    let mut mic = [0u8; EAPOL_MIC_LEN];
    match akm {
        RsnaAkm::Wpa2Psk => {
            let full = hmac_sha1_vec(kck.as_bytes(), &[prefix, &zero_mic, suffix])?;
            mic.copy_from_slice(&full[..EAPOL_MIC_LEN]);
        }
        RsnaAkm::Wpa3Sae => {
            let full = hmac_sha256_vec(kck.as_bytes(), &[prefix, &zero_mic, suffix])?;
            mic.copy_from_slice(&full[..EAPOL_MIC_LEN]);
        }
    }
    Ok(mic)
}

pub fn verify_eapol_mic(
    kck: &Key16,
    akm: RsnaAkm,
    frame: &EapolKeyFrame<'_>,
) -> Result<(), RsnaError> {
    if !frame.is_mic() {
        return Err(RsnaError::InvalidKeyInfo);
    }
    let expected = compute_eapol_mic(kck, akm, frame.raw_eapol)?;
    if !ct_eq(&expected, &frame.key_mic) {
        return Err(RsnaError::MicMismatch);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PMK & PTK Derivation
// ---------------------------------------------------------------------------

pub fn derive_wpa2_pmk(passphrase: &[u8], ssid: &[u8]) -> Result<Key32, RsnaError> {
    if passphrase.len() < 8 || passphrase.len() > 63 || ssid.is_empty() || ssid.len() > 32 {
        return Err(RsnaError::Crypto(CryptoError::InvalidArg));
    }
    let mut pmk = Key32::zeroed();
    pbkdf2_hmac_sha1(passphrase, ssid, 4096, pmk.as_mut_bytes())?;
    Ok(pmk)
}

pub fn derive_ptk(
    pmk: &Key32,
    akm: RsnaAkm,
    aa: &MacAddr,
    spa: &MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Result<Ptk, RsnaError> {
    let mut ctx = SecretBytes::<76>::zeroed();
    if aa < spa {
        ctx.0[..6].copy_from_slice(aa);
        ctx.0[6..12].copy_from_slice(spa);
    } else {
        ctx.0[..6].copy_from_slice(spa);
        ctx.0[6..12].copy_from_slice(aa);
    }
    if anonce < snonce {
        ctx.0[12..44].copy_from_slice(anonce);
        ctx.0[44..76].copy_from_slice(snonce);
    } else {
        ctx.0[12..44].copy_from_slice(snonce);
        ctx.0[44..76].copy_from_slice(anonce);
    }

    let mut raw = SecretBytes::<48>::zeroed();
    match akm {
        RsnaAkm::Wpa2Psk => {
            prf_sha1(pmk.as_bytes(), "Pairwise key expansion", &ctx.0, &mut raw.0)?;
        }
        RsnaAkm::Wpa3Sae => {
            sha256_prf(pmk.as_bytes(), "Pairwise key expansion", &ctx.0, &mut raw.0)?;
        }
    }

    Ok(Ptk {
        kck: Key16::from_slice(&raw.0[0..16])?,
        kek: Key16::from_slice(&raw.0[16..32])?,
        tk: Key16::from_slice(&raw.0[32..48])?,
    })
}

// ---------------------------------------------------------------------------
// EAPOL-Key Key Data & KDE Codec
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub enum KeyDataElement<'a> {
    Gtk(GtkData<'a>),
    Igtk(IgtkData<'a>),
    Pmkid(&'a [u8]),
    Rsn(&'a [u8]),
    Other { id: u8, val: &'a [u8] },
}

#[derive(Clone, Copy)]
pub struct GtkData<'a> {
    pub key_id: u8,
    pub tx: bool,
    pub key: &'a [u8],
}

#[derive(Clone, Copy)]
pub struct IgtkData<'a> {
    pub key_id: u16,
    pub ipn: [u8; 6],
    pub key: &'a [u8],
}

pub struct KdeIter<'a> {
    buf: &'a [u8],
    pos: usize,
    err: bool,
}

impl<'a> KdeIter<'a> {
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            buf: data,
            pos: 0,
            err: false,
        }
    }

    pub const fn has_error(&self) -> bool {
        self.err
    }

    pub fn next_kde(&mut self) -> Option<KeyDataElement<'a>> {
        while self.pos < self.buf.len() {
            let id = self.buf[self.pos];
            // IEEE 802.11-2020 §12.7.2: 0xDD with zero length or trailing 0x00 is padding
            if id == KDE_EID && self.pos + 1 < self.buf.len() && self.buf[self.pos + 1] == 0 {
                return None;
            }
            if self.pos + 1 >= self.buf.len() {
                // Single trailing padding byte 0x00 is allowed
                if id == 0 {
                    return None;
                }
                self.err = true;
                return None;
            }
            let len = self.buf[self.pos + 1] as usize;
            if self.pos + 2 + len > self.buf.len() {
                self.err = true;
                return None;
            }
            let val = &self.buf[self.pos + 2..self.pos + 2 + len];
            self.pos += 2 + len;

            if id == EID_RSN {
                return Some(KeyDataElement::Rsn(val));
            }
            if id == KDE_EID && val.len() >= 4 && val[..3] == KDE_OUI_RSN {
                let dtype = val[3];
                let payload = &val[4..];
                match dtype {
                    KDE_TYPE_GTK if payload.len() >= 18 => {
                        let key_id = payload[0] & 0x03;
                        let tx = (payload[0] & 0x04) != 0;
                        return Some(KeyDataElement::Gtk(GtkData {
                            key_id,
                            tx,
                            key: &payload[2..18],
                        }));
                    }
                    KDE_TYPE_IGTK if payload.len() >= 24 => {
                        let key_id = u16::from_le_bytes([payload[0], payload[1]]);
                        let mut ipn = [0u8; 6];
                        ipn.copy_from_slice(&payload[2..8]);
                        return Some(KeyDataElement::Igtk(IgtkData {
                            key_id,
                            ipn,
                            key: &payload[8..24],
                        }));
                    }
                    KDE_TYPE_PMKID if payload.len() == 16 => {
                        return Some(KeyDataElement::Pmkid(payload));
                    }
                    _ => return Some(KeyDataElement::Other { id, val }),
                }
            }
            return Some(KeyDataElement::Other { id, val });
        }
        None
    }
}

pub fn write_gtk_kde(w: &mut BufWriter<'_>, gtk: &GtkKey) -> Result<(), RsnaError> {
    w.write_u8(KDE_EID)?;
    w.write_u8(22)?; // OUI(3) + type(1) + flags(1) + reserved(1) + key(16)
    w.write_bytes(&KDE_OUI_RSN)?;
    w.write_u8(KDE_TYPE_GTK)?;
    w.write_u8((gtk.key_id & 0x03) | if gtk.tx { 0x04 } else { 0 })?;
    w.write_u8(0)?;
    w.write_bytes(gtk.key.as_bytes())?;
    Ok(())
}

pub fn write_igtk_kde(w: &mut BufWriter<'_>, igtk: &IgtkKey) -> Result<(), RsnaError> {
    w.write_u8(KDE_EID)?;
    w.write_u8(28)?; // OUI(3) + type(1) + key_id(2) + ipn(6) + key(16)
    w.write_bytes(&KDE_OUI_RSN)?;
    w.write_u8(KDE_TYPE_IGTK)?;
    w.write_le16(igtk.key_id)?;
    w.write_bytes(&igtk.ipn)?;
    w.write_bytes(igtk.key.as_bytes())?;
    Ok(())
}

pub fn write_pmkid_kde(w: &mut BufWriter<'_>, pmkid: &[u8; 16]) -> Result<(), RsnaError> {
    w.write_u8(KDE_EID)?;
    w.write_u8(20)?;
    w.write_bytes(&KDE_OUI_RSN)?;
    w.write_u8(KDE_TYPE_PMKID)?;
    w.write_bytes(pmkid)?;
    Ok(())
}

fn pad_and_wrap_key_data(
    kek: &Key16,
    plain_kd: &[u8],
    wrapped_out: &mut [u8],
) -> Result<usize, RsnaError> {
    let mut padded = SecretBytes::<256>::zeroed();
    if plain_kd.len() > padded.0.len() - 8 {
        return Err(RsnaError::BufferTooSmall);
    }
    padded.0[..plain_kd.len()].copy_from_slice(plain_kd);
    let mut len = plain_kd.len();
    if len < 16 || !len.is_multiple_of(8) {
        padded.0[len] = KDE_EID;
        len += 1;
        while len < 16 || !len.is_multiple_of(8) {
            padded.0[len] = 0;
            len += 1;
        }
    }
    let out_len = aes_key_wrap(kek.as_bytes(), &padded.0[..len], wrapped_out)?;
    Ok(out_len)
}

// ---------------------------------------------------------------------------
// STA (Supplicant) 4-Way & Group Key Handshake State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaRsnaState {
    Idle,
    SentM2,
    Established,
}

#[derive(Debug)]
pub enum StaRsnaOutput {
    SendM2 {
        frame: EapolFrameBuf,
    },
    SendM4AndInstall {
        frame: EapolFrameBuf,
        ptk: Ptk,
        gtk: GtkKey,
        igtk: Option<IgtkKey>,
    },
    SendGroupM2AndUpdate {
        frame: EapolFrameBuf,
        gtk: GtkKey,
    },
}

pub struct StaRsna {
    pub state: StaRsnaState,
    pub akm: RsnaAkm,
    pub own_mac: MacAddr,
    pub bssid: MacAddr,
    pub pmf_required: bool,
    pmk: Key32,
    pmkid: Option<[u8; 16]>,
    rsn_ie_raw: [u8; 128],
    rsn_ie_len: usize,
    anonce: [u8; 32],
    snonce: [u8; 32],
    ptk: Ptk,
    last_rx_replay: Option<u64>,
}

impl Drop for StaRsna {
    fn drop(&mut self) {
        zeroize(&mut self.anonce);
        zeroize(&mut self.snonce);
    }
}

impl StaRsna {
    pub fn new(
        akm: RsnaAkm,
        own_mac: MacAddr,
        bssid: MacAddr,
        pmk: Key32,
        pmkid: Option<[u8; 16]>,
        assoc_rsn_ie_raw: &[u8],
        pmf_required: bool,
    ) -> Result<Self, RsnaError> {
        if assoc_rsn_ie_raw.len() > 128 || assoc_rsn_ie_raw.len() < 4 {
            return Err(RsnaError::BufferTooSmall);
        }
        let mut rsn_ie_raw = [0u8; 128];
        rsn_ie_raw[..assoc_rsn_ie_raw.len()].copy_from_slice(assoc_rsn_ie_raw);
        Ok(Self {
            state: StaRsnaState::Idle,
            akm,
            own_mac,
            bssid,
            pmf_required: pmf_required || akm == RsnaAkm::Wpa3Sae,
            pmk,
            pmkid,
            rsn_ie_raw,
            rsn_ie_len: assoc_rsn_ie_raw.len(),
            anonce: [0u8; 32],
            snonce: [0u8; 32],
            ptk: Ptk::zeroed(),
            last_rx_replay: None,
        })
    }

    fn check_replay(&self, rc: u64) -> Result<(), RsnaError> {
        if let Some(last) = self.last_rx_replay {
            if rc <= last {
                return Err(RsnaError::ReplayDetected);
            }
        }
        Ok(())
    }

    pub fn on_rx_eapol(
        &mut self,
        raw_eapol: &[u8],
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<StaRsnaOutput, RsnaError> {
        let frame = EapolKeyFrame::parse(raw_eapol)?;
        if frame.desc_version() != self.akm.expected_desc_version() {
            return Err(RsnaError::DowngradeRejected);
        }
        self.check_replay(frame.replay_counter)?;

        if !frame.is_pairwise() {
            // Group Key Handshake M1
            if self.state != StaRsnaState::Established
                || !frame.is_ack()
                || !frame.is_mic()
                || !frame.is_secure()
                || !frame.is_enc_key_data()
            {
                return Err(RsnaError::InvalidKeyInfo);
            }
            verify_eapol_mic(&self.ptk.kck, self.akm, &frame)?;
            self.last_rx_replay = Some(frame.replay_counter);

            let mut kd_plain = SecretBytes::<256>::zeroed();
            let kd_len = aes_key_unwrap(self.ptk.kek.as_bytes(), frame.key_data, &mut kd_plain.0)?;
            let mut gtk = None;
            let mut it = KdeIter::new(&kd_plain.0[..kd_len]);
            while let Some(el) = it.next_kde() {
                if let KeyDataElement::Gtk(g) = el {
                    gtk = Some(GtkKey {
                        key_id: g.key_id,
                        tx: g.tx,
                        key: Key16::from_slice(g.key)?,
                    });
                }
            }
            if it.has_error() {
                return Err(RsnaError::MalformedFrame);
            }
            let gtk = gtk.ok_or(RsnaError::MissingRequiredKey)?;
            let m2_info = self.akm.expected_desc_version() | KEY_INFO_KEY_MIC | KEY_INFO_SECURE;
            let reply = build_eapol_key_frame(
                &EapolKeyBuild {
                    protocol_version: frame.protocol_version,
                    key_info: m2_info,
                    key_length: 0,
                    replay_counter: frame.replay_counter,
                    key_nonce: [0u8; 32],
                    key_iv: [0u8; 16],
                    key_rsc: [0u8; 8],
                    key_data: &[],
                },
                Some((&self.ptk.kck, self.akm)),
            )?;
            return Ok(StaRsnaOutput::SendGroupM2AndUpdate { frame: reply, gtk });
        }

        // Pairwise 4-way handshake M1 vs M3
        if !frame.is_ack() {
            return Err(RsnaError::InvalidKeyInfo);
        }

        if !frame.is_mic() && !frame.is_install() {
            // Message 1
            if self.state == StaRsnaState::Idle {
                rng(&mut self.snonce)?;
            }
            self.anonce = frame.key_nonce;
            self.ptk = derive_ptk(
                &self.pmk,
                self.akm,
                &self.bssid,
                &self.own_mac,
                &self.anonce,
                &self.snonce,
            )?;

            let mut kd_buf = [0u8; 160];
            let kd_len = {
                let mut kw = BufWriter::new(&mut kd_buf);
                kw.write_bytes(&self.rsn_ie_raw[..self.rsn_ie_len])?;
                if let Some(pmkid) = self.pmkid {
                    write_pmkid_kde(&mut kw, &pmkid)?;
                }
                kw.len()
            };

            let m2_info = self.akm.expected_desc_version() | KEY_INFO_PAIRWISE | KEY_INFO_KEY_MIC;
            let m2 = build_eapol_key_frame(
                &EapolKeyBuild {
                    protocol_version: frame.protocol_version,
                    key_info: m2_info,
                    key_length: 16,
                    replay_counter: frame.replay_counter,
                    key_nonce: self.snonce,
                    key_iv: [0u8; 16],
                    key_rsc: [0u8; 8],
                    key_data: &kd_buf[..kd_len],
                },
                Some((&self.ptk.kck, self.akm)),
            )?;
            self.last_rx_replay = Some(frame.replay_counter);
            self.state = StaRsnaState::SentM2;
            return Ok(StaRsnaOutput::SendM2 { frame: m2 });
        }

        // Message 3
        if self.state != StaRsnaState::SentM2
            || !frame.is_mic()
            || !frame.is_secure()
            || !frame.is_enc_key_data()
            || !frame.is_install()
        {
            return Err(RsnaError::InvalidKeyInfo);
        }
        if !ct_eq(&frame.key_nonce, &self.anonce) {
            return Err(RsnaError::InvalidKeyInfo);
        }
        verify_eapol_mic(&self.ptk.kck, self.akm, &frame)?;
        self.last_rx_replay = Some(frame.replay_counter);

        let mut kd_plain = SecretBytes::<256>::zeroed();
        let kd_len = aes_key_unwrap(self.ptk.kek.as_bytes(), frame.key_data, &mut kd_plain.0)?;

        let mut gtk: Option<GtkKey> = None;
        let mut igtk: Option<IgtkKey> = None;
        let mut saw_rsn = false;

        let mut it = KdeIter::new(&kd_plain.0[..kd_len]);
        while let Some(el) = it.next_kde() {
            match el {
                KeyDataElement::Rsn(rsn_val) => {
                    let parsed_rsn = RsnIe::parse(rsn_val)?;
                    if !parsed_rsn.contains_akm(self.akm.suite_id())
                        || !parsed_rsn.contains_pairwise(CIPHER_CCMP_128)
                    {
                        return Err(RsnaError::DowngradeRejected);
                    }
                    if self.akm == RsnaAkm::Wpa3Sae && (!parsed_rsn.mfpc() || !parsed_rsn.mfpr()) {
                        return Err(RsnaError::DowngradeRejected);
                    }
                    saw_rsn = true;
                }
                KeyDataElement::Gtk(g) => {
                    gtk = Some(GtkKey {
                        key_id: g.key_id,
                        tx: g.tx,
                        key: Key16::from_slice(g.key)?,
                    });
                }
                KeyDataElement::Igtk(i) => {
                    igtk = Some(IgtkKey {
                        key_id: i.key_id,
                        ipn: i.ipn,
                        key: Key16::from_slice(i.key)?,
                    });
                }
                _ => {}
            }
        }
        if it.has_error() || !saw_rsn {
            return Err(RsnaError::DowngradeRejected);
        }
        let gtk = gtk.ok_or(RsnaError::MissingRequiredKey)?;
        if self.pmf_required && igtk.is_none() {
            return Err(RsnaError::MissingRequiredKey);
        }

        let m4_info = self.akm.expected_desc_version()
            | KEY_INFO_PAIRWISE
            | KEY_INFO_KEY_MIC
            | KEY_INFO_SECURE;
        let m4 = build_eapol_key_frame(
            &EapolKeyBuild {
                protocol_version: frame.protocol_version,
                key_info: m4_info,
                key_length: 0,
                replay_counter: frame.replay_counter,
                key_nonce: [0u8; 32],
                key_iv: [0u8; 16],
                key_rsc: [0u8; 8],
                key_data: &[],
            },
            Some((&self.ptk.kck, self.akm)),
        )?;
        self.state = StaRsnaState::Established;
        Ok(StaRsnaOutput::SendM4AndInstall {
            frame: m4,
            ptk: self.ptk.clone(),
            gtk,
            igtk,
        })
    }
}

// ---------------------------------------------------------------------------
// AP (Authenticator) 4-Way Handshake State Machine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApRsnaState {
    Idle,
    SentM1,
    SentM3,
    Established,
}

#[derive(Debug)]
pub enum ApRsnaOutput {
    SendM3 { frame: EapolFrameBuf },
    Established { ptk: Ptk },
}

pub struct ApRsna {
    pub state: ApRsnaState,
    pub akm: RsnaAkm,
    pub own_mac: MacAddr,
    pub sta_mac: MacAddr,
    pmk: Key32,
    ap_rsn_ie_raw: [u8; 128],
    ap_rsn_ie_len: usize,
    gtk: GtkKey,
    igtk: Option<IgtkKey>,
    anonce: [u8; 32],
    ptk: Ptk,
    replay_counter: u64,
}

impl Drop for ApRsna {
    fn drop(&mut self) {
        zeroize(&mut self.anonce);
    }
}

impl ApRsna {
    pub fn new(
        akm: RsnaAkm,
        own_mac: MacAddr,
        sta_mac: MacAddr,
        pmk: Key32,
        ap_rsn_ie_raw: &[u8],
        gtk: GtkKey,
        igtk: Option<IgtkKey>,
    ) -> Result<Self, RsnaError> {
        if ap_rsn_ie_raw.len() > 128 || ap_rsn_ie_raw.len() < 4 {
            return Err(RsnaError::BufferTooSmall);
        }
        let mut rsn = [0u8; 128];
        rsn[..ap_rsn_ie_raw.len()].copy_from_slice(ap_rsn_ie_raw);
        Ok(Self {
            state: ApRsnaState::Idle,
            akm,
            own_mac,
            sta_mac,
            pmk,
            ap_rsn_ie_raw: rsn,
            ap_rsn_ie_len: ap_rsn_ie_raw.len(),
            gtk,
            igtk,
            anonce: [0u8; 32],
            ptk: Ptk::zeroed(),
            replay_counter: 0,
        })
    }

    pub fn start_4way(
        &mut self,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<EapolFrameBuf, RsnaError> {
        rng(&mut self.anonce)?;
        self.replay_counter += 1;
        let m1_info = self.akm.expected_desc_version() | KEY_INFO_PAIRWISE | KEY_INFO_KEY_ACK;
        let m1 = build_eapol_key_frame(
            &EapolKeyBuild {
                protocol_version: EAPOL_PROTO_VER_2,
                key_info: m1_info,
                key_length: 16,
                replay_counter: self.replay_counter,
                key_nonce: self.anonce,
                key_iv: [0u8; 16],
                key_rsc: [0u8; 8],
                key_data: &[],
            },
            None,
        )?;
        self.state = ApRsnaState::SentM1;
        Ok(m1)
    }

    pub fn on_rx_eapol(&mut self, raw_eapol: &[u8]) -> Result<ApRsnaOutput, RsnaError> {
        let frame = EapolKeyFrame::parse(raw_eapol)?;
        if frame.desc_version() != self.akm.expected_desc_version()
            || !frame.is_pairwise()
            || frame.is_ack()
            || !frame.is_mic()
            || frame.replay_counter != self.replay_counter
        {
            return Err(RsnaError::InvalidKeyInfo);
        }

        match self.state {
            ApRsnaState::SentM1 => {
                let ptk = derive_ptk(
                    &self.pmk,
                    self.akm,
                    &self.own_mac,
                    &self.sta_mac,
                    &self.anonce,
                    &frame.key_nonce,
                )?;
                verify_eapol_mic(&ptk.kck, self.akm, &frame)?;

                // Verify STA RSN IE inside M2 Key Data
                let mut saw_rsn = false;
                let mut it = KdeIter::new(frame.key_data);
                while let Some(el) = it.next_kde() {
                    if let KeyDataElement::Rsn(rsn_val) = el {
                        let parsed = RsnIe::parse(rsn_val)?;
                        if !parsed.contains_akm(self.akm.suite_id())
                            || !parsed.contains_pairwise(CIPHER_CCMP_128)
                        {
                            return Err(RsnaError::DowngradeRejected);
                        }
                        if self.akm == RsnaAkm::Wpa3Sae && (!parsed.mfpc() || !parsed.mfpr()) {
                            return Err(RsnaError::DowngradeRejected);
                        }
                        saw_rsn = true;
                    }
                }
                if it.has_error() || !saw_rsn {
                    return Err(RsnaError::DowngradeRejected);
                }
                self.ptk = ptk;

                // Build encrypted Key Data for M3: AP RSN IE + GTK KDE + optional IGTK KDE
                let mut plain_kd = SecretBytes::<240>::zeroed();
                let plain_len = {
                    let mut kw = BufWriter::new(&mut plain_kd.0);
                    kw.write_bytes(&self.ap_rsn_ie_raw[..self.ap_rsn_ie_len])?;
                    write_gtk_kde(&mut kw, &self.gtk)?;
                    if let Some(ref igtk) = self.igtk {
                        write_igtk_kde(&mut kw, igtk)?;
                    }
                    kw.len()
                };
                let mut wrapped_kd = [0u8; 256];
                let wrapped_len =
                    pad_and_wrap_key_data(&self.ptk.kek, &plain_kd.0[..plain_len], &mut wrapped_kd)?;

                self.replay_counter += 1;
                let m3_info = self.akm.expected_desc_version()
                    | KEY_INFO_PAIRWISE
                    | KEY_INFO_INSTALL
                    | KEY_INFO_KEY_ACK
                    | KEY_INFO_KEY_MIC
                    | KEY_INFO_SECURE
                    | KEY_INFO_ENC_KEY_DATA;
                let m3 = build_eapol_key_frame(
                    &EapolKeyBuild {
                        protocol_version: EAPOL_PROTO_VER_2,
                        key_info: m3_info,
                        key_length: 16,
                        replay_counter: self.replay_counter,
                        key_nonce: self.anonce,
                        key_iv: [0u8; 16],
                        key_rsc: [0u8; 8],
                        key_data: &wrapped_kd[..wrapped_len],
                    },
                    Some((&self.ptk.kck, self.akm)),
                )?;
                self.state = ApRsnaState::SentM3;
                Ok(ApRsnaOutput::SendM3 { frame: m3 })
            }
            ApRsnaState::SentM3 => {
                if !frame.is_secure() {
                    return Err(RsnaError::InvalidKeyInfo);
                }
                verify_eapol_mic(&self.ptk.kck, self.akm, &frame)?;
                self.state = ApRsnaState::Established;
                Ok(ApRsnaOutput::Established {
                    ptk: self.ptk.clone(),
                })
            }
            _ => Err(RsnaError::InvalidState),
        }
    }
}

// ---------------------------------------------------------------------------
// WPA3-SAE STA Handshake Coordinator (SAE Group 19 + Mandatory PMF + 4-Way)
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum Wpa3AuthAction {
    SendSaeCommit(SaeCommitFrame),
    SendSaeConfirm(SaeConfirmFrame),
    SaeAccepted { pmkid: [u8; 16] },
}

pub struct Wpa3SaeSta {
    pub own_mac: MacAddr,
    pub bssid: MacAddr,
    pub sae: SaeContext,
    pub rsna: Option<StaRsna>,
}

impl Wpa3SaeSta {
    pub fn new(own_mac: MacAddr, bssid: MacAddr) -> Self {
        Self {
            own_mac,
            bssid,
            sae: SaeContext::new(),
            rsna: None,
        }
    }

    pub fn start_sae(
        &mut self,
        passphrase: &[u8],
        ssid: &[u8],
        use_h2e: bool,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<SaeCommitFrame, RsnaError> {
        let cmt = self.sae.prepare_commit(
            &self.own_mac,
            &self.bssid,
            passphrase,
            ssid,
            use_h2e,
            rng,
        )?;
        Ok(Self::to_wire_commit(&cmt))
    }

    fn to_wire_commit(c: &SaeCommitData) -> SaeCommitFrame {
        SaeCommitFrame {
            status_code: c.status_code,
            group: c.group,
            is_h2e: c.is_h2e,
            token_len: c.token_len,
            token: c.token,
            has_scalar_elem: c.has_scalar_elem,
            scalar: c.scalar,
            element: c.element,
            rejected_groups_count: 0,
            rejected_groups: [0; 8],
        }
    }

    fn to_crypto_commit(c: &SaeCommitFrame) -> SaeCommitData {
        SaeCommitData {
            status_code: c.status_code,
            group: c.group,
            is_h2e: c.is_h2e,
            token_len: c.token_len,
            token: c.token,
            has_scalar_elem: c.has_scalar_elem,
            scalar: c.scalar,
            element: c.element,
        }
    }

    pub fn on_rx_auth_body(&mut self, body: &[u8]) -> Result<Wpa3AuthAction, RsnaError> {
        let auth = AuthFrame::parse_body(body)?;
        match auth {
            AuthFrame::SaeCommit(c) => {
                if c.status_code == STATUS_ANTI_CLOGGING_TOKEN_REQ && c.token_len > 0 {
                    let retry = self.sae.export_commit(Some(&c.token[..c.token_len as usize]))?;
                    return Ok(Wpa3AuthAction::SendSaeCommit(Self::to_wire_commit(&retry)));
                }
                if c.status_code == STATUS_UNSUPPORTED_GROUP
                    || (c.status_code != STATUS_SUCCESS && c.status_code != 126)
                {
                    return Err(RsnaError::SaeRejected(c.status_code));
                }
                let (st, res) = self.sae.process_commit(&Self::to_crypto_commit(&c));
                if st != STATUS_SUCCESS || res.is_err() {
                    return Err(RsnaError::SaeRejected(st));
                }
                let cfm = self.sae.build_confirm(false)?;
                Ok(Wpa3AuthAction::SendSaeConfirm(SaeConfirmFrame {
                    status_code: cfm.status_code,
                    send_confirm: cfm.send_confirm,
                    confirm: cfm.confirm,
                }))
            }
            AuthFrame::SaeConfirm(c) => {
                self.sae.verify_confirm(&SaeConfirmData {
                    status_code: c.status_code,
                    send_confirm: c.send_confirm,
                    confirm: c.confirm,
                })?;
                if self.sae.state != SaeState::Accepted {
                    return Err(RsnaError::InvalidState);
                }
                self.init_4way()?;
                Ok(Wpa3AuthAction::SaeAccepted {
                    pmkid: self.sae.pmkid,
                })
            }
            AuthFrame::Open { .. } => Err(RsnaError::DowngradeRejected),
        }
    }

    pub fn assoc_rsn_ie(&self) -> RsnIe {
        let pmkid = if self.sae.state == SaeState::Accepted {
            Some(self.sae.pmkid)
        } else {
            None
        };
        let mut rsn = RsnIe::wpa3_sae(pmkid);
        rsn.group_mgmt_cipher = Some(CIPHER_BIP_CMAC_128);
        rsn
    }

    fn init_4way(&mut self) -> Result<(), RsnaError> {
        let mut rsn_buf = [0u8; 128];
        let rsn_len = {
            let mut w = BufWriter::new(&mut rsn_buf);
            self.assoc_rsn_ie().write(&mut w)?;
            w.len()
        };
        let sta_rsna = StaRsna::new(
            RsnaAkm::Wpa3Sae,
            self.own_mac,
            self.bssid,
            self.sae.pmk.clone(),
            Some(self.sae.pmkid),
            &rsn_buf[..rsn_len],
            true,
        )?;
        self.rsna = Some(sta_rsna);
        Ok(())
    }

    pub fn on_rx_eapol(
        &mut self,
        raw_eapol: &[u8],
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<StaRsnaOutput, RsnaError> {
        let rsna = self.rsna.as_mut().ok_or(RsnaError::InvalidState)?;
        rsna.on_rx_eapol(raw_eapol, rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{MacHeader, RSN_CAP_MFPC, RSN_CAP_MFPR};

    fn test_rng(seed: &mut u64) -> impl FnMut(&mut [u8]) -> Result<(), CryptoError> + '_ {
        move |out: &mut [u8]| {
            for b in out.iter_mut() {
                *seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                *b = (*seed >> 33) as u8;
            }
            Ok(())
        }
    }

    fn encode_rsn(rsn: &RsnIe) -> ([u8; 128], usize) {
        let mut buf = [0u8; 128];
        let mut w = BufWriter::new(&mut buf);
        rsn.write(&mut w).unwrap();
        let len = w.len();
        (buf, len)
    }

    #[test]
    fn wpa2_psk_sta_ap_4way_and_group_rekey() {
        let ap_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let sta_mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
        let pmk = derive_wpa2_pmk(b"supersecretpass", b"jupiter-home").unwrap();

        let rsn = RsnIe::wpa2_psk(true, false);
        let (rsn_raw, rsn_len) = encode_rsn(&rsn);

        let gtk = GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::new([0xAA; 16]),
        };
        let igtk = IgtkKey {
            key_id: 4,
            ipn: [1, 0, 0, 0, 0, 0],
            key: Key16::new([0xBB; 16]),
        };

        let mut ap = ApRsna::new(
            RsnaAkm::Wpa2Psk,
            ap_mac,
            sta_mac,
            pmk.clone(),
            &rsn_raw[..rsn_len],
            gtk.clone(),
            Some(igtk.clone()),
        )
        .unwrap();

        let mut sta = StaRsna::new(
            RsnaAkm::Wpa2Psk,
            sta_mac,
            ap_mac,
            pmk,
            None,
            &rsn_raw[..rsn_len],
            false,
        )
        .unwrap();

        let mut seed_ap = 0x1020_3040_5060_7080u64;
        let mut seed_sta = 0x8070_6050_4030_2010u64;

        let m1 = ap.start_4way(&mut test_rng(&mut seed_ap)).unwrap();
        let m2 = match sta.on_rx_eapol(m1.as_slice(), &mut test_rng(&mut seed_sta)).unwrap() {
            StaRsnaOutput::SendM2 { frame } => frame,
            _ => panic!("expected M2"),
        };

        // Replaying M1 must be rejected
        assert_eq!(
            sta.on_rx_eapol(m1.as_slice(), &mut test_rng(&mut seed_sta))
                .unwrap_err(),
            RsnaError::ReplayDetected
        );

        let m3 = match ap.on_rx_eapol(m2.as_slice()).unwrap() {
            ApRsnaOutput::SendM3 { frame } => frame,
            _ => panic!("expected M3"),
        };
        let (m4, sta_ptk, sta_gtk, sta_igtk) =
            match sta.on_rx_eapol(m3.as_slice(), &mut test_rng(&mut seed_sta)).unwrap() {
                StaRsnaOutput::SendM4AndInstall {
                    frame,
                    ptk,
                    gtk,
                    igtk,
                } => (frame, ptk, gtk, igtk),
                _ => panic!("expected M4"),
            };
        let ap_ptk = match ap.on_rx_eapol(m4.as_slice()).unwrap() {
            ApRsnaOutput::Established { ptk } => ptk,
            _ => panic!("expected Established"),
        };

        assert_eq!(sta_ptk, ap_ptk);
        assert_eq!(sta_gtk, gtk);
        assert_eq!(sta_igtk.unwrap(), igtk);

        // Group Key Handshake M1 -> M2
        let new_gtk = GtkKey {
            key_id: 2,
            tx: false,
            key: Key16::new([0xEF; 16]),
        };
        let mut gkd = [0u8; 32];
        let gkd_len = {
            let mut w = BufWriter::new(&mut gkd);
            write_gtk_kde(&mut w, &new_gtk).unwrap();
            w.len()
        };
        let mut gkd_wrapped = [0u8; 40];
        let gkd_wrapped_len =
            pad_and_wrap_key_data(&ap_ptk.kek, &gkd[..gkd_len], &mut gkd_wrapped).unwrap();
        let gm1 = build_eapol_key_frame(
            &EapolKeyBuild {
                protocol_version: EAPOL_PROTO_VER_2,
                key_info: KEY_INFO_DESC_VER_WPA2_AES
                    | KEY_INFO_KEY_ACK
                    | KEY_INFO_KEY_MIC
                    | KEY_INFO_SECURE
                    | KEY_INFO_ENC_KEY_DATA,
                key_length: 0,
                replay_counter: 10,
                key_nonce: [0u8; 32],
                key_iv: [0u8; 16],
                key_rsc: [0u8; 8],
                key_data: &gkd_wrapped[..gkd_wrapped_len],
            },
            Some((&ap_ptk.kck, RsnaAkm::Wpa2Psk)),
        )
        .unwrap();
        let (gm2, rx_gtk) = match sta
            .on_rx_eapol(gm1.as_slice(), &mut test_rng(&mut seed_sta))
            .unwrap()
        {
            StaRsnaOutput::SendGroupM2AndUpdate { frame, gtk } => (frame, gtk),
            _ => panic!("expected Group M2"),
        };
        assert_eq!(rx_gtk, new_gtk);
        let gm2_parsed = EapolKeyFrame::parse(gm2.as_slice()).unwrap();
        verify_eapol_mic(&ap_ptk.kck, RsnaAkm::Wpa2Psk, &gm2_parsed).unwrap();
    }

    #[test]
    fn wpa3_sae_sta_ap_full_handshake_and_downgrade_rejection() {
        let ap_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let sta_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02];
        let pass = b"wpa3-sae-strong-passphrase";
        let ssid = b"jupiter-wpa3";

        let mut sta_ctrl = Wpa3SaeSta::new(sta_mac, ap_mac);
        let mut ap_sae = SaeContext::new();
        let mut seed_sta = 0x1111_2222_3333_4444u64;
        let mut seed_ap = 0x5555_6666_7777_8888u64;

        // 1. SAE Group 19 H2E Commit/Confirm
        let sta_cmt = sta_ctrl
            .start_sae(pass, ssid, true, &mut test_rng(&mut seed_sta))
            .unwrap();
        let ap_cmt_data = ap_sae
            .prepare_commit(&ap_mac, &sta_mac, pass, ssid, true, &mut test_rng(&mut seed_ap))
            .unwrap();
        let (st, res) = ap_sae.process_commit(&SaeCommitData {
            status_code: sta_cmt.status_code,
            group: sta_cmt.group,
            is_h2e: sta_cmt.is_h2e,
            token_len: sta_cmt.token_len,
            token: sta_cmt.token,
            has_scalar_elem: sta_cmt.has_scalar_elem,
            scalar: sta_cmt.scalar,
            element: sta_cmt.element,
        });
        assert_eq!(st, STATUS_SUCCESS);
        res.unwrap();

        let mut wire = [0u8; 256];
        let mut w = BufWriter::new(&mut wire);
        AuthFrame::SaeCommit(SaeCommitFrame {
            status_code: ap_cmt_data.status_code,
            group: ap_cmt_data.group,
            is_h2e: ap_cmt_data.is_h2e,
            token_len: 0,
            token: [0; 64],
            has_scalar_elem: true,
            scalar: ap_cmt_data.scalar,
            element: ap_cmt_data.element,
            rejected_groups_count: 0,
            rejected_groups: [0; 8],
        })
        .build(&mut w, sta_mac, ap_mac, ap_mac, 1)
        .unwrap();
        let (_, hlen) = MacHeader::parse(w.written()).unwrap();

        let sta_cfm = match sta_ctrl.on_rx_auth_body(&w.written()[hlen..]).unwrap() {
            Wpa3AuthAction::SendSaeConfirm(c) => c,
            _ => panic!("expected SAE confirm"),
        };

        let ap_cfm_data = ap_sae.build_confirm(false).unwrap();
        ap_sae
            .verify_confirm(&SaeConfirmData {
                status_code: sta_cfm.status_code,
                send_confirm: sta_cfm.send_confirm,
                confirm: sta_cfm.confirm,
            })
            .unwrap();

        let mut w2 = BufWriter::new(&mut wire);
        AuthFrame::SaeConfirm(SaeConfirmFrame {
            status_code: ap_cfm_data.status_code,
            send_confirm: ap_cfm_data.send_confirm,
            confirm: ap_cfm_data.confirm,
        })
        .build(&mut w2, sta_mac, ap_mac, ap_mac, 2)
        .unwrap();
        let (_, hlen2) = MacHeader::parse(w2.written()).unwrap();
        match sta_ctrl.on_rx_auth_body(&w2.written()[hlen2..]).unwrap() {
            Wpa3AuthAction::SaeAccepted { pmkid } => assert_eq!(pmkid, ap_sae.pmkid),
            _ => panic!("expected SaeAccepted"),
        }

        // Verify mandatory PMF bits in STA Assoc RSN IE
        let rsn = sta_ctrl.assoc_rsn_ie();
        assert_ne!(rsn.rsn_caps & (RSN_CAP_MFPC | RSN_CAP_MFPR), 0);
        assert!(rsn.mfpc() && rsn.mfpr());
        assert_eq!(rsn.group_mgmt_cipher, Some(CIPHER_BIP_CMAC_128));

        // 2. WPA3-SAE 4-Way Handshake (HMAC-SHA256-128 MIC + IGTK)
        let (ap_rsn_raw, ap_rsn_len) = encode_rsn(&RsnIe::wpa3_sae(None));
        let gtk = GtkKey {
            key_id: 2,
            tx: false,
            key: Key16::new([0xCC; 16]),
        };
        let igtk = IgtkKey {
            key_id: 5,
            ipn: [2, 0, 0, 0, 0, 0],
            key: Key16::new([0xDD; 16]),
        };
        let mut ap = ApRsna::new(
            RsnaAkm::Wpa3Sae,
            ap_mac,
            sta_mac,
            ap_sae.pmk.clone(),
            &ap_rsn_raw[..ap_rsn_len],
            gtk.clone(),
            Some(igtk.clone()),
        )
        .unwrap();

        let m1 = ap.start_4way(&mut test_rng(&mut seed_ap)).unwrap();
        let m2 = match sta_ctrl
            .on_rx_eapol(m1.as_slice(), &mut test_rng(&mut seed_sta))
            .unwrap()
        {
            StaRsnaOutput::SendM2 { frame } => frame,
            _ => panic!("expected M2"),
        };
        let m3 = match ap.on_rx_eapol(m2.as_slice()).unwrap() {
            ApRsnaOutput::SendM3 { frame } => frame,
            _ => panic!("expected M3"),
        };
        let (m4, sta_ptk, sta_gtk, sta_igtk) = match sta_ctrl
            .on_rx_eapol(m3.as_slice(), &mut test_rng(&mut seed_sta))
            .unwrap()
        {
            StaRsnaOutput::SendM4AndInstall {
                frame,
                ptk,
                gtk,
                igtk,
            } => (frame, ptk, gtk, igtk),
            _ => panic!("expected M4"),
        };
        let ap_ptk = match ap.on_rx_eapol(m4.as_slice()).unwrap() {
            ApRsnaOutput::Established { ptk } => ptk,
            _ => panic!("expected Established"),
        };

        assert_eq!(sta_ptk, ap_ptk);
        assert_eq!(sta_gtk, gtk);
        assert_eq!(sta_igtk.unwrap(), igtk);

        // Downgrade check: WPA3 STA must reject Open Auth or WPA2 Key Descriptor version 2
        assert_eq!(
            sta_ctrl.on_rx_auth_body(&[0, 0, 1, 0, 0, 0]).unwrap_err(),
            RsnaError::DowngradeRejected
        );
    }
}
