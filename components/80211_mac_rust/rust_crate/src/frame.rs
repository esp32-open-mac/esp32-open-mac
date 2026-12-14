//! IEEE 802.11, 802.11n HT, 802.11s Mesh, Block Ack, and CSA frame codecs.
//!
//! Pure bounds-checked, zero-allocation (`#![no_std]`) parsers and builders.

#![allow(dead_code)]

use crate::types::{MacAddr, ZERO_MAC};

pub const MAC_ADDR_LEN: usize = 6;
pub const SSID_MAX_LEN: usize = 32;
pub const MESH_ID_MAX_LEN: usize = 32;
pub const RATES_MAX_LEN: usize = 8;
pub const EXT_RATES_MAX_LEN: usize = 32;
pub const RSN_MAX_CIPHERS: usize = 4;
pub const RSN_MAX_AKMS: usize = 4;
pub const RSN_MAX_PMKIDS: usize = 2;
pub const PREQ_MAX_TARGETS: usize = 20;
pub const PERR_MAX_DESTS: usize = 19;
pub const PXU_MAX_ADDRS: usize = 32;
pub const SAE_MAX_TOKEN_LEN: usize = 64;
pub const SAE_P256_SCALAR_LEN: usize = 32;
pub const SAE_P256_ELEMENT_LEN: usize = 64;
pub const SAE_CONFIRM_LEN: usize = 32;
pub const MIC_LEN: usize = 16;
pub const CCMP_HDR_LEN: usize = 8;
pub const CCMP_MIC_LEN: usize = 8;
pub const MMIE_LEN: usize = 16;
pub const MMIE_MIC_LEN: usize = 8;
pub const KEY_RSC_LEN: usize = 8;
pub const NONCE_LEN: usize = 32;
pub const KEY_128_LEN: usize = 16;
pub const TIM_MAX_BITMAP_LEN: usize = 251;

// Frame Control types and subtypes
pub const FC_TYPE_MGMT: u8 = 0;
pub const FC_TYPE_CTRL: u8 = 1;
pub const FC_TYPE_DATA: u8 = 2;

pub const FC_STYPE_ASSOC_REQ: u8 = 0;
pub const FC_STYPE_ASSOC_RESP: u8 = 1;
pub const FC_STYPE_REASSOC_REQ: u8 = 2;
pub const FC_STYPE_REASSOC_RESP: u8 = 3;
pub const FC_STYPE_PROBE_REQ: u8 = 4;
pub const FC_STYPE_PROBE_RESP: u8 = 5;
pub const FC_STYPE_BEACON: u8 = 8;
pub const FC_STYPE_DISASSOC: u8 = 10;
pub const FC_STYPE_AUTH: u8 = 11;
pub const FC_STYPE_DEAUTH: u8 = 12;
pub const FC_STYPE_ACTION: u8 = 13;

pub const FC_STYPE_CTRL_BAR: u8 = 8;
pub const FC_STYPE_CTRL_BA: u8 = 9;
pub const FC_STYPE_CTRL_PS_POLL: u8 = 10;
pub const FC_STYPE_CTRL_RTS: u8 = 11;
pub const FC_STYPE_CTRL_CTS: u8 = 12;
pub const FC_STYPE_CTRL_ACK: u8 = 13;

pub const FC_STYPE_DATA: u8 = 0;
pub const FC_STYPE_NULLFUNC: u8 = 4;
pub const FC_STYPE_QOS_DATA: u8 = 8;
pub const FC_STYPE_QOS_NULL: u8 = 12;

// Frame Control bitmasks
pub const FC_PVER_MASK: u16 = 0x0003;
pub const FC_TYPE_MASK: u16 = 0x000C;
pub const FC_STYPE_MASK: u16 = 0x00F0;
pub const FC_TODS: u16 = 0x0100;
pub const FC_FROMDS: u16 = 0x0200;
pub const FC_MOREFRAG: u16 = 0x0400;
pub const FC_RETRY: u16 = 0x0800;
pub const FC_PWRMGT: u16 = 0x1000;
pub const FC_MOREDATA: u16 = 0x2000;
pub const FC_PROTECTED: u16 = 0x4000;
pub const FC_ORDER: u16 = 0x8000;

// QoS Control flags
pub const QOS_TID_MASK: u16 = 0x000F;
pub const QOS_EOSP: u16 = 0x0010;
pub const QOS_ACK_POLICY_MASK: u16 = 0x0060;
pub const QOS_AMSDU_PRESENT: u16 = 0x0080;
pub const QOS_MESH_CTRL_PRESENT: u16 = 0x0100;

// Capability Information bits
pub const CAP_ESS: u16 = 0x0001;
pub const CAP_IBSS: u16 = 0x0002;
pub const CAP_PRIVACY: u16 = 0x0010;
pub const CAP_SHORT_PREAMBLE: u16 = 0x0020;
pub const CAP_SPECTRUM_MGMT: u16 = 0x0100;
pub const CAP_SHORT_SLOT_TIME: u16 = 0x0400;

// Authentication algorithms & status/reason codes
pub const AUTH_ALG_OPEN: u16 = 0;
pub const AUTH_ALG_SAE: u16 = 3;

pub const SAE_SEQ_COMMIT: u16 = 1;
pub const SAE_SEQ_CONFIRM: u16 = 2;

pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_UNSPECIFIED_FAILURE: u16 = 1;
pub const STATUS_ANTI_CLOGGING_TOKEN_REQ: u16 = 76;
pub const STATUS_UNSUPPORTED_GROUP: u16 = 77;
pub const STATUS_UNKNOWN_PASSWORD_ID: u16 = 123;
pub const STATUS_SAE_HASH_TO_ELEMENT: u16 = 126;

pub const REASON_UNSPECIFIED: u16 = 1;
pub const REASON_PREV_AUTH_NOT_VALID: u16 = 2;
pub const REASON_DEAUTH_LEAVING: u16 = 3;
pub const REASON_DISASSOC_INACTIVITY: u16 = 4;
pub const REASON_CLASS2_FRAME_FROM_NONAUTH: u16 = 6;
pub const REASON_CLASS3_FRAME_FROM_NONASSOC: u16 = 7;
pub const REASON_INVALID_IE: u16 = 13;
pub const REASON_MIC_FAILURE: u16 = 14;
pub const REASON_4WAY_HANDSHAKE_TIMEOUT: u16 = 15;
pub const REASON_MESH_PEERING_CANCELLED: u16 = 52;
pub const REASON_MESH_MAX_PEERS: u16 = 53;
pub const REASON_MESH_CONFIG_POLICY: u16 = 54;
pub const REASON_MESH_CLOSE_RCVD: u16 = 55;
pub const REASON_MESH_MAX_RETRIES: u16 = 56;
pub const REASON_MESH_CONFIRM_TIMEOUT: u16 = 57;
pub const REASON_MESH_INVALID_GTK: u16 = 58;
pub const REASON_MESH_INCONSISTENT_PARAMS: u16 = 59;
pub const REASON_MESH_INVALID_SECURITY_CAP: u16 = 60;
pub const REASON_MESH_NO_FORWARDING_PATH: u16 = 62;

// Action categories and codes
pub const ACTION_CAT_SPECTRUM_MGMT: u8 = 0;
pub const ACTION_CAT_BLOCK_ACK: u8 = 3;
pub const ACTION_CAT_MESH: u8 = 13;
pub const ACTION_CAT_SELF_PROTECTED: u8 = 15;

pub const ACTION_SPECTRUM_CSA: u8 = 4;

pub const ACTION_BA_ADDBA_REQ: u8 = 0;
pub const ACTION_BA_ADDBA_RESP: u8 = 1;
pub const ACTION_BA_DELBA: u8 = 2;

pub const ACTION_MESH_LINK_METRIC: u8 = 0;
pub const ACTION_MESH_HWMP_PATH_SEL: u8 = 1;
pub const ACTION_MESH_PROXY_UPDATE: u8 = 2;
pub const ACTION_MESH_PROXY_UPDATE_CONFIRM: u8 = 3;
pub const ACTION_MESH_CSA: u8 = 4;

pub const ACTION_PEERING_OPEN: u8 = 1;
pub const ACTION_PEERING_CONFIRM: u8 = 2;
pub const ACTION_PEERING_CLOSE: u8 = 3;

// Information Element IDs
pub const EID_SSID: u8 = 0;
pub const EID_SUPP_RATES: u8 = 1;
pub const EID_DS_PARAMS: u8 = 3;
pub const EID_TIM: u8 = 5;
pub const EID_CSA: u8 = 37;
pub const EID_HT_CAP: u8 = 45;
pub const EID_RSN: u8 = 48;
pub const EID_EXT_SUPP_RATES: u8 = 50;
pub const EID_EXT_CSA: u8 = 60;
pub const EID_HT_OP: u8 = 61;
pub const EID_MMIE: u8 = 76;
pub const EID_MESH_CONFIG: u8 = 113;
pub const EID_MESH_ID: u8 = 114;
pub const EID_MPM: u8 = 117;
pub const EID_MESH_CSA_PARAMS: u8 = 118;
pub const EID_RANN: u8 = 126;
pub const EID_PREQ: u8 = 130;
pub const EID_PREP: u8 = 131;
pub const EID_PERR: u8 = 132;
pub const EID_PXU: u8 = 137;
pub const EID_PXUC: u8 = 138;
pub const EID_AMPE: u8 = 139;
pub const EID_MIC: u8 = 140;
pub const EID_RSNX: u8 = 244;
pub const EID_EXTENSION: u8 = 255;

// Element ID Extensions (EID 255)
pub const EID_EXT_PASSWORD_ID: u8 = 33;
pub const EID_EXT_REJECTED_GROUPS: u8 = 92;
pub const EID_EXT_ANTI_CLOGGING_TOKEN: u8 = 93;
pub const EID_EXT_AKM_SUITE_SELECTOR: u8 = 114;

// RSN Cipher / AKM / KDE Suite Selectors (big-endian 32-bit wire format)
pub const CIPHER_TKIP: u32 = 0x000F_AC02;
pub const CIPHER_CCMP_128: u32 = 0x000F_AC04;
pub const CIPHER_BIP_CMAC_128: u32 = 0x000F_AC06;

pub const AKM_8021X: u32 = 0x000F_AC01;
pub const AKM_PSK: u32 = 0x000F_AC02;
pub const AKM_PSK_SHA256: u32 = 0x000F_AC06;
pub const AKM_SAE: u32 = 0x000F_AC08;

pub const RSN_CAP_MFPR: u16 = 0x0040;
pub const RSN_CAP_MFPC: u16 = 0x0080;

// RSNX bit 5 (octet 0 bit 5 = 0x20): SAE Hash-to-Element
pub const RSNX_CAP_SAE_H2E: u8 = 0x20;

// Mesh Configuration IE constants
pub const MESH_CFG_PATH_SEL_HWMP: u8 = 1;
pub const MESH_CFG_METRIC_AIRTIME: u8 = 1;
pub const MESH_CFG_CONGESTION_NONE: u8 = 0;
pub const MESH_CFG_SYNC_NEIGHBOR_OFFSET: u8 = 1;
pub const MESH_CFG_AUTH_NONE: u8 = 0;
pub const MESH_CFG_AUTH_SAE: u8 = 1;
pub const MESH_CFG_CAP_ACCEPT_PEERINGS: u8 = 0x01;
pub const MESH_CFG_CAP_FORWARDING: u8 = 0x08;

pub const MESH_MPM_PROTO_MPM: u16 = 0x0000;
pub const MESH_MPM_PROTO_AMPE: u16 = 0x0001;

// HWMP IE flags
pub const PREQ_FLAG_GATE: u8 = 0x01;
pub const PREQ_FLAG_ADDR_MODE: u8 = 0x02;
pub const PREQ_FLAG_PROACTIVE_PREP: u8 = 0x04;
pub const PREQ_FLAG_AE: u8 = 0x40;
pub const PREQ_TARGET_FLAG_TO: u8 = 0x01;
pub const PREQ_TARGET_FLAG_USN: u8 = 0x04;
pub const PREP_FLAG_AE: u8 = 0x40;
pub const PERR_FLAG_AE: u8 = 0x40;

// Mesh Control flags
pub const MESH_CTRL_AE_MASK: u8 = 0x03;
pub const MESH_CTRL_AE_NONE: u8 = 0;
pub const MESH_CTRL_AE_1ADDR: u8 = 1;
pub const MESH_CTRL_AE_2ADDR: u8 = 2;

// PXU flags
pub const PXU_FLAG_DELETE: u8 = 0x01;

// LLC/SNAP EtherTypes
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;
pub const ETHERTYPE_PAE: u16 = 0x888E;

// SAE Group 19 (NIST P-256)
pub const SAE_GROUP_P256: u16 = 19;

// HT Capabilities & Operation flags
pub const HT_CAP_LDPC: u16 = 0x0001;
pub const HT_CAP_SUPP_WIDTH_40: u16 = 0x0002;
pub const HT_CAP_SM_PS_DISABLED: u16 = 0x000C;
pub const HT_CAP_SGI_20: u16 = 0x0020;
pub const HT_CAP_SGI_40: u16 = 0x0040;
pub const HT_CAP_TX_STBC: u16 = 0x0080;
pub const HT_CAP_RX_STBC_SHIFT: u16 = 8;
pub const HT_CAP_RX_STBC_MASK: u16 = 0x0300;
pub const HT_CAP_DSSS_CCK_40: u16 = 0x1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    BufferTooSmall,
    UnexpectedEof,
    InvalidHeader,
    InvalidLength,
    InvalidElement,
    Unsupported,
}

/// Bounds-checked zero-alloc byte slice reader.
#[derive(Debug, Clone)]
pub struct BufReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BufReader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub const fn pos(&self) -> usize {
        self.pos
    }

    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn remaining_slice(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    pub fn read_slice(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(n).ok_or(FrameError::UnexpectedEof)?;
        if end > self.buf.len() {
            return Err(FrameError::UnexpectedEof);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub fn skip(&mut self, n: usize) -> Result<(), FrameError> {
        let _ = self.read_slice(n)?;
        Ok(())
    }

    pub fn read_u8(&mut self) -> Result<u8, FrameError> {
        Ok(self.read_slice(1)?[0])
    }

    pub fn read_le16(&mut self) -> Result<u16, FrameError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    pub fn read_le32(&mut self) -> Result<u32, FrameError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_le64(&mut self) -> Result<u64, FrameError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_le_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub fn read_be16(&mut self) -> Result<u16, FrameError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    pub fn read_be32(&mut self) -> Result<u32, FrameError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    pub fn read_be64(&mut self) -> Result<u64, FrameError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        let s = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn read_mac(&mut self) -> Result<MacAddr, FrameError> {
        self.read_array::<6>()
    }
}

/// Bounds-checked zero-alloc byte slice writer.
pub struct BufWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> BufWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.len)
    }

    pub fn written(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), FrameError> {
        let end = self.len.checked_add(data.len()).ok_or(FrameError::BufferTooSmall)?;
        if end > self.buf.len() {
            return Err(FrameError::BufferTooSmall);
        }
        self.buf[self.len..end].copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    pub fn write_zeros(&mut self, n: usize) -> Result<(), FrameError> {
        let end = self.len.checked_add(n).ok_or(FrameError::BufferTooSmall)?;
        if end > self.buf.len() {
            return Err(FrameError::BufferTooSmall);
        }
        self.buf[self.len..end].fill(0);
        self.len = end;
        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<(), FrameError> {
        self.write_bytes(&[val])
    }

    pub fn write_le16(&mut self, val: u16) -> Result<(), FrameError> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_le32(&mut self, val: u32) -> Result<(), FrameError> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_le64(&mut self, val: u64) -> Result<(), FrameError> {
        self.write_bytes(&val.to_le_bytes())
    }

    pub fn write_be16(&mut self, val: u16) -> Result<(), FrameError> {
        self.write_bytes(&val.to_be_bytes())
    }

    pub fn write_be32(&mut self, val: u32) -> Result<(), FrameError> {
        self.write_bytes(&val.to_be_bytes())
    }

    pub fn write_be64(&mut self, val: u64) -> Result<(), FrameError> {
        self.write_bytes(&val.to_be_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Mgmt = 0,
    Ctrl = 1,
    Data = 2,
}

pub const fn fc_make(frame_type: u8, subtype: u8, flags: u16) -> u16 {
    (((frame_type as u16) & 0x03) << 2)
        | (((subtype as u16) & 0x0F) << 4)
        | (flags & 0xFF00)
}

pub const fn seq_ctrl_make(seq_num: u16, frag_num: u8) -> u16 {
    ((seq_num & 0x0FFF) << 4) | ((frag_num as u16) & 0x0F)
}

/// IEEE 802.11 Management or Data MAC header (24, 26, 30, or 32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacHeader {
    pub frame_type: FrameType,
    pub subtype: u8,
    pub to_ds: bool,
    pub from_ds: bool,
    pub more_frag: bool,
    pub retry: bool,
    pub pwr_mgmt: bool,
    pub more_data: bool,
    pub protected_frame: bool,
    pub order: bool,
    pub duration: u16,
    pub addr1: MacAddr,
    pub addr2: MacAddr,
    pub addr3: MacAddr,
    pub seq_num: u16,
    pub frag_num: u8,
    pub addr4: Option<MacAddr>,
    pub qos_ctrl: Option<u16>,
}

impl MacHeader {
    pub fn mgmt(subtype: u8, addr1: MacAddr, addr2: MacAddr, addr3: MacAddr, seq_num: u16) -> Self {
        Self {
            frame_type: FrameType::Mgmt,
            subtype,
            to_ds: false,
            from_ds: false,
            more_frag: false,
            retry: false,
            pwr_mgmt: false,
            more_data: false,
            protected_frame: false,
            order: false,
            duration: 0,
            addr1,
            addr2,
            addr3,
            seq_num,
            frag_num: 0,
            addr4: None,
            qos_ctrl: None,
        }
    }

    pub fn data_3addr(
        qos_tid: Option<u8>,
        to_ds: bool,
        from_ds: bool,
        addr1: MacAddr,
        addr2: MacAddr,
        addr3: MacAddr,
        seq_num: u16,
    ) -> Self {
        let (subtype, qos_ctrl) = match qos_tid {
            Some(tid) => (FC_STYPE_QOS_DATA, Some((tid as u16) & QOS_TID_MASK)),
            None => (FC_STYPE_DATA, None),
        };
        Self {
            frame_type: FrameType::Data,
            subtype,
            to_ds,
            from_ds,
            more_frag: false,
            retry: false,
            pwr_mgmt: false,
            more_data: false,
            protected_frame: false,
            order: false,
            duration: 0,
            addr1,
            addr2,
            addr3,
            seq_num,
            frag_num: 0,
            addr4: None,
            qos_ctrl,
        }
    }

    pub fn data_4addr(
        qos_ctrl: Option<u16>,
        addr1: MacAddr,
        addr2: MacAddr,
        addr3: MacAddr,
        addr4: MacAddr,
        seq_num: u16,
    ) -> Self {
        let subtype = if qos_ctrl.is_some() {
            FC_STYPE_QOS_DATA
        } else {
            FC_STYPE_DATA
        };
        Self {
            frame_type: FrameType::Data,
            subtype,
            to_ds: true,
            from_ds: true,
            more_frag: false,
            retry: false,
            pwr_mgmt: false,
            more_data: false,
            protected_frame: false,
            order: false,
            duration: 0,
            addr1,
            addr2,
            addr3,
            seq_num,
            frag_num: 0,
            addr4: Some(addr4),
            qos_ctrl,
        }
    }

    pub const fn frame_control(&self) -> u16 {
        let mut flags = 0u16;
        if self.to_ds {
            flags |= FC_TODS;
        }
        if self.from_ds {
            flags |= FC_FROMDS;
        }
        if self.more_frag {
            flags |= FC_MOREFRAG;
        }
        if self.retry {
            flags |= FC_RETRY;
        }
        if self.pwr_mgmt {
            flags |= FC_PWRMGT;
        }
        if self.more_data {
            flags |= FC_MOREDATA;
        }
        if self.protected_frame {
            flags |= FC_PROTECTED;
        }
        if self.order {
            flags |= FC_ORDER;
        }
        fc_make(self.frame_type as u8, self.subtype, flags)
    }

    pub const fn hdr_len(&self) -> usize {
        let mut len = 24;
        if self.frame_type as u8 == FC_TYPE_DATA
            && (self.addr4.is_some() || (self.to_ds && self.from_ds))
        {
            len += 6;
        }
        if self.frame_type as u8 == FC_TYPE_DATA
            && (self.qos_ctrl.is_some() || (self.subtype & 0x08) != 0)
        {
            len += 2;
        }
        len
    }

    pub fn parse(frame: &[u8]) -> Result<(Self, usize), FrameError> {
        let mut r = BufReader::new(frame);
        let fc = r.read_le16()?;
        if (fc & FC_PVER_MASK) != 0 {
            return Err(FrameError::InvalidHeader);
        }
        let ftype_raw = ((fc & FC_TYPE_MASK) >> 2) as u8;
        let frame_type = match ftype_raw {
            FC_TYPE_MGMT => FrameType::Mgmt,
            FC_TYPE_DATA => FrameType::Data,
            _ => return Err(FrameError::InvalidHeader),
        };
        let subtype = ((fc & FC_STYPE_MASK) >> 4) as u8;
        let to_ds = (fc & FC_TODS) != 0;
        let from_ds = (fc & FC_FROMDS) != 0;

        let duration = r.read_le16()?;
        let addr1 = r.read_mac()?;
        let addr2 = r.read_mac()?;
        let addr3 = r.read_mac()?;
        let seq_ctrl = r.read_le16()?;
        let frag_num = (seq_ctrl & 0x0F) as u8;
        let seq_num = (seq_ctrl >> 4) & 0x0FFF;

        let addr4 = if ftype_raw == FC_TYPE_DATA && to_ds && from_ds {
            Some(r.read_mac()?)
        } else {
            None
        };

        let qos_ctrl = if ftype_raw == FC_TYPE_DATA && (subtype & 0x08) != 0 {
            Some(r.read_le16()?)
        } else {
            None
        };

        Ok((
            Self {
                frame_type,
                subtype,
                to_ds,
                from_ds,
                more_frag: (fc & FC_MOREFRAG) != 0,
                retry: (fc & FC_RETRY) != 0,
                pwr_mgmt: (fc & FC_PWRMGT) != 0,
                more_data: (fc & FC_MOREDATA) != 0,
                protected_frame: (fc & FC_PROTECTED) != 0,
                order: (fc & FC_ORDER) != 0,
                duration,
                addr1,
                addr2,
                addr3,
                seq_num,
                frag_num,
                addr4,
                qos_ctrl,
            },
            r.pos(),
        ))
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let fc = self.frame_control();
        let seq_ctrl = seq_ctrl_make(self.seq_num, self.frag_num);
        w.write_le16(fc)?;
        w.write_le16(self.duration)?;
        w.write_bytes(&self.addr1)?;
        w.write_bytes(&self.addr2)?;
        w.write_bytes(&self.addr3)?;
        w.write_le16(seq_ctrl)?;

        if self.frame_type == FrameType::Data && (self.addr4.is_some() || (self.to_ds && self.from_ds)) {
            let a4 = self.addr4.unwrap_or(ZERO_MAC);
            w.write_bytes(&a4)?;
        }
        if self.frame_type == FrameType::Data && (self.qos_ctrl.is_some() || (self.subtype & 0x08) != 0) {
            w.write_le16(self.qos_ctrl.unwrap_or(0))?;
        }
        Ok(())
    }
}

/// Control frame codecs (`BAR` and compressed `BA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFrame {
    BlockAckReq {
        duration: u16,
        ra: MacAddr,
        ta: MacAddr,
        bar_control: u16,
        starting_seq_ctrl: u16,
    },
    BlockAck {
        duration: u16,
        ra: MacAddr,
        ta: MacAddr,
        ba_control: u16,
        starting_seq_ctrl: u16,
        bitmap: [u8; 8],
    },
}

impl ControlFrame {
    pub fn compressed_bar(ra: MacAddr, ta: MacAddr, tid: u8, ssn: u16) -> Self {
        let bar_control = (((tid as u16) & 0x0F) << 12) | 0x0004; // Compressed Bitmap = bit 2
        let starting_seq_ctrl = seq_ctrl_make(ssn, 0);
        Self::BlockAckReq {
            duration: 0,
            ra,
            ta,
            bar_control,
            starting_seq_ctrl,
        }
    }

    pub fn compressed_ba(ra: MacAddr, ta: MacAddr, tid: u8, ssn: u16, bitmap: [u8; 8]) -> Self {
        let ba_control = (((tid as u16) & 0x0F) << 12) | 0x0004; // Compressed Bitmap = bit 2
        let starting_seq_ctrl = seq_ctrl_make(ssn, 0);
        Self::BlockAck {
            duration: 0,
            ra,
            ta,
            ba_control,
            starting_seq_ctrl,
            bitmap,
        }
    }

    pub fn parse(frame: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(frame);
        let fc = r.read_le16()?;
        if (fc & FC_PVER_MASK) != 0 || ((fc & FC_TYPE_MASK) >> 2) as u8 != FC_TYPE_CTRL {
            return Err(FrameError::InvalidHeader);
        }
        let subtype = ((fc & FC_STYPE_MASK) >> 4) as u8;
        let duration = r.read_le16()?;
        let ra = r.read_mac()?;
        let ta = r.read_mac()?;
        match subtype {
            FC_STYPE_CTRL_BAR => {
                let bar_control = r.read_le16()?;
                let starting_seq_ctrl = r.read_le16()?;
                Ok(Self::BlockAckReq {
                    duration,
                    ra,
                    ta,
                    bar_control,
                    starting_seq_ctrl,
                })
            }
            FC_STYPE_CTRL_BA => {
                let ba_control = r.read_le16()?;
                let starting_seq_ctrl = r.read_le16()?;
                let bitmap = r.read_array::<8>()?;
                Ok(Self::BlockAck {
                    duration,
                    ra,
                    ta,
                    ba_control,
                    starting_seq_ctrl,
                    bitmap,
                })
            }
            _ => Err(FrameError::Unsupported),
        }
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        match *self {
            Self::BlockAckReq {
                duration,
                ra,
                ta,
                bar_control,
                starting_seq_ctrl,
            } => {
                w.write_le16(fc_make(FC_TYPE_CTRL, FC_STYPE_CTRL_BAR, 0))?;
                w.write_le16(duration)?;
                w.write_bytes(&ra)?;
                w.write_bytes(&ta)?;
                w.write_le16(bar_control)?;
                w.write_le16(starting_seq_ctrl)
            }
            Self::BlockAck {
                duration,
                ra,
                ta,
                ba_control,
                starting_seq_ctrl,
                bitmap,
            } => {
                w.write_le16(fc_make(FC_TYPE_CTRL, FC_STYPE_CTRL_BA, 0))?;
                w.write_le16(duration)?;
                w.write_bytes(&ra)?;
                w.write_bytes(&ta)?;
                w.write_le16(ba_control)?;
                w.write_le16(starting_seq_ctrl)?;
                w.write_bytes(&bitmap)
            }
        }
    }

    pub const fn tid(&self) -> u8 {
        match *self {
            Self::BlockAckReq { bar_control, .. } => ((bar_control >> 12) & 0x0F) as u8,
            Self::BlockAck { ba_control, .. } => ((ba_control >> 12) & 0x0F) as u8,
        }
    }

    pub const fn starting_seq_num(&self) -> u16 {
        match *self {
            Self::BlockAckReq { starting_seq_ctrl, .. }
            | Self::BlockAck { starting_seq_ctrl, .. } => (starting_seq_ctrl >> 4) & 0x0FFF,
        }
    }

    pub const fn ba_is_acked(bitmap: &[u8; 8], offset: u8) -> bool {
        if offset >= 64 {
            return false;
        }
        let byte_idx = (offset / 8) as usize;
        let bit_idx = offset % 8;
        (bitmap[byte_idx] & (1u8 << bit_idx)) != 0
    }

    pub fn ba_set_acked(bitmap: &mut [u8; 8], offset: u8) {
        if offset < 64 {
            let byte_idx = (offset / 8) as usize;
            let bit_idx = offset % 8;
            bitmap[byte_idx] |= 1u8 << bit_idx;
        }
    }
}

/// IEEE 802.11s Mesh Control header (6, 12, or 18 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshControl {
    pub flags: u8,
    pub ae_mode: u8,
    pub ttl: u8,
    pub seqno: u32,
    pub addr5: MacAddr,
    pub addr6: MacAddr,
}

impl MeshControl {
    pub const fn wire_len(&self) -> usize {
        match self.ae_mode & MESH_CTRL_AE_MASK {
            MESH_CTRL_AE_NONE => 6,
            MESH_CTRL_AE_1ADDR => 12,
            MESH_CTRL_AE_2ADDR => 18,
            _ => 6,
        }
    }

    pub fn parse(r: &mut BufReader<'_>) -> Result<Self, FrameError> {
        let flags = r.read_u8()?;
        let ttl = r.read_u8()?;
        let seqno = r.read_le32()?;
        let ae_mode = flags & MESH_CTRL_AE_MASK;
        if ae_mode == 3 {
            return Err(FrameError::InvalidHeader);
        }
        let addr5 = if ae_mode >= MESH_CTRL_AE_1ADDR {
            r.read_mac()?
        } else {
            ZERO_MAC
        };
        let addr6 = if ae_mode == MESH_CTRL_AE_2ADDR {
            r.read_mac()?
        } else {
            ZERO_MAC
        };
        Ok(Self {
            flags,
            ae_mode,
            ttl,
            seqno,
            addr5,
            addr6,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.ae_mode > MESH_CTRL_AE_2ADDR {
            return Err(FrameError::InvalidHeader);
        }
        let flags = (self.flags & !MESH_CTRL_AE_MASK) | (self.ae_mode & MESH_CTRL_AE_MASK);
        w.write_u8(flags)?;
        w.write_u8(self.ttl)?;
        w.write_le32(self.seqno)?;
        if self.ae_mode >= MESH_CTRL_AE_1ADDR {
            w.write_bytes(&self.addr5)?;
        }
        if self.ae_mode == MESH_CTRL_AE_2ADDR {
            w.write_bytes(&self.addr6)?;
        }
        Ok(())
    }
}

/// LLC/SNAP header (`AA AA 03 00 00 00 <ethertype>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlcSnap {
    pub ethertype: u16,
}

impl LlcSnap {
    pub const WIRE_LEN: usize = 8;
    const PREFIX: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

    pub fn parse(r: &mut BufReader<'_>) -> Result<Self, FrameError> {
        let hdr = r.read_slice(6)?;
        if hdr != Self::PREFIX {
            return Err(FrameError::InvalidHeader);
        }
        let ethertype = r.read_be16()?;
        Ok(Self { ethertype })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        w.write_bytes(&Self::PREFIX)?;
        w.write_be16(self.ethertype)
    }
}

/// Write an 8-byte CCMP-128 header (`PN0, PN1, 0x00, (KeyID<<6)|0x20, PN2..PN5`).
pub fn ccmp_write_hdr(out: &mut [u8; CCMP_HDR_LEN], pn: u64, key_id: u8) -> Result<(), FrameError> {
    if key_id > 3 {
        return Err(FrameError::InvalidHeader);
    }
    out[0] = (pn & 0xFF) as u8;
    out[1] = ((pn >> 8) & 0xFF) as u8;
    out[2] = 0x00;
    out[3] = ((key_id & 0x03) << 6) | 0x20;
    out[4] = ((pn >> 16) & 0xFF) as u8;
    out[5] = ((pn >> 24) & 0xFF) as u8;
    out[6] = ((pn >> 32) & 0xFF) as u8;
    out[7] = ((pn >> 40) & 0xFF) as u8;
    Ok(())
}

/// Parse an 8-byte CCMP-128 header, returning `(pn, key_id)`.
pub fn ccmp_parse_hdr(hdr: &[u8; CCMP_HDR_LEN]) -> Result<(u64, u8), FrameError> {
    if (hdr[3] & 0x20) == 0 {
        return Err(FrameError::InvalidHeader);
    }
    let pn = (hdr[0] as u64)
        | ((hdr[1] as u64) << 8)
        | ((hdr[4] as u64) << 16)
        | ((hdr[5] as u64) << 24)
        | ((hdr[6] as u64) << 32)
        | ((hdr[7] as u64) << 40);
    let key_id = (hdr[3] >> 6) & 0x03;
    Ok((pn, key_id))
}

/// Prepare a hardware-encrypted CCMP-128 TX frame (`RS_TX_FLAG_HW_ENCRYPT`).
///
/// Forces `Protected = 1` in the MAC header, inserts the 8-byte CCMP PN header,
/// copies `plaintext_body`, and reserves 8 zeroed bytes for the hardware MIC.
pub fn write_hw_ccmp_tx_frame(
    out: &mut [u8],
    hdr: &MacHeader,
    pn: u64,
    key_id: u8,
    plaintext_body: &[u8],
) -> Result<usize, FrameError> {
    let mut protected_hdr = *hdr;
    protected_hdr.protected_frame = true;
    let mut w = BufWriter::new(out);
    protected_hdr.write(&mut w)?;
    let mut ccmp_hdr = [0u8; CCMP_HDR_LEN];
    ccmp_write_hdr(&mut ccmp_hdr, pn, key_id)?;
    w.write_bytes(&ccmp_hdr)?;
    w.write_bytes(plaintext_body)?;
    w.write_zeros(CCMP_MIC_LEN)?;
    Ok(w.len())
}

/// Parsed Information Element reference.
#[derive(Debug, Clone, Copy)]
pub struct Ie<'a> {
    pub id: u8,
    pub val: &'a [u8],
    pub offset: usize,
}

/// Zero-alloc Information Element iterator.
pub struct IeIter<'a> {
    buf: &'a [u8],
    pos: usize,
    err: bool,
}

impl<'a> IeIter<'a> {
    pub const fn new(ies: &'a [u8]) -> Self {
        Self {
            buf: ies,
            pos: 0,
            err: false,
        }
    }

    pub const fn has_error(&self) -> bool {
        self.err
    }

    pub fn remaining_slice(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    pub fn next_ie(&mut self) -> Option<Ie<'a>> {
        if self.err || self.pos >= self.buf.len() {
            return None;
        }
        if self.buf.len() - self.pos < 2 {
            self.err = true;
            return None;
        }
        let offset = self.pos;
        let id = self.buf[self.pos];
        let len = self.buf[self.pos + 1] as usize;
        let val_start = self.pos + 2;
        let val_end = val_start + len;
        if val_end > self.buf.len() {
            self.err = true;
            return None;
        }
        self.pos = val_end;
        Some(Ie {
            id,
            val: &self.buf[val_start..val_end],
            offset,
        })
    }
}

pub fn write_ie_raw(w: &mut BufWriter<'_>, id: u8, val: &[u8]) -> Result<(), FrameError> {
    if val.len() > u8::MAX as usize {
        return Err(FrameError::InvalidLength);
    }
    w.write_u8(id)?;
    w.write_u8(val.len() as u8)?;
    w.write_bytes(val)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsidIe {
    pub len: u8,
    pub ssid: [u8; SSID_MAX_LEN],
}

impl Default for SsidIe {
    fn default() -> Self {
        Self {
            len: 0,
            ssid: [0u8; SSID_MAX_LEN],
        }
    }
}

impl SsidIe {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() > SSID_MAX_LEN {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self::default();
        out.len = bytes.len() as u8;
        out.ssid[..bytes.len()].copy_from_slice(bytes);
        Ok(out)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.ssid[..self.len as usize]
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        write_ie_raw(w, EID_SSID, self.as_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatesIe<const MAX: usize> {
    pub len: u8,
    pub rates: [u8; MAX],
}

impl<const MAX: usize> Default for RatesIe<MAX> {
    fn default() -> Self {
        Self {
            len: 0,
            rates: [0u8; MAX],
        }
    }
}

impl<const MAX: usize> RatesIe<MAX> {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.is_empty() || val.len() > MAX || val.len() > 255 {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self::default();
        out.len = val.len() as u8;
        out.rates[..val.len()].copy_from_slice(val);
        Ok(out)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.rates[..self.len as usize]
    }

    pub fn write(&self, w: &mut BufWriter<'_>, eid: u8) -> Result<(), FrameError> {
        if self.len == 0 || self.len as usize > MAX {
            return Err(FrameError::InvalidElement);
        }
        write_ie_raw(w, eid, self.as_bytes())
    }
}

pub type SuppRatesIe = RatesIe<RATES_MAX_LEN>;
pub type ExtRatesIe = RatesIe<EXT_RATES_MAX_LEN>;

/// TIM Information Element (EID 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimIe {
    pub dtim_count: u8,
    pub dtim_period: u8,
    pub bitmap_control: u8,
    pub bitmap_len: u8,
    pub partial_virtual_bitmap: [u8; TIM_MAX_BITMAP_LEN],
}

impl Default for TimIe {
    fn default() -> Self {
        Self {
            dtim_count: 0,
            dtim_period: 1,
            bitmap_control: 0,
            bitmap_len: 1,
            partial_virtual_bitmap: [0u8; TIM_MAX_BITMAP_LEN],
        }
    }
}

impl TimIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() < 4 || val.len() > 3 + TIM_MAX_BITMAP_LEN {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self {
            dtim_count: val[0],
            dtim_period: val[1],
            bitmap_control: val[2],
            bitmap_len: (val.len() - 3) as u8,
            partial_virtual_bitmap: [0u8; TIM_MAX_BITMAP_LEN],
        };
        out.partial_virtual_bitmap[..out.bitmap_len as usize].copy_from_slice(&val[3..]);
        Ok(out)
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let blen = (self.bitmap_len as usize).max(1).min(TIM_MAX_BITMAP_LEN);
        let mut body = [0u8; 3 + TIM_MAX_BITMAP_LEN];
        body[0] = self.dtim_count;
        body[1] = self.dtim_period;
        body[2] = self.bitmap_control;
        body[3..3 + blen].copy_from_slice(&self.partial_virtual_bitmap[..blen]);
        write_ie_raw(w, EID_TIM, &body[..3 + blen])
    }

    pub fn set_aid(&mut self, aid: u16) {
        let byte_idx = (aid / 8) as usize;
        if byte_idx < TIM_MAX_BITMAP_LEN {
            self.partial_virtual_bitmap[byte_idx] |= 1u8 << (aid % 8);
            if self.bitmap_len as usize <= byte_idx {
                self.bitmap_len = (byte_idx + 1) as u8;
            }
        }
    }

    pub const fn aid_is_set(&self, aid: u16) -> bool {
        let offset = ((self.bitmap_control >> 1) as usize) * 2;
        let byte_idx = (aid / 8) as usize;
        if byte_idx < offset {
            return false;
        }
        let rel = byte_idx - offset;
        if rel >= self.bitmap_len as usize {
            return false;
        }
        (self.partial_virtual_bitmap[rel] & (1u8 << (aid % 8))) != 0
    }
}

/// RSN Information Element (EID 48).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsnIe {
    pub version: u16,
    pub group_cipher: u32,
    pub pairwise_count: u16,
    pub pairwise_ciphers: [u32; RSN_MAX_CIPHERS],
    pub akm_count: u16,
    pub akm_suites: [u32; RSN_MAX_AKMS],
    pub has_caps: bool,
    pub rsn_caps: u16,
    pub pmkid_count: u16,
    pub pmkids: [[u8; 16]; RSN_MAX_PMKIDS],
    pub group_mgmt_cipher: Option<u32>,
}

impl Default for RsnIe {
    fn default() -> Self {
        Self {
            version: 1,
            group_cipher: CIPHER_CCMP_128,
            pairwise_count: 0,
            pairwise_ciphers: [0; RSN_MAX_CIPHERS],
            akm_count: 0,
            akm_suites: [0; RSN_MAX_AKMS],
            has_caps: false,
            rsn_caps: 0,
            pmkid_count: 0,
            pmkids: [[0; 16]; RSN_MAX_PMKIDS],
            group_mgmt_cipher: None,
        }
    }
}

impl RsnIe {
    pub fn wpa2_psk(mfpc: bool, mfpr: bool) -> Self {
        let mut rsn = Self {
            version: 1,
            group_cipher: CIPHER_CCMP_128,
            pairwise_count: 1,
            pairwise_ciphers: [CIPHER_CCMP_128, 0, 0, 0],
            akm_count: 1,
            akm_suites: [AKM_PSK, 0, 0, 0],
            has_caps: true,
            rsn_caps: (if mfpc { RSN_CAP_MFPC } else { 0 }) | (if mfpr { RSN_CAP_MFPR } else { 0 }),
            pmkid_count: 0,
            pmkids: [[0; 16]; RSN_MAX_PMKIDS],
            group_mgmt_cipher: if mfpc { Some(CIPHER_BIP_CMAC_128) } else { None },
        };
        if !mfpc {
            rsn.group_mgmt_cipher = None;
        }
        rsn
    }

    pub fn wpa3_sae(pmkid: Option<[u8; 16]>) -> Self {
        let mut rsn = Self {
            version: 1,
            group_cipher: CIPHER_CCMP_128,
            pairwise_count: 1,
            pairwise_ciphers: [CIPHER_CCMP_128, 0, 0, 0],
            akm_count: 1,
            akm_suites: [AKM_SAE, 0, 0, 0],
            has_caps: true,
            rsn_caps: RSN_CAP_MFPC | RSN_CAP_MFPR,
            pmkid_count: 0,
            pmkids: [[0; 16]; RSN_MAX_PMKIDS],
            group_mgmt_cipher: Some(CIPHER_BIP_CMAC_128),
        };
        if let Some(id) = pmkid {
            rsn.pmkid_count = 1;
            rsn.pmkids[0] = id;
        }
        rsn
    }

    pub const fn mfpc(&self) -> bool {
        self.has_caps && (self.rsn_caps & RSN_CAP_MFPC) != 0
    }

    pub const fn mfpr(&self) -> bool {
        self.has_caps && (self.rsn_caps & RSN_CAP_MFPR) != 0
    }

    pub fn contains_akm(&self, akm: u32) -> bool {
        self.akm_suites[..self.akm_count as usize].contains(&akm)
    }

    pub fn contains_pairwise(&self, cipher: u32) -> bool {
        self.pairwise_ciphers[..self.pairwise_count as usize].contains(&cipher)
    }

    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(val);
        let version = r.read_le16()?;
        if version != 1 {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self {
            version,
            ..Default::default()
        };
        if r.remaining() == 0 {
            return Ok(out);
        }
        out.group_cipher = r.read_be32()?;
        if r.remaining() == 0 {
            return Ok(out);
        }

        let pw_cnt = r.read_le16()?;
        if pw_cnt == 0 || pw_cnt as usize > RSN_MAX_CIPHERS {
            return Err(FrameError::InvalidElement);
        }
        out.pairwise_count = pw_cnt;
        for i in 0..pw_cnt as usize {
            out.pairwise_ciphers[i] = r.read_be32()?;
        }
        if r.remaining() == 0 {
            return Ok(out);
        }

        let akm_cnt = r.read_le16()?;
        if akm_cnt == 0 || akm_cnt as usize > RSN_MAX_AKMS {
            return Err(FrameError::InvalidElement);
        }
        out.akm_count = akm_cnt;
        for i in 0..akm_cnt as usize {
            out.akm_suites[i] = r.read_be32()?;
        }
        if r.remaining() == 0 {
            return Ok(out);
        }

        out.has_caps = true;
        out.rsn_caps = r.read_le16()?;
        if r.remaining() == 0 {
            return Ok(out);
        }

        let pmkid_cnt = r.read_le16()?;
        let store_cnt = (pmkid_cnt as usize).min(RSN_MAX_PMKIDS);
        out.pmkid_count = store_cnt as u16;
        for i in 0..pmkid_cnt as usize {
            let p = r.read_array::<16>()?;
            if i < RSN_MAX_PMKIDS {
                out.pmkids[i] = p;
            }
        }
        if r.remaining() == 0 {
            return Ok(out);
        }

        out.group_mgmt_cipher = Some(r.read_be32()?);
        Ok(out)
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.pairwise_count as usize > RSN_MAX_CIPHERS
            || self.akm_count as usize > RSN_MAX_AKMS
            || self.pmkid_count as usize > RSN_MAX_PMKIDS
        {
            return Err(FrameError::InvalidElement);
        }
        let mut body = [0u8; 128];
        let mut iw = BufWriter::new(&mut body);
        let ver = if self.version != 0 { self.version } else { 1 };
        iw.write_le16(ver)?;
        iw.write_be32(self.group_cipher)?;
        iw.write_le16(self.pairwise_count)?;
        for i in 0..self.pairwise_count as usize {
            iw.write_be32(self.pairwise_ciphers[i])?;
        }
        iw.write_le16(self.akm_count)?;
        for i in 0..self.akm_count as usize {
            iw.write_be32(self.akm_suites[i])?;
        }
        if self.has_caps || self.pmkid_count > 0 || self.group_mgmt_cipher.is_some() {
            iw.write_le16(self.rsn_caps)?;
        }
        if self.pmkid_count > 0 || self.group_mgmt_cipher.is_some() {
            iw.write_le16(self.pmkid_count)?;
            for i in 0..self.pmkid_count as usize {
                iw.write_bytes(&self.pmkids[i])?;
            }
        }
        if let Some(gmc) = self.group_mgmt_cipher {
            iw.write_be32(gmc)?;
        }
        write_ie_raw(w, EID_RSN, iw.written())
    }
}

/// RSN Extension Information Element (EID 244).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RsnxIe {
    pub len: u8,
    pub caps: [u8; 8],
}

impl RsnxIe {
    pub const fn with_h2e() -> Self {
        let mut caps = [0u8; 8];
        caps[0] = RSNX_CAP_SAE_H2E;
        Self { len: 1, caps }
    }

    pub const fn sae_h2e(&self) -> bool {
        self.len >= 1 && (self.caps[0] & RSNX_CAP_SAE_H2E) != 0
    }

    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.is_empty() || val.len() > 8 {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self {
            len: val.len() as u8,
            caps: [0u8; 8],
        };
        out.caps[..val.len()].copy_from_slice(val);
        Ok(out)
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.len == 0 || self.len > 8 {
            return Err(FrameError::InvalidElement);
        }
        write_ie_raw(w, EID_RSNX, &self.caps[..self.len as usize])
    }
}

/// Management MIC Information Element (EID 76, 16 bytes value).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MmieIe {
    pub key_id: u16,
    pub ipn: [u8; 6],
    pub mic: [u8; MMIE_MIC_LEN],
}

impl MmieIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != MMIE_LEN {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            key_id: r.read_le16()?,
            ipn: r.read_array::<6>()?,
            mic: r.read_array::<MMIE_MIC_LEN>()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; MMIE_LEN];
        let mut iw = BufWriter::new(&mut body);
        iw.write_le16(self.key_id)?;
        iw.write_bytes(&self.ipn)?;
        iw.write_bytes(&self.mic)?;
        write_ie_raw(w, EID_MMIE, iw.written())
    }

    pub fn ipn_u64(&self) -> u64 {
        let mut v = 0u64;
        for (i, &b) in self.ipn.iter().enumerate() {
            v |= (b as u64) << (i * 8);
        }
        v
    }

    pub fn set_ipn_u64(&mut self, ipn: u64) {
        for (i, b) in self.ipn.iter_mut().enumerate() {
            *b = ((ipn >> (i * 8)) & 0xFF) as u8;
        }
    }
}

/// HT Capabilities IE (EID 45, 26 bytes value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtCapIe {
    pub ht_cap_info: u16,
    pub ampdu_params: u8,
    pub mcs_set: [u8; 16],
    pub ht_ext_cap: u16,
    pub txbf_cap: u32,
    pub asel_cap: u8,
}

impl Default for HtCapIe {
    fn default() -> Self {
        Self::esp32_ht20()
    }
}

impl HtCapIe {
    pub fn esp32_ht20() -> Self {
        let mut mcs_set = [0u8; 16];
        mcs_set[0] = 0xFF; // MCS 0..7
        Self {
            ht_cap_info: HT_CAP_SGI_20 | (1u16 << HT_CAP_RX_STBC_SHIFT),
            ampdu_params: 0x03 | (0x05 << 2), // Max Rx A-MPDU 64K (3), Min MPDU spacing 4 us (5)
            mcs_set,
            ht_ext_cap: 0,
            txbf_cap: 0,
            asel_cap: 0,
        }
    }

    pub fn esp32_ht40() -> Self {
        let mut cap = Self::esp32_ht20();
        cap.ht_cap_info |= HT_CAP_SUPP_WIDTH_40 | HT_CAP_SGI_40 | HT_CAP_DSSS_CCK_40;
        cap
    }

    pub const fn supports_40mhz(&self) -> bool {
        (self.ht_cap_info & HT_CAP_SUPP_WIDTH_40) != 0
    }

    pub const fn sgi_20(&self) -> bool {
        (self.ht_cap_info & HT_CAP_SGI_20) != 0
    }

    pub const fn sgi_40(&self) -> bool {
        (self.ht_cap_info & HT_CAP_SGI_40) != 0
    }

    pub const fn rx_stbc(&self) -> u8 {
        ((self.ht_cap_info & HT_CAP_RX_STBC_MASK) >> HT_CAP_RX_STBC_SHIFT) as u8
    }

    pub const fn max_ampdu_factor(&self) -> u8 {
        self.ampdu_params & 0x03
    }

    pub const fn min_mpdu_spacing(&self) -> u8 {
        (self.ampdu_params >> 2) & 0x07
    }

    pub const fn mcs0_7_mask(&self) -> u8 {
        self.mcs_set[0]
    }

    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 26 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            ht_cap_info: r.read_le16()?,
            ampdu_params: r.read_u8()?,
            mcs_set: r.read_array::<16>()?,
            ht_ext_cap: r.read_le16()?,
            txbf_cap: r.read_le32()?,
            asel_cap: r.read_u8()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 26];
        let mut iw = BufWriter::new(&mut body);
        iw.write_le16(self.ht_cap_info)?;
        iw.write_u8(self.ampdu_params)?;
        iw.write_bytes(&self.mcs_set)?;
        iw.write_le16(self.ht_ext_cap)?;
        iw.write_le32(self.txbf_cap)?;
        iw.write_u8(self.asel_cap)?;
        write_ie_raw(w, EID_HT_CAP, iw.written())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecondaryChanOffset {
    None = 0,
    Above = 1,
    Below = 3,
}

/// HT Operation IE (EID 61, 22 bytes value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtOpIe {
    pub primary_channel: u8,
    pub ht_info_1: u8,
    pub ht_info_2: u16,
    pub ht_info_3: u16,
    pub basic_mcs_set: [u8; 16],
}

impl HtOpIe {
    pub fn new(primary_channel: u8, offset: SecondaryChanOffset, width_40mhz: bool) -> Self {
        let mut info1 = (offset as u8) & 0x03;
        if width_40mhz && offset != SecondaryChanOffset::None {
            info1 |= 0x04;
        }
        Self {
            primary_channel,
            ht_info_1: info1,
            ht_info_2: 0,
            ht_info_3: 0,
            basic_mcs_set: [0; 16],
        }
    }

    pub const fn secondary_chan_offset(&self) -> SecondaryChanOffset {
        match self.ht_info_1 & 0x03 {
            1 => SecondaryChanOffset::Above,
            3 => SecondaryChanOffset::Below,
            _ => SecondaryChanOffset::None,
        }
    }

    pub const fn sta_chan_width_40mhz(&self) -> bool {
        (self.ht_info_1 & 0x04) != 0
    }

    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 22 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            primary_channel: r.read_u8()?,
            ht_info_1: r.read_u8()?,
            ht_info_2: r.read_le16()?,
            ht_info_3: r.read_le16()?,
            basic_mcs_set: r.read_array::<16>()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 22];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.primary_channel)?;
        iw.write_u8(self.ht_info_1)?;
        iw.write_le16(self.ht_info_2)?;
        iw.write_le16(self.ht_info_3)?;
        iw.write_bytes(&self.basic_mcs_set)?;
        write_ie_raw(w, EID_HT_OP, iw.written())
    }
}

/// Channel Switch Announcement IE (EID 37, 3 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsaIe {
    pub channel_switch_mode: u8,
    pub new_channel: u8,
    pub channel_switch_count: u8,
}

impl CsaIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 3 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            channel_switch_mode: val[0],
            new_channel: val[1],
            channel_switch_count: val[2],
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        write_ie_raw(
            w,
            EID_CSA,
            &[
                self.channel_switch_mode,
                self.new_channel,
                self.channel_switch_count,
            ],
        )
    }
}

/// Extended Channel Switch Announcement IE (EID 60, 4 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtCsaIe {
    pub channel_switch_mode: u8,
    pub new_operating_class: u8,
    pub new_channel: u8,
    pub channel_switch_count: u8,
}

impl ExtCsaIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 4 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            channel_switch_mode: val[0],
            new_operating_class: val[1],
            new_channel: val[2],
            channel_switch_count: val[3],
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        write_ie_raw(
            w,
            EID_EXT_CSA,
            &[
                self.channel_switch_mode,
                self.new_operating_class,
                self.new_channel,
                self.channel_switch_count,
            ],
        )
    }
}

/// Mesh Channel Switch Parameters IE (EID 118, 6 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshCsaParamsIe {
    pub ttl: u8,
    pub flags: u8,
    pub reason_code: u16,
    pub precedence: u16,
}

impl MeshCsaParamsIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 6 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            ttl: r.read_u8()?,
            flags: r.read_u8()?,
            reason_code: r.read_le16()?,
            precedence: r.read_le16()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 6];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.ttl)?;
        iw.write_u8(self.flags)?;
        iw.write_le16(self.reason_code)?;
        iw.write_le16(self.precedence)?;
        write_ie_raw(w, EID_MESH_CSA_PARAMS, iw.written())
    }
}

/// Mesh Configuration IE (EID 113, 7 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshConfigIe {
    pub path_sel_proto: u8,
    pub path_sel_metric: u8,
    pub congestion_ctrl: u8,
    pub sync_method: u8,
    pub auth_proto: u8,
    pub formation_info: u8,
    pub capability: u8,
}

impl MeshConfigIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 7 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            path_sel_proto: val[0],
            path_sel_metric: val[1],
            congestion_ctrl: val[2],
            sync_method: val[3],
            auth_proto: val[4],
            formation_info: val[5],
            capability: val[6],
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        write_ie_raw(
            w,
            EID_MESH_CONFIG,
            &[
                self.path_sel_proto,
                self.path_sel_metric,
                self.congestion_ctrl,
                self.sync_method,
                self.auth_proto,
                self.formation_info,
                self.capability,
            ],
        )
    }
}

/// Mesh ID IE (EID 114, 0..=32 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshIdIe {
    pub len: u8,
    pub mesh_id: [u8; MESH_ID_MAX_LEN],
}

impl Default for MeshIdIe {
    fn default() -> Self {
        Self {
            len: 0,
            mesh_id: [0; MESH_ID_MAX_LEN],
        }
    }
}

impl MeshIdIe {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FrameError> {
        if bytes.len() > MESH_ID_MAX_LEN {
            return Err(FrameError::InvalidElement);
        }
        let mut out = Self::default();
        out.len = bytes.len() as u8;
        out.mesh_id[..bytes.len()].copy_from_slice(bytes);
        Ok(out)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.mesh_id[..self.len as usize]
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        write_ie_raw(w, EID_MESH_ID, self.as_bytes())
    }
}

/// Mesh Peering Management IE (EID 117).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MpmIe {
    pub protocol_id: u16,
    pub local_link_id: u16,
    pub peer_link_id: Option<u16>,
    pub reason_code: Option<u16>,
    pub chosen_pmk: Option<[u8; 16]>,
}

impl MpmIe {
    pub fn parse(val: &[u8], action_code: u8) -> Result<Self, FrameError> {
        if val.len() < 4 || (val.len() & 1) != 0 {
            return Err(FrameError::InvalidElement);
        }
        let (has_pmk, base_len) = if val.len() >= 20 {
            (true, val.len() - 16)
        } else {
            (false, val.len())
        };
        match action_code {
            ACTION_PEERING_OPEN if base_len != 4 => return Err(FrameError::InvalidElement),
            ACTION_PEERING_CONFIRM if base_len != 6 => return Err(FrameError::InvalidElement),
            ACTION_PEERING_CLOSE if base_len != 6 && base_len != 8 => {
                return Err(FrameError::InvalidElement)
            }
            0 if base_len != 4 && base_len != 6 && base_len != 8 => {
                return Err(FrameError::InvalidElement)
            }
            ACTION_PEERING_OPEN | ACTION_PEERING_CONFIRM | ACTION_PEERING_CLOSE | 0 => {}
            _ => return Err(FrameError::InvalidElement),
        }

        let mut r = BufReader::new(&val[..base_len]);
        let protocol_id = r.read_le16()?;
        let local_link_id = r.read_le16()?;
        let mut peer_link_id = None;
        let mut reason_code = None;

        if base_len == 6 {
            let f2 = r.read_le16()?;
            if action_code == ACTION_PEERING_CLOSE {
                reason_code = Some(f2);
            } else {
                peer_link_id = Some(f2);
            }
        } else if base_len == 8 {
            peer_link_id = Some(r.read_le16()?);
            reason_code = Some(r.read_le16()?);
        }

        let chosen_pmk = if has_pmk {
            let mut pmk = [0u8; 16];
            pmk.copy_from_slice(&val[base_len..base_len + 16]);
            Some(pmk)
        } else {
            None
        };

        Ok(Self {
            protocol_id,
            local_link_id,
            peer_link_id,
            reason_code,
            chosen_pmk,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 24];
        let mut iw = BufWriter::new(&mut body);
        iw.write_le16(self.protocol_id)?;
        iw.write_le16(self.local_link_id)?;
        if let Some(pid) = self.peer_link_id {
            iw.write_le16(pid)?;
        }
        if let Some(rc) = self.reason_code {
            iw.write_le16(rc)?;
        }
        if let Some(pmk) = self.chosen_pmk {
            iw.write_bytes(&pmk)?;
        }
        write_ie_raw(w, EID_MPM, iw.written())
    }
}

/// Root Announcement IE (EID 126, 21 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RannIe {
    pub flags: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub root_addr: MacAddr,
    pub hwmp_seqno: u32,
    pub interval: u32,
    pub metric: u32,
}

impl RannIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 21 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            flags: r.read_u8()?,
            hop_count: r.read_u8()?,
            ttl: r.read_u8()?,
            root_addr: r.read_mac()?,
            hwmp_seqno: r.read_le32()?,
            interval: r.read_le32()?,
            metric: r.read_le32()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 21];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.flags)?;
        iw.write_u8(self.hop_count)?;
        iw.write_u8(self.ttl)?;
        iw.write_bytes(&self.root_addr)?;
        iw.write_le32(self.hwmp_seqno)?;
        iw.write_le32(self.interval)?;
        iw.write_le32(self.metric)?;
        write_ie_raw(w, EID_RANN, iw.written())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreqTarget {
    pub flags: u8,
    pub target_addr: MacAddr,
    pub target_hwmp_seqno: u32,
}

/// Path Request IE (EID 130).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreqIe {
    pub flags: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub preq_id: u32,
    pub orig_addr: MacAddr,
    pub orig_hwmp_seqno: u32,
    pub orig_ext_addr: Option<MacAddr>,
    pub lifetime: u32,
    pub metric: u32,
    pub target_count: u8,
    pub targets: [PreqTarget; PREQ_MAX_TARGETS],
}

impl Default for PreqIe {
    fn default() -> Self {
        Self {
            flags: 0,
            hop_count: 0,
            ttl: 0,
            preq_id: 0,
            orig_addr: ZERO_MAC,
            orig_hwmp_seqno: 0,
            orig_ext_addr: None,
            lifetime: 0,
            metric: 0,
            target_count: 0,
            targets: [PreqTarget::default(); PREQ_MAX_TARGETS],
        }
    }
}

impl PreqIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(val);
        let flags = r.read_u8()?;
        let hop_count = r.read_u8()?;
        let ttl = r.read_u8()?;
        let preq_id = r.read_le32()?;
        let orig_addr = r.read_mac()?;
        let orig_hwmp_seqno = r.read_le32()?;
        let orig_ext_addr = if (flags & PREQ_FLAG_AE) != 0 {
            Some(r.read_mac()?)
        } else {
            None
        };
        let lifetime = r.read_le32()?;
        let metric = r.read_le32()?;
        let target_count = r.read_u8()?;
        if target_count as usize > PREQ_MAX_TARGETS {
            return Err(FrameError::InvalidElement);
        }
        let mut targets = [PreqTarget::default(); PREQ_MAX_TARGETS];
        for t in targets.iter_mut().take(target_count as usize) {
            t.flags = r.read_u8()?;
            t.target_addr = r.read_mac()?;
            t.target_hwmp_seqno = r.read_le32()?;
        }
        if r.remaining() != 0 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            flags,
            hop_count,
            ttl,
            preq_id,
            orig_addr,
            orig_hwmp_seqno,
            orig_ext_addr,
            lifetime,
            metric,
            target_count,
            targets,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.target_count as usize > PREQ_MAX_TARGETS {
            return Err(FrameError::InvalidElement);
        }
        let mut body = [0u8; 255];
        let mut iw = BufWriter::new(&mut body);
        let flags = if self.orig_ext_addr.is_some() {
            self.flags | PREQ_FLAG_AE
        } else {
            self.flags & !PREQ_FLAG_AE
        };
        iw.write_u8(flags)?;
        iw.write_u8(self.hop_count)?;
        iw.write_u8(self.ttl)?;
        iw.write_le32(self.preq_id)?;
        iw.write_bytes(&self.orig_addr)?;
        iw.write_le32(self.orig_hwmp_seqno)?;
        if let Some(ext) = self.orig_ext_addr {
            iw.write_bytes(&ext)?;
        }
        iw.write_le32(self.lifetime)?;
        iw.write_le32(self.metric)?;
        iw.write_u8(self.target_count)?;
        for t in self.targets.iter().take(self.target_count as usize) {
            iw.write_u8(t.flags)?;
            iw.write_bytes(&t.target_addr)?;
            iw.write_le32(t.target_hwmp_seqno)?;
        }
        write_ie_raw(w, EID_PREQ, iw.written())
    }
}

/// Path Reply IE (EID 131).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrepIe {
    pub flags: u8,
    pub hop_count: u8,
    pub ttl: u8,
    pub target_addr: MacAddr,
    pub target_hwmp_seqno: u32,
    pub target_ext_addr: Option<MacAddr>,
    pub lifetime: u32,
    pub metric: u32,
    pub orig_addr: MacAddr,
    pub orig_hwmp_seqno: u32,
}

impl PrepIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(val);
        let flags = r.read_u8()?;
        let hop_count = r.read_u8()?;
        let ttl = r.read_u8()?;
        let target_addr = r.read_mac()?;
        let target_hwmp_seqno = r.read_le32()?;
        let target_ext_addr = if (flags & PREP_FLAG_AE) != 0 {
            Some(r.read_mac()?)
        } else {
            None
        };
        let lifetime = r.read_le32()?;
        let metric = r.read_le32()?;
        let orig_addr = r.read_mac()?;
        let orig_hwmp_seqno = r.read_le32()?;
        if r.remaining() != 0 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            flags,
            hop_count,
            ttl,
            target_addr,
            target_hwmp_seqno,
            target_ext_addr,
            lifetime,
            metric,
            orig_addr,
            orig_hwmp_seqno,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 64];
        let mut iw = BufWriter::new(&mut body);
        let flags = if self.target_ext_addr.is_some() {
            self.flags | PREP_FLAG_AE
        } else {
            self.flags & !PREP_FLAG_AE
        };
        iw.write_u8(flags)?;
        iw.write_u8(self.hop_count)?;
        iw.write_u8(self.ttl)?;
        iw.write_bytes(&self.target_addr)?;
        iw.write_le32(self.target_hwmp_seqno)?;
        if let Some(ext) = self.target_ext_addr {
            iw.write_bytes(&ext)?;
        }
        iw.write_le32(self.lifetime)?;
        iw.write_le32(self.metric)?;
        iw.write_bytes(&self.orig_addr)?;
        iw.write_le32(self.orig_hwmp_seqno)?;
        write_ie_raw(w, EID_PREP, iw.written())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PerrDest {
    pub flags: u8,
    pub dest_addr: MacAddr,
    pub dest_hwmp_seqno: u32,
    pub dest_ext_addr: Option<MacAddr>,
    pub reason_code: u16,
}

/// Path Error IE (EID 132).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PerrIe {
    pub ttl: u8,
    pub num_dests: u8,
    pub dests: [PerrDest; PERR_MAX_DESTS],
}

impl Default for PerrIe {
    fn default() -> Self {
        Self {
            ttl: 0,
            num_dests: 0,
            dests: [PerrDest::default(); PERR_MAX_DESTS],
        }
    }
}

impl PerrIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(val);
        let ttl = r.read_u8()?;
        let num_dests = r.read_u8()?;
        if num_dests as usize > PERR_MAX_DESTS {
            return Err(FrameError::InvalidElement);
        }
        let mut dests = [PerrDest::default(); PERR_MAX_DESTS];
        for d in dests.iter_mut().take(num_dests as usize) {
            d.flags = r.read_u8()?;
            d.dest_addr = r.read_mac()?;
            d.dest_hwmp_seqno = r.read_le32()?;
            d.dest_ext_addr = if (d.flags & PERR_FLAG_AE) != 0 {
                Some(r.read_mac()?)
            } else {
                None
            };
            d.reason_code = r.read_le16()?;
        }
        if r.remaining() != 0 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            ttl,
            num_dests,
            dests,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.num_dests as usize > PERR_MAX_DESTS {
            return Err(FrameError::InvalidElement);
        }
        let mut body = [0u8; 255];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.ttl)?;
        iw.write_u8(self.num_dests)?;
        for d in self.dests.iter().take(self.num_dests as usize) {
            let flags = if d.dest_ext_addr.is_some() {
                d.flags | PERR_FLAG_AE
            } else {
                d.flags & !PERR_FLAG_AE
            };
            iw.write_u8(flags)?;
            iw.write_bytes(&d.dest_addr)?;
            iw.write_le32(d.dest_hwmp_seqno)?;
            if let Some(ext) = d.dest_ext_addr {
                iw.write_bytes(&ext)?;
            }
            iw.write_le16(d.reason_code)?;
        }
        write_ie_raw(w, EID_PERR, iw.written())
    }
}

/// Proxy Update IE (EID 137).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PxuIe {
    pub flags: u8,
    pub seqno: u8,
    pub proxy_addr: MacAddr,
    pub num_proxied: u8,
    pub proxied_addrs: [MacAddr; PXU_MAX_ADDRS],
}

impl Default for PxuIe {
    fn default() -> Self {
        Self {
            flags: 0,
            seqno: 0,
            proxy_addr: ZERO_MAC,
            num_proxied: 0,
            proxied_addrs: [ZERO_MAC; PXU_MAX_ADDRS],
        }
    }
}

impl PxuIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(val);
        let flags = r.read_u8()?;
        let seqno = r.read_u8()?;
        let proxy_addr = r.read_mac()?;
        let count = r.read_le16()?;
        if count as usize > PXU_MAX_ADDRS {
            return Err(FrameError::InvalidElement);
        }
        let mut proxied_addrs = [ZERO_MAC; PXU_MAX_ADDRS];
        for a in proxied_addrs.iter_mut().take(count as usize) {
            *a = r.read_mac()?;
        }
        if r.remaining() != 0 {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            flags,
            seqno,
            proxy_addr,
            num_proxied: count as u8,
            proxied_addrs,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        if self.num_proxied as usize > PXU_MAX_ADDRS {
            return Err(FrameError::InvalidElement);
        }
        let mut body = [0u8; 255];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.flags)?;
        iw.write_u8(self.seqno)?;
        iw.write_bytes(&self.proxy_addr)?;
        iw.write_le16(self.num_proxied as u16)?;
        for a in self.proxied_addrs.iter().take(self.num_proxied as usize) {
            iw.write_bytes(a)?;
        }
        write_ie_raw(w, EID_PXU, iw.written())
    }
}

/// Proxy Update Confirmation IE (EID 138).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PxucIe {
    pub flags: u8,
    pub seqno: u8,
    pub proxy_addr: MacAddr,
}

impl PxucIe {
    pub fn parse(val: &[u8]) -> Result<Self, FrameError> {
        if val.len() != 8 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(val);
        Ok(Self {
            flags: r.read_u8()?,
            seqno: r.read_u8()?,
            proxy_addr: r.read_mac()?,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        let mut body = [0u8; 8];
        let mut iw = BufWriter::new(&mut body);
        iw.write_u8(self.flags)?;
        iw.write_u8(self.seqno)?;
        iw.write_bytes(&self.proxy_addr)?;
        write_ie_raw(w, EID_PXUC, iw.written())
    }
}

/// Plaintext AMPE IE payload (excluding EID 139 + Length, as encrypted by AES-SIV).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmpeBody {
    pub selected_pairwise_cipher: u32,
    pub local_nonce: [u8; NONCE_LEN],
    pub peer_nonce: [u8; NONCE_LEN],
    pub mgtk: Option<AmpeMgtk>,
    pub igtk: Option<AmpeIgtk>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmpeMgtk {
    pub mgtk: [u8; KEY_128_LEN],
    pub key_rsc: [u8; KEY_RSC_LEN],
    pub key_expiration: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmpeIgtk {
    pub key_id: u16,
    pub ipn: [u8; 6],
    pub igtk: [u8; KEY_128_LEN],
}

impl AmpeBody {
    pub fn parse(plain: &[u8]) -> Result<Self, FrameError> {
        if plain.len() < 68 {
            return Err(FrameError::InvalidElement);
        }
        let mut r = BufReader::new(plain);
        let selected_pairwise_cipher = r.read_be32()?;
        let local_nonce = r.read_array::<NONCE_LEN>()?;
        let peer_nonce = r.read_array::<NONCE_LEN>()?;

        if r.remaining() == 0 {
            return Ok(Self {
                selected_pairwise_cipher,
                local_nonce,
                peer_nonce,
                mgtk: None,
                igtk: None,
            });
        }
        if r.remaining() < 28 {
            return Err(FrameError::InvalidElement);
        }
        let mgtk = Some(AmpeMgtk {
            mgtk: r.read_array::<KEY_128_LEN>()?,
            key_rsc: r.read_array::<KEY_RSC_LEN>()?,
            key_expiration: r.read_le32()?,
        });

        if r.remaining() == 0 {
            return Ok(Self {
                selected_pairwise_cipher,
                local_nonce,
                peer_nonce,
                mgtk,
                igtk: None,
            });
        }
        if r.remaining() != 24 {
            return Err(FrameError::InvalidElement);
        }
        let igtk = Some(AmpeIgtk {
            key_id: r.read_le16()?,
            ipn: r.read_array::<6>()?,
            igtk: r.read_array::<KEY_128_LEN>()?,
        });
        Ok(Self {
            selected_pairwise_cipher,
            local_nonce,
            peer_nonce,
            mgtk,
            igtk,
        })
    }

    pub fn write(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        w.write_be32(self.selected_pairwise_cipher)?;
        w.write_bytes(&self.local_nonce)?;
        w.write_bytes(&self.peer_nonce)?;
        if let Some(ref m) = self.mgtk {
            w.write_bytes(&m.mgtk)?;
            w.write_bytes(&m.key_rsc)?;
            w.write_le32(m.key_expiration)?;
        }
        if let Some(ref i) = self.igtk {
            w.write_le16(i.key_id)?;
            w.write_bytes(&i.ipn)?;
            w.write_bytes(&i.igtk)?;
        }
        Ok(())
    }
}

/// Beacon / Probe Response frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconFrame {
    pub timestamp: u64,
    pub beacon_interval: u16,
    pub capability: u16,
    pub ssid: Option<SsidIe>,
    pub supp_rates: Option<SuppRatesIe>,
    pub ext_rates: Option<ExtRatesIe>,
    pub channel: Option<u8>,
    pub tim: Option<TimIe>,
    pub rsn: Option<RsnIe>,
    pub rsnx: Option<RsnxIe>,
    pub ht_cap: Option<HtCapIe>,
    pub ht_op: Option<HtOpIe>,
    pub csa: Option<CsaIe>,
    pub ext_csa: Option<ExtCsaIe>,
    pub mesh_id: Option<MeshIdIe>,
    pub mesh_config: Option<MeshConfigIe>,
    pub mesh_csa_params: Option<MeshCsaParamsIe>,
}

impl Default for BeaconFrame {
    fn default() -> Self {
        Self {
            timestamp: 0,
            beacon_interval: 100,
            capability: CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE,
            ssid: None,
            supp_rates: None,
            ext_rates: None,
            channel: None,
            tim: None,
            rsn: None,
            rsnx: None,
            ht_cap: None,
            ht_op: None,
            csa: None,
            ext_csa: None,
            mesh_id: None,
            mesh_config: None,
            mesh_csa_params: None,
        }
    }
}

impl BeaconFrame {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let mut out = Self {
            timestamp: r.read_le64()?,
            beacon_interval: r.read_le16()?,
            capability: r.read_le16()?,
            ..Default::default()
        };

        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_SSID => out.ssid = Some(SsidIe::from_bytes(ie.val)?),
                EID_SUPP_RATES => out.supp_rates = Some(SuppRatesIe::parse(ie.val)?),
                EID_EXT_SUPP_RATES => out.ext_rates = Some(ExtRatesIe::parse(ie.val)?),
                EID_DS_PARAMS if ie.val.len() == 1 => out.channel = Some(ie.val[0]),
                EID_DS_PARAMS => return Err(FrameError::InvalidElement),
                EID_TIM => out.tim = Some(TimIe::parse(ie.val)?),
                EID_RSN => out.rsn = Some(RsnIe::parse(ie.val)?),
                EID_RSNX => out.rsnx = Some(RsnxIe::parse(ie.val)?),
                EID_HT_CAP => out.ht_cap = Some(HtCapIe::parse(ie.val)?),
                EID_HT_OP => out.ht_op = Some(HtOpIe::parse(ie.val)?),
                EID_CSA => out.csa = Some(CsaIe::parse(ie.val)?),
                EID_EXT_CSA => out.ext_csa = Some(ExtCsaIe::parse(ie.val)?),
                EID_MESH_ID => out.mesh_id = Some(MeshIdIe::from_bytes(ie.val)?),
                EID_MESH_CONFIG => out.mesh_config = Some(MeshConfigIe::parse(ie.val)?),
                EID_MESH_CSA_PARAMS => out.mesh_csa_params = Some(MeshCsaParamsIe::parse(ie.val)?),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        is_probe_resp: bool,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let subtype = if is_probe_resp {
            FC_STYPE_PROBE_RESP
        } else {
            FC_STYPE_BEACON
        };
        let hdr = MacHeader::mgmt(subtype, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_le64(self.timestamp)?;
        w.write_le16(self.beacon_interval)?;
        w.write_le16(self.capability)?;
        if let Some(ref ssid) = self.ssid {
            ssid.write(w)?;
        }
        if let Some(ref rates) = self.supp_rates {
            rates.write(w, EID_SUPP_RATES)?;
        }
        if let Some(ch) = self.channel {
            write_ie_raw(w, EID_DS_PARAMS, &[ch])?;
        }
        if !is_probe_resp {
            if let Some(ref tim) = self.tim {
                tim.write(w)?;
            }
        }
        if let Some(ref ext) = self.ext_rates {
            ext.write(w, EID_EXT_SUPP_RATES)?;
        }
        if let Some(ref csa) = self.csa {
            csa.write(w)?;
        }
        if let Some(ref ecsa) = self.ext_csa {
            ecsa.write(w)?;
        }
        if let Some(ref rsn) = self.rsn {
            rsn.write(w)?;
        }
        if let Some(ref ht_cap) = self.ht_cap {
            ht_cap.write(w)?;
        }
        if let Some(ref ht_op) = self.ht_op {
            ht_op.write(w)?;
        }
        if let Some(ref mid) = self.mesh_id {
            mid.write(w)?;
        }
        if let Some(ref mcfg) = self.mesh_config {
            mcfg.write(w)?;
        }
        if let Some(ref mcsa) = self.mesh_csa_params {
            mcsa.write(w)?;
        }
        if let Some(ref rsnx) = self.rsnx {
            rsnx.write(w)?;
        }
        Ok(())
    }
}

/// Probe Request frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeReqFrame {
    pub ssid: Option<SsidIe>,
    pub supp_rates: Option<SuppRatesIe>,
    pub ext_rates: Option<ExtRatesIe>,
    pub ht_cap: Option<HtCapIe>,
    pub mesh_id: Option<MeshIdIe>,
}

impl ProbeReqFrame {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut out = Self::default();
        let mut it = IeIter::new(body);
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_SSID => out.ssid = Some(SsidIe::from_bytes(ie.val)?),
                EID_SUPP_RATES => out.supp_rates = Some(SuppRatesIe::parse(ie.val)?),
                EID_EXT_SUPP_RATES => out.ext_rates = Some(ExtRatesIe::parse(ie.val)?),
                EID_HT_CAP => out.ht_cap = Some(HtCapIe::parse(ie.val)?),
                EID_MESH_ID => out.mesh_id = Some(MeshIdIe::from_bytes(ie.val)?),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let hdr = MacHeader::mgmt(FC_STYPE_PROBE_REQ, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        if let Some(ref ssid) = self.ssid {
            ssid.write(w)?;
        }
        if let Some(ref rates) = self.supp_rates {
            rates.write(w, EID_SUPP_RATES)?;
        }
        if let Some(ref ext) = self.ext_rates {
            ext.write(w, EID_EXT_SUPP_RATES)?;
        }
        if let Some(ref ht) = self.ht_cap {
            ht.write(w)?;
        }
        if let Some(ref mid) = self.mesh_id {
            mid.write(w)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaeCommitFrame {
    pub status_code: u16,
    pub group: u16,
    pub is_h2e: bool,
    pub token_len: u8,
    pub token: [u8; SAE_MAX_TOKEN_LEN],
    pub has_scalar_elem: bool,
    pub scalar: [u8; SAE_P256_SCALAR_LEN],
    pub element: [u8; SAE_P256_ELEMENT_LEN],
    pub rejected_groups_count: u8,
    pub rejected_groups: [u16; 8],
}

impl Default for SaeCommitFrame {
    fn default() -> Self {
        Self {
            status_code: STATUS_SUCCESS,
            group: SAE_GROUP_P256,
            is_h2e: false,
            token_len: 0,
            token: [0; SAE_MAX_TOKEN_LEN],
            has_scalar_elem: false,
            scalar: [0; SAE_P256_SCALAR_LEN],
            element: [0; SAE_P256_ELEMENT_LEN],
            rejected_groups_count: 0,
            rejected_groups: [0; 8],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SaeConfirmFrame {
    pub status_code: u16,
    pub send_confirm: u16,
    pub confirm: [u8; SAE_CONFIRM_LEN],
}

/// Authentication frame body (Open System & SAE Commit/Confirm).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFrame {
    Open {
        auth_seq: u16,
        status_code: u16,
    },
    SaeCommit(SaeCommitFrame),
    SaeConfirm(SaeConfirmFrame),
}

impl AuthFrame {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let auth_alg = r.read_le16()?;
        let auth_seq = r.read_le16()?;
        let status_code = r.read_le16()?;

        match auth_alg {
            AUTH_ALG_OPEN => Ok(Self::Open {
                auth_seq,
                status_code,
            }),
            AUTH_ALG_SAE => {
                if auth_seq == SAE_SEQ_COMMIT {
                    let mut c = SaeCommitFrame {
                        status_code,
                        is_h2e: status_code == STATUS_SAE_HASH_TO_ELEMENT,
                        ..Default::default()
                    };
                    if r.remaining() == 0 {
                        if status_code != STATUS_SUCCESS && status_code != STATUS_SAE_HASH_TO_ELEMENT {
                            return Ok(Self::SaeCommit(c));
                        }
                        return Err(FrameError::UnexpectedEof);
                    }
                    c.group = r.read_le16()?;

                    if status_code == STATUS_ANTI_CLOGGING_TOKEN_REQ {
                        let rem = r.remaining_slice();
                        if rem.is_empty() {
                            return Err(FrameError::UnexpectedEof);
                        }
                        if rem.len() >= 3
                            && rem[0] == EID_EXTENSION
                            && (rem[1] as usize) + 2 == rem.len()
                            && rem[1] >= 1
                            && rem[2] == EID_EXT_ANTI_CLOGGING_TOKEN
                        {
                            let tlen = (rem[1] as usize) - 1;
                            if tlen == 0 || tlen > SAE_MAX_TOKEN_LEN {
                                return Err(FrameError::InvalidElement);
                            }
                            c.is_h2e = true;
                            c.token_len = tlen as u8;
                            c.token[..tlen].copy_from_slice(&rem[3..3 + tlen]);
                            return Ok(Self::SaeCommit(c));
                        }
                        if rem.len() > SAE_MAX_TOKEN_LEN {
                            return Err(FrameError::InvalidElement);
                        }
                        c.is_h2e = false;
                        c.token_len = rem.len() as u8;
                        c.token[..rem.len()].copy_from_slice(rem);
                        return Ok(Self::SaeCommit(c));
                    }

                    if status_code != STATUS_SUCCESS && status_code != STATUS_SAE_HASH_TO_ELEMENT {
                        return Ok(Self::SaeCommit(c));
                    }
                    if c.group != SAE_GROUP_P256 {
                        return Ok(Self::SaeCommit(c));
                    }

                    let se_len = SAE_P256_SCALAR_LEN + SAE_P256_ELEMENT_LEN;
                    if r.remaining() < se_len {
                        return Err(FrameError::UnexpectedEof);
                    }
                    if !c.is_h2e {
                        if r.remaining() > se_len {
                            let tlen = r.remaining() - se_len;
                            if tlen > SAE_MAX_TOKEN_LEN {
                                return Err(FrameError::InvalidElement);
                            }
                            let tok = r.read_slice(tlen)?;
                            c.token_len = tlen as u8;
                            c.token[..tlen].copy_from_slice(tok);
                        }
                        c.has_scalar_elem = true;
                        c.scalar = r.read_array::<SAE_P256_SCALAR_LEN>()?;
                        c.element = r.read_array::<SAE_P256_ELEMENT_LEN>()?;
                        return Ok(Self::SaeCommit(c));
                    }

                    c.has_scalar_elem = true;
                    c.scalar = r.read_array::<SAE_P256_SCALAR_LEN>()?;
                    c.element = r.read_array::<SAE_P256_ELEMENT_LEN>()?;

                    let mut it = IeIter::new(r.remaining_slice());
                    while let Some(ie) = it.next_ie() {
                        if ie.id == EID_EXTENSION && !ie.val.is_empty() {
                            let ext_id = ie.val[0];
                            let eval = &ie.val[1..];
                            if ext_id == EID_EXT_ANTI_CLOGGING_TOKEN
                                && !eval.is_empty()
                                && eval.len() <= SAE_MAX_TOKEN_LEN
                            {
                                c.token_len = eval.len() as u8;
                                c.token[..eval.len()].copy_from_slice(eval);
                            } else if ext_id == EID_EXT_REJECTED_GROUPS && (eval.len() & 1) == 0 {
                                let cnt = (eval.len() / 2).min(8);
                                c.rejected_groups_count = cnt as u8;
                                for i in 0..cnt {
                                    c.rejected_groups[i] =
                                        u16::from_le_bytes([eval[i * 2], eval[i * 2 + 1]]);
                                }
                            }
                        }
                    }
                    if it.has_error() {
                        return Err(FrameError::InvalidElement);
                    }
                    Ok(Self::SaeCommit(c))
                } else if auth_seq == SAE_SEQ_CONFIRM {
                    if r.remaining() == 0 && status_code != STATUS_SUCCESS {
                        return Ok(Self::SaeConfirm(SaeConfirmFrame {
                            status_code,
                            send_confirm: 0,
                            confirm: [0; SAE_CONFIRM_LEN],
                        }));
                    }
                    let send_confirm = r.read_le16()?;
                    let confirm = r.read_array::<SAE_CONFIRM_LEN>()?;
                    Ok(Self::SaeConfirm(SaeConfirmFrame {
                        status_code,
                        send_confirm,
                        confirm,
                    }))
                } else {
                    Err(FrameError::InvalidHeader)
                }
            }
            _ => Err(FrameError::Unsupported),
        }
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let hdr = MacHeader::mgmt(FC_STYPE_AUTH, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        match self {
            Self::Open {
                auth_seq,
                status_code,
            } => {
                w.write_le16(AUTH_ALG_OPEN)?;
                w.write_le16(*auth_seq)?;
                w.write_le16(*status_code)
            }
            Self::SaeCommit(c) => {
                w.write_le16(AUTH_ALG_SAE)?;
                w.write_le16(SAE_SEQ_COMMIT)?;
                w.write_le16(c.status_code)?;
                if c.status_code == STATUS_ANTI_CLOGGING_TOKEN_REQ {
                    if c.token_len == 0 || c.token_len as usize > SAE_MAX_TOKEN_LEN {
                        return Err(FrameError::InvalidElement);
                    }
                    w.write_le16(c.group)?;
                    if c.is_h2e {
                        let mut ext = [0u8; 1 + SAE_MAX_TOKEN_LEN];
                        ext[0] = EID_EXT_ANTI_CLOGGING_TOKEN;
                        ext[1..1 + c.token_len as usize]
                            .copy_from_slice(&c.token[..c.token_len as usize]);
                        return write_ie_raw(w, EID_EXTENSION, &ext[..1 + c.token_len as usize]);
                    }
                    return w.write_bytes(&c.token[..c.token_len as usize]);
                }
                if c.status_code != STATUS_SUCCESS && c.status_code != STATUS_SAE_HASH_TO_ELEMENT {
                    if c.status_code == STATUS_UNSUPPORTED_GROUP && c.group != 0 {
                        return w.write_le16(c.group);
                    }
                    return Ok(());
                }
                if !c.has_scalar_elem {
                    return Err(FrameError::InvalidElement);
                }
                w.write_le16(c.group)?;
                let h2e = c.is_h2e || c.status_code == STATUS_SAE_HASH_TO_ELEMENT;
                if !h2e && c.token_len > 0 {
                    if c.token_len as usize > SAE_MAX_TOKEN_LEN {
                        return Err(FrameError::InvalidElement);
                    }
                    w.write_bytes(&c.token[..c.token_len as usize])?;
                }
                w.write_bytes(&c.scalar)?;
                w.write_bytes(&c.element)?;
                if h2e && c.rejected_groups_count > 0 {
                    let cnt = (c.rejected_groups_count as usize).min(8);
                    let mut ext = [0u8; 1 + 16];
                    ext[0] = EID_EXT_REJECTED_GROUPS;
                    for i in 0..cnt {
                        let b = c.rejected_groups[i].to_le_bytes();
                        ext[1 + i * 2] = b[0];
                        ext[1 + i * 2 + 1] = b[1];
                    }
                    write_ie_raw(w, EID_EXTENSION, &ext[..1 + cnt * 2])?;
                }
                if h2e && c.token_len > 0 {
                    if c.token_len as usize > SAE_MAX_TOKEN_LEN {
                        return Err(FrameError::InvalidElement);
                    }
                    let mut ext = [0u8; 1 + SAE_MAX_TOKEN_LEN];
                    ext[0] = EID_EXT_ANTI_CLOGGING_TOKEN;
                    ext[1..1 + c.token_len as usize]
                        .copy_from_slice(&c.token[..c.token_len as usize]);
                    write_ie_raw(w, EID_EXTENSION, &ext[..1 + c.token_len as usize])?;
                }
                Ok(())
            }
            Self::SaeConfirm(c) => {
                w.write_le16(AUTH_ALG_SAE)?;
                w.write_le16(SAE_SEQ_CONFIRM)?;
                w.write_le16(c.status_code)?;
                w.write_le16(c.send_confirm)?;
                w.write_bytes(&c.confirm)
            }
        }
    }
}

/// Association / Reassociation Request frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssocReqFrame {
    pub is_reassoc: bool,
    pub capability: u16,
    pub listen_interval: u16,
    pub current_ap: Option<MacAddr>,
    pub ssid: Option<SsidIe>,
    pub supp_rates: Option<SuppRatesIe>,
    pub ext_rates: Option<ExtRatesIe>,
    pub rsn: Option<RsnIe>,
    pub rsnx: Option<RsnxIe>,
    pub ht_cap: Option<HtCapIe>,
}

impl Default for AssocReqFrame {
    fn default() -> Self {
        Self {
            is_reassoc: false,
            capability: CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE,
            listen_interval: 10,
            current_ap: None,
            ssid: None,
            supp_rates: None,
            ext_rates: None,
            rsn: None,
            rsnx: None,
            ht_cap: None,
        }
    }
}

impl AssocReqFrame {
    pub fn parse_body(body: &[u8], is_reassoc: bool) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let capability = r.read_le16()?;
        let listen_interval = r.read_le16()?;
        let current_ap = if is_reassoc {
            Some(r.read_mac()?)
        } else {
            None
        };
        let mut out = Self {
            is_reassoc,
            capability,
            listen_interval,
            current_ap,
            ..Default::default()
        };
        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_SSID => out.ssid = Some(SsidIe::from_bytes(ie.val)?),
                EID_SUPP_RATES => out.supp_rates = Some(SuppRatesIe::parse(ie.val)?),
                EID_EXT_SUPP_RATES => out.ext_rates = Some(ExtRatesIe::parse(ie.val)?),
                EID_RSN => out.rsn = Some(RsnIe::parse(ie.val)?),
                EID_RSNX => out.rsnx = Some(RsnxIe::parse(ie.val)?),
                EID_HT_CAP => out.ht_cap = Some(HtCapIe::parse(ie.val)?),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let subtype = if self.is_reassoc {
            FC_STYPE_REASSOC_REQ
        } else {
            FC_STYPE_ASSOC_REQ
        };
        let hdr = MacHeader::mgmt(subtype, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_le16(self.capability)?;
        w.write_le16(self.listen_interval)?;
        if self.is_reassoc {
            w.write_bytes(&self.current_ap.unwrap_or(ZERO_MAC))?;
        }
        if let Some(ref ssid) = self.ssid {
            ssid.write(w)?;
        }
        if let Some(ref rates) = self.supp_rates {
            rates.write(w, EID_SUPP_RATES)?;
        }
        if let Some(ref ext) = self.ext_rates {
            ext.write(w, EID_EXT_SUPP_RATES)?;
        }
        if let Some(ref rsn) = self.rsn {
            rsn.write(w)?;
        }
        if let Some(ref ht) = self.ht_cap {
            ht.write(w)?;
        }
        if let Some(ref rsnx) = self.rsnx {
            rsnx.write(w)?;
        }
        Ok(())
    }
}

/// Association / Reassociation Response frame body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssocRespFrame {
    pub is_reassoc: bool,
    pub capability: u16,
    pub status_code: u16,
    pub aid: u16,
    pub supp_rates: Option<SuppRatesIe>,
    pub ext_rates: Option<ExtRatesIe>,
    pub ht_cap: Option<HtCapIe>,
    pub ht_op: Option<HtOpIe>,
}

impl Default for AssocRespFrame {
    fn default() -> Self {
        Self {
            is_reassoc: false,
            capability: CAP_ESS | CAP_SHORT_SLOT_TIME | CAP_SHORT_PREAMBLE,
            status_code: STATUS_SUCCESS,
            aid: 0,
            supp_rates: None,
            ext_rates: None,
            ht_cap: None,
            ht_op: None,
        }
    }
}

impl AssocRespFrame {
    pub fn parse_body(body: &[u8], is_reassoc: bool) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let capability = r.read_le16()?;
        let status_code = r.read_le16()?;
        let aid = r.read_le16()? & 0x3FFF;
        let mut out = Self {
            is_reassoc,
            capability,
            status_code,
            aid,
            ..Default::default()
        };
        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_SUPP_RATES => out.supp_rates = Some(SuppRatesIe::parse(ie.val)?),
                EID_EXT_SUPP_RATES => out.ext_rates = Some(ExtRatesIe::parse(ie.val)?),
                EID_HT_CAP => out.ht_cap = Some(HtCapIe::parse(ie.val)?),
                EID_HT_OP => out.ht_op = Some(HtOpIe::parse(ie.val)?),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let subtype = if self.is_reassoc {
            FC_STYPE_REASSOC_RESP
        } else {
            FC_STYPE_ASSOC_RESP
        };
        let hdr = MacHeader::mgmt(subtype, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_le16(self.capability)?;
        w.write_le16(self.status_code)?;
        w.write_le16(0xC000 | (self.aid & 0x3FFF))?;
        if let Some(ref rates) = self.supp_rates {
            rates.write(w, EID_SUPP_RATES)?;
        }
        if let Some(ref ext) = self.ext_rates {
            ext.write(w, EID_EXT_SUPP_RATES)?;
        }
        if let Some(ref ht) = self.ht_cap {
            ht.write(w)?;
        }
        if let Some(ref htop) = self.ht_op {
            htop.write(w)?;
        }
        Ok(())
    }
}

/// Deauthentication or Disassociation frame body with optional MMIE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeauthFrame {
    pub reason_code: u16,
    pub mmie: Option<(MmieIe, usize)>,
}

pub fn find_mmie_offset(body: &[u8], fixed_len: usize) -> Option<(MmieIe, usize)> {
    if body.len() < fixed_len {
        return None;
    }
    let mut it = IeIter::new(&body[fixed_len..]);
    while let Some(ie) = it.next_ie() {
        if ie.id == EID_MMIE {
            if let Ok(mmie) = MmieIe::parse(ie.val) {
                return Some((mmie, fixed_len + ie.offset));
            }
            return None;
        }
    }
    None
}

impl DeauthFrame {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let reason_code = r.read_le16()?;
        let mmie = if r.remaining() > 0 {
            find_mmie_offset(body, 2)
        } else {
            None
        };
        Ok(Self { reason_code, mmie })
    }

    pub fn build(
        w: &mut BufWriter<'_>,
        is_disassoc: bool,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
        reason_code: u16,
    ) -> Result<(), FrameError> {
        let subtype = if is_disassoc {
            FC_STYPE_DISASSOC
        } else {
            FC_STYPE_DEAUTH
        };
        let hdr = MacHeader::mgmt(subtype, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_le16(reason_code)
    }
}

/// Spectrum Management (Category 0) Channel Switch Announcement Action frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpectrumCsaAction {
    pub csa: CsaIe,
    pub ext_csa: Option<ExtCsaIe>,
    pub mesh_csa_params: Option<MeshCsaParamsIe>,
    pub mmie: Option<(MmieIe, usize)>,
}

impl SpectrumCsaAction {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let cat = r.read_u8()?;
        let act = r.read_u8()?;
        if cat != ACTION_CAT_SPECTRUM_MGMT || act != ACTION_SPECTRUM_CSA {
            return Err(FrameError::InvalidHeader);
        }
        let ie_start = r.pos();
        let mut csa = None;
        let mut ext_csa = None;
        let mut mesh_csa_params = None;
        let mut mmie = None;
        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_CSA => csa = Some(CsaIe::parse(ie.val)?),
                EID_EXT_CSA => ext_csa = Some(ExtCsaIe::parse(ie.val)?),
                EID_MESH_CSA_PARAMS => mesh_csa_params = Some(MeshCsaParamsIe::parse(ie.val)?),
                EID_MMIE => mmie = Some((MmieIe::parse(ie.val)?, ie_start + ie.offset)),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(Self {
            csa: csa.ok_or(FrameError::InvalidElement)?,
            ext_csa,
            mesh_csa_params,
            mmie,
        })
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let hdr = MacHeader::mgmt(FC_STYPE_ACTION, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_u8(ACTION_CAT_SPECTRUM_MGMT)?;
        w.write_u8(ACTION_SPECTRUM_CSA)?;
        self.csa.write(w)?;
        if let Some(ref ec) = self.ext_csa {
            ec.write(w)?;
        }
        if let Some(ref mc) = self.mesh_csa_params {
            mc.write(w)?;
        }
        Ok(())
    }
}

/// Block Ack Action frames (Category 3: ADDBA Req, ADDBA Resp, DELBA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockAckAction {
    AddbaReq {
        dialog_token: u8,
        ba_param_set: u16,
        timeout: u16,
        starting_seq_ctrl: u16,
    },
    AddbaResp {
        dialog_token: u8,
        status_code: u16,
        ba_param_set: u16,
        timeout: u16,
    },
    Delba {
        delba_param_set: u16,
        reason_code: u16,
    },
}

impl BlockAckAction {
    pub const fn make_ba_param_set(amsdu_supported: bool, immediate: bool, tid: u8, buf_size: u16) -> u16 {
        (if amsdu_supported { 1u16 } else { 0 })
            | (if immediate { 0x0002 } else { 0 })
            | (((tid as u16) & 0x0F) << 2)
            | ((buf_size & 0x03FF) << 6)
    }

    pub const fn ba_param_tid(ba_param_set: u16) -> u8 {
        ((ba_param_set >> 2) & 0x0F) as u8
    }

    pub const fn ba_param_buf_size(ba_param_set: u16) -> u16 {
        (ba_param_set >> 6) & 0x03FF
    }

    pub const fn make_delba_param_set(initiator: bool, tid: u8) -> u16 {
        (if initiator { 0x0800 } else { 0 }) | (((tid as u16) & 0x0F) << 12)
    }

    pub const fn delba_initiator(delba_param_set: u16) -> bool {
        (delba_param_set & 0x0800) != 0
    }

    pub const fn delba_tid(delba_param_set: u16) -> u8 {
        ((delba_param_set >> 12) & 0x0F) as u8
    }

    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let cat = r.read_u8()?;
        let act = r.read_u8()?;
        if cat != ACTION_CAT_BLOCK_ACK {
            return Err(FrameError::InvalidHeader);
        }
        match act {
            ACTION_BA_ADDBA_REQ => Ok(Self::AddbaReq {
                dialog_token: r.read_u8()?,
                ba_param_set: r.read_le16()?,
                timeout: r.read_le16()?,
                starting_seq_ctrl: r.read_le16()?,
            }),
            ACTION_BA_ADDBA_RESP => Ok(Self::AddbaResp {
                dialog_token: r.read_u8()?,
                status_code: r.read_le16()?,
                ba_param_set: r.read_le16()?,
                timeout: r.read_le16()?,
            }),
            ACTION_BA_DELBA => Ok(Self::Delba {
                delba_param_set: r.read_le16()?,
                reason_code: r.read_le16()?,
            }),
            _ => Err(FrameError::Unsupported),
        }
    }

    pub fn build(
        &self,
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        bssid: MacAddr,
        seq_num: u16,
    ) -> Result<(), FrameError> {
        let hdr = MacHeader::mgmt(FC_STYPE_ACTION, ra, ta, bssid, seq_num);
        hdr.write(w)?;
        w.write_u8(ACTION_CAT_BLOCK_ACK)?;
        match *self {
            Self::AddbaReq {
                dialog_token,
                ba_param_set,
                timeout,
                starting_seq_ctrl,
            } => {
                w.write_u8(ACTION_BA_ADDBA_REQ)?;
                w.write_u8(dialog_token)?;
                w.write_le16(ba_param_set)?;
                w.write_le16(timeout)?;
                w.write_le16(starting_seq_ctrl)
            }
            Self::AddbaResp {
                dialog_token,
                status_code,
                ba_param_set,
                timeout,
            } => {
                w.write_u8(ACTION_BA_ADDBA_RESP)?;
                w.write_u8(dialog_token)?;
                w.write_le16(status_code)?;
                w.write_le16(ba_param_set)?;
                w.write_le16(timeout)
            }
            Self::Delba {
                delba_param_set,
                reason_code,
            } => {
                w.write_u8(ACTION_BA_DELBA)?;
                w.write_le16(delba_param_set)?;
                w.write_le16(reason_code)
            }
        }
    }
}

/// Self-Protected Action frame (Category 15: Mesh Peering Open/Confirm/Close).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshSelfProtFrame<'a> {
    pub action_code: u8,
    pub capability: u16,
    pub aid: u16,
    pub supp_rates: Option<SuppRatesIe>,
    pub ext_rates: Option<ExtRatesIe>,
    pub rsn: Option<RsnIe>,
    pub ht_cap: Option<HtCapIe>,
    pub ht_op: Option<HtOpIe>,
    pub mesh_id: Option<MeshIdIe>,
    pub mesh_config: Option<MeshConfigIe>,
    pub mpm: Option<MpmIe>,
    pub mic: Option<[u8; MIC_LEN]>,
    pub ampe_ciphertext: Option<&'a [u8]>,
    pub action_body_before_mic_len: usize,
}

impl<'a> Default for MeshSelfProtFrame<'a> {
    fn default() -> Self {
        Self {
            action_code: ACTION_PEERING_OPEN,
            capability: 0,
            aid: 0,
            supp_rates: None,
            ext_rates: None,
            rsn: None,
            ht_cap: None,
            ht_op: None,
            mesh_id: None,
            mesh_config: None,
            mpm: None,
            mic: None,
            ampe_ciphertext: None,
            action_body_before_mic_len: 0,
        }
    }
}

impl<'a> MeshSelfProtFrame<'a> {
    pub fn parse_body(body: &'a [u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let category = r.read_u8()?;
        let action_code = r.read_u8()?;
        if category != ACTION_CAT_SELF_PROTECTED {
            return Err(FrameError::InvalidHeader);
        }
        let (capability, aid) = match action_code {
            ACTION_PEERING_OPEN => (r.read_le16()?, 0),
            ACTION_PEERING_CONFIRM => (r.read_le16()?, r.read_le16()?),
            ACTION_PEERING_CLOSE => (0, 0),
            _ => return Err(FrameError::Unsupported),
        };
        let ie_start = r.pos();
        let mut out = Self {
            action_code,
            capability,
            aid,
            action_body_before_mic_len: body.len(),
            ..Default::default()
        };

        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            let abs_off = ie_start + ie.offset;
            match ie.id {
                EID_SUPP_RATES => out.supp_rates = Some(SuppRatesIe::parse(ie.val)?),
                EID_EXT_SUPP_RATES => out.ext_rates = Some(ExtRatesIe::parse(ie.val)?),
                EID_RSN => out.rsn = Some(RsnIe::parse(ie.val)?),
                EID_HT_CAP => out.ht_cap = Some(HtCapIe::parse(ie.val)?),
                EID_HT_OP => out.ht_op = Some(HtOpIe::parse(ie.val)?),
                EID_MESH_ID => out.mesh_id = Some(MeshIdIe::from_bytes(ie.val)?),
                EID_MESH_CONFIG => out.mesh_config = Some(MeshConfigIe::parse(ie.val)?),
                EID_MPM => out.mpm = Some(MpmIe::parse(ie.val, action_code)?),
                EID_MIC => {
                    if ie.val.len() != MIC_LEN {
                        return Err(FrameError::InvalidElement);
                    }
                    let mut mic = [0u8; MIC_LEN];
                    mic.copy_from_slice(ie.val);
                    out.mic = Some(mic);
                    out.action_body_before_mic_len = abs_off;
                    let tail = it.remaining_slice();
                    if !tail.is_empty() {
                        out.ampe_ciphertext = Some(tail);
                    }
                    return Ok(out);
                }
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    pub fn write_prefix(&self, w: &mut BufWriter<'_>) -> Result<(), FrameError> {
        w.write_u8(ACTION_CAT_SELF_PROTECTED)?;
        w.write_u8(self.action_code)?;
        match self.action_code {
            ACTION_PEERING_OPEN => w.write_le16(self.capability)?,
            ACTION_PEERING_CONFIRM => {
                w.write_le16(self.capability)?;
                w.write_le16(self.aid)?;
            }
            ACTION_PEERING_CLOSE => {}
            _ => return Err(FrameError::Unsupported),
        }
        if let Some(ref rates) = self.supp_rates {
            rates.write(w, EID_SUPP_RATES)?;
        }
        if let Some(ref ext) = self.ext_rates {
            ext.write(w, EID_EXT_SUPP_RATES)?;
        }
        if let Some(ref rsn) = self.rsn {
            rsn.write(w)?;
        }
        if let Some(ref ht) = self.ht_cap {
            ht.write(w)?;
        }
        if let Some(ref htop) = self.ht_op {
            htop.write(w)?;
        }
        if let Some(ref mid) = self.mesh_id {
            mid.write(w)?;
        }
        if let Some(ref mcfg) = self.mesh_config {
            mcfg.write(w)?;
        }
        if let Some(ref mpm) = self.mpm {
            mpm.write(w)?;
        }
        Ok(())
    }
}

/// Mesh Action frame (Category 13: HWMP PREQ/PREP/PERR/RANN, PXU/PXUC, MCSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MeshActionFrame {
    pub action_code: u8,
    pub preq: Option<PreqIe>,
    pub prep: Option<PrepIe>,
    pub perr: Option<PerrIe>,
    pub rann: Option<RannIe>,
    pub pxu: Option<PxuIe>,
    pub pxuc: Option<PxucIe>,
    pub csa: Option<CsaIe>,
    pub ext_csa: Option<ExtCsaIe>,
    pub mesh_csa_params: Option<MeshCsaParamsIe>,
    pub mmie: Option<(MmieIe, usize)>,
}

impl MeshActionFrame {
    pub fn parse_body(body: &[u8]) -> Result<Self, FrameError> {
        let mut r = BufReader::new(body);
        let category = r.read_u8()?;
        let action_code = r.read_u8()?;
        if category != ACTION_CAT_MESH {
            return Err(FrameError::InvalidHeader);
        }
        let ie_start = r.pos();
        let mut out = Self {
            action_code,
            ..Default::default()
        };
        let mut it = IeIter::new(r.remaining_slice());
        while let Some(ie) = it.next_ie() {
            match ie.id {
                EID_PREQ => out.preq = Some(PreqIe::parse(ie.val)?),
                EID_PREP => out.prep = Some(PrepIe::parse(ie.val)?),
                EID_PERR => out.perr = Some(PerrIe::parse(ie.val)?),
                EID_RANN => out.rann = Some(RannIe::parse(ie.val)?),
                EID_PXU => out.pxu = Some(PxuIe::parse(ie.val)?),
                EID_PXUC => out.pxuc = Some(PxucIe::parse(ie.val)?),
                EID_CSA => out.csa = Some(CsaIe::parse(ie.val)?),
                EID_EXT_CSA => out.ext_csa = Some(ExtCsaIe::parse(ie.val)?),
                EID_MESH_CSA_PARAMS => out.mesh_csa_params = Some(MeshCsaParamsIe::parse(ie.val)?),
                EID_MMIE => out.mmie = Some((MmieIe::parse(ie.val)?, ie_start + ie.offset)),
                _ => {}
            }
        }
        if it.has_error() {
            return Err(FrameError::InvalidElement);
        }
        Ok(out)
    }

    fn write_action_hdr(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        action_code: u8,
    ) -> Result<(), FrameError> {
        let hdr = MacHeader::mgmt(FC_STYPE_ACTION, ra, ta, ta, seq_num);
        hdr.write(w)?;
        w.write_u8(ACTION_CAT_MESH)?;
        w.write_u8(action_code)
    }

    pub fn build_preq(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        preq: &PreqIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        preq.write(w)
    }

    pub fn build_prep(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        prep: &PrepIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        prep.write(w)
    }

    pub fn build_perr(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        perr: &PerrIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        perr.write(w)
    }

    pub fn build_rann(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        rann: &RannIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        rann.write(w)
    }

    pub fn build_pxu(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        pxu: &PxuIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        pxu.write(w)
    }

    pub fn build_pxuc(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        pxuc: &PxucIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_HWMP_PATH_SEL)?;
        pxuc.write(w)
    }

    pub fn build_mcsa(
        w: &mut BufWriter<'_>,
        ra: MacAddr,
        ta: MacAddr,
        seq_num: u16,
        csa: &CsaIe,
        ext_csa: Option<&ExtCsaIe>,
        mesh_params: &MeshCsaParamsIe,
    ) -> Result<(), FrameError> {
        Self::write_action_hdr(w, ra, ta, seq_num, ACTION_MESH_CSA)?;
        csa.write(w)?;
        if let Some(ec) = ext_csa {
            ec.write(w)?;
        }
        mesh_params.write(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    const MAC_B: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
    const MAC_C: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
    const MAC_D: MacAddr = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];

    #[test]
    fn mac_header_3addr_and_4addr_qos_roundtrip() {
        let mut buf = [0u8; 64];
        let hdr3 = MacHeader::data_3addr(Some(5), true, false, MAC_A, MAC_B, MAC_C, 0x123);
        let mut w = BufWriter::new(&mut buf);
        hdr3.write(&mut w).unwrap();
        assert_eq!(w.len(), 26);
        let (parsed3, len3) = MacHeader::parse(w.written()).unwrap();
        assert_eq!(len3, 26);
        assert_eq!(parsed3, hdr3);

        let hdr4 = MacHeader::data_4addr(Some(QOS_MESH_CTRL_PRESENT | 6), MAC_A, MAC_B, MAC_C, MAC_D, 42);
        let mut w4 = BufWriter::new(&mut buf);
        hdr4.write(&mut w4).unwrap();
        assert_eq!(w4.len(), 32);
        let (parsed4, len4) = MacHeader::parse(w4.written()).unwrap();
        assert_eq!(len4, 32);
        assert_eq!(parsed4, hdr4);
    }

    #[test]
    fn control_bar_ba_roundtrip() {
        let mut buf = [0u8; 64];
        let bar = ControlFrame::compressed_bar(MAC_A, MAC_B, 3, 120);
        let mut w = BufWriter::new(&mut buf);
        bar.write(&mut w).unwrap();
        assert_eq!(w.len(), 20);
        assert_eq!(ControlFrame::parse(w.written()).unwrap(), bar);

        let mut bitmap = [0u8; 8];
        ControlFrame::ba_set_acked(&mut bitmap, 0);
        ControlFrame::ba_set_acked(&mut bitmap, 9);
        ControlFrame::ba_set_acked(&mut bitmap, 63);
        assert!(ControlFrame::ba_is_acked(&bitmap, 0));
        assert!(ControlFrame::ba_is_acked(&bitmap, 9));
        assert!(!ControlFrame::ba_is_acked(&bitmap, 10));
        let ba = ControlFrame::compressed_ba(MAC_B, MAC_A, 3, 120, bitmap);
        let mut w2 = BufWriter::new(&mut buf);
        ba.write(&mut w2).unwrap();
        assert_eq!(w2.len(), 28);
        assert_eq!(ControlFrame::parse(w2.written()).unwrap(), ba);
    }

    #[test]
    fn mesh_ctrl_and_llc_snap_roundtrip() {
        let mut buf = [0u8; 64];
        let mc = MeshControl {
            flags: MESH_CTRL_AE_2ADDR,
            ae_mode: MESH_CTRL_AE_2ADDR,
            ttl: 31,
            seqno: 0x1122_3344,
            addr5: MAC_C,
            addr6: MAC_D,
        };
        let llc = LlcSnap { ethertype: ETHERTYPE_IPV4 };
        let mut w = BufWriter::new(&mut buf);
        mc.write(&mut w).unwrap();
        llc.write(&mut w).unwrap();
        assert_eq!(w.len(), 18 + 8);

        let mut r = BufReader::new(w.written());
        assert_eq!(MeshControl::parse(&mut r).unwrap(), mc);
        assert_eq!(LlcSnap::parse(&mut r).unwrap(), llc);
    }

    #[test]
    fn hw_ccmp_tx_header_layout() {
        let hdr = MacHeader::data_3addr(Some(0), true, false, MAC_A, MAC_B, MAC_C, 7);
        let mut out = [0u8; 128];
        let plain = b"hello hw ccmp";
        let len = write_hw_ccmp_tx_frame(&mut out, &hdr, 0x0001_0203_0405, 2, plain).unwrap();
        assert_eq!(len, 26 + 8 + plain.len() + 8);
        let (parsed_hdr, hlen) = MacHeader::parse(&out[..len]).unwrap();
        assert!(parsed_hdr.protected_frame);
        let mut chdr = [0u8; 8];
        chdr.copy_from_slice(&out[hlen..hlen + 8]);
        let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
        assert_eq!(pn, 0x0001_0203_0405);
        assert_eq!(kid, 2);
        assert_eq!(&out[hlen + 8..hlen + 8 + plain.len()], plain);
        assert_eq!(&out[len - 8..len], &[0u8; 8]);
    }

    #[test]
    fn all_ies_roundtrip() {
        let mut buf = [0u8; 512];
        let mut w = BufWriter::new(&mut buf);

        SsidIe::from_bytes(b"openmac-net").unwrap().write(&mut w).unwrap();
        let mut supp = SuppRatesIe::default();
        supp.len = 4;
        supp.rates[..4].copy_from_slice(&[0x82, 0x84, 0x8B, 0x96]);
        supp.write(&mut w, EID_SUPP_RATES).unwrap();
        write_ie_raw(&mut w, EID_DS_PARAMS, &[6]).unwrap();

        let mut tim = TimIe::default();
        tim.set_aid(3);
        tim.write(&mut w).unwrap();

        let rsn = RsnIe::wpa3_sae(Some([0xAA; 16]));
        rsn.write(&mut w).unwrap();
        RsnxIe::with_h2e().write(&mut w).unwrap();
        HtCapIe::esp32_ht40().write(&mut w).unwrap();
        HtOpIe::new(6, SecondaryChanOffset::Above, true).write(&mut w).unwrap();
        CsaIe {
            channel_switch_mode: 1,
            new_channel: 11,
            channel_switch_count: 3,
        }
        .write(&mut w)
        .unwrap();
        ExtCsaIe {
            channel_switch_mode: 1,
            new_operating_class: 81,
            new_channel: 11,
            channel_switch_count: 3,
        }
        .write(&mut w)
        .unwrap();
        MeshCsaParamsIe {
            ttl: 31,
            flags: 0x03,
            reason_code: 0,
            precedence: 100,
        }
        .write(&mut w)
        .unwrap();
        let mut mmie = MmieIe {
            key_id: 4,
            ipn: [0; 6],
            mic: [0x55; 8],
        };
        mmie.set_ipn_u64(0x1122_3344_5566);
        mmie.write(&mut w).unwrap();
        MeshIdIe::from_bytes(b"openmac-mesh").unwrap().write(&mut w).unwrap();
        MeshConfigIe {
            path_sel_proto: MESH_CFG_PATH_SEL_HWMP,
            path_sel_metric: MESH_CFG_METRIC_AIRTIME,
            congestion_ctrl: MESH_CFG_CONGESTION_NONE,
            sync_method: MESH_CFG_SYNC_NEIGHBOR_OFFSET,
            auth_proto: MESH_CFG_AUTH_SAE,
            formation_info: 0,
            capability: MESH_CFG_CAP_ACCEPT_PEERINGS | MESH_CFG_CAP_FORWARDING,
        }
        .write(&mut w)
        .unwrap();

        let mut it = IeIter::new(w.written());
        let mut count = 0;
        while let Some(ie) = it.next_ie() {
            count += 1;
            match ie.id {
                EID_SSID => assert_eq!(SsidIe::from_bytes(ie.val).unwrap().as_bytes(), b"openmac-net"),
                EID_TIM => assert!(TimIe::parse(ie.val).unwrap().aid_is_set(3)),
                EID_RSN => assert_eq!(RsnIe::parse(ie.val).unwrap(), rsn),
                EID_RSNX => assert!(RsnxIe::parse(ie.val).unwrap().sae_h2e()),
                EID_HT_CAP => {
                    let hc = HtCapIe::parse(ie.val).unwrap();
                    assert!(hc.supports_40mhz());
                    assert_eq!(hc.mcs0_7_mask(), 0xFF);
                }
                EID_HT_OP => {
                    let ho = HtOpIe::parse(ie.val).unwrap();
                    assert_eq!(ho.secondary_chan_offset(), SecondaryChanOffset::Above);
                    assert!(ho.sta_chan_width_40mhz());
                }
                EID_MMIE => assert_eq!(MmieIe::parse(ie.val).unwrap().ipn_u64(), 0x1122_3344_5566),
                _ => {}
            }
        }
        assert!(!it.has_error());
        assert_eq!(count, 14);
    }

    #[test]
    fn beacon_assoc_auth_ba_and_mesh_action_roundtrip() {
        let mut buf = [0u8; 512];

        // Beacon
        let mut bcn = BeaconFrame::default();
        bcn.ssid = Some(SsidIe::from_bytes(b"jupiter-ap").unwrap());
        bcn.channel = Some(1);
        bcn.tim = Some(TimIe::default());
        bcn.rsn = Some(RsnIe::wpa2_psk(true, false));
        bcn.ht_cap = Some(HtCapIe::esp32_ht20());
        bcn.ht_op = Some(HtOpIe::new(1, SecondaryChanOffset::None, false));
        let mut w = BufWriter::new(&mut buf);
        bcn.build(&mut w, false, [0xFF; 6], MAC_A, MAC_A, 10).unwrap();
        let (_, hlen) = MacHeader::parse(w.written()).unwrap();
        let parsed_bcn = BeaconFrame::parse_body(&w.written()[hlen..]).unwrap();
        assert_eq!(parsed_bcn.ssid.unwrap().as_bytes(), b"jupiter-ap");
        assert!(parsed_bcn.rsn.unwrap().mfpc());

        // AssocReq & AssocResp
        let req = AssocReqFrame {
            is_reassoc: false,
            ssid: Some(SsidIe::from_bytes(b"jupiter-ap").unwrap()),
            rsn: Some(RsnIe::wpa3_sae(Some([0x12; 16]))),
            rsnx: Some(RsnxIe::with_h2e()),
            ht_cap: Some(HtCapIe::esp32_ht20()),
            ..Default::default()
        };
        let mut w2 = BufWriter::new(&mut buf);
        req.build(&mut w2, MAC_A, MAC_B, MAC_A, 11).unwrap();
        let (_, hlen2) = MacHeader::parse(w2.written()).unwrap();
        let parsed_req = AssocReqFrame::parse_body(&w2.written()[hlen2..], false).unwrap();
        assert!(parsed_req.rsnx.unwrap().sae_h2e());

        let resp = AssocRespFrame {
            aid: 3,
            ht_cap: Some(HtCapIe::esp32_ht20()),
            ht_op: Some(HtOpIe::new(1, SecondaryChanOffset::None, false)),
            ..Default::default()
        };
        let mut w3 = BufWriter::new(&mut buf);
        resp.build(&mut w3, MAC_B, MAC_A, MAC_A, 12).unwrap();
        let (_, hlen3) = MacHeader::parse(w3.written()).unwrap();
        assert_eq!(
            AssocRespFrame::parse_body(&w3.written()[hlen3..], false)
                .unwrap()
                .aid,
            3
        );

        // SAE H2E Commit with Rejected Groups + Anti-Clogging Token
        let mut cmt = SaeCommitFrame {
            status_code: STATUS_SAE_HASH_TO_ELEMENT,
            group: SAE_GROUP_P256,
            is_h2e: true,
            has_scalar_elem: true,
            scalar: [0x11; 32],
            element: [0x22; 64],
            rejected_groups_count: 1,
            rejected_groups: [20, 0, 0, 0, 0, 0, 0, 0],
            token_len: 4,
            ..Default::default()
        };
        cmt.token[..4].copy_from_slice(&[1, 2, 3, 4]);
        let auth = AuthFrame::SaeCommit(cmt);
        let mut w4 = BufWriter::new(&mut buf);
        auth.build(&mut w4, MAC_B, MAC_A, MAC_A, 13).unwrap();
        let (_, hlen4) = MacHeader::parse(w4.written()).unwrap();
        assert_eq!(AuthFrame::parse_body(&w4.written()[hlen4..]).unwrap(), auth);

        // ADDBA Req
        let addba = BlockAckAction::AddbaReq {
            dialog_token: 7,
            ba_param_set: BlockAckAction::make_ba_param_set(false, true, 0, 8),
            timeout: 0,
            starting_seq_ctrl: seq_ctrl_make(100, 0),
        };
        let mut w5 = BufWriter::new(&mut buf);
        addba.build(&mut w5, MAC_B, MAC_A, MAC_A, 14).unwrap();
        let (_, hlen5) = MacHeader::parse(w5.written()).unwrap();
        assert_eq!(BlockAckAction::parse_body(&w5.written()[hlen5..]).unwrap(), addba);

        // HWMP RANN & PXU & MCSA
        let rann = RannIe {
            flags: 0x01,
            hop_count: 1,
            ttl: 31,
            root_addr: MAC_A,
            hwmp_seqno: 99,
            interval: 1000,
            metric: 50,
        };
        let mut w6 = BufWriter::new(&mut buf);
        MeshActionFrame::build_rann(&mut w6, [0xFF; 6], MAC_A, 15, &rann).unwrap();
        let (_, hlen6) = MacHeader::parse(w6.written()).unwrap();
        assert_eq!(
            MeshActionFrame::parse_body(&w6.written()[hlen6..])
                .unwrap()
                .rann
                .unwrap(),
            rann
        );

        let mut pxu = PxuIe {
            flags: 0,
            seqno: 5,
            proxy_addr: MAC_A,
            num_proxied: 1,
            ..Default::default()
        };
        pxu.proxied_addrs[0] = MAC_D;
        let mut w7 = BufWriter::new(&mut buf);
        MeshActionFrame::build_pxu(&mut w7, MAC_B, MAC_A, 16, &pxu).unwrap();
        let (_, hlen7) = MacHeader::parse(w7.written()).unwrap();
        assert_eq!(
            MeshActionFrame::parse_body(&w7.written()[hlen7..])
                .unwrap()
                .pxu
                .unwrap(),
            pxu
        );
    }

    #[test]
    fn truncated_frames_fail_cleanly() {
        assert!(MacHeader::parse(&[0u8; 10]).is_err());
        assert!(ControlFrame::parse(&[0u8; 10]).is_err());
        assert!(BeaconFrame::parse_body(&[0u8; 5]).is_err());
        assert!(RsnIe::parse(&[1, 0, 0, 0x0F]).is_err());
        assert!(HtCapIe::parse(&[0u8; 25]).is_err());
        assert!(HtOpIe::parse(&[0u8; 21]).is_err());
        let mut it = IeIter::new(&[0u8, 10, 1, 2]);
        assert!(it.next_ie().is_none());
        assert!(it.has_error());
    }
}
