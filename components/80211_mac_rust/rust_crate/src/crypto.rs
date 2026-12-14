//! Cryptographic wrappers, RAII key zeroisation, RFC 5869 HKDF, IEEE 802.11 PRFs,
//! RFC 3394 AES Key Wrap, RFC 5297 AES-SIV-CMAC-256, CCMP-128, BIP-CMAC-128,
//! and SAE Dragonfly Group 19 (NIST P-256 H2E & Hunting-and-Pecking).

#![allow(dead_code)]

use core::fmt;

use crate::ffi::{self, sys};
use crate::frame::{
    ccmp_parse_hdr, ccmp_write_hdr, MacHeader, MmieIe, CCMP_HDR_LEN, CCMP_MIC_LEN, EID_MMIE,
    FC_TYPE_DATA, FC_TYPE_MGMT, MMIE_LEN, MMIE_MIC_LEN, QOS_TID_MASK,
};
use crate::types::MacAddr;

pub const SHA1_LEN: usize = 20;
pub const SHA256_LEN: usize = 32;
pub const AES_128_KEY_LEN: usize = 16;
pub const AES_SIV_IV_LEN: usize = 16;
pub const CCMP_AAD_MAX_LEN: usize = 30;
pub const CCMP_NONCE_LEN: usize = 13;
pub const SAE_KEY_LEN: usize = 32;
pub const SAE_PMKID_LEN: usize = 16;
pub const SAE_GROUP_P256: u16 = 19;
pub const AMPE_AEK_LEN: usize = 32;
pub const AMPE_MTK_LEN: usize = 16;

pub const STATUS_SUCCESS: u16 = 0;
pub const STATUS_UNSPECIFIED_FAILURE: u16 = 1;
pub const STATUS_ANTI_CLOGGING_TOKEN_REQ: u16 = 76;
pub const STATUS_UNSUPPORTED_GROUP: u16 = 77;
pub const STATUS_SAE_HASH_TO_ELEMENT: u16 = 126;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    InvalidArg,
    BufferTooSmall,
    AuthFailed,
    Replay,
    Unsupported,
    SilentDiscard,
    CryptoBackend,
}

macro_rules! define_raii_key {
    ($name:ident, $len:expr) => {
        #[derive(Clone)]
        pub struct $name([u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            pub const fn new(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub const fn zeroed() -> Self {
                Self([0u8; $len])
            }

            pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
                if slice.len() != $len {
                    return Err(CryptoError::InvalidArg);
                }
                let mut arr = [0u8; $len];
                arr.copy_from_slice(slice);
                Ok(Self(arr))
            }

            pub const fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn as_mut_bytes(&mut self) -> &mut [u8; $len] {
                &mut self.0
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                ffi::zeroize_bytes(&mut self.0);
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                ffi::ct_eq(&self.0, &other.0)
            }
        }

        impl Eq for $name {}

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

define_raii_key!(Key16, 16);
define_raii_key!(Key32, 32);
define_raii_key!(Key48, 48);
define_raii_key!(Key64, 64);

/// Generic stack-allocated secret buffer automatically zeroised on drop.
pub struct SecretBytes<const N: usize>(pub [u8; N]);

impl<const N: usize> SecretBytes<N> {
    pub const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        ffi::zeroize_bytes(&mut self.0);
    }
}

/// Monotonic 48-bit packet number replay tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReplayCounter {
    last_pn: Option<u64>,
}

impl ReplayCounter {
    pub const fn new() -> Self {
        Self { last_pn: None }
    }

    pub const fn with_initial(last_pn: u64) -> Self {
        Self {
            last_pn: Some(last_pn),
        }
    }

    pub const fn last(&self) -> Option<u64> {
        self.last_pn
    }

    pub fn check(&self, pn: u64) -> Result<(), CryptoError> {
        if let Some(last) = self.last_pn {
            if pn <= last {
                return Err(CryptoError::Replay);
            }
        }
        Ok(())
    }

    pub fn commit(&mut self, pn: u64) {
        self.last_pn = Some(pn);
    }

    pub fn reset(&mut self) {
        self.last_pn = None;
    }
}

/// Constant-time byte slice equality check.
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ffi::ct_eq(a, b)
}

/// Zeroise a mutable byte slice in-place.
#[inline]
pub fn zeroize(buf: &mut [u8]) {
    ffi::zeroize_bytes(buf);
}

#[inline]
fn ct_select_u8(mask: u8, a: u8, b: u8) -> u8 {
    (mask & a) | ((!mask) & b)
}

fn ct_select_slice(mask: u8, a: &[u8], b: &[u8], out: &mut [u8]) {
    for i in 0..out.len() {
        out[i] = ct_select_u8(mask, a[i], b[i]);
    }
}

fn ct_is_zero_u32(x: u32) -> u8 {
    let nz = (x | 0u32.wrapping_sub(x)) >> 31;
    ((nz ^ 1) * 0xFF) as u8
}

fn ct_eq_u8(a: u8, b: u8) -> u8 {
    ct_is_zero_u32((a ^ b) as u32)
}

fn ct_mem_eq_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff: u32 = 0;
    for i in 0..a.len() {
        diff |= (a[i] ^ b[i]) as u32;
    }
    ct_is_zero_u32(diff)
}

/// Returns `0xFF` if `a < b` (unsigned big-endian), else `0x00`.
fn ct_lt_be(a: &[u8], b: &[u8]) -> u8 {
    let mut lt: u32 = 0;
    let mut eq: u32 = 1;
    for i in 0..a.len() {
        let ai = a[i] as u32;
        let bi = b[i] as u32;
        let lti = ai.wrapping_sub(bi) >> 31;
        lt |= eq & lti;
        eq &= (ct_is_zero_u32(ai ^ bi) & 1) as u32;
    }
    (lt * 0xFF) as u8
}

// ---------------------------------------------------------------------------
// FFI Hash, HMAC, PBKDF2, AES-CMAC-128, AES-CCM, and RNG Primitives
// ---------------------------------------------------------------------------

const MAX_IOV: usize = 8;

pub fn fill_random(out: &mut [u8]) -> Result<(), CryptoError> {
    if out.is_empty() {
        return Ok(());
    }
    let rc = unsafe { sys::rs_crypto_fill_random(out.as_mut_ptr(), out.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn sha256_vec(parts: &[&[u8]]) -> Result<[u8; SHA256_LEN], CryptoError> {
    if parts.len() > MAX_IOV {
        return Err(CryptoError::InvalidArg);
    }
    let mut addrs = [core::ptr::null::<u8>(); MAX_IOV];
    let mut lens = [0usize; MAX_IOV];
    for (i, p) in parts.iter().enumerate() {
        addrs[i] = if p.is_empty() { &0u8 as *const u8 } else { p.as_ptr() };
        lens[i] = p.len();
    }
    let mut out = [0u8; SHA256_LEN];
    let rc = unsafe {
        sys::rs_crypto_sha256_vec(
            parts.len(),
            if parts.is_empty() { core::ptr::null() } else { addrs.as_ptr() },
            if parts.is_empty() { core::ptr::null() } else { lens.as_ptr() },
            out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn sha256(data: &[u8]) -> Result<[u8; SHA256_LEN], CryptoError> {
    sha256_vec(&[data])
}

pub fn hmac_sha256_vec(key: &[u8], parts: &[&[u8]]) -> Result<[u8; SHA256_LEN], CryptoError> {
    if parts.len() > MAX_IOV {
        return Err(CryptoError::InvalidArg);
    }
    let mut addrs = [core::ptr::null::<u8>(); MAX_IOV];
    let mut lens = [0usize; MAX_IOV];
    for (i, p) in parts.iter().enumerate() {
        addrs[i] = if p.is_empty() { &0u8 as *const u8 } else { p.as_ptr() };
        lens[i] = p.len();
    }
    let kptr = if key.is_empty() { &0u8 as *const u8 } else { key.as_ptr() };
    let mut out = [0u8; SHA256_LEN];
    let rc = unsafe {
        sys::rs_crypto_hmac_sha256_vec(
            kptr,
            key.len(),
            parts.len(),
            if parts.is_empty() { core::ptr::null() } else { addrs.as_ptr() },
            if parts.is_empty() { core::ptr::null() } else { lens.as_ptr() },
            out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; SHA256_LEN], CryptoError> {
    if data.is_empty() {
        hmac_sha256_vec(key, &[])
    } else {
        hmac_sha256_vec(key, &[data])
    }
}

pub fn hmac_sha1_vec(key: &[u8], parts: &[&[u8]]) -> Result<[u8; SHA1_LEN], CryptoError> {
    if parts.len() > MAX_IOV {
        return Err(CryptoError::InvalidArg);
    }
    let mut addrs = [core::ptr::null::<u8>(); MAX_IOV];
    let mut lens = [0usize; MAX_IOV];
    for (i, p) in parts.iter().enumerate() {
        addrs[i] = if p.is_empty() { &0u8 as *const u8 } else { p.as_ptr() };
        lens[i] = p.len();
    }
    let kptr = if key.is_empty() { &0u8 as *const u8 } else { key.as_ptr() };
    let mut out = [0u8; SHA1_LEN];
    let rc = unsafe {
        sys::rs_crypto_hmac_sha1_vec(
            kptr,
            key.len(),
            parts.len(),
            if parts.is_empty() { core::ptr::null() } else { addrs.as_ptr() },
            if parts.is_empty() { core::ptr::null() } else { lens.as_ptr() },
            out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> Result<[u8; SHA1_LEN], CryptoError> {
    if data.is_empty() {
        hmac_sha1_vec(key, &[])
    } else {
        hmac_sha1_vec(key, &[data])
    }
}

pub fn pbkdf2_hmac_sha1(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if iterations == 0 {
        return Err(CryptoError::InvalidArg);
    }
    if out.is_empty() {
        return Ok(());
    }
    let pw = if password.is_empty() { &0u8 as *const u8 } else { password.as_ptr() };
    let sl = if salt.is_empty() { &0u8 as *const u8 } else { salt.as_ptr() };
    let rc = unsafe {
        sys::rs_crypto_pbkdf2_hmac_sha1(
            pw,
            password.len(),
            sl,
            salt.len(),
            iterations,
            out.as_mut_ptr(),
            out.len(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn aes_cmac_128_vec(key: &[u8; AES_128_KEY_LEN], parts: &[&[u8]]) -> Result<[u8; 16], CryptoError> {
    if parts.len() > MAX_IOV {
        return Err(CryptoError::InvalidArg);
    }
    let mut addrs = [core::ptr::null::<u8>(); MAX_IOV];
    let mut lens = [0usize; MAX_IOV];
    for (i, p) in parts.iter().enumerate() {
        addrs[i] = if p.is_empty() { &0u8 as *const u8 } else { p.as_ptr() };
        lens[i] = p.len();
    }
    let mut out = [0u8; 16];
    let rc = unsafe {
        sys::rs_crypto_aes_cmac_128_vec(
            key.as_ptr(),
            parts.len(),
            if parts.is_empty() { core::ptr::null() } else { addrs.as_ptr() },
            if parts.is_empty() { core::ptr::null() } else { lens.as_ptr() },
            out.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn aes_cmac_128(key: &[u8; AES_128_KEY_LEN], data: &[u8]) -> Result<[u8; 16], CryptoError> {
    if data.is_empty() {
        aes_cmac_128_vec(key, &[])
    } else {
        aes_cmac_128_vec(key, &[data])
    }
}

// ---------------------------------------------------------------------------
// RFC 5869 HKDF (SHA-256) and IEEE 802.11 PRFs (SHA-1 & SHA-256)
// ---------------------------------------------------------------------------

pub fn hkdf_extract(salt: Option<&[u8]>, ikm_parts: &[&[u8]]) -> Result<Key32, CryptoError> {
    const ZEROS: [u8; SHA256_LEN] = [0u8; SHA256_LEN];
    let s = match salt {
        Some(b) if !b.is_empty() => b,
        _ => &ZEROS,
    };
    let prk = hmac_sha256_vec(s, ikm_parts)?;
    Ok(Key32::new(prk))
}

pub fn hkdf_expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), CryptoError> {
    if okm.len() > 255 * SHA256_LEN {
        return Err(CryptoError::InvalidArg);
    }
    if okm.is_empty() {
        return Ok(());
    }
    let mut t = SecretBytes::<SHA256_LEN>::zeroed();
    let mut iter: u8 = 1;
    t.0 = hmac_sha256_vec(prk, &[info, &[iter]])?;

    let mut pos = 0usize;
    loop {
        let take = (okm.len() - pos).min(SHA256_LEN);
        okm[pos..pos + take].copy_from_slice(&t.0[..take]);
        pos += take;
        if pos == okm.len() {
            break;
        }
        iter = iter.wrapping_add(1);
        let prev = t.0;
        t.0 = hmac_sha256_vec(prk, &[&prev, info, &[iter]])?;
    }
    Ok(())
}

/// IEEE 802.11-2020 §12.7.1.7.2 `KDF-Hash-Len` (SHA-256).
pub fn sha256_prf_bits(
    key: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
    out_bits: usize,
) -> Result<(), CryptoError> {
    if out_bits > 0xFFFF {
        return Err(CryptoError::InvalidArg);
    }
    if out_bits == 0 {
        return Ok(());
    }
    let out_bytes = out_bits.div_ceil(8);
    if out.len() < out_bytes {
        return Err(CryptoError::BufferTooSmall);
    }

    let length_le = (out_bits as u16).to_le_bytes();
    let mut pos = 0usize;
    let mut counter: u16 = 1;

    while pos < out_bytes {
        let counter_le = counter.to_le_bytes();
        let mut hash = SecretBytes::<SHA256_LEN>::zeroed();
        hash.0 = hmac_sha256_vec(
            key,
            &[&counter_le, label.as_bytes(), context, &length_le],
        )?;
        let remain = out_bytes - pos;
        let take = remain.min(SHA256_LEN);
        out[pos..pos + take].copy_from_slice(&hash.0[..take]);
        pos += take;
        counter = counter.wrapping_add(1);
    }

    if !out_bits.is_multiple_of(8) {
        let mask = 0xFFu8 << (8 - (out_bits % 8));
        out[out_bytes - 1] &= mask;
    }
    Ok(())
}

pub fn sha256_prf(
    key: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let bits = out.len().checked_mul(8).ok_or(CryptoError::InvalidArg)?;
    sha256_prf_bits(key, label, context, out, bits)
}

/// IEEE 802.11i / WPA2 `PRF-X` using HMAC-SHA1:
/// `HMAC-SHA1(K, label || 0x00 || context || counter_u8)` for `counter = 0..`.
pub fn prf_sha1(
    key: &[u8],
    label: &str,
    context: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let mut pos = 0usize;
    let mut counter: u8 = 0;
    while pos < out.len() {
        let mut digest = SecretBytes::<SHA1_LEN>::zeroed();
        digest.0 = hmac_sha1_vec(
            key,
            &[label.as_bytes(), &[0u8], context, &[counter]],
        )?;
        let take = (out.len() - pos).min(SHA1_LEN);
        out[pos..pos + take].copy_from_slice(&digest.0[..take]);
        pos += take;
        counter = counter.checked_add(1).ok_or(CryptoError::InvalidArg)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-Rust AES-128 / AES-192 / AES-256 Block Cipher (Zero-Alloc, Zeroising)
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[rustfmt::skip]
const AES_INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const AES_RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    let hi = (x >> 7) & 1;
    (x << 1) ^ (hi * 0x1b)
}

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

const fn aes_make_te0() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = AES_SBOX[i];
        let s2 = (s << 1) ^ (((s >> 7) & 1) * 0x1b);
        let s3 = s2 ^ s;
        t[i] = ((s2 as u32) << 24) | ((s as u32) << 16) | ((s as u32) << 8) | (s3 as u32);
        i += 1;
    }
    t
}

static AES_TE0: [u32; 256] = aes_make_te0();

struct AesCipher {
    rk: [u32; 60],
    nr: usize,
}

impl Drop for AesCipher {
    fn drop(&mut self) {
        for w in self.rk.iter_mut() {
            unsafe { core::ptr::write_volatile(w, 0) };
        }
    }
}

impl AesCipher {
    fn new(key: &[u8]) -> Result<Self, CryptoError> {
        let (nk, nr) = match key.len() {
            16 => (4usize, 10usize),
            24 => (6usize, 12usize),
            32 => (8usize, 14usize),
            _ => return Err(CryptoError::InvalidArg),
        };
        let mut rk = [0u32; 60];
        for i in 0..nk {
            rk[i] = u32::from_be_bytes([
                key[4 * i],
                key[4 * i + 1],
                key[4 * i + 2],
                key[4 * i + 3],
            ]);
        }
        let sub_word = |w: u32| -> u32 {
            let b = w.to_be_bytes();
            u32::from_be_bytes([
                AES_SBOX[b[0] as usize],
                AES_SBOX[b[1] as usize],
                AES_SBOX[b[2] as usize],
                AES_SBOX[b[3] as usize],
            ])
        };
        for i in nk..(4 * (nr + 1)) {
            let mut temp = rk[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((AES_RCON[i / nk] as u32) << 24);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            rk[i] = rk[i - nk] ^ temp;
        }
        Ok(Self { rk, nr })
    }

    fn add_round_key(&self, state: &mut [u8; 16], round: usize) {
        for c in 0..4 {
            let w = self.rk[round * 4 + c].to_be_bytes();
            for r in 0..4 {
                state[c * 4 + r] ^= w[r];
            }
        }
    }

    /// T-table AES encryption (one 1 KiB table plus rotations). The byte-wise
    /// textbook form costs roughly 8k cycles per block, which capped 802.11s CCMP
    /// throughput near 1 Mbps on a 160 MHz core.
    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let rd = |i: usize| u32::from_be_bytes([block[i], block[i + 1], block[i + 2], block[i + 3]]);
        let mut c0 = rd(0) ^ self.rk[0];
        let mut c1 = rd(4) ^ self.rk[1];
        let mut c2 = rd(8) ^ self.rk[2];
        let mut c3 = rd(12) ^ self.rk[3];
        for round in 1..self.nr {
            let k = round * 4;
            let t0 = AES_TE0[(c0 >> 24) as usize]
                ^ AES_TE0[((c1 >> 16) & 0xff) as usize].rotate_right(8)
                ^ AES_TE0[((c2 >> 8) & 0xff) as usize].rotate_right(16)
                ^ AES_TE0[(c3 & 0xff) as usize].rotate_right(24)
                ^ self.rk[k];
            let t1 = AES_TE0[(c1 >> 24) as usize]
                ^ AES_TE0[((c2 >> 16) & 0xff) as usize].rotate_right(8)
                ^ AES_TE0[((c3 >> 8) & 0xff) as usize].rotate_right(16)
                ^ AES_TE0[(c0 & 0xff) as usize].rotate_right(24)
                ^ self.rk[k + 1];
            let t2 = AES_TE0[(c2 >> 24) as usize]
                ^ AES_TE0[((c3 >> 16) & 0xff) as usize].rotate_right(8)
                ^ AES_TE0[((c0 >> 8) & 0xff) as usize].rotate_right(16)
                ^ AES_TE0[(c1 & 0xff) as usize].rotate_right(24)
                ^ self.rk[k + 2];
            let t3 = AES_TE0[(c3 >> 24) as usize]
                ^ AES_TE0[((c0 >> 16) & 0xff) as usize].rotate_right(8)
                ^ AES_TE0[((c1 >> 8) & 0xff) as usize].rotate_right(16)
                ^ AES_TE0[(c2 & 0xff) as usize].rotate_right(24)
                ^ self.rk[k + 3];
            c0 = t0;
            c1 = t1;
            c2 = t2;
            c3 = t3;
        }
        let k = self.nr * 4;
        let sb = |x: u32| AES_SBOX[(x & 0xff) as usize] as u32;
        let o0 = (sb(c0 >> 24) << 24) | (sb(c1 >> 16) << 16) | (sb(c2 >> 8) << 8) | sb(c3);
        let o1 = (sb(c1 >> 24) << 24) | (sb(c2 >> 16) << 16) | (sb(c3 >> 8) << 8) | sb(c0);
        let o2 = (sb(c2 >> 24) << 24) | (sb(c3 >> 16) << 16) | (sb(c0 >> 8) << 8) | sb(c1);
        let o3 = (sb(c3 >> 24) << 24) | (sb(c0 >> 16) << 16) | (sb(c1 >> 8) << 8) | sb(c2);
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&(o0 ^ self.rk[k]).to_be_bytes());
        out[4..8].copy_from_slice(&(o1 ^ self.rk[k + 1]).to_be_bytes());
        out[8..12].copy_from_slice(&(o2 ^ self.rk[k + 2]).to_be_bytes());
        out[12..16].copy_from_slice(&(o3 ^ self.rk[k + 3]).to_be_bytes());
        out
    }

    fn decrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut s = *block;
        self.add_round_key(&mut s, self.nr);
        for round in (0..self.nr).rev() {
            // InvShiftRows
            let t1 = s[13];
            s[13] = s[9];
            s[9] = s[5];
            s[5] = s[1];
            s[1] = t1;
            s.swap(2, 10);
            s.swap(6, 14);
            let t3 = s[3];
            s[3] = s[7];
            s[7] = s[11];
            s[11] = s[15];
            s[15] = t3;

            for b in s.iter_mut() {
                *b = AES_INV_SBOX[*b as usize];
            }
            self.add_round_key(&mut s, round);
            if round > 0 {
                for c in 0..4 {
                    let i = c * 4;
                    let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                    s[i] = gf_mul(a0, 0x0e) ^ gf_mul(a1, 0x0b) ^ gf_mul(a2, 0x0d) ^ gf_mul(a3, 0x09);
                    s[i + 1] = gf_mul(a0, 0x09) ^ gf_mul(a1, 0x0e) ^ gf_mul(a2, 0x0b) ^ gf_mul(a3, 0x0d);
                    s[i + 2] = gf_mul(a0, 0x0d) ^ gf_mul(a1, 0x09) ^ gf_mul(a2, 0x0e) ^ gf_mul(a3, 0x0b);
                    s[i + 3] = gf_mul(a0, 0x0b) ^ gf_mul(a1, 0x0d) ^ gf_mul(a2, 0x09) ^ gf_mul(a3, 0x0e);
                }
            }
        }
        s
    }
}

// ---------------------------------------------------------------------------
// RFC 3394 AES Key Wrap / Unwrap (for EAPOL-Key Encrypted Key Data)
// ---------------------------------------------------------------------------

const AES_KW_DEFAULT_IV: [u8; 8] = [0xA6; 8];

pub fn aes_key_wrap(kek: &[u8; 16], plain: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
    if plain.len() < 16 || !plain.len().is_multiple_of(8) {
        return Err(CryptoError::InvalidArg);
    }
    let out_len = plain.len() + 8;
    if out.len() < out_len {
        return Err(CryptoError::BufferTooSmall);
    }
    let cipher = AesCipher::new(kek)?;
    let n = plain.len() / 8;
    out[..8].copy_from_slice(&AES_KW_DEFAULT_IV);
    out[8..out_len].copy_from_slice(plain);

    for j in 0..6usize {
        for i in 1..=n {
            let mut blk = [0u8; 16];
            blk[..8].copy_from_slice(&out[..8]);
            blk[8..16].copy_from_slice(&out[i * 8..(i + 1) * 8]);
            let b = cipher.encrypt_block(&blk);
            let t = ((n * j + i) as u64).to_be_bytes();
            out[..8].copy_from_slice(&b[..8]);
            for k in 0..8 {
                out[k] ^= t[k];
            }
            out[i * 8..(i + 1) * 8].copy_from_slice(&b[8..16]);
        }
    }
    Ok(out_len)
}

pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err(CryptoError::InvalidArg);
    }
    let plain_len = wrapped.len() - 8;
    if out.len() < plain_len {
        return Err(CryptoError::BufferTooSmall);
    }
    let cipher = AesCipher::new(kek)?;
    let n = plain_len / 8;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[..8]);
    out[..plain_len].copy_from_slice(&wrapped[8..]);

    for j in (0..6usize).rev() {
        for i in (1..=n).rev() {
            let t = ((n * j + i) as u64).to_be_bytes();
            let mut blk = [0u8; 16];
            for k in 0..8 {
                blk[k] = a[k] ^ t[k];
            }
            blk[8..16].copy_from_slice(&out[(i - 1) * 8..i * 8]);
            let b = cipher.decrypt_block(&blk);
            a.copy_from_slice(&b[..8]);
            out[(i - 1) * 8..i * 8].copy_from_slice(&b[8..16]);
        }
    }

    if !ct_eq(&a, &AES_KW_DEFAULT_IV) {
        zeroize(&mut out[..plain_len]);
        return Err(CryptoError::AuthFailed);
    }
    Ok(plain_len)
}

// ---------------------------------------------------------------------------
// RFC 5297 AES-SIV-CMAC-256 (32 / 48 / 64-byte keys)
// ---------------------------------------------------------------------------

fn gf128_dbl(block: &mut [u8; 16]) {
    let carry = (block[0] & 0x80) != 0;
    for i in 0..15 {
        block[i] = (block[i] << 1) | (block[i + 1] >> 7);
    }
    block[15] <<= 1;
    if carry {
        block[15] ^= 0x87;
    }
}

fn xor16(dst: &mut [u8; 16], src: &[u8; 16]) {
    for i in 0..16 {
        dst[i] ^= src[i];
    }
}

fn aes_cmac_any(key: &[u8], data: &[u8]) -> Result<[u8; 16], CryptoError> {
    if key.len() == AES_128_KEY_LEN {
        let mut k16 = [0u8; 16];
        k16.copy_from_slice(key);
        let res = aes_cmac_128(&k16, data);
        zeroize(&mut k16);
        return res;
    }
    let cipher = AesCipher::new(key)?;
    let l = cipher.encrypt_block(&[0u8; 16]);
    let mut k1 = l;
    gf128_dbl(&mut k1);
    let mut k2 = k1;
    gf128_dbl(&mut k2);

    let n_blocks = data.len().div_ceil(16).max(1);
    let complete = !data.is_empty() && data.len().is_multiple_of(16);
    let mut state = [0u8; 16];

    for i in 0..(n_blocks - 1) {
        let mut blk = [0u8; 16];
        blk.copy_from_slice(&data[i * 16..(i + 1) * 16]);
        xor16(&mut state, &blk);
        state = cipher.encrypt_block(&state);
    }

    let rem = data.len() - (n_blocks - 1) * 16;
    let mut last = [0u8; 16];
    if complete {
        last.copy_from_slice(&data[(n_blocks - 1) * 16..]);
        xor16(&mut last, &k1);
    } else {
        if rem > 0 {
            last[..rem].copy_from_slice(&data[(n_blocks - 1) * 16..]);
        }
        last[rem] = 0x80;
        xor16(&mut last, &k2);
    }
    xor16(&mut state, &last);
    let mac = cipher.encrypt_block(&state);
    zeroize(&mut k1);
    zeroize(&mut k2);
    zeroize(&mut state);
    zeroize(&mut last);
    Ok(mac)
}

fn aes_cmac_with_xorend(key: &[u8], pw: &[u8], d: &[u8; 16]) -> Result<[u8; 16], CryptoError> {
    let cipher = AesCipher::new(key)?;
    let l = cipher.encrypt_block(&[0u8; 16]);
    let mut k1 = l;
    gf128_dbl(&mut k1);
    let mut k2 = k1;
    gf128_dbl(&mut k2);

    let n_blocks = pw.len().div_ceil(16);
    let complete = pw.len().is_multiple_of(16);
    let xorend_start = pw.len() - 16;
    let mut state = [0u8; 16];

    for blk_idx in 0..n_blocks {
        let off = blk_idx * 16;
        let take = (pw.len() - off).min(16);
        let mut block = [0u8; 16];
        block[..take].copy_from_slice(&pw[off..off + take]);
        for j in 0..take {
            let abs_pos = off + j;
            if abs_pos >= xorend_start {
                block[j] ^= d[abs_pos - xorend_start];
            }
        }
        if blk_idx < n_blocks - 1 {
            xor16(&mut state, &block);
            state = cipher.encrypt_block(&state);
        } else {
            if complete {
                xor16(&mut block, &k1);
            } else {
                block[take] = 0x80;
                xor16(&mut block, &k2);
            }
            xor16(&mut state, &block);
            state = cipher.encrypt_block(&state);
        }
        zeroize(&mut block);
    }
    zeroize(&mut k1);
    zeroize(&mut k2);
    Ok(state)
}

fn aes_s2v(key: &[u8], aad_parts: &[&[u8]], pw: &[u8]) -> Result<[u8; 16], CryptoError> {
    let mut d = aes_cmac_any(key, &[0u8; 16])?;
    for &ad in aad_parts {
        let tmp = aes_cmac_any(key, ad)?;
        gf128_dbl(&mut d);
        xor16(&mut d, &tmp);
    }
    let res = if pw.len() >= 16 {
        aes_cmac_with_xorend(key, pw, &d)
    } else {
        gf128_dbl(&mut d);
        let mut tmp = [0u8; 16];
        tmp[..pw.len()].copy_from_slice(pw);
        tmp[pw.len()] = 0x80;
        xor16(&mut d, &tmp);
        let out = aes_cmac_any(key, &d);
        zeroize(&mut tmp);
        out
    };
    zeroize(&mut d);
    res
}

fn aes_ctr_crypt(key: &[u8], iv: &[u8; 16], input: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
    if input.is_empty() {
        return Ok(());
    }
    let cipher = AesCipher::new(key)?;
    let mut ctr = *iv;
    let mut off = 0usize;
    while off < input.len() {
        let mut stream = cipher.encrypt_block(&ctr);
        let take = (input.len() - off).min(16);
        for i in 0..take {
            out[off + i] = input[off + i] ^ stream[i];
        }
        zeroize(&mut stream);
        off += take;
        for b in ctr.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }
    zeroize(&mut ctr);
    Ok(())
}

pub fn aes_siv_encrypt(
    key: &[u8],
    aad_parts: &[&[u8]],
    plaintext: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if key.len() != 32 && key.len() != 48 && key.len() != 64 {
        return Err(CryptoError::InvalidArg);
    }
    let needed = AES_SIV_IV_LEN + plaintext.len();
    if out.len() < needed {
        return Err(CryptoError::BufferTooSmall);
    }
    let klen = key.len() / 2;
    let (k1, k2) = key.split_at(klen);
    let mut v = aes_s2v(k1, aad_parts, plaintext)?;
    out[..AES_SIV_IV_LEN].copy_from_slice(&v);
    v[8] &= 0x7F;
    v[12] &= 0x7F;
    let res = aes_ctr_crypt(k2, &v, plaintext, &mut out[AES_SIV_IV_LEN..needed]);
    zeroize(&mut v);
    res.map(|()| needed)
}

pub fn aes_siv_decrypt(
    key: &[u8],
    aad_parts: &[&[u8]],
    iv_crypt: &[u8],
    out: &mut [u8],
) -> Result<usize, CryptoError> {
    if (key.len() != 32 && key.len() != 48 && key.len() != 64) || iv_crypt.len() < AES_SIV_IV_LEN {
        return Err(CryptoError::InvalidArg);
    }
    let crypt_len = iv_crypt.len() - AES_SIV_IV_LEN;
    if out.len() < crypt_len {
        return Err(CryptoError::BufferTooSmall);
    }
    let klen = key.len() / 2;
    let (k1, k2) = key.split_at(klen);

    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_crypt[..AES_SIV_IV_LEN]);
    iv[8] &= 0x7F;
    iv[12] &= 0x7F;

    if let Err(e) = aes_ctr_crypt(k2, &iv, &iv_crypt[AES_SIV_IV_LEN..], &mut out[..crypt_len]) {
        zeroize(&mut iv);
        zeroize(&mut out[..crypt_len]);
        return Err(e);
    }
    zeroize(&mut iv);

    let mut check = match aes_s2v(k1, aad_parts, &out[..crypt_len]) {
        Ok(c) => c,
        Err(e) => {
            zeroize(&mut out[..crypt_len]);
            return Err(e);
        }
    };

    if !ct_eq(&check, &iv_crypt[..AES_SIV_IV_LEN]) {
        zeroize(&mut check);
        zeroize(&mut out[..crypt_len]);
        return Err(CryptoError::AuthFailed);
    }
    zeroize(&mut check);
    Ok(crypt_len)
}

// ---------------------------------------------------------------------------
// CCMP-128 & BIP-CMAC-128
// ---------------------------------------------------------------------------

pub fn ccmp_build_aad(hdr_bytes: &[u8]) -> Result<([u8; CCMP_AAD_MAX_LEN], usize), CryptoError> {
    let (mh, parsed_len) = MacHeader::parse(hdr_bytes).map_err(|_| CryptoError::InvalidArg)?;
    if parsed_len != hdr_bytes.len() {
        return Err(CryptoError::InvalidArg);
    }
    let mut aad = [0u8; CCMP_AAD_MAX_LEN];
    let mut pos = 0usize;

    // FC[0]: mask subtype bits 4..6 for Data frames; preserve for Management
    aad[pos] = if mh.frame_type as u8 == FC_TYPE_DATA {
        hdr_bytes[0] & 0x8F
    } else {
        hdr_bytes[0]
    };
    pos += 1;

    // FC[1]: preserve ToDS, FromDS, MoreFrag; mask Retry/PwrMgmt/MoreData/Order=0; Protected=1
    aad[pos] = (hdr_bytes[1] & 0x47) | 0x40;
    pos += 1;

    // A1, A2, A3
    aad[pos..pos + 18].copy_from_slice(&hdr_bytes[4..22]);
    pos += 18;

    // Sequence Control: preserve FragNum, mask SeqNum=0
    aad[pos] = hdr_bytes[22] & 0x0F;
    aad[pos + 1] = 0x00;
    pos += 2;

    let mut offset = 24usize;
    if mh.addr4.is_some() {
        aad[pos..pos + 6].copy_from_slice(&hdr_bytes[offset..offset + 6]);
        pos += 6;
        offset += 6;
    }
    if mh.qos_ctrl.is_some() {
        aad[pos] = hdr_bytes[offset] & 0x0F;
        aad[pos + 1] = 0x00;
        pos += 2;
    }
    Ok((aad, pos))
}

pub fn ccmp_build_nonce(priority: u8, is_mgmt: bool, a2: &MacAddr, pn: u64) -> [u8; CCMP_NONCE_LEN] {
    let mut nonce = [0u8; CCMP_NONCE_LEN];
    nonce[0] = (priority & 0x0F) | if is_mgmt { 0x10 } else { 0x00 };
    nonce[1..7].copy_from_slice(a2);
    nonce[7] = ((pn >> 40) & 0xFF) as u8;
    nonce[8] = ((pn >> 32) & 0xFF) as u8;
    nonce[9] = ((pn >> 24) & 0xFF) as u8;
    nonce[10] = ((pn >> 16) & 0xFF) as u8;
    nonce[11] = ((pn >> 8) & 0xFF) as u8;
    nonce[12] = (pn & 0xFF) as u8;
    nonce
}

pub fn ccmp_encrypt_raw(
    key: &Key16,
    nonce: &[u8; CCMP_NONCE_LEN],
    aad: &[u8],
    plain: &[u8],
    cipher_out: &mut [u8],
    mic_out: &mut [u8; CCMP_MIC_LEN],
) -> Result<(), CryptoError> {
    if cipher_out.len() < plain.len() {
        return Err(CryptoError::BufferTooSmall);
    }
    let aad_ptr = if aad.is_empty() { &0u8 as *const u8 } else { aad.as_ptr() };
    let plain_ptr = if plain.is_empty() { &0u8 as *const u8 } else { plain.as_ptr() };
    let cipher_ptr = if plain.is_empty() { &mut 0u8 as *mut u8 } else { cipher_out.as_mut_ptr() };

    let rc = unsafe {
        sys::rs_crypto_aes_ccm_encrypt(
            key.as_bytes().as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad_ptr,
            aad.len(),
            plain_ptr,
            plain.len(),
            cipher_ptr,
            mic_out.as_mut_ptr(),
            CCMP_MIC_LEN,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

pub fn ccmp_decrypt_raw(
    key: &Key16,
    nonce: &[u8; CCMP_NONCE_LEN],
    aad: &[u8],
    cipher: &[u8],
    mic: &[u8; CCMP_MIC_LEN],
    plain_out: &mut [u8],
) -> Result<(), CryptoError> {
    if plain_out.len() < cipher.len() {
        return Err(CryptoError::BufferTooSmall);
    }
    let aad_ptr = if aad.is_empty() { &0u8 as *const u8 } else { aad.as_ptr() };
    let cipher_ptr = if cipher.is_empty() { &0u8 as *const u8 } else { cipher.as_ptr() };
    let plain_ptr = if cipher.is_empty() { &mut 0u8 as *mut u8 } else { plain_out.as_mut_ptr() };

    let rc = unsafe {
        sys::rs_crypto_aes_ccm_decrypt(
            key.as_bytes().as_ptr(),
            nonce.as_ptr(),
            nonce.len(),
            aad_ptr,
            aad.len(),
            cipher_ptr,
            cipher.len(),
            mic.as_ptr(),
            CCMP_MIC_LEN,
            plain_ptr,
        )
    };
    if rc == 0 {
        Ok(())
    } else if rc == -3 {
        zeroize(&mut plain_out[..cipher.len()]);
        Err(CryptoError::AuthFailed)
    } else {
        zeroize(&mut plain_out[..cipher.len()]);
        Err(CryptoError::CryptoBackend)
    }
}

pub fn ccmp_encrypt_frame(
    key: &Key16,
    pn: u64,
    key_id: u8,
    hdr_bytes: &[u8],
    plain: &[u8],
    out_frame: &mut [u8],
) -> Result<usize, CryptoError> {
    if key_id > 3 {
        return Err(CryptoError::InvalidArg);
    }
    let (mh, parsed_len) = MacHeader::parse(hdr_bytes).map_err(|_| CryptoError::InvalidArg)?;
    if parsed_len != hdr_bytes.len() {
        return Err(CryptoError::InvalidArg);
    }
    let needed = hdr_bytes.len() + CCMP_HDR_LEN + plain.len() + CCMP_MIC_LEN;
    if out_frame.len() < needed {
        return Err(CryptoError::BufferTooSmall);
    }

    let (mut aad, aad_len) = ccmp_build_aad(hdr_bytes)?;
    let prio = mh.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
    let is_mgmt = (mh.frame_type as u8) == FC_TYPE_MGMT;
    let mut nonce = ccmp_build_nonce(prio, is_mgmt, &mh.addr2, pn);

    out_frame[..hdr_bytes.len()].copy_from_slice(hdr_bytes);
    out_frame[1] |= 0x40; // Force Protected bit

    let mut chdr = [0u8; CCMP_HDR_LEN];
    ccmp_write_hdr(&mut chdr, pn, key_id).map_err(|_| CryptoError::InvalidArg)?;
    out_frame[hdr_bytes.len()..hdr_bytes.len() + CCMP_HDR_LEN].copy_from_slice(&chdr);

    let cipher_start = hdr_bytes.len() + CCMP_HDR_LEN;
    let mic_start = cipher_start + plain.len();
    let mut mic = [0u8; CCMP_MIC_LEN];

    let res = ccmp_encrypt_raw(
        key,
        &nonce,
        &aad[..aad_len],
        plain,
        &mut out_frame[cipher_start..mic_start],
        &mut mic,
    );
    zeroize(&mut aad);
    zeroize(&mut nonce);
    res?;
    out_frame[mic_start..needed].copy_from_slice(&mic);
    Ok(needed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpDecryptInfo {
    pub hdr_len: usize,
    pub plain_len: usize,
    pub pn: u64,
    pub key_id: u8,
}

pub fn ccmp_decrypt_frame(
    key: &Key16,
    replay: Option<&mut ReplayCounter>,
    frame: &[u8],
    plain_out: &mut [u8],
) -> Result<CcmpDecryptInfo, CryptoError> {
    let (mh, hdr_len) = MacHeader::parse(frame).map_err(|_| CryptoError::InvalidArg)?;
    if !mh.protected_frame || frame.len() < hdr_len + CCMP_HDR_LEN + CCMP_MIC_LEN {
        return Err(CryptoError::InvalidArg);
    }

    let mut chdr = [0u8; CCMP_HDR_LEN];
    chdr.copy_from_slice(&frame[hdr_len..hdr_len + CCMP_HDR_LEN]);
    let (pn, key_id) = ccmp_parse_hdr(&chdr).map_err(|_| CryptoError::InvalidArg)?;

    if let Some(ref rc) = replay {
        rc.check(pn)?;
    }

    let payload_len = frame.len() - hdr_len - CCMP_HDR_LEN - CCMP_MIC_LEN;
    if plain_out.len() < payload_len {
        return Err(CryptoError::BufferTooSmall);
    }

    let (mut aad, aad_len) = ccmp_build_aad(&frame[..hdr_len])?;
    let prio = mh.qos_ctrl.map_or(0, |q| (q & QOS_TID_MASK) as u8);
    let is_mgmt = (mh.frame_type as u8) == FC_TYPE_MGMT;
    let mut nonce = ccmp_build_nonce(prio, is_mgmt, &mh.addr2, pn);

    let cipher_start = hdr_len + CCMP_HDR_LEN;
    let mic_start = cipher_start + payload_len;
    let mut mic = [0u8; CCMP_MIC_LEN];
    mic.copy_from_slice(&frame[mic_start..mic_start + CCMP_MIC_LEN]);

    let res = ccmp_decrypt_raw(
        key,
        &nonce,
        &aad[..aad_len],
        &frame[cipher_start..mic_start],
        &mic,
        &mut plain_out[..payload_len],
    );
    zeroize(&mut aad);
    zeroize(&mut nonce);
    res?;

    if let Some(rc) = replay {
        rc.commit(pn);
    }

    Ok(CcmpDecryptInfo {
        hdr_len,
        plain_len: payload_len,
        pn,
        key_id,
    })
}

fn bip_compute_mic(
    igtk: &Key16,
    mgmt_frame: &[u8],
    mmie_frame_offset: usize,
) -> Result<[u8; MMIE_MIC_LEN], CryptoError> {
    if mgmt_frame.len() < 24 + 18
        || mmie_frame_offset < 24
        || mmie_frame_offset + 18 != mgmt_frame.len()
    {
        return Err(CryptoError::InvalidArg);
    }
    // IEEE 802.11-2020 §12.5.4.3 BIP AAD: FC[0] | (FC[1] & 0x47) | A1 | A2 | A3
    let mut aad = [0u8; 20];
    aad[0] = mgmt_frame[0];
    aad[1] = mgmt_frame[1] & 0x47;
    aad[2..20].copy_from_slice(&mgmt_frame[4..22]);

    let body_part = &mgmt_frame[24..mmie_frame_offset + 10];
    let zero_mic = [0u8; MMIE_MIC_LEN];
    let full = aes_cmac_128_vec(igtk.as_bytes(), &[&aad, body_part, &zero_mic])?;
    let mut mic = [0u8; MMIE_MIC_LEN];
    mic.copy_from_slice(&full[..MMIE_MIC_LEN]);
    Ok(mic)
}

pub fn bip_cmac_128_sign(
    igtk: &Key16,
    key_id: u16,
    ipn: u64,
    mgmt_frame: &mut [u8],
    mmie_frame_offset: usize,
) -> Result<(), CryptoError> {
    if mmie_frame_offset < 24 || mmie_frame_offset + 18 != mgmt_frame.len() {
        return Err(CryptoError::InvalidArg);
    }
    {
        let mmie = &mut mgmt_frame[mmie_frame_offset..mmie_frame_offset + 18];
        mmie[0] = EID_MMIE;
        mmie[1] = MMIE_LEN as u8;
        mmie[2..4].copy_from_slice(&key_id.to_le_bytes());
        for i in 0..6 {
            mmie[4 + i] = ((ipn >> (i * 8)) & 0xFF) as u8;
        }
        mmie[10..18].fill(0);
    }
    let mic = bip_compute_mic(igtk, mgmt_frame, mmie_frame_offset)?;
    mgmt_frame[mmie_frame_offset + 10..mmie_frame_offset + 18].copy_from_slice(&mic);
    Ok(())
}

pub fn bip_cmac_128_verify(
    igtk: &Key16,
    expected_key_id: u16,
    replay: Option<&mut ReplayCounter>,
    mgmt_frame: &[u8],
    mmie_frame_offset: usize,
) -> Result<u64, CryptoError> {
    if mmie_frame_offset < 24 || mmie_frame_offset + 18 != mgmt_frame.len() {
        return Err(CryptoError::InvalidArg);
    }
    let mmie_raw = &mgmt_frame[mmie_frame_offset..mmie_frame_offset + 18];
    if mmie_raw[0] != EID_MMIE || mmie_raw[1] != MMIE_LEN as u8 {
        return Err(CryptoError::InvalidArg);
    }
    let parsed = MmieIe::parse(&mmie_raw[2..]).map_err(|_| CryptoError::InvalidArg)?;
    if parsed.key_id != expected_key_id {
        return Err(CryptoError::AuthFailed);
    }
    let ipn = parsed.ipn_u64();
    if let Some(ref rc) = replay {
        rc.check(ipn)?;
    }

    let expected_mic = bip_compute_mic(igtk, mgmt_frame, mmie_frame_offset)?;
    if !ct_eq(&expected_mic, &parsed.mic) {
        return Err(CryptoError::AuthFailed);
    }
    if let Some(rc) = replay {
        rc.commit(ipn);
    }
    Ok(ipn)
}

// ---------------------------------------------------------------------------
// AMPE Key Derivation (IEEE 802.11-2020 §12.11.4)
// ---------------------------------------------------------------------------

const AKM_SAE_WIRE: [u8; 4] = [0x00, 0x0F, 0xAC, 0x08];

pub fn ampe_derive_aek(
    pmk: &Key32,
    local_mac: &MacAddr,
    peer_mac: &MacAddr,
) -> Result<Key32, CryptoError> {
    let mut ctx = SecretBytes::<16>::zeroed();
    ctx.0[..4].copy_from_slice(&AKM_SAE_WIRE);
    if local_mac < peer_mac {
        ctx.0[4..10].copy_from_slice(local_mac);
        ctx.0[10..16].copy_from_slice(peer_mac);
    } else {
        ctx.0[4..10].copy_from_slice(peer_mac);
        ctx.0[10..16].copy_from_slice(local_mac);
    }
    let mut aek = Key32::zeroed();
    sha256_prf(pmk.as_bytes(), "AEK Derivation", &ctx.0, aek.as_mut_bytes())?;
    Ok(aek)
}

pub fn ampe_derive_mtk(
    pmk: &Key32,
    local_nonce: &[u8; 32],
    peer_nonce: &[u8; 32],
    local_link_id: u16,
    peer_link_id: u16,
    local_mac: &MacAddr,
    peer_mac: &MacAddr,
) -> Result<Key16, CryptoError> {
    let mut ctx = SecretBytes::<84>::zeroed();
    if local_nonce < peer_nonce {
        ctx.0[..32].copy_from_slice(local_nonce);
        ctx.0[32..64].copy_from_slice(peer_nonce);
    } else {
        ctx.0[..32].copy_from_slice(peer_nonce);
        ctx.0[32..64].copy_from_slice(local_nonce);
    }
    let (min_id, max_id) = if local_link_id < peer_link_id {
        (local_link_id, peer_link_id)
    } else {
        (peer_link_id, local_link_id)
    };
    ctx.0[64..66].copy_from_slice(&min_id.to_le_bytes());
    ctx.0[66..68].copy_from_slice(&max_id.to_le_bytes());
    ctx.0[68..72].copy_from_slice(&AKM_SAE_WIRE);
    if local_mac < peer_mac {
        ctx.0[72..78].copy_from_slice(local_mac);
        ctx.0[78..84].copy_from_slice(peer_mac);
    } else {
        ctx.0[72..78].copy_from_slice(peer_mac);
        ctx.0[78..84].copy_from_slice(local_mac);
    }
    let mut mtk = Key16::zeroed();
    sha256_prf(
        pmk.as_bytes(),
        "Temporal Key Derivation",
        &ctx.0,
        mtk.as_mut_bytes(),
    )?;
    Ok(mtk)
}

// ---------------------------------------------------------------------------
// SAE Dragonfly Group 19 (NIST P-256: H2E SSWU + Hunting-and-Pecking)
// ---------------------------------------------------------------------------

const P256_BYTES: usize = 32;

const P256_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

const P256_N: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

const P256_N_MINUS_1: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50,
];

const P256_A: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFC,
];

const P256_B: [u8; 32] = [
    0x5A, 0xC6, 0x35, 0xD8, 0xAA, 0x3A, 0x93, 0xE7,
    0xB3, 0xEB, 0xBD, 0x55, 0x76, 0x98, 0x86, 0xBC,
    0x65, 0x1D, 0x06, 0xB0, 0xCC, 0x53, 0xB0, 0xF6,
    0x3B, 0xCE, 0x3C, 0x3E, 0x27, 0xD2, 0x60, 0x4B,
];

// z = -10 mod P
const P256_Z: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF5,
];

// P - 2
const P256_P_MINUS_2: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFD,
];

// 2^256 mod P
const P256_R256_MOD_P: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFE,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

const ONE_32: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
];

fn mod_add(a: &[u8; 32], b: &[u8; 32], m: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    let rc = unsafe {
        sys::rs_crypto_mod_add(a.as_ptr(), b.as_ptr(), m.as_ptr(), out.as_mut_ptr())
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn mod_mul(a: &[u8; 32], b: &[u8; 32], m: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut out = [0u8; 32];
    let rc = unsafe {
        sys::rs_crypto_mod_mul(a.as_ptr(), b.as_ptr(), m.as_ptr(), out.as_mut_ptr())
    };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn be_sub_raw(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: u16 = 0;
    for i in (0..32).rev() {
        let ai = a[i] as u16;
        let bi = b[i] as u16 + borrow;
        if ai < bi {
            out[i] = (ai + 256 - bi) as u8;
            borrow = 1;
        } else {
            out[i] = (ai - bi) as u8;
            borrow = 0;
        }
    }
    out
}

fn mod_neg(x: &[u8; 32], m: &[u8; 32]) -> [u8; 32] {
    let is_zero = ct_mem_eq_mask(x, &[0u8; 32]);
    let neg = be_sub_raw(m, x);
    let mut out = [0u8; 32];
    ct_select_slice(is_zero, &[0u8; 32], &neg, &mut out);
    out
}

fn mod_pow(base: &[u8; 32], exp: &[u8; 32], m: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut acc = ONE_32;
    let mut b = *base;
    for byte in exp.iter().rev() {
        for bit in 0..8 {
            if ((byte >> bit) & 1) != 0 {
                acc = mod_mul(&acc, &b, m)?;
            }
            b = mod_mul(&b, &b, m)?;
        }
    }
    Ok(acc)
}

fn mod_reduce_48_p(val: &[u8; 48]) -> Result<[u8; 32], CryptoError> {
    let mut hi = [0u8; 32];
    hi[16..32].copy_from_slice(&val[..16]);
    let mut lo = [0u8; 32];
    lo.copy_from_slice(&val[16..48]);
    let scaled = mod_mul(&hi, &P256_R256_MOD_P, &P256_P)?;
    mod_add(&scaled, &lo, &P256_P)
}

fn p256_solve_y_sq(x: &[u8; 32]) -> Result<([u8; 32], bool, [u8; 32]), CryptoError> {
    let mut y_sq = [0u8; 32];
    let mut is_qr = false;
    let mut y_sqrt = [0u8; 32];
    let rc = unsafe {
        sys::rs_crypto_p256_solve_y_sq(
            x.as_ptr(),
            y_sq.as_mut_ptr(),
            &mut is_qr,
            y_sqrt.as_mut_ptr(),
        )
    };
    if rc == 0 {
        Ok((y_sq, is_qr, y_sqrt))
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn p256_solve_y_sq_qr_only(x: &[u8; 32]) -> Result<([u8; 32], bool), CryptoError> {
    let mut y_sq = [0u8; 32];
    let mut is_qr = false;
    let rc = unsafe {
        sys::rs_crypto_p256_solve_y_sq(
            x.as_ptr(),
            y_sq.as_mut_ptr(),
            &mut is_qr,
            core::ptr::null_mut(),
        )
    };
    if rc == 0 {
        Ok((y_sq, is_qr))
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn p256_scalar_mul(scalar: &[u8; 32], pt: Option<&[u8; 64]>) -> Result<[u8; 64], CryptoError> {
    let mut out = [0u8; 64];
    let ptr = pt.map_or(core::ptr::null(), |p| p.as_ptr());
    let rc = unsafe { sys::rs_crypto_p256_scalar_mul(scalar.as_ptr(), ptr, out.as_mut_ptr()) };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn p256_point_add(p: &[u8; 64], q: &[u8; 64]) -> Result<[u8; 64], CryptoError> {
    let mut out = [0u8; 64];
    let rc = unsafe { sys::rs_crypto_p256_point_add(p.as_ptr(), q.as_ptr(), out.as_mut_ptr()) };
    if rc == 0 {
        Ok(out)
    } else {
        Err(CryptoError::CryptoBackend)
    }
}

fn p256_point_is_on_curve(pt: &[u8; 64]) -> bool {
    unsafe { sys::rs_crypto_p256_point_is_on_curve(pt.as_ptr()) }
}

fn p256_invert_point(pt: &mut [u8; 64]) {
    let mut y = [0u8; 32];
    y.copy_from_slice(&pt[32..64]);
    let neg_y = mod_neg(&y, &P256_P);
    pt[32..64].copy_from_slice(&neg_y);
    zeroize(&mut y);
}

fn sae_max_min_mac(a: &MacAddr, b: &MacAddr) -> [u8; 12] {
    let mut out = [0u8; 12];
    if a > b {
        out[..6].copy_from_slice(a);
        out[6..12].copy_from_slice(b);
    } else {
        out[..6].copy_from_slice(b);
        out[6..12].copy_from_slice(a);
    }
    out
}

fn is_gt_one_and_lt_n(s: &[u8; 32]) -> bool {
    ct_lt_be(&ONE_32, s) == 0xFF && ct_lt_be(s, &P256_N) == 0xFF
}

fn random_scalar_gt1_lt_n(
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<[u8; 32], CryptoError> {
    let mut buf = SecretBytes::<32>::zeroed();
    for _ in 0..64 {
        rng(&mut buf.0)?;
        if is_gt_one_and_lt_n(&buf.0) {
            return Ok(buf.0);
        }
    }
    Err(CryptoError::CryptoBackend)
}

/// Simplified SWU for NIST P-256 (z = -10) per RFC 9380 / IEEE 802.11-2020 §12.4.4.2.2.
fn p256_sswu(u: &[u8; 32]) -> Result<[u8; 64], CryptoError> {
    let u2 = mod_mul(u, u, &P256_P)?;
    let t1 = mod_mul(&P256_Z, &u2, &P256_P)?; // z * u^2
    let t2 = mod_mul(&t1, &t1, &P256_P)?;
    let m = mod_add(&t1, &t2, &P256_P)?;
    let m_is_zero = ct_mem_eq_mask(&m, &[0u8; 32]);

    // t = m^(p-2) mod p
    let t = mod_pow(&m, &P256_P_MINUS_2, &P256_P)?;

    // x1a = b / (z * a) mod p
    let za = mod_mul(&P256_Z, &P256_A, &P256_P)?;
    let za_inv = mod_pow(&za, &P256_P_MINUS_2, &P256_P)?;
    let x1a = mod_mul(&P256_B, &za_inv, &P256_P)?;

    // x1b = (-b / a) * (1 + t) mod p
    let neg_b = mod_neg(&P256_B, &P256_P);
    let a_inv = mod_pow(&P256_A, &P256_P_MINUS_2, &P256_P)?;
    let neg_b_over_a = mod_mul(&neg_b, &a_inv, &P256_P)?;
    let one_plus_t = mod_add(&ONE_32, &t, &P256_P)?;
    let x1b = mod_mul(&neg_b_over_a, &one_plus_t, &P256_P)?;

    let mut x1 = [0u8; 32];
    ct_select_slice(m_is_zero, &x1a, &x1b, &mut x1);
    let x2 = mod_mul(&t1, &x1, &P256_P)?;

    let (_gx1, is_qr1, y1) = p256_solve_y_sq(&x1)?;
    let (_gx2, _is_qr2, y2) = p256_solve_y_sq(&x2)?;

    let qr1_mask = if is_qr1 { 0xFF } else { 0x00 };
    let mut pt = [0u8; 64];
    ct_select_slice(qr1_mask, &x1, &x2, &mut pt[..32]);
    let mut y_pos = [0u8; 32];
    ct_select_slice(qr1_mask, &y1, &y2, &mut y_pos);

    let y_neg = mod_neg(&y_pos, &P256_P);
    let lsb_eq = ct_eq_u8(u[31] & 1, y_pos[31] & 1);
    ct_select_slice(lsb_eq, &y_pos, &y_neg, &mut pt[32..64]);

    if !p256_point_is_on_curve(&pt) {
        return Err(CryptoError::CryptoBackend);
    }
    Ok(pt)
}

fn p256_derive_pwe_h2e(
    own_mac: &MacAddr,
    peer_mac: &MacAddr,
    passphrase: &[u8],
    ssid_or_mesh_id: &[u8],
) -> Result<[u8; 64], CryptoError> {
    let pwd_seed = hkdf_extract(Some(ssid_or_mesh_id), &[passphrase])?;
    let mut pwd_val = SecretBytes::<48>::zeroed();

    hkdf_expand(
        pwd_seed.as_bytes(),
        b"SAE Hash to Element u1 P1",
        &mut pwd_val.0,
    )?;
    let u1 = mod_reduce_48_p(&pwd_val.0)?;
    let p1 = p256_sswu(&u1)?;

    hkdf_expand(
        pwd_seed.as_bytes(),
        b"SAE Hash to Element u2 P2",
        &mut pwd_val.0,
    )?;
    let u2 = mod_reduce_48_p(&pwd_val.0)?;
    let p2 = p256_sswu(&u2)?;

    let pt = p256_point_add(&p1, &p2)?;
    let addrs = sae_max_min_mac(own_mac, peer_mac);
    let val_key = hkdf_extract(None, &[&addrs])?;

    // val = (val_key mod (N - 1)) + 1
    let reduced = if ct_lt_be(val_key.as_bytes(), &P256_N_MINUS_1) == 0xFF {
        *val_key.as_bytes()
    } else {
        be_sub_raw(val_key.as_bytes(), &P256_N_MINUS_1)
    };
    let val = mod_add(&reduced, &ONE_32, &P256_N)?;

    let pwe = p256_scalar_mul(&val, Some(&pt))?;
    if !p256_point_is_on_curve(&pwe) {
        return Err(CryptoError::CryptoBackend);
    }
    Ok(pwe)
}

fn p256_derive_pwe_hp(
    own_mac: &MacAddr,
    peer_mac: &MacAddr,
    passphrase: &[u8],
    rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
) -> Result<[u8; 64], CryptoError> {
    if passphrase.len() > 128 {
        return Err(CryptoError::InvalidArg);
    }
    let mut stub_pw = SecretBytes::<128>::zeroed();
    let mut tmp_pw = SecretBytes::<128>::zeroed();
    rng(&mut stub_pw.0[..passphrase.len()])?;

    let addrs = sae_max_min_mac(own_mac, peer_mac);
    let mut found: u8 = 0;
    let mut x_bin = SecretBytes::<32>::zeroed();
    let mut pwd_seed_odd: u8 = 0;
    let mut counter: u8 = 1;

    while counter <= 40 || found == 0 {
        if counter > 200 {
            return Err(CryptoError::CryptoBackend);
        }
        ct_select_slice(
            found,
            &stub_pw.0[..passphrase.len()],
            passphrase,
            &mut tmp_pw.0[..passphrase.len()],
        );
        let mut pwd_seed = SecretBytes::<SHA256_LEN>::zeroed();
        pwd_seed.0 = hmac_sha256_vec(&addrs, &[&tmp_pw.0[..passphrase.len()], &[counter]])?;

        let mut x_cand = [0u8; 32];
        sha256_prf_bits(
            &pwd_seed.0,
            "SAE Hunting and Pecking",
            &P256_P,
            &mut x_cand,
            256,
        )?;
        let in_range = ct_lt_be(&x_cand, &P256_P);
        // Clamp out-of-range x_cand to 0 before calling solve_y_sq
        let mut x_safe = [0u8; 32];
        ct_select_slice(in_range, &x_cand, &[0u8; 32], &mut x_safe);

        let (_y_sq, is_qr) = p256_solve_y_sq_qr_only(&x_safe)?;
        let valid = in_range & if is_qr { 0xFF } else { 0x00 };

        let cur_x = x_bin.0;
        ct_select_slice(found, &cur_x, &x_cand, &mut x_bin.0);
        pwd_seed_odd = ct_select_u8(found, pwd_seed_odd, pwd_seed.0[SHA256_LEN - 1] & 0x01);
        found |= valid;
        counter += 1;
    }

    let (_y_sq, _is_qr, y1) = p256_solve_y_sq(&x_bin.0)?;
    let y2 = mod_neg(&y1, &P256_P);
    let is_eq = ct_eq_u8(pwd_seed_odd, y1[31] & 0x01);

    let mut pwe = [0u8; 64];
    pwe[..32].copy_from_slice(&x_bin.0);
    ct_select_slice(is_eq, &y1, &y2, &mut pwe[32..64]);
    if !p256_point_is_on_curve(&pwe) {
        return Err(CryptoError::CryptoBackend);
    }
    Ok(pwe)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaeState {
    Nothing,
    Committed,
    Confirmed,
    Accepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaeCommitData {
    pub status_code: u16,
    pub group: u16,
    pub is_h2e: bool,
    pub token_len: u8,
    pub token: [u8; 64],
    pub has_scalar_elem: bool,
    pub scalar: [u8; 32],
    pub element: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaeConfirmData {
    pub status_code: u16,
    pub send_confirm: u16,
    pub confirm: [u8; 32],
}

/// SAE Dragonfly Group 19 state machine (works for both 802.11s Mesh and WPA3-SAE STA/AP).
pub struct SaeContext {
    pub state: SaeState,
    pub group: u16,
    pub h2e: bool,
    pub send_confirm: u16,
    pub peer_rc: u16,
    pub sync: u8,
    has_pwe: bool,
    pwe: [u8; 64],
    has_commit: bool,
    sae_rand: [u8; 32],
    pub own_scalar: [u8; 32],
    pub own_element: [u8; 64],
    has_peer_commit: bool,
    pub peer_scalar: [u8; 32],
    pub peer_element: [u8; 64],
    has_peer_scalar_accepted: bool,
    peer_scalar_accepted: [u8; 32],
    pub has_keys: bool,
    pub kck: Key32,
    pub pmk: Key32,
    pub pmkid: [u8; SAE_PMKID_LEN],
}

impl Drop for SaeContext {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Default for SaeContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SaeContext {
    pub const fn new() -> Self {
        Self {
            state: SaeState::Nothing,
            group: SAE_GROUP_P256,
            h2e: false,
            send_confirm: 0,
            peer_rc: 0,
            sync: 0,
            has_pwe: false,
            pwe: [0u8; 64],
            has_commit: false,
            sae_rand: [0u8; 32],
            own_scalar: [0u8; 32],
            own_element: [0u8; 64],
            has_peer_commit: false,
            peer_scalar: [0u8; 32],
            peer_element: [0u8; 64],
            has_peer_scalar_accepted: false,
            peer_scalar_accepted: [0u8; 32],
            has_keys: false,
            kck: Key32::zeroed(),
            pmk: Key32::zeroed(),
            pmkid: [0u8; SAE_PMKID_LEN],
        }
    }

    pub fn clear(&mut self) {
        zeroize(&mut self.pwe);
        zeroize(&mut self.sae_rand);
        zeroize(&mut self.own_scalar);
        zeroize(&mut self.own_element);
        zeroize(&mut self.peer_scalar);
        zeroize(&mut self.peer_element);
        zeroize(&mut self.peer_scalar_accepted);
        zeroize(self.kck.as_mut_bytes());
        zeroize(self.pmk.as_mut_bytes());
        zeroize(&mut self.pmkid);
        self.state = SaeState::Nothing;
        self.group = SAE_GROUP_P256;
        self.h2e = false;
        self.send_confirm = 0;
        self.peer_rc = 0;
        self.sync = 0;
        self.has_pwe = false;
        self.has_commit = false;
        self.has_peer_commit = false;
        self.has_peer_scalar_accepted = false;
        self.has_keys = false;
    }

    pub fn prepare_commit(
        &mut self,
        own_mac: &MacAddr,
        peer_mac: &MacAddr,
        passphrase: &[u8],
        ssid_or_mesh_id: &[u8],
        use_h2e: bool,
        rng: &mut dyn FnMut(&mut [u8]) -> Result<(), CryptoError>,
    ) -> Result<SaeCommitData, CryptoError> {
        if passphrase.is_empty() || ssid_or_mesh_id.len() > 32 {
            return Err(CryptoError::InvalidArg);
        }

        let pwe = if use_h2e {
            p256_derive_pwe_h2e(own_mac, peer_mac, passphrase, ssid_or_mesh_id)?
        } else {
            p256_derive_pwe_hp(own_mac, peer_mac, passphrase, rng)?
        };

        let mut rand_s = SecretBytes::<32>::zeroed();
        let mut mask_s = SecretBytes::<32>::zeroed();
        let mut own_scalar = [0u8; 32];
        let mut ok = false;
        for _ in 0..64 {
            rand_s.0 = random_scalar_gt1_lt_n(rng)?;
            mask_s.0 = random_scalar_gt1_lt_n(rng)?;
            own_scalar = mod_add(&rand_s.0, &mask_s.0, &P256_N)?;
            if is_gt_one_and_lt_n(&own_scalar) {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(CryptoError::CryptoBackend);
        }

        let mut elem = p256_scalar_mul(&mask_s.0, Some(&pwe))?;
        p256_invert_point(&mut elem);
        if !p256_point_is_on_curve(&elem) {
            return Err(CryptoError::CryptoBackend);
        }

        self.pwe = pwe;
        self.sae_rand = rand_s.0;
        self.own_scalar = own_scalar;
        self.own_element = elem;
        self.state = SaeState::Committed;
        self.group = SAE_GROUP_P256;
        self.h2e = use_h2e;
        self.has_pwe = true;
        self.has_commit = true;
        self.has_peer_commit = false;
        self.has_peer_scalar_accepted = false;
        self.peer_scalar_accepted = [0u8; 32];
        self.has_keys = false;
        self.send_confirm = 0;
        self.peer_rc = 0;

        self.export_commit(None)
    }

    pub fn export_commit(&self, token: Option<&[u8]>) -> Result<SaeCommitData, CryptoError> {
        if !self.has_commit {
            return Err(CryptoError::InvalidArg);
        }
        let mut tok = [0u8; 64];
        let tok_len = match token {
            Some(t) => {
                if t.len() > 64 {
                    return Err(CryptoError::InvalidArg);
                }
                tok[..t.len()].copy_from_slice(t);
                t.len() as u8
            }
            None => 0,
        };
        Ok(SaeCommitData {
            status_code: if self.h2e {
                STATUS_SAE_HASH_TO_ELEMENT
            } else {
                STATUS_SUCCESS
            },
            group: self.group,
            is_h2e: self.h2e,
            token_len: tok_len,
            token: tok,
            has_scalar_elem: true,
            scalar: self.own_scalar,
            element: self.own_element,
        })
    }

    /// Validate peer Commit and derive KCK / PMK / PMKID when own Commit is present.
    /// Returns `(ieee80211_status_code, Result<(), CryptoError>)`.
    pub fn process_commit(&mut self, peer_commit: &SaeCommitData) -> (u16, Result<(), CryptoError>) {
        if peer_commit.group != SAE_GROUP_P256 {
            return (STATUS_UNSUPPORTED_GROUP, Err(CryptoError::Unsupported));
        }
        if !peer_commit.has_scalar_elem {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::InvalidArg));
        }
        if self.state == SaeState::Accepted
            && self.has_peer_scalar_accepted
            && ct_eq(&peer_commit.scalar, &self.peer_scalar_accepted)
        {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::SilentDiscard));
        }
        if self.has_commit
            && ct_eq(&peer_commit.scalar, &self.own_scalar)
            && ct_eq(&peer_commit.element, &self.own_element)
        {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::SilentDiscard));
        }

        if !is_gt_one_and_lt_n(&peer_commit.scalar) {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::InvalidArg));
        }
        if ct_lt_be(&peer_commit.element[..32], &P256_P) != 0xFF
            || ct_lt_be(&peer_commit.element[32..64], &P256_P) != 0xFF
            || !p256_point_is_on_curve(&peer_commit.element)
        {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::InvalidArg));
        }

        self.peer_scalar = peer_commit.scalar;
        self.peer_element = peer_commit.element;
        self.has_peer_commit = true;

        if !self.has_pwe || !self.has_commit {
            return (STATUS_SUCCESS, Ok(()));
        }

        let sp = match p256_scalar_mul(&self.peer_scalar, Some(&self.pwe)) {
            Ok(p) => p,
            Err(e) => return (STATUS_UNSPECIFIED_FAILURE, Err(e)),
        };
        let t_pt = match p256_point_add(&sp, &self.peer_element) {
            Ok(p) => p,
            Err(e) => return (STATUS_UNSPECIFIED_FAILURE, Err(e)),
        };
        let mut k_pt = match p256_scalar_mul(&self.sae_rand, Some(&t_pt)) {
            Ok(p) => SecretBytes::new_from_array(p),
            Err(e) => return (STATUS_UNSPECIFIED_FAILURE, Err(e)),
        };
        if !p256_point_is_on_curve(&k_pt.0) {
            return (STATUS_UNSPECIFIED_FAILURE, Err(CryptoError::CryptoBackend));
        }

        let keyseed = match hmac_sha256(&[0u8; SHA256_LEN], &k_pt.0[..P256_BYTES]) {
            Ok(ks) => Key32::new(ks),
            Err(e) => return (STATUS_UNSPECIFIED_FAILURE, Err(e)),
        };
        zeroize(&mut k_pt.0);

        let s_sum = match mod_add(&self.own_scalar, &self.peer_scalar, &P256_N) {
            Ok(s) => s,
            Err(e) => return (STATUS_UNSPECIFIED_FAILURE, Err(e)),
        };

        let mut keys = Key64::zeroed();
        if let Err(e) = sha256_prf(
            keyseed.as_bytes(),
            "SAE KCK and PMK",
            &s_sum,
            keys.as_mut_bytes(),
        ) {
            return (STATUS_UNSPECIFIED_FAILURE, Err(e));
        }

        self.kck.as_mut_bytes().copy_from_slice(&keys.as_bytes()[..32]);
        self.pmk.as_mut_bytes().copy_from_slice(&keys.as_bytes()[32..64]);
        self.pmkid.copy_from_slice(&s_sum[..SAE_PMKID_LEN]);
        self.has_keys = true;

        (STATUS_SUCCESS, Ok(()))
    }

    pub fn build_confirm(&mut self, is_reconfirm: bool) -> Result<SaeConfirmData, CryptoError> {
        if !self.has_keys || !self.has_commit || !self.has_peer_commit {
            return Err(CryptoError::InvalidArg);
        }
        if is_reconfirm {
            self.send_confirm = 0xFFFF;
        } else if self.send_confirm < 0xFFFF {
            self.send_confirm += 1;
        }
        let sc_le = self.send_confirm.to_le_bytes();
        let confirm = hmac_sha256_vec(
            self.kck.as_bytes(),
            &[
                &sc_le,
                &self.own_scalar,
                &self.own_element,
                &self.peer_scalar,
                &self.peer_element,
            ],
        )?;
        if self.state != SaeState::Accepted {
            self.state = SaeState::Confirmed;
        }
        Ok(SaeConfirmData {
            status_code: STATUS_SUCCESS,
            send_confirm: self.send_confirm,
            confirm,
        })
    }

    pub fn verify_confirm(&mut self, peer_confirm: &SaeConfirmData) -> Result<(), CryptoError> {
        if !self.has_keys || !self.has_commit || !self.has_peer_commit {
            return Err(CryptoError::InvalidArg);
        }
        if peer_confirm.status_code != STATUS_SUCCESS {
            return Err(CryptoError::AuthFailed);
        }
        if self.state == SaeState::Accepted
            && (self.peer_rc == 0xFFFF || peer_confirm.send_confirm <= self.peer_rc)
        {
            return Err(CryptoError::Replay);
        }
        let sc_le = peer_confirm.send_confirm.to_le_bytes();
        let mut verifier = SecretBytes::<32>::zeroed();
        verifier.0 = hmac_sha256_vec(
            self.kck.as_bytes(),
            &[
                &sc_le,
                &self.peer_scalar,
                &self.peer_element,
                &self.own_scalar,
                &self.own_element,
            ],
        )?;
        if !ct_eq(&verifier.0, &peer_confirm.confirm) {
            return Err(CryptoError::AuthFailed);
        }
        self.peer_rc = peer_confirm.send_confirm;
        if self.state != SaeState::Accepted {
            self.state = SaeState::Accepted;
            self.peer_scalar_accepted = self.peer_scalar;
            self.has_peer_scalar_accepted = true;
        }
        Ok(())
    }
}

impl<const N: usize> SecretBytes<N> {
    const fn new_from_array(arr: [u8; N]) -> Self {
        Self(arr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{MacHeader, QOS_MESH_CTRL_PRESENT};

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

    #[test]
    fn raii_key_zeroise_and_ct_eq() {
        let k1 = Key16::new([0xAA; 16]);
        let k2 = Key16::new([0xAA; 16]);
        let k3 = Key16::new([0xAB; 16]);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        let mut buf = [0x55u8; 32];
        zeroize(&mut buf);
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn fips197_aes_and_rfc3394_key_wrap_vectors() {
        // FIPS 197 Appendix B AES-128 vector
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
            0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34,
        ];
        let expected_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb,
            0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a, 0x0b, 0x32,
        ];
        let c = AesCipher::new(&key).unwrap();
        let ct = c.encrypt_block(&pt);
        assert_eq!(ct, expected_ct);
        assert_eq!(c.decrypt_block(&ct), pt);

        // RFC 3394 Section 4.1 128-bit KEK + 128-bit Key Data
        let kek: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let kw_pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let expected_kw: [u8; 24] = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
            0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
            0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        let mut wrapped = [0u8; 24];
        assert_eq!(aes_key_wrap(&kek, &kw_pt, &mut wrapped).unwrap(), 24);
        assert_eq!(wrapped, expected_kw);

        let mut unwrapped = [0u8; 16];
        assert_eq!(aes_key_unwrap(&kek, &wrapped, &mut unwrapped).unwrap(), 16);
        assert_eq!(unwrapped, kw_pt);

        wrapped[0] ^= 0x01;
        assert_eq!(
            aes_key_unwrap(&kek, &wrapped, &mut unwrapped),
            Err(CryptoError::AuthFailed)
        );
    }

    #[test]
    fn rfc5297_aes_siv_cmac_256_vector() {
        // RFC 5297 Appendix A.1 Deterministic Authenticated Encryption Example
        let key: [u8; 32] = [
            0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8,
            0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
            0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
            0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
        ];
        let ad: [u8; 24] = [
            0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
            0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
            0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        ];
        let pt: [u8; 14] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        ];
        let expected: [u8; 30] = [
            0x85, 0x63, 0x2d, 0x07, 0xc6, 0xe8, 0xf3, 0x7f,
            0x95, 0x0a, 0xcd, 0x32, 0x0a, 0x2e, 0xcc, 0x93,
            0x40, 0xc0, 0x2b, 0x96, 0x90, 0xc4, 0xdc, 0x04,
            0xda, 0xef, 0x7f, 0x6a, 0xfe, 0x5c,
        ];
        let mut out = [0u8; 30];
        assert_eq!(aes_siv_encrypt(&key, &[&ad], &pt, &mut out).unwrap(), 30);
        assert_eq!(out, expected);

        let mut dec = [0u8; 14];
        assert_eq!(aes_siv_decrypt(&key, &[&ad], &out, &mut dec).unwrap(), 14);
        assert_eq!(dec, pt);

        out[5] ^= 0x80;
        assert_eq!(
            aes_siv_decrypt(&key, &[&ad], &out, &mut dec),
            Err(CryptoError::AuthFailed)
        );

        // Long plaintext (>= 16 B, xorend path, matching AMPE IE size)
        let long_pt = [0x42u8; 72];
        let mut long_out = [0u8; 16 + 72];
        let mut long_dec = [0u8; 72];
        assert_eq!(
            aes_siv_encrypt(&key, &[b"peer1", b"peer2", b"action"], &long_pt, &mut long_out).unwrap(),
            88
        );
        assert_eq!(
            aes_siv_decrypt(&key, &[b"peer1", b"peer2", b"action"], &long_out, &mut long_dec).unwrap(),
            72
        );
        assert_eq!(long_dec, long_pt);
    }

    #[test]
    fn ccmp_128_3addr_4addr_pmf_and_replay() {
        let key = Key16::new([0x33; 16]);
        let a1 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let a3 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let a4 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x04];

        let headers = [
            MacHeader::data_3addr(Some(2), true, false, a1, a2, a3, 1),
            MacHeader::data_4addr(Some(QOS_MESH_CTRL_PRESENT | 4), a1, a2, a3, a4, 2),
            MacHeader::mgmt(crate::frame::FC_STYPE_DEAUTH, a1, a2, a3, 3),
        ];

        for hdr in headers {
            let mut hdr_buf = [0u8; 32];
            let mut w = crate::frame::BufWriter::new(&mut hdr_buf);
            hdr.write(&mut w).unwrap();
            let hdr_slice = w.written();

            let plain = b"protected frame payload";
            let mut enc = [0u8; 128];
            let enc_len = ccmp_encrypt_frame(&key, 1, 0, hdr_slice, plain, &mut enc).unwrap();

            let mut rc = ReplayCounter::new();
            let mut dec = [0u8; 128];
            let info = ccmp_decrypt_frame(&key, Some(&mut rc), &enc[..enc_len], &mut dec).unwrap();
            assert_eq!(&dec[..info.plain_len], plain);
            assert_eq!(info.pn, 1);

            // Replay must be rejected
            assert_eq!(
                ccmp_decrypt_frame(&key, Some(&mut rc), &enc[..enc_len], &mut dec),
                Err(CryptoError::Replay)
            );
        }
    }

    #[test]
    fn bip_cmac_128_sign_verify_and_replay() {
        let igtk = Key16::new([0x77; 16]);
        let a1 = [0xFF; 6];
        let a2 = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let mut frame = [0u8; 24 + 2 + 18];
        let hdr = MacHeader::mgmt(crate::frame::FC_STYPE_DEAUTH, a1, a2, a2, 5);
        {
            let mut w = crate::frame::BufWriter::new(&mut frame);
            hdr.write(&mut w).unwrap();
            w.write_le16(3).unwrap(); // reason code
        }
        bip_cmac_128_sign(&igtk, 4, 42, &mut frame, 26).unwrap();

        let mut rc = ReplayCounter::new();
        assert_eq!(bip_cmac_128_verify(&igtk, 4, Some(&mut rc), &frame, 26).unwrap(), 42);
        assert_eq!(
            bip_cmac_128_verify(&igtk, 4, Some(&mut rc), &frame, 26),
            Err(CryptoError::Replay)
        );
        frame[24] ^= 0x01;
        assert_eq!(
            bip_cmac_128_verify(&igtk, 4, None, &frame, 26),
            Err(CryptoError::AuthFailed)
        );
    }

    #[test]
    fn sae_group19_h2e_and_hap_roundtrip() {
        let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0xAA];
        let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0xBB];
        let pass = b"correct horse battery staple";
        let id = b"openmac-mesh";

        for use_h2e in [true, false] {
            let mut sae_a = SaeContext::new();
            let mut sae_b = SaeContext::new();
            let mut seed_a = 0x1234_5678_9ABC_DEF0u64;
            let mut seed_b = 0x0FED_CBA9_8765_4321u64;

            let cmt_a = sae_a
                .prepare_commit(&mac_a, &mac_b, pass, id, use_h2e, &mut test_rng(&mut seed_a))
                .unwrap();
            let cmt_b = sae_b
                .prepare_commit(&mac_b, &mac_a, pass, id, use_h2e, &mut test_rng(&mut seed_b))
                .unwrap();

            let (st_a, res_a) = sae_a.process_commit(&cmt_b);
            let (st_b, res_b) = sae_b.process_commit(&cmt_a);
            assert_eq!(st_a, STATUS_SUCCESS);
            assert_eq!(st_b, STATUS_SUCCESS);
            res_a.unwrap();
            res_b.unwrap();

            assert_eq!(sae_a.pmk, sae_b.pmk);
            assert_eq!(sae_a.kck, sae_b.kck);
            assert_eq!(sae_a.pmkid, sae_b.pmkid);

            let cfm_a = sae_a.build_confirm(false).unwrap();
            let cfm_b = sae_b.build_confirm(false).unwrap();
            sae_a.verify_confirm(&cfm_b).unwrap();
            sae_b.verify_confirm(&cfm_a).unwrap();
            assert_eq!(sae_a.state, SaeState::Accepted);
            assert_eq!(sae_b.state, SaeState::Accepted);

            // AEK / MTK derivation consistency
            let aek_a = ampe_derive_aek(&sae_a.pmk, &mac_a, &mac_b).unwrap();
            let aek_b = ampe_derive_aek(&sae_b.pmk, &mac_b, &mac_a).unwrap();
            assert_eq!(aek_a, aek_b);

            let mtk_a = ampe_derive_mtk(&sae_a.pmk, &[0x11; 32], &[0x22; 32], 10, 20, &mac_a, &mac_b).unwrap();
            let mtk_b = ampe_derive_mtk(&sae_b.pmk, &[0x22; 32], &[0x11; 32], 20, 10, &mac_b, &mac_a).unwrap();
            assert_eq!(mtk_a, mtk_b);
        }
    }

    #[test]
    fn hkdf_and_prf_sha1_vectors() {
        // RFC 5869 Test Case 1
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let prk = hkdf_extract(Some(&salt), &[&ikm]).unwrap();
        assert_eq!(
            prk.as_bytes(),
            &[
                0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
                0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
                0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
                0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
            ]
        );
        let mut okm = [0u8; 42];
        hkdf_expand(prk.as_bytes(), &info, &mut okm).unwrap();
        assert_eq!(
            &okm[..16],
            &[
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
                0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
            ]
        );

        // IEEE 802.11i PRF-384 sanity check
        let mut out = [0u8; 48];
        prf_sha1(&[0xAA; 32], "Pairwise key expansion", &[0xBB; 76], &mut out).unwrap();
        assert_ne!(out, [0u8; 48]);
    }
}
