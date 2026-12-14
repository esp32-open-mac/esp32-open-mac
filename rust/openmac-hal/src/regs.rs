//! Target-specific Wi-Fi MAC / WDEV register definitions for ESP32 and ESP32-S3.

use openmac_idf_sys::IS_ESP32S3;

pub const RX_BUFFER_SIZE: usize = if IS_ESP32S3 { 2304 } else { 1800 };
pub const RX_BUFFER_AMOUNT: usize = if IS_ESP32S3 { 20 } else { 24 };
pub const TX_SLOT_CNT: usize = if IS_ESP32S3 { 4 } else { 5 };
pub const TX_SLOT_MASK: u32 = if IS_ESP32S3 { 0x0f } else { 0x1f };

pub const TX_SLOT_TIMEOUT_US: i64 = 500_000;
pub const HW_CRYPTO_MAX_SLOTS: usize = 16;
pub const HW_BA_RX_MAX_SESSIONS: usize = 16;
pub const HW_BA_RX_HW_SLOTS: usize = 8;
pub const HW_DEFAULT_TX_RETRIES: u8 = 7;
pub const HW_MAX_TX_RETRIES: u8 = 15;
pub const AMPDU_STAGE_BUF_SIZE: usize = 1624;

pub const MAC_TX_PLCP0_BASE: u32 = if IS_ESP32S3 { 0x6003_3d08 } else { 0x3ff7_3d20 };
pub const MAC_TX_PLCP0_STRIDE: u32 = 8; // -2 words = -8 bytes
pub const WIFI_TX_CONFIG_BASE: u32 = if IS_ESP32S3 { 0x6003_3d04 } else { 0x3ff7_3d1c };
pub const WIFI_TX_CONFIG_STRIDE: u32 = 8;

pub const MAC_TX_PLCP1_BASE: u32 = if IS_ESP32S3 { 0x6003_42f8 } else { 0x3ff7_4258 };
pub const MAC_TX_PLCP2_BASE: u32 = if IS_ESP32S3 { 0x6003_42fc } else { 0x3ff7_425c };
pub const MAC_TX_HT_SIG_BASE: u32 = if IS_ESP32S3 { 0x6003_4300 } else { 0x3ff7_4260 };
pub const MAC_TX_HT_UNKNOWN_BASE: u32 = if IS_ESP32S3 { 0x6003_4310 } else { 0x3ff7_4264 };
pub const MAC_TX_PTI_BASE: u32 = 0x6003_4314;
pub const MAC_TX_DURATION_BASE: u32 = if IS_ESP32S3 { 0x6003_4318 } else { 0x3ff7_4268 };
pub const MAC_TX_PMD_BASE: u32 = if IS_ESP32S3 { 0x6003_4320 } else { 0x3ff7_4270 };
pub const MAC_TX_BA_BM1_BASE: u32 = if IS_ESP32S3 { 0x6003_4324 } else { 0x3ff7_4274 };
pub const MAC_TX_BA_BM0_BASE: u32 = if IS_ESP32S3 { 0x6003_4328 } else { 0x3ff7_4278 };
pub const MAC_TX_BA_HDR_BASE: u32 = if IS_ESP32S3 { 0x6003_4334 } else { 0x3ff7_4284 };
pub const MAC_TX_SLOT_STRIDE: u32 = if IS_ESP32S3 { 0x13 * 4 } else { 0x0f * 4 }; // 76 vs 60 bytes

pub const WIFI_DMA_INT_STATUS: u32 = if IS_ESP32S3 { 0x6003_3c3c } else { 0x3ff7_3c48 };
pub const WIFI_DMA_INT_CLR: u32 = if IS_ESP32S3 { 0x6003_3c40 } else { 0x3ff7_3c4c };
pub const WIFI_PWR_INT_STATUS: u32 = if IS_ESP32S3 { 0x6003_5118 } else { 0x3ff7_5118 };
pub const WIFI_PWR_INT_CLR: u32 = if IS_ESP32S3 { 0x6003_511c } else { 0x3ff7_511c };

pub const WIFI_MAC_BITMASK_084: u32 = if IS_ESP32S3 { 0x6003_3084 } else { 0x3ff7_3084 };
pub const WIFI_BASE_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_3088 } else { 0x3ff7_3088 };
pub const WIFI_NEXT_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_308c } else { 0x3ff7_308c };
pub const WIFI_LAST_RX_DSCR: u32 = if IS_ESP32S3 { 0x6003_3090 } else { 0x3ff7_3090 };
pub const WIFI_RX_DSCR_UPPER_BITS: u32 = 0x6003_3c64;
pub const WIFI_NEXT_RX_DSCR_IDLE: u32 = if IS_ESP32S3 { 0x0 } else { 0x3ff0_0000 };

pub const WIFI_MAC_RX_AGG_CTRL: u32 = if IS_ESP32S3 { 0x6003_309c } else { 0x3ff7_309c };
pub const WIFI_RX_POLICY_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_30d8 } else { 0x3ff7_30d8 };
pub const WIFI_RX_SNIFFER_CTRL: u32 = if IS_ESP32S3 { 0x6003_30e4 } else { 0x3ff7_30e4 };
pub const WIFI_MAC_BA_WIN_CFG: u32 = if IS_ESP32S3 { 0x6003_311c } else { 0x3ff7_311c };
pub const WIFI_MAC_BA_TABLE_BASE: u32 = if IS_ESP32S3 { 0x6003_3120 } else { 0x3ff7_3120 };
pub const WIFI_MAC_HT40_CTRL: u32 = if IS_ESP32S3 { 0x6003_32b8 } else { 0x3ff7_32b8 };

pub const WIFI_CRYPTO_BASE_ADDR: u32 = if IS_ESP32S3 { 0x6003_3800 } else { 0x3ff7_3800 };
pub const WIFI_CRYPTO_CTRL_REG: u32 = if IS_ESP32S3 { 0x6003_3840 } else { 0x3ff7_3840 };
pub const WIFI_CRYPTO_KEY_TABLE_BASE: u32 = if IS_ESP32S3 { 0x6003_3880 } else { 0x3ff7_3880 };
pub const WIFI_CRYPTO_KEY_SLOT_STRIDE: u32 = 0x20;

pub const WIFI_TXQ_GET_STATE_ERROR: u32 = if IS_ESP32S3 { 0x6003_3ca8 } else { 0x3ff7_3cc0 };
pub const WIFI_TXQ_CLR_STATE_ERROR: u32 = if IS_ESP32S3 { 0x6003_3ca4 } else { 0x3ff7_3cbc };
pub const WIFI_TXQ_GET_STATE_COMPLETE: u32 = if IS_ESP32S3 { 0x6003_3cb0 } else { 0x3ff7_3cc8 };
pub const WIFI_TXQ_CLR_STATE_COMPLETE: u32 = if IS_ESP32S3 { 0x6003_3cac } else { 0x3ff7_3cc4 };

pub const WIFI_MAC_ADDR_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3040 } else { 0x3ff7_3040 };
pub const WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3064 } else { 0x3ff7_3064 };
pub const WIFI_BSSID_FILTER_ADDR_SLOT_0: u32 = if IS_ESP32S3 { 0x6003_3000 } else { 0x3ff7_3000 };

pub const MAC_CTRL_REG: u32 = if IS_ESP32S3 { 0x6003_3ca0 } else { 0x3ff7_3cb8 };
pub const DMA_SRAM_ADDR_MASK: u32 = 0xfff0_0000;
pub const DMA_SRAM_ADDR_PREFIX: u32 = if IS_ESP32S3 { 0x3fc0_0000 } else { 0x3ff0_0000 };

pub const WIFI_MAC_RX_BA_AGREEMENT_BASE: u32 = if IS_ESP32S3 { 0x6003_3274 } else { 0x3ff7_3250 };
pub const WIFI_MAC_RX_BA_AGREEMENT_STRIDE: u32 = if IS_ESP32S3 { 36 } else { 32 };

pub const MAC_TX_PLCP0_ACK_WAIT_BIT: u32 = 1 << 24;
pub const MAC_TX_PLCP0_BA_WAIT_BIT: u32 = 1 << 25;
pub const WIFI_TX_CONFIG_DEFAULT_TIMEOUT: u32 = 0x0000_01f4;
pub const WIFI_TX_CONFIG_BACKOFF_SHIFT: u32 = 12;
pub const WIFI_TX_CONFIG_BACKOFF_MASK: u32 = 0x3ff << WIFI_TX_CONFIG_BACKOFF_SHIFT;
pub const WIFI_TX_CONFIG_TX_EN_BIT: u32 = 1 << 25;

pub const WIFI_MAC_HT40_EN_BIT: u32 = 1 << 0;
pub const WIFI_MAC_HT_MODE_BIT: u32 = 1 << 1;
pub const WIFI_MAC_HT40_SEC_BELOW_BIT: u32 = 1 << 2;

#[inline(always)]
pub const fn tx_slot_err_mask(s: u32) -> u32 {
    (1 << s) | (1 << (16 + s))
}

#[inline(always)]
pub const fn mac_tx_pmd_status(pmd: u32) -> u32 {
    (pmd >> 12) & 0x0f
}
