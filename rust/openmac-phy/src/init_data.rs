//! Default PHY initialisation parameter tables for ESP32 and ESP32-S3.
//! Replaces `components/esp_phy/{esp32,esp32s3}/phy_init_data.c`.

use openmac_idf_sys::sdkconfig;

use crate::EspPhyInitData;

const fn limit(val: i64, low: i64, high: i64) -> u8 {
    if val < low {
        low as u8
    } else if val > high {
        high as u8
    } else {
        val as u8
    }
}

const MAX_TX_QDB: i64 = sdkconfig::CONFIG_ESP_PHY_MAX_TX_POWER * 4;

#[cfg(openmac_target_esp32s3)]
#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static phy_init_data: EspPhyInitData = EspPhyInitData {
    params: [
        0x00,
        0x00,
        limit(MAX_TX_QDB, 0, 0x50),
        limit(MAX_TX_QDB, 0, 0x50),
        limit(MAX_TX_QDB, 0, 0x50),
        limit(MAX_TX_QDB, 0, 0x4c),
        limit(MAX_TX_QDB, 0, 0x4c),
        limit(MAX_TX_QDB, 0, 0x48),
        limit(MAX_TX_QDB, 0, 0x4c),
        limit(MAX_TX_QDB, 0, 0x48),
        limit(MAX_TX_QDB, 0, 0x48),
        limit(MAX_TX_QDB, 0, 0x44),
        limit(MAX_TX_QDB, 0, 0x4a),
        limit(MAX_TX_QDB, 0, 0x46),
        limit(MAX_TX_QDB, 0, 0x46),
        limit(MAX_TX_QDB, 0, 0x42),
        0x00,
        0x00,
        0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0x74,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
};

#[cfg(openmac_target_esp32)]
#[no_mangle]
#[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
pub static phy_init_data: EspPhyInitData = EspPhyInitData {
    params: [
        3, 3, 0x05, 0x09, 0x06, 0x05, 0x03, 0x06, 0x05, 0x04, 0x06, 0x04, 0x05, 0x00, 0x00, 0x00,
        0x00, 0x05, 0x09, 0x06, 0x05, 0x03, 0x06, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfc, 0xfc, 0xfe, 0xf0, 0xf0, 0xf0, 0xe0, 0xe0, 0xe0, 0x18, 0x18, 0x18,
        limit(MAX_TX_QDB, 40, 78),
        limit(MAX_TX_QDB, 40, 72),
        limit(MAX_TX_QDB, 40, 66),
        limit(MAX_TX_QDB, 40, 60),
        limit(MAX_TX_QDB, 40, 56),
        limit(MAX_TX_QDB, 40, 52),
        0, 1, 1, 2, 2, 3, 4, 5,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ],
};
