//! Pure-Rust replacement for `main/hwinit.c` (ESP32 and ESP32-S3 MAC/WDEV initialisation).

use core::sync::atomic::{AtomicU32, Ordering};
use openmac_idf_sys::mmio;

#[no_mangle]
pub static g_wifi_mac_time_delta_openmac: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
pub extern "C" fn esp_wifi_internal_update_mac_time_openmac(diff: u32) {
    g_wifi_mac_time_delta_openmac.fetch_add(diff, Ordering::Relaxed);
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern "C" {
    fn esp_phy_enable(modem: openmac_idf_sys::raw::esp_phy_modem_t);
    fn phy_wifi_enable_set(enable: u8);
    fn esp_wifi_bt_power_domain_on();
    fn wifi_module_enable();
}

/// Open-source ESP32 MAC/WDEV initialisation (zero libpp.a blob).
#[no_mangle]
pub unsafe extern "C" fn hal_init_esp32() {
    mmio::clear_bits32(0x3ff7_3c00, 0xf0);

    mmio::write32(0x3ff7_3c44, 0);
    mmio::write32(0x3ff7_3c4c, 0xffff_ffff);
    mmio::write32(0x3ff7_3cbc, 0xffff_ffff);
    mmio::write32(0x3ff7_3cc4, 0xffff_ffff);

    for i in 0..4u32 {
        let addr = 0x3ff7_30d8 + 4 * i;
        mmio::write32(addr, (mmio::read32(addr) | 0x40) & !0x20);
    }

    mmio::clear_bits32(0x3ff7_3100, !0xffff);
    mmio::clear_bits32(0x3ff7_3104, !0xffff);
    mmio::clear_bits32(0x3ff7_3108, !0xffff);
    mmio::clear_bits32(0x3ff7_310c, !0xffff);
    mmio::set_bits32(0x3ff7_3100, (1 << 24) | (1 << 26));
    mmio::set_bits32(0x3ff7_3104, (1 << 24) | (1 << 26));

    mmio::clear_bits32(0x3ff7_3114, 0xf0);
    mmio::write32(
        0x3ff7_3118,
        ((mmio::read32(0x3ff7_3118) | (1 << 31)) & 0xf00f_ffff) | (27 << 20),
    );

    mmio::write32(
        0x3ff7_3c10,
        (mmio::read32(0x3ff7_3c10) & 0xffff_f000) | 0xf0 | (1 << 31) | (1 << 30),
    );
    mmio::write32(0x3ff7_3c14, (mmio::read32(0x3ff7_3c14) & 0xffff_f000) | 0xf0);
    mmio::write32(0x3ff7_3c18, (mmio::read32(0x3ff7_3c18) & 0xffff_f000) | 0xf0);
    mmio::set_bits32(0x3ff7_32b8, 0x2);
    mmio::clear_bits32(0x3ff7_3084, 0x8000_0000);

    for i in 0..4u32 {
        let addr = 0x3ff7_30d8 + 4 * i;
        mmio::write32(addr, (mmio::read32(addr) | 0x5) & 0xffff_f6ff);
    }

    mmio::clear_bits32(0x3ff7_3080, 0xff);
    mmio::write32(0x3ff7_3088, 0);

    mmio::write32(0x3ff7_3120, 0x23006);
    mmio::write32(0x3ff7_313c, 0x608);
    mmio::write32(0x3ff7_3158, 0xffff);
    mmio::write32(0x3ff7_3124, 0x23006);
    mmio::write32(0x3ff7_3140, 0x808);
    mmio::write32(0x3ff7_315c, 0xffff);
    mmio::write32(0x3ff7_3128, 0x23006);
    mmio::write32(0x3ff7_3144, 0x8e88);
    mmio::write32(0x3ff7_3160, 0xffff);
    mmio::write32(0x3ff7_312c, 0x2301c);
    mmio::write32(0x3ff7_3148, 0x4400_4300);
    mmio::write32(0x3ff7_3164, 0xffff_ffff);
    mmio::write32(0x3ff7_3130, 0x2301c);
    mmio::write32(0x3ff7_314c, 0x4300_4400);
    mmio::write32(0x3ff7_3168, 0xffff_ffff);
    mmio::write32(0x3ff7_3134, 0x23011);
    mmio::write32(0x3ff7_3150, 0x1);
    mmio::write32(0x3ff7_316c, 0xff);
    mmio::set_bits32(0x3ff7_311c, (63 << 8) | 126);
    mmio::set_bits32(0x3ff7_309c, 1 << 27);

    mmio::write32(0x3ff7_3418, 0);
    mmio::write32(0x3ff7_340c, 0x1919_1919);
    mmio::write32(0x3ff7_3410, 0x90a0b);
    mmio::write32(0x3ff7_3414, 0x50100);
    mmio::write32(0x3ff7_3404, 0x90a0b);
    mmio::write32(0x3ff7_3408, 0x50100);

    mmio::write32(0x3ff7_3800, 0);
    mmio::write32(0x3ff7_3804, 0);
    mmio::write32(0x3ff7_3808, 0);
    mmio::write32(0x3ff7_380c, 0);
    mmio::write32(0x3ff7_3810, 0);
    mmio::write32(0x3ff7_3814, 0);
    mmio::write32(0x3ff7_3840, 0);

    mmio::rmw32(0x3ff7_32a8, 0x7, 0x20);

    mmio::write32(0x3ff7_3c44, 0x19a8_79e0);
    mmio::rmw32(0x3ff7_309c, 0xff, 0x1);
    mmio::rmw32(0x3ff7_309c, 0xff00, 0x200);
    mmio::set_bits32(0x3ff7_309c, 1 << 20);
}

#[no_mangle]
pub unsafe extern "C" fn ic_enable_rx_esp32() {
    mmio::set_bits32(0x3ff7_3084, 0x8000_0000);
}

#[no_mangle]
pub unsafe extern "C" fn hal_mac_tsf_reset_esp32(mode: u8) {
    if mode == 0 {
        mmio::clear_bits32(0x3ff7_5034, 0xc000_0000);
        let now = openmac_idf_sys::rtos::time_us() as u32;
        mmio::write32(0x3ff7_5010, now);
        mmio::write32(0x3ff7_5014, now);
        mmio::set_bits32(0x3ff7_500c, 0x20);
        mmio::set_bits32(0x3ff7_5034, 0xc000_0000);
    } else if mode == 1 {
        mmio::clear_bits32(0x3ff7_5028, 0x8000_0000);
        mmio::write32(0x3ff7_5010, 0);
        mmio::write32(0x3ff7_5014, 0);
        mmio::set_bits32(0x3ff7_500c, 0x10);
        mmio::set_bits32(0x3ff7_5028, 1 << 31);

        mmio::clear_bits32(0x3ff7_5034, 0x8000_0000);
        mmio::write32(0x3ff7_5010, 0);
        mmio::write32(0x3ff7_5014, 0);
        mmio::set_bits32(0x3ff7_500c, 0x20);
        mmio::set_bits32(0x3ff7_5034, 1 << 31);
    }
}

/// Open-source ESP32-S3 MAC/WDEV initialisation (zero libpp.a blob).
pub unsafe fn hal_init_s3() {
    mmio::set_bits32(0x6003_3d14, 0x2);
    while (mmio::read32(0x6003_3d14) & 0x1) == 0 {}

    mmio::clear_bits32(0x6003_3c00, 0xf0);

    mmio::write32(0x6003_3c34, 0);
    mmio::write32(0x6003_3c40, 0xffff_ffff);
    mmio::write32(0x6003_3ca4, 0xffff_ffff);
    mmio::write32(0x6003_3cac, 0xffff_ffff);

    mmio::set_bits32(0x6003_3c6c, 0x8080_a000);
    mmio::set_bits32(0x6003_3c6c, 0x100);
    for i in 0..4u32 {
        let addr = 0x6003_30d8 + 4 * i;
        mmio::write32(addr, (mmio::read32(addr) | 0x40) & !0x20);
    }
    mmio::set_bits32(0x6003_3c74, 0x8);

    mmio::clear_bits32(0x6003_3100, !0xffff);
    mmio::clear_bits32(0x6003_3104, !0xffff);
    mmio::clear_bits32(0x6003_3108, !0xffff);
    mmio::clear_bits32(0x6003_310c, !0xffff);
    mmio::set_bits32(0x6003_3100, (1 << 24) | (1 << 26));
    mmio::set_bits32(0x6003_3104, (1 << 24) | (1 << 26));

    mmio::set_bits32(0x6003_3c6c, 0x200);
    mmio::clear_bits32(0x6003_3114, 0xf0);
    mmio::write32(
        0x6003_3118,
        ((mmio::read32(0x6003_3118) | (1 << 31)) & 0xf00f_ffff) | (27 << 20),
    );
    mmio::set_bits32(0x6003_3c78, 0x3);

    mmio::write32(
        0x6003_3c10,
        (mmio::read32(0x6003_3c10) & 0xffff_f000) | 0xf0 | (1 << 31) | (1 << 30),
    );
    mmio::write32(0x6003_3c14, (mmio::read32(0x6003_3c14) & 0xffff_f000) | 0xf0);
    mmio::write32(0x6003_3c18, (mmio::read32(0x6003_3c18) & 0xffff_f000) | 0xf0);
    mmio::rmw32(0x6003_3c94, 0xf0, 0x40);
    mmio::set_bits32(0x6003_3c54, 0x7fff_0000 | (1 << 31));
    mmio::clear_bits32(0x6003_3c88, 0x0f00_0000);
    mmio::set_bits32(0x6003_32b8, 0x2);
    mmio::clear_bits32(0x6003_3084, 0x8000_0000);

    for i in 0..4u32 {
        let addr = 0x6003_30d8 + 4 * i;
        mmio::write32(addr, (mmio::read32(addr) | 0x5) & 0xffff_f6ff);
    }

    mmio::write32(0x6003_3c5c, (mmio::read32(0x6003_3c5c) & 0xfff0_0000) | (31 << 15));
    mmio::write32(0x6003_3c60, (mmio::read32(0x6003_3c60) & 0xfff0_0000) | (33 << 14));
    mmio::write32(0x6003_3c64, (mmio::read32(0x6003_3c64) & 0x000f_ffff) | 0x3fc0_0000);
    mmio::clear_bits32(0x6003_3080, 0xff);
    mmio::write32(0x6003_3088, 0);

    mmio::write32(0x6003_3120, 0x23006);
    mmio::write32(0x6003_313c, 0x608);
    mmio::write32(0x6003_3158, 0xffff);
    mmio::write32(0x6003_3124, 0x23006);
    mmio::write32(0x6003_3140, 0x808);
    mmio::write32(0x6003_315c, 0xffff);
    mmio::write32(0x6003_3128, 0x23006);
    mmio::write32(0x6003_3144, 0x8e88);
    mmio::write32(0x6003_3160, 0xffff);
    mmio::write32(0x6003_312c, 0x2301c);
    mmio::write32(0x6003_3148, 0x4400_4300);
    mmio::write32(0x6003_3164, 0xffff_ffff);
    mmio::write32(0x6003_3130, 0x2301c);
    mmio::write32(0x6003_314c, 0x4300_4400);
    mmio::write32(0x6003_3168, 0xffff_ffff);
    mmio::write32(0x6003_3134, 0x23011);
    mmio::write32(0x6003_3150, 0x1);
    mmio::write32(0x6003_316c, 0xff);
    mmio::set_bits32(0x6003_311c, (63 << 8) | 126);
    mmio::set_bits32(0x6003_309c, 1 << 27);

    mmio::write32(0x6003_3418, 0);
    mmio::write32(0x6003_340c, 0x1919_1919);
    mmio::write32(0x6003_3410, 0x90a0b);
    mmio::write32(0x6003_3414, 0x50100);
    mmio::write32(0x6003_3404, 0x90a0b);
    mmio::write32(0x6003_3408, 0x50100);

    mmio::write32(0x6003_3800, 0);
    mmio::write32(0x6003_3804, 0);
    mmio::write32(0x6003_3808, 0);
    mmio::write32(0x6003_380c, 0);
    mmio::write32(0x6003_3810, 0);
    mmio::write32(0x6003_3814, 0);
    mmio::write32(0x6003_3840, 0);

    for slot in 0..8u32 {
        let addr = 0x6003_4314 - 76 * slot;
        mmio::rmw32(addr, 0x1f, 0x20);
    }
    mmio::rmw32(0x6003_32a8, 0x7, 0x20);

    mmio::write32(0x6003_3c34, 0x19a8_79e0);
    mmio::set_bits32(0x6003_3c6c, 1 << 28);
    mmio::rmw32(0x6003_309c, 0xff, 0x1);
    mmio::rmw32(0x6003_309c, 0xff00, 0x200);
    mmio::set_bits32(0x6003_309c, 1 << 20);

    openmac_coex::openmac_coex_hal_init();
}

pub unsafe fn hal_mac_tsf_reset_s3(mode: u8) {
    if mode == 0 {
        mmio::clear_bits32(0x6003_5034, 0xc000_0000);
        let now = openmac_idf_sys::rtos::time_us() as u32;
        mmio::write32(0x6003_5010, now);
        mmio::write32(0x6003_5014, now);
        mmio::set_bits32(0x6003_500c, 0x20);
        mmio::set_bits32(0x6003_5034, 0xc000_0000);
    } else if mode == 1 {
        mmio::clear_bits32(0x6003_5028, 0x8000_0000);
        mmio::write32(0x6003_5010, 0);
        mmio::write32(0x6003_5014, 0);
        mmio::set_bits32(0x6003_500c, 0x10);
        mmio::set_bits32(0x6003_5028, 1 << 31);

        mmio::clear_bits32(0x6003_5034, 0x8000_0000);
        mmio::write32(0x6003_5010, 0);
        mmio::write32(0x6003_5014, 0);
        mmio::set_bits32(0x6003_500c, 0x20);
        mmio::set_bits32(0x6003_5034, 1 << 31);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hal_mac_tsf_reset_openmac(mode: u8) {
    if openmac_idf_sys::IS_ESP32S3 {
        hal_mac_tsf_reset_s3(mode);
    } else {
        hal_mac_tsf_reset_esp32(mode);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hwinit() {
    #[cfg(any(target_arch = "xtensa", target_os = "none"))]
    {
        use openmac_idf_sys::raw as idf;
        let err = idf::adc2_wifi_acquire();
        assert!(err == 0, "adc2_wifi_acquire failed");
        esp_wifi_bt_power_domain_on();
        wifi_module_enable();
        esp_phy_enable(idf::esp_phy_modem_t_PHY_MODEM_WIFI);
        phy_wifi_enable_set(1);
        idf::periph_module_reset(idf::periph_module_t_PERIPH_WIFI_MODULE);
    }

    if openmac_idf_sys::IS_ESP32S3 {
        mmio::clear_bits32(0x6003_3084, 0x8000_0000);
        mmio::clear_bits32(0x6003_3ca0, 0x00ff_1000);
        hal_init_s3();
    } else {
        mmio::clear_bits32(0x3ff7_3084, 0x8000_0000);
        mmio::clear_bits32(0x3ff7_3cb8, !0xffff_e800);
        hal_init_esp32();
        ic_enable_rx_esp32();
    }
    hal_mac_tsf_reset_openmac(0);
}
