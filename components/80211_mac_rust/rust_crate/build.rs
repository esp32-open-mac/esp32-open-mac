use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let target = env::var("TARGET").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32)");
    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32s3)");
    println!("cargo:rerun-if-env-changed=OPENMAC_CONFIG_DIR");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_TARGET");
    println!("cargo:rerun-if-env-changed=IDF_PATH");
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");

    let is_esp32 = target == "xtensa-esp32-none-elf"
        || env::var("OPENMAC_IDF_TARGET").ok().as_deref() == Some("esp32");
    if is_esp32 {
        println!("cargo:rustc-cfg=openmac_target_esp32");
    } else {
        println!("cargo:rustc-cfg=openmac_target_esp32s3");
    }

    ensure_libclang_path();
    run_bindgen(&target, is_esp32, &out_dir);

    if !target.starts_with("xtensa-") && !target.starts_with("riscv32") {
        compile_host_c_shims(&out_dir);
    }
}

fn ensure_libclang_path() {
    if env::var_os("LIBCLANG_PATH").is_some_and(|v| !v.is_empty()) {
        return;
    }
    if let Ok(home) = env::var("HOME") {
        let esp_clang = PathBuf::from(home).join(".espup/esp-clang");
        if esp_clang.exists() {
            env::set_var("LIBCLANG_PATH", esp_clang);
        }
    }
}

fn run_bindgen(target: &str, is_esp32: bool, out_dir: &Path) {
    let mac_header = "../include/80211_mac_interface.h";
    let crypto_header = "../openmac_crypto_ffi.h";
    let out = out_dir.join("bindings.rs");

    let mut builder = bindgen::Builder::default()
        .header(mac_header)
        .header(crypto_header)
        .allowlist_item(r"(rs_.*|RS_.*|c_.*|wifi_pkt_rx_ctrl_openmac_t|wifi_promiscuous_pkt_openmac_t|dma_list_item|EVENT_TYPE_.*|STA_.*|AP_.*|MESH_.*|NUM_VIRTUAL_INTERFACES)")
        .rustified_enum("rs_event_type_t")
        .rustified_enum("rs_mac_interface_type_t")
        .rustified_enum("rs_rx_hw_crypto_status_t")
        .rustified_enum("rs_chan_bw_t")
        .rustified_enum("rs_key_cipher_t")
        .rustified_enum("rs_operating_mode_t")
        .rustified_enum("rs_auth_mode_t")
        .rustified_enum("rs_mac_cmd_type_t")
        .use_core()
        .ctypes_prefix("core::ffi");

    let mut has_sdkconfig = false;
    if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
        if !config_dir.is_empty() {
            let cfg_path = Path::new(&config_dir);
            if cfg_path.join("sdkconfig.h").exists() {
                has_sdkconfig = true;
                println!("cargo:rerun-if-changed={}", cfg_path.join("sdkconfig.h").display());
            }
            builder = builder.clang_arg(format!("-I{}", config_dir));
        }
    }

    if !has_sdkconfig {
        if is_esp32 {
            builder = builder.clang_arg("-DCONFIG_IDF_TARGET_ESP32=1");
        } else {
            builder = builder.clang_arg("-DCONFIG_IDF_TARGET_ESP32S3=1");
        }
    }

    match target {
        "riscv32imac-unknown-none-elf" | "riscv32imc-esp-espidf" => {
            builder = builder.clang_arg("--target=riscv32");
        }
        "xtensa-esp32-none-elf" => {
            builder = builder.clang_arg("--target=xtensa-esp32-none-elf");
        }
        "xtensa-esp32s3-none-elf" => {
            builder = builder.clang_arg("--target=xtensa-esp32s3-none-elf");
        }
        other if !other.starts_with("xtensa-") => {
            builder = builder.clang_arg(format!("--target={}", other));
        }
        other => {
            panic!("Unsupported target arch: {}", other);
        }
    }

    let bindings = builder.generate().expect("Couldn't generate FFI bindings!");
    bindings
        .write_to_file(&out)
        .expect("Couldn't save FFI bindings!");

    println!("cargo:rerun-if-changed={}", mac_header);
    println!("cargo:rerun-if-changed={}", crypto_header);
}

fn compile_host_c_shims(out_dir: &Path) {
    let idf_path = env::var("IDF_PATH")
        .expect("IDF_PATH must be set when running host tests (to compile MbedTLS for openmac_crypto_ffi.c)");
    let mbedtls_dir = PathBuf::from(&idf_path).join("components/mbedtls/mbedtls");
    let mbedtls_inc = mbedtls_dir.join("include");
    let mbedtls_lib = mbedtls_dir.join("library");
    if !mbedtls_inc.join("mbedtls/aes.h").exists() {
        panic!("MbedTLS headers not found at {}", mbedtls_inc.display());
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let crypto_c = manifest_dir.join("../openmac_crypto_ffi.c");
    let host_cfg = manifest_dir.join("mbedtls_host_config.h");

    println!("cargo:rerun-if-changed={}", crypto_c.display());
    println!("cargo:rerun-if-changed={}", host_cfg.display());

    let host_stubs_c = out_dir.join("host_stubs.c");
    fs::write(
        &host_stubs_c,
        r#"
#define _POSIX_C_SOURCE 200809L
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "80211_mac_interface.h"

uint8_t iface_1_mac_addr[6] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x01};
uint8_t iface_2_mac_addr[6] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x02};

int64_t rs_get_time_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((int64_t)ts.tv_sec * 1000000LL) + ((int64_t)ts.tv_nsec / 1000LL);
}

void rs_task_yield_or_delay(uint32_t ms) {
    (void)ms;
}

void rs_task_delay_ms(uint32_t ms) {
    (void)ms;
}

void rs_log(uint8_t level, const char* tag, const char* msg) {
    const char* lvl = "I";
    switch (level) {
        case 0:
        case 1: lvl = "E"; break;
        case 2: lvl = "W"; break;
        case 3: lvl = "I"; break;
        case 4: lvl = "D"; break;
        default: lvl = "V"; break;
    }
    fprintf(stderr, "[%s] %s: %s\n", lvl, tag ? tag : "rust_mac", msg ? msg : "");
}

uint32_t rs_mac_event_queue_depth(void) {
    return 0;
}

bool rs_get_next_mac_event_raw(uint32_t ms_to_wait, rs_event_type_t* event_type, void** ptr, size_t* len) {
    (void)ms_to_wait;
    (void)event_type;
    (void)ptr;
    (void)len;
    return false;
}

rs_smart_frame_t* rs_get_smart_frame(size_t size_hint) {
    (void)size_hint;
    return NULL;
}

void rs_tx_smart_frame(rs_smart_frame_t* frame) { (void)frame; }
bool rs_transmit_80211_frame(rs_smart_frame_t* frame) { (void)frame; return false; }
bool rs_transmit_ampdu_batch(const rs_tx_ampdu_batch_t* batch) { (void)batch; return false; }
void rs_recycle_tx_smart_frame(rs_smart_frame_t* frame) { (void)frame; }
void rs_recycle_tx_status(rs_tx_status_t* status) { (void)status; }
void rs_rx_mac_frame(rs_mac_interface_type_t iface, uint8_t* frame, size_t len) { (void)iface; (void)frame; (void)len; }
void rs_recycle_dma_item(dma_list_item* item) { (void)item; }
rs_rx_hw_crypto_status_t rs_dma_get_hw_crypto_status(const dma_list_item* item) { (void)item; return RS_RX_CRYPTO_NONE; }
void rs_mark_iface_up(rs_mac_interface_type_t iface) { (void)iface; }
void rs_mark_iface_down(rs_mac_interface_type_t iface) { (void)iface; }
void rs_recycle_mac_tx_data(uint8_t* frame) { free(frame); }
uint8_t* rs_get_mac_rx_frame(size_t size_required) { (void)size_required; return NULL; }
void rs_change_channel(uint8_t channel) { (void)channel; }
void rs_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw) { (void)primary_channel; (void)bw; }
void rs_filters_set_scanning(uint8_t iface, const uint8_t* own_addr) { (void)iface; (void)own_addr; }
void rs_filters_set_client_with_bssid(uint8_t iface, const uint8_t* own_addr, const uint8_t* bssid) { (void)iface; (void)own_addr; (void)bssid; }
void rs_filters_set_ap_mode(uint8_t iface, const uint8_t* bssid) { (void)iface; (void)bssid; }
void rs_filters_set_mesh_mode(uint8_t iface, const uint8_t* own_addr) { (void)iface; (void)own_addr; }
bool rs_hw_crypto_set_key(uint8_t slot, const uint8_t mac[6], rs_key_cipher_t cipher, const uint8_t key[16], bool is_pairwise) {
    (void)slot; (void)mac; (void)cipher; (void)key; (void)is_pairwise;
    return false;
}
void rs_hw_crypto_clear_key(uint8_t slot) { (void)slot; }
bool rs_hw_ba_rx_setup(const uint8_t peer_mac[6], uint8_t tid, uint16_t ssn, uint8_t win_size) {
    (void)peer_mac; (void)tid; (void)ssn; (void)win_size;
    return false;
}
void rs_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid) { (void)peer_mac; (void)tid; }
void rs_set_operating_mode(rs_operating_mode_t mode) { (void)mode; }
void rs_get_iface_mac(rs_mac_interface_type_t iface, uint8_t out_mac[6]) {
    if (!out_mac) return;
    if (iface == AP_1_MAC_INTERFACE_TYPE || iface == AP_2_MAC_INTERFACE_TYPE || iface == STA_2_MAC_INTERFACE_TYPE) {
        memcpy(out_mac, iface_2_mac_addr, 6);
    } else {
        memcpy(out_mac, iface_1_mac_addr, 6);
    }
}
void rs_get_runtime_cfg(rs_openmac_cfg_t* out_cfg) {
    if (out_cfg) memset(out_cfg, 0, sizeof(*out_cfg));
}
bool rs_poll_mac_command(rs_mac_cmd_t* out_cmd) { (void)out_cmd; return false; }
void rs_post_wifi_event(int32_t event_id, const void* data, size_t len) { (void)event_id; (void)data; (void)len; }
void rs_request_tx_pwctrl_background(void) {}
void rs_notify_coex_tbtt(void) {}
"#,
    )
    .expect("Failed to write host_stubs.c");

    let mbedtls_sources = [
        "aes.c",
        "bignum.c",
        "bignum_core.c",
        "bignum_mod.c",
        "bignum_mod_raw.c",
        "block_cipher.c",
        "ccm.c",
        "cipher.c",
        "cipher_wrap.c",
        "cmac.c",
        "constant_time.c",
        "ctr_drbg.c",
        "ecp.c",
        "ecp_curves.c",
        "ecp_curves_new.c",
        "entropy.c",
        "entropy_poll.c",
        "error.c",
        "md.c",
        "pkcs5.c",
        "platform.c",
        "platform_util.c",
        "sha1.c",
        "sha256.c",
    ];

    let mut build = cc::Build::new();
    build
        .std("c11")
        .include(manifest_dir.join(".."))
        .include(manifest_dir.join("../include"))
        .include(&manifest_dir)
        .include(&mbedtls_inc)
        .include(&mbedtls_lib)
        .define("CONFIG_IDF_TARGET_ESP32S3", Some("1"))
        .define("MBEDTLS_CONFIG_FILE", Some("\"mbedtls_host_config.h\""))
        .warnings(false)
        .file(&crypto_c)
        .file(&host_stubs_c);

    for src in mbedtls_sources {
        build.file(mbedtls_lib.join(src));
    }

    build.compile("openmac_crypto_host");
}
