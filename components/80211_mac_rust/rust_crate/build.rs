use std::env;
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
