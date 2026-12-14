use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let target = env::var("TARGET").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());

    println!("cargo:rerun-if-env-changed=OPENMAC_CONFIG_DIR");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_INCLUDE_FILE");
    println!("cargo:rerun-if-env-changed=IDF_PATH");
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");

    ensure_libclang_path();

    let wrapper = out_dir.join("mbedtls_wrapper.h");
    fs::write(
        &wrapper,
        r#"
#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ccm.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
"#,
    )
    .expect("Failed to write mbedtls_wrapper.h");

    let mut builder = bindgen::Builder::default()
        .header(wrapper.to_str().unwrap())
        .use_core()
        .ctypes_prefix("core::ffi")
        .allowlist_function(r"mbedtls_(aes|mpi|ccm|cipher|ctr_drbg|ecp|entropy|md|pkcs5|platform_zeroize|sha256).*")
        .allowlist_type(r"mbedtls_(aes|mpi|ccm|cipher|ctr_drbg|ecp|entropy|md|sha256).*")
        .opaque_type("mbedtls_cmac_context_t")
        .allowlist_type("mbedtls_cmac_context_t")
        .generate_comments(false)
        .layout_tests(false)
        .allowlist_var(r"MBEDTLS_(CTR_DRBG_MAX_REQUEST|ECP_PF_UNCOMPRESSED|ECP_DP_SECP256R1|MD_SHA256|MD_SHA1|CIPHER_AES_128_ECB|CIPHER_ID_AES|ERR_CCM_AUTH_FAILED).*");

    if target.starts_with("xtensa-") || target.starts_with("riscv32") {
        if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
            if !config_dir.is_empty() {
                builder = builder.clang_arg(format!("-I{}", config_dir));
            }
        }
        if let Ok(inc_file) = env::var("OPENMAC_IDF_INCLUDE_FILE") {
            if let Ok(inc_text) = fs::read_to_string(&inc_file) {
                for line in inc_text.lines() {
                    for raw_dir in line.split(';') {
                        let dir = raw_dir.trim();
                        if !dir.is_empty() && Path::new(dir).exists() {
                            builder = builder.clang_arg(format!("-I{}", dir));
                        }
                    }
                }
            }
        }
        let clang_target = match target.as_str() {
            "xtensa-esp32-none-elf" => "xtensa-esp32-none-elf",
            "xtensa-esp32s3-none-elf" => "xtensa-esp32s3-none-elf",
            "riscv32imac-unknown-none-elf" => "riscv32",
            other => panic!("Unsupported embedded target: {other}"),
        };
        builder = builder.clang_arg(format!("--target={clang_target}"));
    } else {
        let idf_path = env::var("IDF_PATH")
            .expect("IDF_PATH must be set for host tests (to build MbedTLS host library)");
        let mbedtls_dir = PathBuf::from(&idf_path).join("components/mbedtls/mbedtls");
        let mbedtls_inc = mbedtls_dir.join("include");
        let mbedtls_lib = mbedtls_dir.join("library");
        let host_cfg_dir = manifest_dir.join("../../components/80211_mac_rust/rust_crate");

        builder = builder
            .clang_arg(format!("-I{}", host_cfg_dir.display()))
            .clang_arg(format!("-I{}", mbedtls_inc.display()))
            .clang_arg(format!("-I{}", mbedtls_lib.display()))
            .clang_arg("-DMBEDTLS_CONFIG_FILE=\"mbedtls_host_config.h\"")
            .clang_arg(format!("--target={target}"));

        compile_host_mbedtls(&mbedtls_inc, &mbedtls_lib, &host_cfg_dir);
    }

    let bindings = builder
        .generate()
        .expect("Failed to generate MbedTLS bindings");
    bindings
        .write_to_file(out_dir.join("mbedtls_bindings.rs"))
        .expect("Failed to write mbedtls_bindings.rs");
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

fn compile_host_mbedtls(mbedtls_inc: &Path, mbedtls_lib: &Path, host_cfg_dir: &Path) {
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
        .include(host_cfg_dir)
        .include(mbedtls_inc)
        .include(mbedtls_lib)
        .define("MBEDTLS_CONFIG_FILE", Some("\"mbedtls_host_config.h\""))
        .warnings(false);

    for src in mbedtls_sources {
        build.file(mbedtls_lib.join(src));
    }

    build.compile("openmac_mbedtls_host");
}
