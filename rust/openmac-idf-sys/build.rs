use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let target = env::var("TARGET").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32)");
    println!("cargo:rustc-check-cfg=cfg(openmac_target_esp32s3)");
    println!("cargo:rustc-check-cfg=cfg(openmac_has_idf_bindings)");
    println!("cargo:rerun-if-env-changed=OPENMAC_CONFIG_DIR");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_TARGET");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_INCLUDE_FILE");
    println!("cargo:rerun-if-env-changed=IDF_PATH");
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");

    let is_esp32 = target == "xtensa-esp32-none-elf"
        || env::var("OPENMAC_IDF_TARGET").ok().as_deref() == Some("esp32");
    if is_esp32 {
        println!("cargo:rustc-cfg=openmac_target_esp32");
    } else {
        println!("cargo:rustc-cfg=openmac_target_esp32s3");
    }

    generate_sdkconfig_rs(&out_dir);

    if target.starts_with("xtensa-") || target.starts_with("riscv32") {
        if let Ok(inc_file) = env::var("OPENMAC_IDF_INCLUDE_FILE") {
            let inc_path = PathBuf::from(&inc_file);
            if inc_path.exists() {
                println!("cargo:rerun-if-changed={}", inc_path.display());
                ensure_libclang_path();
                generate_idf_bindings(&target, &inc_path, &out_dir);
                println!("cargo:rustc-cfg=openmac_has_idf_bindings");
            }
        }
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

fn generate_sdkconfig_rs(out_dir: &Path) {
    let mut bools: BTreeMap<String, bool> = BTreeMap::new();
    let mut ints: BTreeMap<String, i64> = BTreeMap::new();
    let mut strs: BTreeMap<String, String> = BTreeMap::new();

    if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
        if !config_dir.is_empty() {
            let sdkconfig_h = Path::new(&config_dir).join("sdkconfig.h");
            if sdkconfig_h.exists() {
                println!("cargo:rerun-if-changed={}", sdkconfig_h.display());
                if let Ok(text) = fs::read_to_string(&sdkconfig_h) {
                    for line in text.lines() {
                        let line = line.trim();
                        let Some(rest) = line.strip_prefix("#define ") else {
                            continue;
                        };
                        let mut parts = rest.splitn(2, char::is_whitespace);
                        let Some(name) = parts.next() else {
                            continue;
                        };
                        if !name.starts_with("CONFIG_") {
                            continue;
                        }
                        let val = parts.next().unwrap_or("").trim();
                        if val.is_empty() {
                            continue;
                        }
                        if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
                            strs.insert(name.to_string(), val.to_string());
                        } else if let Some(hex) = val
                            .strip_prefix("0x")
                            .or_else(|| val.strip_prefix("0X"))
                        {
                            if let Ok(n) = i64::from_str_radix(hex.trim_end_matches(['u', 'U', 'l', 'L']), 16) {
                                ints.insert(name.to_string(), n);
                            }
                        } else if let Ok(n) = val.trim_end_matches(['u', 'U', 'l', 'L']).parse::<i64>() {
                            if n == 1 {
                                bools.insert(name.to_string(), true);
                            }
                            ints.insert(name.to_string(), n);
                        }
                    }
                }
            }
        }
    }

    let mut out = String::from("// Auto-generated from sdkconfig.h by openmac-idf-sys/build.rs\n");
    for (k, v) in &ints {
        out.push_str(&format!("pub const {k}: i64 = {v};\n"));
    }
    for (k, v) in &strs {
        out.push_str(&format!("pub const {k}: &str = {v};\n"));
    }
    for k in bools.keys() {
        let lower = k.to_ascii_lowercase();
        println!("cargo:rustc-check-cfg=cfg(openmac_{lower})");
        println!("cargo:rustc-cfg=openmac_{lower}");
    }

    fs::write(out_dir.join("sdkconfig.rs"), out).expect("Failed to write sdkconfig.rs");
}

fn generate_idf_bindings(target: &str, inc_file: &Path, out_dir: &Path) {
    let inc_text = fs::read_to_string(inc_file).expect("Failed to read OPENMAC_IDF_INCLUDE_FILE");
    let wrapper = out_dir.join("idf_wrapper.h");
    fs::write(
        &wrapper,
        r#"
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
"#,
    )
    .expect("Failed to write idf_wrapper.h");

    let mut builder = bindgen::Builder::default()
        .header(wrapper.to_str().unwrap())
        .use_core()
        .ctypes_prefix("core::ffi")
        .allowlist_function(r"(esp_timer_.*|esp_log_write|esp_rom_delay_us|ets_delay_us|heap_caps_.*|xPortEnterCriticalTimeout|vPortExitCritical|xPortInIsrContext|xTaskCreatePinnedToCore|vTaskDelay|vTaskDelete|xTaskGetTickCount|xQueueGenericCreate|xQueueGenericSend|xQueueGenericSendFromISR|xQueueReceive|xQueueSemaphoreTake)")
        .allowlist_type(r"(esp_err_t|esp_log_level_t|portMUX_TYPE|spinlock_t|TaskHandle_t|QueueHandle_t|SemaphoreHandle_t|BaseType_t|UBaseType_t|TickType_t)")
        .allowlist_var(r"(ESP_OK|ESP_FAIL|ESP_ERR_.*|MALLOC_CAP_.*|portTICK_PERIOD_MS|configTICK_RATE_HZ|pdTRUE|pdFALSE)");

    if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
        if !config_dir.is_empty() {
            builder = builder.clang_arg(format!("-I{}", config_dir));
        }
    }

    for line in inc_text.lines() {
        for raw_dir in line.split(';') {
            let dir = raw_dir.trim();
            if !dir.is_empty() && Path::new(dir).exists() {
                builder = builder.clang_arg(format!("-I{}", dir));
            }
        }
    }

    match target {
        "xtensa-esp32-none-elf" => {
            builder = builder.clang_arg("--target=xtensa-esp32-none-elf");
        }
        "xtensa-esp32s3-none-elf" => {
            builder = builder.clang_arg("--target=xtensa-esp32s3-none-elf");
        }
        "riscv32imac-unknown-none-elf" => {
            builder = builder.clang_arg("--target=riscv32");
        }
        other => panic!("Unsupported target for IDF bindings: {other}"),
    }

    let bindings = builder
        .generate()
        .expect("Failed to generate openmac-idf-sys bindings");
    bindings
        .write_to_file(out_dir.join("idf_bindings.rs"))
        .expect("Failed to write idf_bindings.rs");
}
