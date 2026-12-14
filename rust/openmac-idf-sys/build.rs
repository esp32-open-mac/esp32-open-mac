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

    const DEFAULT_BOOLS: &[(&str, bool)] = &[
        ("CONFIG_BT_ENABLED", false),
        ("CONFIG_ESP_COEX_SW_COEXIST_ENABLE", false),
        ("CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE", false),
        ("CONFIG_ESP_PHY_DEFAULT_INIT_IF_INVALID", false),
        ("CONFIG_ESP_PHY_DISABLE_PLL_TRACK", false),
        ("CONFIG_ESP_PHY_ENABLED", true),
        ("CONFIG_ESP_PHY_ENABLE_USB", false),
        ("CONFIG_ESP_PHY_IMPROVE_RX_11B", false),
        ("CONFIG_ESP_PHY_INIT_DATA_ERROR", false),
        ("CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION", false),
        ("CONFIG_ESP_PHY_MULTIPLE_INIT_DATA_BIN", false),
        ("CONFIG_ESP_PHY_PLL_TRACK_DEBUG", false),
        ("CONFIG_ESP_PHY_RECORD_USED_TIME", false),
        ("CONFIG_ESP_PHY_REDUCE_TX_POWER", false),
        ("CONFIG_ESP_WIFI_ENABLED", true),
        ("CONFIG_ESP_WIFI_SOFTAP_SUPPORT", true),
        ("CONFIG_ESP_WIFI_NVS_ENABLED", false),
        ("CONFIG_ESP_WIFI_ENHANCED_LIGHT_SLEEP", false),
        ("CONFIG_FREERTOS_USE_TICKLESS_IDLE", false),
        ("CONFIG_IEEE802154_ENABLED", false),
        ("CONFIG_LWIP_DHCPS", true),
        ("CONFIG_MAC_BB_PD", false),
        ("CONFIG_OPENMAC_AMPDU_ENABLE", true),
        ("CONFIG_OPENMAC_AP_AUTH_WPA2", false),
        ("CONFIG_OPENMAC_BENCH_CLI", false),
        ("CONFIG_OPENMAC_COEX_BLE_SELF_TEST", false),
        ("CONFIG_OPENMAC_COEX_PREFER_BT", false),
        ("CONFIG_OPENMAC_COEX_PREFER_WIFI", false),
        ("CONFIG_OPENMAC_COEX_PTI_ENABLE", false),
        ("CONFIG_OPENMAC_HT40_ENABLE", false),
        ("CONFIG_OPENMAC_HT_ENABLE", true),
        ("CONFIG_OPENMAC_HW_CRYPTO_ENABLE", true),
        ("CONFIG_OPENMAC_MESH_DHCP", true),
        ("CONFIG_OPENMAC_MESH_GATEWAY", false),
        ("CONFIG_OPENMAC_MESH_H2E", true),
        ("CONFIG_OPENMAC_MESH_PMF_ENABLE", true),
        ("CONFIG_OPENMAC_MESH_ROOT_MODE", false),
        ("CONFIG_OPENMAC_MESH_SAE_ENABLE", true),
        ("CONFIG_OPENMAC_MESH_STATIC_IP", false),
        ("CONFIG_OPENMAC_MODE_AP", false),
        ("CONFIG_OPENMAC_MODE_APSTA", false),
        ("CONFIG_OPENMAC_MODE_MESH", true),
        ("CONFIG_OPENMAC_MODE_STA", false),
        ("CONFIG_OPENMAC_OTA_ENABLE", true),
        ("CONFIG_OPENMAC_STA_AUTH_OPEN", false),
        ("CONFIG_OPENMAC_STA_AUTH_WPA2", false),
        ("CONFIG_OPENMAC_STA_AUTH_WPA3", false),
        ("CONFIG_OPENMAC_STA_AUTO_CONNECT", false),
        ("CONFIG_SOC_TEMP_SENSOR_SUPPORTED", false),
    ];
    const DEFAULT_INTS: &[(&str, i64)] = &[
        ("CONFIG_ESP_PHY_CALIBRATION_MODE", 0),
        ("CONFIG_ESP_PHY_MAX_TX_POWER", 20),
        ("CONFIG_ESP_PHY_MAX_WIFI_TX_POWER", 20),
        ("CONFIG_ESP_PHY_PLL_TRACK_PERIOD_MS", 1000),
        ("CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU", 100),
        ("CONFIG_OPENMAC_MESH_CHANNEL", 1),
        ("CONFIG_OPENMAC_MESH_PING_COUNT", 0),
        ("CONFIG_OPENMAC_MESH_PING_INTERVAL_MS", 1000),
        ("CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S", 8),
        ("CONFIG_OPENMAC_OTA_PORT", 8080),
    ];
    const DEFAULT_STRS: &[(&str, &str)] = &[
        ("CONFIG_OPENMAC_AP_PASSPHRASE", "\"\""),
        ("CONFIG_OPENMAC_AP_SSID", "\"openmac-ap\""),
        ("CONFIG_OPENMAC_MESH_ID", "\"openmac-mesh\""),
        ("CONFIG_OPENMAC_MESH_IP", "\"192.168.10.2\""),
        ("CONFIG_OPENMAC_MESH_NETMASK", "\"255.255.255.0\""),
        ("CONFIG_OPENMAC_MESH_PASSPHRASE", "\"openmac-test-mesh\""),
        ("CONFIG_OPENMAC_MESH_PING_TARGET", "\"\""),
        ("CONFIG_OPENMAC_OTA_TOKEN", "\"\""),
        ("CONFIG_OPENMAC_STA_PASSPHRASE", "\"\""),
        ("CONFIG_OPENMAC_STA_SSID", "\"\""),
    ];

    for &(k, v) in DEFAULT_BOOLS {
        bools.insert(k.to_string(), v);
    }
    for &(k, v) in DEFAULT_INTS {
        ints.insert(k.to_string(), v);
    }
    for &(k, v) in DEFAULT_STRS {
        strs.insert(k.to_string(), v.to_string());
    }

    if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
        if !config_dir.is_empty() {
            let sdkconfig_h = Path::new(&config_dir).join("sdkconfig.h");
            if sdkconfig_h.exists() {
                println!("cargo:rerun-if-changed={}", sdkconfig_h.display());
                // Reset all default bools to false before applying actual sdkconfig.h defines
                for v in bools.values_mut() {
                    *v = false;
                }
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
                                if !bools.contains_key(name) {
                                    ints.insert(name.to_string(), n);
                                }
                            }
                        } else if let Ok(n) = val.trim_end_matches(['u', 'U', 'l', 'L']).parse::<i64>() {
                            if bools.contains_key(name) {
                                bools.insert(name.to_string(), n != 0);
                            } else {
                                ints.insert(name.to_string(), n);
                            }
                        }
                    }
                }
            }
        }
    }

    let mut out = String::from("// Auto-generated from sdkconfig.h by openmac-idf-sys/build.rs\n");
    for (k, v) in &bools {
        out.push_str(&format!("pub const {k}: bool = {v};\n"));
    }
    for (k, v) in &ints {
        if !bools.contains_key(k) {
            out.push_str(&format!("pub const {k}: i64 = {v};\n"));
        }
    }
    for (k, v) in &strs {
        if !bools.contains_key(k) && !ints.contains_key(k) {
            out.push_str(&format!("pub const {k}: &str = {v};\n"));
        }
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
#include "esp_wifi_types.h"
#include "esp_wifi.h"
#include "esp_phy_init.h"
#include "esp_phy.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "esp_sleep.h"
#include "esp_private/esp_sleep_internal.h"
#include "esp_private/periph_ctrl.h"
#include "esp_private/adc_share_hw_ctrl.h"
#include "esp_private/regi2c_ctrl.h"
#include "esp_private/sar_periph_ctrl.h"
#include "esp_private/esp_gpio_reserve.h"
#include "driver/gpio.h"
#include "esp_rom_gpio.h"
#include "esp_rom_crc.h"
#include "hal/efuse_hal.h"
#include "nvs.h"
#include "soc/gpio_sig_map.h"
#include "soc/interrupts.h"
#include "soc/periph_defs.h"
#include "soc/rtc_cntl_reg.h"
#include "soc/rtc_periph.h"
#include "soc/soc_caps.h"
#include "sys/lock.h"
#include "xtensa_api.h"
#if CONFIG_IDF_TARGET_ESP32
#include "esp32/rom/ets_sys.h"
#include "soc/dport_reg.h"
#elif CONFIG_IDF_TARGET_ESP32S3
#include "esp32s3/rom/ets_sys.h"
#include "soc/syscon_reg.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

static const uint32_t OPENMAC_RTC_CNTL_WIFI_FORCE_PD = RTC_CNTL_WIFI_FORCE_PD;
static const uint32_t OPENMAC_RTC_CNTL_WIFI_FORCE_ISO = RTC_CNTL_WIFI_FORCE_ISO;
static const uint32_t OPENMAC_MODEM_RESET_FIELD_WHEN_PU = MODEM_RESET_FIELD_WHEN_PU;
static const uint32_t OPENMAC_RESET_REASON_CORE_DEEP_SLEEP = RESET_REASON_CORE_DEEP_SLEEP;
"#,
    )
    .expect("Failed to write idf_wrapper.h");

    let mut builder = bindgen::Builder::default()
        .header(wrapper.to_str().unwrap())
        .use_core()
        .ctypes_prefix("core::ffi")
        .generate_comments(false)
        .layout_tests(false)
        .allowlist_function(r"(esp_timer_.*|esp_log_write|esp_rom_delay_us|ets_delay_us|esp_rom_route_intr_matrix|esp_rom_get_reset_reason|esp_rom_gpio_connect_out_signal|esp_rom_crc32_le|esp_reset_reason|esp_efuse_mac_get_default|esp_deep_sleep_register_phy_hook|esp_gpio_is_reserved|gpio_config|regi2c_enter_critical|regi2c_exit_critical|sar_periph_ctrl_pwdet_power_acquire|sar_periph_ctrl_pwdet_power_release|temperature_sensor_power_acquire|temperature_sensor_power_release|temp_sensor_get_raw_value|efuse_hal_get_mac|efuse_hal_get_chip_ver_pkg|wifi_bt_common_module_enable|wifi_bt_common_module_disable|nvs_open|nvs_close|nvs_get_u32|nvs_set_u32|nvs_get_blob|nvs_set_blob|nvs_erase_all|nvs_commit|_lock_acquire|_lock_release|heap_caps_.*|xPortEnterCriticalTimeout|vPortExitCritical|xPortInIsrContext|xTaskCreatePinnedToCore|vTaskDelay|vTaskDelete|xTaskGetTickCount|xTaskGenericNotify|ulTaskGenericNotifyTake|xQueueGenericCreate|xQueueCreateCountingSemaphore|xQueueGenericSend|xQueueGenericSendFromISR|xQueueGiveFromISR|xQueueReceive|xQueueReceiveFromISR|xQueueSemaphoreTake|uxQueueMessagesWaiting|uxQueueSpacesAvailable|vPortYield|_frxt_setup_switch|xt_set_interrupt_handler|xt_ints_on|periph_module_reset|adc2_wifi_acquire|lwip_socket|lwip_sendto|lwip_close|ip4addr_aton)")
        .allowlist_type(r"(esp_err_t|esp_log_level_t|esp_timer_handle_t|esp_timer_create_args_t|esp_reset_reason_t|esp_phy_modem_t|esp_phy_ant_gpio_config_t|esp_phy_ant_config_t|esp_phy_ant_mode_t|esp_phy_ant_t|gpio_config_t|gpio_mode_t|gpio_int_type_t|nvs_handle_t|nvs_open_mode_t|_lock_t|portMUX_TYPE|spinlock_t|TaskHandle_t|QueueHandle_t|SemaphoreHandle_t|BaseType_t|UBaseType_t|TickType_t|eNotifyAction|wifi_csi_config_t|wifi_csi_info_t|wifi_csi_cb_t|sockaddr|sockaddr_in|in_addr|socklen_t|periph_module_t|periph_interrupt_t|xt_handler)")
        .allowlist_var(r"(ESP_OK|ESP_FAIL|ESP_ERR_.*|ESP_RST_BROWNOUT|OPENMAC_.*|MALLOC_CAP_.*|portTICK_PERIOD_MS|configTICK_RATE_HZ|pdTRUE|pdFALSE|AF_INET|SOCK_DGRAM|IPPROTO_UDP|eIncrement|PERIPH_WIFI_MODULE|ETS_WIFI_MAC_INTR_SOURCE|ETS_WIFI_PWR_INTR_SOURCE|ETS_WMAC_INUM|PHY_MODEM_.*|RTC_CNTL_DIG_PWC_REG|RTC_CNTL_DIG_ISO_REG|SYSCON_WIFI_RST_EN_REG|DPORT_CORE_RST_EN_REG|ANT_SEL0_IDX|SOC_PM_.*|SOC_PHY_.*|SOC_DEEP_SLEEP_SUPPORTED|NVS_READONLY|NVS_READWRITE|GPIO_.*)");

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
