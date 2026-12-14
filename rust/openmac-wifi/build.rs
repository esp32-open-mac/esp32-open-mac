use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let target = env::var("TARGET").unwrap();
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("Failed to locate repo root");

    let esp_wifi_inc = repo_root.join("components/esp_wifi/include");
    let mac_inc = repo_root.join("components/80211_mac_rust/include");
    let host_inc = manifest_dir.join("host_inc");

    println!("cargo:rerun-if-env-changed=OPENMAC_CONFIG_DIR");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_TARGET");
    println!("cargo:rerun-if-env-changed=OPENMAC_IDF_INCLUDE_FILE");
    println!("cargo:rerun-if-env-changed=LIBCLANG_PATH");
    println!("cargo:rerun-if-changed={}", esp_wifi_inc.display());
    println!("cargo:rerun-if-changed={}", mac_inc.display());
    println!("cargo:rerun-if-changed={}", host_inc.display());
    println!("cargo::rustc-check-cfg=cfg(openmac_softap_support)");

    let mut softap_support = true;
    if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
        let sdkconfig_h = PathBuf::from(&config_dir).join("sdkconfig.h");
        if sdkconfig_h.exists() {
            println!("cargo:rerun-if-changed={}", sdkconfig_h.display());
            if let Ok(text) = fs::read_to_string(&sdkconfig_h) {
                softap_support = text.contains("#define CONFIG_ESP_WIFI_SOFTAP_SUPPORT 1");
            }
        }
    }
    if softap_support {
        println!("cargo:rustc-cfg=openmac_softap_support");
    }

    let wrapper = out_dir.join("wifi_wrapper.h");
    fs::write(
        &wrapper,
        r#"
#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_system.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_wifi_types.h"
#include "esp_wifi_netif.h"
#include "esp_wifi_default.h"
#include "esp_private/wifi.h"
#include "esp_wifi_ap_get_sta_list.h"
#include "80211_mac_interface.h"

/* Macro constants re-exported as typed static consts so bindgen never drops them */
static const int32_t OPENMAC_ESP_OK = ESP_OK;
static const int32_t OPENMAC_ESP_FAIL = ESP_FAIL;
static const int32_t OPENMAC_ESP_ERR_NO_MEM = ESP_ERR_NO_MEM;
static const int32_t OPENMAC_ESP_ERR_INVALID_ARG = ESP_ERR_INVALID_ARG;
static const int32_t OPENMAC_ESP_ERR_INVALID_STATE = ESP_ERR_INVALID_STATE;
static const int32_t OPENMAC_ESP_ERR_NOT_FOUND = ESP_ERR_NOT_FOUND;
static const int32_t OPENMAC_ESP_ERR_NOT_SUPPORTED = ESP_ERR_NOT_SUPPORTED;

static const int32_t OPENMAC_ESP_ERR_WIFI_NOT_INIT = ESP_ERR_WIFI_NOT_INIT;
static const int32_t OPENMAC_ESP_ERR_WIFI_NOT_STARTED = ESP_ERR_WIFI_NOT_STARTED;
static const int32_t OPENMAC_ESP_ERR_WIFI_NOT_STOPPED = ESP_ERR_WIFI_NOT_STOPPED;
static const int32_t OPENMAC_ESP_ERR_WIFI_IF = ESP_ERR_WIFI_IF;
static const int32_t OPENMAC_ESP_ERR_WIFI_MODE = ESP_ERR_WIFI_MODE;
static const int32_t OPENMAC_ESP_ERR_WIFI_STATE = ESP_ERR_WIFI_STATE;
static const int32_t OPENMAC_ESP_ERR_WIFI_CONN = ESP_ERR_WIFI_CONN;
static const int32_t OPENMAC_ESP_ERR_WIFI_NVS = ESP_ERR_WIFI_NVS;
static const int32_t OPENMAC_ESP_ERR_WIFI_MAC = ESP_ERR_WIFI_MAC;
static const int32_t OPENMAC_ESP_ERR_WIFI_SSID = ESP_ERR_WIFI_SSID;
static const int32_t OPENMAC_ESP_ERR_WIFI_PASSWORD = ESP_ERR_WIFI_PASSWORD;
static const int32_t OPENMAC_ESP_ERR_WIFI_TIMEOUT = ESP_ERR_WIFI_TIMEOUT;
static const int32_t OPENMAC_ESP_ERR_WIFI_NOT_CONNECT = ESP_ERR_WIFI_NOT_CONNECT;
static const int32_t OPENMAC_ESP_ERR_WIFI_POST = ESP_ERR_WIFI_POST;

static const int32_t OPENMAC_ESP_ERR_ESP_NETIF_INVALID_PARAMS = ESP_ERR_ESP_NETIF_INVALID_PARAMS;
static const int32_t OPENMAC_ESP_ERR_ESP_NETIF_IF_NOT_READY = ESP_ERR_ESP_NETIF_IF_NOT_READY;

static const int32_t OPENMAC_WIFI_INIT_CONFIG_MAGIC = WIFI_INIT_CONFIG_MAGIC;
static const uint32_t OPENMAC_ESP_WIFI_CRYPTO_VERSION = ESP_WIFI_CRYPTO_VERSION;
static const uint32_t OPENMAC_ESP_WIFI_MAX_CONN_NUM = ESP_WIFI_MAX_CONN_NUM;

static const uint32_t OPENMAC_WIFI_EVENT_MASK_ALL = WIFI_EVENT_MASK_ALL;
static const uint32_t OPENMAC_WIFI_EVENT_MASK_NONE = WIFI_EVENT_MASK_NONE;
static const uint32_t OPENMAC_WIFI_EVENT_MASK_AP_PROBEREQRECVED = WIFI_EVENT_MASK_AP_PROBEREQRECVED;

static const uint32_t OPENMAC_WIFI_PROMIS_FILTER_MASK_ALL = WIFI_PROMIS_FILTER_MASK_ALL;

static const uint8_t OPENMAC_WIFI_PROTOCOL_11B = WIFI_PROTOCOL_11B;
static const uint8_t OPENMAC_WIFI_PROTOCOL_11G = WIFI_PROTOCOL_11G;
static const uint8_t OPENMAC_WIFI_PROTOCOL_11N = WIFI_PROTOCOL_11N;

static const uint32_t OPENMAC_WIFI_ACTIVE_SCAN_MIN_DEFAULT_TIME = WIFI_ACTIVE_SCAN_MIN_DEFAULT_TIME;
static const uint32_t OPENMAC_WIFI_ACTIVE_SCAN_MAX_DEFAULT_TIME = WIFI_ACTIVE_SCAN_MAX_DEFAULT_TIME;
static const uint32_t OPENMAC_WIFI_PASSIVE_SCAN_DEFAULT_TIME = WIFI_PASSIVE_SCAN_DEFAULT_TIME;
static const uint8_t OPENMAC_WIFI_SCAN_HOME_CHANNEL_DWELL_DEFAULT_TIME = WIFI_SCAN_HOME_CHANNEL_DWELL_DEFAULT_TIME;

static const uint8_t OPENMAC_RS_TX_FLAG_NONE = RS_TX_FLAG_NONE;
static const uint8_t OPENMAC_RS_CRYPTO_KEY_SLOT_NONE = RS_CRYPTO_KEY_SLOT_NONE;

static const int32_t OPENMAC_WIFI_STATIC_RX_BUFFER_NUM = WIFI_STATIC_RX_BUFFER_NUM;
static const int32_t OPENMAC_WIFI_DYNAMIC_RX_BUFFER_NUM = WIFI_DYNAMIC_RX_BUFFER_NUM;
static const int32_t OPENMAC_WIFI_TX_BUFFER_TYPE = WIFI_TX_BUFFER_TYPE;
static const int32_t OPENMAC_WIFI_STATIC_TX_BUFFER_NUM = WIFI_STATIC_TX_BUFFER_NUM;
static const int32_t OPENMAC_WIFI_DYNAMIC_TX_BUFFER_NUM = WIFI_DYNAMIC_TX_BUFFER_NUM;
static const int32_t OPENMAC_WIFI_DYNAMIC_RX_MGMT_BUF = WIFI_DYNAMIC_RX_MGMT_BUF;
static const int32_t OPENMAC_WIFI_RX_MGMT_BUF_NUM_DEF = WIFI_RX_MGMT_BUF_NUM_DEF;
static const int32_t OPENMAC_WIFI_CACHE_TX_BUFFER_NUM = WIFI_CACHE_TX_BUFFER_NUM;
static const int32_t OPENMAC_WIFI_CSI_ENABLED = WIFI_CSI_ENABLED;
static const int32_t OPENMAC_WIFI_AMPDU_RX_ENABLED = WIFI_AMPDU_RX_ENABLED;
static const int32_t OPENMAC_WIFI_AMPDU_TX_ENABLED = WIFI_AMPDU_TX_ENABLED;
static const int32_t OPENMAC_WIFI_AMSDU_TX_ENABLED = WIFI_AMSDU_TX_ENABLED;
static const int32_t OPENMAC_WIFI_NVS_ENABLED = WIFI_NVS_ENABLED;
static const int32_t OPENMAC_WIFI_NANO_FORMAT_ENABLED = WIFI_NANO_FORMAT_ENABLED;
static const int32_t OPENMAC_WIFI_DEFAULT_RX_BA_WIN = WIFI_DEFAULT_RX_BA_WIN;
static const int32_t OPENMAC_WIFI_TASK_CORE_ID = WIFI_TASK_CORE_ID;
static const int32_t OPENMAC_WIFI_SOFTAP_BEACON_MAX_LEN = WIFI_SOFTAP_BEACON_MAX_LEN;
static const int32_t OPENMAC_WIFI_MGMT_SBUF_NUM = WIFI_MGMT_SBUF_NUM;
static const uint64_t OPENMAC_WIFI_FEATURE_CAPS = WIFI_FEATURE_CAPS;
static const bool OPENMAC_WIFI_STA_DISCONNECTED_PM_ENABLED = WIFI_STA_DISCONNECTED_PM_ENABLED;
static const int32_t OPENMAC_WIFI_ESPNOW_MAX_ENCRYPT_NUM = WIFI_ESPNOW_MAX_ENCRYPT_NUM;

#ifdef CONFIG_LOG_DEFAULT_LEVEL
static const int32_t OPENMAC_CONFIG_LOG_DEFAULT_LEVEL = CONFIG_LOG_DEFAULT_LEVEL;
#else
static const int32_t OPENMAC_CONFIG_LOG_DEFAULT_LEVEL = 3;
#endif
"#,
    )
    .expect("Failed to write wifi_wrapper.h");

    let mut builder = bindgen::Builder::default()
        .header(wrapper.to_str().unwrap())
        .use_core()
        .ctypes_prefix("core::ffi")
        .generate_comments(false)
        .layout_tests(false)
        .allowlist_type(r"(wifi_.*|wpa_crypto_funcs_t|vendor_ie_data_t|esp_vendor_ie_cb_t|esp_err_t|esp_log_level_t|esp_mac_type_t|esp_event_base_t|esp_event_handler_t|esp_netif_.*|esp_ip4_addr_t|ip_event_t|shutdown_handler_t|rs_mac_interface_type_t|rs_chan_bw_t|rs_operating_mode_t|rs_auth_mode_t|rs_openmac_cfg_t|rs_mac_cmd_type_t|rs_mac_cmd_t|rs_smart_frame_t)")
        .allowlist_var(r"(OPENMAC_.*|MAX_WIFI_IFS|ESP_NETIF_DHCP_.*|IP_EVENT|_g_esp_netif_inherent_sta_config|_g_esp_netif_inherent_ap_config|_g_esp_netif_netstack_default_wifi_sta|_g_esp_netif_netstack_default_wifi_ap)")
        .allowlist_function(r"(esp_log_level_set|esp_read_mac|esp_event_post|esp_event_handler_register|esp_event_handler_unregister|esp_register_shutdown_handler|esp_unregister_shutdown_handler|esp_netif_new|esp_netif_destroy|esp_netif_set_driver_config|esp_netif_attach|esp_netif_get_io_driver|esp_netif_set_mac|esp_netif_receive|esp_netif_netstack_buf_ref|esp_netif_netstack_buf_free|esp_netif_action_start|esp_netif_action_stop|esp_netif_action_connected|esp_netif_action_disconnected|esp_netif_action_got_ip|esp_netif_dhcps_stop|esp_netif_dhcpc_stop|esp_netif_get_handle_from_ifkey|esp_netif_dhcps_get_clients_by_mac)");

    if target.starts_with("xtensa-") || target.starts_with("riscv32") {
        ensure_libclang_path();
        if let Ok(config_dir) = env::var("OPENMAC_CONFIG_DIR") {
            if !config_dir.is_empty() {
                builder = builder.clang_arg(format!("-I{}", config_dir));
            }
        }
        builder = builder
            .clang_arg(format!("-I{}", esp_wifi_inc.display()))
            .clang_arg(format!("-I{}", mac_inc.display()));

        if let Ok(inc_file) = env::var("OPENMAC_IDF_INCLUDE_FILE") {
            let inc_path = PathBuf::from(&inc_file);
            if inc_path.exists() {
                println!("cargo:rerun-if-changed={}", inc_path.display());
                let inc_text =
                    fs::read_to_string(&inc_path).expect("Failed to read OPENMAC_IDF_INCLUDE_FILE");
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

        match target.as_str() {
            "xtensa-esp32-none-elf" => {
                builder = builder.clang_arg("--target=xtensa-esp32-none-elf");
            }
            "xtensa-esp32s3-none-elf" => {
                builder = builder.clang_arg("--target=xtensa-esp32s3-none-elf");
            }
            "riscv32imac-unknown-none-elf" => {
                builder = builder.clang_arg("--target=riscv32");
            }
            other => panic!("Unsupported target for openmac-wifi bindings: {other}"),
        }
    } else {
        builder = builder
            .clang_arg(format!("-I{}", host_inc.display()))
            .clang_arg(format!("-I{}", esp_wifi_inc.display()))
            .clang_arg(format!("-I{}", mac_inc.display()));
    }

    let bindings = builder
        .generate()
        .expect("Failed to generate openmac-wifi bindings");
    bindings
        .write_to_file(out_dir.join("wifi_bindings.rs"))
        .expect("Failed to write wifi_bindings.rs");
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
