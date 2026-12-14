use crate::bindings;
use crate::platform;
use core::ffi::c_char;

#[repr(transparent)]
pub struct EventBase(pub *const c_char);
unsafe impl Sync for EventBase {}

#[no_mangle]
pub static WIFI_EVENT: EventBase = EventBase(c"WIFI_EVENT".as_ptr());

#[no_mangle]
pub static mut g_wifi_osi_funcs: bindings::wifi_osi_funcs_t = bindings::wifi_osi_funcs_t {
    reserved: 0,
};

#[no_mangle]
pub static g_wifi_default_wpa_crypto_funcs: bindings::wpa_crypto_funcs_t =
    bindings::wpa_crypto_funcs_t {
        size: core::mem::size_of::<bindings::wpa_crypto_funcs_t>() as u32,
        version: bindings::OPENMAC_ESP_WIFI_CRYPTO_VERSION,
        hmac_sha256_vector: None,
        pbkdf2_sha1: None,
        aes_128_encrypt: None,
        aes_128_decrypt: None,
        omac1_aes_128: None,
        ccmp_decrypt: None,
        ccmp_encrypt: None,
        aes_gmac: None,
        sha256_vector: None,
    };

/// Equivalent to the C `WIFI_INIT_CONFIG_DEFAULT()` macro.
pub fn wifi_init_config_default() -> bindings::wifi_init_config_t {
    bindings::wifi_init_config_t {
        osi_funcs: core::ptr::addr_of_mut!(g_wifi_osi_funcs),
        wpa_crypto_funcs: g_wifi_default_wpa_crypto_funcs,
        static_rx_buf_num: bindings::OPENMAC_WIFI_STATIC_RX_BUFFER_NUM,
        dynamic_rx_buf_num: bindings::OPENMAC_WIFI_DYNAMIC_RX_BUFFER_NUM,
        tx_buf_type: bindings::OPENMAC_WIFI_TX_BUFFER_TYPE,
        static_tx_buf_num: bindings::OPENMAC_WIFI_STATIC_TX_BUFFER_NUM,
        dynamic_tx_buf_num: bindings::OPENMAC_WIFI_DYNAMIC_TX_BUFFER_NUM,
        rx_mgmt_buf_type: bindings::OPENMAC_WIFI_DYNAMIC_RX_MGMT_BUF,
        rx_mgmt_buf_num: bindings::OPENMAC_WIFI_RX_MGMT_BUF_NUM_DEF,
        cache_tx_buf_num: bindings::OPENMAC_WIFI_CACHE_TX_BUFFER_NUM,
        csi_enable: bindings::OPENMAC_WIFI_CSI_ENABLED,
        ampdu_rx_enable: bindings::OPENMAC_WIFI_AMPDU_RX_ENABLED,
        ampdu_tx_enable: bindings::OPENMAC_WIFI_AMPDU_TX_ENABLED,
        amsdu_tx_enable: bindings::OPENMAC_WIFI_AMSDU_TX_ENABLED,
        nvs_enable: bindings::OPENMAC_WIFI_NVS_ENABLED,
        nano_enable: bindings::OPENMAC_WIFI_NANO_FORMAT_ENABLED,
        rx_ba_win: bindings::OPENMAC_WIFI_DEFAULT_RX_BA_WIN,
        wifi_task_core_id: bindings::OPENMAC_WIFI_TASK_CORE_ID,
        beacon_max_len: bindings::OPENMAC_WIFI_SOFTAP_BEACON_MAX_LEN,
        mgmt_sbuf_num: bindings::OPENMAC_WIFI_MGMT_SBUF_NUM,
        feature_caps: bindings::OPENMAC_WIFI_FEATURE_CAPS,
        sta_disconnected_pm: bindings::OPENMAC_WIFI_STA_DISCONNECTED_PM_ENABLED,
        espnow_max_encrypt_num: bindings::OPENMAC_WIFI_ESPNOW_MAX_ENCRYPT_NUM,
        tx_hetb_queue_num: 1,
        dump_hesigb_enable: false,
        magic: bindings::OPENMAC_WIFI_INIT_CONFIG_MAGIC,
    }
}

#[no_mangle]
pub extern "C" fn wifi_log() -> core::ffi::c_int {
    0
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_set_log_level(
    level: bindings::wifi_log_level_t,
) -> bindings::esp_err_t {
    let idf_level = match level {
        bindings::wifi_log_level_t_WIFI_LOG_NONE => bindings::esp_log_level_t_ESP_LOG_NONE,
        bindings::wifi_log_level_t_WIFI_LOG_ERROR => bindings::esp_log_level_t_ESP_LOG_ERROR,
        bindings::wifi_log_level_t_WIFI_LOG_WARNING => bindings::esp_log_level_t_ESP_LOG_WARN,
        bindings::wifi_log_level_t_WIFI_LOG_INFO => bindings::esp_log_level_t_ESP_LOG_INFO,
        bindings::wifi_log_level_t_WIFI_LOG_DEBUG => bindings::esp_log_level_t_ESP_LOG_DEBUG,
        bindings::wifi_log_level_t_WIFI_LOG_VERBOSE => bindings::esp_log_level_t_ESP_LOG_VERBOSE,
        _ => return bindings::OPENMAC_ESP_ERR_INVALID_ARG,
    };
    platform::esp_log_level_set(c"wifi".as_ptr(), idf_level);
    platform::esp_log_level_set(c"rust_mac".as_ptr(), idf_level);
    bindings::OPENMAC_ESP_OK
}
