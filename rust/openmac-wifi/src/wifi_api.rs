use crate::bindings;
use crate::platform::{self, rs_wifi_scan_record_t};
use crate::wifi_init::WIFI_EVENT;
use core::cell::UnsafeCell;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use openmac_idf_sys::rtos::Spinlock;
use openmac_idf_sys::sdkconfig;

const OPENMAC_MAX_SCAN_RECORDS: usize = 16;
const OPENMAC_MAX_AP_CLIENTS: usize = 8;
const MAX_IFS: usize = bindings::wifi_interface_t_WIFI_IF_MAX as usize;

#[derive(Clone, Copy)]
struct ApAidEntry {
    in_use: bool,
    mac: [u8; 6],
    aid: u8,
}

impl ApAidEntry {
    const fn empty() -> Self {
        Self {
            in_use: false,
            mac: [0; 6],
            aid: 0,
        }
    }
}

struct OpenmacWifiState {
    defaults_loaded: bool,
    initialized: bool,
    started: bool,
    promiscuous: bool,
    mode: bindings::wifi_mode_t,
    storage: bindings::wifi_storage_t,
    ps_type: bindings::wifi_ps_type_t,
    country: bindings::wifi_country_t,
    sta_bw: bindings::wifi_bandwidth_t,
    ap_bw: bindings::wifi_bandwidth_t,
    sta_protocol: u8,
    ap_protocol: u8,
    event_mask: u32,
    max_tx_power: i8,
    sta_inactive_sec: u16,
    ap_inactive_sec: u16,
    band: bindings::wifi_band_t,
    band_mode: bindings::wifi_band_mode_t,
    scan_params: bindings::wifi_scan_default_params_t,
    promis_filter: bindings::wifi_promiscuous_filter_t,
    promis_ctrl_filter: bindings::wifi_promiscuous_filter_t,
    sta_scan_method: bindings::wifi_scan_method_t,
    sta_threshold_auth: bindings::wifi_auth_mode_t,
    sta_threshold_rssi: i8,
    ap_authmode: bindings::wifi_auth_mode_t,
    ap_dtim_period: u8,
    runtime_cfg: bindings::rs_openmac_cfg_t,
    sta_aid: u16,
    scan_cursor: u16,
    scan_cleared: bool,
    ap_aids: [ApAidEntry; OPENMAC_MAX_AP_CLIENTS],
    rxcbs: [bindings::wifi_rxcb_t; MAX_IFS],
    buf_ref_cb: bindings::wifi_netstack_buf_ref_cb_t,
    buf_free_cb: bindings::wifi_netstack_buf_free_cb_t,
    macs_loaded: bool,
}

const fn default_scan_params() -> bindings::wifi_scan_default_params_t {
    bindings::wifi_scan_default_params_t {
        scan_time: bindings::wifi_scan_time_t {
            active: bindings::wifi_active_scan_time_t {
                min: bindings::OPENMAC_WIFI_ACTIVE_SCAN_MIN_DEFAULT_TIME,
                max: bindings::OPENMAC_WIFI_ACTIVE_SCAN_MAX_DEFAULT_TIME,
            },
            passive: bindings::OPENMAC_WIFI_PASSIVE_SCAN_DEFAULT_TIME,
        },
        home_chan_dwell_time: bindings::OPENMAC_WIFI_SCAN_HOME_CHANNEL_DWELL_DEFAULT_TIME,
    }
}

const fn zero_runtime_cfg() -> bindings::rs_openmac_cfg_t {
    bindings::rs_openmac_cfg_t {
        mode: bindings::rs_operating_mode_t_RS_MODE_MESH,
        channel: 0,
        bandwidth: bindings::rs_chan_bw_t_RS_BW_20,
        ht_enabled: false,
        ampdu_enabled: false,
        hw_crypto_enabled: false,
        sta_ssid: [0; 32],
        sta_ssid_len: 0,
        sta_passphrase: [0; 64],
        sta_passphrase_len: 0,
        sta_bssid: [0; 6],
        sta_bssid_set: false,
        sta_auth_mode: bindings::rs_auth_mode_t_RS_AUTH_OPEN,
        sta_pmf_capable: false,
        sta_pmf_required: false,
        sta_auto_connect: false,
        ap_ssid: [0; 32],
        ap_ssid_len: 0,
        ap_passphrase: [0; 64],
        ap_passphrase_len: 0,
        ap_auth_mode: bindings::rs_auth_mode_t_RS_AUTH_OPEN,
        ap_beacon_interval_tu: 0,
        ap_max_connections: 0,
        ap_ssid_hidden: false,
        mesh_id: [0; 32],
        mesh_id_len: 0,
        mesh_passphrase: [0; 64],
        mesh_passphrase_len: 0,
        mesh_sae_enable: false,
        mesh_h2e_enable: false,
        mesh_pmf_enable: false,
        mesh_beacon_interval_tu: 0,
        mesh_is_root: false,
    }
}

impl OpenmacWifiState {
    const fn new() -> Self {
        Self {
            defaults_loaded: false,
            initialized: false,
            started: false,
            promiscuous: false,
            mode: bindings::wifi_mode_t_WIFI_MODE_NULL,
            storage: bindings::wifi_storage_t_WIFI_STORAGE_RAM,
            ps_type: bindings::wifi_ps_type_t_WIFI_PS_MIN_MODEM,
            country: bindings::wifi_country_t {
                cc: [b'0' as c_char, b'1' as c_char, 0],
                schan: 1,
                nchan: 11,
                max_tx_power: 20,
                policy: bindings::wifi_country_policy_t_WIFI_COUNTRY_POLICY_AUTO,
            },
            sta_bw: bindings::wifi_bandwidth_t_WIFI_BW_HT20,
            ap_bw: bindings::wifi_bandwidth_t_WIFI_BW_HT20,
            sta_protocol: bindings::OPENMAC_WIFI_PROTOCOL_11B
                | bindings::OPENMAC_WIFI_PROTOCOL_11G
                | bindings::OPENMAC_WIFI_PROTOCOL_11N,
            ap_protocol: bindings::OPENMAC_WIFI_PROTOCOL_11B
                | bindings::OPENMAC_WIFI_PROTOCOL_11G
                | bindings::OPENMAC_WIFI_PROTOCOL_11N,
            event_mask: bindings::OPENMAC_WIFI_EVENT_MASK_AP_PROBEREQRECVED,
            max_tx_power: 80,
            sta_inactive_sec: 6,
            ap_inactive_sec: 300,
            band: bindings::wifi_band_t_WIFI_BAND_2G,
            band_mode: bindings::wifi_band_mode_t_WIFI_BAND_MODE_2G_ONLY,
            scan_params: default_scan_params(),
            promis_filter: bindings::wifi_promiscuous_filter_t {
                filter_mask: bindings::OPENMAC_WIFI_PROMIS_FILTER_MASK_ALL,
            },
            promis_ctrl_filter: bindings::wifi_promiscuous_filter_t { filter_mask: 0 },
            sta_scan_method: bindings::wifi_scan_method_t_WIFI_FAST_SCAN,
            sta_threshold_auth: bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN,
            sta_threshold_rssi: 0,
            ap_authmode: bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN,
            ap_dtim_period: 0,
            runtime_cfg: zero_runtime_cfg(),
            sta_aid: 0,
            scan_cursor: 0,
            scan_cleared: false,
            ap_aids: [ApAidEntry::empty(); OPENMAC_MAX_AP_CLIENTS],
            rxcbs: [None; MAX_IFS],
            buf_ref_cb: None,
            buf_free_cb: None,
            macs_loaded: false,
        }
    }
}

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static S_WIFI: SyncCell<OpenmacWifiState> = SyncCell(UnsafeCell::new(OpenmacWifiState::new()));
static S_WIFI_MUX: Spinlock = Spinlock::new();

#[cfg(not(any(target_arch = "xtensa", target_os = "none")))]
pub fn reset_state_for_test() {
    S_WIFI_MUX.enter();
    unsafe {
        *S_WIFI.0.get() = OpenmacWifiState::new();
    }
    S_WIFI_MUX.exit();
}

unsafe fn strnlen_bytes(buf: &[u8], max_len: usize) -> usize {
    let limit = buf.len().min(max_len);
    let mut i = 0;
    while i < limit && buf[i] != 0 {
        i += 1;
    }
    i
}

unsafe fn copy_str_to_cfg(dst: &mut [u8], dst_len: &mut u8, src: &str) {
    dst.fill(0);
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    dst[..n].copy_from_slice(&bytes[..n]);
    *dst_len = n as u8;
}

unsafe fn copy_cstr_to_cfg(dst: &mut [u8], dst_len: &mut u8, src: *const c_char) {
    dst.fill(0);
    if src.is_null() || *src == 0 {
        *dst_len = 0;
        return;
    }
    let mut len = 0usize;
    while len < dst.len() {
        let b = *src.add(len) as u8;
        if b == 0 {
            break;
        }
        dst[len] = b;
        len += 1;
    }
    *dst_len = len as u8;
}

fn bw_to_rs(bw: bindings::wifi_bandwidth_t, ch: u8) -> bindings::rs_chan_bw_t {
    if bw == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
        if ch <= 9 {
            bindings::rs_chan_bw_t_RS_BW_40_ABOVE
        } else {
            bindings::rs_chan_bw_t_RS_BW_40_BELOW
        }
    } else {
        bindings::rs_chan_bw_t_RS_BW_20
    }
}

unsafe fn ensure_macs_loaded(state: &mut OpenmacWifiState) {
    if state.macs_loaded {
        return;
    }
    let mac1 = &mut *platform::iface_1_mac_ptr();
    let mac2 = &mut *platform::iface_2_mac_ptr();
    let all_zero_1 = mac1.iter().all(|&b| b == 0);
    let all_zero_2 = mac2.iter().all(|&b| b == 0);
    if all_zero_1 {
        let _ = platform::esp_read_mac(mac1.as_mut_ptr(), bindings::esp_mac_type_t_ESP_MAC_WIFI_STA);
    }
    if all_zero_2 {
        let _ =
            platform::esp_read_mac(mac2.as_mut_ptr(), bindings::esp_mac_type_t_ESP_MAC_WIFI_SOFTAP);
    }
    state.macs_loaded = true;
}

fn sync_idf_configs_from_runtime_locked(state: &mut OpenmacWifiState) {
    state.sta_threshold_rssi = -127;
    state.sta_threshold_auth = match state.runtime_cfg.sta_auth_mode {
        bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK => bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK,
        bindings::rs_auth_mode_t_RS_AUTH_WPA3_SAE => bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK,
        bindings::rs_auth_mode_t_RS_AUTH_WPA2_WPA3_PSK => {
            bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_WPA3_PSK
        }
        _ => bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN,
    };
    state.ap_authmode = match state.runtime_cfg.ap_auth_mode {
        bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK => bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK,
        bindings::rs_auth_mode_t_RS_AUTH_WPA3_SAE => bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK,
        bindings::rs_auth_mode_t_RS_AUTH_WPA2_WPA3_PSK => {
            bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_WPA3_PSK
        }
        _ => bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN,
    };
    if state.ap_dtim_period == 0 {
        state.ap_dtim_period = 1;
    }
}

unsafe fn load_kconfig_defaults_locked(state: &mut OpenmacWifiState) {
    if state.defaults_loaded {
        return;
    }

    state.runtime_cfg = zero_runtime_cfg();
    let c = &mut state.runtime_cfg;

    if sdkconfig::CONFIG_OPENMAC_MODE_APSTA {
        c.mode = bindings::rs_operating_mode_t_RS_MODE_APSTA;
        state.mode = bindings::wifi_mode_t_WIFI_MODE_APSTA;
    } else if sdkconfig::CONFIG_OPENMAC_MODE_AP {
        c.mode = bindings::rs_operating_mode_t_RS_MODE_AP;
        state.mode = bindings::wifi_mode_t_WIFI_MODE_AP;
    } else if sdkconfig::CONFIG_OPENMAC_MODE_STA {
        c.mode = bindings::rs_operating_mode_t_RS_MODE_STA;
        state.mode = bindings::wifi_mode_t_WIFI_MODE_STA;
    } else {
        c.mode = bindings::rs_operating_mode_t_RS_MODE_MESH;
        state.mode = bindings::wifi_mode_t_WIFI_MODE_STA;
    }

    let ch = sdkconfig::CONFIG_OPENMAC_MESH_CHANNEL as u8;
    c.channel = if (1..=13).contains(&ch) { ch } else { 1 };

    c.ht_enabled = sdkconfig::CONFIG_OPENMAC_HT_ENABLE;

    if sdkconfig::CONFIG_OPENMAC_HT40_ENABLE {
        c.bandwidth = if c.channel <= 9 {
            bindings::rs_chan_bw_t_RS_BW_40_ABOVE
        } else {
            bindings::rs_chan_bw_t_RS_BW_40_BELOW
        };
        state.sta_bw = bindings::wifi_bandwidth_t_WIFI_BW_HT40;
        state.ap_bw = bindings::wifi_bandwidth_t_WIFI_BW_HT40;
    } else {
        c.bandwidth = bindings::rs_chan_bw_t_RS_BW_20;
        state.sta_bw = bindings::wifi_bandwidth_t_WIFI_BW_HT20;
        state.ap_bw = bindings::wifi_bandwidth_t_WIFI_BW_HT20;
    }

    c.ampdu_enabled = sdkconfig::CONFIG_OPENMAC_AMPDU_ENABLE;
    c.hw_crypto_enabled = sdkconfig::CONFIG_OPENMAC_HW_CRYPTO_ENABLE;

    copy_str_to_cfg(&mut c.sta_ssid, &mut c.sta_ssid_len, sdkconfig::CONFIG_OPENMAC_STA_SSID);
    copy_str_to_cfg(
        &mut c.sta_passphrase,
        &mut c.sta_passphrase_len,
        sdkconfig::CONFIG_OPENMAC_STA_PASSPHRASE,
    );
    if c.sta_passphrase_len == 0 {
        c.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
    } else if sdkconfig::CONFIG_OPENMAC_STA_AUTH_WPA3 {
        c.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA3_SAE;
    } else if sdkconfig::CONFIG_OPENMAC_STA_AUTH_WPA2 {
        c.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK;
    } else if sdkconfig::CONFIG_OPENMAC_STA_AUTH_OPEN {
        c.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
    } else {
        c.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_WPA3_PSK;
    }
    c.sta_pmf_capable = true;
    c.sta_pmf_required = false;
    c.sta_auto_connect = sdkconfig::CONFIG_OPENMAC_STA_AUTO_CONNECT && c.sta_ssid_len > 0;

    let ap_ssid = if sdkconfig::CONFIG_OPENMAC_AP_SSID.is_empty() {
        "esp32-open-mac"
    } else {
        sdkconfig::CONFIG_OPENMAC_AP_SSID
    };
    copy_str_to_cfg(&mut c.ap_ssid, &mut c.ap_ssid_len, ap_ssid);
    copy_str_to_cfg(
        &mut c.ap_passphrase,
        &mut c.ap_passphrase_len,
        sdkconfig::CONFIG_OPENMAC_AP_PASSPHRASE,
    );
    if c.ap_passphrase_len < 8 {
        c.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
    } else if sdkconfig::CONFIG_OPENMAC_AP_AUTH_WPA2 {
        c.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK;
    } else {
        c.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
    }
    c.ap_beacon_interval_tu = 100;
    c.ap_max_connections = OPENMAC_MAX_AP_CLIENTS as u8;
    c.ap_ssid_hidden = false;

    let mesh_id = if sdkconfig::CONFIG_OPENMAC_MESH_ID.is_empty() {
        "openmac-mesh"
    } else {
        sdkconfig::CONFIG_OPENMAC_MESH_ID
    };
    copy_str_to_cfg(&mut c.mesh_id, &mut c.mesh_id_len, mesh_id);
    copy_str_to_cfg(
        &mut c.mesh_passphrase,
        &mut c.mesh_passphrase_len,
        sdkconfig::CONFIG_OPENMAC_MESH_PASSPHRASE,
    );
    c.mesh_sae_enable = sdkconfig::CONFIG_OPENMAC_MESH_SAE_ENABLE;
    c.mesh_h2e_enable = sdkconfig::CONFIG_OPENMAC_MESH_H2E;
    c.mesh_pmf_enable = sdkconfig::CONFIG_OPENMAC_MESH_PMF_ENABLE;
    c.mesh_beacon_interval_tu = sdkconfig::CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU as u16;
    c.mesh_is_root = sdkconfig::CONFIG_OPENMAC_MESH_ROOT_MODE;

    sync_idf_configs_from_runtime_locked(state);
    state.defaults_loaded = true;
}

unsafe fn make_mac_cmd(cmd_type: bindings::rs_mac_cmd_type_t) -> bindings::rs_mac_cmd_t {
    let mut cmd: bindings::rs_mac_cmd_t = core::mem::zeroed();
    cmd.cmd = cmd_type;
    cmd
}

unsafe fn push_update_cfg() {
    let cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_UPDATE_CFG);
    let _ = platform::push_mac_command(&cmd);
}

unsafe fn convert_scan_record(src: &rs_wifi_scan_record_t, dst: &mut bindings::wifi_ap_record_t) {
    *dst = core::mem::zeroed();
    dst.bssid = src.bssid;
    dst.ssid = src.ssid;
    dst.primary = src.channel;
    dst.second = src.second_chan as bindings::wifi_second_chan_t;
    dst.rssi = src.rssi;
    dst.authmode = src.authmode as bindings::wifi_auth_mode_t;
    if dst.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN {
        dst.pairwise_cipher = bindings::wifi_cipher_type_t_WIFI_CIPHER_TYPE_NONE;
        dst.group_cipher = bindings::wifi_cipher_type_t_WIFI_CIPHER_TYPE_NONE;
    } else {
        dst.pairwise_cipher = bindings::wifi_cipher_type_t_WIFI_CIPHER_TYPE_CCMP;
        dst.group_cipher = bindings::wifi_cipher_type_t_WIFI_CIPHER_TYPE_CCMP;
    }
    dst.ant = bindings::wifi_ant_t_WIFI_ANT_ANT0;
    dst.set_phy_11b(1);
    dst.set_phy_11g(1);
    dst.set_phy_11n(if src.ht_capable != 0 { 1 } else { 0 });
    dst.bandwidth = if src.ht40_capable != 0 {
        bindings::wifi_bandwidth_t_WIFI_BW_HT40
    } else {
        bindings::wifi_bandwidth_t_WIFI_BW_HT20
    };
    S_WIFI_MUX.enter();
    dst.country = (*S_WIFI.0.get()).country;
    S_WIFI_MUX.exit();
}

fn sort_scan_records_rssi_desc(records: &mut [rs_wifi_scan_record_t]) {
    for i in 1..records.len() {
        let key = records[i];
        let mut j = i;
        while j > 0 && records[j - 1].rssi < key.rssi {
            records[j] = records[j - 1];
            j -= 1;
        }
        records[j] = key;
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_wifi_get_runtime_cfg(
    out_cfg: *mut bindings::rs_openmac_cfg_t,
) -> bool {
    if out_cfg.is_null() {
        return false;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    load_kconfig_defaults_locked(state);
    *out_cfg = state.runtime_cfg;
    S_WIFI_MUX.exit();
    true
}

#[no_mangle]
pub unsafe extern "C" fn openmac_wifi_post_event(
    event_id: i32,
    data: *const c_void,
    len: usize,
) {
    platform::scan_sem_ensure();

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if event_id == bindings::wifi_event_t_WIFI_EVENT_SCAN_DONE as i32 {
        state.scan_cursor = 0;
        state.scan_cleared = false;
    } else if event_id == bindings::wifi_event_t_WIFI_EVENT_STA_CONNECTED as i32
        && !data.is_null()
        && len >= core::mem::size_of::<bindings::wifi_event_sta_connected_t>()
    {
        let ev = &*(data as *const bindings::wifi_event_sta_connected_t);
        state.sta_aid = ev.aid;
    } else if event_id == bindings::wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32 {
        state.sta_aid = 0;
    } else if event_id == bindings::wifi_event_t_WIFI_EVENT_AP_STACONNECTED as i32
        && !data.is_null()
        && len >= core::mem::size_of::<bindings::wifi_event_ap_staconnected_t>()
    {
        let ev = &*(data as *const bindings::wifi_event_ap_staconnected_t);
        for entry in state.ap_aids.iter_mut() {
            if !entry.in_use || entry.mac == ev.mac {
                entry.in_use = true;
                entry.mac = ev.mac;
                entry.aid = ev.aid;
                break;
            }
        }
    } else if event_id == bindings::wifi_event_t_WIFI_EVENT_AP_STADISCONNECTED as i32
        && !data.is_null()
        && len >= core::mem::size_of::<bindings::wifi_event_ap_stadisconnected_t>()
    {
        let ev = &*(data as *const bindings::wifi_event_ap_stadisconnected_t);
        for entry in state.ap_aids.iter_mut() {
            if entry.in_use && entry.mac == ev.mac {
                entry.in_use = false;
                break;
            }
        }
    } else if event_id == bindings::wifi_event_t_WIFI_EVENT_AP_STOP as i32 {
        state.ap_aids = [ApAidEntry::empty(); OPENMAC_MAX_AP_CLIENTS];
    }
    let mask = state.event_mask;
    S_WIFI_MUX.exit();

    if event_id == bindings::wifi_event_t_WIFI_EVENT_SCAN_DONE as i32 {
        platform::scan_sem_give();
    }

    if event_id == bindings::wifi_event_t_WIFI_EVENT_AP_PROBEREQRECVED as i32
        && (mask & bindings::OPENMAC_WIFI_EVENT_MASK_AP_PROBEREQRECVED) != 0
    {
        return;
    }

    let _ = platform::esp_event_post(
        WIFI_EVENT.0,
        event_id,
        data,
        len,
        platform::pd_ms_to_ticks(50),
    );
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_init(
    config: *const bindings::wifi_init_config_t,
) -> bindings::esp_err_t {
    if config.is_null() || (*config).magic != bindings::OPENMAC_WIFI_INIT_CONFIG_MAGIC {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    platform::scan_sem_ensure();

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    ensure_macs_loaded(state);
    load_kconfig_defaults_locked(state);
    state.initialized = true;
    S_WIFI_MUX.exit();

    platform::ensure_hw_started();

    let _ = platform::esp_event_post(
        WIFI_EVENT.0,
        bindings::wifi_event_t_WIFI_EVENT_WIFI_READY as i32,
        ptr::null(),
        0,
        platform::pd_ms_to_ticks(50),
    );
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_deinit() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    let was_started = state.started;
    S_WIFI_MUX.exit();

    if was_started {
        let _ = esp_wifi_stop();
    }

    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).initialized = false;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_storage(
    storage: bindings::wifi_storage_t,
) -> bindings::esp_err_t {
    if storage != bindings::wifi_storage_t_WIFI_STORAGE_FLASH
        && storage != bindings::wifi_storage_t_WIFI_STORAGE_RAM
    {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.storage = storage;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_restore() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.defaults_loaded = false;
    load_kconfig_defaults_locked(state);
    S_WIFI_MUX.exit();
    push_update_cfg();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_mode(mode: bindings::wifi_mode_t) -> bindings::esp_err_t {
    let rs_mode = match mode {
        bindings::wifi_mode_t_WIFI_MODE_NULL => bindings::rs_operating_mode_t_RS_MODE_STA,
        bindings::wifi_mode_t_WIFI_MODE_STA => bindings::rs_operating_mode_t_RS_MODE_STA,
        bindings::wifi_mode_t_WIFI_MODE_AP => bindings::rs_operating_mode_t_RS_MODE_AP,
        bindings::wifi_mode_t_WIFI_MODE_APSTA => bindings::rs_operating_mode_t_RS_MODE_APSTA,
        _ => return bindings::OPENMAC_ESP_ERR_INVALID_ARG,
    };

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked(state);
    state.mode = mode;
    state.runtime_cfg.mode = rs_mode;
    S_WIFI_MUX.exit();

    if mode == bindings::wifi_mode_t_WIFI_MODE_NULL {
        let _ = esp_wifi_stop();
        return bindings::OPENMAC_ESP_OK;
    }

    let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SET_MODE);
    cmd.mode = rs_mode;
    let _ = platform::push_mac_command(&cmd);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_mode(mode: *mut bindings::wifi_mode_t) -> bindings::esp_err_t {
    if mode.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *mode = state.mode;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn openmac_wifi_set_mesh_mode(
    mesh_id: *const c_char,
    passphrase: *const c_char,
    is_root: bool,
) -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    load_kconfig_defaults_locked(state);
    state.mode = bindings::wifi_mode_t_WIFI_MODE_STA;
    state.runtime_cfg.mode = bindings::rs_operating_mode_t_RS_MODE_MESH;
    if !mesh_id.is_null() {
        copy_cstr_to_cfg(
            &mut state.runtime_cfg.mesh_id,
            &mut state.runtime_cfg.mesh_id_len,
            mesh_id,
        );
    }
    if !passphrase.is_null() {
        copy_cstr_to_cfg(
            &mut state.runtime_cfg.mesh_passphrase,
            &mut state.runtime_cfg.mesh_passphrase_len,
            passphrase,
        );
        state.runtime_cfg.mesh_sae_enable = *passphrase != 0;
    }
    state.runtime_cfg.mesh_is_root = is_root;
    S_WIFI_MUX.exit();

    push_update_cfg();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_config(
    interface: bindings::wifi_interface_t,
    conf: *mut bindings::wifi_config_t,
) -> bindings::esp_err_t {
    if conf.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if interface != bindings::wifi_interface_t_WIFI_IF_STA
        && interface != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked(state);

    if interface == bindings::wifi_interface_t_WIFI_IF_STA {
        let sta = &(*conf).sta;
        let slen = strnlen_bytes(&sta.ssid, 32);
        let plen = strnlen_bytes(&sta.password, 64);
        if plen > 0
            && plen < 8
            && sta.threshold.authmode >= bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK
        {
            S_WIFI_MUX.exit();
            return bindings::OPENMAC_ESP_ERR_WIFI_PASSWORD;
        }
        state.sta_scan_method = sta.scan_method;
        state.sta_threshold_auth = sta.threshold.authmode;
        state.sta_threshold_rssi = sta.threshold.rssi;

        state.runtime_cfg.sta_ssid.fill(0);
        state.runtime_cfg.sta_ssid[..slen].copy_from_slice(&sta.ssid[..slen]);
        state.runtime_cfg.sta_ssid_len = slen as u8;

        state.runtime_cfg.sta_passphrase.fill(0);
        state.runtime_cfg.sta_passphrase[..plen].copy_from_slice(&sta.password[..plen]);
        state.runtime_cfg.sta_passphrase_len = plen as u8;

        state.runtime_cfg.sta_bssid_set = sta.bssid_set;
        state.runtime_cfg.sta_bssid = sta.bssid;

        if (1..=13).contains(&sta.channel) {
            state.runtime_cfg.channel = sta.channel;
        }

        if plen == 0 {
            state.runtime_cfg.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
        } else if sta.threshold.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK {
            state.runtime_cfg.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA3_SAE;
        } else if sta.threshold.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK {
            state.runtime_cfg.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK;
        } else {
            state.runtime_cfg.sta_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_WPA3_PSK;
        }
        state.runtime_cfg.sta_pmf_capable = true;
        state.runtime_cfg.sta_pmf_required = sta.pmf_cfg.required;
    } else {
        let ap = &(*conf).ap;
        let mut slen = if ap.ssid_len != 0 {
            ap.ssid_len as usize
        } else {
            strnlen_bytes(&ap.ssid, 32)
        };
        if slen > 32 {
            slen = 32;
        }
        let plen = strnlen_bytes(&ap.password, 64);
        if ap.authmode != bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN && plen > 0 && plen < 8 {
            S_WIFI_MUX.exit();
            return bindings::OPENMAC_ESP_ERR_WIFI_PASSWORD;
        }
        state.ap_authmode = ap.authmode;
        state.ap_dtim_period = if ap.dtim_period != 0 { ap.dtim_period } else { 1 };

        state.runtime_cfg.ap_ssid.fill(0);
        state.runtime_cfg.ap_ssid[..slen].copy_from_slice(&ap.ssid[..slen]);
        state.runtime_cfg.ap_ssid_len = slen as u8;

        state.runtime_cfg.ap_passphrase.fill(0);
        state.runtime_cfg.ap_passphrase[..plen].copy_from_slice(&ap.password[..plen]);
        state.runtime_cfg.ap_passphrase_len = plen as u8;

        if (1..=13).contains(&ap.channel) {
            state.runtime_cfg.channel = ap.channel;
        }

        if ap.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_OPEN || plen == 0 {
            state.runtime_cfg.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_OPEN;
        } else if ap.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK {
            state.runtime_cfg.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA3_SAE;
        } else if ap.authmode == bindings::wifi_auth_mode_t_WIFI_AUTH_WPA2_WPA3_PSK {
            state.runtime_cfg.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_WPA3_PSK;
        } else {
            state.runtime_cfg.ap_auth_mode = bindings::rs_auth_mode_t_RS_AUTH_WPA2_PSK;
        }

        state.runtime_cfg.ap_beacon_interval_tu = if ap.beacon_interval != 0 {
            ap.beacon_interval
        } else {
            100
        };
        let mut max_conn = if ap.max_connection != 0 {
            ap.max_connection
        } else {
            OPENMAC_MAX_AP_CLIENTS as u8
        };
        if max_conn > OPENMAC_MAX_AP_CLIENTS as u8 {
            max_conn = OPENMAC_MAX_AP_CLIENTS as u8;
        }
        state.runtime_cfg.ap_max_connections = max_conn;
        state.runtime_cfg.ap_ssid_hidden = ap.ssid_hidden != 0;
    }
    S_WIFI_MUX.exit();

    push_update_cfg();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_config(
    interface: bindings::wifi_interface_t,
    conf: *mut bindings::wifi_config_t,
) -> bindings::esp_err_t {
    if conf.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if interface != bindings::wifi_interface_t_WIFI_IF_STA
        && interface != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked(state);
    ptr::write_bytes(conf, 0, 1);
    if interface == bindings::wifi_interface_t_WIFI_IF_STA {
        let sta = &mut (*conf).sta;
        let slen = (state.runtime_cfg.sta_ssid_len as usize).min(32);
        let plen = (state.runtime_cfg.sta_passphrase_len as usize).min(64);
        sta.ssid[..slen].copy_from_slice(&state.runtime_cfg.sta_ssid[..slen]);
        sta.password[..plen].copy_from_slice(&state.runtime_cfg.sta_passphrase[..plen]);
        sta.scan_method = state.sta_scan_method;
        sta.bssid_set = state.runtime_cfg.sta_bssid_set;
        sta.bssid = state.runtime_cfg.sta_bssid;
        sta.channel = state.runtime_cfg.channel;
        sta.threshold.authmode = state.sta_threshold_auth;
        sta.threshold.rssi = state.sta_threshold_rssi;
        sta.pmf_cfg.capable = state.runtime_cfg.sta_pmf_capable;
        sta.pmf_cfg.required = state.runtime_cfg.sta_pmf_required;
    } else {
        let ap = &mut (*conf).ap;
        let slen = (state.runtime_cfg.ap_ssid_len as usize).min(32);
        let plen = (state.runtime_cfg.ap_passphrase_len as usize).min(64);
        ap.ssid[..slen].copy_from_slice(&state.runtime_cfg.ap_ssid[..slen]);
        ap.ssid_len = state.runtime_cfg.ap_ssid_len;
        ap.password[..plen].copy_from_slice(&state.runtime_cfg.ap_passphrase[..plen]);
        ap.channel = state.runtime_cfg.channel;
        ap.authmode = state.ap_authmode;
        ap.ssid_hidden = if state.runtime_cfg.ap_ssid_hidden { 1 } else { 0 };
        ap.max_connection = state.runtime_cfg.ap_max_connections;
        ap.beacon_interval = state.runtime_cfg.ap_beacon_interval_tu;
        ap.dtim_period = state.ap_dtim_period;
    }
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_start() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_OK;
    }
    load_kconfig_defaults_locked(state);
    if state.mode == bindings::wifi_mode_t_WIFI_MODE_NULL {
        state.mode = bindings::wifi_mode_t_WIFI_MODE_STA;
        state.runtime_cfg.mode = bindings::rs_operating_mode_t_RS_MODE_STA;
    }
    state.started = true;
    S_WIFI_MUX.exit();

    push_update_cfg();
    let cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_START);
    let _ = platform::push_mac_command(&cmd);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_stop() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started && state.runtime_cfg.mode != bindings::rs_operating_mode_t_RS_MODE_MESH {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_OK;
    }
    state.started = false;
    S_WIFI_MUX.exit();

    let cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_STOP);
    let _ = platform::push_mac_command(&cmd);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_connect() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    if state.mode != bindings::wifi_mode_t_WIFI_MODE_STA
        && state.mode != bindings::wifi_mode_t_WIFI_MODE_APSTA
    {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_MODE;
    }
    S_WIFI_MUX.exit();

    let cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_STA_CONNECT);
    if !platform::push_mac_command(&cmd) {
        return bindings::OPENMAC_ESP_ERR_WIFI_POST;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_disconnect() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    S_WIFI_MUX.exit();

    let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_STA_DISCONNECT);
    cmd.reason_code = bindings::wifi_err_reason_t_WIFI_REASON_AUTH_LEAVE as u16;
    if !platform::push_mac_command(&cmd) {
        return bindings::OPENMAC_ESP_ERR_WIFI_POST;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_clear_fast_connect() -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_deauth_sta(aid: u16) -> bindings::esp_err_t {
    let mut target_mac = [0xffu8; 6];

    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    if state.mode != bindings::wifi_mode_t_WIFI_MODE_AP
        && state.mode != bindings::wifi_mode_t_WIFI_MODE_APSTA
    {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_MODE;
    }
    if aid != 0 {
        let mut found = false;
        for entry in state.ap_aids.iter() {
            if entry.in_use && (entry.aid as u16) == aid {
                target_mac = entry.mac;
                found = true;
                break;
            }
        }
        if !found {
            S_WIFI_MUX.exit();
            return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
        }
    }
    S_WIFI_MUX.exit();

    let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_DEAUTH_STA);
    cmd.reason_code = bindings::wifi_err_reason_t_WIFI_REASON_UNSPECIFIED as u16;
    cmd.mac = target_mac;
    if !platform::push_mac_command(&cmd) {
        return bindings::OPENMAC_ESP_ERR_WIFI_POST;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_scan_start(
    config: *const bindings::wifi_scan_config_t,
    block: bool,
) -> bindings::esp_err_t {
    platform::scan_sem_ensure();

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    if state.mode != bindings::wifi_mode_t_WIFI_MODE_STA
        && state.mode != bindings::wifi_mode_t_WIFI_MODE_APSTA
    {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_MODE;
    }
    state.scan_cursor = 0;
    state.scan_cleared = false;
    S_WIFI_MUX.exit();

    let _ = platform::scan_sem_take(0);

    let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SCAN_START);
    if !config.is_null() {
        cmd.channel = (*config).channel;
        cmd.active_scan = (*config).scan_type == bindings::wifi_scan_type_t_WIFI_SCAN_TYPE_ACTIVE;
    } else {
        cmd.channel = 0;
        cmd.active_scan = true;
    }
    if !platform::push_mac_command(&cmd) {
        return bindings::OPENMAC_ESP_ERR_WIFI_POST;
    }

    if block && !platform::scan_sem_take(5000) {
        return bindings::OPENMAC_ESP_ERR_WIFI_TIMEOUT;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_scan_stop() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    S_WIFI_MUX.exit();

    let cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SCAN_STOP);
    let _ = platform::push_mac_command(&cmd);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_scan_get_ap_num(number: *mut u16) -> bindings::esp_err_t {
    if number.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    let cleared = state.scan_cleared;
    S_WIFI_MUX.exit();

    *number = if cleared {
        0
    } else {
        platform::mac_get_scan_ap_num()
    };
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_scan_get_ap_records(
    number: *mut u16,
    ap_records: *mut bindings::wifi_ap_record_t,
) -> bindings::esp_err_t {
    if number.is_null() || ap_records.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    let cleared = state.scan_cleared;
    S_WIFI_MUX.exit();

    if cleared || *number == 0 {
        *number = 0;
        return bindings::OPENMAC_ESP_OK;
    }

    let mut raw = [rs_wifi_scan_record_t::zeroed(); OPENMAC_MAX_SCAN_RECORDS];
    let total =
        (platform::mac_get_scan_records(raw.as_mut_ptr(), OPENMAC_MAX_SCAN_RECORDS as u16) as usize)
            .min(OPENMAC_MAX_SCAN_RECORDS);
    if total > 1 {
        sort_scan_records_rssi_desc(&mut raw[..total]);
    }

    let copy_n = (*number as usize).min(total);
    for i in 0..copy_n {
        convert_scan_record(&raw[i], &mut *ap_records.add(i));
    }
    *number = copy_n as u16;

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    state.scan_cursor = 0;
    state.scan_cleared = true;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_scan_get_ap_record(
    ap_record: *mut bindings::wifi_ap_record_t,
) -> bindings::esp_err_t {
    if ap_record.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    if state.scan_cleared {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_FAIL;
    }
    let cursor = state.scan_cursor as usize;
    S_WIFI_MUX.exit();

    let mut raw = [rs_wifi_scan_record_t::zeroed(); OPENMAC_MAX_SCAN_RECORDS];
    let total =
        (platform::mac_get_scan_records(raw.as_mut_ptr(), OPENMAC_MAX_SCAN_RECORDS as u16) as usize)
            .min(OPENMAC_MAX_SCAN_RECORDS);
    if total > 1 {
        sort_scan_records_rssi_desc(&mut raw[..total]);
    }
    if cursor >= total {
        return bindings::OPENMAC_ESP_FAIL;
    }
    convert_scan_record(&raw[cursor], &mut *ap_record);

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    state.scan_cursor = (cursor + 1) as u16;
    if (state.scan_cursor as usize) >= total {
        state.scan_cleared = true;
    }
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_clear_ap_list() -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if !state.started {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_STARTED;
    }
    state.scan_cursor = 0;
    state.scan_cleared = true;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_scan_parameters(
    config: *const bindings::wifi_scan_default_params_t,
) -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if config.is_null() {
        state.scan_params = default_scan_params();
    } else {
        state.scan_params = *config;
    }
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_scan_parameters(
    config: *mut bindings::wifi_scan_default_params_t,
) -> bindings::esp_err_t {
    if config.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *config = (*S_WIFI.0.get()).scan_params;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_sta_get_ap_info(
    ap_info: *mut bindings::wifi_ap_record_t,
) -> bindings::esp_err_t {
    if ap_info.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut rec = rs_wifi_scan_record_t::zeroed();
    if !platform::mac_sta_get_ap_info(&mut rec) {
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_CONNECT;
    }
    convert_scan_record(&rec, &mut *ap_info);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_sta_get_rssi(rssi: *mut c_int) -> bindings::esp_err_t {
    if rssi.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut val: i8 = -127;
    if !platform::mac_sta_get_rssi(&mut val) {
        return bindings::OPENMAC_ESP_FAIL;
    }
    *rssi = val as c_int;
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_sta_get_aid(aid: *mut u16) -> bindings::esp_err_t {
    if aid.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *aid = (*S_WIFI.0.get()).sta_aid;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_sta_get_negotiated_phymode(
    phymode: *mut bindings::wifi_phy_mode_t,
) -> bindings::esp_err_t {
    if phymode.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut rec = rs_wifi_scan_record_t::zeroed();
    if !platform::mac_sta_get_ap_info(&mut rec) {
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_CONNECT;
    }
    *phymode = if rec.ht40_capable != 0 {
        bindings::wifi_phy_mode_t_WIFI_PHY_MODE_HT40
    } else if rec.ht_capable != 0 {
        bindings::wifi_phy_mode_t_WIFI_PHY_MODE_HT20
    } else {
        bindings::wifi_phy_mode_t_WIFI_PHY_MODE_11G
    };
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_ap_get_sta_list(
    sta: *mut bindings::wifi_sta_list_t,
) -> bindings::esp_err_t {
    if sta.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    if !(*S_WIFI.0.get()).initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    S_WIFI_MUX.exit();

    ptr::write_bytes(sta, 0, 1);
    let max_conn = bindings::OPENMAC_ESP_WIFI_MAX_CONN_NUM as u8;
    let cnt = platform::mac_ap_get_sta_count().min(max_conn);
    let mut out_idx = 0usize;
    for i in 0..cnt {
        let mut mac = [0u8; 6];
        let mut rssi: i8 = -90;
        if platform::mac_ap_get_sta_mac(i, mac.as_mut_ptr(), &mut rssi) {
            let entry = &mut (*sta).sta[out_idx];
            entry.mac = mac;
            entry.rssi = rssi;
            entry.set_phy_11b(1);
            entry.set_phy_11g(1);
            entry.set_phy_11n(1);
            out_idx += 1;
        }
    }
    (*sta).num = out_idx as c_int;
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_ap_get_sta_aid(
    mac: *const u8,
    aid: *mut u16,
) -> bindings::esp_err_t {
    if mac.is_null() || aid.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut target = [0u8; 6];
    ptr::copy_nonoverlapping(mac, target.as_mut_ptr(), 6);

    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    for entry in state.ap_aids.iter() {
        if entry.in_use && entry.mac == target {
            *aid = entry.aid as u16;
            S_WIFI_MUX.exit();
            return bindings::OPENMAC_ESP_OK;
        }
    }
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_ERR_NOT_FOUND
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_ps(ps_type: bindings::wifi_ps_type_t) -> bindings::esp_err_t {
    if ps_type > bindings::wifi_ps_type_t_WIFI_PS_MAX_MODEM {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).ps_type = ps_type;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_ps(
    ps_type: *mut bindings::wifi_ps_type_t,
) -> bindings::esp_err_t {
    if ps_type.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *ps_type = (*S_WIFI.0.get()).ps_type;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_protocol(
    ifx: bindings::wifi_interface_t,
    protocol_bitmap: u8,
) -> bindings::esp_err_t {
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_protocol = protocol_bitmap;
    } else {
        state.ap_protocol = protocol_bitmap;
    }
    state.runtime_cfg.ht_enabled = (protocol_bitmap & bindings::OPENMAC_WIFI_PROTOCOL_11N) != 0;
    S_WIFI_MUX.exit();
    push_update_cfg();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_protocol(
    ifx: bindings::wifi_interface_t,
    protocol_bitmap: *mut u8,
) -> bindings::esp_err_t {
    if protocol_bitmap.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *protocol_bitmap = if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_protocol
    } else {
        state.ap_protocol
    };
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_protocols(
    ifx: bindings::wifi_interface_t,
    protocols: *mut bindings::wifi_protocols_t,
) -> bindings::esp_err_t {
    if protocols.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    esp_wifi_set_protocol(ifx, (*protocols).ghz_2g as u8)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_protocols(
    ifx: bindings::wifi_interface_t,
    protocols: *mut bindings::wifi_protocols_t,
) -> bindings::esp_err_t {
    if protocols.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut bm = 0u8;
    let err = esp_wifi_get_protocol(ifx, &mut bm);
    if err == bindings::OPENMAC_ESP_OK {
        (*protocols).ghz_2g = bm as u16;
        (*protocols).ghz_5g = 0;
    }
    err
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_bandwidth(
    ifx: bindings::wifi_interface_t,
    bw: bindings::wifi_bandwidth_t,
) -> bindings::esp_err_t {
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    if bw != bindings::wifi_bandwidth_t_WIFI_BW_HT20
        && bw != bindings::wifi_bandwidth_t_WIFI_BW_HT40
    {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    load_kconfig_defaults_locked(state);
    if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_bw = bw;
    } else {
        state.ap_bw = bw;
    }
    let ch = state.runtime_cfg.channel;
    let rs_bw = bw_to_rs(bw, ch);
    state.runtime_cfg.bandwidth = rs_bw;
    if bw == bindings::wifi_bandwidth_t_WIFI_BW_HT40 {
        state.runtime_cfg.ht_enabled = true;
    }
    let is_started = state.started;
    S_WIFI_MUX.exit();

    push_update_cfg();
    if is_started {
        let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SET_CHANNEL);
        cmd.channel = ch;
        cmd.bw = rs_bw;
        let _ = platform::push_mac_command(&cmd);
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_bandwidth(
    ifx: bindings::wifi_interface_t,
    bw: *mut bindings::wifi_bandwidth_t,
) -> bindings::esp_err_t {
    if bw.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *bw = if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_bw
    } else {
        state.ap_bw
    };
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_bandwidths(
    ifx: bindings::wifi_interface_t,
    bw: *mut bindings::wifi_bandwidths_t,
) -> bindings::esp_err_t {
    if bw.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    esp_wifi_set_bandwidth(ifx, (*bw).ghz_2g)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_bandwidths(
    ifx: bindings::wifi_interface_t,
    bw: *mut bindings::wifi_bandwidths_t,
) -> bindings::esp_err_t {
    if bw.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let mut bw2g = bindings::wifi_bandwidth_t_WIFI_BW_HT20;
    let err = esp_wifi_get_bandwidth(ifx, &mut bw2g);
    if err == bindings::OPENMAC_ESP_OK {
        (*bw).ghz_2g = bw2g;
        (*bw).ghz_5g = bindings::wifi_bandwidth_t_WIFI_BW_HT20;
    }
    err
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_channel(
    primary: u8,
    second: bindings::wifi_second_chan_t,
) -> bindings::esp_err_t {
    if !(1..=13).contains(&primary) {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let rs_bw = if second == bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE {
        if primary > 9 {
            return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
        }
        bindings::rs_chan_bw_t_RS_BW_40_ABOVE
    } else if second == bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW {
        if primary < 5 {
            return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
        }
        bindings::rs_chan_bw_t_RS_BW_40_BELOW
    } else if second == bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE {
        bindings::rs_chan_bw_t_RS_BW_20
    } else {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    };

    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.runtime_cfg.channel = primary;
    state.runtime_cfg.bandwidth = rs_bw;
    S_WIFI_MUX.exit();

    let mut cmd = make_mac_cmd(bindings::rs_mac_cmd_type_t_RS_MAC_CMD_SET_CHANNEL);
    cmd.channel = primary;
    cmd.bw = rs_bw;
    let _ = platform::push_mac_command(&cmd);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_channel(
    primary: *mut u8,
    second: *mut bindings::wifi_second_chan_t,
) -> bindings::esp_err_t {
    if primary.is_null() || second.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    if !(*S_WIFI.0.get()).initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    S_WIFI_MUX.exit();

    let mut ch: u8 = 1;
    let mut bw = bindings::rs_chan_bw_t_RS_BW_20;
    let _ = platform::mac_get_channel(&mut ch, &mut bw);
    *primary = ch;
    *second = if bw == bindings::rs_chan_bw_t_RS_BW_40_ABOVE {
        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE
    } else if bw == bindings::rs_chan_bw_t_RS_BW_40_BELOW {
        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW
    } else {
        bindings::wifi_second_chan_t_WIFI_SECOND_CHAN_NONE
    };
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_country(
    country: *const bindings::wifi_country_t,
) -> bindings::esp_err_t {
    if country.is_null()
        || (*country).schan < 1
        || (*country).nchan == 0
        || ((*country).schan as u16) + ((*country).nchan as u16) - 1 > 14
    {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.country = *country;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_country(
    country: *mut bindings::wifi_country_t,
) -> bindings::esp_err_t {
    if country.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *country = state.country;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_country_code(
    country: *const c_char,
    ieee80211d_enabled: bool,
) -> bindings::esp_err_t {
    if country.is_null() || *country == 0 || *country.add(1) == 0 {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let c0 = *country as u8;
    let c1 = *country.add(1) as u8;
    let c2 = *country.add(2) as u8;
    let cc2 = if c2 == b'O' || c2 == b'I' || c2 == b'X' {
        c2
    } else {
        b' '
    };
    let nchan = if (c0 == b'U' && c1 == b'S')
        || (c0 == b'C' && c1 == b'A')
        || (c0 == b'0' && c1 == b'1')
    {
        11
    } else if c0 == b'J' && c1 == b'P' {
        14
    } else {
        13
    };
    let mut cfg: bindings::wifi_country_t = core::mem::zeroed();
    cfg.cc = [c0 as c_char, c1 as c_char, cc2 as c_char];
    cfg.schan = 1;
    cfg.nchan = nchan;
    cfg.max_tx_power = 20;
    cfg.policy = if ieee80211d_enabled {
        bindings::wifi_country_policy_t_WIFI_COUNTRY_POLICY_AUTO
    } else {
        bindings::wifi_country_policy_t_WIFI_COUNTRY_POLICY_MANUAL
    };
    esp_wifi_set_country(&cfg)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_country_code(country: *mut c_char) -> bindings::esp_err_t {
    if country.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    ptr::copy_nonoverlapping(state.country.cc.as_ptr(), country, 3);
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_mac(
    ifx: bindings::wifi_interface_t,
    mac: *const u8,
) -> bindings::esp_err_t {
    if mac.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if (*mac & 0x01) != 0 {
        return bindings::OPENMAC_ESP_ERR_WIFI_MAC;
    }
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    let dst = if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        (*platform::iface_1_mac_ptr()).as_mut_ptr()
    } else {
        (*platform::iface_2_mac_ptr()).as_mut_ptr()
    };
    ptr::copy_nonoverlapping(mac, dst, 6);
    state.macs_loaded = true;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_mac(
    ifx: bindings::wifi_interface_t,
    mac: *mut u8,
) -> bindings::esp_err_t {
    if mac.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    ensure_macs_loaded(state);
    let src = if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        (*platform::iface_1_mac_ptr()).as_ptr()
    } else {
        (*platform::iface_2_mac_ptr()).as_ptr()
    };
    ptr::copy_nonoverlapping(src, mac, 6);
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_max_tx_power(power: i8) -> bindings::esp_err_t {
    if !(8..=84).contains(&power) {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.max_tx_power = power;
    state.country.max_tx_power = power / 4;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_max_tx_power(power: *mut i8) -> bindings::esp_err_t {
    if power.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *power = state.max_tx_power;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_event_mask(mask: u32) -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    state.event_mask = mask;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_event_mask(mask: *mut u32) -> bindings::esp_err_t {
    if mask.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    if !state.initialized {
        S_WIFI_MUX.exit();
        return bindings::OPENMAC_ESP_ERR_WIFI_NOT_INIT;
    }
    *mask = state.event_mask;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_inactive_time(
    ifx: bindings::wifi_interface_t,
    sec: u16,
) -> bindings::esp_err_t {
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    if (ifx == bindings::wifi_interface_t_WIFI_IF_STA && sec < 3)
        || (ifx == bindings::wifi_interface_t_WIFI_IF_AP && sec < 10)
    {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_inactive_sec = sec;
    } else {
        state.ap_inactive_sec = sec;
    }
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_inactive_time(
    ifx: bindings::wifi_interface_t,
    sec: *mut u16,
) -> bindings::esp_err_t {
    if sec.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &*S_WIFI.0.get();
    *sec = if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.sta_inactive_sec
    } else {
        state.ap_inactive_sec
    };
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_tsf_time(_interface: bindings::wifi_interface_t) -> i64 {
    platform::esp_timer_get_time()
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_band(band: bindings::wifi_band_t) -> bindings::esp_err_t {
    if band != bindings::wifi_band_t_WIFI_BAND_2G {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).band = band;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_band(band: *mut bindings::wifi_band_t) -> bindings::esp_err_t {
    if band.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *band = (*S_WIFI.0.get()).band;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_band_mode(
    band_mode: bindings::wifi_band_mode_t,
) -> bindings::esp_err_t {
    if band_mode != bindings::wifi_band_mode_t_WIFI_BAND_MODE_2G_ONLY {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).band_mode = band_mode;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_band_mode(
    band_mode: *mut bindings::wifi_band_mode_t,
) -> bindings::esp_err_t {
    if band_mode.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *band_mode = (*S_WIFI.0.get()).band_mode;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_set_rssi_threshold(rssi: i32) -> bindings::esp_err_t {
    if !(-100..=10).contains(&rssi) {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_config_11b_rate(
    _ifx: bindings::wifi_interface_t,
    _disable: bool,
) -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_disable_pmf_config(
    ifx: bindings::wifi_interface_t,
) -> bindings::esp_err_t {
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    if ifx == bindings::wifi_interface_t_WIFI_IF_STA {
        state.runtime_cfg.sta_pmf_capable = false;
        state.runtime_cfg.sta_pmf_required = false;
    }
    S_WIFI_MUX.exit();
    push_update_cfg();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_set_promiscuous_rx_cb(
    _cb: bindings::wifi_promiscuous_cb_t,
) -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_promiscuous(en: bool) -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).promiscuous = en;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_promiscuous(en: *mut bool) -> bindings::esp_err_t {
    if en.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *en = (*S_WIFI.0.get()).promiscuous;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_promiscuous_filter(
    filter: *const bindings::wifi_promiscuous_filter_t,
) -> bindings::esp_err_t {
    if filter.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).promis_filter = *filter;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_promiscuous_filter(
    filter: *mut bindings::wifi_promiscuous_filter_t,
) -> bindings::esp_err_t {
    if filter.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *filter = (*S_WIFI.0.get()).promis_filter;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_promiscuous_ctrl_filter(
    filter: *const bindings::wifi_promiscuous_filter_t,
) -> bindings::esp_err_t {
    if filter.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).promis_ctrl_filter = *filter;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_get_promiscuous_ctrl_filter(
    filter: *mut bindings::wifi_promiscuous_filter_t,
) -> bindings::esp_err_t {
    if filter.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    S_WIFI_MUX.enter();
    *filter = (*S_WIFI.0.get()).promis_ctrl_filter;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_set_vendor_ie(
    _enable: bool,
    _ie_type: bindings::wifi_vendor_ie_type_t,
    _idx: bindings::wifi_vendor_ie_id_t,
    _vnd_ie: *const c_void,
) -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_set_vendor_ie_cb(
    _cb: bindings::esp_vendor_ie_cb_t,
    _ctx: *mut c_void,
) -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_80211_tx(
    ifx: bindings::wifi_interface_t,
    buffer: *const c_void,
    len: c_int,
    _en_sys_seq: bool,
) -> bindings::esp_err_t {
    if ifx != bindings::wifi_interface_t_WIFI_IF_STA
        && ifx != bindings::wifi_interface_t_WIFI_IF_AP
    {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    if buffer.is_null() || !(24..=1500).contains(&len) {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let smart = platform::get_smart_frame(len as usize);
    if smart.is_null() {
        return bindings::OPENMAC_ESP_ERR_NO_MEM;
    }
    ptr::copy_nonoverlapping(buffer as *const u8, (*smart).payload, len as usize);
    (*smart).payload_length = len as usize;
    (*smart).rate = bindings::wifi_phy_rate_t_WIFI_PHY_RATE_6M as u32;
    (*smart).flags = bindings::OPENMAC_RS_TX_FLAG_NONE;
    (*smart).crypto_key_slot = bindings::OPENMAC_RS_CRYPTO_KEY_SLOT_NONE;
    platform::tx_smart_frame(smart);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_csi_config(
    config: *const bindings::wifi_csi_config_t,
) -> bindings::esp_err_t {
    if config.is_null() {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    platform::csi_set_config(config)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_csi_rx_cb(
    cb: bindings::wifi_csi_cb_t,
    ctx: *mut c_void,
) -> bindings::esp_err_t {
    platform::csi_register_cb(cb, ctx)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_set_csi(en: bool) -> bindings::esp_err_t {
    platform::csi_set_enable(en)
}

/* Internal netif <-> Wi-Fi glue */

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_free_rx_buffer(buffer: *mut c_void) {
    if !buffer.is_null() {
        platform::recycle_mac_rx_frame(buffer as *mut u8);
    }
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_tx(
    wifi_if: bindings::wifi_interface_t,
    buffer: *mut c_void,
    len: u16,
) -> c_int {
    if buffer.is_null() || len == 0 {
        return bindings::OPENMAC_ESP_ERR_INVALID_ARG;
    }
    let iface = if wifi_if == bindings::wifi_interface_t_WIFI_IF_STA {
        S_WIFI_MUX.enter();
        let mode = (*S_WIFI.0.get()).runtime_cfg.mode;
        S_WIFI_MUX.exit();
        if mode == bindings::rs_operating_mode_t_RS_MODE_MESH {
            bindings::rs_mac_interface_type_t_MESH_1_MAC_INTERFACE_TYPE
        } else {
            bindings::rs_mac_interface_type_t_STA_1_MAC_INTERFACE_TYPE
        }
    } else if wifi_if == bindings::wifi_interface_t_WIFI_IF_AP {
        bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE
    } else {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    };
    platform::transmit_data_frame(iface, buffer as *mut u8, len as usize);
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_tx_by_ref(
    ifx: bindings::wifi_interface_t,
    buffer: *mut c_void,
    len: usize,
    _netstack_buf: *mut c_void,
) -> bindings::esp_err_t {
    esp_wifi_internal_tx(ifx, buffer, len as u16)
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_reg_netstack_buf_cb(
    ref_cb: bindings::wifi_netstack_buf_ref_cb_t,
    free_cb: bindings::wifi_netstack_buf_free_cb_t,
) -> bindings::esp_err_t {
    S_WIFI_MUX.enter();
    let state = &mut *S_WIFI.0.get();
    state.buf_ref_cb = ref_cb;
    state.buf_free_cb = free_cb;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_internal_reg_rxcb(
    ifx: bindings::wifi_interface_t,
    fn_cb: bindings::wifi_rxcb_t,
) -> bindings::esp_err_t {
    if (ifx as usize) >= MAX_IFS {
        return bindings::OPENMAC_ESP_ERR_WIFI_IF;
    }
    S_WIFI_MUX.enter();
    (*S_WIFI.0.get()).rxcbs[ifx as usize] = fn_cb;
    S_WIFI_MUX.exit();
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_internal_set_sta_ip() -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub extern "C" fn esp_wifi_internal_update_mac_time(_time_delta: u32) -> bindings::esp_err_t {
    bindings::OPENMAC_ESP_OK
}

#[no_mangle]
pub unsafe extern "C" fn esp_wifi_connect_internal() -> bindings::esp_err_t {
    esp_wifi_connect()
}

#[no_mangle]
pub unsafe extern "C" fn openmac_wifi_deliver_rx_internal(
    interface: bindings::rs_mac_interface_type_t,
    buffer: *mut c_void,
    len: usize,
) -> bindings::esp_err_t {
    let ifx = if interface == bindings::rs_mac_interface_type_t_AP_1_MAC_INTERFACE_TYPE
        || interface == bindings::rs_mac_interface_type_t_AP_2_MAC_INTERFACE_TYPE
    {
        bindings::wifi_interface_t_WIFI_IF_AP
    } else {
        bindings::wifi_interface_t_WIFI_IF_STA
    };
    S_WIFI_MUX.enter();
    let cb = (*S_WIFI.0.get()).rxcbs[ifx as usize];
    S_WIFI_MUX.exit();

    if let Some(f) = cb {
        return f(buffer, len as u16, buffer);
    }
    platform::recycle_mac_rx_frame(buffer as *mut u8);
    bindings::OPENMAC_ESP_FAIL
}
