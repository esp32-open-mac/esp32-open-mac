use core::ffi::c_void;
use core::ptr;
use openmac_wifi::bindings::*;
use openmac_wifi::platform::{reset_mocks, rs_wifi_scan_record_t, with_mock};
use openmac_wifi::*;
use std::sync::Mutex;

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn copy_str(dst: &mut [u8], s: &str) {
    dst.fill(0);
    let bytes = s.as_bytes();
    dst[..bytes.len()].copy_from_slice(bytes);
}

fn cstr_bytes(buf: &[u8]) -> &[u8] {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    &buf[..end]
}

#[test]
fn test_init_deinit_mode_and_config() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        /* Calls before init fail with ESP_ERR_WIFI_NOT_INIT */
        let mut mode = wifi_mode_t_WIFI_MODE_NULL;
        assert_eq!(esp_wifi_get_mode(&mut mode), OPENMAC_ESP_ERR_WIFI_NOT_INIT);
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_ERR_WIFI_NOT_INIT);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_ERR_WIFI_NOT_INIT);

        /* Invalid init config rejected */
        let mut bad_cfg = wifi_init_config_default();
        bad_cfg.magic = 0;
        assert_eq!(esp_wifi_init(ptr::null()), OPENMAC_ESP_ERR_INVALID_ARG);
        assert_eq!(esp_wifi_init(&bad_cfg), OPENMAC_ESP_ERR_INVALID_ARG);

        /* Valid WIFI_INIT_CONFIG_DEFAULT() init */
        let init_cfg = wifi_init_config_default();
        assert_eq!(init_cfg.magic, OPENMAC_WIFI_INIT_CONFIG_MAGIC);
        assert_eq!(init_cfg.osi_funcs, core::ptr::addr_of_mut!(g_wifi_osi_funcs));
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.hw_started_calls, 1);
            assert_eq!(m.last_event_id, wifi_event_t_WIFI_EVENT_WIFI_READY as i32);
        });

        /* MAC address get/set + multicast rejection */
        let mut mac = [0u8; 6];
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_STA, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert!(mac[0] == 0x02 && mac[5] == 0x01);
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_AP, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert!(mac[0] == 0x02 && mac[5] == 0x02);

        let mcast_mac: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        assert_eq!(
            esp_wifi_set_mac(wifi_interface_t_WIFI_IF_STA, mcast_mac.as_ptr()),
            OPENMAC_ESP_ERR_WIFI_MAC
        );
        let custom_mac: [u8; 6] = [0x02, 0x12, 0x34, 0x56, 0x78, 0x9a];
        assert_eq!(
            esp_wifi_set_mac(wifi_interface_t_WIFI_IF_STA, custom_mac.as_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(
            esp_wifi_get_mac(wifi_interface_t_WIFI_IF_STA, mac.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(mac, custom_mac);

        /* Mode switching and runtime cfg check */
        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_APSTA), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_get_mode(&mut mode), OPENMAC_ESP_OK);
        assert_eq!(mode, wifi_mode_t_WIFI_MODE_APSTA);
        let mut rcfg: rs_openmac_cfg_t = core::mem::zeroed();
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_APSTA);

        /* STA & AP configuration round-trip + short password validation */
        let mut sta_cfg: wifi_config_t = core::mem::zeroed();
        copy_str(&mut sta_cfg.sta.ssid, "lab-ap");
        copy_str(&mut sta_cfg.sta.password, "123");
        sta_cfg.sta.threshold.authmode = wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_STA, &mut sta_cfg),
            OPENMAC_ESP_ERR_WIFI_PASSWORD
        );

        copy_str(&mut sta_cfg.sta.password, "supersecret99");
        sta_cfg.sta.channel = 6;
        sta_cfg.sta.pmf_cfg.required = true;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_STA, &mut sta_cfg),
            OPENMAC_ESP_OK
        );

        let mut sta_got: wifi_config_t = core::mem::zeroed();
        assert_eq!(
            esp_wifi_get_config(wifi_interface_t_WIFI_IF_STA, &mut sta_got),
            OPENMAC_ESP_OK
        );
        assert_eq!(cstr_bytes(&sta_got.sta.ssid), b"lab-ap");
        assert_eq!(cstr_bytes(&sta_got.sta.password), b"supersecret99");
        assert_eq!(sta_got.sta.channel, 6);
        assert_eq!(
            sta_got.sta.threshold.authmode,
            wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK
        );
        assert!(sta_got.sta.pmf_cfg.required);

        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.sta_auth_mode, rs_auth_mode_t_RS_AUTH_WPA3_SAE);
        assert!(rcfg.sta_pmf_required);

        let mut ap_cfg: wifi_config_t = core::mem::zeroed();
        copy_str(&mut ap_cfg.ap.ssid, "openmac-ap");
        copy_str(&mut ap_cfg.ap.password, "ap-password");
        ap_cfg.ap.authmode = wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK;
        ap_cfg.ap.channel = 11;
        ap_cfg.ap.max_connection = 4;
        assert_eq!(
            esp_wifi_set_config(wifi_interface_t_WIFI_IF_AP, &mut ap_cfg),
            OPENMAC_ESP_OK
        );

        let mut ap_got: wifi_config_t = core::mem::zeroed();
        assert_eq!(
            esp_wifi_get_config(wifi_interface_t_WIFI_IF_AP, &mut ap_got),
            OPENMAC_ESP_OK
        );
        assert_eq!(cstr_bytes(&ap_got.ap.ssid), b"openmac-ap");
        assert_eq!(ap_got.ap.max_connection, 4);
        assert_eq!(ap_got.ap.channel, 11);

        /* wifi_init log level helper */
        assert_eq!(
            esp_wifi_internal_set_log_level(wifi_log_level_t_WIFI_LOG_DEBUG),
            OPENMAC_ESP_OK
        );
        with_mock(|m| {
            assert_eq!(m.last_log_level, esp_log_level_t_ESP_LOG_DEBUG);
        });
        assert_eq!(
            esp_wifi_internal_set_log_level(99 as wifi_log_level_t),
            OPENMAC_ESP_ERR_INVALID_ARG
        );

        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}

#[test]
fn test_start_stop_connect_scan_channel_and_events() {
    let _guard = TEST_LOCK.lock().unwrap();
    reset_state_for_test();
    reset_mocks();

    unsafe {
        let init_cfg = wifi_init_config_default();
        assert_eq!(esp_wifi_init(&init_cfg), OPENMAC_ESP_OK);

        /* Connect/scan fail before start */
        assert_eq!(esp_wifi_connect(), OPENMAC_ESP_ERR_WIFI_NOT_STARTED);
        assert_eq!(
            esp_wifi_scan_start(ptr::null(), false),
            OPENMAC_ESP_ERR_WIFI_NOT_STARTED
        );

        assert_eq!(esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_STA), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_start(), OPENMAC_ESP_OK);

        /* Connect & disconnect push commands */
        with_mock(|m| m.cmd_count = 0);
        assert_eq!(esp_wifi_connect(), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.cmd_count, 1);
            assert_eq!(m.cmds[0].cmd, rs_mac_cmd_type_t_RS_MAC_CMD_STA_CONNECT);
        });
        assert_eq!(esp_wifi_disconnect(), OPENMAC_ESP_OK);
        with_mock(|m| {
            assert_eq!(m.cmd_count, 2);
            assert_eq!(m.cmds[1].cmd, rs_mac_cmd_type_t_RS_MAC_CMD_STA_DISCONNECT);
        });

        /* Scan: non-blocking timeout vs blocking completion, RSSI sorting, and record consumption */
        let mut scan_cfg: wifi_scan_config_t = core::mem::zeroed();
        scan_cfg.channel = 0;
        scan_cfg.scan_type = wifi_scan_type_t_WIFI_SCAN_TYPE_ACTIVE;
        with_mock(|m| m.auto_complete_scan = false);
        assert_eq!(
            esp_wifi_scan_start(&scan_cfg, true),
            OPENMAC_ESP_ERR_WIFI_TIMEOUT
        );

        with_mock(|m| {
            m.scan_count = 2;
            m.scan_recs = [rs_wifi_scan_record_t::zeroed(); 4];
            m.scan_recs[0].bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            copy_str(&mut m.scan_recs[0].ssid, "weak-ap");
            m.scan_recs[0].channel = 1;
            m.scan_recs[0].rssi = -78;
            m.scan_recs[0].authmode = wifi_auth_mode_t_WIFI_AUTH_WPA2_PSK as u32;

            m.scan_recs[1].bssid = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
            copy_str(&mut m.scan_recs[1].ssid, "strong-ap");
            m.scan_recs[1].channel = 6;
            m.scan_recs[1].rssi = -42;
            m.scan_recs[1].authmode = wifi_auth_mode_t_WIFI_AUTH_WPA3_PSK as u32;
            m.scan_recs[1].ht_capable = 1;
            m.scan_recs[1].ht40_capable = 1;

            m.auto_complete_scan = true;
        });
        assert_eq!(esp_wifi_scan_start(&scan_cfg, true), OPENMAC_ESP_OK);

        let mut ap_num: u16 = 0;
        assert_eq!(esp_wifi_scan_get_ap_num(&mut ap_num), OPENMAC_ESP_OK);
        assert_eq!(ap_num, 2);

        let mut recs: [wifi_ap_record_t; 2] = core::mem::zeroed();
        let mut req_num: u16 = 2;
        assert_eq!(
            esp_wifi_scan_get_ap_records(&mut req_num, recs.as_mut_ptr()),
            OPENMAC_ESP_OK
        );
        assert_eq!(req_num, 2);
        /* Sorted strongest RSSI first */
        assert_eq!(cstr_bytes(&recs[0].ssid), b"strong-ap");
        assert_eq!(recs[0].rssi, -42);
        assert_eq!(recs[0].bandwidth, wifi_bandwidth_t_WIFI_BW_HT40);
        assert_eq!(cstr_bytes(&recs[1].ssid), b"weak-ap");

        /* Second query reports 0 until next scan */
        assert_eq!(esp_wifi_scan_get_ap_num(&mut ap_num), OPENMAC_ESP_OK);
        assert_eq!(ap_num, 0);

        /* STA AP info + RSSI before and after association */
        let mut cur_ap: wifi_ap_record_t = core::mem::zeroed();
        let mut cur_rssi: core::ffi::c_int = 0;
        assert_eq!(
            esp_wifi_sta_get_ap_info(&mut cur_ap),
            OPENMAC_ESP_ERR_WIFI_NOT_CONNECT
        );
        assert_eq!(esp_wifi_sta_get_rssi(&mut cur_rssi), OPENMAC_ESP_FAIL);

        with_mock(|m| {
            m.sta_connected = true;
            m.sta_ap = m.scan_recs[1];
            m.sta_rssi = -41;
        });
        assert_eq!(esp_wifi_sta_get_ap_info(&mut cur_ap), OPENMAC_ESP_OK);
        assert_eq!(cstr_bytes(&cur_ap.ssid), b"strong-ap");
        assert_eq!(esp_wifi_sta_get_rssi(&mut cur_rssi), OPENMAC_ESP_OK);
        assert_eq!(cur_rssi, -41);

        /* Channel set/get validation */
        assert_eq!(
            esp_wifi_set_channel(0, wifi_second_chan_t_WIFI_SECOND_CHAN_NONE),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(10, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(4, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW),
            OPENMAC_ESP_ERR_INVALID_ARG
        );
        assert_eq!(
            esp_wifi_set_channel(6, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE),
            OPENMAC_ESP_OK
        );

        let mut ch: u8 = 0;
        let mut sec = wifi_second_chan_t_WIFI_SECOND_CHAN_NONE;
        assert_eq!(esp_wifi_get_channel(&mut ch, &mut sec), OPENMAC_ESP_OK);
        assert_eq!(ch, 6);
        assert_eq!(sec, wifi_second_chan_t_WIFI_SECOND_CHAN_ABOVE);

        assert_eq!(
            esp_wifi_set_channel(11, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW),
            OPENMAC_ESP_OK
        );
        assert_eq!(esp_wifi_get_channel(&mut ch, &mut sec), OPENMAC_ESP_OK);
        assert_eq!(ch, 11);
        assert_eq!(sec, wifi_second_chan_t_WIFI_SECOND_CHAN_BELOW);

        /* Event tracking: STA connected/disconnected, AP client AID, probe req mask, mesh helper */
        let mut ev_conn: wifi_event_sta_connected_t = core::mem::zeroed();
        ev_conn.aid = 7;
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_STA_CONNECTED as i32,
            &ev_conn as *const _ as *const c_void,
            core::mem::size_of::<wifi_event_sta_connected_t>(),
        );
        let mut sta_aid: u16 = 0;
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 7);
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_STA_DISCONNECTED as i32,
            ptr::null(),
            0,
        );
        assert_eq!(esp_wifi_sta_get_aid(&mut sta_aid), OPENMAC_ESP_OK);
        assert_eq!(sta_aid, 0);

        let posts_before = with_mock(|m| m.event_posts);
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_AP_PROBEREQRECVED as i32,
            ptr::null(),
            0,
        );
        assert_eq!(with_mock(|m| m.event_posts), posts_before); /* masked by default */

        assert_eq!(
            esp_wifi_set_mode(wifi_mode_t_WIFI_MODE_APSTA),
            OPENMAC_ESP_OK
        );
        let mut ap_ev: wifi_event_ap_staconnected_t = core::mem::zeroed();
        ap_ev.mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
        ap_ev.aid = 3;
        openmac_wifi_post_event(
            wifi_event_t_WIFI_EVENT_AP_STACONNECTED as i32,
            &ap_ev as *const _ as *const c_void,
            core::mem::size_of::<wifi_event_ap_staconnected_t>(),
        );
        let mut found_aid: u16 = 0;
        assert_eq!(
            esp_wifi_ap_get_sta_aid(ap_ev.mac.as_ptr(), &mut found_aid),
            OPENMAC_ESP_OK
        );
        assert_eq!(found_aid, 3);
        assert_eq!(esp_wifi_deauth_sta(3), OPENMAC_ESP_OK);

        assert_eq!(
            openmac_wifi_set_mesh_mode(c"test-mesh".as_ptr(), c"mesh-secret-123".as_ptr(), true),
            OPENMAC_ESP_OK
        );
        let mut rcfg: rs_openmac_cfg_t = core::mem::zeroed();
        assert!(openmac_wifi_get_runtime_cfg(&mut rcfg));
        assert_eq!(rcfg.mode, rs_operating_mode_t_RS_MODE_MESH);
        assert!(rcfg.mesh_is_root);
        assert!(rcfg.mesh_sae_enable);

        assert_eq!(esp_wifi_stop(), OPENMAC_ESP_OK);
        assert_eq!(esp_wifi_deinit(), OPENMAC_ESP_OK);
    }
}
