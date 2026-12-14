/*
 * SPDX-FileCopyrightText: 2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_private/wifi.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "80211_mac_interface.h"

/* Declarations for OpenMAC extensions in components/esp_wifi/src/wifi_api.c */
bool openmac_wifi_get_runtime_cfg(rs_openmac_cfg_t *out_cfg);
void openmac_wifi_post_event(int32_t event_id, const void *data, size_t len);
esp_err_t openmac_wifi_deliver_rx_internal(rs_mac_interface_type_t interface, void *buffer, size_t len);

/* Matching ABI of rs_wifi_scan_record_t from rust_crate/src/lib.rs & wifi_api.c */
typedef struct {
    uint8_t  bssid[6];
    uint8_t  ssid[33];
    uint8_t  channel;
    uint8_t  second_chan;
    int8_t   rssi;
    uint32_t authmode;
    uint8_t  ht_capable;
    uint8_t  ht40_capable;
} test_rs_scan_record_t;

/* --------------------------------------------------------------------------
 * FreeRTOS, ESP-IDF, & Rust-MAC Stubs
 * -------------------------------------------------------------------------- */
uint8_t iface_1_mac_addr[6] = {0};
uint8_t iface_2_mac_addr[6] = {0};

static struct {
    uint32_t hw_started_calls;
    rs_mac_cmd_t cmds[32];
    size_t cmd_count;
    bool push_cmd_ok;
    bool auto_complete_scan;
    int32_t last_event_id;
    uint32_t event_posts;
    char last_log_tag[32];
    esp_log_level_t last_log_level;
    test_rs_scan_record_t scan_recs[4];
    uint16_t scan_count;
    bool sta_connected;
    test_rs_scan_record_t sta_ap;
    int8_t sta_rssi;
    uint8_t cur_channel;
    rs_chan_bw_t cur_bw;
    uint8_t ap_sta_count;
    uint8_t ap_sta_macs[2][6];
    int8_t ap_sta_rssis[2];
    uint32_t recycled_rx;
    uint32_t tx_data_calls;
} s_mock;

static void reset_mocks(void)
{
    memset(&s_mock, 0, sizeof(s_mock));
    memset(iface_1_mac_addr, 0, sizeof(iface_1_mac_addr));
    memset(iface_2_mac_addr, 0, sizeof(iface_2_mac_addr));
    s_mock.push_cmd_ok = true;
    s_mock.cur_channel = 1u;
    s_mock.cur_bw = RS_BW_20;
    s_mock.sta_rssi = -127;
}

void openmac_ensure_hw_started(void)
{
    s_mock.hw_started_calls++;
}

SemaphoreHandle_t xSemaphoreCreateBinaryStatic(StaticSemaphore_t *buf)
{
    if (buf) {
        buf->count = 0u;
    }
    return (SemaphoreHandle_t)buf;
}

BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t ticks_to_wait)
{
    (void)ticks_to_wait;
    StaticSemaphore_t *s = (StaticSemaphore_t *)sem;
    if (s && s->count > 0u) {
        s->count--;
        return pdTRUE;
    }
    return pdFALSE;
}

BaseType_t xSemaphoreGive(SemaphoreHandle_t sem)
{
    StaticSemaphore_t *s = (StaticSemaphore_t *)sem;
    if (s) {
        s->count = 1u;
    }
    return pdTRUE;
}

void esp_log_level_set(const char *tag, esp_log_level_t level)
{
    if (tag) {
        strncpy(s_mock.last_log_tag, tag, sizeof(s_mock.last_log_tag) - 1u);
        s_mock.last_log_tag[sizeof(s_mock.last_log_tag) - 1u] = '\0';
    }
    s_mock.last_log_level = level;
}

esp_err_t esp_read_mac(uint8_t *mac, esp_mac_type_t type)
{
    static const uint8_t sta_mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
    static const uint8_t ap_mac[6]  = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02 };
    if (!mac) return ESP_ERR_INVALID_ARG;
    memcpy(mac, (type == ESP_MAC_WIFI_SOFTAP) ? ap_mac : sta_mac, 6);
    return ESP_OK;
}

esp_err_t esp_event_post(esp_event_base_t event_base, int32_t event_id,
                         const void *event_data, size_t event_data_size, uint32_t ticks_to_wait)
{
    (void)event_base; (void)event_data; (void)event_data_size; (void)ticks_to_wait;
    s_mock.last_event_id = event_id;
    s_mock.event_posts++;
    return ESP_OK;
}

int64_t esp_timer_get_time(void) { return 424242LL; }

bool c_push_mac_command(const rs_mac_cmd_t *cmd)
{
    if (!s_mock.push_cmd_ok || !cmd) {
        return false;
    }
    if (s_mock.cmd_count < (sizeof(s_mock.cmds) / sizeof(s_mock.cmds[0]))) {
        s_mock.cmds[s_mock.cmd_count++] = *cmd;
    }
    if (cmd->cmd == RS_MAC_CMD_SET_CHANNEL) {
        s_mock.cur_channel = cmd->channel;
        s_mock.cur_bw = cmd->bw;
    }
    if (cmd->cmd == RS_MAC_CMD_SCAN_START && s_mock.auto_complete_scan) {
        openmac_wifi_post_event(WIFI_EVENT_SCAN_DONE, NULL, 0u);
    }
    return true;
}

void c_recycle_mac_rx_frame(uint8_t *buffer)
{
    (void)buffer;
    s_mock.recycled_rx++;
}

void c_transmit_data_frame(rs_mac_interface_type_t interface, uint8_t *frame, size_t len)
{
    (void)interface; (void)frame; (void)len;
    s_mock.tx_data_calls++;
}

static uint8_t s_smart_buf[1600];
static rs_smart_frame_t s_smart_frame = {
    .payload = s_smart_buf,
    .payload_length = 0,
    .payload_size = sizeof(s_smart_buf),
};

rs_smart_frame_t *rs_get_smart_frame(size_t size_hint)
{
    (void)size_hint;
    return &s_smart_frame;
}

void rs_tx_smart_frame(rs_smart_frame_t *frame) { (void)frame; }

uint16_t rs_mac_get_scan_ap_num(void) { return s_mock.scan_count; }

uint16_t rs_mac_get_scan_records(test_rs_scan_record_t *out_records, uint16_t max_count)
{
    uint16_t n = (s_mock.scan_count < max_count) ? s_mock.scan_count : max_count;
    for (uint16_t i = 0; i < n; i++) {
        out_records[i] = s_mock.scan_recs[i];
    }
    return n;
}

bool rs_mac_sta_get_ap_info(test_rs_scan_record_t *out_record)
{
    if (!s_mock.sta_connected || !out_record) {
        return false;
    }
    *out_record = s_mock.sta_ap;
    return true;
}

bool rs_mac_sta_get_rssi(int8_t *out_rssi)
{
    if (!s_mock.sta_connected || !out_rssi) {
        return false;
    }
    *out_rssi = s_mock.sta_rssi;
    return true;
}

bool rs_mac_get_channel(uint8_t *out_primary, rs_chan_bw_t *out_bw)
{
    if (out_primary) *out_primary = s_mock.cur_channel;
    if (out_bw) *out_bw = s_mock.cur_bw;
    return true;
}

uint8_t rs_mac_ap_get_sta_count(void) { return s_mock.ap_sta_count; }

bool rs_mac_ap_get_sta_mac(uint8_t idx, uint8_t out_mac[6], int8_t *out_rssi)
{
    if (idx >= s_mock.ap_sta_count || !out_mac) {
        return false;
    }
    memcpy(out_mac, s_mock.ap_sta_macs[idx], 6);
    if (out_rssi) *out_rssi = s_mock.ap_sta_rssis[idx];
    return true;
}

/* --------------------------------------------------------------------------
 * Tests
 * -------------------------------------------------------------------------- */
static void test_init_deinit_mode_and_config(void)
{
    reset_mocks();

    /* Calls before init fail with ESP_ERR_WIFI_NOT_INIT */
    wifi_mode_t mode = WIFI_MODE_NULL;
    assert(esp_wifi_get_mode(&mode) == ESP_ERR_WIFI_NOT_INIT);
    assert(esp_wifi_start() == ESP_ERR_WIFI_NOT_INIT);
    assert(esp_wifi_deinit() == ESP_ERR_WIFI_NOT_INIT);

    /* Invalid init config rejected */
    wifi_init_config_t bad_cfg = WIFI_INIT_CONFIG_DEFAULT();
    bad_cfg.magic = 0;
    assert(esp_wifi_init(NULL) == ESP_ERR_INVALID_ARG);
    assert(esp_wifi_init(&bad_cfg) == ESP_ERR_INVALID_ARG);

    /* Valid WIFI_INIT_CONFIG_DEFAULT() init */
    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    assert(init_cfg.magic == WIFI_INIT_CONFIG_MAGIC);
    assert(init_cfg.osi_funcs == &g_wifi_osi_funcs);
    assert(esp_wifi_init(&init_cfg) == ESP_OK);
    assert(s_mock.hw_started_calls == 1u);
    assert(s_mock.last_event_id == WIFI_EVENT_WIFI_READY);

    /* MAC address get/set + multicast rejection */
    uint8_t mac[6] = {0};
    assert(esp_wifi_get_mac(WIFI_IF_STA, mac) == ESP_OK);
    assert(mac[0] == 0x02u && mac[5] == 0x01u);
    assert(esp_wifi_get_mac(WIFI_IF_AP, mac) == ESP_OK);
    assert(mac[0] == 0x02u && mac[5] == 0x02u);

    const uint8_t mcast_mac[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x01 };
    assert(esp_wifi_set_mac(WIFI_IF_STA, mcast_mac) == ESP_ERR_WIFI_MAC);
    const uint8_t custom_mac[6] = { 0x02, 0x12, 0x34, 0x56, 0x78, 0x9a };
    assert(esp_wifi_set_mac(WIFI_IF_STA, custom_mac) == ESP_OK);
    assert(esp_wifi_get_mac(WIFI_IF_STA, mac) == ESP_OK);
    assert(memcmp(mac, custom_mac, 6) == 0);

    /* Mode switching and runtime cfg check */
    assert(esp_wifi_set_mode(WIFI_MODE_APSTA) == ESP_OK);
    assert(esp_wifi_get_mode(&mode) == ESP_OK);
    assert(mode == WIFI_MODE_APSTA);
    rs_openmac_cfg_t rcfg;
    assert(openmac_wifi_get_runtime_cfg(&rcfg));
    assert(rcfg.mode == RS_MODE_APSTA);

    /* STA & AP configuration round-trip + short password validation */
    wifi_config_t sta_cfg;
    memset(&sta_cfg, 0, sizeof(sta_cfg));
    strcpy((char *)sta_cfg.sta.ssid, "lab-ap");
    strcpy((char *)sta_cfg.sta.password, "123");
    sta_cfg.sta.threshold.authmode = WIFI_AUTH_WPA3_PSK;
    assert(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg) == ESP_ERR_WIFI_PASSWORD);

    strcpy((char *)sta_cfg.sta.password, "supersecret99");
    sta_cfg.sta.channel = 6u;
    sta_cfg.sta.pmf_cfg.required = true;
    assert(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg) == ESP_OK);

    wifi_config_t sta_got;
    assert(esp_wifi_get_config(WIFI_IF_STA, &sta_got) == ESP_OK);
    assert(strcmp((char *)sta_got.sta.ssid, "lab-ap") == 0);
    assert(strcmp((char *)sta_got.sta.password, "supersecret99") == 0);
    assert(sta_got.sta.channel == 6u);
    assert(sta_got.sta.threshold.authmode == WIFI_AUTH_WPA3_PSK);
    assert(sta_got.sta.pmf_cfg.required == true);

    assert(openmac_wifi_get_runtime_cfg(&rcfg));
    assert(rcfg.sta_auth_mode == RS_AUTH_WPA3_SAE);
    assert(rcfg.sta_pmf_required == true);

    wifi_config_t ap_cfg;
    memset(&ap_cfg, 0, sizeof(ap_cfg));
    strcpy((char *)ap_cfg.ap.ssid, "openmac-ap");
    strcpy((char *)ap_cfg.ap.password, "ap-password");
    ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
    ap_cfg.ap.channel = 11u;
    ap_cfg.ap.max_connection = 4u;
    assert(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg) == ESP_OK);

    wifi_config_t ap_got;
    assert(esp_wifi_get_config(WIFI_IF_AP, &ap_got) == ESP_OK);
    assert(strcmp((char *)ap_got.ap.ssid, "openmac-ap") == 0);
    assert(ap_got.ap.max_connection == 4u);
    assert(ap_got.ap.channel == 11u);

    /* wifi_init.c log level helper */
    assert(esp_wifi_internal_set_log_level(WIFI_LOG_DEBUG) == ESP_OK);
    assert(s_mock.last_log_level == ESP_LOG_DEBUG);
    assert(esp_wifi_internal_set_log_level((wifi_log_level_t)99) == ESP_ERR_INVALID_ARG);

    assert(esp_wifi_deinit() == ESP_OK);
}

static void test_start_stop_connect_scan_channel_and_events(void)
{
    reset_mocks();
    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    assert(esp_wifi_init(&init_cfg) == ESP_OK);

    /* Connect/scan fail before start */
    assert(esp_wifi_connect() == ESP_ERR_WIFI_NOT_STARTED);
    assert(esp_wifi_scan_start(NULL, false) == ESP_ERR_WIFI_NOT_STARTED);

    assert(esp_wifi_set_mode(WIFI_MODE_STA) == ESP_OK);
    assert(esp_wifi_start() == ESP_OK);

    /* Connect & disconnect push commands */
    s_mock.cmd_count = 0u;
    assert(esp_wifi_connect() == ESP_OK);
    assert(s_mock.cmd_count == 1u && s_mock.cmds[0].cmd == RS_MAC_CMD_STA_CONNECT);
    assert(esp_wifi_disconnect() == ESP_OK);
    assert(s_mock.cmd_count == 2u && s_mock.cmds[1].cmd == RS_MAC_CMD_STA_DISCONNECT);

    /* Scan: non-blocking timeout vs blocking completion, RSSI sorting, and record consumption */
    wifi_scan_config_t scan_cfg = { .channel = 0, .scan_type = WIFI_SCAN_TYPE_ACTIVE };
    s_mock.auto_complete_scan = false;
    assert(esp_wifi_scan_start(&scan_cfg, true) == ESP_ERR_WIFI_TIMEOUT);

    s_mock.scan_count = 2u;
    memset(&s_mock.scan_recs, 0, sizeof(s_mock.scan_recs));
    memcpy(s_mock.scan_recs[0].bssid, "\x02\x00\x00\x00\x00\x01", 6);
    strcpy((char *)s_mock.scan_recs[0].ssid, "weak-ap");
    s_mock.scan_recs[0].channel = 1u;
    s_mock.scan_recs[0].rssi = -78;
    s_mock.scan_recs[0].authmode = WIFI_AUTH_WPA2_PSK;

    memcpy(s_mock.scan_recs[1].bssid, "\x02\x00\x00\x00\x00\x02", 6);
    strcpy((char *)s_mock.scan_recs[1].ssid, "strong-ap");
    s_mock.scan_recs[1].channel = 6u;
    s_mock.scan_recs[1].rssi = -42;
    s_mock.scan_recs[1].authmode = WIFI_AUTH_WPA3_PSK;
    s_mock.scan_recs[1].ht_capable = 1u;
    s_mock.scan_recs[1].ht40_capable = 1u;

    s_mock.auto_complete_scan = true;
    assert(esp_wifi_scan_start(&scan_cfg, true) == ESP_OK);

    uint16_t ap_num = 0u;
    assert(esp_wifi_scan_get_ap_num(&ap_num) == ESP_OK);
    assert(ap_num == 2u);

    wifi_ap_record_t recs[2];
    uint16_t req_num = 2u;
    assert(esp_wifi_scan_get_ap_records(&req_num, recs) == ESP_OK);
    assert(req_num == 2u);
    /* Sorted strongest RSSI first */
    assert(strcmp((char *)recs[0].ssid, "strong-ap") == 0);
    assert(recs[0].rssi == -42 && recs[0].bandwidth == WIFI_BW_HT40);
    assert(strcmp((char *)recs[1].ssid, "weak-ap") == 0);

    /* Second query reports 0 until next scan */
    assert(esp_wifi_scan_get_ap_num(&ap_num) == ESP_OK);
    assert(ap_num == 0u);

    /* STA AP info + RSSI before and after association */
    wifi_ap_record_t cur_ap;
    int cur_rssi = 0;
    assert(esp_wifi_sta_get_ap_info(&cur_ap) == ESP_ERR_WIFI_NOT_CONNECT);
    assert(esp_wifi_sta_get_rssi(&cur_rssi) == ESP_FAIL);

    s_mock.sta_connected = true;
    s_mock.sta_ap = s_mock.scan_recs[1];
    s_mock.sta_rssi = -41;
    assert(esp_wifi_sta_get_ap_info(&cur_ap) == ESP_OK);
    assert(strcmp((char *)cur_ap.ssid, "strong-ap") == 0);
    assert(esp_wifi_sta_get_rssi(&cur_rssi) == ESP_OK);
    assert(cur_rssi == -41);

    /* Channel set/get validation */
    assert(esp_wifi_set_channel(0u, WIFI_SECOND_CHAN_NONE) == ESP_ERR_INVALID_ARG);
    assert(esp_wifi_set_channel(10u, WIFI_SECOND_CHAN_ABOVE) == ESP_ERR_INVALID_ARG);
    assert(esp_wifi_set_channel(4u, WIFI_SECOND_CHAN_BELOW) == ESP_ERR_INVALID_ARG);
    assert(esp_wifi_set_channel(6u, WIFI_SECOND_CHAN_ABOVE) == ESP_OK);

    uint8_t ch = 0u;
    wifi_second_chan_t sec = WIFI_SECOND_CHAN_NONE;
    assert(esp_wifi_get_channel(&ch, &sec) == ESP_OK);
    assert(ch == 6u && sec == WIFI_SECOND_CHAN_ABOVE);

    assert(esp_wifi_set_channel(11u, WIFI_SECOND_CHAN_BELOW) == ESP_OK);
    assert(esp_wifi_get_channel(&ch, &sec) == ESP_OK);
    assert(ch == 11u && sec == WIFI_SECOND_CHAN_BELOW);

    /* Event tracking: STA connected/disconnected, AP client AID, probe req mask, mesh helper */
    wifi_event_sta_connected_t ev_conn = { .aid = 7u };
    openmac_wifi_post_event(WIFI_EVENT_STA_CONNECTED, &ev_conn, sizeof(ev_conn));
    uint16_t sta_aid = 0u;
    assert(esp_wifi_sta_get_aid(&sta_aid) == ESP_OK);
    assert(sta_aid == 7u);
    openmac_wifi_post_event(WIFI_EVENT_STA_DISCONNECTED, NULL, 0u);
    assert(esp_wifi_sta_get_aid(&sta_aid) == ESP_OK);
    assert(sta_aid == 0u);

    uint32_t posts_before = s_mock.event_posts;
    openmac_wifi_post_event(WIFI_EVENT_AP_PROBEREQRECVED, NULL, 0u);
    assert(s_mock.event_posts == posts_before); /* masked by default */

    assert(esp_wifi_set_mode(WIFI_MODE_APSTA) == ESP_OK);
    wifi_event_ap_staconnected_t ap_ev = { .mac = {0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}, .aid = 3u };
    openmac_wifi_post_event(WIFI_EVENT_AP_STACONNECTED, &ap_ev, sizeof(ap_ev));
    uint16_t found_aid = 0u;
    assert(esp_wifi_ap_get_sta_aid(ap_ev.mac, &found_aid) == ESP_OK);
    assert(found_aid == 3u);
    assert(esp_wifi_deauth_sta(3u) == ESP_OK);

    assert(openmac_wifi_set_mesh_mode("test-mesh", "mesh-secret-123", true) == ESP_OK);
    rs_openmac_cfg_t rcfg;
    assert(openmac_wifi_get_runtime_cfg(&rcfg));
    assert(rcfg.mode == RS_MODE_MESH);
    assert(rcfg.mesh_is_root == true);
    assert(rcfg.mesh_sae_enable == true);

    assert(esp_wifi_stop() == ESP_OK);
    assert(esp_wifi_deinit() == ESP_OK);
}

int main(void)
{
    test_init_deinit_mode_and_config();
    test_start_stop_connect_scan_channel_and_events();
    printf("test_esp_wifi_shim: ALL PASSED\n");
    return 0;
}
