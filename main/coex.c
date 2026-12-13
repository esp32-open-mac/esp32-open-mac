#include "coex.h"

#include <string.h>

#include "sdkconfig.h"
#include "soc/soc_caps.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"

#if CONFIG_SW_COEXIST_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE
#include "esp_coexist.h"
#include "private/esp_coexist_internal.h"
#endif

#include "hardware.h"

static const char *TAG = "coex";

#ifdef CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU
#define OPENMAC_COEX_BEACON_INTERVAL_TU ((uint32_t)CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU)
#else
#define OPENMAC_COEX_BEACON_INTERVAL_TU 100U
#endif

#if CONFIG_IDF_TARGET_ESP32S3

#define COEX_S3_PTI_CTRL_REG        0x60035084U
#define COEX_S3_RX_BCN_CLR_REG      0x60035088U
#define COEX_S3_RX_BCN_SUB_REG      0x60035090U
#define COEX_S3_DEFAULT_PTI_REG     0x60035094U
#define COEX_S3_RX_PTI_REG          0x600332acU

#define COEX_S3_TX_CONFIG_BASE_ADDR 0x60033d04U
#define COEX_S3_TX_PLCP2_BASE_ADDR  0x600342fcU
#define COEX_S3_TX_SLOT_CNT         4U

void openmac_hal_coex_pti_init(void)
{
    /* Enable Wi-Fi hardware PTI arbitration (bit 1) without modifying bit 0
     * (owned by BTBB coex_pti_v2 / external coex) or 0x60033c6c bit 26. */
    _MMIO_DWORD(COEX_S3_PTI_CTRL_REG) |= 0x2U;
}

void openmac_hal_set_rx_active_pti(uint8_t pti)
{
    uint32_t reg = _MMIO_DWORD(COEX_S3_RX_PTI_REG);
    _MMIO_DWORD(COEX_S3_RX_PTI_REG) = (reg & 0xfffffff0U) | ((uint32_t)(pti & 0x0fU));
}

void openmac_hal_set_rx_ack_pti(uint8_t pti)
{
    uint32_t reg = _MMIO_DWORD(COEX_S3_RX_PTI_REG);
    _MMIO_DWORD(COEX_S3_RX_PTI_REG) = (reg & 0xffffff0fU) | (((uint32_t)(pti & 0x0fU)) << 4);
}

void openmac_hal_set_wifi_default_pti(uint8_t pti)
{
    uint32_t reg = _MMIO_DWORD(COEX_S3_DEFAULT_PTI_REG);
    _MMIO_DWORD(COEX_S3_DEFAULT_PTI_REG) = openmac_coex_pack_default_pti(reg, pti);
}

void openmac_hal_set_rx_beacon_pti(uint8_t pti, uint8_t sub)
{
    uint32_t reg = _MMIO_DWORD(COEX_S3_DEFAULT_PTI_REG);
    _MMIO_DWORD(COEX_S3_DEFAULT_PTI_REG) = openmac_coex_pack_rx_beacon_pti(reg, pti);

    uint32_t sub_reg = _MMIO_DWORD(COEX_S3_RX_BCN_SUB_REG);
    _MMIO_DWORD(COEX_S3_RX_BCN_SUB_REG) = (sub_reg & 0xfffffff0U) | ((uint32_t)(sub & 0x0fU));
}

void openmac_hal_clear_rx_beacon_pti(void)
{
    _MMIO_DWORD(COEX_S3_RX_BCN_CLR_REG) |= 0x1U;
}

void openmac_hal_set_tx_pti(uint32_t slot,
                            uint8_t pti_a,
                            uint8_t pti_b,
                            uint8_t pti_c,
                            uint8_t pti_d,
                            uint8_t pti_e,
                            uint16_t dur_us)
{
    if (slot >= COEX_S3_TX_SLOT_CNT) {
        return;
    }

    volatile uint32_t *tx_cfg = _MMIO_ADDR(COEX_S3_TX_CONFIG_BASE_ADDR - 8U * slot);
    volatile uint32_t *plcp2 = _MMIO_ADDR(COEX_S3_TX_PLCP2_BASE_ADDR - 76U * slot);

    *tx_cfg = openmac_coex_pack_tx_config_pti(*tx_cfg, pti_a);
    *plcp2 = openmac_coex_pack_tx_plcp2_pti(*plcp2, pti_b, pti_c, pti_d, pti_e, dur_us);
}

#endif /* CONFIG_IDF_TARGET_ESP32S3 */

static uint8_t query_pti(uint32_t event, uint8_t fallback)
{
    uint8_t pti = fallback;
#if (CONFIG_SW_COEXIST_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE) && SOC_COEX_HW_PTI
    uint8_t queried = 0U;
    if (coex_pti_get(event, &queried) == 0) {
        pti = queried & 0x0fU;
    }
#else
    (void)event;
#endif
    return pti;
}

#if CONFIG_SW_COEXIST_ENABLE

typedef struct {
    uint8_t duration;
    uint8_t wifi_flags;
    uint8_t bt_flags;
    uint8_t ble_flags;
} openmac_coex_schm_phase_t;

static volatile bool s_coex_started = false;
static bool s_mesh_connected = false;
static int64_t s_last_tbtt_us = 0;

static portMUX_TYPE s_coex_tx_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t s_tx_boost_refcnt = 0U;
static uint8_t s_tx_boost_event = 0U;

static openmac_coex_stats_t s_stats = {0};

static int coex_start_cb(void)
{
    request_coex_start();
    return 0;
}

static int coex_schm_cb(int event)
{
    (void)event;
    request_coex_schm();
    return 0;
}

static void apply_wifi_scheme_status(bool connected)
{
    coex_schm_status_bit_clear(COEX_SCHM_ST_TYPE_WIFI, 0xffffU);
    if (connected) {
        uint32_t interval_us = (OPENMAC_COEX_BEACON_INTERVAL_TU * 1024U) / 100U;
        if (interval_us < 100U) {
            interval_us = 100U;
        }
        coex_schm_interval_set(interval_us);
        coex_schm_status_bit_set(COEX_SCHM_ST_TYPE_WIFI, OPENMAC_COEX_WIFI_STAT_CONN);
    } else {
        coex_schm_interval_set(1000U);
        coex_schm_status_bit_set(COEX_SCHM_ST_TYPE_WIFI, OPENMAC_COEX_WIFI_STAT_CONNLESS);
    }
}

#endif /* CONFIG_SW_COEXIST_ENABLE */

void openmac_coex_hal_init(void)
{
#if CONFIG_IDF_TARGET_ESP32S3 && \
    (CONFIG_OPENMAC_COEX_PTI_ENABLE || CONFIG_SW_COEXIST_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE)
    openmac_hal_coex_pti_init();

    uint8_t rx_ack_pti = query_pti(OPENMAC_COEX_EVT_WIFI_RX_ACK,
                                   OPENMAC_COEX_PTI_FALLBACK_RX_ACK);
    uint8_t default_pti = query_pti(OPENMAC_COEX_EVT_WIFI_DEFAULT,
                                    OPENMAC_COEX_PTI_FALLBACK_DEFAULT);

    openmac_hal_set_rx_active_pti(0U);
    openmac_hal_set_rx_ack_pti(rx_ack_pti);
    openmac_hal_set_wifi_default_pti(default_pti);
#endif
}

void openmac_coex_init(uint8_t initial_channel)
{
    uint8_t rx_ack_pti = query_pti(OPENMAC_COEX_EVT_WIFI_RX_ACK,
                                   OPENMAC_COEX_PTI_FALLBACK_RX_ACK);
    uint8_t default_pti = query_pti(OPENMAC_COEX_EVT_WIFI_DEFAULT,
                                    OPENMAC_COEX_PTI_FALLBACK_DEFAULT);

#if CONFIG_SW_COEXIST_ENABLE
    ESP_ERROR_CHECK(coex_init());

#if CONFIG_OPENMAC_COEX_PREFER_WIFI
    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);
#elif CONFIG_OPENMAC_COEX_PREFER_BT
    esp_coex_preference_set(ESP_COEX_PREFER_BT);
#else
    esp_coex_preference_set(ESP_COEX_PREFER_BALANCE);
#endif

    coex_register_start_cb(coex_start_cb);
    coex_schm_register_callback(COEX_SCHM_CALLBACK_TYPE_WIFI, coex_schm_cb);
    ESP_ERROR_CHECK(coex_enable());

    coex_wifi_channel_set(initial_channel, 0U);
    s_mesh_connected = false;
    s_last_tbtt_us = esp_timer_get_time();
    apply_wifi_scheme_status(false);

    ESP_LOGI(TAG, "SW coex initialised (version=%s, ch=%u, rx_ack_pti=%u, def_pti=%u)",
             esp_coex_version_get(), (unsigned)initial_channel,
             (unsigned)rx_ack_pti, (unsigned)default_pti);
#else
    (void)initial_channel;
#if CONFIG_IDF_TARGET_ESP32S3 && (CONFIG_OPENMAC_COEX_PTI_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE)
    ESP_LOGI(TAG, "HW PTI initialised (SW coex disabled, rx_ack_pti=%u, def_pti=%u)",
             (unsigned)rx_ack_pti, (unsigned)default_pti);
#else
    (void)rx_ack_pti;
    (void)default_pti;
    ESP_LOGI(TAG, "coex PTI disabled for this target/configuration");
#endif
#endif
}

void openmac_coex_on_channel_change(uint8_t channel)
{
#if CONFIG_SW_COEXIST_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE
    coex_wifi_channel_set(channel, 0U);
#else
    (void)channel;
#endif
}

void openmac_coex_tx_prepare(uint32_t slot,
                             const uint8_t *frame,
                             size_t len,
                             uint8_t *out_req_event)
{
    if (out_req_event) {
        *out_req_event = 0U;
    }

    openmac_coex_tx_policy_t policy;
    openmac_coex_classify_tx_frame(frame, len, &policy);

    uint8_t base_pti = query_pti(OPENMAC_COEX_EVT_WIFI_NORMAL,
                                 OPENMAC_COEX_PTI_FALLBACK_NORMAL);
    uint8_t frame_pti = query_pti(policy.pti_event, policy.fallback_pti);

    openmac_coex_tx_pti_regs_t regs;
    openmac_coex_compute_tx_pti(base_pti, frame_pti, policy.tx_dur_us, &regs);

#if CONFIG_IDF_TARGET_ESP32S3 && \
    (CONFIG_OPENMAC_COEX_PTI_ENABLE || CONFIG_SW_COEXIST_ENABLE || CONFIG_EXTERNAL_COEX_ENABLE)
    openmac_hal_set_tx_pti(slot,
                           regs.pti_a,
                           regs.pti_b,
                           regs.pti_c,
                           regs.pti_d,
                           regs.pti_e,
                           regs.dur_us);
#else
    (void)slot;
    (void)regs;
#endif

#if CONFIG_SW_COEXIST_ENABLE
    if (s_coex_started && policy.req_event != 0U) {
        uint32_t dur_us = OPENMAC_COEX_TX_REQ_CAP_US;
        uint32_t queried_dur = 0U;
        if (coex_event_duration_get(policy.req_event, &queried_dur) == 0 && queried_dur > 0U) {
            dur_us = queried_dur;
        }
        if (dur_us < OPENMAC_COEX_TX_MGMT_DUR_US) {
            dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
        } else if (dur_us > OPENMAC_COEX_TX_REQ_CAP_US) {
            dur_us = OPENMAC_COEX_TX_REQ_CAP_US;
        }

        portENTER_CRITICAL(&s_coex_tx_mux);
        s_tx_boost_refcnt++;
        s_tx_boost_event = policy.req_event;
        s_stats.tx_boosts++;
        coex_wifi_request(policy.req_event, 0U, dur_us);
        portEXIT_CRITICAL(&s_coex_tx_mux);

        if (out_req_event) {
            *out_req_event = policy.req_event;
        }
    }
#endif
}

void openmac_coex_tx_complete(uint8_t req_event)
{
    if (req_event == 0U) {
        return;
    }

#if CONFIG_SW_COEXIST_ENABLE
    portENTER_CRITICAL(&s_coex_tx_mux);
    if (s_tx_boost_refcnt > 0U) {
        s_tx_boost_refcnt--;
        if (s_tx_boost_refcnt == 0U) {
            uint8_t evt = (s_tx_boost_event != 0U) ? s_tx_boost_event : req_event;
            s_tx_boost_event = 0U;
            coex_wifi_release(evt);
        }
    }
    portEXIT_CRITICAL(&s_coex_tx_mux);
#endif
}

void openmac_coex_set_mesh_connected(bool connected)
{
#if CONFIG_SW_COEXIST_ENABLE
    request_coex_mesh_status(connected);
#else
    (void)connected;
#endif
}

void openmac_coex_handle_start_event(void)
{
#if CONFIG_SW_COEXIST_ENABLE
    s_coex_started = true;
    s_stats.active = true;
    s_stats.starts++;

    /* Re-apply Wi-Fi PTI registers in case coex_pti_v2() ran immediately before */
    openmac_coex_hal_init();

    apply_wifi_scheme_status(s_mesh_connected);
    coex_schm_process_restart();

    ESP_LOGI(TAG, "SW coex active (mesh_conn=%d)", (int)s_mesh_connected);
#endif
}

void openmac_coex_handle_schm_event(void)
{
#if CONFIG_SW_COEXIST_ENABLE
    const openmac_coex_schm_phase_t *phase =
        (const openmac_coex_schm_phase_t *)coex_schm_curr_phase_get();
    if (!phase) {
        return;
    }

    uint8_t period = coex_schm_curr_period_get();
    uint32_t interval_us = coex_schm_interval_get();
    uint32_t slice_us = openmac_coex_calc_schm_slice_us(phase->duration, period, interval_us);

    if (phase->wifi_flags & 0x02U) {
        coex_wifi_release(OPENMAC_COEX_EVT_WIFI_CONNLESS);
        coex_wifi_request(OPENMAC_COEX_EVT_WIFI_NORMAL, 0U, slice_us);
        s_stats.wifi_slices++;
    } else if (phase->wifi_flags & 0x04U) {
        coex_wifi_release(OPENMAC_COEX_EVT_WIFI_NORMAL);
        coex_wifi_request(OPENMAC_COEX_EVT_WIFI_CONNLESS, 0U, slice_us);
        s_stats.wifi_slices++;
    } else {
        coex_wifi_release(OPENMAC_COEX_EVT_WIFI_NORMAL);
        coex_wifi_release(OPENMAC_COEX_EVT_WIFI_CONNLESS);
        s_stats.bt_slices++;
    }
#endif
}

void openmac_coex_handle_status_event(bool connected)
{
#if CONFIG_SW_COEXIST_ENABLE
    if (s_mesh_connected == connected) {
        return;
    }
    s_mesh_connected = connected;
    apply_wifi_scheme_status(connected);
    if (s_coex_started) {
        s_last_tbtt_us = esp_timer_get_time();
        coex_schm_process_restart();
    }
    ESP_LOGI(TAG, "SW coex Wi-Fi status updated (mesh_conn=%d)", (int)connected);
#else
    (void)connected;
#endif
}

void openmac_coex_handle_tbtt_event(void)
{
#if CONFIG_SW_COEXIST_ENABLE
    s_last_tbtt_us = esp_timer_get_time();
    if (s_coex_started && s_mesh_connected) {
        coex_schm_process_restart();
    }
#endif
}

void openmac_coex_watchdog_tick(int64_t now_us)
{
#if CONFIG_SW_COEXIST_ENABLE
    if (s_coex_started && s_mesh_connected && (now_us - s_last_tbtt_us > 250000LL)) {
        s_last_tbtt_us = now_us;
        coex_schm_process_restart();
    }
#else
    (void)now_us;
#endif
}

void openmac_coex_get_stats(openmac_coex_stats_t *out)
{
    if (!out) {
        return;
    }
#if CONFIG_SW_COEXIST_ENABLE
    *out = s_stats;
#else
    memset(out, 0, sizeof(*out));
#endif
}
