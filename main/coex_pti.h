#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ESP32-S3 Wi-Fi coexistence event IDs matching ESP-IDF libcoexist.a
 * (coex_pti_tab and coex_core_timer_idx_get).
 */
#define OPENMAC_COEX_EVT_WIFI_NORMAL        1U  /* HW timer 0, fallback PTI 10 */
#define OPENMAC_COEX_EVT_WIFI_BEACON_RX     2U  /* HW timer 1, fallback PTI 12 */
#define OPENMAC_COEX_EVT_WIFI_RX_ACK        3U  /* Query-only, fallback PTI 12 */
#define OPENMAC_COEX_EVT_WIFI_BEACON_TX     4U  /* Query-only on S3, fallback PTI 14 */
#define OPENMAC_COEX_EVT_WIFI_DEFAULT       15U /* Query-only, fallback PTI 1 */
#define OPENMAC_COEX_EVT_WIFI_CONNLESS      38U /* HW timer 2, fallback PTI 8 */
#define OPENMAC_COEX_EVT_WIFI_PROBE_REQ     39U /* HW timer 3, fallback PTI 14 */
#define OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT 40U /* HW timer 3, fallback PTI 14 */

/* Fallback 4-bit hardware PTI levels (0..15, higher = higher RF priority) */
#define OPENMAC_COEX_PTI_FALLBACK_DEFAULT       1U
#define OPENMAC_COEX_PTI_FALLBACK_CONNLESS      8U
#define OPENMAC_COEX_PTI_FALLBACK_NORMAL        10U
#define OPENMAC_COEX_PTI_FALLBACK_BEACON_RX     12U
#define OPENMAC_COEX_PTI_FALLBACK_RX_ACK        12U
#define OPENMAC_COEX_PTI_FALLBACK_BEACON_TX     14U
#define OPENMAC_COEX_PTI_FALLBACK_PROBE_REQ     14U
#define OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT 14U

/* Hardware TX PTI duration (us) for critical management frames (0x0fa0 = 4000 us) */
#define OPENMAC_COEX_TX_MGMT_DUR_US         4000U
/* Upper cap (us) for HW timer boost on critical management TX */
#define OPENMAC_COEX_TX_REQ_CAP_US          20000U

/* Wi-Fi software coexistence scheme status bits */
#define OPENMAC_COEX_WIFI_STAT_CONNECTING   0x0001U
#define OPENMAC_COEX_WIFI_STAT_SCANNING     0x0002U
#define OPENMAC_COEX_WIFI_STAT_CONN         0x0004U
#define OPENMAC_COEX_WIFI_STAT_CONNLESS     0x0040U

typedef enum {
    OPENMAC_COEX_TX_DATA = 0,
    OPENMAC_COEX_TX_BEACON,
    OPENMAC_COEX_TX_PROBE_REQ,
    OPENMAC_COEX_TX_CRITICAL_MGMT,
} openmac_coex_tx_class_t;

typedef struct {
    openmac_coex_tx_class_t tx_class;
    uint8_t pti_event;
    uint8_t req_event; /* 0 if no HW timer boost required, else 39 or 40 */
    uint8_t fallback_pti;
    uint16_t tx_dur_us;
} openmac_coex_tx_policy_t;

typedef struct {
    uint8_t pti_a;
    uint8_t pti_b;
    uint8_t pti_c;
    uint8_t pti_d;
    uint8_t pti_e;
    uint16_t dur_us;
} openmac_coex_tx_pti_regs_t;

void openmac_coex_classify_tx_frame(const uint8_t *frame,
                                    size_t len,
                                    openmac_coex_tx_policy_t *out);

void openmac_coex_compute_tx_pti(uint8_t base_pti,
                                 uint8_t frame_pti,
                                 uint16_t dur_us,
                                 openmac_coex_tx_pti_regs_t *out);

uint32_t openmac_coex_pack_tx_config_pti(uint32_t orig_tx_cfg, uint8_t pti_a);

uint32_t openmac_coex_pack_tx_plcp2_pti(uint32_t orig_plcp2,
                                        uint8_t pti_b,
                                        uint8_t pti_c,
                                        uint8_t pti_d,
                                        uint8_t pti_e,
                                        uint16_t dur_us);

uint32_t openmac_coex_pack_rx_pti(uint32_t orig_reg,
                                  uint8_t rx_active_pti,
                                  uint8_t rx_ack_pti);

uint32_t openmac_coex_pack_default_pti(uint32_t orig_reg, uint8_t default_pti);

uint32_t openmac_coex_pack_rx_beacon_pti(uint32_t orig_reg, uint8_t beacon_pti);

uint32_t openmac_coex_calc_schm_slice_us(uint8_t duration,
                                         uint8_t period,
                                         uint32_t interval_us);

#ifdef __cplusplus
}
#endif
