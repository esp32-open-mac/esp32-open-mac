#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "coex_pti.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t starts;
    uint32_t wifi_slices;
    uint32_t bt_slices;
    uint32_t tx_boosts;
    bool active;
} openmac_coex_stats_t;

#if CONFIG_IDF_TARGET_ESP32S3
void openmac_hal_coex_pti_init(void);
void openmac_hal_set_rx_active_pti(uint8_t pti);
void openmac_hal_set_rx_ack_pti(uint8_t pti);
void openmac_hal_set_wifi_default_pti(uint8_t pti);
void openmac_hal_set_rx_beacon_pti(uint8_t pti, uint8_t sub);
void openmac_hal_clear_rx_beacon_pti(void);
void openmac_hal_set_tx_pti(uint32_t slot,
                            uint8_t pti_a,
                            uint8_t pti_b,
                            uint8_t pti_c,
                            uint8_t pti_d,
                            uint8_t pti_e,
                            uint16_t dur_us);
#endif

/* Called at end of hal_init_s3() to configure hardware PTI registers */
void openmac_coex_hal_init(void);

/* Called from wifi_hardware_task() after hwinit() to initialise SW coex */
void openmac_coex_init(uint8_t initial_channel);

/* Called when Wi-Fi operating channel changes */
void openmac_coex_on_channel_change(uint8_t channel);

/* Called from transmit_80211_frame() to programme per-slot TX PTI and optional HW timer boost */
void openmac_coex_tx_prepare(uint32_t slot,
                             const uint8_t *frame,
                             size_t len,
                             uint8_t *out_req_event);

/* Called when a TX slot completes or is reclaimed on error/timeout */
void openmac_coex_tx_complete(uint8_t req_event);

/* Thread-safe status notification from netif/mesh layer */
void openmac_coex_set_mesh_connected(bool connected);

/* Handlers executed serialised on wifi_hardware_task */
void openmac_coex_handle_start_event(void);
void openmac_coex_handle_schm_event(void);
void openmac_coex_handle_tbtt_event(void);
void openmac_coex_handle_status_event(bool connected);
void openmac_coex_watchdog_tick(int64_t now_us);

/* Snapshot counters for diagnostics */
void openmac_coex_get_stats(openmac_coex_stats_t *out);

#ifdef __cplusplus
}
#endif
