/*
 * MIT License
 *
 * Copyright (c) 2026 "The esp32-open-mac project"
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "csi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical AQCI v1.1 wire constants (matching aquila-wire/src/constants.rs) */
#define AQCI_WIRE_MAJOR             1u
#define AQCI_WIRE_MINOR_DIRECTED    1u
#define AQCI_MSG_TYPE_CSI           1u
#define AQCI_SC_FORMAT_INT8_IQ      1u
#define AQCI_BAND_2G4               0u
#define AQCI_FLAG_FIRST_WORD_INV    0x01u
#define AQCI_FLAG_LOOP_CCW          0x02u

#define AQCI_HEADER_LEN             16u
#define AQCI_BODY_FIXED_LEN         28u
#define AQCI_PREFIX_LEN             (AQCI_HEADER_LEN + AQCI_BODY_FIXED_LEN) /* 44 B */
#define AQCI_DIRECTED_TRAILER_LEN   16u
#define AQCI_MAX_DATAGRAM_LEN       1472u
#define AQCI_MAX_DIRECTED_SC        706u
#define AQCI_DEFAULT_UDP_PORT       9100u

typedef enum {
    AQUILA_SWEEP_OFF  = 0,
    AQUILA_SWEEP_HT20 = 1, /* 5-hop HT20: Ch 1, 4, 7, 10, 13 */
    AQUILA_SWEEP_HT40 = 2, /* 3-hop HT40: Ch 3 (40+), 7 (40+), 11 (40-) */
} aquila_sweep_mode_t;

typedef enum {
    AQUILA_FILTER_ALL   = 0,
    AQUILA_FILTER_HT    = 1,
    AQUILA_FILTER_PROBE = 2, /* HT + Data-Null (frame_ctrl0 == 0x48) sounding probes only */
} aquila_filter_mode_t;

typedef struct {
    uint16_t node_id;
    uint16_t boot_epoch;
    uint64_t sequence;
    uint64_t device_time_us;
    uint8_t  band;
    uint8_t  channel;
    uint8_t  bandwidth_mhz;
    int16_t  subcarrier_offset;
    uint16_t n_subcarriers;
    int8_t   rssi_dbm;
    int8_t   noise_floor_dbm;
    uint16_t phy_flags;
    bool     first_word_invalid;
    bool     loop_ccw;
    const int8_t *i_q; /* 2 * n_subcarriers bytes: [Q0, I0, Q1, I1, ...] */

    /* AQCI v1.1 16-byte directed metadata trailer */
    uint16_t tx_node_id;
    int16_t  rx_gain_db_q4;
    int32_t  cfo_hz;
    uint32_t relay_turnaround_us;
    uint32_t sweep_id;
} aquila_aqci_v11_frame_t;

/**
 * Encode one AQCI v1.1 directed CSI datagram into out_buf.
 * Returns the exact encoded length (44 + 2*n + 16), or 0 on invalid input or
 * insufficient output capacity.
 */
size_t aquila_encode_aqci_v11(const aquila_aqci_v11_frame_t *frame,
                              uint8_t *out_buf,
                              size_t out_cap);

/**
 * Select the primary LTF subcarrier slice (HT-LTF when available, else LLTF)
 * from an ESP32-S3 raw CSI buffer for canonical wideband stitching.
 */
void aquila_select_csi_slice(const openmac_csi_packet_t *pkt,
                             const int8_t **out_iq,
                             uint16_t *out_n_sc,
                             int16_t *out_sc_offset,
                             uint8_t *out_bw_mhz);

/**
 * Derive a deterministic 16-bit Aquila node ID from a 6-byte MAC address.
 */
uint16_t aquila_node_id_from_mac(const uint8_t mac[6]);

/* Per-peer and global UDP rate limiter to prevent multi-node mesh feedback storms */
#define AQUILA_RL_MAX_PEERS            8u
#define AQUILA_DEFAULT_PEER_MIN_US     40000u  /* 25 Hz max per TX peer */
#define AQUILA_DEFAULT_GLOBAL_MIN_US   15000u  /* 66 Hz max total UDP TX */

typedef struct {
    uint16_t tx_node_id;
    int64_t  last_sent_us;
    bool     used;
} aquila_rl_entry_t;

typedef struct {
    aquila_rl_entry_t peers[AQUILA_RL_MAX_PEERS];
    int64_t           last_global_us;
    uint32_t          peer_min_us;
    uint32_t          global_min_us;
} aquila_rate_limiter_t;

void aquila_rl_init(aquila_rate_limiter_t *rl, uint32_t peer_min_us, uint32_t global_min_us);
bool aquila_rl_allow(aquila_rate_limiter_t *rl, uint16_t tx_node_id, int64_t now_us);

#ifndef OPENMAC_CSI_HOST_TEST
esp_err_t aquila_stream_start(const char *udp_ip, uint16_t udp_port);
esp_err_t aquila_stream_stop(void);
esp_err_t aquila_stream_set_gain_lock(bool enable, int gain_idx);
esp_err_t aquila_stream_set_sweep(aquila_sweep_mode_t mode);
void aquila_stream_set_loop_ccw(bool ccw);
void aquila_stream_set_rate_limit(uint32_t peer_ms, uint32_t global_ms);
void aquila_stream_set_filter(aquila_filter_mode_t mode);
void aquila_stream_set_ht_only(bool ht_only);
void aquila_stream_set_beacon_ms(uint32_t interval_ms);
void aquila_stream_request_dump(uint32_t count);
esp_err_t aquila_stream_send_probe(bool ht40, uint32_t count);
void aquila_stream_print_status(void);
#endif

#ifdef __cplusplus
}
#endif
