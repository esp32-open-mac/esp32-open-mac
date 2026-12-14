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

#ifdef OPENMAC_CSI_HOST_TEST
#include <stdint.h>
#ifndef ESP_OK
typedef int esp_err_t;
#define ESP_OK                  0
#define ESP_ERR_INVALID_ARG     0x102
#define ESP_ERR_NOT_SUPPORTED   0x106
#endif
#else
#include "esp_err.h"
#include "esp_wifi.h"
#include "80211_mac_interface.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Maximum raw CSI payload on ESP32-S3 (LLTF + HT-LTF + STBC-HT-LTF2, HT40) */
#define OPENMAC_CSI_MAX_BYTES         640u
#define OPENMAC_CSI_RX_CTRL_WORDS     12u
#define OPENMAC_CSI_RX_CTRL_PREFIX_B  44u
#define OPENMAC_CSI_RX_CTRL_BYTES     48u

/* Aquila PhyFlags bit definitions (matching aquila-types PhyFlags) */
#define OPENMAC_PHY_FLAG_HT                 (1u << 0)
#define OPENMAC_PHY_FLAG_SECONDARY_PRESENT  (1u << 1)
#define OPENMAC_PHY_FLAG_STBC               (1u << 2)
#define OPENMAC_PHY_FLAG_LDPC               (1u << 3)
#define OPENMAC_PHY_FLAG_SHORT_GI           (1u << 4)
#define OPENMAC_PHY_FLAG_SOUNDING_NDP       (1u << 5)
#define OPENMAC_PHY_FLAG_VHT                (1u << 7)

/**
 * Enriched CSI packet metadata extracted from an ESP32-S3 RX DMA buffer.
 */
typedef struct {
    int8_t   csi_buf[OPENMAC_CSI_MAX_BYTES];
    uint16_t csi_len;              /* Raw CSI byte count (2 * n_subcarriers) */
    uint8_t  tx_mac[6];            /* Transmitter MAC (802.11 Address 2) */
    uint8_t  rx_mac[6];            /* Receiver MAC (802.11 Address 1) */
    uint8_t  frame_ctrl0;          /* 802.11 Frame Control byte 0 (0x48 = Data-Null probe) */
    uint16_t rx_seq;               /* 802.11 sequence control word */
    int16_t  rx_gain_db_q4;        /* Receiver AGC gain in Q4 fixed-point dB */
    int32_t  cfo_hz;               /* Hardware carrier frequency offset in Hz */
    uint64_t device_time_us;       /* Monotonic 64-bit capture timestamp in us */
    uint32_t hw_timestamp_us;      /* 32-bit MAC hardware timestamp in us */
    uint32_t relay_turnaround_us;  /* Elapsed time since last local TX in us */
    uint8_t  channel;              /* Primary Wi-Fi channel (1..13) */
    uint8_t  secondary_channel;    /* 0: none, 1: above, 2: below */
    uint8_t  bandwidth_mhz;        /* 20 or 40 */
    int8_t   rssi;                 /* Primary 20 MHz RSSI in dBm */
    int8_t   noise_floor;          /* Baseband noise floor in dBm */
    uint16_t phy_flags;            /* OPENMAC_PHY_FLAG_* bitmask */
    uint8_t  sig_mode;             /* 0: 11bg, 1: HT, 3: VHT */
    uint8_t  mcs;                  /* HT MCS 0..76 */
    uint8_t  rate;                 /* Legacy rate code */
    bool     cwb;                  /* true = 40 MHz PPDU, false = 20 MHz */
    bool     first_word_invalid;   /* false on ESP32-S3 */
} openmac_csi_packet_t;

typedef void (*openmac_csi_ext_cb_t)(void *ctx, const openmac_csi_packet_t *pkt);

/* Pure helper functions (host-testable) */
uint16_t openmac_csi_len_align(uint16_t raw_len);
bool openmac_csi_check_first_word_invalid(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS]);
int32_t openmac_csi_extract_cfo_hz(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS]);
uint16_t openmac_csi_compute_phy_flags(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS]);

/**
 * Inspect a raw ESP32-S3 RX DMA buffer for an inline CSI payload.
 *
 * When csi_len_raw > 0, extracts the CSI bytes and metadata into out_pkt (if
 * non-NULL) and compacts rx_ctrl Word 11 + the 802.11 MPDU payload down to
 * offset 44 so the buffer becomes a standard contiguous 48-byte rx_ctrl +
 * payload frame for the MAC stack.
 *
 * Returns true if a valid CSI payload was extracted into out_pkt.
 */
bool openmac_csi_extract_from_dma_buf(uint8_t *dma_buf,
                                      uint16_t dma_len,
                                      uint16_t *out_new_dma_len,
                                      openmac_csi_packet_t *out_pkt);

#ifndef OPENMAC_CSI_HOST_TEST
esp_err_t openmac_csi_set_config(const wifi_csi_config_t *config);
esp_err_t openmac_csi_set_enable(bool enable);
esp_err_t openmac_csi_register_cb(wifi_csi_cb_t cb, void *ctx);
esp_err_t openmac_csi_register_ext_cb(openmac_csi_ext_cb_t cb, void *ctx);

bool openmac_csi_is_enabled(void);
void openmac_csi_reapply_hw_config(void);
void openmac_csi_isr_latch_rx_gain(void);
void openmac_csi_note_tx_us(int64_t tx_time_us);

/**
 * Process a received DMA descriptor in hardware.c before passing it to the
 * 802.11 MAC stack. Always compacts inline CSI out of the DMA buffer if
 * present, and dispatches registered CSI callbacks.
 */
void openmac_csi_process_rx_dma_item(dma_list_item *item,
                                     uint8_t current_channel,
                                     rs_chan_bw_t current_bw);
#endif

#ifdef __cplusplus
}
#endif
