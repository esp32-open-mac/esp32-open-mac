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

#include "aquila_stream.h"

#include <stdio.h>
#include <string.h>

#ifndef OPENMAC_CSI_HOST_TEST
#include <inttypes.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "hardware.h"
#if CONFIG_IDF_TARGET_ESP32S3
#include "esp_private/phy_s3_rx_gain.h"
#endif
#endif

/* ==========================================================================
 * Pure, host-testable AQCI v1.1 wire encoder & LTF slice selector
 * ========================================================================== */

static void write_le16(uint8_t *dst, uint16_t v)
{
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void write_le32(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void write_le64(uint8_t *dst, uint64_t v)
{
    for (uint32_t i = 0u; i < 8u; i++) {
        dst[i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
    }
}

uint16_t aquila_node_id_from_mac(const uint8_t mac[6])
{
    if (mac == NULL) {
        return 0u;
    }
    return (uint16_t)(((uint16_t)mac[4] << 8) | (uint16_t)mac[5]);
}

size_t aquila_encode_aqci_v11(const aquila_aqci_v11_frame_t *frame,
                              uint8_t *out_buf,
                              size_t out_cap)
{
    if (frame == NULL || out_buf == NULL || frame->i_q == NULL || frame->n_subcarriers == 0u) {
        return 0u;
    }

    uint16_t n = frame->n_subcarriers;
    if (n > AQCI_MAX_DIRECTED_SC) {
        n = AQCI_MAX_DIRECTED_SC;
    }

    size_t iq_bytes = (size_t)n * 2u;
    size_t payload_len = (size_t)AQCI_BODY_FIXED_LEN + iq_bytes;
    size_t total_len = (size_t)AQCI_HEADER_LEN + payload_len + (size_t)AQCI_DIRECTED_TRAILER_LEN;
    if (total_len > out_cap || total_len > AQCI_MAX_DATAGRAM_LEN) {
        return 0u;
    }

    /* Fixed 16-byte AQCI header */
    out_buf[0] = 'A';
    out_buf[1] = 'Q';
    out_buf[2] = 'C';
    out_buf[3] = 'I';
    out_buf[4] = AQCI_WIRE_MAJOR;
    out_buf[5] = AQCI_WIRE_MINOR_DIRECTED;
    out_buf[6] = AQCI_MSG_TYPE_CSI;
    out_buf[7] = AQCI_SC_FORMAT_INT8_IQ;
    write_le16(out_buf + 8, frame->node_id);
    write_le16(out_buf + 10, (uint16_t)payload_len);
    out_buf[12] = frame->band;
    out_buf[13] = frame->channel;
    out_buf[14] = frame->bandwidth_mhz;
    uint8_t flags = 0u;
    if (frame->first_word_invalid) {
        flags |= AQCI_FLAG_FIRST_WORD_INV;
    }
    if (frame->loop_ccw) {
        flags |= AQCI_FLAG_LOOP_CCW;
    }
    out_buf[15] = flags;

    /* Fixed 28-byte CSI body */
    write_le64(out_buf + 16, frame->sequence);
    write_le64(out_buf + 24, frame->device_time_us);
    write_le16(out_buf + 32, frame->boot_epoch);
    write_le16(out_buf + 34, (uint16_t)frame->subcarrier_offset);
    write_le16(out_buf + 36, n);
    out_buf[38] = (uint8_t)frame->rssi_dbm;
    out_buf[39] = (uint8_t)frame->noise_floor_dbm;
    write_le16(out_buf + 40, frame->phy_flags);
    write_le16(out_buf + 42, 0u); /* reserved */

    /* Interleaved signed int8 Q, I payload */
    memcpy(out_buf + AQCI_PREFIX_LEN, frame->i_q, iq_bytes);

    /* Fixed 16-byte AQCI v1.1 directed metadata trailer (little-endian) */
    uint8_t *tr = out_buf + AQCI_PREFIX_LEN + iq_bytes;
    write_le16(tr + 0, frame->tx_node_id);
    write_le16(tr + 2, (uint16_t)frame->rx_gain_db_q4);
    write_le32(tr + 4, (uint32_t)frame->cfo_hz);
    write_le32(tr + 8, frame->relay_turnaround_us);
    write_le32(tr + 12, frame->sweep_id);

    return total_len;
}

void aquila_select_csi_slice(const openmac_csi_packet_t *pkt,
                             const int8_t **out_iq,
                             uint16_t *out_n_sc,
                             int16_t *out_sc_offset,
                             uint8_t *out_bw_mhz)
{
    if (pkt == NULL || pkt->csi_len < 2u) {
        if (out_iq) { *out_iq = NULL; }
        if (out_n_sc) { *out_n_sc = 0u; }
        if (out_sc_offset) { *out_sc_offset = 0; }
        if (out_bw_mhz) { *out_bw_mhz = 20u; }
        return;
    }

    const int8_t *iq = pkt->csi_buf;
    uint16_t n_sc = pkt->csi_len / 2u;
    int16_t sc_off = (int16_t)(-(int32_t)(n_sc / 2u));
    uint8_t bw_mhz = pkt->cwb ? 40u : 20u;

    if (pkt->sig_mode == 1u && pkt->cwb) {
        /* HT40: when both LLTF (128 B) and HT-LTF (256 B) are present, select
         * the 128-bin HT-LTF at offset 128 for full 40 MHz bandwidth. */
        if (pkt->csi_len >= 384u) {
            iq = pkt->csi_buf + 128u;
            n_sc = 128u;
            sc_off = -64;
            bw_mhz = 40u;
        } else if (pkt->csi_len == 256u) {
            iq = pkt->csi_buf;
            n_sc = 128u;
            sc_off = -64;
            bw_mhz = 40u;
        }
    } else if (pkt->sig_mode == 1u && !pkt->cwb) {
        /* HT20: when both LLTF (128 B) and HT-LTF (128 B) are present, select
         * the 64-bin HT-LTF at offset 128. */
        if (pkt->csi_len >= 256u) {
            iq = pkt->csi_buf + 128u;
            n_sc = 64u;
            sc_off = -32;
            bw_mhz = 20u;
        } else if (pkt->csi_len == 128u) {
            iq = pkt->csi_buf;
            n_sc = 64u;
            sc_off = -32;
            bw_mhz = 20u;
        }
    } else if (pkt->csi_len == 128u) {
        /* Legacy 11g OFDM LLTF (64 bins, 20 MHz) */
        iq = pkt->csi_buf;
        n_sc = 64u;
        sc_off = -32;
        bw_mhz = 20u;
    }

    if (out_iq) { *out_iq = iq; }
    if (out_n_sc) { *out_n_sc = n_sc; }
    if (out_sc_offset) { *out_sc_offset = sc_off; }
    if (out_bw_mhz) { *out_bw_mhz = bw_mhz; }
}

void aquila_rl_init(aquila_rate_limiter_t *rl, uint32_t peer_min_us, uint32_t global_min_us)
{
    if (rl == NULL) {
        return;
    }
    memset(rl, 0, sizeof(*rl));
    rl->peer_min_us = peer_min_us;
    rl->global_min_us = global_min_us;
}

bool aquila_rl_allow(aquila_rate_limiter_t *rl, uint16_t tx_node_id, int64_t now_us)
{
    if (rl == NULL) {
        return true;
    }
    if (rl->global_min_us > 0u && rl->last_global_us > 0 &&
        (now_us - rl->last_global_us) < (int64_t)rl->global_min_us) {
        return false;
    }

    int free_idx = -1;
    int oldest_idx = 0;
    for (int i = 0; i < (int)AQUILA_RL_MAX_PEERS; i++) {
        if (rl->peers[i].used && rl->peers[i].tx_node_id == tx_node_id) {
            if (rl->peer_min_us > 0u &&
                (now_us - rl->peers[i].last_sent_us) < (int64_t)rl->peer_min_us) {
                return false;
            }
            rl->peers[i].last_sent_us = now_us;
            rl->last_global_us = now_us;
            return true;
        }
        if (!rl->peers[i].used && free_idx < 0) {
            free_idx = i;
        }
        if (rl->peers[i].used &&
            rl->peers[i].last_sent_us < rl->peers[oldest_idx].last_sent_us) {
            oldest_idx = i;
        }
    }

    int slot = (free_idx >= 0) ? free_idx : oldest_idx;
    rl->peers[slot].tx_node_id = tx_node_id;
    rl->peers[slot].last_sent_us = now_us;
    rl->peers[slot].used = true;
    rl->last_global_us = now_us;
    return true;
}

/* ==========================================================================
 * ESP32-S3 runtime streaming ring, UDP sender, serial dumper & sweep task
 * ========================================================================== */

#ifndef OPENMAC_CSI_HOST_TEST

static const char *TAG = "aquila";

/* 4-slot static CSI ring (~2.9 KB total) keeps internal DMA heap well above 40 KB */
#define AQUILA_RING_SLOTS       4u
#define AQUILA_SWEEP_DWELL_MS   40u

typedef struct {
    openmac_csi_packet_t pkt;
    uint32_t sweep_id;
    bool loop_ccw;
} aquila_ring_slot_t;

static aquila_ring_slot_t s_ring[AQUILA_RING_SLOTS];
static uint32_t s_ring_head = 0u;
static uint32_t s_ring_tail = 0u;
static portMUX_TYPE s_ring_mux = portMUX_INITIALIZER_UNLOCKED;

static TaskHandle_t s_stream_task = NULL;
static volatile bool s_stream_running = false;
static volatile bool s_loop_ccw = false;
static volatile aquila_sweep_mode_t s_sweep_mode = AQUILA_SWEEP_OFF;
static volatile uint32_t s_sweep_id = 0u;
static volatile uint32_t s_dump_remaining = 0u;

static int s_udp_fd = -1;
static struct sockaddr_in s_udp_dst;
static bool s_udp_enabled = false;

static uint64_t s_seq_counter = 0ULL;
static uint32_t s_rx_total = 0u;
static uint32_t s_ring_drops = 0u;
static uint32_t s_rate_drops = 0u;
static uint32_t s_udp_sent = 0u;
static volatile aquila_filter_mode_t s_filter_mode = AQUILA_FILTER_ALL;
static volatile uint32_t s_beacon_interval_ms = 0u;
static volatile uint32_t s_peer_min_us = AQUILA_DEFAULT_PEER_MIN_US;
static volatile uint32_t s_global_min_us = AQUILA_DEFAULT_GLOBAL_MIN_US;
static aquila_rate_limiter_t s_rl;

static bool send_one_probe_frame(bool ht40, uint32_t seq_idx)
{
    rs_smart_frame_t *f = rs_get_smart_frame(32u);
    if (f == NULL) {
        return false;
    }
    memset(f->payload, 0, 32u);
    /* 802.11 Data-Null broadcast sounding probe (FC0 = 0x48) */
    f->payload[0] = 0x48u;
    f->payload[1] = 0x00u;
    memset(f->payload + 4, 0xff, 6u);
    memcpy(f->payload + 10, iface_1_mac_addr, 6u);
    memcpy(f->payload + 16, iface_1_mac_addr, 6u);
    f->payload[22] = (uint8_t)((seq_idx & 0x0fu) << 4);
    f->payload[23] = (uint8_t)((seq_idx >> 4) & 0xffu);
    f->payload_length = 28u;
    f->rate = 0x10u; /* HT MCS0 */
    f->flags = RS_TX_FLAG_NO_ACK | (ht40 ? RS_TX_FLAG_HT40 : 0u);
    f->crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE;
    if (transmit_80211_frame(f)) {
        return true;
    }
    c_recycle_tx_smart_frame(f);
    return false;
}

typedef struct {
    uint8_t ch;
    rs_chan_bw_t bw;
} sweep_hop_t;

static const sweep_hop_t s_ht20_hops[5] = {
    { 1u, RS_BW_20 },
    { 4u, RS_BW_20 },
    { 7u, RS_BW_20 },
    { 10u, RS_BW_20 },
    { 13u, RS_BW_20 },
};

static const sweep_hop_t s_ht40_hops[3] = {
    { 5u, RS_BW_40_BELOW },
    { 9u, RS_BW_40_BELOW },
    { 13u, RS_BW_40_BELOW },
};

static void aquila_csi_ext_callback(void *ctx, const openmac_csi_packet_t *pkt)
{
    (void)ctx;
    if (pkt == NULL || !s_stream_running) {
        return;
    }
    aquila_filter_mode_t fmode = s_filter_mode;
    if (fmode == AQUILA_FILTER_HT && pkt->sig_mode != 1u) {
        return;
    }
    if (fmode == AQUILA_FILTER_PROBE && (pkt->sig_mode != 1u || pkt->frame_ctrl0 != 0x48u)) {
        return;
    }

    portENTER_CRITICAL(&s_ring_mux);
    uint32_t next_head = (s_ring_head + 1u) % AQUILA_RING_SLOTS;
    if (next_head == s_ring_tail) {
        s_ring_drops++;
        portEXIT_CRITICAL(&s_ring_mux);
        return;
    }
    s_ring[s_ring_head].pkt = *pkt;
    s_ring[s_ring_head].sweep_id = s_sweep_id;
    s_ring[s_ring_head].loop_ccw = s_loop_ccw;
    s_ring_head = next_head;
    s_rx_total++;
    portEXIT_CRITICAL(&s_ring_mux);

    if (s_stream_task != NULL) {
        xTaskNotifyGive(s_stream_task);
    }
}

static bool pop_ring_slot(aquila_ring_slot_t *out)
{
    bool got = false;
    portENTER_CRITICAL(&s_ring_mux);
    if (s_ring_tail != s_ring_head) {
        *out = s_ring[s_ring_tail];
        s_ring_tail = (s_ring_tail + 1u) % AQUILA_RING_SLOTS;
        got = true;
    }
    portEXIT_CRITICAL(&s_ring_mux);
    return got;
}

static void print_aqci_dump(const aquila_ring_slot_t *slot,
                            const aquila_aqci_v11_frame_t *frame,
                            const uint8_t *wire_buf,
                            size_t wire_len)
{
    const openmac_csi_packet_t *p = &slot->pkt;
    int non_zero = 0;
    for (uint16_t i = 0u; i < frame->n_subcarriers * 2u; i++) {
        if (frame->i_q[i] != 0) {
            non_zero++;
        }
    }

    printf("CSI seq=%" PRIu64 " ch=%u bw=%uMHz sig=%u mcs=%u raw_len=%u n_sc=%u nz=%d/%u "
           "rssi=%d nf=%d gain_q4=%d cfo=%" PRId32 "Hz hw_ts=%" PRIu32 "us "
           "turn=%" PRIu32 "us sweep=%" PRIu32 " dir=%s "
           "tx=%02x:%02x:%02x:%02x:%02x:%02x\n",
           frame->sequence,
           (unsigned)frame->channel,
           (unsigned)frame->bandwidth_mhz,
           (unsigned)p->sig_mode,
           (unsigned)p->mcs,
           (unsigned)p->csi_len,
           (unsigned)frame->n_subcarriers,
           non_zero,
           (unsigned)(frame->n_subcarriers * 2u),
           (int)frame->rssi_dbm,
           (int)frame->noise_floor_dbm,
           (int)frame->rx_gain_db_q4,
           frame->cfo_hz,
           p->hw_timestamp_us,
           frame->relay_turnaround_us,
           frame->sweep_id,
           frame->loop_ccw ? "CCW" : "CW",
           p->tx_mac[0], p->tx_mac[1], p->tx_mac[2],
           p->tx_mac[3], p->tx_mac[4], p->tx_mac[5]);

    printf("AQCI_HEX ");
    for (size_t i = 0u; i < wire_len; i++) {
        printf("%02x", (unsigned)wire_buf[i]);
    }
    printf("\n");
}

static void aquila_stream_task(void *arg)
{
    (void)arg;
    static aquila_ring_slot_t slot;
    static uint8_t wire_buf[AQCI_PREFIX_LEN + OPENMAC_CSI_MAX_BYTES + AQCI_DIRECTED_TRAILER_LEN];

    uint32_t hop_idx = 0u;
    uint32_t beacon_seq = 0u;
    int64_t last_hop_us = esp_timer_get_time();
    int64_t last_beacon_us = last_hop_us;

    while (s_stream_running) {
        (void)ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(5));

        while (pop_ring_slot(&slot)) {
            const int8_t *iq = NULL;
            uint16_t n_sc = 0u;
            int16_t sc_off = 0;
            uint8_t bw_mhz = 20u;
            aquila_select_csi_slice(&slot.pkt, &iq, &n_sc, &sc_off, &bw_mhz);
            if (iq == NULL || n_sc == 0u) {
                continue;
            }

            aquila_aqci_v11_frame_t frame;
            memset(&frame, 0, sizeof(frame));
            frame.node_id = aquila_node_id_from_mac(iface_1_mac_addr);
            frame.boot_epoch = 1u;
            frame.sequence = s_seq_counter++;
            frame.device_time_us = slot.pkt.device_time_us;
            frame.band = AQCI_BAND_2G4;
            frame.channel = slot.pkt.channel;
            frame.bandwidth_mhz = bw_mhz;
            frame.subcarrier_offset = sc_off;
            frame.n_subcarriers = n_sc;
            frame.rssi_dbm = slot.pkt.rssi;
            frame.noise_floor_dbm = slot.pkt.noise_floor;
            frame.phy_flags = slot.pkt.phy_flags;
            frame.first_word_invalid = slot.pkt.first_word_invalid;
            frame.loop_ccw = slot.loop_ccw;
            frame.i_q = iq;
            frame.tx_node_id = aquila_node_id_from_mac(slot.pkt.tx_mac);
            frame.rx_gain_db_q4 = slot.pkt.rx_gain_db_q4;
            frame.cfo_hz = slot.pkt.cfo_hz;
            frame.relay_turnaround_us = slot.pkt.relay_turnaround_us;
            frame.sweep_id = slot.sweep_id;

            size_t wire_len = aquila_encode_aqci_v11(&frame, wire_buf, sizeof(wire_buf));
            if (wire_len == 0u) {
                continue;
            }

            if (s_udp_enabled && s_udp_fd >= 0) {
                if (aquila_rl_allow(&s_rl, frame.tx_node_id, esp_timer_get_time())) {
                    ssize_t sent = sendto(s_udp_fd, wire_buf, wire_len, 0,
                                          (const struct sockaddr *)&s_udp_dst,
                                          sizeof(s_udp_dst));
                    if (sent == (ssize_t)wire_len) {
                        s_udp_sent++;
                    }
                } else {
                    s_rate_drops++;
                }
            }

            if (s_dump_remaining > 0u) {
                s_dump_remaining--;
                print_aqci_dump(&slot, &frame, wire_buf, wire_len);
            }
        }

        /* Autonomous periodic sounding beacon */
        uint32_t b_ms = s_beacon_interval_ms;
        if (b_ms > 0u) {
            int64_t now_us = esp_timer_get_time();
            if ((now_us - last_beacon_us) >= (int64_t)b_ms * 1000LL) {
                last_beacon_us = now_us;
                (void)send_one_probe_frame(false, beacon_seq++);
            }
        }

        /* Stepped-band RFPLL sweep controller */
        aquila_sweep_mode_t mode = s_sweep_mode;
        if (mode != AQUILA_SWEEP_OFF) {
            int64_t now_us = esp_timer_get_time();
            if ((now_us - last_hop_us) >= (int64_t)AQUILA_SWEEP_DWELL_MS * 1000LL) {
                last_hop_us = now_us;
                if (mode == AQUILA_SWEEP_HT20) {
                    uint32_t idx = hop_idx % 5u;
                    if (idx == 0u) {
                        s_sweep_id++;
                    }
                    openmac_hw_change_channel_ex(s_ht20_hops[idx].ch, s_ht20_hops[idx].bw);
                    hop_idx++;
                } else if (mode == AQUILA_SWEEP_HT40) {
                    uint32_t idx = hop_idx % 3u;
                    if (idx == 0u) {
                        s_sweep_id++;
                    }
                    openmac_hw_change_channel_ex(s_ht40_hops[idx].ch, s_ht40_hops[idx].bw);
                    hop_idx++;
                }
            }
        }
    }

    if (s_udp_fd >= 0) {
        close(s_udp_fd);
        s_udp_fd = -1;
    }
    s_udp_enabled = false;
    s_stream_task = NULL;
    vTaskDelete(NULL);
}

esp_err_t aquila_stream_start(const char *udp_ip, uint16_t udp_port)
{
    if (udp_port == 0u) {
        udp_port = AQCI_DEFAULT_UDP_PORT;
    }

    if (s_udp_fd >= 0) {
        close(s_udp_fd);
        s_udp_fd = -1;
    }
    s_udp_enabled = false;

    if (udp_ip != NULL && udp_ip[0] != '\0') {
        struct in_addr addr;
        if (inet_aton(udp_ip, &addr) == 0) {
            return ESP_ERR_INVALID_ARG;
        }
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd < 0) {
            return ESP_FAIL;
        }
        memset(&s_udp_dst, 0, sizeof(s_udp_dst));
        s_udp_dst.sin_family = AF_INET;
        s_udp_dst.sin_port = htons(udp_port);
        s_udp_dst.sin_addr = addr;
        s_udp_fd = fd;
        s_udp_enabled = true;
    }

    /* Configure unsmoothed raw LLTF + HT-LTF CSI capture */
    wifi_csi_config_t cfg = {
        .lltf_en = true,
        .htltf_en = true,
        .stbc_htltf2_en = false,
        .ltf_merge_en = false,
        .channel_filter_en = false,
        .manu_scale = false,
        .shift = 0u,
        .dump_ack_en = false,
    };
    esp_err_t err = esp_wifi_set_csi_config(&cfg);
    if (err != ESP_OK) {
        return err;
    }

    aquila_rl_init(&s_rl, s_peer_min_us, s_global_min_us);
    s_stream_running = true;
    if (s_stream_task == NULL) {
        if (xTaskCreate(&aquila_stream_task, "aquila_csi", 4096, NULL, 4, &s_stream_task) != pdPASS) {
            s_stream_running = false;
            return ESP_ERR_NO_MEM;
        }
    }

    openmac_csi_register_ext_cb(&aquila_csi_ext_callback, NULL);
    err = esp_wifi_set_csi(true);
    if (err != ESP_OK) {
        return err;
    }

    ESP_LOGI(TAG, "AQCI v1.1 stream started (udp=%s:%u, free_dma=%lu B)",
             s_udp_enabled ? udp_ip : "serial-only",
             (unsigned)udp_port,
             (unsigned long)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
    return ESP_OK;
}

esp_err_t aquila_stream_stop(void)
{
    (void)esp_wifi_set_csi(false);
    openmac_csi_register_ext_cb(NULL, NULL);
    s_sweep_mode = AQUILA_SWEEP_OFF;
    s_beacon_interval_ms = 0u;
    s_dump_remaining = 0u;
    s_stream_running = false;
    if (s_stream_task != NULL) {
        xTaskNotifyGive(s_stream_task);
    }
    return ESP_OK;
}

esp_err_t aquila_stream_set_gain_lock(bool enable, int gain_idx)
{
#if CONFIG_IDF_TARGET_ESP32S3
    phy_s3_force_rx_gain(enable, gain_idx);
    uint8_t cur = phy_s3_get_rx_gain();
    printf("csi gain: %s (idx=%u, max=%u)\n",
           enable ? "locked" : "auto",
           (unsigned)cur,
           (unsigned)phy_s3_get_max_rx_gain());
    return ESP_OK;
#else
    (void)enable;
    (void)gain_idx;
    return ESP_ERR_NOT_SUPPORTED;
#endif
}

esp_err_t aquila_stream_set_sweep(aquila_sweep_mode_t mode)
{
    s_sweep_mode = mode;
    const char *name = (mode == AQUILA_SWEEP_HT20) ? "ht20 (5-hop: 1,4,7,10,13)"
                     : (mode == AQUILA_SWEEP_HT40) ? "ht40 (3-hop: 5-,9-,13-)"
                     : "off";
    printf("csi sweep: %s\n", name);
    return ESP_OK;
}

void aquila_stream_set_loop_ccw(bool ccw)
{
    s_loop_ccw = ccw;
    printf("csi loop: %s\n", ccw ? "CCW (flags|=0x02)" : "CW (flags&=~0x02)");
}

void aquila_stream_set_rate_limit(uint32_t peer_ms, uint32_t global_ms)
{
    s_peer_min_us = peer_ms * 1000u;
    s_global_min_us = global_ms * 1000u;
    aquila_rl_init(&s_rl, s_peer_min_us, s_global_min_us);
    printf("csi rate: peer_min=%" PRIu32 "ms global_min=%" PRIu32 "ms\n", peer_ms, global_ms);
}

void aquila_stream_set_filter(aquila_filter_mode_t mode)
{
    s_filter_mode = mode;
    const char *name = (mode == AQUILA_FILTER_PROBE) ? "probe"
                     : (mode == AQUILA_FILTER_HT)    ? "ht"
                     : "all";
    printf("csi filter: %s\n", name);
}

void aquila_stream_set_ht_only(bool ht_only)
{
    aquila_stream_set_filter(ht_only ? AQUILA_FILTER_HT : AQUILA_FILTER_ALL);
}

void aquila_stream_set_beacon_ms(uint32_t interval_ms)
{
    if (interval_ms > 0u && interval_ms < 10u) {
        interval_ms = 10u;
    }
    s_beacon_interval_ms = interval_ms;
    printf("csi beacon: %" PRIu32 " ms\n", interval_ms);
}

void aquila_stream_request_dump(uint32_t count)
{
    if (count == 0u) {
        count = 5u;
    }
    s_dump_remaining = count;
    printf("csi dump: armed for next %" PRIu32 " frame(s)\n", count);
}

esp_err_t aquila_stream_send_probe(bool ht40, uint32_t count)
{
    if (count == 0u) {
        count = 1u;
    }
    if (count > 32u) {
        count = 32u;
    }
    uint32_t sent = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        if (send_one_probe_frame(ht40, i)) {
            sent++;
        }
        vTaskDelay(pdMS_TO_TICKS(15));
    }
    printf("csi probe: sent %" PRIu32 "/%" PRIu32 " %s MCS0 frame(s)\n",
           sent, count, ht40 ? "HT40" : "HT20");
    return (sent > 0u) ? ESP_OK : ESP_FAIL;
}

void aquila_stream_print_status(void)
{
    uint8_t gain_idx = 0u;
    bool forced = false;
#if CONFIG_IDF_TARGET_ESP32S3
    forced = phy_s3_is_rx_gain_forced(&gain_idx);
    if (!forced) {
        gain_idx = phy_s3_get_rx_gain();
    }
#endif
    const char *fname = (s_filter_mode == AQUILA_FILTER_PROBE) ? "probe"
                      : (s_filter_mode == AQUILA_FILTER_HT)    ? "ht"
                      : "all";
    printf("csi status: enabled=%d rx=%" PRIu32 " drops=%" PRIu32 " rate_drops=%" PRIu32
           " udp_sent=%" PRIu32 " filter=%s beacon=%" PRIu32 "ms rate=%" PRIu32 "/%" PRIu32 "ms"
           " sweep=%d sweep_id=%" PRIu32 " loop=%s gain=%s(%u) free_dma=%lu B\n",
           openmac_csi_is_enabled() ? 1 : 0,
           s_rx_total,
           s_ring_drops,
           s_rate_drops,
           s_udp_sent,
           fname,
           s_beacon_interval_ms,
           s_peer_min_us / 1000u,
           s_global_min_us / 1000u,
           (int)s_sweep_mode,
           s_sweep_id,
           s_loop_ccw ? "CCW" : "CW",
           forced ? "lock" : "auto",
           (unsigned)gain_idx,
           (unsigned long)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
}

#endif /* OPENMAC_CSI_HOST_TEST */
