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

#include "csi.h"

#include <string.h>

#ifndef OPENMAC_CSI_HOST_TEST
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "hardware.h"
#if CONFIG_IDF_TARGET_ESP32S3
#include "esp_private/phy_s3_rx_gain.h"
#endif
#endif

/* ==========================================================================
 * Pure, host-testable CSI parsing & alignment helpers
 * ========================================================================== */

static uint32_t read_le32_unaligned(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

uint16_t openmac_csi_len_align(uint16_t raw_len)
{
    return (raw_len != 0u) ? (uint16_t)((raw_len + 3u) & ~3u) : 0u;
}

bool openmac_csi_check_first_word_invalid(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS])
{
    (void)rx_ctrl_words;
    /* ESP32-S3 does not suffer from the original ESP32 first-word DMA erratum. */
    return false;
}

int32_t openmac_csi_extract_cfo_hz(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS])
{
    if (rx_ctrl_words == NULL) {
        return 0;
    }

    uint32_t w0 = rx_ctrl_words[0];
    uint32_t w4 = rx_ctrl_words[4];
    uint32_t rate = (w0 >> 8) & 0x1fu;
    uint32_t sig_mode = (w0 >> 14) & 0x03u;

    if (sig_mode != 0u || rate >= 8u) {
        /* OFDM (11g / 11n HT): bits [19:10] signed 10-bit, ~1.2308 kHz/LSB */
        int32_t raw = (int32_t)((w4 >> 10) & 0x3ffu);
        if (raw > 511) {
            raw -= 1024;
        }
        return (raw * 16000) / 13;
    }

    /* 11b CCK: bits [15:0] signed 16-bit, 1/48 kHz/LSB */
    int32_t raw = (int32_t)(int16_t)(w4 & 0xffffu);
    return (raw * 1000) / 48;
}

uint16_t openmac_csi_compute_phy_flags(const uint32_t rx_ctrl_words[OPENMAC_CSI_RX_CTRL_WORDS])
{
    if (rx_ctrl_words == NULL) {
        return 0u;
    }

    uint32_t w0 = rx_ctrl_words[0];
    uint32_t w1 = rx_ctrl_words[1];
    uint32_t w2 = rx_ctrl_words[2];

    uint32_t sig_mode = (w0 >> 14) & 0x03u;
    uint32_t cwb = (w1 >> 7) & 0x01u;
    uint32_t not_sounding = (w1 >> 25) & 0x01u;
    uint32_t stbc = (w1 >> 28) & 0x03u;
    uint32_t fec_coding = (w1 >> 30) & 0x01u;
    uint32_t sgi = (w1 >> 31) & 0x01u;
    uint32_t secondary_chan = (w2 >> 20) & 0x0fu;

    uint16_t flags = 0u;
    if (sig_mode == 1u) {
        flags |= OPENMAC_PHY_FLAG_HT;
        if (not_sounding == 0u) {
            flags |= OPENMAC_PHY_FLAG_SOUNDING_NDP;
        }
    } else if (sig_mode == 3u) {
        flags |= OPENMAC_PHY_FLAG_VHT;
    }
    if (cwb != 0u || secondary_chan != 0u) {
        flags |= OPENMAC_PHY_FLAG_SECONDARY_PRESENT;
    }
    if (stbc != 0u) {
        flags |= OPENMAC_PHY_FLAG_STBC;
    }
    if (fec_coding != 0u) {
        flags |= OPENMAC_PHY_FLAG_LDPC;
    }
    if (sgi != 0u) {
        flags |= OPENMAC_PHY_FLAG_SHORT_GI;
    }
    return flags;
}

bool openmac_csi_extract_from_dma_buf(uint8_t *dma_buf,
                                      uint16_t dma_len,
                                      uint16_t *out_new_dma_len,
                                      openmac_csi_packet_t *out_pkt)
{
    if (out_new_dma_len != NULL) {
        *out_new_dma_len = dma_len;
    }
    if (dma_buf == NULL || dma_len < OPENMAC_CSI_RX_CTRL_BYTES) {
        return false;
    }

    uint32_t words[OPENMAC_CSI_RX_CTRL_WORDS];
    for (uint32_t i = 0u; i < 11u; i++) {
        words[i] = read_le32_unaligned(dma_buf + (i * 4u));
    }

    uint16_t csi_len_raw = (uint16_t)((words[7] >> 8) & 0x3ffu);
    if (csi_len_raw == 0u) {
        return false;
    }

    uint16_t csi_len_aligned = openmac_csi_len_align(csi_len_raw);
    if ((uint32_t)OPENMAC_CSI_RX_CTRL_BYTES + (uint32_t)csi_len_aligned > (uint32_t)dma_len) {
        /* Truncated DMA buffer; cannot safely extract or compact. */
        return false;
    }

    uint32_t tail_offset = (uint32_t)OPENMAC_CSI_RX_CTRL_PREFIX_B + (uint32_t)csi_len_aligned;
    uint32_t tail_len = (uint32_t)dma_len - tail_offset;
    words[11] = read_le32_unaligned(dma_buf + tail_offset);

    bool extracted = false;
    if (out_pkt != NULL && csi_len_raw <= OPENMAC_CSI_MAX_BYTES) {
        memset(out_pkt, 0, sizeof(*out_pkt));
        memcpy(out_pkt->csi_buf, dma_buf + OPENMAC_CSI_RX_CTRL_PREFIX_B, csi_len_raw);
        out_pkt->csi_len = csi_len_raw;

        out_pkt->rssi = (int8_t)(words[0] & 0xffu);
        out_pkt->rate = (uint8_t)((words[0] >> 8) & 0x1fu);
        out_pkt->sig_mode = (uint8_t)((words[0] >> 14) & 0x03u);
        out_pkt->mcs = (uint8_t)(words[1] & 0x7fu);
        out_pkt->cwb = ((words[1] >> 7) & 0x01u) != 0u;
        out_pkt->channel = (uint8_t)((words[2] >> 16) & 0x0fu);
        out_pkt->secondary_channel = (uint8_t)((words[2] >> 20) & 0x0fu);
        out_pkt->bandwidth_mhz = out_pkt->cwb ? 40u : 20u;
        out_pkt->hw_timestamp_us = words[3];
        out_pkt->cfo_hz = openmac_csi_extract_cfo_hz(words);
        out_pkt->noise_floor = (int8_t)(words[5] & 0xffu);
        out_pkt->phy_flags = openmac_csi_compute_phy_flags(words);
        out_pkt->first_word_invalid = openmac_csi_check_first_word_invalid(words);

        uint16_t sig_len = (uint16_t)(words[11] & 0xfffu);
        const uint8_t *mpdu = dma_buf + tail_offset + 4u;
        uint32_t mpdu_avail = (tail_len > 4u) ? (tail_len - 4u) : 0u;
        uint32_t mpdu_len = (sig_len < mpdu_avail) ? (uint32_t)sig_len : mpdu_avail;
        if (mpdu_len >= 1u) {
            out_pkt->frame_ctrl0 = mpdu[0];
        }
        if (mpdu_len >= 10u) {
            memcpy(out_pkt->rx_mac, mpdu + 4u, 6u);
        }
        if (mpdu_len >= 16u) {
            memcpy(out_pkt->tx_mac, mpdu + 10u, 6u);
        }
        if (mpdu_len >= 24u) {
            out_pkt->rx_seq = (uint16_t)mpdu[22] | ((uint16_t)mpdu[23] << 8);
        }
        extracted = true;
    }

    /* Compact rx_ctrl Word 11 and MPDU payload back to byte offset 44 so the
     * MAC stack sees a normal contiguous 48-byte rx_ctrl + payload layout. */
    memmove(dma_buf + OPENMAC_CSI_RX_CTRL_PREFIX_B, dma_buf + tail_offset, tail_len);
    if (out_new_dma_len != NULL) {
        *out_new_dma_len = (uint16_t)(OPENMAC_CSI_RX_CTRL_PREFIX_B + tail_len);
    }

    return extracted;
}

/* ==========================================================================
 * ESP32-S3 hardware CSI register control & runtime dispatcher
 * ========================================================================== */

#ifndef OPENMAC_CSI_HOST_TEST

static const char *TAG = "csi";

#if CONFIG_IDF_TARGET_ESP32S3

/* ESP32-S3 MAC/BB CSI hardware register addresses */
#define S3_MAC_CSI_EN_REG        0x6003309cu
#define S3_MAC_CSI_EN_BIT        (1u << 23)

#define S3_MAC_ACK_CSI_REG0      0x60033100u
#define S3_MAC_ACK_CSI_REG1      0x60033104u
#define S3_MAC_ACK_CSI_BIT       (1u << 29)

#define S3_MAC_DMA_INT_ENA_REG   0x60033c34u
#define S3_MAC_DMA_INT_RX_START  (1u << 3)

#define S3_BB_CSI_CFG_REG        0x6001cd0cu
#define S3_BB_CSI_HTLTF_BIT      (1u << 0)
#define S3_BB_CSI_LLTF_BIT       (1u << 1)
#define S3_BB_CSI_STBC_BIT       (1u << 2)
#define S3_BB_CSI_MANU_SCALE_BIT (1u << 3)
#define S3_BB_CSI_SHIFT_MASK     (0x0fu << 4)

#define S3_BB_CHAN_FILT_REG0     0x6001cd04u
#define S3_BB_CHAN_FILT_REG1     0x6001cd08u
#define S3_BB_CHAN_FILT_DIS_BIT  (1u << 28)
#define S3_BB_CHAN_FILT_LOW_MASK 0x00000007u

#define S3_BB_LTF_MERGE_REG      0x6001c074u
#define S3_BB_LTF_MERGE_DIS_BIT  (1u << 13)

static portMUX_TYPE s_csi_mux = portMUX_INITIALIZER_UNLOCKED;
static bool s_csi_enabled = false;
static wifi_csi_config_t s_csi_cfg = {
    .lltf_en = true,
    .htltf_en = true,
    .stbc_htltf2_en = false,
    .ltf_merge_en = false,
    .channel_filter_en = false,
    .manu_scale = false,
    .shift = 0u,
    .dump_ack_en = false,
};

static wifi_csi_cb_t s_idf_cb = NULL;
static void *s_idf_ctx = NULL;
static openmac_csi_ext_cb_t s_ext_cb = NULL;
static void *s_ext_ctx = NULL;

static volatile uint8_t s_isr_latched_rx_gain = 0u;
static volatile bool s_isr_rx_gain_valid = false;
static volatile int64_t s_last_tx_time_us = 0;

/* Single static scratch packet (~720 B) — avoids heap allocation in RX path
 * and keeps internal DMA RAM overhead minimal. */
static openmac_csi_packet_t s_csi_scratch;

static void apply_csi_hw_registers_locked(void)
{
    /* Program baseband CSI dump configuration (0x6001cd0c) */
    uint32_t cfg_val = _MMIO_DWORD(S3_BB_CSI_CFG_REG);
    cfg_val &= ~(S3_BB_CSI_HTLTF_BIT | S3_BB_CSI_LLTF_BIT |
                 S3_BB_CSI_STBC_BIT | S3_BB_CSI_MANU_SCALE_BIT |
                 S3_BB_CSI_SHIFT_MASK);
    if (s_csi_cfg.htltf_en) {
        cfg_val |= S3_BB_CSI_HTLTF_BIT;
    }
    if (s_csi_cfg.lltf_en) {
        cfg_val |= S3_BB_CSI_LLTF_BIT;
    }
    if (s_csi_cfg.stbc_htltf2_en) {
        cfg_val |= S3_BB_CSI_STBC_BIT;
    }
    if (s_csi_cfg.manu_scale) {
        cfg_val |= S3_BB_CSI_MANU_SCALE_BIT;
    }
    cfg_val |= ((uint32_t)(s_csi_cfg.shift & 0x0fu) << 4);
    _MMIO_DWORD(S3_BB_CSI_CFG_REG) = cfg_val;

    /* Program baseband channel filter / smoothing (0x6001cd04, 0x6001cd08) */
    if (s_csi_cfg.channel_filter_en) {
        _MMIO_DWORD(S3_BB_CHAN_FILT_REG0) &= ~S3_BB_CHAN_FILT_DIS_BIT;
        _MMIO_DWORD(S3_BB_CHAN_FILT_REG1) &= ~S3_BB_CHAN_FILT_DIS_BIT;
    } else {
        _MMIO_DWORD(S3_BB_CHAN_FILT_REG0) =
            (_MMIO_DWORD(S3_BB_CHAN_FILT_REG0) & ~S3_BB_CHAN_FILT_LOW_MASK) |
            S3_BB_CHAN_FILT_DIS_BIT;
        _MMIO_DWORD(S3_BB_CHAN_FILT_REG1) =
            (_MMIO_DWORD(S3_BB_CHAN_FILT_REG1) & ~S3_BB_CHAN_FILT_LOW_MASK) |
            S3_BB_CHAN_FILT_DIS_BIT;
    }

    /* Program baseband LTF merge control (0x6001c074 bit 13) */
    if (s_csi_cfg.ltf_merge_en) {
        _MMIO_DWORD(S3_BB_LTF_MERGE_REG) &= ~S3_BB_LTF_MERGE_DIS_BIT;
    } else {
        _MMIO_DWORD(S3_BB_LTF_MERGE_REG) |= S3_BB_LTF_MERGE_DIS_BIT;
    }

    /* Program MAC ACK frame CSI dump (0x60033100, 0x60033104 bit 29) */
    if (s_csi_cfg.dump_ack_en) {
        _MMIO_DWORD(S3_MAC_ACK_CSI_REG0) |= S3_MAC_ACK_CSI_BIT;
        _MMIO_DWORD(S3_MAC_ACK_CSI_REG1) |= S3_MAC_ACK_CSI_BIT;
    } else {
        _MMIO_DWORD(S3_MAC_ACK_CSI_REG0) &= ~S3_MAC_ACK_CSI_BIT;
        _MMIO_DWORD(S3_MAC_ACK_CSI_REG1) &= ~S3_MAC_ACK_CSI_BIT;
    }

    /* Enable or disable MAC CSI DMA capture (0x6003309c bit 23) and RX-start
     * interrupt for live AGC gain latching (0x60033c34 bit 3). */
    if (s_csi_enabled) {
        _MMIO_DWORD(S3_MAC_CSI_EN_REG) |= S3_MAC_CSI_EN_BIT;
        _MMIO_DWORD(S3_MAC_DMA_INT_ENA_REG) |= S3_MAC_DMA_INT_RX_START;
    } else {
        _MMIO_DWORD(S3_MAC_CSI_EN_REG) &= ~S3_MAC_CSI_EN_BIT;
        _MMIO_DWORD(S3_MAC_DMA_INT_ENA_REG) &= ~S3_MAC_DMA_INT_RX_START;
    }
}

esp_err_t openmac_csi_set_config(const wifi_csi_config_t *config)
{
    if (config == NULL || config->shift > 15u) {
        return ESP_ERR_INVALID_ARG;
    }

    portENTER_CRITICAL(&s_csi_mux);
    s_csi_cfg = *config;
    if (s_csi_enabled) {
        apply_csi_hw_registers_locked();
    }
    portEXIT_CRITICAL(&s_csi_mux);

    ESP_LOGI(TAG, "CSI config updated: lltf=%d htltf=%d stbc=%d merge=%d filt=%d manu=%d shift=%u ack=%d",
             config->lltf_en ? 1 : 0, config->htltf_en ? 1 : 0,
             config->stbc_htltf2_en ? 1 : 0, config->ltf_merge_en ? 1 : 0,
             config->channel_filter_en ? 1 : 0, config->manu_scale ? 1 : 0,
             (unsigned)config->shift, config->dump_ack_en ? 1 : 0);
    return ESP_OK;
}

esp_err_t openmac_csi_set_enable(bool enable)
{
    portENTER_CRITICAL(&s_csi_mux);
    s_csi_enabled = enable;
    apply_csi_hw_registers_locked();
    portEXIT_CRITICAL(&s_csi_mux);

    ESP_LOGI(TAG, "CSI hardware capture %s", enable ? "enabled" : "disabled");
    return ESP_OK;
}

esp_err_t openmac_csi_register_cb(wifi_csi_cb_t cb, void *ctx)
{
    portENTER_CRITICAL(&s_csi_mux);
    s_idf_cb = cb;
    s_idf_ctx = ctx;
    portEXIT_CRITICAL(&s_csi_mux);
    return ESP_OK;
}

esp_err_t openmac_csi_register_ext_cb(openmac_csi_ext_cb_t cb, void *ctx)
{
    portENTER_CRITICAL(&s_csi_mux);
    s_ext_cb = cb;
    s_ext_ctx = ctx;
    portEXIT_CRITICAL(&s_csi_mux);
    return ESP_OK;
}

bool IRAM_ATTR openmac_csi_is_enabled(void)
{
    return s_csi_enabled;
}

void openmac_csi_reapply_hw_config(void)
{
    portENTER_CRITICAL(&s_csi_mux);
    if (s_csi_enabled) {
        apply_csi_hw_registers_locked();
    }
    portEXIT_CRITICAL(&s_csi_mux);
}

void IRAM_ATTR openmac_csi_isr_latch_rx_gain(void)
{
    s_isr_latched_rx_gain = (uint8_t)(_MMIO_DWORD(PHY_S3_BB_RX_GAIN_LIVE_REG) & 0xffu);
    s_isr_rx_gain_valid = true;
}

void openmac_csi_note_tx_us(int64_t tx_time_us)
{
    s_last_tx_time_us = tx_time_us;
}

void openmac_csi_process_rx_dma_item(dma_list_item *item,
                                     uint8_t current_channel,
                                     rs_chan_bw_t current_bw)
{
    if (item == NULL || item->packet == NULL || item->length < OPENMAC_CSI_RX_CTRL_BYTES) {
        return;
    }

    uint16_t new_len = item->length;
    bool got_csi = openmac_csi_extract_from_dma_buf((uint8_t *)item->packet,
                                                    item->length,
                                                    &new_len,
                                                    &s_csi_scratch);
    item->length = new_len;

    if (!got_csi) {
        return;
    }

    int64_t now_us = esp_timer_get_time();
    s_csi_scratch.device_time_us = (now_us > 0) ? (uint64_t)now_us : 0ULL;

    /* Populate channel fallback when hardware rx_ctrl channel field is zero */
    if (s_csi_scratch.channel == 0u) {
        s_csi_scratch.channel = current_channel;
    }
    if (s_csi_scratch.secondary_channel == 0u && current_bw != RS_BW_20) {
        s_csi_scratch.secondary_channel = (current_bw == RS_BW_40_ABOVE) ? 1u : 2u;
    }

    /* Populate receiver AGC gain in Q4 dB (16 LSB/dB) */
    uint8_t gain_idx = 0u;
    if (phy_s3_is_rx_gain_forced(&gain_idx)) {
        s_csi_scratch.rx_gain_db_q4 = (int16_t)((int32_t)gain_idx * 16);
    } else if (s_isr_rx_gain_valid) {
        s_csi_scratch.rx_gain_db_q4 = (int16_t)((int32_t)s_isr_latched_rx_gain * 16);
    } else {
        s_csi_scratch.rx_gain_db_q4 = (int16_t)((int32_t)phy_s3_get_rx_gain() * 16);
    }

    /* Compute relay turnaround time if a local TX occurred within the last 1 s */
    int64_t last_tx = s_last_tx_time_us;
    if (last_tx > 0 && now_us >= last_tx && (now_us - last_tx) <= 1000000LL) {
        s_csi_scratch.relay_turnaround_us = (uint32_t)(now_us - last_tx);
    } else {
        s_csi_scratch.relay_turnaround_us = 0u;
    }

    wifi_csi_cb_t idf_cb = NULL;
    void *idf_ctx = NULL;
    openmac_csi_ext_cb_t ext_cb = NULL;
    void *ext_ctx = NULL;

    portENTER_CRITICAL(&s_csi_mux);
    idf_cb = s_idf_cb;
    idf_ctx = s_idf_ctx;
    ext_cb = s_ext_cb;
    ext_ctx = s_ext_ctx;
    portEXIT_CRITICAL(&s_csi_mux);

    if (ext_cb != NULL) {
        ext_cb(ext_ctx, &s_csi_scratch);
    }

    if (idf_cb != NULL) {
        wifi_csi_info_t info;
        memset(&info, 0, sizeof(info));
        memcpy(&info.rx_ctrl, &item->packet->rx_ctrl, sizeof(info.rx_ctrl));
        memcpy(info.mac, s_csi_scratch.tx_mac, 6u);
        memcpy(info.dmac, s_csi_scratch.rx_mac, 6u);
        info.first_word_invalid = s_csi_scratch.first_word_invalid;
        info.buf = s_csi_scratch.csi_buf;
        info.len = s_csi_scratch.csi_len;
        info.hdr = item->packet->payload;
        info.payload = item->packet->payload;
        info.payload_len = item->packet->rx_ctrl.sig_len;
        info.rx_seq = s_csi_scratch.rx_seq;
        idf_cb(idf_ctx, &info);
    }
}

#else /* Non-ESP32-S3 targets (e.g. original ESP32): safe stubs */

esp_err_t openmac_csi_set_config(const wifi_csi_config_t *config)
{
    (void)config;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t openmac_csi_set_enable(bool enable)
{
    (void)enable;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t openmac_csi_register_cb(wifi_csi_cb_t cb, void *ctx)
{
    (void)cb;
    (void)ctx;
    return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t openmac_csi_register_ext_cb(openmac_csi_ext_cb_t cb, void *ctx)
{
    (void)cb;
    (void)ctx;
    return ESP_ERR_NOT_SUPPORTED;
}

bool openmac_csi_is_enabled(void)
{
    return false;
}

void openmac_csi_reapply_hw_config(void)
{
}

void openmac_csi_isr_latch_rx_gain(void)
{
}

void openmac_csi_note_tx_us(int64_t tx_time_us)
{
    (void)tx_time_us;
}

void openmac_csi_process_rx_dma_item(dma_list_item *item,
                                     uint8_t current_channel,
                                     rs_chan_bw_t current_bw)
{
    (void)item;
    (void)current_channel;
    (void)current_bw;
}

#endif /* CONFIG_IDF_TARGET_ESP32S3 */
#endif /* OPENMAC_CSI_HOST_TEST */
