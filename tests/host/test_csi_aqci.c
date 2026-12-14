/*
 * MIT License
 *
 * Copyright (c) 2026 "The esp32-open-mac project"
 *
 * Host ASan/UBSan unit tests for ESP32-S3 CSI DMA extraction, length alignment,
 * hardware CFO decoding, LTF slice selection, and canonical AQCI v1.1 encoding.
 */

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "csi.h"
#include "aquila_stream.h"

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p)
{
    uint64_t v = 0ULL;
    for (uint32_t i = 0u; i < 8u; i++) {
        v |= ((uint64_t)p[i] << (i * 8u));
    }
    return v;
}

static void test_csi_len_align_and_errata(void)
{
    assert(openmac_csi_len_align(0u) == 0u);
    assert(openmac_csi_len_align(1u) == 4u);
    assert(openmac_csi_len_align(3u) == 4u);
    assert(openmac_csi_len_align(4u) == 4u);
    assert(openmac_csi_len_align(128u) == 128u);
    assert(openmac_csi_len_align(130u) == 132u);
    assert(openmac_csi_len_align(256u) == 256u);
    assert(openmac_csi_len_align(384u) == 384u);
    assert(openmac_csi_len_align(640u) == 640u);

    uint32_t words[OPENMAC_CSI_RX_CTRL_WORDS] = {0};
    assert(openmac_csi_check_first_word_invalid(words) == false);
}

static void test_csi_cfo_extraction(void)
{
    uint32_t words[OPENMAC_CSI_RX_CTRL_WORDS] = {0};

    /* OFDM HT positive CFO: raw = +13 -> +16000 Hz */
    words[0] = (1u << 14); /* sig_mode = 1 (HT) */
    words[4] = (13u << 10);
    assert(openmac_csi_extract_cfo_hz(words) == 16000);

    /* OFDM 11g negative CFO: raw = -13 (10-bit 0x3f3) -> -16000 Hz */
    words[0] = (11u << 8); /* sig_mode = 0, rate = 11 (>= 8 -> OFDM) */
    words[4] = (0x3f3u << 10);
    assert(openmac_csi_extract_cfo_hz(words) == -16000);

    /* 11b CCK positive CFO: raw = +48 -> +1000 Hz */
    words[0] = (0u << 14) | (1u << 8); /* sig_mode = 0, rate = 1 (< 8 -> CCK) */
    words[4] = 48u;
    assert(openmac_csi_extract_cfo_hz(words) == 1000);

    /* 11b CCK negative CFO: raw = -48 -> -1000 Hz */
    words[4] = (uint32_t)(uint16_t)(int16_t)(-48);
    assert(openmac_csi_extract_cfo_hz(words) == -1000);
}

static void test_csi_dma_extract_and_compact(void)
{
    /* Build raw DMA buffer: 44 B prefix + 132 B aligned (130 B raw) CSI + 4 B W11 + 32 B MPDU */
    uint8_t dma[44 + 132 + 4 + 32];
    memset(dma, 0, sizeof(dma));

    /* Word 0: rssi = -47 (0xd1), rate = 0, sig_mode = 1 (HT) */
    put_le32(dma + 0, ((uint32_t)(uint8_t)(int8_t)(-47)) | (1u << 14));
    /* Word 1: mcs = 7, cwb = 1 (40 MHz), not_sounding = 0, sgi = 1 */
    put_le32(dma + 4, 7u | (1u << 7) | (1u << 31));
    /* Word 2: channel = 7, secondary_channel = 1 (above) */
    put_le32(dma + 8, (7u << 16) | (1u << 20));
    /* Word 3: hw_timestamp_us = 0x12345678 */
    put_le32(dma + 12, 0x12345678u);
    /* Word 4: OFDM CFO raw = +26 -> +32000 Hz */
    put_le32(dma + 16, 26u << 10);
    /* Word 5: noise_floor = -95 (0xa1) */
    put_le32(dma + 20, (uint32_t)(uint8_t)(int8_t)(-95));
    /* Word 7: csi_len_raw = 130 at bits [17:8] */
    put_le32(dma + 28, 130u << 8);

    /* Inline CSI bytes at offset 44..173 */
    for (uint32_t i = 0u; i < 130u; i++) {
        dma[44u + i] = (uint8_t)((int8_t)((int)i - 64));
    }

    /* Word 11 at offset 44 + 132 = 176: sig_len = 32, rx_state = 0 */
    put_le32(dma + 176, 32u);

    /* 802.11 MPDU at offset 180 */
    uint8_t *mpdu = dma + 180;
    mpdu[0] = 0x08u; /* Data */
    const uint8_t rx_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01};
    const uint8_t tx_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    memcpy(mpdu + 4, rx_mac, 6u);
    memcpy(mpdu + 10, tx_mac, 6u);
    put_le16(mpdu + 22, 0x1230u);
    mpdu[31] = 0x5au;

    openmac_csi_packet_t pkt;
    uint16_t new_len = 0u;
    bool ok = openmac_csi_extract_from_dma_buf(dma, (uint16_t)sizeof(dma), &new_len, &pkt);
    assert(ok == true);
    assert(new_len == (48u + 32u));
    assert(pkt.csi_len == 130u);
    assert(pkt.rssi == -47);
    assert(pkt.noise_floor == -95);
    assert(pkt.sig_mode == 1u);
    assert(pkt.mcs == 7u);
    assert(pkt.cwb == true);
    assert(pkt.bandwidth_mhz == 40u);
    assert(pkt.channel == 7u);
    assert(pkt.secondary_channel == 1u);
    assert(pkt.hw_timestamp_us == 0x12345678u);
    assert(pkt.cfo_hz == 32000);
    assert(pkt.first_word_invalid == false);
    assert(pkt.frame_ctrl0 == 0x08u);
    assert(pkt.rx_seq == 0x1230u);
    assert(memcmp(pkt.rx_mac, rx_mac, 6u) == 0);
    assert(memcmp(pkt.tx_mac, tx_mac, 6u) == 0);
    assert(pkt.phy_flags == (OPENMAC_PHY_FLAG_HT | OPENMAC_PHY_FLAG_SECONDARY_PRESENT |
                             OPENMAC_PHY_FLAG_SHORT_GI | OPENMAC_PHY_FLAG_SOUNDING_NDP));

    for (uint32_t i = 0u; i < 130u; i++) {
        assert(pkt.csi_buf[i] == (int8_t)((int)i - 64));
    }

    /* Verify DMA buffer was compacted down to contiguous 48 B rx_ctrl + 32 B MPDU */
    assert(get_le32(dma + 44) == 32u);
    assert(dma[48] == 0x08u);
    assert(memcmp(dma + 48 + 4, rx_mac, 6u) == 0);
    assert(memcmp(dma + 48 + 10, tx_mac, 6u) == 0);
    assert(dma[48 + 31] == 0x5au);

    /* Verify truncated DMA buffer is safely rejected */
    uint8_t trunc[64];
    memset(trunc, 0, sizeof(trunc));
    put_le32(trunc + 28, 256u << 8);
    uint16_t trunc_len = (uint16_t)sizeof(trunc);
    assert(openmac_csi_extract_from_dma_buf(trunc, (uint16_t)sizeof(trunc), &trunc_len, &pkt) == false);
    assert(trunc_len == (uint16_t)sizeof(trunc));
}

static void test_aquila_slice_selection(void)
{
    openmac_csi_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    for (int i = 0; i < 384; i++) {
        pkt.csi_buf[i] = (int8_t)(i & 0x7f);
    }

    const int8_t *iq = NULL;
    uint16_t n_sc = 0u;
    int16_t sc_off = 0;
    uint8_t bw = 0u;

    /* HT40 LLTF (128 B) + HT-LTF (256 B) -> selects HT-LTF 128 bins at +128 */
    pkt.sig_mode = 1u;
    pkt.cwb = true;
    pkt.csi_len = 384u;
    aquila_select_csi_slice(&pkt, &iq, &n_sc, &sc_off, &bw);
    assert(iq == pkt.csi_buf + 128u);
    assert(n_sc == 128u);
    assert(sc_off == -64);
    assert(bw == 40u);

    /* HT20 LLTF (128 B) + HT-LTF (128 B) -> selects HT-LTF 64 bins at +128 */
    pkt.cwb = false;
    pkt.csi_len = 256u;
    aquila_select_csi_slice(&pkt, &iq, &n_sc, &sc_off, &bw);
    assert(iq == pkt.csi_buf + 128u);
    assert(n_sc == 64u);
    assert(sc_off == -32);
    assert(bw == 20u);

    /* Legacy 11g LLTF (128 B) -> selects 64 bins at +0 */
    pkt.sig_mode = 0u;
    pkt.csi_len = 128u;
    aquila_select_csi_slice(&pkt, &iq, &n_sc, &sc_off, &bw);
    assert(iq == pkt.csi_buf);
    assert(n_sc == 64u);
    assert(sc_off == -32);
    assert(bw == 20u);
}

static void test_aqci_v11_wire_layout(void)
{
    int8_t iq_data[256];
    for (int i = 0; i < 256; i++) {
        iq_data[i] = (int8_t)((i % 2 == 0) ? (i / 2 - 64) : (63 - i / 2));
    }

    aquila_aqci_v11_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.node_id = 0x1234u;
    frame.boot_epoch = 3u;
    frame.sequence = 0x0102030405060708ULL;
    frame.device_time_us = 0x1122334455667788ULL;
    frame.band = AQCI_BAND_2G4;
    frame.channel = 7u;
    frame.bandwidth_mhz = 40u;
    frame.subcarrier_offset = -64;
    frame.n_subcarriers = 128u;
    frame.rssi_dbm = -42;
    frame.noise_floor_dbm = -95;
    frame.phy_flags = OPENMAC_PHY_FLAG_HT | OPENMAC_PHY_FLAG_SECONDARY_PRESENT;
    frame.first_word_invalid = false;
    frame.loop_ccw = true;
    frame.i_q = iq_data;
    frame.tx_node_id = 0xabcdu;
    frame.rx_gain_db_q4 = 640; /* 40.0 dB */
    frame.cfo_hz = -12308;
    frame.relay_turnaround_us = 412u;
    frame.sweep_id = 9u;

    uint8_t wire[AQCI_PREFIX_LEN + 256 + AQCI_DIRECTED_TRAILER_LEN];
    size_t len = aquila_encode_aqci_v11(&frame, wire, sizeof(wire));
    assert(len == (44u + 256u + 16u));

    /* Header (16 B) */
    assert(memcmp(wire, "AQCI", 4u) == 0);
    assert(wire[4] == 1u); /* wire_major */
    assert(wire[5] == 1u); /* wire_minor = 1 (v1.1 directed) */
    assert(wire[6] == 1u); /* msg_type */
    assert(wire[7] == 1u); /* sc_format = INT8_IQ */
    assert(get_le16(wire + 8) == 0x1234u);
    assert(get_le16(wire + 10) == (28u + 256u)); /* payload_len excludes 16B trailer */
    assert(wire[12] == 0u);  /* B2G4 */
    assert(wire[13] == 7u);  /* channel */
    assert(wire[14] == 40u); /* bandwidth_mhz */
    assert(wire[15] == 0x02u); /* loop_ccw bit 1, first_word_invalid = 0 */

    /* Fixed body (28 B) */
    assert(get_le64(wire + 16) == 0x0102030405060708ULL);
    assert(get_le64(wire + 24) == 0x1122334455667788ULL);
    assert(get_le16(wire + 32) == 3u);
    assert((int16_t)get_le16(wire + 34) == -64);
    assert(get_le16(wire + 36) == 128u);
    assert((int8_t)wire[38] == -42);
    assert((int8_t)wire[39] == -95);
    assert(get_le16(wire + 40) == (OPENMAC_PHY_FLAG_HT | OPENMAC_PHY_FLAG_SECONDARY_PRESENT));
    assert(get_le16(wire + 42) == 0u);

    /* Interleaved Q, I payload (256 B) */
    assert(memcmp(wire + 44, iq_data, 256u) == 0);

    /* Directed metadata trailer (16 B LE) */
    const uint8_t *tr = wire + 44u + 256u;
    assert(get_le16(tr + 0) == 0xabcdu);
    assert((int16_t)get_le16(tr + 2) == 640);
    assert((int32_t)get_le32(tr + 4) == -12308);
    assert(get_le32(tr + 8) == 412u);
    assert(get_le32(tr + 12) == 9u);

    /* Insufficient capacity rejected cleanly */
    assert(aquila_encode_aqci_v11(&frame, wire, len - 1u) == 0u);
    frame.n_subcarriers = 0u;
    assert(aquila_encode_aqci_v11(&frame, wire, sizeof(wire)) == 0u);
}

static void test_aquila_rate_limiter(void)
{
    aquila_rate_limiter_t rl;
    aquila_rl_init(&rl, 40000u, 15000u);

    /* First frame for peer A allowed */
    assert(aquila_rl_allow(&rl, 0x1111u, 100000));
    /* Global cap blocks peer B within 15 ms */
    assert(!aquila_rl_allow(&rl, 0x2222u, 110000));
    /* After 15 ms, peer B allowed */
    assert(aquila_rl_allow(&rl, 0x2222u, 115000));
    /* Peer A still blocked within 40 ms of its own send */
    assert(!aquila_rl_allow(&rl, 0x1111u, 135000));
    /* Peer A allowed once >= 40 ms elapsed and >= 15 ms since global */
    assert(aquila_rl_allow(&rl, 0x1111u, 140000));

    /* LRU eviction past AQUILA_RL_MAX_PEERS */
    for (uint16_t i = 0u; i < 12u; i++) {
        assert(aquila_rl_allow(&rl, (uint16_t)(0x3000u + i), 200000 + (int64_t)i * 20000));
    }
}

int main(void)
{
    test_csi_len_align_and_errata();
    test_csi_cfo_extraction();
    test_csi_dma_extract_and_compact();
    test_aquila_slice_selection();
    test_aqci_v11_wire_layout();
    test_aquila_rate_limiter();
    printf("test_csi_aqci: ALL PASS\n");
    return 0;
}
