#include "openmac_mesh.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/md.h"

static int g_failures = 0;

#define ASSERT_TRUE(cond)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

#define ASSERT_FALSE(cond) ASSERT_TRUE(!(cond))

#define ASSERT_EQ_U(a, b)                                                      \
    do {                                                                       \
        uint64_t _va = (uint64_t)(a);                                          \
        uint64_t _vb = (uint64_t)(b);                                          \
        if (_va != _vb) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n",            \
                    __FILE__, __LINE__, #a, (unsigned long long)_va,           \
                    #b, (unsigned long long)_vb);                              \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

#define ASSERT_MEM_EQ(a, b, n)                                                 \
    do {                                                                       \
        if (memcmp((a), (b), (n)) != 0) {                                      \
            fprintf(stderr, "FAIL %s:%d: memcmp(%s, %s, %zu) != 0\n",          \
                    __FILE__, __LINE__, #a, #b, (size_t)(n));                  \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

typedef struct {
    uint8_t seed[32];
    uint32_t counter;
} det_rng_t;

static int det_rng_cb(void *ctx, uint8_t *buf, size_t len)
{
    det_rng_t *r = (det_rng_t *)ctx;
    size_t off = 0u;
    while (off < len) {
        uint8_t input[36];
        memcpy(input, r->seed, 32u);
        input[32] = (uint8_t)(r->counter & 0xFFu);
        input[33] = (uint8_t)((r->counter >> 8) & 0xFFu);
        input[34] = (uint8_t)((r->counter >> 16) & 0xFFu);
        input[35] = (uint8_t)((r->counter >> 24) & 0xFFu);
        r->counter++;

        uint8_t digest[32];
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        if (!md || mbedtls_md(md, input, sizeof(input), digest) != 0) {
            return -1;
        }
        size_t chunk = (len - off > 32u) ? 32u : (len - off);
        memcpy(buf + off, digest, chunk);
        off += chunk;
    }
    return 0;
}

#define TX_CAP_MAX 128u

typedef struct {
    uint8_t data[1800];
    size_t len;
    uint32_t rate;
    bool is_encrypted;
} captured_frame_t;

typedef struct {
    captured_frame_t frames[TX_CAP_MAX];
    size_t count;
} tx_capture_t;

static bool cap_tx_cb(void *ctx, const uint8_t *frame, size_t len,
                      uint32_t rate, bool is_encrypted)
{
    tx_capture_t *cap = (tx_capture_t *)ctx;
    if (!cap || len > sizeof(cap->frames[0].data) || cap->count >= TX_CAP_MAX) {
        return false;
    }
    captured_frame_t *f = &cap->frames[cap->count++];
    memcpy(f->data, frame, len);
    f->len = len;
    f->rate = rate;
    f->is_encrypted = is_encrypted;
    return true;
}

typedef struct {
    uint8_t dst[MESH_MAC_ADDR_LEN];
    uint8_t src[MESH_MAC_ADDR_LEN];
    uint16_t ethertype;
    uint8_t payload[1600];
    size_t payload_len;
    size_t count;
} rx_eth_log_t;

static void rx_eth_cb(void *ctx,
                      const uint8_t dst[MESH_MAC_ADDR_LEN],
                      const uint8_t src[MESH_MAC_ADDR_LEN],
                      uint16_t ethertype,
                      const uint8_t *payload,
                      size_t payload_len,
                      uint64_t now_us)
{
    (void)now_us;
    rx_eth_log_t *log = (rx_eth_log_t *)ctx;
    memcpy(log->dst, dst, MESH_MAC_ADDR_LEN);
    memcpy(log->src, src, MESH_MAC_ADDR_LEN);
    log->ethertype = ethertype;
    log->payload_len = payload_len;
    if (payload_len > 0u && payload_len <= sizeof(log->payload)) {
        memcpy(log->payload, payload, payload_len);
    }
    log->count++;
}

static mesh_peering_cfg_t make_node_cfg(const uint8_t mac[MESH_MAC_ADDR_LEN],
                                        bool sae, bool h2e, bool pmf,
                                        bool anti_clogging)
{
    mesh_peering_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.own_mac, mac, MESH_MAC_ADDR_LEN);
    memcpy(cfg.mesh_id, "regress-mesh", 12u);
    cfg.mesh_id_len = 12u;
    cfg.channel = 6u;
    cfg.beacon_interval_tu = 100u;
    cfg.sae_enabled = sae;
    cfg.h2e_enabled = h2e;
    cfg.pmf_enabled = pmf;
    cfg.pmf_required = pmf;
    const char *pw = "regress-secret-pass";
    cfg.passphrase_len = strlen(pw);
    memcpy(cfg.passphrase, pw, cfg.passphrase_len);
    cfg.mgmt_rate = MESH_PHY_RATE_6M;
    cfg.bcast_rate = MESH_PHY_RATE_1M;
    cfg.data_rate = MESH_PHY_RATE_24M;
    cfg.anti_clogging_enabled = anti_clogging;
    return cfg;
}

static void establish_pair(openmac_mesh_node_t *a, tx_capture_t *cap_a,
                           openmac_mesh_node_t *b, tx_capture_t *cap_b,
                           captured_frame_t *open_a_out,
                           captured_frame_t *confirm_a_out,
                           uint64_t *now_us)
{
    if (open_a_out) {
        memset(open_a_out, 0, sizeof(*open_a_out));
    }
    if (confirm_a_out) {
        memset(confirm_a_out, 0, sizeof(*confirm_a_out));
    }

    mesh_peering_initiate(&a->peering, b->peering.cfg.own_mac, *now_us);
    for (size_t r = 0u; r < 16u; r++) {
        bool progressed = false;
        if (cap_a->count > 0u) {
            tx_capture_t snap = *cap_a;
            cap_a->count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                mesh_mac_hdr_t mh;
                size_t hl = 0u;
                if (mesh_frame_parse_hdr(snap.frames[i].data, snap.frames[i].len, &mh, &hl) &&
                    mh.type == MESH_FC_TYPE_MGMT && mh.subtype == MESH_FC_STYPE_ACTION &&
                    snap.frames[i].len > hl + 2u &&
                    snap.frames[i].data[hl] == MESH_ACTION_CAT_SELF_PROTECTED) {
                    if (snap.frames[i].data[hl + 1u] == MESH_ACTION_PEERING_OPEN && open_a_out) {
                        *open_a_out = snap.frames[i];
                    } else if (snap.frames[i].data[hl + 1u] == MESH_ACTION_PEERING_CONFIRM && confirm_a_out) {
                        *confirm_a_out = snap.frames[i];
                    }
                }
                openmac_mesh_node_rx_frame(b, snap.frames[i].data, snap.frames[i].len,
                                           -40, 240u, *now_us);
                progressed = true;
            }
        }
        if (cap_b->count > 0u) {
            tx_capture_t snap = *cap_b;
            cap_b->count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                openmac_mesh_node_rx_frame(a, snap.frames[i].data, snap.frames[i].len,
                                           -40, 240u, *now_us);
                progressed = true;
            }
        }
        if (!progressed) {
            break;
        }
        *now_us += 10000ULL;
    }
}

/* 1. Replay/retransmit of PEERING_OPEN/PEERING_CONFIRM in ESTAB must NOT reset PNs */
static void test_estab_ampe_replay_preserves_pns_and_rejects_mismatch(void)
{
    const uint8_t mac_a[6] = {0x02, 0x01, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x01, 0x00, 0x00, 0x00, 0x02};
    uint64_t now = 1000000ULL;
    det_rng_t rng_a = {.seed = {0x11}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x22}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    mesh_peering_cfg_t cfg_a = make_node_cfg(mac_a, true, true, true, false);
    mesh_peering_cfg_t cfg_b = make_node_cfg(mac_b, true, true, true, false);
    openmac_mesh_node_t a, b;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    captured_frame_t open_a, confirm_a;
    establish_pair(&a, &cap_a, &b, &cap_b, &open_a, &confirm_a, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));
    ASSERT_TRUE(open_a.len > 0u && confirm_a.len > 0u);

    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, mac_b, mac_b, 1u, true, 100u, 1u, 5000000ULL, now));
    ASSERT_TRUE(mesh_hwmp_update_path(&b.hwmp, mac_a, mac_a, 1u, true, 100u, 1u, 5000000ULL, now));

    /* Exchange 70 frames A -> B to wrap 64-entry RMC, plus 2 frames B -> A and broadcast/PMF */
    captured_frame_t first_a_to_b = {0};
    for (int i = 0; i < 70; i++) {
        uint8_t msg[8] = {(uint8_t)i};
        ASSERT_TRUE(openmac_mesh_node_tx_eth(&a, mac_b, mac_a, 0x0800u, msg, sizeof(msg), now));
        ASSERT_EQ_U(cap_a.count, 1u);
        if (i == 0) {
            first_a_to_b = cap_a.frames[0];
        }
        openmac_mesh_node_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 240u, now);
        cap_a.count = 0u;
    }
    ASSERT_EQ_U(rx_b.count, 70u);

    /* Send 2 frames B -> A so B.tx_pn == 2 */
    for (int i = 0; i < 2; i++) {
        uint8_t msg[8] = {(uint8_t)(0x40 + i)};
        ASSERT_TRUE(openmac_mesh_node_tx_eth(&b, mac_a, mac_b, 0x0800u, msg, sizeof(msg), now));
        ASSERT_EQ_U(cap_b.count, 1u);
        openmac_mesh_node_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 240u, now);
        cap_b.count = 0u;
    }

    /* Send 1 broadcast data + 1 broadcast PREQ to advance MGTK/IGTK PNs */
    const uint8_t bcast[6] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    uint8_t bmsg[4] = {1, 2, 3, 4};
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a, bcast, mac_a, 0x0806u, bmsg, sizeof(bmsg), now));
    ASSERT_EQ_U(cap_a.count, 1u);
    openmac_mesh_node_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 240u, now);
    cap_a.count = 0u;
    ASSERT_EQ_U(rx_b.count, 71u);

    ASSERT_TRUE(mesh_hwmp_trigger_preq(&a.hwmp, mac_b, now));
    ASSERT_EQ_U(cap_a.count, 1u);
    openmac_mesh_node_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 240u, now);
    cap_a.count = 0u;

    mesh_peer_t *pb_a = mesh_peering_find_peer(&b.peering, mac_a);
    ASSERT_TRUE(pb_a != NULL);
    pb_a->mgmt_tx_pn = 5u;
    pb_a->mgmt_rx_pn = 7u;
    uint64_t saved_tx_pn = pb_a->tx_pn;
    uint64_t saved_rx_pn0 = pb_a->rx_pn[0];
    uint64_t saved_mgtk_pn0 = pb_a->peer_mgtk_rx_pn[0];
    uint64_t saved_mgtk_mgmt_pn = pb_a->peer_mgtk_rx_mgmt_pn;
    uint64_t saved_igtk_ipn = pb_a->peer_igtk_rx_ipn;
    ASSERT_EQ_U(saved_tx_pn, 2u);
    ASSERT_EQ_U(saved_rx_pn0, 70u);
    ASSERT_EQ_U(saved_mgtk_pn0, 1u);
    ASSERT_EQ_U(saved_mgtk_mgmt_pn, 2u);

    /* Replay captured PEERING_OPEN and PEERING_CONFIRM while ESTAB */
    cap_b.count = 0u;
    openmac_mesh_node_rx_frame(&b, open_a.data, open_a.len, -40, 240u, now);
    openmac_mesh_node_rx_frame(&b, confirm_a.data, confirm_a.len, -40, 240u, now);

    /* All PNs must remain untouched */
    ASSERT_EQ_U(pb_a->tx_pn, saved_tx_pn);
    ASSERT_EQ_U(pb_a->rx_pn[0], saved_rx_pn0);
    ASSERT_EQ_U(pb_a->mgmt_tx_pn, 5u);
    ASSERT_EQ_U(pb_a->mgmt_rx_pn, 7u);
    ASSERT_EQ_U(pb_a->peer_mgtk_rx_pn[0], saved_mgtk_pn0);
    ASSERT_EQ_U(pb_a->peer_mgtk_rx_mgmt_pn, saved_mgtk_mgmt_pn);
    ASSERT_EQ_U(pb_a->peer_igtk_rx_ipn, saved_igtk_ipn);

    /* Next TX from B must use PN = 3 (no nonce reuse) */
    uint8_t bmsg2[8] = {0x99};
    cap_b.count = 0u;
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&b, mac_a, mac_b, 0x0800u, bmsg2, sizeof(bmsg2), now));
    ASSERT_EQ_U(cap_b.count, 1u);
    uint64_t next_tx_pn = 0u;
    ASSERT_TRUE(mesh_ccmp_parse_hdr(cap_b.frames[0].data + 32u, &next_tx_pn, NULL));
    ASSERT_EQ_U(next_tx_pn, 3u);

    /* Replayed first A->B frame (PN=1, already evicted from RMC) MUST still be rejected */
    size_t err_before = b.fwd.stats.rx_decrypt_errors;
    openmac_mesh_node_rx_frame(&b, first_a_to_b.data, first_a_to_b.len, -40, 240u, now);
    ASSERT_EQ_U(rx_b.count, 71u);
    ASSERT_TRUE(b.fwd.stats.rx_decrypt_errors > err_before);

    /* Mismatched local_link_id in PEERING_OPEN while ESTAB must not elicit Confirm or alter state */
    mesh_mac_hdr_t mh;
    size_t hl = 0u;
    ASSERT_TRUE(mesh_frame_parse_hdr(open_a.data, open_a.len, &mh, &hl));
    mesh_self_prot_frame_t sp;
    ASSERT_TRUE(mesh_frame_parse_self_prot(open_a.data + hl, open_a.len - hl, &sp));
    uint8_t bad_open[512];
    mesh_buf_t wb;
    mesh_buf_init_write(&wb, bad_open, sizeof(bad_open));
    sp.mpm.local_link_id ^= 0x00FFu;
    ASSERT_TRUE(mesh_frame_write_hdr(&wb, &mh));
    ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&wb, &sp));
    ASSERT_TRUE(mesh_write_mic_ie(&wb, sp.mic));
    ASSERT_TRUE(mesh_buf_write_bytes(&wb, sp.ampe_cipher_ptr, sp.ampe_cipher_len));
    cap_b.count = 0u;
    openmac_mesh_node_rx_frame(&b, bad_open, wb.len, -40, 240u, now);
    ASSERT_EQ_U(cap_b.count, 0u);
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));

    /* Mismatched peer_nonce in PEERING_OPEN while ESTAB must be rejected with ampe_decrypt_errors */
    mesh_peering_ctx_t *b_pctx = &b.peering;
    uint8_t saved_peer_nonce[MESH_NONCE_LEN];
    memcpy(saved_peer_nonce, pb_a->peer_nonce, MESH_NONCE_LEN);
    pb_a->peer_nonce[0] ^= 0x55u;
    uint32_t ampe_err_before = b_pctx->stats.ampe_decrypt_errors;
    cap_b.count = 0u;
    openmac_mesh_node_rx_frame(&b, open_a.data, open_a.len, -40, 240u, now);
    ASSERT_TRUE(b_pctx->stats.ampe_decrypt_errors > ampe_err_before);
    ASSERT_EQ_U(cap_b.count, 0u);
    memcpy(pb_a->peer_nonce, saved_peer_nonce, MESH_NONCE_LEN);
}

/* 2. Multi-TID QoS CCMP RX replay independence */
static void test_multi_tid_ccmp_rx_replay_independence(void)
{
    const uint8_t mac_a[6] = {0x02, 0x02, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x02, 0x00, 0x00, 0x00, 0x02};
    uint64_t now = 2000000ULL;
    det_rng_t rng_a = {.seed = {0x31}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x32}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    mesh_peering_cfg_t cfg_a = make_node_cfg(mac_a, true, true, true, false);
    mesh_peering_cfg_t cfg_b = make_node_cfg(mac_b, true, true, true, false);
    openmac_mesh_node_t a, b;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    establish_pair(&a, &cap_a, &b, &cap_b, NULL, NULL, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));
    const mesh_peer_t *pb_a = mesh_peering_find_peer_const(&b.peering, mac_a);
    ASSERT_TRUE(pb_a != NULL);

    /* Craft a valid encrypted 4-addr QoS Mesh Data frame on TID 0 with PN=10 */
    uint8_t hdr_buf[32];
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_DATA;
    hdr.subtype = MESH_FC_STYPE_QOS_DATA;
    hdr.to_ds = true;
    hdr.from_ds = true;
    hdr.protected_frame = true;
    hdr.has_addr4 = true;
    hdr.has_qos = true;
    hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT | 0x0000u; /* TID 0 */
    memcpy(hdr.addr1, mac_b, 6u);
    memcpy(hdr.addr2, mac_a, 6u);
    memcpy(hdr.addr3, mac_b, 6u);
    memcpy(hdr.addr4, mac_a, 6u);
    hdr.seq_num = 1u;

    mesh_buf_t hb;
    mesh_buf_init_write(&hb, hdr_buf, sizeof(hdr_buf));
    ASSERT_TRUE(mesh_frame_write_hdr(&hb, &hdr));

    uint8_t plain[32];
    mesh_buf_t pb;
    mesh_buf_init_write(&pb, plain, sizeof(plain));
    mesh_ctrl_t ctrl = {.flags = 0u, .ae_mode = 0u, .ttl = 31u, .seqno = 100u};
    ASSERT_TRUE(mesh_write_mesh_ctrl(&pb, &ctrl));
    ASSERT_TRUE(mesh_write_llc_snap(&pb, 0x0800u));
    const uint8_t payload[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    ASSERT_TRUE(mesh_buf_write_bytes(&pb, payload, sizeof(payload)));

    uint8_t enc_tid0[128];
    size_t enc_tid0_len = 0u;
    ASSERT_TRUE(mesh_ccmp_encrypt_frame(pb_a->mtk, 10ULL, 0u, hdr_buf, hb.len,
                                        plain, pb.len, enc_tid0, sizeof(enc_tid0), &enc_tid0_len) == MESH_CRYPTO_OK);

    openmac_mesh_node_rx_frame(&b, enc_tid0, enc_tid0_len, -40, 240u, now);
    ASSERT_EQ_U(rx_b.count, 1u);
    ASSERT_EQ_U(pb_a->rx_pn[0], 10ULL);

    /* Now send a valid encrypted frame on TID 6 with PN=1 (must succeed!) */
    hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT | 0x0006u; /* TID 6 */
    hdr.seq_num = 2u;
    mesh_buf_init_write(&hb, hdr_buf, sizeof(hdr_buf));
    ASSERT_TRUE(mesh_frame_write_hdr(&hb, &hdr));

    mesh_buf_init_write(&pb, plain, sizeof(plain));
    ctrl.seqno = 101u;
    ASSERT_TRUE(mesh_write_mesh_ctrl(&pb, &ctrl));
    ASSERT_TRUE(mesh_write_llc_snap(&pb, 0x0800u));
    ASSERT_TRUE(mesh_buf_write_bytes(&pb, payload, sizeof(payload)));

    uint8_t enc_tid6[128];
    size_t enc_tid6_len = 0u;
    ASSERT_TRUE(mesh_ccmp_encrypt_frame(pb_a->mtk, 1ULL, 0u, hdr_buf, hb.len,
                                        plain, pb.len, enc_tid6, sizeof(enc_tid6), &enc_tid6_len) == MESH_CRYPTO_OK);

    openmac_mesh_node_rx_frame(&b, enc_tid6, enc_tid6_len, -40, 240u, now);
    ASSERT_EQ_U(rx_b.count, 2u);
    ASSERT_EQ_U(pb_a->rx_pn[6], 1ULL);
    ASSERT_EQ_U(pb_a->rx_pn[0], 10ULL);

    /* Replaying TID 6 frame (PN=1 <= rx_pn[6]) with new mesh_seqno must be rejected as CCMP replay */
    mesh_buf_init_write(&pb, plain, sizeof(plain));
    ctrl.seqno = 102u;
    ASSERT_TRUE(mesh_write_mesh_ctrl(&pb, &ctrl));
    ASSERT_TRUE(mesh_write_llc_snap(&pb, 0x0800u));
    ASSERT_TRUE(mesh_buf_write_bytes(&pb, payload, sizeof(payload)));
    ASSERT_TRUE(mesh_ccmp_encrypt_frame(pb_a->mtk, 1ULL, 0u, hdr_buf, hb.len,
                                        plain, pb.len, enc_tid6, sizeof(enc_tid6), &enc_tid6_len) == MESH_CRYPTO_OK);
    uint32_t dec_err_before = b.fwd.stats.rx_decrypt_errors;
    openmac_mesh_node_rx_frame(&b, enc_tid6, enc_tid6_len, -40, 240u, now);
    ASSERT_EQ_U(rx_b.count, 2u);
    ASSERT_EQ_U(b.fwd.stats.rx_decrypt_errors, dec_err_before + 1u);
}

/* 3. Beacon RSNXE (H2E bit 5 = 0x20) + H2E anti-clogging EID 255 / ExtID 93 */
static void test_beacon_rsnxe_and_h2e_anti_clogging(void)
{
    const uint8_t mac_a[6] = {0x02, 0x03, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x03, 0x00, 0x00, 0x00, 0x02};
    uint64_t now = 3000000ULL;
    det_rng_t rng_a = {.seed = {0x41}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x42}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    /* 3a. Beacon RSNXE present when sae_enabled && h2e_enabled, absent when h2e_enabled=false */
    mesh_peering_cfg_t cfg_h2e = make_node_cfg(mac_a, true, true, true, true);
    openmac_mesh_node_t a;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_h2e, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&a.peering, now));
    ASSERT_EQ_U(cap_a.count, 1u);

    mesh_mac_hdr_t mh;
    size_t hl = 0u;
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_a.frames[0].data, cap_a.frames[0].len, &mh, &hl));
    mesh_beacon_t bcn;
    ASSERT_TRUE(mesh_frame_parse_beacon(cap_a.frames[0].data + hl, cap_a.frames[0].len - hl, &bcn));
    ASSERT_TRUE(bcn.has_rsnx);
    ASSERT_EQ_U(bcn.rsnx_len, 1u);
    ASSERT_TRUE((bcn.rsnx_caps[0] & 0x20u) != 0u);

    /* Verify RSNXE absent when h2e_enabled == false */
    mesh_peering_cfg_t cfg_hp = make_node_cfg(mac_b, true, false, true, false);
    openmac_mesh_node_t b;
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_hp, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&b.peering, now));
    ASSERT_EQ_U(cap_b.count, 1u);
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_b.frames[0].data, cap_b.frames[0].len, &mh, &hl));
    ASSERT_TRUE(mesh_frame_parse_beacon(cap_b.frames[0].data + hl, cap_b.frames[0].len - hl, &bcn));
    ASSERT_FALSE(bcn.has_rsnx);

    /* 3b. H2E anti-clogging: A has anti_clogging_enabled=true; B initiates H2E -> status 76 -> EID 255/93 retry */
    cap_a.count = 0u;
    cap_b.count = 0u;
    cfg_hp.h2e_enabled = true;
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_hp, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    ASSERT_TRUE(mesh_peering_initiate(&b.peering, mac_a, now));
    ASSERT_EQ_U(cap_b.count, 1u);
    /* Deliver B's initial H2E Commit to A */
    openmac_mesh_node_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 60u, now);
    cap_b.count = 0u;

    /* A must reply with status 76 anti-clogging token request */
    ASSERT_EQ_U(cap_a.count, 1u);
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_a.frames[0].data, cap_a.frames[0].len, &mh, &hl));
    uint16_t auth_seq = 0u;
    mesh_sae_commit_t cmt;
    ASSERT_TRUE(mesh_frame_parse_sae_auth(cap_a.frames[0].data + hl, cap_a.frames[0].len - hl,
                                          &auth_seq, &cmt, NULL));
    ASSERT_EQ_U(auth_seq, MESH_SAE_SEQ_COMMIT);
    ASSERT_EQ_U(cmt.status_code, MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ);
    ASSERT_TRUE(cmt.has_token && cmt.token_len == 32u);

    /* Deliver status 76 challenge to B; B must re-emit H2E Commit with EID 255 / ExtID 93 token container */
    openmac_mesh_node_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 60u, now);
    cap_a.count = 0u;
    ASSERT_EQ_U(cap_b.count, 1u);
    const uint8_t *retry_frame = cap_b.frames[0].data;
    size_t retry_len = cap_b.frames[0].len;
    ASSERT_TRUE(mesh_frame_parse_hdr(retry_frame, retry_len, &mh, &hl));
    ASSERT_TRUE(mesh_frame_parse_sae_auth(retry_frame + hl, retry_len - hl, &auth_seq, &cmt, NULL));
    ASSERT_EQ_U(cmt.status_code, MESH_STATUS_SAE_HASH_TO_ELEMENT);
    ASSERT_TRUE(cmt.is_h2e && cmt.has_token && cmt.token_len == 32u);
    /* Verify wire encoding uses EID 255 / ExtID 93 right after scalar(32)+elem(64) */
    size_t ext_off = hl + 6u + 2u + MESH_SAE_P256_SCALAR_LEN + MESH_SAE_P256_ELEMENT_LEN;
    ASSERT_TRUE(retry_len >= ext_off + 3u + 32u);
    ASSERT_EQ_U(retry_frame[ext_off], MESH_EID_EXTENSION);
    ASSERT_EQ_U(retry_frame[ext_off + 1u], 1u + 32u);
    ASSERT_EQ_U(retry_frame[ext_off + 2u], MESH_EID_EXT_ANTI_CLOGGING_TOKEN);

    /* Complete handshake and verify ESTAB */
    for (int r = 0; r < 12; r++) {
        if (cap_b.count > 0u) {
            tx_capture_t snap = cap_b;
            cap_b.count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                openmac_mesh_node_rx_frame(&a, snap.frames[i].data, snap.frames[i].len, -40, 60u, now);
            }
        }
        if (cap_a.count > 0u) {
            tx_capture_t snap = cap_a;
            cap_a.count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                openmac_mesh_node_rx_frame(&b, snap.frames[i].data, snap.frames[i].len, -40, 60u, now);
            }
        }
        now += 10000ULL;
    }
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));
}

/* 4. Unicast proxied TX uses AE=2 (MESH_CTRL_AE_2ADDR, never AE=1) */
static void test_unicast_proxy_tx_uses_ae2(void)
{
    const uint8_t mac_a[6] = {0x02, 0x04, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x04, 0x00, 0x00, 0x00, 0x02};
    const uint8_t ext_a[6] = {0x06, 0xAA, 0x00, 0x00, 0x00, 0x10};
    const uint8_t ext_b[6] = {0x06, 0xBB, 0x00, 0x00, 0x00, 0x20};
    uint64_t now = 4000000ULL;
    det_rng_t rng_a = {.seed = {0x51}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x52}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    mesh_peering_cfg_t cfg_a = make_node_cfg(mac_a, false, false, false, false);
    mesh_peering_cfg_t cfg_b = make_node_cfg(mac_b, false, false, false, false);
    openmac_mesh_node_t a, b;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    establish_pair(&a, &cap_a, &b, &cap_b, NULL, NULL, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, mac_b, mac_b, 1u, true, 100u, 1u, 5000000ULL, now));

    /* Case 4a: ext_a -> mac_b (non-local src, direct mesh dst) MUST use AE=2 */
    const uint8_t payload[6] = {1, 2, 3, 4, 5, 6};
    cap_a.count = 0u;
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a, mac_b, ext_a, 0x0800u, payload, sizeof(payload), now));
    ASSERT_EQ_U(cap_a.count, 1u);

    mesh_mac_hdr_t mh;
    size_t hl = 0u;
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_a.frames[0].data, cap_a.frames[0].len, &mh, &hl));
    mesh_buf_t pb;
    mesh_buf_init_read(&pb, cap_a.frames[0].data + hl, cap_a.frames[0].len - hl);
    mesh_ctrl_t ctrl;
    ASSERT_TRUE(mesh_parse_mesh_ctrl(&pb, &ctrl));
    ASSERT_EQ_U(ctrl.ae_mode, MESH_CTRL_AE_2ADDR);
    ASSERT_MEM_EQ(ctrl.addr5, mac_b, 6u);
    ASSERT_MEM_EQ(ctrl.addr6, ext_a, 6u);

    openmac_mesh_node_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 240u, now);
    ASSERT_EQ_U(rx_b.count, 1u);
    ASSERT_MEM_EQ(rx_b.dst, mac_b, 6u);
    ASSERT_MEM_EQ(rx_b.src, ext_a, 6u);

    /* Case 4b: mac_a -> ext_b (local src, proxied dst behind mac_b) MUST also use AE=2 */
    ASSERT_TRUE(mesh_fwd_proxy_set(&a.fwd, ext_b, mac_b, now));
    cap_a.count = 0u;
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a, ext_b, mac_a, 0x0800u, payload, sizeof(payload), now));
    ASSERT_EQ_U(cap_a.count, 1u);
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_a.frames[0].data, cap_a.frames[0].len, &mh, &hl));
    mesh_buf_init_read(&pb, cap_a.frames[0].data + hl, cap_a.frames[0].len - hl);
    ASSERT_TRUE(mesh_parse_mesh_ctrl(&pb, &ctrl));
    ASSERT_EQ_U(ctrl.ae_mode, MESH_CTRL_AE_2ADDR);
    ASSERT_MEM_EQ(ctrl.addr5, ext_b, 6u);
    ASSERT_MEM_EQ(ctrl.addr6, mac_a, 6u);
}

/* 5. IDLE / SAE_NOTHING peer slot timeout reaping & table-full eviction */
static void test_idle_peer_slot_reaping_and_eviction(void)
{
    const uint8_t own_mac[6] = {0x02, 0x05, 0x00, 0x00, 0x00, 0x01};
    uint64_t now = 5000000ULL;
    det_rng_t rng = {.seed = {0x61}, .counter = 1u};
    tx_capture_t cap = {0};
    rx_eth_log_t rx = {0};

    mesh_peering_cfg_t cfg = make_node_cfg(own_mac, true, true, true, false);
    openmac_mesh_node_t node;
    ASSERT_TRUE(openmac_mesh_node_init(&node, &cfg, det_rng_cb, &rng,
                                       cap_tx_cb, &cap, rx_eth_cb, &rx, NULL, NULL, now));

    /* Fill all 16 peer slots with IDLE/SAE_NOTHING entries (non-accepting beacons) */
    for (uint8_t i = 1u; i <= MESH_MAX_PEERS; i++) {
        const uint8_t pmac[6] = {0x02, 0x55, 0x00, 0x00, 0x00, i};
        mesh_beacon_t bcn;
        memset(&bcn, 0, sizeof(bcn));
        bcn.beacon_interval = 100u;
        bcn.capability = MESH_CAP_PRIVACY;
        bcn.has_ds_params = true;
        bcn.channel = cfg.channel;
        bcn.has_rsn = true;
        bcn.rsn.version = 1u;
        bcn.rsn.group_cipher = MESH_CIPHER_CCMP_128;
        bcn.rsn.pairwise_count = 1u;
        bcn.rsn.pairwise_ciphers[0] = MESH_CIPHER_CCMP_128;
        bcn.rsn.akm_count = 1u;
        bcn.rsn.akm_suites[0] = MESH_AKM_SAE;
        bcn.rsn.has_caps = true;
        bcn.rsn.rsn_caps = MESH_RSN_CAP_MFPC | MESH_RSN_CAP_MFPR;
        bcn.rsn.has_group_mgmt = true;
        bcn.rsn.group_mgmt_cipher = MESH_CIPHER_BIP_CMAC_128;
        bcn.has_mesh_id = true;
        bcn.mesh_id.len = cfg.mesh_id_len;
        memcpy(bcn.mesh_id.mesh_id, cfg.mesh_id, cfg.mesh_id_len);
        bcn.has_mesh_config = true;
        bcn.mesh_config.path_sel_proto = MESH_CFG_PATH_SEL_HWMP;
        bcn.mesh_config.path_sel_metric = MESH_CFG_METRIC_AIRTIME;
        bcn.mesh_config.auth_proto = MESH_CFG_AUTH_SAE;
        bcn.mesh_config.capability = 0u; /* Not accepting peerings -> stays SAE_NOTHING + MPM_IDLE */

        uint8_t frame[256];
        mesh_buf_t fb;
        mesh_buf_init_write(&fb, frame, sizeof(frame));
        ASSERT_TRUE(mesh_frame_build_beacon(&fb, false, (const uint8_t *)"\xFF\xFF\xFF\xFF\xFF\xFF",
                                            pmac, i, &bcn));
        openmac_mesh_node_rx_frame(&node, frame, fb.len, -50, 60u, now + (uint64_t)i * 1000ULL);
        ASSERT_TRUE(mesh_peering_find_peer(&node.peering, pmac) != NULL);
    }

    /* 17th peer initiation MUST evict oldest IDLE/SAE_NOTHING slot (0x01) */
    const uint8_t peer17[6] = {0x02, 0x55, 0x00, 0x00, 0x00, 17u};
    const uint8_t peer1[6] = {0x02, 0x55, 0x00, 0x00, 0x00, 1u};
    ASSERT_TRUE(mesh_peering_initiate(&node.peering, peer17, now + 50000ULL));
    ASSERT_TRUE(mesh_peering_find_peer(&node.peering, peer17) != NULL);
    ASSERT_TRUE(mesh_peering_find_peer(&node.peering, peer1) == NULL);

    /* Advance past MESH_MPM_HOLDING_US: remaining IDLE/SAE_NOTHING slots (2..16) are reaped */
    now += MESH_MPM_HOLDING_US + 100000ULL;
    openmac_mesh_node_tick(&node, now);
    for (uint8_t i = 2u; i <= MESH_MAX_PEERS; i++) {
        const uint8_t pmac[6] = {0x02, 0x55, 0x00, 0x00, 0x00, i};
        ASSERT_TRUE(mesh_peering_find_peer(&node.peering, pmac) == NULL);
    }
}

/* 6. Pre-Confirm spoofed SAE Commit does NOT tear down ESTAB; valid re-auth transitions cleanly */
static void test_pre_confirm_sae_dos_and_valid_reauth(void)
{
    const uint8_t mac_a[6] = {0x02, 0x06, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x06, 0x00, 0x00, 0x00, 0x02};
    uint64_t now = 6000000ULL;
    det_rng_t rng_a = {.seed = {0x71}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x72}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    mesh_peering_cfg_t cfg_a = make_node_cfg(mac_a, true, true, true, false);
    mesh_peering_cfg_t cfg_b = make_node_cfg(mac_b, true, true, true, false);
    openmac_mesh_node_t a, b;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    establish_pair(&a, &cap_a, &b, &cap_b, NULL, NULL, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, mac_b, mac_b, 1u, true, 100u, 1u, 5000000ULL, now));
    uint8_t saved_mtk[MESH_AMPE_MTK_LEN];
    memcpy(saved_mtk, mesh_peering_find_peer_const(&a.peering, mac_b)->mtk, MESH_AMPE_MTK_LEN);

    /* 6a. Attacker with wrong passphrase sends spoofed SAE Commit + Confirm -> ESTAB & MTK & HWMP must survive */
    det_rng_t rng_atk = {.seed = {0x99}, .counter = 1u};
    mesh_sae_ctx_t atk;
    mesh_sae_init(&atk);
    mesh_sae_commit_t atk_cmt;
    ASSERT_EQ_U(mesh_sae_prepare_commit(&atk, mac_b, mac_a,
                                        (const uint8_t *)"wrong-passphrase", 16u,
                                        cfg_a.mesh_id, cfg_a.mesh_id_len,
                                        true, det_rng_cb, &rng_atk, &atk_cmt),
                MESH_CRYPTO_OK);
    uint8_t spoof[320];
    mesh_buf_t sb;
    mesh_buf_init_write(&sb, spoof, sizeof(spoof));
    ASSERT_TRUE(mesh_frame_build_sae_commit(&sb, mac_a, mac_b, 50u, &atk_cmt));
    cap_a.count = 0u;
    openmac_mesh_node_rx_frame(&a, spoof, sb.len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_hwmp_lookup(&a.hwmp, mac_b, now) != NULL);
    ASSERT_MEM_EQ(mesh_peering_find_peer_const(&a.peering, mac_b)->mtk, saved_mtk, MESH_AMPE_MTK_LEN);

    /* Deliver A's reauth Commit to attacker, then attacker sends bogus Confirm -> rejected, ESTAB preserved */
    ASSERT_TRUE(cap_a.count >= 1u);
    mesh_mac_hdr_t mh;
    size_t hl = 0u;
    ASSERT_TRUE(mesh_frame_parse_hdr(cap_a.frames[0].data, cap_a.frames[0].len, &mh, &hl));
    uint16_t auth_seq = 0u;
    mesh_sae_commit_t a_reauth_cmt;
    ASSERT_TRUE(mesh_frame_parse_sae_auth(cap_a.frames[0].data + hl, cap_a.frames[0].len - hl,
                                          &auth_seq, &a_reauth_cmt, NULL));
    int err = 0;
    ASSERT_EQ_U(mesh_sae_process_commit(&atk, &a_reauth_cmt, det_rng_cb, &rng_atk, &err), MESH_STATUS_SUCCESS);
    mesh_sae_confirm_t atk_cfm;
    ASSERT_EQ_U(mesh_sae_build_confirm(&atk, false, &atk_cfm), MESH_CRYPTO_OK);
    mesh_buf_init_write(&sb, spoof, sizeof(spoof));
    ASSERT_TRUE(mesh_frame_build_sae_confirm(&sb, mac_a, mac_b, 51u, &atk_cfm));
    cap_a.count = 0u;
    openmac_mesh_node_rx_frame(&a, spoof, sb.len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_hwmp_lookup(&a.hwmp, mac_b, now) != NULL);
    ASSERT_MEM_EQ(mesh_peering_find_peer_const(&a.peering, mac_b)->mtk, saved_mtk, MESH_AMPE_MTK_LEN);
    ASSERT_TRUE(a.peering.stats.sae_auth_failures >= 1u);

    /* 6b. Legitimate reboot of B (fresh init with same passphrase) re-establishes ESTAB cleanly */
    cap_b.count = 0u;
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));
    establish_pair(&b, &cap_b, &a, &cap_a, NULL, NULL, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));
    ASSERT_MEM_EQ(mesh_peering_find_peer_const(&a.peering, mac_b)->mtk,
                mesh_peering_find_peer_const(&b.peering, mac_a)->mtk,
                MESH_AMPE_MTK_LEN);
}

/* 7. Broadcast PMF enforcement (Deauth + HWMP + AMPE missing IGTK) */
static void test_broadcast_pmf_enforcement(void)
{
    const uint8_t mac_a[6] = {0x02, 0x07, 0x00, 0x00, 0x00, 0x01};
    const uint8_t mac_b[6] = {0x02, 0x07, 0x00, 0x00, 0x00, 0x02};
    const uint8_t bcast[6] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
    uint64_t now = 7000000ULL;
    det_rng_t rng_a = {.seed = {0x81}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x82}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    rx_eth_log_t rx_a = {0}, rx_b = {0};

    mesh_peering_cfg_t cfg_a = make_node_cfg(mac_a, true, true, true, false);
    mesh_peering_cfg_t cfg_b = make_node_cfg(mac_b, true, true, true, false);
    openmac_mesh_node_t a, b;
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));

    /* 7a. AMPE PEERING_OPEN with MFPC=1 (PMF negotiated) but missing IGTK KDE MUST be rejected */
    ASSERT_TRUE(mesh_peering_initiate(&a.peering, mac_b, now));
    for (int r = 0; r < 6; r++) {
        if (cap_a.count > 0u) {
            tx_capture_t snap = cap_a;
            cap_a.count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                mesh_mac_hdr_t mh;
                size_t hl = 0u;
                if (mesh_frame_parse_hdr(snap.frames[i].data, snap.frames[i].len, &mh, &hl) &&
                    mh.subtype == MESH_FC_STYPE_ACTION) {
                    /* Intercept A's PEERING_OPEN and re-sign AMPE without IGTK */
                    mesh_self_prot_frame_t sp;
                    ASSERT_TRUE(mesh_frame_parse_self_prot(snap.frames[i].data + hl, snap.frames[i].len - hl, &sp));
                    const mesh_peer_t *pa_b = mesh_peering_find_peer_const(&a.peering, mac_b);
                    ASSERT_TRUE(pa_b != NULL && pa_b->has_aek);
                    uint8_t forged[512];
                    mesh_buf_t fb;
                    mesh_buf_init_write(&fb, forged, sizeof(forged));
                    ASSERT_TRUE(mesh_frame_write_hdr(&fb, &mh));
                    ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&fb, &sp));
                    mesh_ampe_ie_t ampe = {0};
                    ampe.selected_pairwise_cipher = MESH_CIPHER_CCMP_128;
                    memcpy(ampe.local_nonce, pa_b->local_nonce, MESH_NONCE_LEN);
                    ampe.has_mgtk = true;
                    memcpy(ampe.mgtk, a.peering.own_mgtk, MESH_KEY_128_LEN);
                    ampe.key_expiration = 0xFFFFFFFFu;
                    ampe.has_igtk = false; /* Omitted! */
                    uint8_t ap[130];
                    mesh_buf_t ab;
                    mesh_buf_init_write(&ab, ap + 2u, sizeof(ap) - 2u);
                    ASSERT_TRUE(mesh_write_ampe_body(&ab, &ampe));
                    ap[0] = MESH_EID_AMPE;
                    ap[1] = (uint8_t)ab.len;
                    size_t ap_len = 2u + ab.len;
                    const uint8_t *ad_addr[3] = {mh.addr2, mh.addr1, forged + 24u};
                    const size_t ad_len[3] = {6u, 6u, fb.len - 24u};
                    uint8_t siv[16u + 130u];
                    ASSERT_EQ_U(mesh_aes_siv_encrypt(pa_b->aek, MESH_AMPE_AEK_LEN, ap, ap_len, 3u, ad_addr, ad_len, siv), MESH_CRYPTO_OK);
                    ASSERT_TRUE(mesh_write_mic_ie(&fb, siv));
                    ASSERT_TRUE(mesh_buf_write_bytes(&fb, siv + 16u, ap_len));
                    uint32_t err_before = b.peering.stats.ampe_decrypt_errors;
                    openmac_mesh_node_rx_frame(&b, forged, fb.len, -40, 240u, now);
                    ASSERT_EQ_U(b.peering.stats.ampe_decrypt_errors, err_before + 1u);
                    ASSERT_FALSE(mesh_peering_is_estab(&b.peering, mac_a));
                    continue;
                }
                openmac_mesh_node_rx_frame(&b, snap.frames[i].data, snap.frames[i].len, -40, 240u, now);
            }
        }
        if (cap_b.count > 0u) {
            tx_capture_t snap = cap_b;
            cap_b.count = 0u;
            for (size_t i = 0u; i < snap.count; i++) {
                openmac_mesh_node_rx_frame(&a, snap.frames[i].data, snap.frames[i].len, -40, 240u, now);
            }
        }
        now += 10000ULL;
    }

    /* 7b. Cleanly establish A <-> B with PMF, then test broadcast Deauth & PREQ enforcement */
    ASSERT_TRUE(openmac_mesh_node_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                       cap_tx_cb, &cap_a, rx_eth_cb, &rx_a, NULL, NULL, now));
    ASSERT_TRUE(openmac_mesh_node_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                       cap_tx_cb, &cap_b, rx_eth_cb, &rx_b, NULL, NULL, now));
    cap_a.count = 0u;
    cap_b.count = 0u;
    establish_pair(&a, &cap_a, &b, &cap_b, NULL, NULL, &now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, mac_a));

    /* Unauthenticated broadcast Deauth without MMIE must be rejected */
    uint8_t deauth[64];
    mesh_buf_t db;
    mesh_buf_init_write(&db, deauth, sizeof(deauth));
    ASSERT_TRUE(mesh_frame_build_deauth(&db, bcast, mac_b, 10u, MESH_REASON_UNSPECIFIED));
    uint32_t pmf_err_before = a.peering.stats.pmf_decrypt_errors;
    openmac_mesh_node_rx_frame(&a, deauth, db.len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_EQ_U(a.peering.stats.pmf_decrypt_errors, pmf_err_before + 1u);

    /* Unauthenticated broadcast PREQ without MMIE must be rejected */
    mesh_preq_ie_t preq = {0};
    preq.ttl = 31u;
    preq.preq_id = 99u;
    memcpy(preq.orig_addr, mac_b, 6u);
    preq.orig_hwmp_seqno = 5u;
    preq.lifetime = 5000u;
    preq.target_count = 1u;
    memcpy(preq.targets[0].target_addr, mac_a, 6u);
    uint8_t preq_frame[256];
    mesh_buf_t pqb;
    mesh_buf_init_write(&pqb, preq_frame, sizeof(preq_frame));
    ASSERT_TRUE(mesh_frame_build_preq(&pqb, bcast, mac_b, 11u, &preq));
    uint32_t hwmp_pmf_before = a.hwmp.stats.pmf_errors;
    openmac_mesh_node_rx_frame(&a, preq_frame, pqb.len, -40, 60u, now);
    ASSERT_EQ_U(a.hwmp.stats.pmf_errors, hwmp_pmf_before + 1u);
    ASSERT_EQ_U(a.hwmp.stats.preq_rx, 0u);

    /* Even if peer_igtk were cleared defensively, broadcast Deauth & PREQ still fail closed */
    mesh_peer_t *pa_b = mesh_peering_find_peer(&a.peering, mac_b);
    ASSERT_TRUE(pa_b != NULL);
    pa_b->has_peer_igtk = false;
    openmac_mesh_node_rx_frame(&a, deauth, db.len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, mac_b));
    ASSERT_EQ_U(a.peering.stats.pmf_decrypt_errors, pmf_err_before + 2u);
    openmac_mesh_node_rx_frame(&a, preq_frame, pqb.len, -40, 60u, now);
    ASSERT_EQ_U(a.hwmp.stats.pmf_errors, hwmp_pmf_before + 2u);
}

int main(void)
{
    test_estab_ampe_replay_preserves_pns_and_rejects_mismatch();
    test_multi_tid_ccmp_rx_replay_independence();
    test_beacon_rsnxe_and_h2e_anti_clogging();
    test_unicast_proxy_tx_uses_ae2();
    test_idle_peer_slot_reaping_and_eviction();
    test_pre_confirm_sae_dos_and_valid_reauth();
    test_broadcast_pmf_enforcement();

    if (g_failures != 0) {
        fprintf(stderr, "test_challenger_regression: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_challenger_regression: all 7 regression suites passed\n");
    return 0;
}
