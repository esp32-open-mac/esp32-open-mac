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
    size_t off = 0;
    while (off < len) {
        uint8_t input[36];
        memcpy(input, r->seed, 32);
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

#define TX_CAP_MAX 64u

typedef struct {
    uint8_t data[1800];
    size_t len;
    uint32_t rate;
    bool is_encrypted;
} cap_pkt_t;

typedef struct {
    cap_pkt_t pkts[TX_CAP_MAX];
    size_t count;
} tx_cap_t;

static bool cap_tx_cb(void *ctx, const uint8_t *frame, size_t len,
                      uint32_t rate, bool is_encrypted)
{
    tx_cap_t *cap = (tx_cap_t *)ctx;
    if (!cap || cap->count >= TX_CAP_MAX || len > sizeof(cap->pkts[0].data)) {
        return false;
    }
    cap_pkt_t *p = &cap->pkts[cap->count++];
    memcpy(p->data, frame, len);
    p->len = len;
    p->rate = rate;
    p->is_encrypted = is_encrypted;
    return true;
}

typedef struct {
    uint32_t count;
    uint8_t dst[8][MESH_MAC_ADDR_LEN];
    uint8_t next_hop[8][MESH_MAC_ADDR_LEN];
    uint8_t payload[8][64];
    size_t payload_len[8];
} flush_log_t;

static void test_flush_cb(void *ctx,
                          const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                          const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                          uint16_t ethertype,
                          const uint8_t *payload,
                          size_t payload_len,
                          const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                          uint64_t now_us)
{
    (void)src_mac;
    (void)ethertype;
    (void)now_us;
    flush_log_t *log = (flush_log_t *)ctx;
    if (log->count < 8u) {
        size_t idx = log->count;
        memcpy(log->dst[idx], dst_mac, MESH_MAC_ADDR_LEN);
        memcpy(log->next_hop[idx], next_hop, MESH_MAC_ADDR_LEN);
        size_t cp = (payload_len > sizeof(log->payload[idx])) ? sizeof(log->payload[idx]) : payload_len;
        memcpy(log->payload[idx], payload, cp);
        log->payload_len[idx] = payload_len;
    }
    log->count++;
}

static void noop_rx_eth(void *ctx, const uint8_t dst[6], const uint8_t src[6],
                        uint16_t et, const uint8_t *p, size_t len, uint64_t now)
{
    (void)ctx; (void)dst; (void)src; (void)et; (void)p; (void)len; (void)now;
}

static const uint8_t MAC_A[MESH_MAC_ADDR_LEN] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x01};
static const uint8_t MAC_B[MESH_MAC_ADDR_LEN] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x02};
static const uint8_t MAC_C[MESH_MAC_ADDR_LEN] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x03};
static const uint8_t MAC_D[MESH_MAC_ADDR_LEN] = {0x02, 0x10, 0x00, 0x00, 0x00, 0x04};

typedef struct {
    mesh_peering_ctx_t peering;
    mesh_hwmp_ctx_t hwmp;
    tx_cap_t cap;
    det_rng_t rng;
    flush_log_t flush;
} test_node_t;

static void init_test_node(test_node_t *n, const uint8_t mac[6], uint8_t seed, uint64_t now)
{
    memset(n, 0, sizeof(*n));
    n->rng.seed[0] = seed;
    n->rng.counter = 1u;

    mesh_peering_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.own_mac, mac, 6);
    const char *mid = "hwmp-mesh";
    cfg.mesh_id_len = (uint8_t)strlen(mid);
    memcpy(cfg.mesh_id, mid, cfg.mesh_id_len);
    cfg.channel = 6u;
    cfg.beacon_interval_tu = 100u;
    cfg.sae_enabled = true;
    cfg.h2e_enabled = true;
    cfg.pmf_enabled = true;
    cfg.pmf_required = true;
    const char *pass = "hwmp-secret-pass";
    cfg.passphrase_len = strlen(pass);
    memcpy(cfg.passphrase, pass, cfg.passphrase_len);
    cfg.mgmt_rate = MESH_PHY_RATE_6M;
    cfg.bcast_rate = MESH_PHY_RATE_6M;
    cfg.data_rate = MESH_PHY_RATE_24M;

    mesh_peering_init(&n->peering, &cfg, det_rng_cb, &n->rng,
                      cap_tx_cb, &n->cap, NULL, NULL, now);
    mesh_hwmp_init(&n->hwmp, &n->peering, cap_tx_cb, &n->cap,
                   test_flush_cb, &n->flush);
}

static bool is_bcast_addr(const uint8_t addr[6])
{
    static const uint8_t ff[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    return memcmp(addr, ff, 6) == 0;
}

static bool frame_addressed_to(const uint8_t *frame, size_t len, const uint8_t mac[6])
{
    if (len < 24u) {
        return false;
    }
    return is_bcast_addr(frame + 4) || (memcmp(frame + 4, mac, 6) == 0);
}

/* Linear topology A <-> B <-> C (no direct A <-> C RF path) */
static void pump_linear_3(test_node_t *a, test_node_t *b, test_node_t *c,
                          uint64_t *now, size_t max_rounds)
{
    for (size_t r = 0; r < max_rounds; r++) {
        bool prog = false;
        tx_cap_t sa = a->cap; a->cap.count = 0u;
        tx_cap_t sb = b->cap; b->cap.count = 0u;
        tx_cap_t sc = c->cap; c->cap.count = 0u;

        for (size_t i = 0; i < sa.count; i++) {
            if (frame_addressed_to(sa.pkts[i].data, sa.pkts[i].len, MAC_B)) {
                uint8_t fc_type = (uint8_t)((sa.pkts[i].data[0] >> 2) & 0x03u);
                uint8_t fc_stype = (uint8_t)((sa.pkts[i].data[0] >> 4) & 0x0Fu);
                if (fc_type == MESH_FC_TYPE_MGMT && fc_stype == MESH_FC_STYPE_ACTION) {
                    mesh_hwmp_rx_frame(&b->hwmp, sa.pkts[i].data, sa.pkts[i].len, *now);
                }
                mesh_peering_rx_frame(&b->peering, sa.pkts[i].data, sa.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        for (size_t i = 0; i < sb.count; i++) {
            uint8_t fc_type = (uint8_t)((sb.pkts[i].data[0] >> 2) & 0x03u);
            uint8_t fc_stype = (uint8_t)((sb.pkts[i].data[0] >> 4) & 0x0Fu);
            if (frame_addressed_to(sb.pkts[i].data, sb.pkts[i].len, MAC_A)) {
                if (fc_type == MESH_FC_TYPE_MGMT && fc_stype == MESH_FC_STYPE_ACTION) {
                    mesh_hwmp_rx_frame(&a->hwmp, sb.pkts[i].data, sb.pkts[i].len, *now);
                }
                mesh_peering_rx_frame(&a->peering, sb.pkts[i].data, sb.pkts[i].len, -40, 240u, *now);
            }
            if (frame_addressed_to(sb.pkts[i].data, sb.pkts[i].len, MAC_C)) {
                if (fc_type == MESH_FC_TYPE_MGMT && fc_stype == MESH_FC_STYPE_ACTION) {
                    mesh_hwmp_rx_frame(&c->hwmp, sb.pkts[i].data, sb.pkts[i].len, *now);
                }
                mesh_peering_rx_frame(&c->peering, sb.pkts[i].data, sb.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        for (size_t i = 0; i < sc.count; i++) {
            if (frame_addressed_to(sc.pkts[i].data, sc.pkts[i].len, MAC_B)) {
                uint8_t fc_type = (uint8_t)((sc.pkts[i].data[0] >> 2) & 0x03u);
                uint8_t fc_stype = (uint8_t)((sc.pkts[i].data[0] >> 4) & 0x0Fu);
                if (fc_type == MESH_FC_TYPE_MGMT && fc_stype == MESH_FC_STYPE_ACTION) {
                    mesh_hwmp_rx_frame(&b->hwmp, sc.pkts[i].data, sc.pkts[i].len, *now);
                }
                mesh_peering_rx_frame(&b->peering, sc.pkts[i].data, sc.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        if (!prog) {
            break;
        }
        *now += 5000ULL;
    }
}

static void test_multihop_preq_prep_flush_and_perr(void)
{
    uint64_t now = 1000000ULL;
    test_node_t a, b, c;
    init_test_node(&a, MAC_A, 0x11u, now);
    init_test_node(&b, MAC_B, 0x22u, now);
    init_test_node(&c, MAC_C, 0x33u, now);

    /* Establish A <-> B and B <-> C (no direct A <-> C peering) */
    ASSERT_TRUE(mesh_peering_initiate(&a.peering, MAC_B, now));
    ASSERT_TRUE(mesh_peering_initiate(&b.peering, MAC_C, now));
    pump_linear_3(&a, &b, &c, &now, 20u);

    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, MAC_A));
    ASSERT_TRUE(mesh_peering_is_estab(&b.peering, MAC_C));
    ASSERT_TRUE(mesh_peering_is_estab(&c.peering, MAC_B));
    ASSERT_FALSE(mesh_peering_is_estab(&a.peering, MAC_C));

    /* Queue 5 pending packets at A for C (limit per path = 4, oldest must drop) */
    for (uint8_t i = 0; i < 5u; i++) {
        uint8_t pkt[4] = {0xCAu, 0xFEu, 0x00u, i};
        ASSERT_TRUE(mesh_hwmp_queue_pending(&a.hwmp, MAC_C, MAC_C, MAC_A,
                                            MESH_ETHERTYPE_IPV4, pkt, sizeof(pkt),
                                            now + (uint64_t)i));
    }
    ASSERT_EQ_U(a.hwmp.stats.pending_dropped, 1u);

    /* Trigger PREQ from A to C */
    ASSERT_TRUE(mesh_hwmp_trigger_preq(&a.hwmp, MAC_C, now));
    ASSERT_EQ_U(a.hwmp.stats.preq_tx, 1u);
    ASSERT_EQ_U(a.cap.count, 1u);

    /* Keep copy of A's original PREQ to test duplicate suppression at B */
    cap_pkt_t orig_preq = a.cap.pkts[0];

    pump_linear_3(&a, &b, &c, &now, 16u);

    /* Verify A now has valid multi-hop path to C via B */
    const mesh_hwmp_path_t *p_ac = mesh_hwmp_lookup(&a.hwmp, MAC_C, now);
    ASSERT_TRUE(p_ac != NULL);
    ASSERT_TRUE(p_ac->valid);
    ASSERT_MEM_EQ(p_ac->next_hop, MAC_B, 6);
    ASSERT_EQ_U(p_ac->hop_count, 2u);
    ASSERT_TRUE(p_ac->metric > 0u);

    /* Verify C has reverse path to A via B */
    const mesh_hwmp_path_t *p_ca = mesh_hwmp_lookup(&c.hwmp, MAC_A, now);
    ASSERT_TRUE(p_ca != NULL);
    ASSERT_MEM_EQ(p_ca->next_hop, MAC_B, 6);
    ASSERT_EQ_U(p_ca->hop_count, 2u);

    /* Verify 4 newest pending packets flushed at A with next_hop = MAC_B */
    ASSERT_EQ_U(a.flush.count, 4u);
    for (size_t i = 0; i < 4u; i++) {
        ASSERT_MEM_EQ(a.flush.next_hop[i], MAC_B, 6);
        ASSERT_EQ_U(a.flush.payload[i][3], (uint8_t)(i + 1u));
    }

    /* Re-inject duplicate PREQ into B -> must be suppressed (BIP IPN or preq_id dup) */
    uint32_t preq_tx_before = b.hwmp.stats.preq_tx;
    /* Note: since orig_preq has older IPN, test duplicate suppression via fresh BIP sign
     * OR verify preq_dup_dropped / pmf_errors blocks re-flooding */
    mesh_hwmp_rx_frame(&b.hwmp, orig_preq.data, orig_preq.len, now);
    ASSERT_EQ_U(b.hwmp.stats.preq_tx, preq_tx_before);

    /* Test PMF tamper rejection on broadcast PREQ (flip payload byte) */
    cap_pkt_t tampered_preq = orig_preq;
    tampered_preq.data[30] ^= 0x01u;
    uint32_t pmf_err_before = b.hwmp.stats.pmf_errors;
    mesh_hwmp_rx_frame(&b.hwmp, tampered_preq.data, tampered_preq.len, now);
    ASSERT_TRUE(b.hwmp.stats.pmf_errors > pmf_err_before);

    /* Link break at B: B loses peer C -> sends PERR to A -> A invalidates path to C */
    mesh_hwmp_on_peer_lost(&b.hwmp, MAC_C, now);
    ASSERT_TRUE(mesh_hwmp_lookup(&b.hwmp, MAC_C, now) == NULL);
    ASSERT_TRUE(b.hwmp.stats.perr_tx >= 1u);

    pump_linear_3(&a, &b, &c, &now, 8u);
    ASSERT_TRUE(a.hwmp.stats.perr_rx >= 1u);
    ASSERT_TRUE(mesh_hwmp_lookup(&a.hwmp, MAC_C, now) == NULL);
}

static void test_seqno_metric_tie_break_and_preq_dedup(void)
{
    uint64_t now = 2000000ULL;
    test_node_t a, b, c;
    init_test_node(&a, MAC_A, 0x44u, now);
    init_test_node(&b, MAC_B, 0x55u, now);
    init_test_node(&c, MAC_C, 0x66u, now);

    /* Establish A <-> B and A <-> C so both MAC_B and MAC_C are valid next hops */
    ASSERT_TRUE(mesh_peering_initiate(&a.peering, MAC_B, now));
    ASSERT_TRUE(mesh_peering_initiate(&a.peering, MAC_C, now));
    for (size_t r = 0; r < 20u; r++) {
        tx_cap_t sa = a.cap; a.cap.count = 0u;
        tx_cap_t sb = b.cap; b.cap.count = 0u;
        tx_cap_t sc = c.cap; c.cap.count = 0u;
        for (size_t i = 0; i < sa.count; i++) {
            if (frame_addressed_to(sa.pkts[i].data, sa.pkts[i].len, MAC_B)) {
                mesh_peering_rx_frame(&b.peering, sa.pkts[i].data, sa.pkts[i].len, -40, 240u, now);
            }
            if (frame_addressed_to(sa.pkts[i].data, sa.pkts[i].len, MAC_C)) {
                mesh_peering_rx_frame(&c.peering, sa.pkts[i].data, sa.pkts[i].len, -40, 240u, now);
            }
        }
        for (size_t i = 0; i < sb.count; i++) {
            mesh_peering_rx_frame(&a.peering, sb.pkts[i].data, sb.pkts[i].len, -40, 240u, now);
        }
        for (size_t i = 0; i < sc.count; i++) {
            mesh_peering_rx_frame(&a.peering, sc.pkts[i].data, sc.pkts[i].len, -40, 240u, now);
        }
        now += 5000ULL;
    }
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&a.peering, MAC_C));

    /* Sequence number & metric tie-breaking on mesh_hwmp_update_path */
    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, MAC_D, MAC_B, 10u, true, 500u, 2u, 5000000ULL, now));
    /* Equal SN + worse metric -> rejected */
    ASSERT_FALSE(mesh_hwmp_update_path(&a.hwmp, MAC_D, MAC_C, 10u, true, 600u, 2u, 5000000ULL, now));
    const mesh_hwmp_path_t *p = mesh_hwmp_lookup(&a.hwmp, MAC_D, now);
    ASSERT_TRUE(p != NULL);
    ASSERT_EQ_U(p->metric, 500u);
    ASSERT_MEM_EQ(p->next_hop, MAC_B, 6);

    /* Equal SN + better metric -> accepted */
    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, MAC_D, MAC_C, 10u, true, 300u, 1u, 5000000ULL, now));
    p = mesh_hwmp_lookup(&a.hwmp, MAC_D, now);
    ASSERT_EQ_U(p->metric, 300u);
    ASSERT_MEM_EQ(p->next_hop, MAC_C, 6);

    /* Stale lower SN + better metric -> rejected */
    ASSERT_FALSE(mesh_hwmp_update_path(&a.hwmp, MAC_D, MAC_B, 9u, true, 100u, 1u, 5000000ULL, now));
    p = mesh_hwmp_lookup(&a.hwmp, MAC_D, now);
    ASSERT_EQ_U(p->sn, 10u);

    /* Higher SN + worse metric -> accepted */
    ASSERT_TRUE(mesh_hwmp_update_path(&a.hwmp, MAC_D, MAC_B, 11u, true, 900u, 3u, 5000000ULL, now));
    p = mesh_hwmp_lookup(&a.hwmp, MAC_D, now);
    ASSERT_EQ_U(p->sn, 11u);
    ASSERT_EQ_U(p->metric, 900u);

    /* (orig, preq_id) duplicate suppression with fresh monotonic MGTK CCMP PN */
    mesh_peer_t *pb = mesh_peering_find_peer(&a.peering, MAC_B);
    ASSERT_TRUE(pb != NULL);

    uint8_t preq_frame[256];
    uint8_t enc_preq[320];
    mesh_buf_t mb;
    mesh_preq_ie_t preq;
    memset(&preq, 0, sizeof(preq));
    preq.ttl = 10u;
    preq.preq_id = 0x777u;
    memcpy(preq.orig_addr, MAC_C, 6);
    preq.orig_hwmp_seqno = 1u;
    preq.lifetime = 5000u;
    preq.metric = 100u;
    preq.target_count = 1u;
    memcpy(preq.targets[0].target_addr, MAC_D, 6);

    for (uint64_t pn = 100u; pn <= 101u; pn++) {
        mesh_buf_init_write(&mb, preq_frame, sizeof(preq_frame));
        static const uint8_t bcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
        ASSERT_TRUE(mesh_frame_build_preq(&mb, bcast, MAC_B, (uint16_t)pn, &preq));
        size_t enc_len = 0u;
        ASSERT_TRUE(mesh_ccmp_encrypt_frame(pb->peer_mgtk, pn, 1u,
                                            preq_frame, 24u,
                                            preq_frame + 24u, mb.len - 24u,
                                            enc_preq, sizeof(enc_preq), &enc_len) == MESH_CRYPTO_OK);
        mesh_hwmp_rx_frame(&a.hwmp, enc_preq, enc_len, now);
    }
    ASSERT_EQ_U(a.hwmp.stats.preq_dup_dropped, 1u);

    /* Path expiry test */
    now += 6000000ULL;
    ASSERT_TRUE(mesh_hwmp_lookup(&a.hwmp, MAC_D, now) == NULL);
    (void)noop_rx_eth;
}

int main(void)
{
    test_multihop_preq_prep_flush_and_perr();
    test_seqno_metric_tie_break_and_preq_dedup();

    if (g_failures != 0) {
        fprintf(stderr, "test_mesh_hwmp: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_mesh_hwmp: all tests passed\n");
    return 0;
}
