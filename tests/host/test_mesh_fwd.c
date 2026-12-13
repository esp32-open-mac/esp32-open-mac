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
    uint8_t dst[16][MESH_MAC_ADDR_LEN];
    uint8_t src[16][MESH_MAC_ADDR_LEN];
    uint16_t ethertype[16];
    uint8_t payload[16][256];
    size_t payload_len[16];
} eth_rx_log_t;

static void eth_rx_cb(void *ctx,
                      const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                      const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                      uint16_t ethertype,
                      const uint8_t *payload,
                      size_t payload_len,
                      uint64_t now_us)
{
    (void)now_us;
    eth_rx_log_t *log = (eth_rx_log_t *)ctx;
    if (log->count < 16u) {
        size_t idx = log->count;
        memcpy(log->dst[idx], dst_mac, MESH_MAC_ADDR_LEN);
        memcpy(log->src[idx], src_mac, MESH_MAC_ADDR_LEN);
        log->ethertype[idx] = ethertype;
        size_t cp = (payload_len > sizeof(log->payload[idx])) ? sizeof(log->payload[idx]) : payload_len;
        memcpy(log->payload[idx], payload, cp);
        log->payload_len[idx] = payload_len;
    }
    log->count++;
}

static const uint8_t MAC_A[MESH_MAC_ADDR_LEN] = {0x02, 0x20, 0x00, 0x00, 0x00, 0x01};
static const uint8_t MAC_B[MESH_MAC_ADDR_LEN] = {0x02, 0x20, 0x00, 0x00, 0x00, 0x02};
static const uint8_t MAC_C[MESH_MAC_ADDR_LEN] = {0x02, 0x20, 0x00, 0x00, 0x00, 0x03};
static const uint8_t MAC_BCAST[MESH_MAC_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static const uint8_t EXT_1[MESH_MAC_ADDR_LEN] = {0x02, 0x99, 0x00, 0x00, 0x00, 0x11};
static const uint8_t EXT_2[MESH_MAC_ADDR_LEN] = {0x02, 0x99, 0x00, 0x00, 0x00, 0x22};

typedef struct {
    openmac_mesh_node_t node;
    tx_cap_t cap;
    det_rng_t rng;
    eth_rx_log_t rx_eth;
} full_node_t;

static void init_full_node(full_node_t *fn, const uint8_t mac[6], uint8_t seed, uint64_t now)
{
    memset(fn, 0, sizeof(*fn));
    fn->rng.seed[0] = seed;
    fn->rng.counter = 1u;

    mesh_peering_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.own_mac, mac, 6);
    const char *mid = "fwd-mesh";
    cfg.mesh_id_len = (uint8_t)strlen(mid);
    memcpy(cfg.mesh_id, mid, cfg.mesh_id_len);
    cfg.channel = 6u;
    cfg.beacon_interval_tu = 100u;
    cfg.sae_enabled = true;
    cfg.h2e_enabled = true;
    cfg.pmf_enabled = true;
    cfg.pmf_required = true;
    const char *pass = "fwd-secret-pass";
    cfg.passphrase_len = strlen(pass);
    memcpy(cfg.passphrase, pass, cfg.passphrase_len);
    cfg.mgmt_rate = MESH_PHY_RATE_6M;
    cfg.bcast_rate = MESH_PHY_RATE_6M;
    cfg.data_rate = MESH_PHY_RATE_24M;

    openmac_mesh_node_init(&fn->node, &cfg, det_rng_cb, &fn->rng,
                           cap_tx_cb, &fn->cap, eth_rx_cb, &fn->rx_eth,
                           NULL, NULL, now);
}

static bool addressed_to(const uint8_t *frame, size_t len, const uint8_t mac[6])
{
    if (len < 24u) {
        return false;
    }
    return (memcmp(frame + 4, MAC_BCAST, 6) == 0) || (memcmp(frame + 4, mac, 6) == 0);
}

static void pump_linear_3(full_node_t *a, full_node_t *b, full_node_t *c,
                          uint64_t *now, size_t max_rounds,
                          cap_pkt_t *last_ab_data_out, cap_pkt_t *last_bc_data_out)
{
    for (size_t r = 0; r < max_rounds; r++) {
        bool prog = false;
        tx_cap_t sa = a->cap; a->cap.count = 0u;
        tx_cap_t sb = b->cap; b->cap.count = 0u;
        tx_cap_t sc = c->cap; c->cap.count = 0u;

        for (size_t i = 0; i < sa.count; i++) {
            if (addressed_to(sa.pkts[i].data, sa.pkts[i].len, MAC_B)) {
                if (last_ab_data_out && (sa.pkts[i].data[0] & 0x0Cu) == (MESH_FC_TYPE_DATA << 2)) {
                    *last_ab_data_out = sa.pkts[i];
                }
                openmac_mesh_node_rx_frame(&b->node, sa.pkts[i].data, sa.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        for (size_t i = 0; i < sb.count; i++) {
            if (addressed_to(sb.pkts[i].data, sb.pkts[i].len, MAC_A)) {
                openmac_mesh_node_rx_frame(&a->node, sb.pkts[i].data, sb.pkts[i].len, -40, 240u, *now);
            }
            if (addressed_to(sb.pkts[i].data, sb.pkts[i].len, MAC_C)) {
                if (last_bc_data_out && (sb.pkts[i].data[0] & 0x0Cu) == (MESH_FC_TYPE_DATA << 2)) {
                    *last_bc_data_out = sb.pkts[i];
                }
                openmac_mesh_node_rx_frame(&c->node, sb.pkts[i].data, sb.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        for (size_t i = 0; i < sc.count; i++) {
            if (addressed_to(sc.pkts[i].data, sc.pkts[i].len, MAC_B)) {
                openmac_mesh_node_rx_frame(&b->node, sc.pkts[i].data, sc.pkts[i].len, -40, 240u, *now);
            }
            prog = true;
        }
        if (!prog) {
            break;
        }
        *now += 5000ULL;
    }
}

static void establish_linear_3(full_node_t *a, full_node_t *b, full_node_t *c, uint64_t *now)
{
    ASSERT_TRUE(mesh_peering_initiate(&a->node.peering, MAC_B, *now));
    ASSERT_TRUE(mesh_peering_initiate(&b->node.peering, MAC_C, *now));
    pump_linear_3(a, b, c, now, 24u, NULL, NULL);
    ASSERT_TRUE(mesh_peering_is_estab(&a->node.peering, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&b->node.peering, MAC_A));
    ASSERT_TRUE(mesh_peering_is_estab(&b->node.peering, MAC_C));
    ASSERT_TRUE(mesh_peering_is_estab(&c->node.peering, MAC_B));
}

static void test_unicast_multihop_queuing_forwarding_and_replay(void)
{
    uint64_t now = 1000000ULL;
    full_node_t a, b, c;
    init_full_node(&a, MAC_A, 0x01u, now);
    init_full_node(&b, MAC_B, 0x02u, now);
    init_full_node(&c, MAC_C, 0x03u, now);
    establish_linear_3(&a, &b, &c, &now);

    /* Unresolved C: A queues packet, triggers PREQ, HWMP resolves via B, forwards encrypted */
    const uint8_t payload[] = "encrypted-multihop-mesh-payload";
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a.node, MAC_C, MAC_A,
                                         MESH_ETHERTYPE_IPV4,
                                         payload, sizeof(payload), now));
    ASSERT_EQ_U(a.node.fwd.stats.tx_queued, 1u);
    ASSERT_TRUE(a.node.hwmp.stats.preq_tx >= 1u);

    cap_pkt_t ab_pkt = {0}, bc_pkt = {0};
    pump_linear_3(&a, &b, &c, &now, 24u, &ab_pkt, &bc_pkt);

    /* Verify A->B and B->C frames are 4-addr QoS Data with ToDS=1,FromDS=1,Protected=1 */
    ASSERT_TRUE(ab_pkt.len > 48u && bc_pkt.len > 48u);
    mesh_mac_hdr_t hdr_ab, hdr_bc;
    size_t hlen = 0;
    ASSERT_TRUE(mesh_frame_parse_hdr(ab_pkt.data, ab_pkt.len, &hdr_ab, &hlen));
    ASSERT_EQ_U(hlen, 32u);
    ASSERT_TRUE(hdr_ab.to_ds && hdr_ab.from_ds && hdr_ab.protected_frame && hdr_ab.has_qos);
    ASSERT_MEM_EQ(hdr_ab.addr1, MAC_B, 6);
    ASSERT_MEM_EQ(hdr_ab.addr2, MAC_A, 6);
    ASSERT_MEM_EQ(hdr_ab.addr3, MAC_C, 6);
    ASSERT_MEM_EQ(hdr_ab.addr4, MAC_A, 6);

    ASSERT_TRUE(mesh_frame_parse_hdr(bc_pkt.data, bc_pkt.len, &hdr_bc, &hlen));
    ASSERT_EQ_U(hlen, 32u);
    ASSERT_TRUE(hdr_bc.to_ds && hdr_bc.from_ds && hdr_bc.protected_frame && hdr_bc.has_qos);
    ASSERT_MEM_EQ(hdr_bc.addr1, MAC_C, 6);
    ASSERT_MEM_EQ(hdr_bc.addr2, MAC_B, 6);
    ASSERT_MEM_EQ(hdr_bc.addr3, MAC_C, 6);
    ASSERT_MEM_EQ(hdr_bc.addr4, MAC_A, 6);

    /* Verify B forwarded once and C delivered locally */
    ASSERT_EQ_U(b.node.fwd.stats.fwd_tx, 1u);
    ASSERT_EQ_U(b.rx_eth.count, 0u);
    ASSERT_EQ_U(c.rx_eth.count, 1u);
    ASSERT_MEM_EQ(c.rx_eth.dst[0], MAC_C, 6);
    ASSERT_MEM_EQ(c.rx_eth.src[0], MAC_A, 6);
    ASSERT_EQ_U(c.rx_eth.ethertype[0], MESH_ETHERTYPE_IPV4);
    ASSERT_EQ_U(c.rx_eth.payload_len[0], sizeof(payload));
    ASSERT_MEM_EQ(c.rx_eth.payload[0], payload, sizeof(payload));

    /* Replay exact captured B->C encrypted data frame to C -> must reject (PN replay) */
    uint32_t dec_err_before = c.node.fwd.stats.rx_decrypt_errors;
    openmac_mesh_node_rx_frame(&c.node, bc_pkt.data, bc_pkt.len, -40, 240u, now);
    ASSERT_TRUE(c.node.fwd.stats.rx_decrypt_errors > dec_err_before);
    ASSERT_EQ_U(c.rx_eth.count, 1u);
}

static void test_broadcast_mgtk_forwarding_and_rmc_dedup(void)
{
    uint64_t now = 2000000ULL;
    full_node_t a, b, c;
    init_full_node(&a, MAC_A, 0x11u, now);
    init_full_node(&b, MAC_B, 0x22u, now);
    init_full_node(&c, MAC_C, 0x33u, now);
    establish_linear_3(&a, &b, &c, &now);

    const uint8_t arp_payload[28] = {0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01};
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a.node, MAC_BCAST, MAC_A,
                                         MESH_ETHERTYPE_ARP,
                                         arp_payload, sizeof(arp_payload), now));
    ASSERT_EQ_U(a.node.fwd.stats.tx_multicast, 1u);

    /* Pump A -> B -> C; C will also broadcast back toward B, which B must RMC-dedup! */
    pump_linear_3(&a, &b, &c, &now, 10u, NULL, NULL);

    ASSERT_EQ_U(b.rx_eth.count, 1u);
    ASSERT_EQ_U(c.rx_eth.count, 1u);
    ASSERT_EQ_U(b.rx_eth.ethertype[0], MESH_ETHERTYPE_ARP);
    ASSERT_MEM_EQ(b.rx_eth.payload[0], arp_payload, sizeof(arp_payload));
    ASSERT_MEM_EQ(c.rx_eth.payload[0], arp_payload, sizeof(arp_payload));

    /* C re-broadcasts to B; B must drop duplicate via RMC */
    ASSERT_TRUE(b.node.fwd.stats.rx_dup_dropped >= 1u);
    ASSERT_EQ_U(b.rx_eth.count, 1u);
}

static void test_ttl_zero_and_ttl_one_drop(void)
{
    uint64_t now = 3000000ULL;
    full_node_t a, b, c;
    init_full_node(&a, MAC_A, 0x44u, now);
    init_full_node(&b, MAC_B, 0x55u, now);
    init_full_node(&c, MAC_C, 0x66u, now);
    establish_linear_3(&a, &b, &c, &now);

    /* Install path B -> C so B could forward if TTL allowed */
    ASSERT_TRUE(mesh_hwmp_update_path(&b.node.hwmp, MAC_C, MAC_C, 1u, true, 100u, 1u,
                                      5000000ULL, now));

    mesh_peer_t *pa_on_b = mesh_peering_find_peer(&b.node.peering, MAC_A);
    ASSERT_TRUE(pa_on_b != NULL);

    const uint8_t ttls[2] = {0u, 1u};
    for (size_t idx = 0; idx < 2u; idx++) {
        uint8_t hdr_buf[32];
        mesh_mac_hdr_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.frame_control = mesh_fc_make(MESH_FC_TYPE_DATA, MESH_FC_STYPE_QOS_DATA,
                                         MESH_FC_TODS | MESH_FC_FROMDS);
        memcpy(hdr.addr1, MAC_B, 6);
        memcpy(hdr.addr2, MAC_A, 6);
        memcpy(hdr.addr3, MAC_C, 6);
        memcpy(hdr.addr4, MAC_A, 6);
        hdr.has_addr4 = true;
        hdr.seq_ctrl = mesh_seq_ctrl_make((uint16_t)(10u + idx), 0u);
        hdr.has_qos = true;
        hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT;

        mesh_buf_t hb;
        mesh_buf_init_write(&hb, hdr_buf, sizeof(hdr_buf));
        ASSERT_TRUE(mesh_frame_write_hdr(&hb, &hdr));

        uint8_t plain[64];
        mesh_buf_t pb;
        mesh_buf_init_write(&pb, plain, sizeof(plain));
        mesh_ctrl_t mc = {
            .flags = MESH_CTRL_AE_NONE,
            .ae_mode = MESH_CTRL_AE_NONE,
            .ttl = ttls[idx],
            .seqno = (uint32_t)(500u + idx),
        };
        ASSERT_TRUE(mesh_write_mesh_ctrl(&pb, &mc));
        ASSERT_TRUE(mesh_write_llc_snap(&pb, MESH_ETHERTYPE_IPV4));
        const uint8_t data[4] = {1, 2, 3, 4};
        ASSERT_TRUE(mesh_buf_write_bytes(&pb, data, sizeof(data)));

        uint8_t enc[160];
        size_t enc_len = 0;
        ASSERT_TRUE(mesh_ccmp_encrypt_frame(pa_on_b->mtk, (uint64_t)(100u + idx), 0u,
                                            hdr_buf, 32u, plain, pb.len,
                                            enc, sizeof(enc), &enc_len) == MESH_CRYPTO_OK);

        b.cap.count = 0u;
        openmac_mesh_node_rx_frame(&b.node, enc, enc_len, -40, 240u, now);
        ASSERT_EQ_U(b.cap.count, 0u);
    }

    ASSERT_EQ_U(b.node.fwd.stats.rx_ttl_dropped, 1u);
    ASSERT_EQ_U(b.node.fwd.stats.fwd_ttl_dropped, 1u);
}

static void test_six_addr_ae2_proxy_forwarding(void)
{
    uint64_t now = 4000000ULL;
    full_node_t a, b, c;
    init_full_node(&a, MAC_A, 0x77u, now);
    init_full_node(&b, MAC_B, 0x88u, now);
    init_full_node(&c, MAC_C, 0x99u, now);
    establish_linear_3(&a, &b, &c, &now);

    /* Register external destination EXT_2 behind mesh node C on A, and path A->B->C */
    ASSERT_TRUE(mesh_fwd_proxy_set(&a.node.fwd, EXT_2, MAC_C, now));
    ASSERT_TRUE(mesh_hwmp_update_path(&a.node.hwmp, MAC_C, MAC_B, 1u, true, 200u, 2u,
                                      5000000ULL, now));
    ASSERT_TRUE(mesh_hwmp_update_path(&b.node.hwmp, MAC_C, MAC_C, 1u, true, 100u, 1u,
                                      5000000ULL, now));

    const uint8_t payload[] = "proxied-6addr-ae2-frame";
    ASSERT_TRUE(openmac_mesh_node_tx_eth(&a.node, EXT_2, EXT_1,
                                         MESH_ETHERTYPE_IPV4,
                                         payload, sizeof(payload), now));

    cap_pkt_t ab_pkt = {0}, bc_pkt = {0};
    pump_linear_3(&a, &b, &c, &now, 10u, &ab_pkt, &bc_pkt);

    /* C must receive (dst=EXT_2, src=EXT_1) and learn proxy EXT_1 -> MAC_A */
    ASSERT_EQ_U(c.rx_eth.count, 1u);
    ASSERT_MEM_EQ(c.rx_eth.dst[0], EXT_2, 6);
    ASSERT_MEM_EQ(c.rx_eth.src[0], EXT_1, 6);
    ASSERT_EQ_U(c.rx_eth.payload_len[0], sizeof(payload));
    ASSERT_MEM_EQ(c.rx_eth.payload[0], payload, sizeof(payload));

    uint8_t learned_mesh[6] = {0};
    ASSERT_TRUE(mesh_fwd_proxy_lookup(&c.node.fwd, EXT_1, learned_mesh, now));
    ASSERT_MEM_EQ(learned_mesh, MAC_A, 6);
}

int main(void)
{
    test_unicast_multihop_queuing_forwarding_and_replay();
    test_broadcast_mgtk_forwarding_and_rmc_dedup();
    test_ttl_zero_and_ttl_one_drop();
    test_six_addr_ae2_proxy_forwarding();

    if (g_failures != 0) {
        fprintf(stderr, "test_mesh_fwd: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_mesh_fwd: all tests passed\n");
    return 0;
}
