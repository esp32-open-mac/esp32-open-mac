#include "mesh_peering.h"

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
} captured_frame_t;

typedef struct {
    captured_frame_t frames[TX_CAP_MAX];
    size_t count;
    bool drop_all;
} tx_capture_t;

static bool cap_tx_cb(void *ctx, const uint8_t *frame, size_t len,
                      uint32_t rate, bool is_encrypted)
{
    tx_capture_t *cap = (tx_capture_t *)ctx;
    if (!cap || cap->drop_all || len > sizeof(cap->frames[0].data)) {
        return false;
    }
    if (cap->count >= TX_CAP_MAX) {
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
    uint32_t up_events;
    uint32_t down_events;
    uint8_t last_mac[MESH_MAC_ADDR_LEN];
    bool last_estab;
} peer_evt_log_t;

static void peer_event_cb(void *ctx, const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                          bool established, uint64_t now_us)
{
    (void)now_us;
    peer_evt_log_t *log = (peer_evt_log_t *)ctx;
    memcpy(log->last_mac, peer_mac, MESH_MAC_ADDR_LEN);
    log->last_estab = established;
    if (established) {
        log->up_events++;
    } else {
        log->down_events++;
    }
}

static const uint8_t MAC_A[MESH_MAC_ADDR_LEN] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x01};
static const uint8_t MAC_B[MESH_MAC_ADDR_LEN] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x02};
static const uint8_t MAC_C[MESH_MAC_ADDR_LEN] = {0x02, 0x00, 0x00, 0x00, 0x01, 0x03};

static mesh_peering_cfg_t make_cfg(const uint8_t mac[6], const char *mesh_id,
                                   uint8_t channel, bool sae, bool h2e, bool pmf)
{
    mesh_peering_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.own_mac, mac, 6);
    cfg.mesh_id_len = (uint8_t)strlen(mesh_id);
    memcpy(cfg.mesh_id, mesh_id, cfg.mesh_id_len);
    cfg.channel = channel;
    cfg.beacon_interval_tu = 100u;
    cfg.sae_enabled = sae;
    cfg.h2e_enabled = h2e;
    cfg.pmf_enabled = pmf;
    cfg.pmf_required = pmf;
    const char *pass = "mesh-test-passphrase";
    cfg.passphrase_len = strlen(pass);
    memcpy(cfg.passphrase, pass, cfg.passphrase_len);
    cfg.mgmt_rate = MESH_PHY_RATE_6M;
    cfg.bcast_rate = MESH_PHY_RATE_6M;
    cfg.data_rate = MESH_PHY_RATE_24M;
    return cfg;
}

static void pump_pair(mesh_peering_ctx_t *a, tx_capture_t *cap_a,
                      mesh_peering_ctx_t *b, tx_capture_t *cap_b,
                      uint64_t *now_us, size_t max_rounds)
{
    for (size_t round = 0; round < max_rounds; round++) {
        size_t a_idx = 0;
        size_t b_idx = 0;
        bool progressed = false;

        if (cap_a->count > 0u) {
            tx_capture_t snapshot_a = *cap_a;
            cap_a->count = 0u;
            for (a_idx = 0; a_idx < snapshot_a.count; a_idx++) {
                mesh_peering_rx_frame(b, snapshot_a.frames[a_idx].data,
                                      snapshot_a.frames[a_idx].len,
                                      -45, 240u, *now_us);
                progressed = true;
            }
        }
        if (cap_b->count > 0u) {
            tx_capture_t snapshot_b = *cap_b;
            cap_b->count = 0u;
            for (b_idx = 0; b_idx < snapshot_b.count; b_idx++) {
                mesh_peering_rx_frame(a, snapshot_b.frames[b_idx].data,
                                      snapshot_b.frames[b_idx].len,
                                      -45, 240u, *now_us);
                progressed = true;
            }
        }
        if (!progressed) {
            break;
        }
        *now_us += 10000ULL;
    }
}

static void test_beacon_discovery_and_filtering(void)
{
    uint64_t now = 1000000ULL;
    det_rng_t rng_a = {.seed = {0x01}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x02}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    peer_evt_log_t evt_a = {0}, evt_b = {0};

    mesh_peering_cfg_t cfg_a = make_cfg(MAC_A, "openmac-net", 6u, true, true, true);
    mesh_peering_ctx_t a;
    ASSERT_TRUE(mesh_peering_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                  cap_tx_cb, &cap_a, peer_event_cb, &evt_a, now));

    /* 1. Mismatched Mesh ID beacon -> must be ignored */
    mesh_peering_cfg_t cfg_other_id = make_cfg(MAC_B, "wrong-mesh", 6u, true, true, true);
    mesh_peering_ctx_t b;
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_other_id, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    ASSERT_EQ_U(cap_b.count, 1u);
    mesh_peering_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_B) == NULL);
    ASSERT_EQ_U(cap_a.count, 0u);
    cap_b.count = 0u;

    /* 2. Wrong channel beacon -> must be ignored */
    mesh_peering_cfg_t cfg_wrong_ch = make_cfg(MAC_B, "openmac-net", 11u, true, true, true);
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_wrong_ch, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    mesh_peering_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_B) == NULL);
    ASSERT_EQ_U(cap_a.count, 0u);
    cap_b.count = 0u;

    /* 3. Non-SAE (open) beacon when SAE is enabled -> must be ignored */
    mesh_peering_cfg_t cfg_open = make_cfg(MAC_B, "openmac-net", 6u, false, false, false);
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_open, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    mesh_peering_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_B) == NULL);
    ASSERT_EQ_U(cap_a.count, 0u);
    cap_b.count = 0u;

    /* 4. Matching Mesh ID + channel + RSN(SAE) beacon -> discovers peer and starts SAE */
    mesh_peering_cfg_t cfg_good = make_cfg(MAC_B, "openmac-net", 6u, true, true, true);
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_good, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));
    ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    mesh_peering_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_B) != NULL);
    ASSERT_TRUE(a.stats.beacons_rx >= 1u);
}

static void run_full_sae_mpm_estab(bool use_h2e, bool simultaneous_init)
{
    uint64_t now = 2000000ULL;
    det_rng_t rng_a = {.seed = {0x11, 0x22}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x33, 0x44}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    peer_evt_log_t evt_a = {0}, evt_b = {0};

    mesh_peering_cfg_t cfg_a = make_cfg(MAC_A, "openmac-mesh", 6u, true, use_h2e, true);
    mesh_peering_cfg_t cfg_b = make_cfg(MAC_B, "openmac-mesh", 6u, true, use_h2e, true);

    mesh_peering_ctx_t a, b;
    ASSERT_TRUE(mesh_peering_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                  cap_tx_cb, &cap_a, peer_event_cb, &evt_a, now));
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));

    if (simultaneous_init) {
        ASSERT_TRUE(mesh_peering_initiate(&a, MAC_B, now));
        ASSERT_TRUE(mesh_peering_initiate(&b, MAC_A, now));
    } else {
        ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    }

    pump_pair(&a, &cap_a, &b, &cap_b, &now, 16u);

    ASSERT_TRUE(mesh_peering_is_estab(&a, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&b, MAC_A));
    ASSERT_EQ_U(mesh_peering_estab_count(&a), 1u);
    ASSERT_EQ_U(mesh_peering_estab_count(&b), 1u);
    ASSERT_EQ_U(evt_a.up_events, 1u);
    ASSERT_EQ_U(evt_b.up_events, 1u);

    const mesh_peer_t *pa = mesh_peering_find_peer_const(&a, MAC_B);
    const mesh_peer_t *pb = mesh_peering_find_peer_const(&b, MAC_A);
    ASSERT_TRUE(pa != NULL && pb != NULL);
    ASSERT_EQ_U(pa->sae.state, MESH_SAE_ACCEPTED);
    ASSERT_EQ_U(pb->sae.state, MESH_SAE_ACCEPTED);
    ASSERT_TRUE(pa->has_mtk && pb->has_mtk);
    ASSERT_MEM_EQ(pa->mtk, pb->mtk, MESH_AMPE_MTK_LEN);
    ASSERT_TRUE(pa->has_aek && pb->has_aek);
    ASSERT_MEM_EQ(pa->aek, pb->aek, MESH_AMPE_AEK_LEN);

    /* Per-peer MGTK & IGTK must match opposite node's own keys */
    ASSERT_TRUE(pa->has_peer_mgtk && pb->has_peer_mgtk);
    ASSERT_MEM_EQ(pa->peer_mgtk, b.own_mgtk, MESH_KEY_128_LEN);
    ASSERT_MEM_EQ(pb->peer_mgtk, a.own_mgtk, MESH_KEY_128_LEN);
    ASSERT_TRUE(pa->has_peer_igtk && pb->has_peer_igtk);
    ASSERT_MEM_EQ(pa->peer_igtk, b.own_igtk, MESH_KEY_128_LEN);
    ASSERT_MEM_EQ(pb->peer_igtk, a.own_igtk, MESH_KEY_128_LEN);
    ASSERT_TRUE(pa->pmf_active && pb->pmf_active);
}

static void test_unauth_mpm_open_and_tampered_ampe_rejected(void)
{
    uint64_t now = 3000000ULL;
    det_rng_t rng_a = {.seed = {0x55}, .counter = 1u};
    tx_capture_t cap_a = {0};
    peer_evt_log_t evt_a = {0};

    mesh_peering_cfg_t cfg_a = make_cfg(MAC_A, "openmac-mesh", 6u, true, true, true);
    mesh_peering_ctx_t a;
    ASSERT_TRUE(mesh_peering_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                  cap_tx_cb, &cap_a, peer_event_cb, &evt_a, now));

    /* 1. Rogue C sends MPM Open directly without completing SAE */
    uint8_t rogue_open[256];
    mesh_buf_t b;
    mesh_buf_init_write(&b, rogue_open, sizeof(rogue_open));

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_ACTION;
    memcpy(hdr.addr1, MAC_A, 6);
    memcpy(hdr.addr2, MAC_C, 6);
    memcpy(hdr.addr3, MAC_C, 6);
    hdr.seq_num = 1u;
    ASSERT_TRUE(mesh_frame_write_hdr(&b, &hdr));

    mesh_self_prot_frame_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.action_code = MESH_ACTION_PEERING_OPEN;
    sp.capability = MESH_CAP_PRIVACY;
    sp.has_mesh_id = true;
    sp.mesh_id.len = cfg_a.mesh_id_len;
    memcpy(sp.mesh_id.mesh_id, cfg_a.mesh_id, cfg_a.mesh_id_len);
    sp.has_mesh_config = true;
    sp.mesh_config.path_sel_proto = MESH_CFG_PATH_SEL_HWMP;
    sp.mesh_config.path_sel_metric = MESH_CFG_METRIC_AIRTIME;
    sp.mesh_config.sync_method = MESH_CFG_SYNC_NEIGHBOR_OFFSET;
    sp.mesh_config.auth_proto = MESH_CFG_AUTH_SAE;
    sp.mesh_config.capability = MESH_CFG_CAP_ACCEPT_PEERINGS | MESH_CFG_CAP_FORWARDING;
    sp.has_mpm = true;
    sp.mpm.protocol_id = MESH_MPM_PROTO_AMPE;
    sp.mpm.local_link_id = 0x1234u;
    ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&b, &sp));

    mesh_peering_rx_frame(&a, rogue_open, b.len, -40, 60u, now);
    ASSERT_FALSE(mesh_peering_is_estab(&a, MAC_C));
    ASSERT_TRUE(a.stats.unauth_mpm_rejected >= 1u);

    /* 2. Complete SAE between A and B, then tamper with B's MPM Open MIC IE */
    det_rng_t rng_b = {.seed = {0x66}, .counter = 1u};
    tx_capture_t cap_b = {0};
    peer_evt_log_t evt_b = {0};
    mesh_peering_cfg_t cfg_b = make_cfg(MAC_B, "openmac-mesh", 6u, true, true, true);
    mesh_peering_ctx_t bctx;
    ASSERT_TRUE(mesh_peering_init(&bctx, &cfg_b, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));
    ASSERT_TRUE(mesh_peering_initiate(&a, MAC_B, now));

    bool tampered_once = false;
    for (size_t round = 0; round < 16u; round++) {
        if (cap_a.count > 0u) {
            tx_capture_t snap_a = cap_a;
            cap_a.count = 0u;
            for (size_t i = 0; i < snap_a.count; i++) {
                mesh_peering_rx_frame(&bctx, snap_a.frames[i].data,
                                      snap_a.frames[i].len, -40, 240u, now);
            }
        }
        if (cap_b.count > 0u) {
            tx_capture_t snap_b = cap_b;
            cap_b.count = 0u;
            for (size_t i = 0; i < snap_b.count; i++) {
                captured_frame_t *f = &snap_b.frames[i];
                if (!tampered_once && f->len > 26u &&
                    ((f->data[0] & 0xFCu) == (uint8_t)(MESH_FC_STYPE_ACTION << 4)) &&
                    f->data[24] == MESH_ACTION_CAT_SELF_PROTECTED) {
                    /* Flip a byte near the end (inside AMPE/MIC) */
                    f->data[f->len - 2u] ^= 0xFFu;
                    tampered_once = true;
                }
                mesh_peering_rx_frame(&a, f->data, f->len, -40, 240u, now);
            }
        }
        now += 10000ULL;
    }
    ASSERT_TRUE(tampered_once);
    ASSERT_TRUE(a.stats.ampe_decrypt_errors >= 1u);
    ASSERT_FALSE(mesh_peering_is_estab(&a, MAC_B));
}

static void test_retry_timeout_holding_and_pmf_close(void)
{
    uint64_t now = 4000000ULL;
    det_rng_t rng_a = {.seed = {0x77}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x88}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    peer_evt_log_t evt_a = {0}, evt_b = {0};

    mesh_peering_cfg_t cfg_a = make_cfg(MAC_A, "openmac-mesh", 6u, true, true, true);
    mesh_peering_cfg_t cfg_b = make_cfg(MAC_B, "openmac-mesh", 6u, true, true, true);
    mesh_peering_ctx_t a, b;
    ASSERT_TRUE(mesh_peering_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                  cap_tx_cb, &cap_a, peer_event_cb, &evt_a, now));
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));

    /* 1. Retry timeout to unresponsive peer C */
    ASSERT_TRUE(mesh_peering_initiate(&a, MAC_C, now));
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_C) != NULL);
    for (uint32_t i = 0; i < MESH_PEER_MAX_RETRIES + 3u; i++) {
        now += MESH_SAE_RETRY_US + 1000ULL;
        mesh_peering_tick(&a, now);
    }
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_C) == NULL);
    cap_a.count = 0u;

    /* 2. Establish A <-> B, test PMF-protected Peering Close + spoofed unencrypted Close rejection */
    ASSERT_TRUE(mesh_peering_initiate(&a, MAC_B, now));
    pump_pair(&a, &cap_a, &b, &cap_b, &now, 16u);
    ASSERT_TRUE(mesh_peering_is_estab(&a, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&b, MAC_A));

    /* Spoofed unauthenticated Peering Close (no AMPE MIC) from A to B must be rejected */
    uint8_t spoof_close[128];
    mesh_buf_t sb;
    mesh_buf_init_write(&sb, spoof_close, sizeof(spoof_close));
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_ACTION;
    memcpy(hdr.addr1, MAC_B, 6);
    memcpy(hdr.addr2, MAC_A, 6);
    memcpy(hdr.addr3, MAC_A, 6);
    hdr.seq_num = 500u;
    ASSERT_TRUE(mesh_frame_write_hdr(&sb, &hdr));
    mesh_self_prot_frame_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.action_code = MESH_ACTION_PEERING_CLOSE;
    sp.has_mesh_id = true;
    sp.mesh_id.len = cfg_a.mesh_id_len;
    memcpy(sp.mesh_id.mesh_id, cfg_a.mesh_id, cfg_a.mesh_id_len);
    sp.has_mpm = true;
    sp.mpm.protocol_id = MESH_MPM_PROTO_AMPE;
    sp.mpm.local_link_id = mesh_peering_find_peer_const(&a, MAC_B)->local_link_id;
    sp.mpm.has_peer_link_id = true;
    sp.mpm.peer_link_id = mesh_peering_find_peer_const(&a, MAC_B)->peer_link_id;
    sp.mpm.has_reason_code = true;
    sp.mpm.reason_code = MESH_REASON_MESH_CLOSE_RCVD;
    ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&sb, &sp));
    mesh_peering_rx_frame(&b, spoof_close, sb.len, -40, 60u, now);
    ASSERT_TRUE(mesh_peering_is_estab(&b, MAC_A));
    ASSERT_TRUE(b.stats.ampe_decrypt_errors >= 1u);

    /* Genuine AMPE-protected Peering Close (Protected=0, MIC + encrypted AMPE IE) from A to B */
    cap_a.count = 0u;
    ASSERT_TRUE(mesh_peering_close(&a, MAC_B, MESH_REASON_MESH_CLOSE_RCVD, now));
    ASSERT_TRUE(cap_a.count >= 1u);
    ASSERT_TRUE((cap_a.frames[0].data[1] & 0x40u) == 0u); /* Category 15 is never CCMP-encrypted */
    ASSERT_FALSE(cap_a.frames[0].is_encrypted);

    mesh_peering_rx_frame(&b, cap_a.frames[0].data, cap_a.frames[0].len, -40, 60u, now);
    ASSERT_FALSE(mesh_peering_is_estab(&b, MAC_A));
    ASSERT_EQ_U(evt_b.down_events, 1u);

    /* Advance past HOLDING timeout and verify cleanup */
    now += MESH_MPM_HOLDING_US + 10000ULL;
    mesh_peering_tick(&a, now);
    mesh_peering_tick(&b, now);
    ASSERT_TRUE(mesh_peering_find_peer(&a, MAC_B) == NULL);
    ASSERT_TRUE(mesh_peering_find_peer(&b, MAC_A) == NULL);
}

static void test_openwrt_like_hp_nopmf_peer_and_basic_rates(void)
{
    uint64_t now = 6000000ULL;
    det_rng_t rng_a = {.seed = {0x91}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x92}, .counter = 1u};
    tx_capture_t cap_a = {0}, cap_b = {0};
    peer_evt_log_t evt_a = {0}, evt_b = {0};

    /* A = ESP32-S3 (H2E + PMF optional); B = OpenWrt-like (H&P only, no RSNX, MFPC=0) */
    mesh_peering_cfg_t cfg_a = make_cfg(MAC_A, "openmac-mesh", 1u, true, true, true);
    cfg_a.pmf_required = false;
    mesh_peering_cfg_t cfg_b = make_cfg(MAC_B, "openmac-mesh", 1u, true, false, false);
    mesh_peering_ctx_t a, b;
    ASSERT_TRUE(mesh_peering_init(&a, &cfg_a, det_rng_cb, &rng_a,
                                  cap_tx_cb, &cap_a, peer_event_cb, &evt_a, now));
    ASSERT_TRUE(mesh_peering_init(&b, &cfg_b, det_rng_cb, &rng_b,
                                  cap_tx_cb, &cap_b, peer_event_cb, &evt_b, now));

    /* Verify A's beacon advertises 802.11g ERP basic rates {1*,2*,5.5*,6*,11*,12*,24*} */
    uint8_t bcn_a[512];
    size_t bcn_a_len = 0u;
    ASSERT_TRUE(mesh_peering_build_beacon(&a, false, (const uint8_t *)"\xFF\xFF\xFF\xFF\xFF\xFF",
                                          now, bcn_a, sizeof(bcn_a), &bcn_a_len));
    mesh_beacon_t parsed;
    ASSERT_TRUE(mesh_frame_parse_beacon(bcn_a + 24u, bcn_a_len - 24u, &parsed));
    ASSERT_TRUE(parsed.has_supp_rates && parsed.supp_rates_len == 8u);
    ASSERT_EQ_U(parsed.supp_rates[4], 0x8Cu); /* 6* Mbps */
    ASSERT_EQ_U(parsed.supp_rates[6], 0x98u); /* 12* Mbps */
    ASSERT_TRUE(parsed.has_ext_rates && parsed.ext_rates_len == 4u);
    ASSERT_EQ_U(parsed.ext_rates[0], 0xB0u);  /* 24* Mbps */

    /* Feed B's beacon (no RSNX, MFPC=0) to A -> A must initiate H&P (status 0) */
    ASSERT_TRUE(mesh_peering_send_beacon(&b, now));
    ASSERT_EQ_U(cap_b.count, 1u);
    mesh_peering_rx_frame(&a, cap_b.frames[0].data, cap_b.frames[0].len, -35, 10u, now);
    cap_b.count = 0u;
    ASSERT_TRUE(cap_a.count >= 1u);
    uint16_t auth_seq = 0u;
    mesh_sae_commit_t cmt;
    ASSERT_TRUE(mesh_frame_parse_sae_auth(cap_a.frames[0].data + 24u,
                                          cap_a.frames[0].len - 24u,
                                          &auth_seq, &cmt, NULL));
    ASSERT_EQ_U(auth_seq, MESH_SAE_SEQ_COMMIT);
    ASSERT_EQ_U(cmt.status_code, MESH_STATUS_SUCCESS); /* H&P, NOT H2E 126 */

    pump_pair(&a, &cap_a, &b, &cap_b, &now, 16u);
    ASSERT_TRUE(mesh_peering_is_estab(&a, MAC_B));
    ASSERT_TRUE(mesh_peering_is_estab(&b, MAC_A));
    ASSERT_FALSE(mesh_peering_find_peer_const(&a, MAC_B)->pmf_active);
    ASSERT_TRUE(mesh_peering_find_peer_const(&a, MAC_B)->has_peer_mgtk);
    ASSERT_TRUE(mesh_peering_find_peer_const(&b, MAC_A)->has_peer_mgtk);
}

int main(void)
{
    test_beacon_discovery_and_filtering();
    run_full_sae_mpm_estab(true, false);   /* H2E */
    run_full_sae_mpm_estab(false, false);  /* H&P */
    run_full_sae_mpm_estab(true, true);    /* Simultaneous initiation */
    test_unauth_mpm_open_and_tampered_ampe_rejected();
    test_retry_timeout_holding_and_pmf_close();
    test_openwrt_like_hp_nopmf_peer_and_basic_rates();

    if (g_failures != 0) {
        fprintf(stderr, "test_mesh_peering: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_mesh_peering: all tests passed\n");
    return 0;
}
