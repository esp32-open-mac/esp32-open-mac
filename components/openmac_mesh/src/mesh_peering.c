#include "mesh_peering.h"

#include <string.h>

static const uint8_t k_bcast_mac[MESH_MAC_ADDR_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
};

static const uint8_t k_supp_rates[8] = {
    0x82u, 0x84u, 0x8Bu, 0x96u, 0x8Cu, 0x12u, 0x98u, 0x24u
};

static const uint8_t k_ext_rates[4] = {
    0xB0u, 0x48u, 0x60u, 0x6Cu
};

static bool mac_is_broadcast(const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    return memcmp(mac, k_bcast_mac, MESH_MAC_ADDR_LEN) == 0;
}

static bool mac_is_zero(const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    static const uint8_t zeros[MESH_MAC_ADDR_LEN] = { 0 };
    return memcmp(mac, zeros, MESH_MAC_ADDR_LEN) == 0;
}

static uint16_t gen_nonzero_link_id(mesh_peering_ctx_t *ctx)
{
    uint16_t id = 0u;
    for (int i = 0; i < 8; i++) {
        uint8_t b[2] = { 0 };
        if (ctx->rng && ctx->rng(ctx->rng_ctx, b, sizeof(b)) == 0) {
            id = (uint16_t)(((uint16_t)b[0]) | ((uint16_t)b[1] << 8));
            if (id != 0u) {
                return id;
            }
        }
    }
    return 1u;
}

static void gen_random_bytes(mesh_peering_ctx_t *ctx, uint8_t *out, size_t len)
{
    if (!ctx || !out || len == 0u) {
        return;
    }
    if (!ctx->rng || ctx->rng(ctx->rng_ctx, out, len) != 0) {
        memset(out, 0xA5, len);
    }
}

uint32_t mesh_peering_calc_airtime_metric(uint32_t rate_01mbps, uint32_t err_permille)
{
    if (rate_01mbps == 0u) {
        rate_01mbps = 60u; /* Default 6.0 Mbps */
    }
    if (err_permille >= 999u) {
        return 0x00FFFFFFu;
    }
    /* IEEE 802.11-2020 §13.10.2 airtime metric in 0.01 TU units:
     * c_a = (O + (B_t << 8) / rate_01mbps) / (1 - e_f) */
    const uint64_t overhead = 75ULL;
    const uint64_t bt_scaled = (32ULL << 8);
    uint64_t base = overhead + (bt_scaled / (uint64_t)rate_01mbps);
    uint64_t metric = (base * 1000ULL) / (uint64_t)(1000u - err_permille);
    if (metric < 1ULL) {
        metric = 1ULL;
    }
    if (metric > 0x00FFFFFFULL) {
        metric = 0x00FFFFFFULL;
    }
    return (uint32_t)metric;
}

uint16_t mesh_peering_next_seq_num(mesh_peering_ctx_t *ctx)
{
    if (!ctx) {
        return 0u;
    }
    uint16_t seq = ctx->tx_seq_num;
    ctx->tx_seq_num = (uint16_t)((ctx->tx_seq_num + 1u) & 0x0FFFu);
    return seq;
}

static void notify_peer_event(mesh_peering_ctx_t *ctx,
                              const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                              bool established,
                              uint64_t now_us)
{
    if (ctx->event_fn) {
        ctx->event_fn(ctx->event_ctx, peer_mac, established, now_us);
    }
}

static void reset_peer_slot(mesh_peer_t *p)
{
    mesh_sae_clear(&p->sae);
    mesh_sae_clear(&p->reauth_sae);
    mesh_ct_zeroize(p->aek, sizeof(p->aek));
    mesh_ct_zeroize(p->mtk, sizeof(p->mtk));
    mesh_ct_zeroize(p->peer_mgtk, sizeof(p->peer_mgtk));
    mesh_ct_zeroize(p->peer_igtk, sizeof(p->peer_igtk));
    memset(p, 0, sizeof(*p));
    mesh_sae_init(&p->sae);
    mesh_sae_init(&p->reauth_sae);
    p->mpm_state = MESH_MPM_IDLE;
}

static void enter_mpm_state(mesh_peering_ctx_t *ctx,
                            mesh_peer_t *p,
                            mesh_mpm_state_t next_state,
                            uint64_t now_us)
{
    mesh_mpm_state_t prev = p->mpm_state;
    p->mpm_state = next_state;
    p->state_enter_us = now_us;

    if (prev != MESH_MPM_ESTAB && next_state == MESH_MPM_ESTAB) {
        p->mpm_retries = 0u;
        notify_peer_event(ctx, p->mac, true, now_us);
    } else if (prev == MESH_MPM_ESTAB && next_state != MESH_MPM_ESTAB) {
        notify_peer_event(ctx, p->mac, false, now_us);
    }
}

static mesh_peer_t *alloc_or_find_peer(mesh_peering_ctx_t *ctx,
                                       const uint8_t mac[MESH_MAC_ADDR_LEN],
                                       bool create,
                                       uint64_t now_us)
{
    if (!ctx || !mac || mac_is_zero(mac) || mac_is_broadcast(mac)) {
        return NULL;
    }
    if (memcmp(mac, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return NULL;
    }

    mesh_peer_t *free_slot = NULL;
    mesh_peer_t *oldest_idle_slot = NULL;
    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        mesh_peer_t *p = &ctx->peers[i];
        if (p->in_use) {
            if (memcmp(p->mac, mac, MESH_MAC_ADDR_LEN) == 0) {
                return p;
            }
            if (p->sae.state == MESH_SAE_NOTHING && p->mpm_state == MESH_MPM_IDLE) {
                if (!oldest_idle_slot || p->last_seen_us < oldest_idle_slot->last_seen_us) {
                    oldest_idle_slot = p;
                }
            }
        } else if (!free_slot) {
            free_slot = p;
        }
    }

    if (!create) {
        return NULL;
    }

    mesh_peer_t *slot = free_slot ? free_slot : oldest_idle_slot;
    if (!slot) {
        return NULL;
    }

    reset_peer_slot(slot);
    slot->in_use = true;
    memcpy(slot->mac, mac, MESH_MAC_ADDR_LEN);
    slot->aid = (uint16_t)((size_t)(slot - ctx->peers) + 1u);
    slot->last_seen_us = now_us;
    slot->state_enter_us = now_us;
    slot->last_rate_01mbps = 60u;
    slot->airtime_metric = mesh_peering_calc_airtime_metric(60u, 0u);
    slot->peer_accepting = true;
    return slot;
}

mesh_peer_t *mesh_peering_find_peer(mesh_peering_ctx_t *ctx,
                                    const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    if (!ctx || !mac) {
        return NULL;
    }
    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        if (ctx->peers[i].in_use &&
            memcmp(ctx->peers[i].mac, mac, MESH_MAC_ADDR_LEN) == 0) {
            return &ctx->peers[i];
        }
    }
    return NULL;
}

const mesh_peer_t *mesh_peering_find_peer_const(const mesh_peering_ctx_t *ctx,
                                                const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    if (!ctx || !mac) {
        return NULL;
    }
    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        if (ctx->peers[i].in_use &&
            memcmp(ctx->peers[i].mac, mac, MESH_MAC_ADDR_LEN) == 0) {
            return &ctx->peers[i];
        }
    }
    return NULL;
}

bool mesh_peering_is_estab(const mesh_peering_ctx_t *ctx,
                           const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    const mesh_peer_t *p = mesh_peering_find_peer_const(ctx, mac);
    return p != NULL && p->mpm_state == MESH_MPM_ESTAB;
}

uint8_t mesh_peering_estab_count(const mesh_peering_ctx_t *ctx)
{
    if (!ctx) {
        return 0u;
    }
    uint8_t cnt = 0u;
    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        if (ctx->peers[i].in_use && ctx->peers[i].mpm_state == MESH_MPM_ESTAB) {
            cnt++;
        }
    }
    return cnt;
}

static bool emit_tx(mesh_peering_ctx_t *ctx,
                    const uint8_t *frame,
                    size_t len,
                    uint32_t rate,
                    bool is_encrypted)
{
    if (!ctx->tx_fn) {
        return false;
    }
    return ctx->tx_fn(ctx->tx_ctx, frame, len, rate, is_encrypted);
}

static void fill_local_rsn(const mesh_peering_ctx_t *ctx, mesh_rsn_ie_t *rsn)
{
    memset(rsn, 0, sizeof(*rsn));
    rsn->version = 1u;
    rsn->group_cipher = MESH_CIPHER_CCMP_128;
    rsn->pairwise_count = 1u;
    rsn->pairwise_ciphers[0] = MESH_CIPHER_CCMP_128;
    rsn->akm_count = 1u;
    rsn->akm_suites[0] = MESH_AKM_SAE;
    rsn->has_caps = true;
    rsn->rsn_caps = 0u;
    if (ctx->cfg.pmf_enabled) {
        rsn->rsn_caps |= MESH_RSN_CAP_MFPC;
        if (ctx->cfg.pmf_required) {
            rsn->rsn_caps |= MESH_RSN_CAP_MFPR;
        }
        rsn->has_group_mgmt = true;
        rsn->group_mgmt_cipher = MESH_CIPHER_BIP_CMAC_128;
    }
}

static void fill_local_mesh_cfg(const mesh_peering_ctx_t *ctx, mesh_config_ie_t *mcfg)
{
    uint8_t estab = mesh_peering_estab_count(ctx);
    if (estab > 63u) {
        estab = 63u;
    }
    mcfg->path_sel_proto = MESH_CFG_PATH_SEL_HWMP;
    mcfg->path_sel_metric = MESH_CFG_METRIC_AIRTIME;
    mcfg->congestion_ctrl = MESH_CFG_CONGESTION_NONE;
    mcfg->sync_method = MESH_CFG_SYNC_NEIGHBOR_OFFSET;
    mcfg->auth_proto = ctx->cfg.sae_enabled ? MESH_CFG_AUTH_SAE : MESH_CFG_AUTH_NONE;
    mcfg->formation_info = (uint8_t)(estab << 1);
    mcfg->capability = MESH_CFG_CAP_ACCEPT_PEERINGS | MESH_CFG_CAP_FORWARDING;
}

bool mesh_peering_init(mesh_peering_ctx_t *ctx,
                       const mesh_peering_cfg_t *cfg,
                       mesh_rng_fn_t rng, void *rng_ctx,
                       mesh_tx_fn_t tx_fn, void *tx_ctx,
                       mesh_peer_event_fn_t event_fn, void *event_ctx,
                       uint64_t now_us)
{
    if (!ctx || !cfg || !rng || !tx_fn || cfg->mesh_id_len > MESH_ID_MAX_LEN) {
        return false;
    }
    if (cfg->sae_enabled && (cfg->passphrase_len == 0u || cfg->passphrase_len > MESH_PASSPHRASE_MAX_LEN)) {
        return false;
    }

    memset(ctx, 0, sizeof(*ctx));
    ctx->cfg = *cfg;
    if (ctx->cfg.beacon_interval_tu == 0u) {
        ctx->cfg.beacon_interval_tu = 100u;
    }
    if (ctx->cfg.mgmt_rate == 0u) {
        ctx->cfg.mgmt_rate = MESH_PHY_RATE_6M;
    }
    if (ctx->cfg.data_rate == 0u) {
        ctx->cfg.data_rate = MESH_PHY_RATE_6M;
    }
    ctx->rng = rng;
    ctx->rng_ctx = rng_ctx;
    ctx->tx_fn = tx_fn;
    ctx->tx_ctx = tx_ctx;
    ctx->event_fn = event_fn;
    ctx->event_ctx = event_ctx;
    ctx->start_us = now_us;

    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        mesh_sae_init(&ctx->peers[i].sae);
        mesh_sae_init(&ctx->peers[i].reauth_sae);
    }

    gen_random_bytes(ctx, ctx->own_mgtk, sizeof(ctx->own_mgtk));
    ctx->own_mgtk_key_id = 1u;
    ctx->own_mgtk_tx_pn = 0u;

    gen_random_bytes(ctx, ctx->own_igtk, sizeof(ctx->own_igtk));
    ctx->own_igtk_key_id = 4u;
    ctx->own_igtk_tx_ipn = 0u;

    gen_random_bytes(ctx, ctx->token_secret, sizeof(ctx->token_secret));
    return true;
}

bool mesh_peering_build_beacon(mesh_peering_ctx_t *ctx,
                               bool is_probe_resp,
                               const uint8_t ra[MESH_MAC_ADDR_LEN],
                               uint64_t now_us,
                               uint8_t *out_frame,
                               size_t out_cap,
                               size_t *out_len)
{
    if (!ctx || !ra || !out_frame || !out_len) {
        return false;
    }

    mesh_beacon_t bcn;
    memset(&bcn, 0, sizeof(bcn));
    bcn.timestamp = (now_us >= ctx->start_us) ? (now_us - ctx->start_us) : now_us;
    bcn.beacon_interval = ctx->cfg.beacon_interval_tu;
    bcn.capability = MESH_CAP_SHORT_SLOT_TIME | MESH_CAP_SHORT_PREAMBLE;
    if (ctx->cfg.sae_enabled) {
        bcn.capability |= MESH_CAP_PRIVACY;
    }

    bcn.has_ssid = true;
    bcn.ssid_len = 0u; /* Wildcard SSID for 802.11s mesh */

    bcn.has_supp_rates = true;
    bcn.supp_rates_len = sizeof(k_supp_rates);
    memcpy(bcn.supp_rates, k_supp_rates, sizeof(k_supp_rates));

    bcn.has_ds_params = true;
    bcn.channel = ctx->cfg.channel;

    bcn.has_ext_rates = true;
    bcn.ext_rates_len = sizeof(k_ext_rates);
    memcpy(bcn.ext_rates, k_ext_rates, sizeof(k_ext_rates));

    if (ctx->cfg.sae_enabled) {
        bcn.has_rsn = true;
        fill_local_rsn(ctx, &bcn.rsn);
        if (ctx->cfg.h2e_enabled) {
            bcn.has_rsnx = true;
            bcn.rsnx_len = 1u;
            bcn.rsnx_caps[0] = 0x20u; /* Bit 5: SAE H2E supported */
        }
    }

    bcn.has_mesh_id = true;
    bcn.mesh_id.len = ctx->cfg.mesh_id_len;
    if (ctx->cfg.mesh_id_len > 0u) {
        memcpy(bcn.mesh_id.mesh_id, ctx->cfg.mesh_id, ctx->cfg.mesh_id_len);
    }

    bcn.has_mesh_config = true;
    fill_local_mesh_cfg(ctx, &bcn.mesh_config);

    mesh_buf_t buf;
    mesh_buf_init_write(&buf, out_frame, out_cap);
    if (!mesh_frame_build_beacon(&buf, is_probe_resp, ra, ctx->cfg.own_mac,
                                 mesh_peering_next_seq_num(ctx), &bcn)) {
        return false;
    }

    *out_len = buf.len;
    return true;
}

bool mesh_peering_send_beacon(mesh_peering_ctx_t *ctx, uint64_t now_us)
{
    if (!ctx) {
        return false;
    }
    uint8_t frame[512];
    size_t frame_len = 0u;
    if (!mesh_peering_build_beacon(ctx, false, k_bcast_mac, now_us,
                                   frame, sizeof(frame), &frame_len)) {
        return false;
    }
    if (emit_tx(ctx, frame, frame_len, ctx->cfg.bcast_rate, false)) {
        ctx->stats.beacons_tx++;
        return true;
    }
    return false;
}

bool mesh_peering_send_probe_req(mesh_peering_ctx_t *ctx,
                                 const uint8_t ra[MESH_MAC_ADDR_LEN],
                                 uint64_t now_us)
{
    (void)now_us;
    if (!ctx) {
        return false;
    }
    const uint8_t *target_ra = ra ? ra : k_bcast_mac;

    mesh_probe_req_t req;
    memset(&req, 0, sizeof(req));
    req.has_ssid = true;
    req.ssid_len = 0u;
    req.has_supp_rates = true;
    req.supp_rates_len = sizeof(k_supp_rates);
    memcpy(req.supp_rates, k_supp_rates, sizeof(k_supp_rates));
    req.has_ext_rates = true;
    req.ext_rates_len = sizeof(k_ext_rates);
    memcpy(req.ext_rates, k_ext_rates, sizeof(k_ext_rates));
    req.has_mesh_id = true;
    req.mesh_id.len = ctx->cfg.mesh_id_len;
    if (ctx->cfg.mesh_id_len > 0u) {
        memcpy(req.mesh_id.mesh_id, ctx->cfg.mesh_id, ctx->cfg.mesh_id_len);
    }

    uint8_t frame[256];
    mesh_buf_t buf;
    mesh_buf_init_write(&buf, frame, sizeof(frame));
    if (!mesh_frame_build_probe_req(&buf, target_ra, ctx->cfg.own_mac,
                                    target_ra, mesh_peering_next_seq_num(ctx), &req)) {
        return false;
    }
    return emit_tx(ctx, frame, buf.len, ctx->cfg.bcast_rate, false);
}

static bool send_sae_commit_frame(mesh_peering_ctx_t *ctx,
                                  const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                                  const mesh_sae_commit_t *commit)
{
    uint8_t frame[320];
    mesh_buf_t buf;
    mesh_buf_init_write(&buf, frame, sizeof(frame));
    if (!mesh_frame_build_sae_commit(&buf, peer_mac, ctx->cfg.own_mac,
                                     mesh_peering_next_seq_num(ctx), commit)) {
        return false;
    }
    if (emit_tx(ctx, frame, buf.len, ctx->cfg.mgmt_rate, false)) {
        ctx->stats.sae_commits_tx++;
        return true;
    }
    return false;
}

static bool send_sae_confirm_frame(mesh_peering_ctx_t *ctx,
                                   const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                                   const mesh_sae_confirm_t *confirm)
{
    uint8_t frame[128];
    mesh_buf_t buf;
    mesh_buf_init_write(&buf, frame, sizeof(frame));
    if (!mesh_frame_build_sae_confirm(&buf, peer_mac, ctx->cfg.own_mac,
                                      mesh_peering_next_seq_num(ctx), confirm)) {
        return false;
    }
    if (emit_tx(ctx, frame, buf.len, ctx->cfg.mgmt_rate, false)) {
        ctx->stats.sae_confirms_tx++;
        return true;
    }
    return false;
}

static bool send_self_prot_frame(mesh_peering_ctx_t *ctx,
                                 mesh_peer_t *p,
                                 uint8_t action_code,
                                 uint16_t reason_code,
                                 uint64_t now_us)
{
    if (!ctx || !p) {
        return false;
    }

    mesh_self_prot_frame_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.action_code = action_code;

    if (action_code == MESH_ACTION_PEERING_OPEN ||
        action_code == MESH_ACTION_PEERING_CONFIRM) {
        if (ctx->cfg.sae_enabled &&
            (p->sae.state != MESH_SAE_ACCEPTED || !p->has_aek)) {
            return false;
        }
        if (p->local_link_id == 0u) {
            p->local_link_id = gen_nonzero_link_id(ctx);
            gen_random_bytes(ctx, p->local_nonce, sizeof(p->local_nonce));
        }

        sp.capability = MESH_CAP_SHORT_SLOT_TIME | MESH_CAP_SHORT_PREAMBLE;
        if (ctx->cfg.sae_enabled) {
            sp.capability |= MESH_CAP_PRIVACY;
        }
        sp.aid = p->aid;

        sp.has_supp_rates = true;
        sp.supp_rates_len = sizeof(k_supp_rates);
        memcpy(sp.supp_rates, k_supp_rates, sizeof(k_supp_rates));

        sp.has_ext_rates = true;
        sp.ext_rates_len = sizeof(k_ext_rates);
        memcpy(sp.ext_rates, k_ext_rates, sizeof(k_ext_rates));

        sp.has_mesh_id = true;
        sp.mesh_id.len = ctx->cfg.mesh_id_len;
        if (ctx->cfg.mesh_id_len > 0u) {
            memcpy(sp.mesh_id.mesh_id, ctx->cfg.mesh_id, ctx->cfg.mesh_id_len);
        }

        sp.has_mesh_config = true;
        fill_local_mesh_cfg(ctx, &sp.mesh_config);

        sp.has_mpm = true;
        sp.mpm.protocol_id = ctx->cfg.sae_enabled ? MESH_MPM_PROTO_AMPE : MESH_MPM_PROTO_MPM;
        sp.mpm.local_link_id = p->local_link_id;
        if (action_code == MESH_ACTION_PEERING_CONFIRM) {
            sp.mpm.has_peer_link_id = true;
            sp.mpm.peer_link_id = p->peer_link_id;
        }

        if (ctx->cfg.sae_enabled) {
            sp.mpm.has_chosen_pmk = true;
            memcpy(sp.mpm.chosen_pmk, p->sae.pmkid, MESH_SAE_PMKID_LEN);
            sp.has_rsn = true;
            fill_local_rsn(ctx, &sp.rsn);
        }
    } else if (action_code == MESH_ACTION_PEERING_CLOSE) {
        sp.has_mesh_id = true;
        sp.mesh_id.len = ctx->cfg.mesh_id_len;
        if (ctx->cfg.mesh_id_len > 0u) {
            memcpy(sp.mesh_id.mesh_id, ctx->cfg.mesh_id, ctx->cfg.mesh_id_len);
        }
        sp.has_mpm = true;
        sp.mpm.protocol_id = ctx->cfg.sae_enabled ? MESH_MPM_PROTO_AMPE : MESH_MPM_PROTO_MPM;
        sp.mpm.local_link_id = (p->local_link_id != 0u) ? p->local_link_id : 1u;
        if (p->peer_link_id != 0u) {
            sp.mpm.has_peer_link_id = true;
            sp.mpm.peer_link_id = p->peer_link_id;
        }
        sp.mpm.has_reason_code = true;
        sp.mpm.reason_code = reason_code;
        if (ctx->cfg.sae_enabled && p->sae.state == MESH_SAE_ACCEPTED) {
            sp.mpm.has_chosen_pmk = true;
            memcpy(sp.mpm.chosen_pmk, p->sae.pmkid, MESH_SAE_PMKID_LEN);
        }
    } else {
        return false;
    }

    uint8_t plain_frame[512];
    mesh_buf_t b;
    mesh_buf_init_write(&b, plain_frame, sizeof(plain_frame));

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_ACTION;
    memcpy(hdr.addr1, p->mac, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN);
    hdr.seq_num = mesh_peering_next_seq_num(ctx);

    if (!mesh_frame_write_hdr(&b, &hdr) ||
        !mesh_frame_write_self_prot_prefix(&b, &sp)) {
        return false;
    }

    /* IEEE 802.11s §12.11.5: AMPE AES-SIV protects Open, Confirm, and Close */
    bool include_ampe = ctx->cfg.sae_enabled &&
                        p->sae.state == MESH_SAE_ACCEPTED &&
                        p->has_aek;

    if (include_ampe) {
        mesh_ampe_ie_t ampe;
        memset(&ampe, 0, sizeof(ampe));
        ampe.selected_pairwise_cipher = MESH_CIPHER_CCMP_128;
        memcpy(ampe.local_nonce, p->local_nonce, MESH_NONCE_LEN);
        if (p->has_peer_nonce) {
            memcpy(ampe.peer_nonce, p->peer_nonce, MESH_NONCE_LEN);
        }

        if (action_code == MESH_ACTION_PEERING_OPEN) {
            ampe.has_mgtk = true;
            memcpy(ampe.mgtk, ctx->own_mgtk, MESH_KEY_128_LEN);
            for (unsigned i = 0; i < 6u; i++) {
                ampe.key_rsc[i] = (uint8_t)((ctx->own_mgtk_tx_pn >> (i * 8u)) & 0xFFu);
            }
            ampe.key_expiration = 0xFFFFFFFFu;

            if (ctx->cfg.pmf_enabled && (!p->has_peer_rsn || p->pmf_active)) {
                ampe.has_igtk = true;
                ampe.igtk_key_id = ctx->own_igtk_key_id;
                for (unsigned i = 0; i < 6u; i++) {
                    ampe.igtk_ipn[i] = (uint8_t)((ctx->own_igtk_tx_ipn >> (i * 8u)) & 0xFFu);
                }
                memcpy(ampe.igtk, ctx->own_igtk, MESH_KEY_128_LEN);
            }
        }

        /* Encrypt the complete AMPE IE including its 2-byte TLV header [EID=139, Len] */
        uint8_t ampe_ie_plain[162];
        mesh_buf_t ab;
        mesh_buf_init_write(&ab, ampe_ie_plain + 2u, sizeof(ampe_ie_plain) - 2u);
        if (!mesh_write_ampe_body(&ab, &ampe)) {
            return false;
        }
        ampe_ie_plain[0] = MESH_EID_AMPE;
        ampe_ie_plain[1] = (uint8_t)ab.len;
        size_t ampe_ie_len = 2u + ab.len;

        const uint8_t *action_body_before_mic = plain_frame + 24u;
        size_t action_body_before_mic_len = b.len - 24u;

        const uint8_t *ad_addr[3] = {
            hdr.addr2,
            hdr.addr1,
            action_body_before_mic
        };
        const size_t ad_len[3] = {
            MESH_MAC_ADDR_LEN,
            MESH_MAC_ADDR_LEN,
            action_body_before_mic_len
        };

        uint8_t siv_out[MESH_AES_SIV_IV_LEN + 162u];
        if (mesh_aes_siv_encrypt(p->aek, MESH_AMPE_AEK_LEN,
                                 ampe_ie_plain, ampe_ie_len,
                                 3u, ad_addr, ad_len, siv_out) != MESH_CRYPTO_OK) {
            mesh_ct_zeroize(ampe_ie_plain, sizeof(ampe_ie_plain));
            return false;
        }
        mesh_ct_zeroize(ampe_ie_plain, sizeof(ampe_ie_plain));

        if (!mesh_write_mic_ie(&b, siv_out) ||
            !mesh_buf_write_bytes(&b, siv_out + MESH_AES_SIV_IV_LEN, ampe_ie_len)) {
            mesh_ct_zeroize(siv_out, sizeof(siv_out));
            return false;
        }
        mesh_ct_zeroize(siv_out, sizeof(siv_out));
    }

    /* Self-Protected Action frames (Category 15) are never CCMP-encrypted */
    bool ok = emit_tx(ctx, plain_frame, b.len, ctx->cfg.mgmt_rate, false);

    if (ok) {
        p->last_tx_us = now_us;
        if (action_code == MESH_ACTION_PEERING_OPEN) {
            ctx->stats.mpm_opens_tx++;
        } else if (action_code == MESH_ACTION_PEERING_CONFIRM) {
            ctx->stats.mpm_confirms_tx++;
        } else if (action_code == MESH_ACTION_PEERING_CLOSE) {
            ctx->stats.mpm_closes_tx++;
        }
    }
    return ok;
}

static bool send_deauth_frame(mesh_peering_ctx_t *ctx,
                              mesh_peer_t *p,
                              uint16_t reason_code)
{
    uint8_t plain[64];
    mesh_buf_t b;
    mesh_buf_init_write(&b, plain, sizeof(plain));
    if (!mesh_frame_build_deauth(&b, p->mac, ctx->cfg.own_mac,
                                 mesh_peering_next_seq_num(ctx), reason_code)) {
        return false;
    }

    if (ctx->cfg.sae_enabled && p->mpm_state == MESH_MPM_ESTAB && p->has_mtk) {
        uint8_t enc[96];
        size_t enc_len = 0u;
        p->mgmt_tx_pn++;
        if (mesh_ccmp_encrypt_frame(p->mtk, p->mgmt_tx_pn, 0u,
                                    plain, 24u, plain + 24u, b.len - 24u,
                                    enc, sizeof(enc), &enc_len) != MESH_CRYPTO_OK) {
            return false;
        }
        return emit_tx(ctx, enc, enc_len, ctx->cfg.mgmt_rate, true);
    }

    return emit_tx(ctx, plain, b.len, ctx->cfg.mgmt_rate, false);
}

static void start_sae_commit(mesh_peering_ctx_t *ctx,
                             mesh_peer_t *p,
                             bool use_h2e,
                             uint64_t now_us)
{
    mesh_sae_clear(&p->sae);
    mesh_sae_init(&p->sae);
    p->sae_retries = 0u;
    p->has_anti_clogging_token = false;
    p->anti_clogging_token_len = 0u;

    mesh_sae_commit_t commit;
    if (mesh_sae_prepare_commit(&p->sae, ctx->cfg.own_mac, p->mac,
                                ctx->cfg.passphrase, ctx->cfg.passphrase_len,
                                ctx->cfg.mesh_id, ctx->cfg.mesh_id_len,
                                use_h2e, ctx->rng, ctx->rng_ctx, &commit) != MESH_CRYPTO_OK) {
        return;
    }

    p->sae.state = MESH_SAE_COMMITTED;
    p->last_tx_us = now_us;
    p->state_enter_us = now_us;
    send_sae_commit_frame(ctx, p->mac, &commit);
}

static void start_mpm_open(mesh_peering_ctx_t *ctx,
                           mesh_peer_t *p,
                           uint64_t now_us)
{
    if (ctx->cfg.sae_enabled && (p->sae.state != MESH_SAE_ACCEPTED || !p->has_aek)) {
        return;
    }
    if (p->local_link_id == 0u) {
        p->local_link_id = gen_nonzero_link_id(ctx);
        gen_random_bytes(ctx, p->local_nonce, sizeof(p->local_nonce));
    }
    p->mpm_retries = 0u;
    enter_mpm_state(ctx, p, MESH_MPM_OPN_SNT, now_us);
    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
}

bool mesh_peering_initiate(mesh_peering_ctx_t *ctx,
                           const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                           uint64_t now_us)
{
    if (!ctx || !peer_mac) {
        return false;
    }
    mesh_peer_t *p = alloc_or_find_peer(ctx, peer_mac, true, now_us);
    if (!p) {
        return false;
    }
    if (p->mpm_state == MESH_MPM_HOLDING || p->mpm_state == MESH_MPM_ESTAB) {
        return true;
    }
    if (ctx->cfg.sae_enabled) {
        if (p->sae.state == MESH_SAE_NOTHING) {
            start_sae_commit(ctx, p, ctx->cfg.h2e_enabled, now_us);
        } else if (p->sae.state == MESH_SAE_ACCEPTED && p->mpm_state == MESH_MPM_IDLE) {
            start_mpm_open(ctx, p, now_us);
        }
    } else if (p->mpm_state == MESH_MPM_IDLE) {
        start_mpm_open(ctx, p, now_us);
    }
    return true;
}

bool mesh_peering_close(mesh_peering_ctx_t *ctx,
                        const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                        uint16_t reason_code,
                        uint64_t now_us)
{
    if (!ctx || !peer_mac) {
        return false;
    }
    mesh_peer_t *p = mesh_peering_find_peer(ctx, peer_mac);
    if (!p) {
        return false;
    }
    if (p->mpm_state != MESH_MPM_IDLE && p->mpm_state != MESH_MPM_HOLDING) {
        send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CLOSE, reason_code, now_us);
        enter_mpm_state(ctx, p, MESH_MPM_HOLDING, now_us);
    }
    return true;
}

static bool rsn_matches_sae(const mesh_peering_ctx_t *ctx,
                            const mesh_rsn_ie_t *rsn,
                            bool *pmf_active_out)
{
    if (!rsn || rsn->group_cipher != MESH_CIPHER_CCMP_128) {
        return false;
    }
    bool pairwise_ok = false;
    for (uint16_t i = 0; i < rsn->pairwise_count; i++) {
        if (rsn->pairwise_ciphers[i] == MESH_CIPHER_CCMP_128) {
            pairwise_ok = true;
            break;
        }
    }
    if (!pairwise_ok) {
        return false;
    }

    bool akm_ok = false;
    for (uint16_t i = 0; i < rsn->akm_count; i++) {
        if (rsn->akm_suites[i] == MESH_AKM_SAE) {
            akm_ok = true;
            break;
        }
    }
    if (!akm_ok) {
        return false;
    }

    bool peer_mfpc = rsn->has_caps && ((rsn->rsn_caps & MESH_RSN_CAP_MFPC) != 0u);
    bool peer_mfpr = rsn->has_caps && ((rsn->rsn_caps & MESH_RSN_CAP_MFPR) != 0u);

    if (ctx->cfg.pmf_required && !peer_mfpc) {
        return false;
    }
    if (peer_mfpr && !ctx->cfg.pmf_enabled) {
        return false;
    }

    if (pmf_active_out) {
        *pmf_active_out = ctx->cfg.pmf_enabled && peer_mfpc;
    }
    return true;
}

static bool mesh_id_matches(const mesh_peering_ctx_t *ctx, const mesh_id_ie_t *id)
{
    if (!id || id->len != ctx->cfg.mesh_id_len) {
        return false;
    }
    if (id->len == 0u) {
        return true;
    }
    return memcmp(id->mesh_id, ctx->cfg.mesh_id, id->len) == 0;
}

static bool mesh_cfg_matches(const mesh_peering_ctx_t *ctx, const mesh_config_ie_t *mcfg)
{
    if (!mcfg) {
        return false;
    }
    uint8_t expected_auth = ctx->cfg.sae_enabled ? MESH_CFG_AUTH_SAE : MESH_CFG_AUTH_NONE;
    return mcfg->path_sel_proto == MESH_CFG_PATH_SEL_HWMP &&
           mcfg->path_sel_metric == MESH_CFG_METRIC_AIRTIME &&
           mcfg->auth_proto == expected_auth;
}

static void handle_beacon_or_probe_resp(mesh_peering_ctx_t *ctx,
                                        const mesh_mac_hdr_t *hdr,
                                        const uint8_t *body,
                                        size_t body_len,
                                        int8_t rssi,
                                        uint32_t rate_01mbps,
                                        uint64_t now_us)
{
    mesh_beacon_t bcn;
    if (!mesh_frame_parse_beacon(body, body_len, &bcn)) {
        return;
    }
    ctx->stats.beacons_rx++;

    if (!bcn.has_mesh_id || !mesh_id_matches(ctx, &bcn.mesh_id) ||
        !bcn.has_mesh_config || !mesh_cfg_matches(ctx, &bcn.mesh_config)) {
        return;
    }

    if (bcn.has_ds_params && ctx->cfg.channel != 0u && bcn.channel != ctx->cfg.channel) {
        return;
    }

    bool pmf_active = false;
    if (ctx->cfg.sae_enabled) {
        if (!bcn.has_rsn || !rsn_matches_sae(ctx, &bcn.rsn, &pmf_active)) {
            return;
        }
    } else {
        if (bcn.has_rsn || (bcn.capability & MESH_CAP_PRIVACY) != 0u) {
            return;
        }
    }

    mesh_peer_t *p = alloc_or_find_peer(ctx, hdr->addr2, true, now_us);
    if (!p) {
        return;
    }

    p->last_seen_us = now_us;
    p->last_rssi = rssi;
    if (rate_01mbps > 0u) {
        p->last_rate_01mbps = rate_01mbps;
        p->airtime_metric = mesh_peering_calc_airtime_metric(rate_01mbps, 0u);
    }
    p->peer_accepting = (bcn.mesh_config.capability & MESH_CFG_CAP_ACCEPT_PEERINGS) != 0u;
    p->peer_h2e = bcn.has_rsnx && bcn.rsnx_len >= 1u && ((bcn.rsnx_caps[0] & 0x20u) != 0u);
    if (ctx->cfg.sae_enabled && p->mpm_state != MESH_MPM_ESTAB) {
        p->pmf_active = pmf_active;
        p->has_peer_rsn = true;
    }

    if (!p->peer_accepting || p->mpm_state == MESH_MPM_HOLDING) {
        return;
    }

    if (ctx->cfg.sae_enabled) {
        if (p->sae.state == MESH_SAE_NOTHING) {
            start_sae_commit(ctx, p, ctx->cfg.h2e_enabled && p->peer_h2e, now_us);
        } else if (p->sae.state == MESH_SAE_ACCEPTED && p->mpm_state == MESH_MPM_IDLE) {
            start_mpm_open(ctx, p, now_us);
        }
    } else {
        if (p->mpm_state == MESH_MPM_IDLE) {
            start_mpm_open(ctx, p, now_us);
        }
    }
}

static void handle_probe_req(mesh_peering_ctx_t *ctx,
                             const mesh_mac_hdr_t *hdr,
                             const uint8_t *body,
                             size_t body_len,
                             uint64_t now_us)
{
    mesh_probe_req_t req;
    if (!mesh_frame_parse_probe_req(body, body_len, &req)) {
        return;
    }
    ctx->stats.probes_rx++;

    if (req.has_mesh_id && req.mesh_id.len != 0u &&
        !mesh_id_matches(ctx, &req.mesh_id)) {
        return;
    }
    if (req.has_ssid && req.ssid_len != 0u &&
        (req.ssid_len != ctx->cfg.mesh_id_len ||
         memcmp(req.ssid, ctx->cfg.mesh_id, req.ssid_len) != 0)) {
        return;
    }

    uint8_t resp[512];
    size_t resp_len = 0u;
    if (mesh_peering_build_beacon(ctx, true, hdr->addr2, now_us,
                                   resp, sizeof(resp), &resp_len)) {
        (void)emit_tx(ctx, resp, resp_len, ctx->cfg.mgmt_rate, false);
    }
}

static bool compute_anti_clogging_token(const mesh_peering_ctx_t *ctx,
                                        const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                                        uint8_t token_out[32])
{
    return mesh_hmac_sha256(ctx->token_secret, sizeof(ctx->token_secret),
                            peer_mac, MESH_MAC_ADDR_LEN, token_out) == MESH_CRYPTO_OK;
}

static uint8_t count_active_sae_committed(const mesh_peering_ctx_t *ctx)
{
    uint8_t cnt = 0u;
    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        if (ctx->peers[i].in_use &&
            (ctx->peers[i].sae.state == MESH_SAE_COMMITTED ||
             ctx->peers[i].sae.state == MESH_SAE_CONFIRMED)) {
            cnt++;
        }
    }
    return cnt;
}

static void handle_sae_auth(mesh_peering_ctx_t *ctx,
                            const mesh_mac_hdr_t *hdr,
                            const uint8_t *body,
                            size_t body_len,
                            uint64_t now_us)
{
    if (!ctx->cfg.sae_enabled) {
        return;
    }

    uint16_t auth_seq = 0u;
    mesh_sae_commit_t commit;
    mesh_sae_confirm_t confirm;
    if (!mesh_frame_parse_sae_auth(body, body_len, &auth_seq, &commit, &confirm)) {
        return;
    }

    if (auth_seq == MESH_SAE_SEQ_COMMIT) {
        ctx->stats.sae_commits_rx++;

        if (commit.status_code == MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
            mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr->addr2);
            if (p && p->sae.state == MESH_SAE_COMMITTED && p->sae.has_commit &&
                commit.has_token && commit.token_len > 0u) {
                memcpy(p->anti_clogging_token, commit.token, commit.token_len);
                p->anti_clogging_token_len = commit.token_len;
                p->has_anti_clogging_token = true;

                mesh_sae_commit_t retry_commit;
                if (mesh_sae_export_commit(&p->sae, commit.token, commit.token_len,
                                           &retry_commit) == MESH_CRYPTO_OK) {
                    p->last_seen_us = now_us;
                    p->last_tx_us = now_us;
                    send_sae_commit_frame(ctx, p->mac, &retry_commit);
                }
            }
            return;
        }

        if (commit.status_code == MESH_STATUS_UNSUPPORTED_GROUP) {
            mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr->addr2);
            if (p && p->sae.state != MESH_SAE_ACCEPTED) {
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
            }
            return;
        }

        if (commit.status_code != MESH_STATUS_SUCCESS &&
            commit.status_code != MESH_STATUS_SAE_HASH_TO_ELEMENT) {
            return;
        }

        if (commit.group != MESH_SAE_GROUP_P256) {
            mesh_sae_commit_t rej;
            memset(&rej, 0, sizeof(rej));
            rej.status_code = MESH_STATUS_UNSUPPORTED_GROUP;
            rej.group = commit.group;
            send_sae_commit_frame(ctx, hdr->addr2, &rej);
            return;
        }

        if (commit.is_h2e && !ctx->cfg.h2e_enabled) {
            mesh_sae_commit_t rej;
            memset(&rej, 0, sizeof(rej));
            rej.status_code = MESH_STATUS_UNSPECIFIED_FAILURE;
            send_sae_commit_frame(ctx, hdr->addr2, &rej);
            return;
        }

        mesh_peer_t *existing = mesh_peering_find_peer(ctx, hdr->addr2);
        bool need_token_check = ctx->cfg.anti_clogging_enabled ||
                                (existing == NULL &&
                                 count_active_sae_committed(ctx) >= MESH_ANTI_CLOGGING_THRESHOLD);
        if (need_token_check && (!existing || !existing->sae.has_commit)) {
            uint8_t expected_tok[32];
            if (compute_anti_clogging_token(ctx, hdr->addr2, expected_tok)) {
                bool token_ok = commit.has_token &&
                                commit.token_len == sizeof(expected_tok) &&
                                mesh_ct_memcmp(commit.token, expected_tok, sizeof(expected_tok)) == 0;
                if (!token_ok) {
                    mesh_sae_commit_t challenge;
                    memset(&challenge, 0, sizeof(challenge));
                    challenge.status_code = MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ;
                    challenge.group = MESH_SAE_GROUP_P256;
                    challenge.is_h2e = commit.is_h2e;
                    challenge.has_token = true;
                    challenge.token_len = sizeof(expected_tok);
                    memcpy(challenge.token, expected_tok, sizeof(expected_tok));
                    send_sae_commit_frame(ctx, hdr->addr2, &challenge);
                    return;
                }
            }
        }

        mesh_peer_t *p = existing ? existing : alloc_or_find_peer(ctx, hdr->addr2, true, now_us);
        if (!p) {
            return;
        }
        p->last_seen_us = now_us;

        if (p->sae.state == MESH_SAE_ACCEPTED) {
            if (p->sae.has_peer_scalar_accepted &&
                mesh_ct_memcmp(commit.scalar, p->sae.peer_scalar_accepted,
                               MESH_SAE_P256_SCALAR_LEN) == 0) {
                return;
            }
            if (p->sae.has_commit &&
                mesh_ct_memcmp(commit.scalar, p->sae.own_scalar,
                               MESH_SAE_P256_SCALAR_LEN) == 0 &&
                mesh_ct_memcmp(commit.element, p->sae.own_element,
                               MESH_SAE_P256_ELEMENT_LEN) == 0) {
                return;
            }

            /* Stage re-auth in temporary SAE context; never tear down ESTAB until Confirm verifies */
            mesh_sae_clear(&p->reauth_sae);
            mesh_sae_init(&p->reauth_sae);
            p->has_reauth_sae = false;

            mesh_sae_commit_t own_commit;
            if (mesh_sae_prepare_commit(&p->reauth_sae, ctx->cfg.own_mac, p->mac,
                                        ctx->cfg.passphrase, ctx->cfg.passphrase_len,
                                        ctx->cfg.mesh_id, ctx->cfg.mesh_id_len,
                                        commit.is_h2e && ctx->cfg.h2e_enabled,
                                        ctx->rng, ctx->rng_ctx, &own_commit) != MESH_CRYPTO_OK) {
                mesh_sae_clear(&p->reauth_sae);
                mesh_sae_init(&p->reauth_sae);
                return;
            }
            int err = MESH_CRYPTO_OK;
            uint16_t st = mesh_sae_process_commit(&p->reauth_sae, &commit, ctx->rng, ctx->rng_ctx, &err);
            if (st != MESH_STATUS_SUCCESS || err != MESH_CRYPTO_OK) {
                mesh_sae_clear(&p->reauth_sae);
                mesh_sae_init(&p->reauth_sae);
                return;
            }

            p->reauth_sae.state = MESH_SAE_CONFIRMED;
            p->reauth_sae.sync = 0u;
            p->has_reauth_sae = true;
            send_sae_commit_frame(ctx, p->mac, &own_commit);

            mesh_sae_confirm_t cfm;
            if (mesh_sae_build_confirm(&p->reauth_sae, false, &cfm) == MESH_CRYPTO_OK) {
                send_sae_confirm_frame(ctx, p->mac, &cfm);
            }
            return;
        }

        if (p->sae.state == MESH_SAE_NOTHING) {
            bool use_h2e = commit.is_h2e && ctx->cfg.h2e_enabled;
            mesh_sae_commit_t own_commit;
            if (mesh_sae_prepare_commit(&p->sae, ctx->cfg.own_mac, p->mac,
                                        ctx->cfg.passphrase, ctx->cfg.passphrase_len,
                                        ctx->cfg.mesh_id, ctx->cfg.mesh_id_len,
                                        use_h2e, ctx->rng, ctx->rng_ctx,
                                        &own_commit) != MESH_CRYPTO_OK) {
                return;
            }
            int err = MESH_CRYPTO_OK;
            uint16_t st = mesh_sae_process_commit(&p->sae, &commit, ctx->rng, ctx->rng_ctx, &err);
            if (err == MESH_CRYPTO_ERR_SILENT_DISCARD) {
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
                return;
            }
            if (st != MESH_STATUS_SUCCESS || err != MESH_CRYPTO_OK) {
                mesh_sae_commit_t rej;
                memset(&rej, 0, sizeof(rej));
                rej.status_code = st;
                rej.group = commit.group;
                send_sae_commit_frame(ctx, p->mac, &rej);
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
                return;
            }

            p->sae.state = MESH_SAE_CONFIRMED;
            p->sae.sync = 0u;
            p->state_enter_us = now_us;
            p->last_tx_us = now_us;
            send_sae_commit_frame(ctx, p->mac, &own_commit);

            mesh_sae_confirm_t own_confirm;
            if (mesh_sae_build_confirm(&p->sae, false, &own_confirm) == MESH_CRYPTO_OK) {
                send_sae_confirm_frame(ctx, p->mac, &own_confirm);
            }
            return;
        }

        if (p->sae.state == MESH_SAE_COMMITTED) {
            /* If we initiated H2E and peer replied H&P, re-prepare PWE as H&P so both match */
            if (p->sae.h2e && !commit.is_h2e && !p->sae.has_peer_commit) {
                mesh_sae_commit_t hp_commit;
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
                if (mesh_sae_prepare_commit(&p->sae, ctx->cfg.own_mac, p->mac,
                                            ctx->cfg.passphrase, ctx->cfg.passphrase_len,
                                            ctx->cfg.mesh_id, ctx->cfg.mesh_id_len,
                                            false, ctx->rng, ctx->rng_ctx,
                                            &hp_commit) != MESH_CRYPTO_OK) {
                    return;
                }
                p->sae.state = MESH_SAE_COMMITTED;
                send_sae_commit_frame(ctx, p->mac, &hp_commit);
            }

            int err = MESH_CRYPTO_OK;
            uint16_t st = mesh_sae_process_commit(&p->sae, &commit, ctx->rng, ctx->rng_ctx, &err);
            if (err == MESH_CRYPTO_ERR_SILENT_DISCARD) {
                return;
            }
            if (st != MESH_STATUS_SUCCESS || err != MESH_CRYPTO_OK) {
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
                return;
            }

            p->sae.state = MESH_SAE_CONFIRMED;
            p->sae.sync = 0u;
            p->state_enter_us = now_us;
            p->last_tx_us = now_us;

            mesh_sae_confirm_t own_confirm;
            if (mesh_sae_build_confirm(&p->sae, false, &own_confirm) == MESH_CRYPTO_OK) {
                send_sae_confirm_frame(ctx, p->mac, &own_confirm);
            }
            return;
        }

        if (p->sae.state == MESH_SAE_CONFIRMED) {
            if (p->sae.sync >= MESH_SAE_MAX_SYNC) {
                ctx->stats.sae_auth_failures++;
                send_deauth_frame(ctx, p, MESH_REASON_UNSPECIFIED);
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
                return;
            }
            p->sae.sync++;
            int err = MESH_CRYPTO_OK;
            uint16_t st = mesh_sae_process_commit(&p->sae, &commit, ctx->rng, ctx->rng_ctx, &err);
            if (err == MESH_CRYPTO_ERR_SILENT_DISCARD || st != MESH_STATUS_SUCCESS) {
                return;
            }

            mesh_sae_commit_t own_commit;
            const uint8_t *tok = p->has_anti_clogging_token ? p->anti_clogging_token : NULL;
            size_t tlen = p->has_anti_clogging_token ? p->anti_clogging_token_len : 0u;
            if (mesh_sae_export_commit(&p->sae, tok, tlen, &own_commit) == MESH_CRYPTO_OK) {
                send_sae_commit_frame(ctx, p->mac, &own_commit);
            }
            mesh_sae_confirm_t own_confirm;
            if (mesh_sae_build_confirm(&p->sae, false, &own_confirm) == MESH_CRYPTO_OK) {
                send_sae_confirm_frame(ctx, p->mac, &own_confirm);
            }
            p->last_tx_us = now_us;
        }
    } else if (auth_seq == MESH_SAE_SEQ_CONFIRM) {
        ctx->stats.sae_confirms_rx++;
        mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr->addr2);
        if (!p) {
            return;
        }
        p->last_seen_us = now_us;

        if (p->sae.state == MESH_SAE_CONFIRMED) {
            int rc = mesh_sae_verify_confirm(&p->sae, &confirm);
            if (rc == MESH_CRYPTO_OK) {
                p->sae.state = MESH_SAE_ACCEPTED;
                memcpy(p->sae.peer_scalar_accepted, p->sae.peer_scalar, MESH_SAE_P256_SCALAR_LEN);
                p->sae.has_peer_scalar_accepted = true;
                p->sae.sync = 0u;
                p->sae_retries = 0u;

                if (mesh_ampe_derive_aek(p->sae.pmk, ctx->cfg.own_mac, p->mac, p->aek) == MESH_CRYPTO_OK) {
                    p->has_aek = true;
                    if (p->mpm_state == MESH_MPM_IDLE) {
                        start_mpm_open(ctx, p, now_us);
                    }
                }
            } else {
                ctx->stats.sae_auth_failures++;
                send_deauth_frame(ctx, p, MESH_REASON_UNSPECIFIED);
                mesh_sae_clear(&p->sae);
                mesh_sae_init(&p->sae);
            }
        } else if (p->sae.state == MESH_SAE_ACCEPTED) {
            if (p->has_reauth_sae && p->reauth_sae.state == MESH_SAE_CONFIRMED) {
                int rc = mesh_sae_verify_confirm(&p->reauth_sae, &confirm);
                if (rc == MESH_CRYPTO_OK) {
                    /* Peer proved passphrase possession: promote reauth_sae and reset MPM */
                    mesh_sae_clear(&p->sae);
                    p->sae = p->reauth_sae;
                    p->sae.state = MESH_SAE_ACCEPTED;
                    memcpy(p->sae.peer_scalar_accepted, p->sae.peer_scalar,
                           MESH_SAE_P256_SCALAR_LEN);
                    p->sae.has_peer_scalar_accepted = true;
                    p->sae.sync = 0u;
                    p->sae_retries = 0u;
                    mesh_ct_zeroize(&p->reauth_sae, sizeof(p->reauth_sae));
                    mesh_sae_init(&p->reauth_sae);
                    p->has_reauth_sae = false;

                    if (p->mpm_state != MESH_MPM_IDLE) {
                        enter_mpm_state(ctx, p, MESH_MPM_IDLE, now_us);
                    }
                    p->local_link_id = 0u;
                    p->peer_link_id = 0u;
                    p->has_peer_nonce = false;
                    p->has_aek = false;
                    p->has_mtk = false;
                    p->tx_pn = 0u;
                    memset(p->rx_pn, 0, sizeof(p->rx_pn));
                    p->mgmt_tx_pn = 0u;
                    p->mgmt_rx_pn = 0u;
                    p->has_peer_mgtk = false;
                    memset(p->peer_mgtk_rx_pn, 0, sizeof(p->peer_mgtk_rx_pn));
                    p->peer_mgtk_rx_mgmt_pn = 0u;
                    p->has_peer_igtk = false;
                    p->peer_igtk_rx_ipn = 0u;
                    mesh_ct_zeroize(p->aek, sizeof(p->aek));
                    mesh_ct_zeroize(p->mtk, sizeof(p->mtk));

                    if (mesh_ampe_derive_aek(p->sae.pmk, ctx->cfg.own_mac, p->mac, p->aek) == MESH_CRYPTO_OK) {
                        p->has_aek = true;
                        start_mpm_open(ctx, p, now_us);
                    }
                } else {
                    ctx->stats.sae_auth_failures++;
                    mesh_sae_clear(&p->reauth_sae);
                    mesh_sae_init(&p->reauth_sae);
                    p->has_reauth_sae = false;
                }
                return;
            }
            int rc = mesh_sae_verify_confirm(&p->sae, &confirm);
            if (rc == MESH_CRYPTO_OK && p->sae.sync < MESH_SAE_MAX_SYNC) {
                p->sae.sync++;
                mesh_sae_confirm_t recfm;
                if (mesh_sae_build_confirm(&p->sae, true, &recfm) == MESH_CRYPTO_OK) {
                    send_sae_confirm_frame(ctx, p->mac, &recfm);
                }
            }
        }
    }
}

static bool decrypt_and_parse_ampe(mesh_peering_ctx_t *ctx,
                                   mesh_peer_t *p,
                                   const mesh_mac_hdr_t *hdr,
                                   const uint8_t *action_body,
                                   const mesh_self_prot_frame_t *sp,
                                   mesh_ampe_ie_t *ampe_out)
{
    if (!sp->has_mic || !sp->has_ampe || !sp->ampe_cipher_ptr ||
        sp->ampe_cipher_len < (2u + 68u) || sp->ampe_cipher_len > 257u ||
        !p->has_aek) {
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }
    if (sp->has_mpm && sp->mpm.has_chosen_pmk &&
        mesh_ct_memcmp(sp->mpm.chosen_pmk, p->sae.pmkid, MESH_SAE_PMKID_LEN) != 0) {
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }

    uint8_t siv_in[MESH_AES_SIV_IV_LEN + 257u];
    uint8_t plain[257u];
    memcpy(siv_in, sp->mic, MESH_AES_SIV_IV_LEN);
    memcpy(siv_in + MESH_AES_SIV_IV_LEN, sp->ampe_cipher_ptr, sp->ampe_cipher_len);

    const uint8_t *ad_addr[3] = {
        hdr->addr2,
        hdr->addr1,
        action_body
    };
    const size_t ad_len[3] = {
        MESH_MAC_ADDR_LEN,
        MESH_MAC_ADDR_LEN,
        sp->action_body_before_mic_len
    };

    int rc = mesh_aes_siv_decrypt(p->aek, MESH_AMPE_AEK_LEN,
                                  siv_in, MESH_AES_SIV_IV_LEN + sp->ampe_cipher_len,
                                  3u, ad_addr, ad_len, plain);
    mesh_ct_zeroize(siv_in, sizeof(siv_in));
    if (rc != MESH_CRYPTO_OK) {
        mesh_ct_zeroize(plain, sizeof(plain));
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }

    /* Decrypted payload is a complete AMPE IE: [EID=139][Len][body...] */
    if (plain[0] != MESH_EID_AMPE ||
        plain[1] < 68u ||
        (size_t)plain[1] + 2u > sp->ampe_cipher_len) {
        mesh_ct_zeroize(plain, sizeof(plain));
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }

    bool ok = mesh_parse_ampe_body(plain + 2u, plain[1], ampe_out);
    mesh_ct_zeroize(plain, sizeof(plain));
    if (!ok) {
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }
    if (ampe_out->selected_pairwise_cipher != MESH_CIPHER_CCMP_128) {
        ctx->stats.ampe_decrypt_errors++;
        return false;
    }
    return true;
}

static bool derive_peer_mtk_if_ready(mesh_peering_ctx_t *ctx, mesh_peer_t *p)
{
    if (!ctx->cfg.sae_enabled) {
        return true;
    }
    if (p->has_mtk) {
        return true;
    }
    if (!p->has_peer_nonce || p->local_link_id == 0u || p->peer_link_id == 0u) {
        return false;
    }
    if (mesh_ampe_derive_mtk(p->sae.pmk,
                             p->local_nonce, p->peer_nonce,
                             p->local_link_id, p->peer_link_id,
                             ctx->cfg.own_mac, p->mac,
                             p->mtk) != MESH_CRYPTO_OK) {
        return false;
    }
    p->has_mtk = true;
    p->tx_pn = 0u;
    memset(p->rx_pn, 0, sizeof(p->rx_pn));
    p->mgmt_tx_pn = 0u;
    p->mgmt_rx_pn = 0u;
    return true;
}

static void apply_ampe_keys(mesh_peer_t *p, const mesh_ampe_ie_t *ampe)
{
    if (!p->has_peer_nonce) {
        memcpy(p->peer_nonce, ampe->local_nonce, MESH_NONCE_LEN);
        p->has_peer_nonce = true;
    }

    if (ampe->has_mgtk && !p->has_peer_mgtk) {
        memcpy(p->peer_mgtk, ampe->mgtk, MESH_KEY_128_LEN);
        p->peer_mgtk_key_id = 1u;
        uint64_t rsc_pn = 0u;
        for (unsigned i = 0; i < 6u; i++) {
            rsc_pn |= ((uint64_t)ampe->key_rsc[i]) << (i * 8u);
        }
        for (unsigned tid = 0; tid < 16u; tid++) {
            p->peer_mgtk_rx_pn[tid] = rsc_pn;
        }
        p->peer_mgtk_rx_mgmt_pn = rsc_pn;
        p->has_peer_mgtk = true;
    }
    if (ampe->has_igtk && !p->has_peer_igtk) {
        memcpy(p->peer_igtk, ampe->igtk, MESH_KEY_128_LEN);
        p->peer_igtk_key_id = ampe->igtk_key_id;
        uint64_t ipn = 0u;
        for (unsigned i = 0; i < 6u; i++) {
            ipn |= ((uint64_t)ampe->igtk_ipn[i]) << (i * 8u);
        }
        p->peer_igtk_rx_ipn = ipn;
        p->has_peer_igtk = true;
    }
}

static void handle_self_prot_action(mesh_peering_ctx_t *ctx,
                                    const mesh_mac_hdr_t *hdr,
                                    const uint8_t *body,
                                    size_t body_len,
                                    uint64_t now_us)
{
    mesh_self_prot_frame_t sp;
    if (!mesh_frame_parse_self_prot(body, body_len, &sp)) {
        return;
    }

    mesh_peer_t *p = alloc_or_find_peer(ctx, hdr->addr2, !ctx->cfg.sae_enabled, now_us);
    if (!p) {
        if (ctx->cfg.sae_enabled && sp.action_code != MESH_ACTION_PEERING_CLOSE) {
            ctx->stats.unauth_mpm_rejected++;
        }
        return;
    }

    /* Self-Protected Action frames (Open, Confirm, Close) are never CCMP-encrypted */
    if (hdr->protected_frame) {
        return;
    }

    if (sp.action_code == MESH_ACTION_PEERING_CLOSE) {
        ctx->stats.mpm_closes_rx++;
        if (sp.has_mesh_id && !mesh_id_matches(ctx, &sp.mesh_id)) {
            return;
        }
        if (ctx->cfg.sae_enabled &&
            (p->mpm_state == MESH_MPM_ESTAB || p->sae.state == MESH_SAE_ACCEPTED)) {
            mesh_ampe_ie_t ampe;
            if (!decrypt_and_parse_ampe(ctx, p, hdr, body, &sp, &ampe)) {
                return;
            }
        }
        if (p->mpm_state != MESH_MPM_IDLE && p->mpm_state != MESH_MPM_HOLDING) {
            if (!sp.has_mpm || !sp.mpm.has_peer_link_id ||
                sp.mpm.peer_link_id == p->local_link_id || p->local_link_id == 0u) {
                enter_mpm_state(ctx, p, MESH_MPM_HOLDING, now_us);
            }
        }
        return;
    }

    /* SAE authentication precondition for MPM Open / Confirm */
    if (ctx->cfg.sae_enabled && (p->sae.state != MESH_SAE_ACCEPTED || !p->has_aek)) {
        ctx->stats.unauth_mpm_rejected++;
        return;
    }

    if (!sp.has_mesh_id || !mesh_id_matches(ctx, &sp.mesh_id) ||
        !sp.has_mesh_config || !mesh_cfg_matches(ctx, &sp.mesh_config) ||
        !sp.has_mpm || sp.mpm.local_link_id == 0u) {
        return;
    }

    bool pmf_negotiated = false;
    if (ctx->cfg.sae_enabled) {
        if (!sp.has_rsn || !rsn_matches_sae(ctx, &sp.rsn, &pmf_negotiated)) {
            ctx->stats.unauth_mpm_rejected++;
            return;
        }
    }

    p->last_seen_us = now_us;

    if (sp.action_code == MESH_ACTION_PEERING_OPEN) {
        ctx->stats.mpm_opens_rx++;
        if (p->mpm_state == MESH_MPM_HOLDING) {
            return;
        }

        if (p->mpm_state == MESH_MPM_ESTAB) {
            if (!ctx->cfg.sae_enabled) {
                /* Handle open-mesh peer reboot (new local_link_id while ESTAB) */
                if (p->peer_link_id != sp.mpm.local_link_id) {
                    p->local_link_id = gen_nonzero_link_id(ctx);
                    p->peer_link_id = sp.mpm.local_link_id;
                    enter_mpm_state(ctx, p, MESH_MPM_OPN_RCVD, now_us);
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
                    return;
                }
                send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
                return;
            }

            if (sp.mpm.local_link_id != p->peer_link_id) {
                return;
            }
            mesh_ampe_ie_t ampe;
            if (!decrypt_and_parse_ampe(ctx, p, hdr, body, &sp, &ampe)) {
                return;
            }
            if (mesh_ct_memcmp(ampe.local_nonce, p->peer_nonce, MESH_NONCE_LEN) != 0) {
                ctx->stats.ampe_decrypt_errors++;
                return;
            }
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
            return;
        }

        if (p->peer_link_id != 0u && sp.mpm.local_link_id != p->peer_link_id) {
            return;
        }

        if (ctx->cfg.sae_enabled) {
            mesh_ampe_ie_t ampe;
            if (!decrypt_and_parse_ampe(ctx, p, hdr, body, &sp, &ampe)) {
                return;
            }
            if (!ampe.has_mgtk || (pmf_negotiated && !ampe.has_igtk)) {
                ctx->stats.ampe_decrypt_errors++;
                return;
            }
            if (p->has_peer_nonce) {
                if (mesh_ct_memcmp(ampe.local_nonce, p->peer_nonce, MESH_NONCE_LEN) != 0) {
                    ctx->stats.ampe_decrypt_errors++;
                    return;
                }
            }
            apply_ampe_keys(p, &ampe);
            p->pmf_active = pmf_negotiated;
        }

        p->peer_link_id = sp.mpm.local_link_id;
        if (p->local_link_id == 0u) {
            p->local_link_id = gen_nonzero_link_id(ctx);
            gen_random_bytes(ctx, p->local_nonce, sizeof(p->local_nonce));
        }

        if (!derive_peer_mtk_if_ready(ctx, p)) {
            return;
        }

        if (p->mpm_state == MESH_MPM_IDLE) {
            enter_mpm_state(ctx, p, MESH_MPM_OPN_RCVD, now_us);
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
        } else if (p->mpm_state == MESH_MPM_OPN_SNT) {
            enter_mpm_state(ctx, p, MESH_MPM_OPN_RCVD, now_us);
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
        } else if (p->mpm_state == MESH_MPM_CFM_RCVD) {
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
            enter_mpm_state(ctx, p, MESH_MPM_ESTAB, now_us);
        } else if (p->mpm_state == MESH_MPM_OPN_RCVD) {
            send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
        }
    } else if (sp.action_code == MESH_ACTION_PEERING_CONFIRM) {
        ctx->stats.mpm_confirms_rx++;
        if (p->mpm_state == MESH_MPM_IDLE ||
            p->mpm_state == MESH_MPM_HOLDING ||
            p->mpm_state == MESH_MPM_ESTAB) {
            return;
        }
        if (!sp.mpm.has_peer_link_id || sp.mpm.peer_link_id != p->local_link_id) {
            return;
        }
        if (p->peer_link_id != 0u && sp.mpm.local_link_id != p->peer_link_id) {
            return;
        }
        p->peer_link_id = sp.mpm.local_link_id;

        if (ctx->cfg.sae_enabled) {
            mesh_ampe_ie_t ampe;
            if (!decrypt_and_parse_ampe(ctx, p, hdr, body, &sp, &ampe)) {
                return;
            }
            if (mesh_ct_memcmp(ampe.peer_nonce, p->local_nonce, MESH_NONCE_LEN) != 0) {
                ctx->stats.ampe_decrypt_errors++;
                return;
            }
            if (p->has_peer_nonce) {
                if (mesh_ct_memcmp(ampe.local_nonce, p->peer_nonce, MESH_NONCE_LEN) != 0) {
                    ctx->stats.ampe_decrypt_errors++;
                    return;
                }
            } else {
                apply_ampe_keys(p, &ampe);
            }
            p->pmf_active = pmf_negotiated;
            if (!derive_peer_mtk_if_ready(ctx, p)) {
                return;
            }
        }

        if (p->mpm_state == MESH_MPM_OPN_SNT) {
            enter_mpm_state(ctx, p, MESH_MPM_CFM_RCVD, now_us);
        } else if (p->mpm_state == MESH_MPM_OPN_RCVD) {
            enter_mpm_state(ctx, p, MESH_MPM_ESTAB, now_us);
        }
    }
}

static void handle_deauth(mesh_peering_ctx_t *ctx,
                          const mesh_mac_hdr_t *hdr,
                          const uint8_t *frame,
                          size_t frame_len,
                          const uint8_t *body,
                          size_t body_len,
                          uint64_t now_us)
{
    mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr->addr2);
    if (!p) {
        return;
    }

    uint16_t reason = 0u;
    bool has_mmie = false;
    mesh_mmie_ie_t mmie;
    size_t mmie_off = 0u;
    if (!mesh_frame_parse_deauth(body, body_len, &reason, &has_mmie, &mmie, &mmie_off)) {
        return;
    }

    bool is_bcast = mac_is_broadcast(hdr->addr1);
    if (p->mpm_state == MESH_MPM_ESTAB) {
        if (!is_bcast) {
            if (ctx->cfg.sae_enabled && !hdr->protected_frame) {
                ctx->stats.pmf_decrypt_errors++;
                return;
            }
        } else if (p->pmf_active) {
            if (!p->has_peer_igtk || !has_mmie ||
                mesh_bip_cmac_128_verify(p->peer_igtk, p->peer_igtk_key_id,
                                         &p->peer_igtk_rx_ipn, true,
                                         frame, frame_len,
                                         24u + mmie_off) != MESH_CRYPTO_OK) {
                ctx->stats.pmf_decrypt_errors++;
                return;
            }
        }
    }

    if (p->mpm_state != MESH_MPM_IDLE) {
        enter_mpm_state(ctx, p, MESH_MPM_HOLDING, now_us);
    }
    mesh_sae_clear(&p->sae);
    mesh_sae_init(&p->sae);
}

bool mesh_peering_decrypt_mgmt(mesh_peering_ctx_t *ctx,
                               const uint8_t *frame,
                               size_t len,
                               uint8_t *plain_out,
                               size_t plain_cap,
                               size_t *plain_len_out,
                               mesh_peer_t **peer_out)
{
    if (!ctx || !frame || !plain_out || !plain_len_out || len < 24u) {
        return false;
    }
    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0u;
    if (!mesh_frame_parse_hdr(frame, len, &hdr, &hdr_len) ||
        hdr.type != MESH_FC_TYPE_MGMT ||
        !hdr.protected_frame) {
        return false;
    }
    if (memcmp(hdr.addr2, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return false;
    }
    bool is_mcast = (hdr.addr1[0] & 0x01u) != 0u;
    if (!is_mcast && memcmp(hdr.addr1, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN) != 0) {
        return false;
    }
    mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr.addr2);
    if (!p || p->mpm_state != MESH_MPM_ESTAB) {
        ctx->stats.pmf_decrypt_errors++;
        return false;
    }

    const uint8_t *key = NULL;
    uint64_t *pn_ptr = NULL;
    if (is_mcast) {
        if (!p->has_peer_mgtk) {
            ctx->stats.pmf_decrypt_errors++;
            return false;
        }
        key = p->peer_mgtk;
        pn_ptr = &p->peer_mgtk_rx_mgmt_pn;
    } else {
        if (!p->has_mtk) {
            ctx->stats.pmf_decrypt_errors++;
            return false;
        }
        key = p->mtk;
        pn_ptr = &p->mgmt_rx_pn;
    }

    if (mesh_ccmp_decrypt_frame(key, pn_ptr, true,
                                frame, len,
                                plain_out, plain_cap,
                                plain_len_out, NULL, NULL) != MESH_CRYPTO_OK) {
        ctx->stats.pmf_decrypt_errors++;
        return false;
    }
    if (peer_out) {
        *peer_out = p;
    }
    return true;
}

void mesh_peering_rx_action_body(mesh_peering_ctx_t *ctx,
                                 const mesh_mac_hdr_t *hdr,
                                 const uint8_t *body,
                                 size_t body_len,
                                 uint64_t now_us)
{
    if (!ctx || !hdr || !body || body_len < 2u) {
        return;
    }
    if (body[0] == MESH_ACTION_CAT_SELF_PROTECTED) {
        handle_self_prot_action(ctx, hdr, body, body_len, now_us);
    }
}

void mesh_peering_rx_frame(mesh_peering_ctx_t *ctx,
                           const uint8_t *frame,
                           size_t len,
                           int8_t rssi,
                           uint32_t rate_01mbps,
                           uint64_t now_us)
{
    if (!ctx || !frame || len < 24u) {
        return;
    }

    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0u;
    if (!mesh_frame_parse_hdr(frame, len, &hdr, &hdr_len) ||
        hdr.type != MESH_FC_TYPE_MGMT) {
        return;
    }

    if (memcmp(hdr.addr2, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return;
    }
    bool is_bcast = mac_is_broadcast(hdr.addr1);
    if (!is_bcast && memcmp(hdr.addr1, ctx->cfg.own_mac, MESH_MAC_ADDR_LEN) != 0) {
        return;
    }

    uint8_t decrypted_body[512];
    const uint8_t *body = frame + hdr_len;
    size_t body_len = len - hdr_len;

    if (hdr.protected_frame) {
        if (is_bcast || (hdr.subtype != MESH_FC_STYPE_ACTION && hdr.subtype != MESH_FC_STYPE_DEAUTH)) {
            return;
        }
        mesh_peer_t *p = mesh_peering_find_peer(ctx, hdr.addr2);
        if (!p || !p->has_mtk || p->mpm_state != MESH_MPM_ESTAB) {
            ctx->stats.pmf_decrypt_errors++;
            return;
        }
        size_t plain_len = 0u;
        if (mesh_ccmp_decrypt_frame(p->mtk, &p->mgmt_rx_pn, true,
                                    frame, len,
                                    decrypted_body, sizeof(decrypted_body),
                                    &plain_len, NULL, NULL) != MESH_CRYPTO_OK) {
            ctx->stats.pmf_decrypt_errors++;
            return;
        }
        body = decrypted_body;
        body_len = plain_len;
    }

    switch (hdr.subtype) {
    case MESH_FC_STYPE_BEACON:
    case MESH_FC_STYPE_PROBE_RESP:
        handle_beacon_or_probe_resp(ctx, &hdr, body, body_len, rssi, rate_01mbps, now_us);
        break;
    case MESH_FC_STYPE_PROBE_REQ:
        handle_probe_req(ctx, &hdr, body, body_len, now_us);
        break;
    case MESH_FC_STYPE_AUTH:
        handle_sae_auth(ctx, &hdr, body, body_len, now_us);
        break;
    case MESH_FC_STYPE_DEAUTH:
        handle_deauth(ctx, &hdr, frame, len, body, body_len, now_us);
        break;
    case MESH_FC_STYPE_ACTION:
        if (body_len >= 2u && body[0] == MESH_ACTION_CAT_SELF_PROTECTED) {
            handle_self_prot_action(ctx, &hdr, body, body_len, now_us);
        }
        break;
    default:
        break;
    }
}

void mesh_peering_tick(mesh_peering_ctx_t *ctx, uint64_t now_us)
{
    if (!ctx) {
        return;
    }

    for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
        mesh_peer_t *p = &ctx->peers[i];
        if (!p->in_use) {
            continue;
        }

        if (p->mpm_state == MESH_MPM_HOLDING) {
            if (now_us >= p->state_enter_us &&
                (now_us - p->state_enter_us) >= MESH_MPM_HOLDING_US) {
                reset_peer_slot(p);
            }
            continue;
        }

        if (p->mpm_state == MESH_MPM_ESTAB) {
            if (now_us >= p->last_seen_us &&
                (now_us - p->last_seen_us) >= MESH_PEER_IDLE_TIMEOUT_US) {
                send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CLOSE,
                                     MESH_REASON_UNSPECIFIED, now_us);
                enter_mpm_state(ctx, p, MESH_MPM_HOLDING, now_us);
            }
            continue;
        }

        if (p->sae.state == MESH_SAE_NOTHING && p->mpm_state == MESH_MPM_IDLE) {
            if (now_us >= p->last_seen_us &&
                (now_us - p->last_seen_us) >= MESH_MPM_HOLDING_US) {
                reset_peer_slot(p);
            }
            continue;
        }

        /* SAE Commit / Confirm retries */
        if (ctx->cfg.sae_enabled &&
            (p->sae.state == MESH_SAE_COMMITTED || p->sae.state == MESH_SAE_CONFIRMED)) {
            if (now_us >= p->last_tx_us && (now_us - p->last_tx_us) >= MESH_SAE_RETRY_US) {
                if (p->sae_retries >= MESH_PEER_MAX_RETRIES) {
                    ctx->stats.sae_auth_failures++;
                    reset_peer_slot(p);
                    continue;
                }
                p->sae_retries++;
                p->last_tx_us = now_us;
                if (p->sae.state == MESH_SAE_COMMITTED && p->sae.has_commit) {
                    mesh_sae_commit_t cmt;
                    const uint8_t *tok = p->has_anti_clogging_token ? p->anti_clogging_token : NULL;
                    size_t tlen = p->has_anti_clogging_token ? p->anti_clogging_token_len : 0u;
                    if (mesh_sae_export_commit(&p->sae, tok, tlen, &cmt) == MESH_CRYPTO_OK) {
                        send_sae_commit_frame(ctx, p->mac, &cmt);
                    }
                } else if (p->sae.state == MESH_SAE_CONFIRMED && p->sae.has_keys) {
                    mesh_sae_confirm_t cfm;
                    if (mesh_sae_build_confirm(&p->sae, false, &cfm) == MESH_CRYPTO_OK) {
                        send_sae_confirm_frame(ctx, p->mac, &cfm);
                    }
                }
            }
            continue;
        }

        /* MPM Open / Confirm retries */
        if (p->mpm_state == MESH_MPM_OPN_SNT ||
            p->mpm_state == MESH_MPM_OPN_RCVD ||
            p->mpm_state == MESH_MPM_CFM_RCVD) {
            if (now_us >= p->last_tx_us && (now_us - p->last_tx_us) >= MESH_MPM_RETRY_US) {
                if (p->mpm_retries >= MESH_PEER_MAX_RETRIES) {
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CLOSE,
                                         MESH_REASON_MESH_MAX_RETRIES, now_us);
                    enter_mpm_state(ctx, p, MESH_MPM_HOLDING, now_us);
                    continue;
                }
                p->mpm_retries++;
                if (p->mpm_state == MESH_MPM_OPN_SNT) {
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
                } else if (p->mpm_state == MESH_MPM_OPN_RCVD) {
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_CONFIRM, 0u, now_us);
                } else {
                    send_self_prot_frame(ctx, p, MESH_ACTION_PEERING_OPEN, 0u, now_us);
                }
            }
        }
    }
}
