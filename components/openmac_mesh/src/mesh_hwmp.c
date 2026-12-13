#include "mesh_hwmp.h"

#include <string.h>

static const uint8_t k_hwmp_bcast_mac[MESH_MAC_ADDR_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu
};

static bool sn_gt(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) > 0;
}

static bool sn_ge(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b) >= 0;
}

static uint32_t sat_add_metric(uint32_t a, uint32_t b)
{
    uint64_t sum = (uint64_t)a + (uint64_t)b;
    if (sum > MESH_HWMP_MAX_METRIC) {
        return MESH_HWMP_MAX_METRIC;
    }
    if (sum < 1ULL) {
        return 1u;
    }
    return (uint32_t)sum;
}

static bool mac_is_bcast(const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    return memcmp(mac, k_hwmp_bcast_mac, MESH_MAC_ADDR_LEN) == 0;
}

static bool emit_hwmp_tx(mesh_hwmp_ctx_t *ctx,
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

static bool send_unicast_or_bcast_action(mesh_hwmp_ctx_t *ctx,
                                         const uint8_t ra[MESH_MAC_ADDR_LEN],
                                         uint8_t *plain_frame,
                                         size_t plain_len,
                                         size_t cap)
{
    (void)cap;
    bool is_bcast = mac_is_bcast(ra);

    if (is_bcast) {
        /* IEEE 802.11s §12.11.4 & Linux ieee80211_is_group_privacy_action():
         * broadcast Mesh Action frames (Category 13) are CCMP-128 encrypted with MGTK. */
        if (ctx->peering->cfg.sae_enabled) {
            uint8_t enc[512];
            size_t enc_len = 0u;
            ctx->peering->own_mgtk_tx_pn++;
            if (mesh_ccmp_encrypt_frame(ctx->peering->own_mgtk,
                                        ctx->peering->own_mgtk_tx_pn,
                                        ctx->peering->own_mgtk_key_id,
                                        plain_frame, 24u,
                                        plain_frame + 24u, plain_len - 24u,
                                        enc, sizeof(enc), &enc_len) != MESH_CRYPTO_OK) {
                return false;
            }
            return emit_hwmp_tx(ctx, enc, enc_len, ctx->peering->cfg.bcast_rate, true);
        }
        return emit_hwmp_tx(ctx, plain_frame, plain_len, ctx->peering->cfg.bcast_rate, false);
    }

    mesh_peer_t *peer = mesh_peering_find_peer(ctx->peering, ra);
    if (!peer || peer->mpm_state != MESH_MPM_ESTAB) {
        return false;
    }

    if (ctx->peering->cfg.sae_enabled && peer->has_mtk) {
        uint8_t enc[512];
        size_t enc_len = 0u;
        peer->mgmt_tx_pn++;
        if (mesh_ccmp_encrypt_frame(peer->mtk, peer->mgmt_tx_pn, 0u,
                                    plain_frame, 24u,
                                    plain_frame + 24u, plain_len - 24u,
                                    enc, sizeof(enc), &enc_len) != MESH_CRYPTO_OK) {
            return false;
        }
        return emit_hwmp_tx(ctx, enc, enc_len, ctx->peering->cfg.mgmt_rate, true);
    }

    return emit_hwmp_tx(ctx, plain_frame, plain_len, ctx->peering->cfg.mgmt_rate, false);
}

static bool send_preq_frame(mesh_hwmp_ctx_t *ctx,
                            const uint8_t ra[MESH_MAC_ADDR_LEN],
                            const mesh_preq_ie_t *preq)
{
    uint8_t frame[512];
    mesh_buf_t b;
    mesh_buf_init_write(&b, frame, sizeof(frame));
    if (!mesh_frame_build_preq(&b, ra, ctx->peering->cfg.own_mac,
                               mesh_peering_next_seq_num(ctx->peering), preq)) {
        return false;
    }
    if (send_unicast_or_bcast_action(ctx, ra, frame, b.len, sizeof(frame))) {
        ctx->stats.preq_tx++;
        return true;
    }
    return false;
}

static bool send_prep_frame(mesh_hwmp_ctx_t *ctx,
                            const uint8_t ra[MESH_MAC_ADDR_LEN],
                            const mesh_prep_ie_t *prep)
{
    uint8_t frame[256];
    mesh_buf_t b;
    mesh_buf_init_write(&b, frame, sizeof(frame));
    if (!mesh_frame_build_prep(&b, ra, ctx->peering->cfg.own_mac,
                               mesh_peering_next_seq_num(ctx->peering), prep)) {
        return false;
    }
    if (send_unicast_or_bcast_action(ctx, ra, frame, b.len, sizeof(frame))) {
        ctx->stats.prep_tx++;
        return true;
    }
    return false;
}

static bool send_perr_frame(mesh_hwmp_ctx_t *ctx,
                            const uint8_t ra[MESH_MAC_ADDR_LEN],
                            const mesh_perr_ie_t *perr)
{
    uint8_t frame[512];
    mesh_buf_t b;
    mesh_buf_init_write(&b, frame, sizeof(frame));
    if (!mesh_frame_build_perr(&b, ra, ctx->peering->cfg.own_mac,
                               mesh_peering_next_seq_num(ctx->peering), perr)) {
        return false;
    }
    if (send_unicast_or_bcast_action(ctx, ra, frame, b.len, sizeof(frame))) {
        ctx->stats.perr_tx++;
        return true;
    }
    return false;
}

static mesh_hwmp_path_t *find_or_alloc_path(mesh_hwmp_ctx_t *ctx,
                                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                            bool create,
                                            uint64_t now_us)
{
    mesh_hwmp_path_t *free_slot = NULL;
    mesh_hwmp_path_t *evict_slot = NULL;

    for (size_t i = 0; i < MESH_HWMP_MAX_PATHS; i++) {
        mesh_hwmp_path_t *p = &ctx->paths[i];
        if (p->in_use) {
            if (memcmp(p->dst, dst_mac, MESH_MAC_ADDR_LEN) == 0) {
                return p;
            }
            if (!p->valid && !p->resolving && !evict_slot) {
                evict_slot = p;
            }
        } else if (!free_slot) {
            free_slot = p;
        }
    }

    if (!create) {
        return NULL;
    }

    mesh_hwmp_path_t *slot = free_slot ? free_slot : evict_slot;
    if (!slot) {
        /* Evict earliest-expiring entry if all 32 slots are active */
        slot = &ctx->paths[0];
        for (size_t i = 1; i < MESH_HWMP_MAX_PATHS; i++) {
            if (ctx->paths[i].expiry_us < slot->expiry_us) {
                slot = &ctx->paths[i];
            }
        }
        /* Drop any pending packets referencing evicted slot */
        uint8_t idx = (uint8_t)(slot - ctx->paths);
        for (size_t i = 0; i < MESH_HWMP_PENDING_POOL_SIZE; i++) {
            if (ctx->pending_pool[i].in_use && ctx->pending_pool[i].path_idx == idx) {
                ctx->pending_pool[i].in_use = false;
                ctx->stats.pending_dropped++;
            }
        }
    }

    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    memcpy(slot->dst, dst_mac, MESH_MAC_ADDR_LEN);
    slot->expiry_us = now_us + MESH_HWMP_PATH_TIMEOUT_US;
    return slot;
}

static void flush_pending_for_path(mesh_hwmp_ctx_t *ctx,
                                   const mesh_hwmp_path_t *path,
                                   uint64_t now_us)
{
    if (!path || !path->valid) {
        return;
    }
    uint8_t path_idx = (uint8_t)(path - ctx->paths);

    /* Flush in FIFO order (oldest queued_us first) */
    for (;;) {
        size_t best_i = MESH_HWMP_PENDING_POOL_SIZE;
        for (size_t i = 0; i < MESH_HWMP_PENDING_POOL_SIZE; i++) {
            if (ctx->pending_pool[i].in_use && ctx->pending_pool[i].path_idx == path_idx) {
                if (best_i == MESH_HWMP_PENDING_POOL_SIZE ||
                    ctx->pending_pool[i].queued_us < ctx->pending_pool[best_i].queued_us) {
                    best_i = i;
                }
            }
        }
        if (best_i == MESH_HWMP_PENDING_POOL_SIZE) {
            break;
        }
        mesh_hwmp_pending_pkt_t *pkt = &ctx->pending_pool[best_i];
        if (ctx->flush_fn) {
            ctx->flush_fn(ctx->flush_ctx,
                          pkt->dst_mac, pkt->src_mac, pkt->ethertype,
                          pkt->payload, pkt->payload_len,
                          path->next_hop, now_us);
        }
        pkt->in_use = false;
        ctx->stats.pending_flushed++;
    }
}

static void drop_pending_for_path(mesh_hwmp_ctx_t *ctx, uint8_t path_idx)
{
    for (size_t i = 0; i < MESH_HWMP_PENDING_POOL_SIZE; i++) {
        if (ctx->pending_pool[i].in_use && ctx->pending_pool[i].path_idx == path_idx) {
            ctx->pending_pool[i].in_use = false;
            ctx->stats.pending_dropped++;
        }
    }
}

bool mesh_hwmp_init(mesh_hwmp_ctx_t *ctx,
                    mesh_peering_ctx_t *peering,
                    mesh_tx_fn_t tx_fn, void *tx_ctx,
                    mesh_hwmp_flush_fn_t flush_fn, void *flush_ctx)
{
    if (!ctx || !peering || !tx_fn) {
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->peering = peering;
    ctx->tx_fn = tx_fn;
    ctx->tx_ctx = tx_ctx;
    ctx->flush_fn = flush_fn;
    ctx->flush_ctx = flush_ctx;
    ctx->own_hwmp_seqno = 1u;
    ctx->own_preq_id = 0u;
    return true;
}

const mesh_hwmp_path_t *mesh_hwmp_lookup(const mesh_hwmp_ctx_t *ctx,
                                         const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                         uint64_t now_us)
{
    if (!ctx || !dst_mac) {
        return NULL;
    }
    for (size_t i = 0; i < MESH_HWMP_MAX_PATHS; i++) {
        const mesh_hwmp_path_t *p = &ctx->paths[i];
        if (p->in_use && p->valid &&
            memcmp(p->dst, dst_mac, MESH_MAC_ADDR_LEN) == 0) {
            if (now_us > p->expiry_us) {
                return NULL;
            }
            if (!mesh_peering_is_estab(ctx->peering, p->next_hop)) {
                return NULL;
            }
            return p;
        }
    }
    return NULL;
}

bool mesh_hwmp_update_path(mesh_hwmp_ctx_t *ctx,
                           const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                           const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                           uint32_t sn,
                           bool sn_valid,
                           uint32_t metric,
                           uint8_t hop_count,
                           uint64_t lifetime_us,
                           uint64_t now_us)
{
    if (!ctx || !dst_mac || !next_hop) {
        return false;
    }
    if (memcmp(dst_mac, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return false;
    }
    if (!mesh_peering_is_estab(ctx->peering, next_hop)) {
        return false;
    }

    mesh_hwmp_path_t *p = find_or_alloc_path(ctx, dst_mac, true, now_us);
    if (!p) {
        return false;
    }

    bool should_update = false;
    if (!p->valid || now_us > p->expiry_us) {
        should_update = true;
    } else if (sn_valid && !p->sn_valid) {
        should_update = true;
    } else if (sn_valid && p->sn_valid) {
        if (sn_gt(sn, p->sn)) {
            should_update = true;
        } else if (sn == p->sn && metric < p->metric) {
            should_update = true;
        } else if (sn == p->sn && metric == p->metric &&
                   memcmp(p->next_hop, next_hop, MESH_MAC_ADDR_LEN) == 0) {
            /* Refresh lifetime along active path */
            p->expiry_us = now_us + (lifetime_us > 0ULL ? lifetime_us : MESH_HWMP_PATH_TIMEOUT_US);
            return true;
        }
    } else if (!sn_valid && metric < p->metric) {
        should_update = true;
    }

    if (!should_update) {
        return false;
    }

    p->valid = true;
    p->resolving = false;
    memcpy(p->next_hop, next_hop, MESH_MAC_ADDR_LEN);
    if (sn_valid) {
        p->sn = sn;
        p->sn_valid = true;
    }
    p->metric = (metric > 0u) ? metric : 1u;
    p->hop_count = hop_count;
    p->expiry_us = now_us + (lifetime_us > 0ULL ? lifetime_us : MESH_HWMP_PATH_TIMEOUT_US);
    p->preq_retries = 0u;

    flush_pending_for_path(ctx, p, now_us);
    return true;
}

bool mesh_hwmp_trigger_preq(mesh_hwmp_ctx_t *ctx,
                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                            uint64_t now_us)
{
    if (!ctx || !dst_mac) {
        return false;
    }
    if (memcmp(dst_mac, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return false;
    }
    if (mesh_peering_estab_count(ctx->peering) == 0u) {
        return false;
    }

    mesh_hwmp_path_t *p = find_or_alloc_path(ctx, dst_mac, true, now_us);
    if (!p) {
        return false;
    }

    if (p->resolving && now_us >= p->last_preq_us &&
        (now_us - p->last_preq_us) < 100000ULL) {
        return true; /* Rate-limited */
    }

    p->resolving = true;
    p->last_preq_us = now_us;

    ctx->own_hwmp_seqno++;
    ctx->own_preq_id++;

    mesh_preq_ie_t preq;
    memset(&preq, 0, sizeof(preq));
    preq.flags = 0u;
    preq.hop_count = 0u;
    preq.ttl = MESH_HWMP_DEFAULT_TTL;
    preq.preq_id = ctx->own_preq_id;
    memcpy(preq.orig_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN);
    preq.orig_hwmp_seqno = ctx->own_hwmp_seqno;
    preq.lifetime = 5000u; /* 5000 TU */
    preq.metric = 0u;
    preq.target_count = 1u;
    preq.targets[0].flags = MESH_PREQ_TARGET_FLAG_TO |
                            (p->sn_valid ? 0u : MESH_PREQ_TARGET_FLAG_USN);
    memcpy(preq.targets[0].target_addr, dst_mac, MESH_MAC_ADDR_LEN);
    preq.targets[0].target_hwmp_seqno = p->sn_valid ? p->sn : 0u;

    return send_preq_frame(ctx, k_hwmp_bcast_mac, &preq);
}

bool mesh_hwmp_queue_pending(mesh_hwmp_ctx_t *ctx,
                             const uint8_t path_dst[MESH_MAC_ADDR_LEN],
                             const uint8_t eth_dst[MESH_MAC_ADDR_LEN],
                             const uint8_t eth_src[MESH_MAC_ADDR_LEN],
                             uint16_t ethertype,
                             const uint8_t *payload,
                             size_t payload_len,
                             uint64_t now_us)
{
    if (!ctx || !path_dst || !eth_dst || !eth_src ||
        payload_len > MESH_HWMP_MAX_PAYLOAD_LEN || (payload_len > 0u && !payload)) {
        return false;
    }

    mesh_hwmp_path_t *p = find_or_alloc_path(ctx, path_dst, true, now_us);
    if (!p) {
        return false;
    }
    uint8_t path_idx = (uint8_t)(p - ctx->paths);

    /* Enforce MAX_PENDING_PKTS_PER_PATH = 4 by evicting oldest on this path */
    uint8_t path_cnt = 0u;
    size_t oldest_path_slot = MESH_HWMP_PENDING_POOL_SIZE;
    size_t free_slot = MESH_HWMP_PENDING_POOL_SIZE;
    size_t oldest_global_slot = MESH_HWMP_PENDING_POOL_SIZE;

    for (size_t i = 0; i < MESH_HWMP_PENDING_POOL_SIZE; i++) {
        if (!ctx->pending_pool[i].in_use) {
            if (free_slot == MESH_HWMP_PENDING_POOL_SIZE) {
                free_slot = i;
            }
            continue;
        }
        if (oldest_global_slot == MESH_HWMP_PENDING_POOL_SIZE ||
            ctx->pending_pool[i].queued_us < ctx->pending_pool[oldest_global_slot].queued_us) {
            oldest_global_slot = i;
        }
        if (ctx->pending_pool[i].path_idx == path_idx) {
            path_cnt++;
            if (oldest_path_slot == MESH_HWMP_PENDING_POOL_SIZE ||
                ctx->pending_pool[i].queued_us < ctx->pending_pool[oldest_path_slot].queued_us) {
                oldest_path_slot = i;
            }
        }
    }

    size_t dst_slot;
    if (path_cnt >= MESH_HWMP_MAX_PENDING_PER_PATH &&
        oldest_path_slot < MESH_HWMP_PENDING_POOL_SIZE) {
        dst_slot = oldest_path_slot;
        ctx->stats.pending_dropped++;
    } else if (free_slot < MESH_HWMP_PENDING_POOL_SIZE) {
        dst_slot = free_slot;
    } else if (oldest_global_slot < MESH_HWMP_PENDING_POOL_SIZE) {
        dst_slot = oldest_global_slot;
        ctx->stats.pending_dropped++;
    } else {
        return false;
    }

    mesh_hwmp_pending_pkt_t *pkt = &ctx->pending_pool[dst_slot];
    pkt->in_use = true;
    pkt->path_idx = path_idx;
    memcpy(pkt->dst_mac, eth_dst, MESH_MAC_ADDR_LEN);
    memcpy(pkt->src_mac, eth_src, MESH_MAC_ADDR_LEN);
    pkt->ethertype = ethertype;
    if (payload_len > 0u) {
        memcpy(pkt->payload, payload, payload_len);
    }
    pkt->payload_len = payload_len;
    pkt->queued_us = now_us;
    ctx->stats.pending_queued++;
    return true;
}

static bool preq_cache_check_and_update(mesh_hwmp_ctx_t *ctx,
                                        const uint8_t orig_addr[MESH_MAC_ADDR_LEN],
                                        uint32_t preq_id,
                                        uint32_t orig_sn,
                                        uint32_t total_metric)
{
    for (size_t i = 0; i < MESH_HWMP_PREQ_CACHE_SIZE; i++) {
        mesh_hwmp_preq_cache_entry_t *e = &ctx->preq_cache[i];
        if (e->valid && e->preq_id == preq_id &&
            memcmp(e->orig_addr, orig_addr, MESH_MAC_ADDR_LEN) == 0) {
            if (sn_gt(orig_sn, e->orig_sn) ||
                (orig_sn == e->orig_sn && total_metric < e->metric)) {
                e->orig_sn = orig_sn;
                e->metric = total_metric;
                return true; /* Better path for same PREQ */
            }
            return false; /* Duplicate */
        }
    }

    mesh_hwmp_preq_cache_entry_t *slot = &ctx->preq_cache[ctx->preq_cache_head];
    ctx->preq_cache_head = (ctx->preq_cache_head + 1u) % MESH_HWMP_PREQ_CACHE_SIZE;
    slot->valid = true;
    memcpy(slot->orig_addr, orig_addr, MESH_MAC_ADDR_LEN);
    slot->preq_id = preq_id;
    slot->orig_sn = orig_sn;
    slot->metric = total_metric;
    return true;
}

static void handle_preq(mesh_hwmp_ctx_t *ctx,
                        const mesh_mac_hdr_t *hdr,
                        const mesh_peer_t *rx_peer,
                        const mesh_preq_ie_t *preq,
                        uint64_t now_us)
{
    ctx->stats.preq_rx++;

    if (preq->ttl == 0u || preq->target_count == 0u) {
        return;
    }
    if (memcmp(preq->orig_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return;
    }

    uint32_t link_metric = (rx_peer->airtime_metric > 0u) ? rx_peer->airtime_metric : 100u;
    uint32_t total_metric = sat_add_metric(preq->metric, link_metric);
    uint64_t lifetime_us = (preq->lifetime > 0u)
                           ? ((uint64_t)preq->lifetime * 1024ULL)
                           : MESH_HWMP_PATH_TIMEOUT_US;

    /* Duplicate suppression check before installing/forwarding */
    if (!preq_cache_check_and_update(ctx, preq->orig_addr, preq->preq_id,
                                     preq->orig_hwmp_seqno, total_metric)) {
        ctx->stats.preq_dup_dropped++;
        return;
    }

    /* Update 1-hop path to immediate transmitter if unknown */
    if (memcmp(preq->orig_addr, hdr->addr2, MESH_MAC_ADDR_LEN) != 0) {
        if (!mesh_hwmp_lookup(ctx, hdr->addr2, now_us)) {
            mesh_hwmp_update_path(ctx, hdr->addr2, hdr->addr2,
                                  0u, false, link_metric, 1u, lifetime_us, now_us);
        }
    }

    /* Install / update reverse path to PREQ originator */
    mesh_hwmp_update_path(ctx, preq->orig_addr, hdr->addr2,
                          preq->orig_hwmp_seqno, true,
                          total_metric, (uint8_t)(preq->hop_count + 1u),
                          lifetime_us, now_us);

    bool need_forward = false;
    mesh_preq_ie_t fwd = *preq;
    fwd.hop_count++;
    fwd.ttl--;
    fwd.metric = total_metric;

    uint8_t fwd_targets = 0u;
    for (uint8_t i = 0; i < preq->target_count; i++) {
        const mesh_preq_target_t *t = &preq->targets[i];
        if (memcmp(t->target_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
            if ((t->flags & MESH_PREQ_TARGET_FLAG_USN) != 0u ||
                !sn_gt(ctx->own_hwmp_seqno, t->target_hwmp_seqno)) {
                ctx->own_hwmp_seqno++;
                if (sn_gt(t->target_hwmp_seqno, ctx->own_hwmp_seqno)) {
                    ctx->own_hwmp_seqno = t->target_hwmp_seqno + 1u;
                }
            }

            mesh_prep_ie_t prep;
            memset(&prep, 0, sizeof(prep));
            prep.flags = 0u;
            prep.hop_count = 0u;
            prep.ttl = MESH_HWMP_DEFAULT_TTL;
            memcpy(prep.target_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN);
            prep.target_hwmp_seqno = ctx->own_hwmp_seqno;
            prep.lifetime = preq->lifetime ? preq->lifetime : 5000u;
            prep.metric = 0u;
            memcpy(prep.orig_addr, preq->orig_addr, MESH_MAC_ADDR_LEN);
            prep.orig_hwmp_seqno = preq->orig_hwmp_seqno;

            send_prep_frame(ctx, hdr->addr2, &prep);
        } else {
            /* Intermediate node proxy PREP if TO flag is clear and valid fresh path exists */
            bool replied_intermediate = false;
            if ((t->flags & MESH_PREQ_TARGET_FLAG_TO) == 0u) {
                const mesh_hwmp_path_t *tp = mesh_hwmp_lookup(ctx, t->target_addr, now_us);
                if (tp && tp->sn_valid &&
                    ((t->flags & MESH_PREQ_TARGET_FLAG_USN) != 0u ||
                     sn_ge(tp->sn, t->target_hwmp_seqno))) {
                    mesh_prep_ie_t prep;
                    memset(&prep, 0, sizeof(prep));
                    prep.flags = 0u;
                    prep.hop_count = tp->hop_count;
                    prep.ttl = MESH_HWMP_DEFAULT_TTL;
                    memcpy(prep.target_addr, t->target_addr, MESH_MAC_ADDR_LEN);
                    prep.target_hwmp_seqno = tp->sn;
                    prep.lifetime = preq->lifetime ? preq->lifetime : 5000u;
                    prep.metric = tp->metric;
                    memcpy(prep.orig_addr, preq->orig_addr, MESH_MAC_ADDR_LEN);
                    prep.orig_hwmp_seqno = preq->orig_hwmp_seqno;
                    send_prep_frame(ctx, hdr->addr2, &prep);
                    replied_intermediate = true;
                }
            }
            if (!replied_intermediate && fwd.ttl > 0u) {
                fwd.targets[fwd_targets++] = *t;
                need_forward = true;
            }
        }
    }

    if (need_forward && fwd_targets > 0u) {
        fwd.target_count = fwd_targets;
        send_preq_frame(ctx, k_hwmp_bcast_mac, &fwd);
    }
}

static void handle_prep(mesh_hwmp_ctx_t *ctx,
                        const mesh_mac_hdr_t *hdr,
                        const mesh_peer_t *rx_peer,
                        const mesh_prep_ie_t *prep,
                        uint64_t now_us)
{
    ctx->stats.prep_rx++;

    if (prep->ttl == 0u) {
        return;
    }
    if (memcmp(prep->target_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return;
    }

    uint32_t link_metric = (rx_peer->airtime_metric > 0u) ? rx_peer->airtime_metric : 100u;
    uint32_t total_metric = sat_add_metric(prep->metric, link_metric);
    uint64_t lifetime_us = (prep->lifetime > 0u)
                           ? ((uint64_t)prep->lifetime * 1024ULL)
                           : MESH_HWMP_PATH_TIMEOUT_US;

    /* Install / update forward path to target */
    mesh_hwmp_update_path(ctx, prep->target_addr, hdr->addr2,
                          prep->target_hwmp_seqno, true,
                          total_metric, (uint8_t)(prep->hop_count + 1u),
                          lifetime_us, now_us);

    /* Forward PREP towards originator if not addressed to us */
    if (memcmp(prep->orig_addr, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) != 0 &&
        prep->ttl > 1u) {
        const mesh_hwmp_path_t *orig_path = mesh_hwmp_lookup(ctx, prep->orig_addr, now_us);
        if (orig_path) {
            mesh_prep_ie_t fwd = *prep;
            fwd.hop_count++;
            fwd.ttl--;
            fwd.metric = total_metric;
            send_prep_frame(ctx, orig_path->next_hop, &fwd);
        }
    }
}

static void handle_perr(mesh_hwmp_ctx_t *ctx,
                        const mesh_mac_hdr_t *hdr,
                        const mesh_perr_ie_t *perr,
                        uint64_t now_us)
{
    ctx->stats.perr_rx++;

    if (perr->ttl == 0u || perr->num_dests == 0u) {
        return;
    }

    mesh_perr_ie_t fwd;
    memset(&fwd, 0, sizeof(fwd));
    fwd.ttl = (uint8_t)(perr->ttl - 1u);

    for (uint8_t i = 0; i < perr->num_dests; i++) {
        const mesh_perr_dest_t *d = &perr->dests[i];
        mesh_hwmp_path_t *p = find_or_alloc_path(ctx, d->dest_addr, false, now_us);
        if (p && p->valid && memcmp(p->next_hop, hdr->addr2, MESH_MAC_ADDR_LEN) == 0) {
            if (!p->sn_valid || d->dest_hwmp_seqno == 0u ||
                sn_ge(d->dest_hwmp_seqno, p->sn)) {
                p->valid = false;
                p->resolving = false;
                if (d->dest_hwmp_seqno != 0u) {
                    p->sn = d->dest_hwmp_seqno;
                    p->sn_valid = true;
                }
                if (fwd.ttl > 0u && fwd.num_dests < MESH_PERR_MAX_DESTS) {
                    fwd.dests[fwd.num_dests++] = *d;
                }
            }
        }
    }

    if (fwd.ttl > 0u && fwd.num_dests > 0u &&
        mesh_peering_estab_count(ctx->peering) > 0u) {
        send_perr_frame(ctx, k_hwmp_bcast_mac, &fwd);
    }
}

void mesh_hwmp_rx_action_body(mesh_hwmp_ctx_t *ctx,
                              const mesh_mac_hdr_t *hdr,
                              mesh_peer_t *rx_peer,
                              const uint8_t *body,
                              size_t body_len,
                              uint64_t now_us)
{
    if (!ctx || !hdr || !rx_peer || !body || body_len < 2u) {
        return;
    }
    if (rx_peer->mpm_state != MESH_MPM_ESTAB) {
        return;
    }
    mesh_action_frame_t act;
    if (!mesh_frame_parse_mesh_action(body, body_len, &act)) {
        return;
    }
    if (act.action_code != MESH_ACTION_HWMP_PATH_SEL) {
        return;
    }
    if (act.has_preq) {
        handle_preq(ctx, hdr, rx_peer, &act.preq, now_us);
    }
    if (act.has_prep) {
        handle_prep(ctx, hdr, rx_peer, &act.prep, now_us);
    }
    if (act.has_perr) {
        handle_perr(ctx, hdr, &act.perr, now_us);
    }
}

void mesh_hwmp_rx_frame(mesh_hwmp_ctx_t *ctx,
                        const uint8_t *frame,
                        size_t len,
                        uint64_t now_us)
{
    if (!ctx || !frame || len < 26u) {
        return;
    }

    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0u;
    if (!mesh_frame_parse_hdr(frame, len, &hdr, &hdr_len) ||
        hdr.type != MESH_FC_TYPE_MGMT ||
        hdr.subtype != MESH_FC_STYPE_ACTION) {
        return;
    }

    if (memcmp(hdr.addr2, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return;
    }
    bool is_bcast = mac_is_bcast(hdr.addr1);
    if (!is_bcast && memcmp(hdr.addr1, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) != 0) {
        return;
    }

    mesh_peer_t *rx_peer = mesh_peering_find_peer(ctx->peering, hdr.addr2);
    if (!rx_peer || rx_peer->mpm_state != MESH_MPM_ESTAB) {
        return;
    }

    uint8_t decrypted_body[512];
    const uint8_t *body = frame + hdr_len;
    size_t body_len = len - hdr_len;

    if (hdr.protected_frame) {
        const uint8_t *key = NULL;
        uint64_t *pn_ptr = NULL;
        if (is_bcast) {
            if (!rx_peer->has_peer_mgtk) {
                ctx->stats.pmf_errors++;
                return;
            }
            key = rx_peer->peer_mgtk;
            pn_ptr = &rx_peer->peer_mgtk_rx_mgmt_pn;
        } else {
            if (!rx_peer->has_mtk) {
                ctx->stats.pmf_errors++;
                return;
            }
            key = rx_peer->mtk;
            pn_ptr = &rx_peer->mgmt_rx_pn;
        }
        size_t plain_len = 0u;
        if (mesh_ccmp_decrypt_frame(key, pn_ptr, true,
                                    frame, len,
                                    decrypted_body, sizeof(decrypted_body),
                                    &plain_len, NULL, NULL) != MESH_CRYPTO_OK) {
            ctx->stats.pmf_errors++;
            return;
        }
        body = decrypted_body;
        body_len = plain_len;
    } else if (ctx->peering->cfg.sae_enabled) {
        ctx->stats.pmf_errors++;
        return;
    }

    mesh_action_frame_t act;
    if (!mesh_frame_parse_mesh_action(body, body_len, &act)) {
        return;
    }
    if (act.action_code != MESH_ACTION_HWMP_PATH_SEL) {
        return;
    }

    if (act.has_preq) {
        handle_preq(ctx, &hdr, rx_peer, &act.preq, now_us);
    }
    if (act.has_prep) {
        handle_prep(ctx, &hdr, rx_peer, &act.prep, now_us);
    }
    if (act.has_perr) {
        handle_perr(ctx, &hdr, &act.perr, now_us);
    }
}

void mesh_hwmp_on_peer_lost(mesh_hwmp_ctx_t *ctx,
                            const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                            uint64_t now_us)
{
    (void)now_us;
    if (!ctx || !peer_mac) {
        return;
    }

    mesh_perr_ie_t perr;
    memset(&perr, 0, sizeof(perr));
    perr.ttl = MESH_HWMP_DEFAULT_TTL;

    for (size_t i = 0; i < MESH_HWMP_MAX_PATHS; i++) {
        mesh_hwmp_path_t *p = &ctx->paths[i];
        if (!p->in_use || !p->valid) {
            continue;
        }
        if (memcmp(p->next_hop, peer_mac, MESH_MAC_ADDR_LEN) == 0 ||
            memcmp(p->dst, peer_mac, MESH_MAC_ADDR_LEN) == 0) {
            p->valid = false;
            p->resolving = false;
            if (p->sn_valid) {
                p->sn++;
            }
            if (perr.num_dests < MESH_PERR_MAX_DESTS) {
                mesh_perr_dest_t *d = &perr.dests[perr.num_dests++];
                memset(d, 0, sizeof(*d));
                memcpy(d->dest_addr, p->dst, MESH_MAC_ADDR_LEN);
                d->dest_hwmp_seqno = p->sn_valid ? p->sn : 0u;
                d->reason_code = MESH_REASON_MESH_PEERING_CANCELLED;
            }
        }
    }

    if (perr.num_dests > 0u && mesh_peering_estab_count(ctx->peering) > 0u) {
        send_perr_frame(ctx, k_hwmp_bcast_mac, &perr);
    }
}

void mesh_hwmp_tick(mesh_hwmp_ctx_t *ctx, uint64_t now_us)
{
    if (!ctx) {
        return;
    }

    for (size_t i = 0; i < MESH_HWMP_MAX_PATHS; i++) {
        mesh_hwmp_path_t *p = &ctx->paths[i];
        if (!p->in_use) {
            continue;
        }
        if (p->valid && now_us > p->expiry_us) {
            p->valid = false;
        }
        if (p->resolving && now_us >= p->last_preq_us &&
            (now_us - p->last_preq_us) >= MESH_HWMP_PREQ_RETRY_US) {
            if (p->preq_retries >= MESH_HWMP_PREQ_MAX_RETRIES) {
                p->resolving = false;
                p->preq_retries = 0u;
                drop_pending_for_path(ctx, (uint8_t)i);
            } else {
                p->preq_retries++;
                mesh_hwmp_trigger_preq(ctx, p->dst, now_us);
            }
        }
    }
}
