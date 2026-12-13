#include "mesh_fwd.h"

#include <string.h>

static bool is_mcast_mac(const uint8_t mac[MESH_MAC_ADDR_LEN])
{
    return (mac[0] & 0x01u) != 0u;
}

static bool rmc_check_and_insert(mesh_fwd_ctx_t *ctx,
                                 const uint8_t orig_addr[MESH_MAC_ADDR_LEN],
                                 uint32_t seqno)
{
    for (size_t i = 0; i < MESH_FWD_RMC_CACHE_SIZE; i++) {
        const mesh_rmc_entry_t *e = &ctx->rmc[i];
        if (e->valid && e->seqno == seqno &&
            memcmp(e->orig_addr, orig_addr, MESH_MAC_ADDR_LEN) == 0) {
            return true; /* Duplicate */
        }
    }

    mesh_rmc_entry_t *slot = &ctx->rmc[ctx->rmc_head];
    ctx->rmc_head = (ctx->rmc_head + 1u) % MESH_FWD_RMC_CACHE_SIZE;
    slot->valid = true;
    memcpy(slot->orig_addr, orig_addr, MESH_MAC_ADDR_LEN);
    slot->seqno = seqno;
    return false;
}

bool mesh_fwd_init(mesh_fwd_ctx_t *ctx,
                   mesh_peering_ctx_t *peering,
                   mesh_hwmp_ctx_t *hwmp,
                   mesh_tx_fn_t tx_fn, void *tx_ctx,
                   mesh_fwd_rx_eth_fn_t rx_eth_fn, void *rx_eth_ctx)
{
    if (!ctx || !peering || !hwmp || !tx_fn || !rx_eth_fn) {
        return false;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->peering = peering;
    ctx->hwmp = hwmp;
    ctx->tx_fn = tx_fn;
    ctx->tx_ctx = tx_ctx;
    ctx->rx_eth_fn = rx_eth_fn;
    ctx->rx_eth_ctx = rx_eth_ctx;
    ctx->own_mesh_seqno = 0u;
    return true;
}

bool mesh_fwd_proxy_set(mesh_fwd_ctx_t *ctx,
                        const uint8_t ext_mac[MESH_MAC_ADDR_LEN],
                        const uint8_t mesh_addr[MESH_MAC_ADDR_LEN],
                        uint64_t now_us)
{
    if (!ctx || !ext_mac || !mesh_addr || is_mcast_mac(ext_mac)) {
        return false;
    }

    mesh_proxy_entry_t *free_slot = NULL;
    mesh_proxy_entry_t *oldest_slot = &ctx->proxy_table[0];

    for (size_t i = 0; i < MESH_FWD_MAX_PROXY_ENTRIES; i++) {
        mesh_proxy_entry_t *e = &ctx->proxy_table[i];
        if (e->in_use) {
            if (memcmp(e->ext_mac, ext_mac, MESH_MAC_ADDR_LEN) == 0) {
                memcpy(e->mesh_addr, mesh_addr, MESH_MAC_ADDR_LEN);
                e->last_seen_us = now_us;
                return true;
            }
            if (e->last_seen_us < oldest_slot->last_seen_us) {
                oldest_slot = e;
            }
        } else if (!free_slot) {
            free_slot = e;
        }
    }

    mesh_proxy_entry_t *slot = free_slot ? free_slot : oldest_slot;
    slot->in_use = true;
    memcpy(slot->ext_mac, ext_mac, MESH_MAC_ADDR_LEN);
    memcpy(slot->mesh_addr, mesh_addr, MESH_MAC_ADDR_LEN);
    slot->last_seen_us = now_us;
    return true;
}

bool mesh_fwd_proxy_lookup(const mesh_fwd_ctx_t *ctx,
                           const uint8_t ext_mac[MESH_MAC_ADDR_LEN],
                           uint8_t mesh_addr_out[MESH_MAC_ADDR_LEN],
                           uint64_t now_us)
{
    if (!ctx || !ext_mac || !mesh_addr_out) {
        return false;
    }
    for (size_t i = 0; i < MESH_FWD_MAX_PROXY_ENTRIES; i++) {
        const mesh_proxy_entry_t *e = &ctx->proxy_table[i];
        if (e->in_use && memcmp(e->ext_mac, ext_mac, MESH_MAC_ADDR_LEN) == 0) {
            if (now_us >= e->last_seen_us &&
                (now_us - e->last_seen_us) > MESH_FWD_PROXY_TIMEOUT_US) {
                return false;
            }
            memcpy(mesh_addr_out, e->mesh_addr, MESH_MAC_ADDR_LEN);
            return true;
        }
    }
    return false;
}

static bool build_and_emit_mesh_data(mesh_fwd_ctx_t *ctx,
                                     const uint8_t ra[MESH_MAC_ADDR_LEN],
                                     const uint8_t da[MESH_MAC_ADDR_LEN],
                                     const uint8_t sa[MESH_MAC_ADDR_LEN],
                                     const mesh_ctrl_t *ctrl,
                                     uint16_t ethertype,
                                     const uint8_t *payload,
                                     size_t payload_len)
{
    if (!ctx || !ra || !da || !sa || !ctrl ||
        payload_len > MESH_FWD_MAX_PAYLOAD_LEN ||
        (payload_len > 0u && !payload)) {
        return false;
    }

    uint8_t hdr_buf[32];
    mesh_buf_t hb;
    mesh_buf_init_write(&hb, hdr_buf, sizeof(hdr_buf));

    bool is_mcast = is_mcast_mac(ra);

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_DATA;
    hdr.subtype = MESH_FC_STYPE_QOS_DATA;
    hdr.has_qos = true;
    hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT;
    if (is_mcast) {
        /* IEEE 802.11s §9.3.2.1: multicast/broadcast Mesh Data uses 3-address
         * format (ToDS=0, FromDS=1): A1=DA, A2=TA, A3=Mesh SA */
        hdr.to_ds = false;
        hdr.from_ds = true;
        hdr.has_addr4 = false;
        memcpy(hdr.addr1, da, MESH_MAC_ADDR_LEN);
        memcpy(hdr.addr2, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN);
        memcpy(hdr.addr3, sa, MESH_MAC_ADDR_LEN);
    } else {
        /* Unicast Mesh Data uses 4-address format (ToDS=1, FromDS=1):
         * A1=RA, A2=TA, A3=Mesh DA, A4=Mesh SA */
        hdr.to_ds = true;
        hdr.from_ds = true;
        hdr.has_addr4 = true;
        memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
        memcpy(hdr.addr2, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN);
        memcpy(hdr.addr3, da, MESH_MAC_ADDR_LEN);
        memcpy(hdr.addr4, sa, MESH_MAC_ADDR_LEN);
    }
    hdr.seq_num = mesh_peering_next_seq_num(ctx->peering);

    bool encrypt = ctx->peering->cfg.sae_enabled;
    hdr.protected_frame = encrypt;

    if (!mesh_frame_write_hdr(&hb, &hdr)) {
        return false;
    }

    uint8_t plain_body[18u + 8u + MESH_FWD_MAX_PAYLOAD_LEN];
    mesh_buf_t pb;
    mesh_buf_init_write(&pb, plain_body, sizeof(plain_body));
    if (!mesh_write_mesh_ctrl(&pb, ctrl) ||
        !mesh_write_llc_snap(&pb, ethertype) ||
        !mesh_buf_write_bytes(&pb, payload, payload_len)) {
        return false;
    }

    uint32_t rate = is_mcast ? ctx->peering->cfg.bcast_rate : ctx->peering->cfg.data_rate;

    if (!encrypt) {
        uint8_t frame[32u + sizeof(plain_body)];
        memcpy(frame, hdr_buf, hb.len);
        memcpy(frame + hb.len, plain_body, pb.len);
        return ctx->tx_fn(ctx->tx_ctx, frame, hb.len + pb.len, rate, false);
    }

    const uint8_t *key = NULL;
    uint64_t pn = 0u;
    uint8_t key_id = 0u;

    if (is_mcast) {
        key = ctx->peering->own_mgtk;
        ctx->peering->own_mgtk_tx_pn++;
        pn = ctx->peering->own_mgtk_tx_pn;
        key_id = ctx->peering->own_mgtk_key_id;
    } else {
        mesh_peer_t *peer = mesh_peering_find_peer(ctx->peering, ra);
        if (!peer || peer->mpm_state != MESH_MPM_ESTAB || !peer->has_mtk) {
            return false;
        }
        key = peer->mtk;
        peer->tx_pn++;
        pn = peer->tx_pn;
        key_id = 0u;
    }

    uint8_t enc_frame[32u + MESH_CCMP_HDR_LEN + sizeof(plain_body) + MESH_CCMP_MIC_LEN];
    size_t enc_len = 0u;
    if (mesh_ccmp_encrypt_frame(key, pn, key_id,
                                hdr_buf, hb.len,
                                plain_body, pb.len,
                                enc_frame, sizeof(enc_frame), &enc_len) != MESH_CRYPTO_OK) {
        return false;
    }

    return ctx->tx_fn(ctx->tx_ctx, enc_frame, enc_len, rate, true);
}

static bool send_unicast_via_next_hop(mesh_fwd_ctx_t *ctx,
                                      const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                      const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                                      uint16_t ethertype,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                                      uint64_t now_us)
{
    uint8_t mesh_dst[MESH_MAC_ADDR_LEN];
    if (!mesh_fwd_proxy_lookup(ctx, dst_mac, mesh_dst, now_us)) {
        memcpy(mesh_dst, dst_mac, MESH_MAC_ADDR_LEN);
    }

    bool local_src = (memcmp(src_mac, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0);
    bool direct_dst = (memcmp(dst_mac, mesh_dst, MESH_MAC_ADDR_LEN) == 0);

    mesh_ctrl_t ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.ttl = MESH_FWD_DEFAULT_TTL;
    ctrl.seqno = ++ctx->own_mesh_seqno;

    if (local_src && direct_dst) {
        ctrl.ae_mode = MESH_CTRL_AE_NONE;
    } else {
        ctrl.ae_mode = MESH_CTRL_AE_2ADDR;
        memcpy(ctrl.addr5, dst_mac, MESH_MAC_ADDR_LEN);
        memcpy(ctrl.addr6, src_mac, MESH_MAC_ADDR_LEN);
    }
    ctrl.flags = ctrl.ae_mode;

    rmc_check_and_insert(ctx, ctx->peering->cfg.own_mac, ctrl.seqno);

    if (build_and_emit_mesh_data(ctx, next_hop, mesh_dst, ctx->peering->cfg.own_mac,
                                 &ctrl, ethertype, payload, payload_len)) {
        ctx->stats.tx_unicast++;
        return true;
    }
    return false;
}

void mesh_fwd_hwmp_flush_cb(void *ctx,
                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                            uint16_t ethertype,
                            const uint8_t *payload,
                            size_t payload_len,
                            const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                            uint64_t now_us)
{
    mesh_fwd_ctx_t *fwd = (mesh_fwd_ctx_t *)ctx;
    if (!fwd) {
        return;
    }
    (void)send_unicast_via_next_hop(fwd, dst_mac, src_mac, ethertype,
                                    payload, payload_len, next_hop, now_us);
}

bool mesh_fwd_tx_eth(mesh_fwd_ctx_t *ctx,
                     const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                     const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                     uint16_t ethertype,
                     const uint8_t *payload,
                     size_t payload_len,
                     uint64_t now_us)
{
    if (!ctx || !dst_mac || !src_mac ||
        payload_len > MESH_FWD_MAX_PAYLOAD_LEN ||
        (payload_len > 0u && !payload)) {
        return false;
    }

    if (mesh_peering_estab_count(ctx->peering) == 0u) {
        ctx->stats.tx_dropped_no_peer++;
        return false;
    }

    if (is_mcast_mac(dst_mac)) {
        mesh_ctrl_t ctrl;
        memset(&ctrl, 0, sizeof(ctrl));
        bool local_src = (memcmp(src_mac, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0);
        ctrl.ae_mode = local_src ? MESH_CTRL_AE_NONE : MESH_CTRL_AE_1ADDR;
        ctrl.flags = ctrl.ae_mode;
        ctrl.ttl = MESH_FWD_DEFAULT_TTL;
        ctrl.seqno = ++ctx->own_mesh_seqno;
        if (!local_src) {
            memcpy(ctrl.addr5, src_mac, MESH_MAC_ADDR_LEN);
        }
        rmc_check_and_insert(ctx, ctx->peering->cfg.own_mac, ctrl.seqno);

        if (build_and_emit_mesh_data(ctx, dst_mac, dst_mac, ctx->peering->cfg.own_mac,
                                     &ctrl, ethertype, payload, payload_len)) {
            ctx->stats.tx_multicast++;
            return true;
        }
        return false;
    }

    uint8_t mesh_dst[MESH_MAC_ADDR_LEN];
    if (!mesh_fwd_proxy_lookup(ctx, dst_mac, mesh_dst, now_us)) {
        memcpy(mesh_dst, dst_mac, MESH_MAC_ADDR_LEN);
    }

    const mesh_hwmp_path_t *path = mesh_hwmp_lookup(ctx->hwmp, mesh_dst, now_us);
    if (path) {
        return send_unicast_via_next_hop(ctx, dst_mac, src_mac, ethertype,
                                         payload, payload_len, path->next_hop, now_us);
    }

    if (mesh_hwmp_queue_pending(ctx->hwmp, mesh_dst, dst_mac, src_mac,
                                ethertype, payload, payload_len, now_us)) {
        ctx->stats.tx_queued++;
        (void)mesh_hwmp_trigger_preq(ctx->hwmp, mesh_dst, now_us);
        return true;
    }
    return false;
}

void mesh_fwd_rx_frame(mesh_fwd_ctx_t *ctx,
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
        hdr.type != MESH_FC_TYPE_DATA ||
        (hdr.subtype != MESH_FC_STYPE_QOS_DATA && hdr.subtype != MESH_FC_STYPE_DATA)) {
        return;
    }

    if (memcmp(hdr.addr2, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0) {
        return;
    }

    bool is_ra_mcast = is_mcast_mac(hdr.addr1);
    const uint8_t *mesh_da = NULL;
    const uint8_t *mesh_sa = NULL;
    if (is_ra_mcast) {
        /* 3-address multicast/broadcast Mesh Data (ToDS=0, FromDS=1) */
        if (hdr.to_ds || !hdr.from_ds || hdr.has_addr4) {
            return;
        }
        mesh_da = hdr.addr1;
        mesh_sa = hdr.addr3;
    } else {
        /* 4-address unicast Mesh Data (ToDS=1, FromDS=1) */
        if (!hdr.to_ds || !hdr.from_ds || !hdr.has_addr4) {
            return;
        }
        if (memcmp(hdr.addr1, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) != 0) {
            return;
        }
        mesh_da = hdr.addr3;
        mesh_sa = hdr.addr4;
    }

    mesh_peer_t *rx_peer = mesh_peering_find_peer(ctx->peering, hdr.addr2);
    if (!rx_peer || rx_peer->mpm_state != MESH_MPM_ESTAB) {
        return;
    }

    uint8_t plain_buf[18u + 8u + MESH_FWD_MAX_PAYLOAD_LEN];
    const uint8_t *plain = NULL;
    size_t plain_len = 0u;

    if (ctx->peering->cfg.sae_enabled) {
        if (!hdr.protected_frame) {
            ctx->stats.rx_decrypt_errors++;
            return;
        }
        const uint8_t *key = NULL;
        uint64_t *pn_ptr = NULL;
        uint8_t tid = hdr.has_qos ? (uint8_t)(hdr.qos_ctrl & MESH_QOS_TID_MASK) : 0u;
        if (is_ra_mcast) {
            if (!rx_peer->has_peer_mgtk) {
                ctx->stats.rx_decrypt_errors++;
                return;
            }
            key = rx_peer->peer_mgtk;
            pn_ptr = &rx_peer->peer_mgtk_rx_pn[tid];
        } else {
            if (!rx_peer->has_mtk) {
                ctx->stats.rx_decrypt_errors++;
                return;
            }
            key = rx_peer->mtk;
            pn_ptr = &rx_peer->rx_pn[tid];
        }

        if (mesh_ccmp_decrypt_frame(key, pn_ptr, true,
                                    frame, len,
                                    plain_buf, sizeof(plain_buf),
                                    &plain_len, NULL, NULL) != MESH_CRYPTO_OK) {
            ctx->stats.rx_decrypt_errors++;
            return;
        }
        plain = plain_buf;
    } else {
        if (hdr.protected_frame) {
            ctx->stats.rx_decrypt_errors++;
            return;
        }
        plain = frame + hdr_len;
        plain_len = len - hdr_len;
    }

    if (hdr.has_qos && (hdr.qos_ctrl & MESH_QOS_MESH_CTRL_PRESENT) == 0u) {
        return;
    }

    mesh_buf_t pb;
    mesh_buf_init_read(&pb, plain, plain_len);

    mesh_ctrl_t ctrl;
    mesh_llc_snap_t llc;
    if (!mesh_parse_mesh_ctrl(&pb, &ctrl) ||
        !mesh_parse_llc_snap(&pb, &llc)) {
        return;
    }

    if (ctrl.ttl == 0u) {
        ctx->stats.rx_ttl_dropped++;
        return;
    }

    if (rmc_check_and_insert(ctx, mesh_sa, ctrl.seqno)) {
        ctx->stats.rx_dup_dropped++;
        return;
    }

    rx_peer->last_seen_us = now_us;

    if (ctrl.ae_mode == MESH_CTRL_AE_1ADDR) {
        mesh_fwd_proxy_set(ctx, ctrl.addr5, mesh_sa, now_us);
    } else if (ctrl.ae_mode == MESH_CTRL_AE_2ADDR) {
        mesh_fwd_proxy_set(ctx, ctrl.addr6, mesh_sa, now_us);
    }

    const uint8_t *eth_dst = mesh_da;
    const uint8_t *eth_src = mesh_sa;
    if (ctrl.ae_mode == MESH_CTRL_AE_1ADDR) {
        eth_src = ctrl.addr5;
    } else if (ctrl.ae_mode == MESH_CTRL_AE_2ADDR) {
        eth_dst = ctrl.addr5;
        eth_src = ctrl.addr6;
    }

    const uint8_t *payload = mesh_buf_read_ptr(&pb);
    size_t payload_len = mesh_buf_remaining(&pb);
    if (payload_len > MESH_FWD_MAX_PAYLOAD_LEN) {
        return;
    }

    bool is_da_mcast = is_mcast_mac(mesh_da);
    bool is_for_me = (memcmp(mesh_da, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0);

    if ((is_for_me || is_da_mcast) && ctx->rx_eth_fn) {
        ctx->rx_eth_fn(ctx->rx_eth_ctx, eth_dst, eth_src, llc.ethertype,
                       payload, payload_len, now_us);
        ctx->stats.rx_delivered++;
    }

    bool is_from_me = (memcmp(mesh_sa, ctx->peering->cfg.own_mac, MESH_MAC_ADDR_LEN) == 0);
    if ((is_da_mcast || !is_for_me) && !is_from_me) {
        if (ctrl.ttl <= 1u) {
            ctx->stats.fwd_ttl_dropped++;
            return;
        }
        ctrl.ttl--;

        if (is_da_mcast) {
            if (build_and_emit_mesh_data(ctx, mesh_da, mesh_da, mesh_sa,
                                         &ctrl, llc.ethertype, payload, payload_len)) {
                ctx->stats.fwd_tx++;
            }
        } else {
            const mesh_hwmp_path_t *path = mesh_hwmp_lookup(ctx->hwmp, mesh_da, now_us);
            if (!path) {
                ctx->stats.fwd_no_path++;
                return;
            }
            if (build_and_emit_mesh_data(ctx, path->next_hop, mesh_da, mesh_sa,
                                         &ctrl, llc.ethertype, payload, payload_len)) {
                ctx->stats.fwd_tx++;
            }
        }
    }
}
