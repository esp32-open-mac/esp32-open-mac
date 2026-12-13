#include "openmac_mesh.h"

#include <string.h>

static void node_peer_event_cb(void *ctx,
                               const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                               bool established,
                               uint64_t now_us)
{
    openmac_mesh_node_t *node = (openmac_mesh_node_t *)ctx;
    if (!node) {
        return;
    }
    if (!established) {
        mesh_hwmp_on_peer_lost(&node->hwmp, peer_mac, now_us);
    }
    if (node->user_event_fn) {
        node->user_event_fn(node->user_event_ctx, peer_mac, established, now_us);
    }
}

bool openmac_mesh_node_init(openmac_mesh_node_t *node,
                            const mesh_peering_cfg_t *cfg,
                            mesh_rng_fn_t rng, void *rng_ctx,
                            mesh_tx_fn_t tx_fn, void *tx_ctx,
                            mesh_fwd_rx_eth_fn_t rx_eth_fn, void *rx_eth_ctx,
                            mesh_peer_event_fn_t event_fn, void *event_ctx,
                            uint64_t now_us)
{
    if (!node || !cfg || !rng || !tx_fn || !rx_eth_fn) {
        return false;
    }
    memset(node, 0, sizeof(*node));
    node->user_event_fn = event_fn;
    node->user_event_ctx = event_ctx;

    if (!mesh_peering_init(&node->peering, cfg, rng, rng_ctx, tx_fn, tx_ctx,
                           node_peer_event_cb, node, now_us)) {
        return false;
    }
    if (!mesh_hwmp_init(&node->hwmp, &node->peering, tx_fn, tx_ctx,
                        mesh_fwd_hwmp_flush_cb, &node->fwd)) {
        return false;
    }
    if (!mesh_fwd_init(&node->fwd, &node->peering, &node->hwmp,
                       tx_fn, tx_ctx, rx_eth_fn, rx_eth_ctx)) {
        return false;
    }
    return true;
}

void openmac_mesh_node_rx_frame(openmac_mesh_node_t *node,
                                const uint8_t *frame,
                                size_t len,
                                int8_t rssi,
                                uint32_t rate_01mbps,
                                uint64_t now_us)
{
    if (!node || !frame || len < 24u) {
        return;
    }

    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0u;
    if (!mesh_frame_parse_hdr(frame, len, &hdr, &hdr_len)) {
        return;
    }

    if (hdr.type == MESH_FC_TYPE_DATA) {
        mesh_fwd_rx_frame(&node->fwd, frame, len, now_us);
        return;
    }

    if (hdr.type != MESH_FC_TYPE_MGMT) {
        return;
    }

    if (hdr.subtype == MESH_FC_STYPE_ACTION) {
        if (hdr.protected_frame) {
            /* Decrypt protected Action frame ONCE before dispatching by Category */
            uint8_t plain[512];
            size_t plain_len = 0u;
            mesh_peer_t *rx_peer = NULL;
            if (!mesh_peering_decrypt_mgmt(&node->peering, frame, len,
                                           plain, sizeof(plain),
                                           &plain_len, &rx_peer)) {
                return;
            }
            if (plain_len < 2u) {
                return;
            }
            if (plain[0] == MESH_ACTION_CAT_MESH) {
                mesh_hwmp_rx_action_body(&node->hwmp, &hdr, rx_peer, plain, plain_len, now_us);
            } else if (plain[0] == MESH_ACTION_CAT_SELF_PROTECTED) {
                mesh_peering_rx_action_body(&node->peering, &hdr, plain, plain_len, now_us);
            }
            return;
        }

        if (len <= hdr_len + 2u) {
            return;
        }
        uint8_t category = frame[hdr_len];
        if (category == MESH_ACTION_CAT_MESH) {
            mesh_hwmp_rx_frame(&node->hwmp, frame, len, now_us);
        } else if (category == MESH_ACTION_CAT_SELF_PROTECTED) {
            mesh_peering_rx_frame(&node->peering, frame, len, rssi, rate_01mbps, now_us);
        }
        return;
    }

    mesh_peering_rx_frame(&node->peering, frame, len, rssi, rate_01mbps, now_us);
}

bool openmac_mesh_node_tx_eth(openmac_mesh_node_t *node,
                              const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                              const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                              uint16_t ethertype,
                              const uint8_t *payload,
                              size_t payload_len,
                              uint64_t now_us)
{
    if (!node) {
        return false;
    }
    return mesh_fwd_tx_eth(&node->fwd, dst_mac, src_mac, ethertype,
                           payload, payload_len, now_us);
}

void openmac_mesh_node_tick(openmac_mesh_node_t *node, uint64_t now_us)
{
    if (!node) {
        return;
    }
    mesh_peering_tick(&node->peering, now_us);
    mesh_hwmp_tick(&node->hwmp, now_us);
}

#ifdef ESP_PLATFORM

#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "80211_mac_interface.h"

static const char *TAG = "openmac_mesh";

static openmac_mesh_node_t s_mesh_node;
static uint8_t s_prev_estab_count = 0u;
static uint32_t s_tx_alloc_drops = 0u;
static uint32_t s_rx_bad_state_cnt = 0u;

static int esp_mesh_rng(void *ctx, uint8_t *buf, size_t len)
{
    (void)ctx;
    if (!buf && len > 0u) {
        return -1;
    }
    esp_fill_random(buf, len);
    return 0;
}

static bool esp_mesh_tx_frame(void *ctx,
                              const uint8_t *frame,
                              size_t len,
                              uint32_t rate,
                              bool is_encrypted)
{
    (void)ctx;
    (void)is_encrypted;
    if (!frame || len < 24u) {
        return false;
    }

    size_t tx_len = len + 4u; /* Reserve 4 trailing bytes for hardware-appended 802.11 FCS */
    rs_smart_frame_t *sf = rs_get_smart_frame(tx_len);
    if (!sf) {
        s_tx_alloc_drops++;
        if ((s_tx_alloc_drops & 0x1Fu) == 1u) {
            ESP_LOGW(TAG, "TX smart frame pool exhausted (drops=%lu)",
                     (unsigned long)s_tx_alloc_drops);
        }
        return false;
    }
    if (tx_len > sf->payload_size) {
        rs_recycle_tx_smart_frame(sf);
        return false;
    }

    memcpy(sf->payload, frame, len);
    memset(sf->payload + len, 0, 4u);
    sf->payload_length = tx_len;
    sf->rate = rate;

    if (!rs_transmit_80211_frame(sf)) {
        rs_recycle_tx_smart_frame(sf);
        return false;
    }
    return true;
}

static void esp_mesh_rx_eth(void *ctx,
                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                            uint16_t ethertype,
                            const uint8_t *payload,
                            size_t payload_len,
                            uint64_t now_us)
{
    (void)ctx;
    (void)now_us;

    size_t eth_len = 14u + payload_len;
    uint8_t *eth_buf = rs_get_mac_rx_frame(eth_len);
    if (!eth_buf) {
        ESP_LOGW(TAG, "RX netif pool exhausted (len=%u)", (unsigned)eth_len);
        return;
    }

    memcpy(eth_buf, dst_mac, MESH_MAC_ADDR_LEN);
    memcpy(eth_buf + 6, src_mac, MESH_MAC_ADDR_LEN);
    eth_buf[12] = (uint8_t)((ethertype >> 8) & 0xFFu);
    eth_buf[13] = (uint8_t)(ethertype & 0xFFu);
    if (payload_len > 0u && payload) {
        memcpy(eth_buf + 14, payload, payload_len);
    }

    rs_rx_mac_frame(MESH_1_MAC_INTERFACE_TYPE, eth_buf, eth_len);
}

static void esp_mesh_peer_event(void *ctx,
                                const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                                bool established,
                                uint64_t now_us)
{
    (void)ctx;
    (void)now_us;
    uint8_t estab_cnt = mesh_peering_estab_count(&s_mesh_node.peering);

    if (established) {
        ESP_LOGI(TAG, "Mesh peer " MACSTR " ESTAB (peers=%u)",
                 MAC2STR(peer_mac), (unsigned)estab_cnt);
    } else {
        ESP_LOGW(TAG, "Mesh peer " MACSTR " link closed/lost (peers=%u)",
                 MAC2STR(peer_mac), (unsigned)estab_cnt);
    }

    if (s_prev_estab_count == 0u && estab_cnt > 0u) {
        rs_mark_iface_up(MESH_1_MAC_INTERFACE_TYPE);
    } else if (s_prev_estab_count > 0u && estab_cnt == 0u) {
        rs_mark_iface_down(MESH_1_MAC_INTERFACE_TYPE);
    }
    s_prev_estab_count = estab_cnt;
}

static uint32_t rx_ctrl_to_rate_01mbps(const wifi_pkt_rx_ctrl_openmac_t *ctrl)
{
    if (!ctrl) {
        return 60u;
    }
    if (ctrl->sig_mode == 1u) {
        static const uint16_t ht_rates[8] = {
            65u, 130u, 195u, 260u, 390u, 520u, 585u, 650u
        };
        uint8_t mcs = (uint8_t)(ctrl->mcs & 0x07u);
        return ht_rates[mcs];
    }
    switch (ctrl->rate) {
    case 0x00u: return 10u;
    case 0x01u:
    case 0x05u: return 20u;
    case 0x02u:
    case 0x06u: return 55u;
    case 0x03u:
    case 0x07u: return 110u;
    case 0x0Bu: return 60u;
    case 0x0Fu: return 90u;
    case 0x0Au: return 120u;
    case 0x0Eu: return 180u;
    case 0x09u: return 240u;
    case 0x0Du: return 360u;
    case 0x08u: return 480u;
    case 0x0Cu: return 540u;
    default:    return 60u;
    }
}

void rust_mac_task(void)
{
    mesh_peering_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    memcpy(cfg.own_mac, iface_1_mac_addr, MESH_MAC_ADDR_LEN);

    size_t mesh_id_len = strlen(CONFIG_OPENMAC_MESH_ID);
    if (mesh_id_len > MESH_ID_MAX_LEN) {
        mesh_id_len = MESH_ID_MAX_LEN;
    }
    cfg.mesh_id_len = (uint8_t)mesh_id_len;
    memcpy(cfg.mesh_id, CONFIG_OPENMAC_MESH_ID, mesh_id_len);
    cfg.channel = (uint8_t)CONFIG_OPENMAC_MESH_CHANNEL;
    cfg.beacon_interval_tu = (uint16_t)CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU;

#if CONFIG_OPENMAC_MESH_SAE_ENABLE
    cfg.sae_enabled = true;
#if CONFIG_OPENMAC_MESH_H2E
    cfg.h2e_enabled = true;
#else
    cfg.h2e_enabled = false;
#endif
#if CONFIG_OPENMAC_MESH_PMF_ENABLE
    cfg.pmf_enabled = true;
#else
    cfg.pmf_enabled = false;
#endif
    cfg.pmf_required = false;
    size_t pw_len = strlen(CONFIG_OPENMAC_MESH_PASSPHRASE);
    if (pw_len > MESH_PASSPHRASE_MAX_LEN) {
        pw_len = MESH_PASSPHRASE_MAX_LEN;
    }
    cfg.passphrase_len = pw_len;
    memcpy(cfg.passphrase, CONFIG_OPENMAC_MESH_PASSPHRASE, pw_len);
#else
    cfg.sae_enabled = false;
    cfg.h2e_enabled = false;
    cfg.pmf_enabled = false;
    cfg.pmf_required = false;
#endif

    cfg.bcast_rate = MESH_PHY_RATE_1M;
    cfg.mgmt_rate = MESH_PHY_RATE_6M;
    cfg.data_rate = MESH_PHY_RATE_6M;

    uint64_t now_us = (uint64_t)rs_get_time_us();
    bool ok = openmac_mesh_node_init(&s_mesh_node, &cfg,
                                     esp_mesh_rng, NULL,
                                     esp_mesh_tx_frame, NULL,
                                     esp_mesh_rx_eth, NULL,
                                     esp_mesh_peer_event, NULL,
                                     now_us);
    if (!ok) {
        ESP_LOGE(TAG, "failed to initialise 802.11s mesh node");
        return;
    }

    rs_change_channel(cfg.channel);
    rs_filters_set_mesh_mode(0u, iface_1_mac_addr);

    ESP_LOGI(TAG, "802.11s mesh MAC started (id='%.*s', ch=%u, sae=%d, h2e=%d, pmf=%d, mac=" MACSTR ")",
             (int)cfg.mesh_id_len, (const char *)cfg.mesh_id,
             (unsigned)cfg.channel, (int)cfg.sae_enabled,
             (int)cfg.h2e_enabled, (int)cfg.pmf_enabled,
             MAC2STR(cfg.own_mac));

    uint64_t beacon_interval_us = (uint64_t)cfg.beacon_interval_tu * 1024ULL;
    uint64_t next_beacon_us = now_us + 50000ULL;
    uint64_t next_tick_us = now_us + 25000ULL;
    uint64_t next_pwctrl_us = now_us + 1000000ULL;
    uint64_t next_stats_us = now_us + 5000000ULL;

    while (true) {
        rs_event_type_t ev_type = 0;
        void *ptr = NULL;
        size_t len = 0u;

        if (rs_get_next_mac_event_raw(20u, &ev_type, &ptr, &len)) {
            now_us = (uint64_t)rs_get_time_us();

            if (ev_type == EVENT_TYPE_PHY_RX_DATA && ptr) {
                dma_list_item *item = (dma_list_item *)ptr;
                if (item->packet && item->packet->rx_ctrl.rx_state != 0u) {
                    s_rx_bad_state_cnt++;
                    if (s_rx_bad_state_cnt <= 5u) {
                        ESP_LOGW(TAG, "RX bad rx_state=%u sig_len=%u rssi=%d rate=0x%x (cnt=%lu)",
                                 (unsigned)item->packet->rx_ctrl.rx_state,
                                 (unsigned)item->packet->rx_ctrl.sig_len,
                                 (int)item->packet->rx_ctrl.rssi,
                                 (unsigned)item->packet->rx_ctrl.rate,
                                 (unsigned long)s_rx_bad_state_cnt);
                    }
                } else if (item->packet && item->packet->rx_ctrl.rx_state == 0u) {
                    uint16_t sig_len = item->packet->rx_ctrl.sig_len;
                    size_t payload_len = (sig_len >= 4u) ? (size_t)(sig_len - 4u) : 0u;
                    size_t max_payload = (item->size > sizeof(wifi_pkt_rx_ctrl_openmac_t))
                                         ? ((size_t)item->size - sizeof(wifi_pkt_rx_ctrl_openmac_t))
                                         : 0u;
                    if (payload_len > max_payload) {
                        payload_len = max_payload;
                    }
                    if (payload_len >= 24u) {
                        int8_t rssi = (int8_t)item->packet->rx_ctrl.rssi;
                        uint32_t rate_01mbps = rx_ctrl_to_rate_01mbps(&item->packet->rx_ctrl);
                        openmac_mesh_node_rx_frame(&s_mesh_node,
                                                   item->packet->payload,
                                                   payload_len,
                                                   rssi,
                                                   rate_01mbps,
                                                   now_us);
                    }
                }
                rs_recycle_dma_item(item);
            } else if (ev_type == EVENT_TYPE_MAC_TX_DATA_FRAME && ptr) {
                uint8_t *raw = (uint8_t *)ptr;
                if (len >= 1u + 14u) {
                    const uint8_t *eth = raw + 1u;
                    size_t eth_len = len - 1u;
                    uint16_t ethertype = (uint16_t)(((uint16_t)eth[12] << 8) | (uint16_t)eth[13]);
                    (void)openmac_mesh_node_tx_eth(&s_mesh_node,
                                                   eth,
                                                   eth + 6u,
                                                   ethertype,
                                                   eth + 14u,
                                                   eth_len - 14u,
                                                   now_us);
                }
                rs_recycle_mac_tx_data(raw);
            }
        }

        now_us = (uint64_t)rs_get_time_us();

        if (now_us >= next_beacon_us) {
            rs_notify_coex_tbtt();
            (void)mesh_peering_send_beacon(&s_mesh_node.peering, now_us);
            next_beacon_us = now_us + beacon_interval_us;
        }
        if (now_us >= next_tick_us) {
            openmac_mesh_node_tick(&s_mesh_node, now_us);
            next_tick_us = now_us + 25000ULL;
        }
        if (now_us >= next_pwctrl_us) {
            rs_request_tx_pwctrl_background();
            next_pwctrl_us = now_us + 1000000ULL;
        }
        if (now_us >= next_stats_us) {
            const mesh_peering_stats_t *ps = &s_mesh_node.peering.stats;
            const mesh_fwd_stats_t *fs = &s_mesh_node.fwd.stats;
            const mesh_hwmp_stats_t *hs = &s_mesh_node.hwmp.stats;
            uint8_t estab_cnt = mesh_peering_estab_count(&s_mesh_node.peering);
            ESP_LOGI(TAG,
                     "mesh stats: estab=%u bcn_tx=%lu bcn_rx=%lu sae_c_tx=%lu sae_c_rx=%lu "
                     "sae_f_tx=%lu sae_f_rx=%lu sae_err=%lu mpm_o_tx=%lu mpm_o_rx=%lu "
                     "mpm_c_tx=%lu mpm_c_rx=%lu ampe_err=%lu pmf_err=%lu rx_bad_st=%lu",
                     (unsigned)estab_cnt,
                     (unsigned long)ps->beacons_tx, (unsigned long)ps->beacons_rx,
                     (unsigned long)ps->sae_commits_tx, (unsigned long)ps->sae_commits_rx,
                     (unsigned long)ps->sae_confirms_tx, (unsigned long)ps->sae_confirms_rx,
                     (unsigned long)ps->sae_auth_failures,
                     (unsigned long)ps->mpm_opens_tx, (unsigned long)ps->mpm_opens_rx,
                     (unsigned long)ps->mpm_confirms_tx, (unsigned long)ps->mpm_confirms_rx,
                     (unsigned long)ps->ampe_decrypt_errors, (unsigned long)ps->pmf_decrypt_errors,
                     (unsigned long)s_rx_bad_state_cnt);
            ESP_LOGI(TAG,
                     "mesh fwd: tx_u=%lu tx_m=%lu tx_q=%lu rx_del=%lu rx_dec_err=%lu "
                     "rx_dup=%lu fwd_tx=%lu preq_tx=%lu preq_rx=%lu prep_tx=%lu prep_rx=%lu",
                     (unsigned long)fs->tx_unicast, (unsigned long)fs->tx_multicast,
                     (unsigned long)fs->tx_queued, (unsigned long)fs->rx_delivered,
                     (unsigned long)fs->rx_decrypt_errors, (unsigned long)fs->rx_dup_dropped,
                     (unsigned long)fs->fwd_tx,
                     (unsigned long)hs->preq_tx, (unsigned long)hs->preq_rx,
                     (unsigned long)hs->prep_tx, (unsigned long)hs->prep_rx);
            for (size_t i = 0; i < MESH_MAX_PEERS; i++) {
                const mesh_peer_t *p = &s_mesh_node.peering.peers[i];
                if (p->in_use) {
                    ESP_LOGI(TAG, "peer[%u] " MACSTR " sae=%d mpm=%d rssi=%d pmf=%d",
                             (unsigned)i, MAC2STR(p->mac),
                             (int)p->sae.state, (int)p->mpm_state,
                             (int)p->last_rssi, (int)p->pmf_active);
                }
            }
            next_stats_us = now_us + 5000000ULL;
        }
    }
}

#endif /* ESP_PLATFORM */
