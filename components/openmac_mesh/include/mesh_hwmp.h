#ifndef OPENMAC_MESH_HWMP_H
#define OPENMAC_MESH_HWMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mesh_frame.h"
#include "mesh_peering.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_HWMP_MAX_PATHS             32u
#define MESH_HWMP_MAX_PENDING_PER_PATH  4u
#define MESH_HWMP_PENDING_POOL_SIZE     32u
#define MESH_HWMP_PREQ_CACHE_SIZE       32u
#define MESH_HWMP_MAX_METRIC            0x00FFFFFFu
#define MESH_HWMP_DEFAULT_TTL           31u
#define MESH_HWMP_PATH_TIMEOUT_US       5120000ULL
#define MESH_HWMP_PREQ_RETRY_US         500000ULL
#define MESH_HWMP_PREQ_MAX_RETRIES      3u
#define MESH_HWMP_MAX_PAYLOAD_LEN       1520u

typedef void (*mesh_hwmp_flush_fn_t)(void *ctx,
                                     const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                     const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                                     uint16_t ethertype,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                                     uint64_t now_us);

typedef struct {
    bool in_use;
    bool valid;
    bool resolving;
    bool sn_valid;
    uint8_t dst[MESH_MAC_ADDR_LEN];
    uint8_t next_hop[MESH_MAC_ADDR_LEN];
    uint32_t sn;
    uint32_t metric;
    uint8_t hop_count;
    uint64_t expiry_us;
    uint64_t last_preq_us;
    uint8_t preq_retries;
} mesh_hwmp_path_t;

typedef struct {
    bool in_use;
    uint8_t path_idx;
    uint8_t dst_mac[MESH_MAC_ADDR_LEN];
    uint8_t src_mac[MESH_MAC_ADDR_LEN];
    uint16_t ethertype;
    uint8_t payload[MESH_HWMP_MAX_PAYLOAD_LEN];
    size_t payload_len;
    uint64_t queued_us;
} mesh_hwmp_pending_pkt_t;

typedef struct {
    bool valid;
    uint8_t orig_addr[MESH_MAC_ADDR_LEN];
    uint32_t preq_id;
    uint32_t orig_sn;
    uint32_t metric;
} mesh_hwmp_preq_cache_entry_t;

typedef struct {
    uint32_t preq_tx;
    uint32_t preq_rx;
    uint32_t preq_dup_dropped;
    uint32_t prep_tx;
    uint32_t prep_rx;
    uint32_t perr_tx;
    uint32_t perr_rx;
    uint32_t pending_queued;
    uint32_t pending_flushed;
    uint32_t pending_dropped;
    uint32_t pmf_errors;
} mesh_hwmp_stats_t;

typedef struct {
    mesh_peering_ctx_t *peering;
    mesh_tx_fn_t tx_fn;
    void *tx_ctx;
    mesh_hwmp_flush_fn_t flush_fn;
    void *flush_ctx;

    uint32_t own_hwmp_seqno;
    uint32_t own_preq_id;
    mesh_hwmp_path_t paths[MESH_HWMP_MAX_PATHS];
    mesh_hwmp_pending_pkt_t pending_pool[MESH_HWMP_PENDING_POOL_SIZE];
    mesh_hwmp_preq_cache_entry_t preq_cache[MESH_HWMP_PREQ_CACHE_SIZE];
    size_t preq_cache_head;
    mesh_hwmp_stats_t stats;
} mesh_hwmp_ctx_t;

bool mesh_hwmp_init(mesh_hwmp_ctx_t *ctx,
                    mesh_peering_ctx_t *peering,
                    mesh_tx_fn_t tx_fn, void *tx_ctx,
                    mesh_hwmp_flush_fn_t flush_fn, void *flush_ctx);

const mesh_hwmp_path_t *mesh_hwmp_lookup(const mesh_hwmp_ctx_t *ctx,
                                         const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                         uint64_t now_us);

bool mesh_hwmp_update_path(mesh_hwmp_ctx_t *ctx,
                           const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                           const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                           uint32_t sn,
                           bool sn_valid,
                           uint32_t metric,
                           uint8_t hop_count,
                           uint64_t lifetime_us,
                           uint64_t now_us);

bool mesh_hwmp_trigger_preq(mesh_hwmp_ctx_t *ctx,
                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                            uint64_t now_us);

bool mesh_hwmp_queue_pending(mesh_hwmp_ctx_t *ctx,
                             const uint8_t path_dst[MESH_MAC_ADDR_LEN],
                             const uint8_t eth_dst[MESH_MAC_ADDR_LEN],
                             const uint8_t eth_src[MESH_MAC_ADDR_LEN],
                             uint16_t ethertype,
                             const uint8_t *payload,
                             size_t payload_len,
                             uint64_t now_us);

void mesh_hwmp_rx_frame(mesh_hwmp_ctx_t *ctx,
                        const uint8_t *frame,
                        size_t len,
                        uint64_t now_us);

void mesh_hwmp_rx_action_body(mesh_hwmp_ctx_t *ctx,
                              const mesh_mac_hdr_t *hdr,
                              mesh_peer_t *rx_peer,
                              const uint8_t *body,
                              size_t body_len,
                              uint64_t now_us);

void mesh_hwmp_on_peer_lost(mesh_hwmp_ctx_t *ctx,
                            const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                            uint64_t now_us);

void mesh_hwmp_tick(mesh_hwmp_ctx_t *ctx, uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_HWMP_H */
