#ifndef OPENMAC_MESH_FWD_H
#define OPENMAC_MESH_FWD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mesh_frame.h"
#include "mesh_hwmp.h"
#include "mesh_peering.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_FWD_MAX_PROXY_ENTRIES      32u
#define MESH_FWD_RMC_CACHE_SIZE         64u
#define MESH_FWD_DEFAULT_TTL            31u
#define MESH_FWD_PROXY_TIMEOUT_US       300000000ULL
#define MESH_FWD_MAX_PAYLOAD_LEN        MESH_HWMP_MAX_PAYLOAD_LEN

typedef void (*mesh_fwd_rx_eth_fn_t)(void *ctx,
                                     const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                                     const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                                     uint16_t ethertype,
                                     const uint8_t *payload,
                                     size_t payload_len,
                                     uint64_t now_us);

typedef struct {
    bool in_use;
    uint8_t ext_mac[MESH_MAC_ADDR_LEN];
    uint8_t mesh_addr[MESH_MAC_ADDR_LEN];
    uint64_t last_seen_us;
} mesh_proxy_entry_t;

typedef struct {
    bool valid;
    uint8_t orig_addr[MESH_MAC_ADDR_LEN];
    uint32_t seqno;
} mesh_rmc_entry_t;

typedef struct {
    uint32_t tx_unicast;
    uint32_t tx_multicast;
    uint32_t tx_queued;
    uint32_t tx_dropped_no_peer;
    uint32_t rx_delivered;
    uint32_t rx_decrypt_errors;
    uint32_t rx_dup_dropped;
    uint32_t rx_ttl_dropped;
    uint32_t fwd_tx;
    uint32_t fwd_ttl_dropped;
    uint32_t fwd_no_path;
} mesh_fwd_stats_t;

typedef struct {
    mesh_peering_ctx_t *peering;
    mesh_hwmp_ctx_t *hwmp;
    mesh_tx_fn_t tx_fn;
    void *tx_ctx;
    mesh_fwd_rx_eth_fn_t rx_eth_fn;
    void *rx_eth_ctx;

    uint32_t own_mesh_seqno;
    mesh_proxy_entry_t proxy_table[MESH_FWD_MAX_PROXY_ENTRIES];
    mesh_rmc_entry_t rmc[MESH_FWD_RMC_CACHE_SIZE];
    size_t rmc_head;
    mesh_fwd_stats_t stats;
} mesh_fwd_ctx_t;

bool mesh_fwd_init(mesh_fwd_ctx_t *ctx,
                   mesh_peering_ctx_t *peering,
                   mesh_hwmp_ctx_t *hwmp,
                   mesh_tx_fn_t tx_fn, void *tx_ctx,
                   mesh_fwd_rx_eth_fn_t rx_eth_fn, void *rx_eth_ctx);

bool mesh_fwd_proxy_set(mesh_fwd_ctx_t *ctx,
                        const uint8_t ext_mac[MESH_MAC_ADDR_LEN],
                        const uint8_t mesh_addr[MESH_MAC_ADDR_LEN],
                        uint64_t now_us);

bool mesh_fwd_proxy_lookup(const mesh_fwd_ctx_t *ctx,
                           const uint8_t ext_mac[MESH_MAC_ADDR_LEN],
                           uint8_t mesh_addr_out[MESH_MAC_ADDR_LEN],
                           uint64_t now_us);

bool mesh_fwd_tx_eth(mesh_fwd_ctx_t *ctx,
                     const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                     const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                     uint16_t ethertype,
                     const uint8_t *payload,
                     size_t payload_len,
                     uint64_t now_us);

void mesh_fwd_hwmp_flush_cb(void *ctx,
                            const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                            uint16_t ethertype,
                            const uint8_t *payload,
                            size_t payload_len,
                            const uint8_t next_hop[MESH_MAC_ADDR_LEN],
                            uint64_t now_us);

void mesh_fwd_rx_frame(mesh_fwd_ctx_t *ctx,
                       const uint8_t *frame,
                       size_t len,
                       uint64_t now_us);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_FWD_H */
