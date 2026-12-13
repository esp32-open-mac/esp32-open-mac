#ifndef OPENMAC_MESH_H
#define OPENMAC_MESH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mesh_fwd.h"
#include "mesh_hwmp.h"
#include "mesh_peering.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    mesh_peering_ctx_t peering;
    mesh_hwmp_ctx_t hwmp;
    mesh_fwd_ctx_t fwd;
    mesh_peer_event_fn_t user_event_fn;
    void *user_event_ctx;
} openmac_mesh_node_t;

bool openmac_mesh_node_init(openmac_mesh_node_t *node,
                            const mesh_peering_cfg_t *cfg,
                            mesh_rng_fn_t rng, void *rng_ctx,
                            mesh_tx_fn_t tx_fn, void *tx_ctx,
                            mesh_fwd_rx_eth_fn_t rx_eth_fn, void *rx_eth_ctx,
                            mesh_peer_event_fn_t event_fn, void *event_ctx,
                            uint64_t now_us);

void openmac_mesh_node_rx_frame(openmac_mesh_node_t *node,
                                const uint8_t *frame,
                                size_t len,
                                int8_t rssi,
                                uint32_t rate_01mbps,
                                uint64_t now_us);

bool openmac_mesh_node_tx_eth(openmac_mesh_node_t *node,
                              const uint8_t dst_mac[MESH_MAC_ADDR_LEN],
                              const uint8_t src_mac[MESH_MAC_ADDR_LEN],
                              uint16_t ethertype,
                              const uint8_t *payload,
                              size_t payload_len,
                              uint64_t now_us);

void openmac_mesh_node_tick(openmac_mesh_node_t *node, uint64_t now_us);

/* FreeRTOS MAC task entry point called by c_mac_task() */
void rust_mac_task(void);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_H */
