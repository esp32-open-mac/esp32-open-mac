#ifndef OPENMAC_MESH_PEERING_H
#define OPENMAC_MESH_PEERING_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mesh_crypto.h"
#include "mesh_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MESH_MAX_PEERS                  16u
#define MESH_SAE_MAX_SYNC               5u
#define MESH_PASSPHRASE_MAX_LEN         64u

#define MESH_PHY_RATE_1M                0x00u
#define MESH_PHY_RATE_6M                0x0Bu
#define MESH_PHY_RATE_12M               0x0Au
#define MESH_PHY_RATE_24M               0x09u

#define MESH_SAE_RETRY_US               500000ULL
#define MESH_MPM_RETRY_US               500000ULL
#define MESH_MPM_HOLDING_US             2000000ULL
#define MESH_PEER_IDLE_TIMEOUT_US       60000000ULL
#define MESH_PEER_MAX_RETRIES           5u
#define MESH_ANTI_CLOGGING_THRESHOLD    5u

typedef enum {
    MESH_MPM_IDLE = 0,
    MESH_MPM_OPN_SNT = 1,
    MESH_MPM_CFM_RCVD = 2,
    MESH_MPM_OPN_RCVD = 3,
    MESH_MPM_ESTAB = 4,
    MESH_MPM_HOLDING = 5,
} mesh_mpm_state_t;

typedef bool (*mesh_tx_fn_t)(void *ctx,
                             const uint8_t *frame,
                             size_t len,
                             uint32_t rate,
                             bool is_encrypted);

typedef void (*mesh_peer_event_fn_t)(void *ctx,
                                     const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                                     bool established,
                                     uint64_t now_us);

typedef struct {
    uint8_t own_mac[MESH_MAC_ADDR_LEN];
    uint8_t mesh_id[MESH_ID_MAX_LEN];
    uint8_t mesh_id_len;
    uint8_t channel;
    uint16_t beacon_interval_tu;
    bool sae_enabled;
    bool h2e_enabled;
    bool pmf_enabled;
    bool pmf_required;
    uint8_t passphrase[MESH_PASSPHRASE_MAX_LEN];
    size_t passphrase_len;
    uint32_t mgmt_rate;
    uint32_t bcast_rate;
    uint32_t data_rate;
    bool anti_clogging_enabled;
} mesh_peering_cfg_t;

typedef struct {
    bool in_use;
    uint8_t mac[MESH_MAC_ADDR_LEN];
    mesh_sae_ctx_t sae;
    mesh_sae_ctx_t reauth_sae;
    bool has_reauth_sae;
    mesh_mpm_state_t mpm_state;
    uint16_t local_link_id;
    uint16_t peer_link_id;
    uint16_t aid;
    uint8_t local_nonce[MESH_NONCE_LEN];
    uint8_t peer_nonce[MESH_NONCE_LEN];
    bool has_peer_nonce;
    uint8_t aek[MESH_AMPE_AEK_LEN];
    bool has_aek;
    uint8_t mtk[MESH_AMPE_MTK_LEN];
    bool has_mtk;
    uint64_t tx_pn;
    uint64_t rx_pn[16];
    uint64_t mgmt_tx_pn;
    uint64_t mgmt_rx_pn;
    uint8_t peer_mgtk[MESH_KEY_128_LEN];
    uint8_t peer_mgtk_key_id;
    uint64_t peer_mgtk_rx_pn[16];
    uint64_t peer_mgtk_rx_mgmt_pn;
    bool has_peer_mgtk;
    uint8_t peer_igtk[MESH_KEY_128_LEN];
    uint16_t peer_igtk_key_id;
    uint64_t peer_igtk_rx_ipn;
    bool has_peer_igtk;
    bool pmf_active;
    bool has_peer_rsn;
    bool peer_h2e;
    bool peer_accepting;
    uint64_t last_seen_us;
    uint64_t last_tx_us;
    uint64_t state_enter_us;
    uint8_t sae_retries;
    uint8_t mpm_retries;
    int8_t last_rssi;
    uint32_t last_rate_01mbps;
    uint32_t airtime_metric;
    uint8_t anti_clogging_token[MESH_SAE_MAX_TOKEN_LEN];
    uint8_t anti_clogging_token_len;
    bool has_anti_clogging_token;
} mesh_peer_t;

typedef struct {
    uint32_t beacons_tx;
    uint32_t beacons_rx;
    uint32_t probes_rx;
    uint32_t sae_commits_tx;
    uint32_t sae_commits_rx;
    uint32_t sae_confirms_tx;
    uint32_t sae_confirms_rx;
    uint32_t sae_auth_failures;
    uint32_t mpm_opens_tx;
    uint32_t mpm_opens_rx;
    uint32_t mpm_confirms_tx;
    uint32_t mpm_confirms_rx;
    uint32_t mpm_closes_tx;
    uint32_t mpm_closes_rx;
    uint32_t unauth_mpm_rejected;
    uint32_t ampe_decrypt_errors;
    uint32_t pmf_decrypt_errors;
} mesh_peering_stats_t;

typedef struct {
    mesh_peering_cfg_t cfg;
    mesh_rng_fn_t rng;
    void *rng_ctx;
    mesh_tx_fn_t tx_fn;
    void *tx_ctx;
    mesh_peer_event_fn_t event_fn;
    void *event_ctx;

    mesh_peer_t peers[MESH_MAX_PEERS];
    uint8_t own_mgtk[MESH_KEY_128_LEN];
    uint8_t own_mgtk_key_id;
    uint64_t own_mgtk_tx_pn;
    uint8_t own_igtk[MESH_KEY_128_LEN];
    uint16_t own_igtk_key_id;
    uint64_t own_igtk_tx_ipn;
    uint8_t token_secret[32];
    uint16_t tx_seq_num;
    uint64_t start_us;
    mesh_peering_stats_t stats;
} mesh_peering_ctx_t;

bool mesh_peering_init(mesh_peering_ctx_t *ctx,
                       const mesh_peering_cfg_t *cfg,
                       mesh_rng_fn_t rng, void *rng_ctx,
                       mesh_tx_fn_t tx_fn, void *tx_ctx,
                       mesh_peer_event_fn_t event_fn, void *event_ctx,
                       uint64_t now_us);

uint16_t mesh_peering_next_seq_num(mesh_peering_ctx_t *ctx);

bool mesh_peering_build_beacon(mesh_peering_ctx_t *ctx,
                               bool is_probe_resp,
                               const uint8_t ra[MESH_MAC_ADDR_LEN],
                               uint64_t now_us,
                               uint8_t *out_frame,
                               size_t out_cap,
                               size_t *out_len);

bool mesh_peering_send_beacon(mesh_peering_ctx_t *ctx, uint64_t now_us);
bool mesh_peering_send_probe_req(mesh_peering_ctx_t *ctx,
                                 const uint8_t ra[MESH_MAC_ADDR_LEN],
                                 uint64_t now_us);

bool mesh_peering_initiate(mesh_peering_ctx_t *ctx,
                           const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                           uint64_t now_us);

bool mesh_peering_close(mesh_peering_ctx_t *ctx,
                        const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                        uint16_t reason_code,
                        uint64_t now_us);

void mesh_peering_rx_frame(mesh_peering_ctx_t *ctx,
                           const uint8_t *frame,
                           size_t len,
                           int8_t rssi,
                           uint32_t rate_01mbps,
                           uint64_t now_us);

bool mesh_peering_decrypt_mgmt(mesh_peering_ctx_t *ctx,
                               const uint8_t *frame,
                               size_t len,
                               uint8_t *plain_out,
                               size_t plain_cap,
                               size_t *plain_len_out,
                               mesh_peer_t **peer_out);

void mesh_peering_rx_action_body(mesh_peering_ctx_t *ctx,
                                 const mesh_mac_hdr_t *hdr,
                                 const uint8_t *body,
                                 size_t body_len,
                                 uint64_t now_us);

void mesh_peering_tick(mesh_peering_ctx_t *ctx, uint64_t now_us);

mesh_peer_t *mesh_peering_find_peer(mesh_peering_ctx_t *ctx,
                                    const uint8_t mac[MESH_MAC_ADDR_LEN]);
const mesh_peer_t *mesh_peering_find_peer_const(const mesh_peering_ctx_t *ctx,
                                                const uint8_t mac[MESH_MAC_ADDR_LEN]);
bool mesh_peering_is_estab(const mesh_peering_ctx_t *ctx,
                           const uint8_t mac[MESH_MAC_ADDR_LEN]);
uint8_t mesh_peering_estab_count(const mesh_peering_ctx_t *ctx);
uint32_t mesh_peering_calc_airtime_metric(uint32_t rate_01mbps, uint32_t err_permille);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_PEERING_H */
