#ifndef OPENMAC_MESH_FRAME_H
#define OPENMAC_MESH_FRAME_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * IEEE 802.11 / 802.11s Protocol Constants
 * -------------------------------------------------------------------------- */

#define MESH_MAC_ADDR_LEN               6u
#define MESH_SSID_MAX_LEN               32u
#define MESH_ID_MAX_LEN                 32u
#define MESH_RATES_MAX_LEN              8u
#define MESH_EXT_RATES_MAX_LEN          32u
#define MESH_RSN_MAX_CIPHERS            4u
#define MESH_RSN_MAX_AKMS               4u
#define MESH_RSN_MAX_PMKIDS             2u
#define MESH_PREQ_MAX_TARGETS           20u
#define MESH_PERR_MAX_DESTS             19u
#define MESH_SAE_MAX_TOKEN_LEN          64u
#define MESH_SAE_P256_SCALAR_LEN        32u
#define MESH_SAE_P256_ELEMENT_LEN       64u
#define MESH_SAE_CONFIRM_LEN            32u
#define MESH_MIC_LEN                    16u
#define MESH_CCMP_HDR_LEN               8u
#define MESH_CCMP_MIC_LEN               8u
#define MESH_MMIE_LEN                   16u
#define MESH_MMIE_MIC_LEN               8u
#define MESH_KEY_RSC_LEN                8u
#define MESH_NONCE_LEN                  32u
#define MESH_KEY_128_LEN                16u

/* Frame Control Type & Subtype */
#define MESH_FC_TYPE_MGMT               0u
#define MESH_FC_TYPE_CTRL               1u
#define MESH_FC_TYPE_DATA               2u

#define MESH_FC_STYPE_ASSOC_REQ         0u
#define MESH_FC_STYPE_ASSOC_RESP        1u
#define MESH_FC_STYPE_REASSOC_REQ       2u
#define MESH_FC_STYPE_REASSOC_RESP      3u
#define MESH_FC_STYPE_PROBE_REQ         4u
#define MESH_FC_STYPE_PROBE_RESP        5u
#define MESH_FC_STYPE_BEACON            8u
#define MESH_FC_STYPE_DISASSOC          10u
#define MESH_FC_STYPE_AUTH              11u
#define MESH_FC_STYPE_DEAUTH            12u
#define MESH_FC_STYPE_ACTION            13u

#define MESH_FC_STYPE_DATA              0u
#define MESH_FC_STYPE_NULLFUNC          4u
#define MESH_FC_STYPE_QOS_DATA          8u
#define MESH_FC_STYPE_QOS_NULL          12u

/* Frame Control Bitmasks (LE16 value) */
#define MESH_FC_PVER_MASK               0x0003u
#define MESH_FC_TYPE_MASK               0x000Cu
#define MESH_FC_STYPE_MASK              0x00F0u
#define MESH_FC_TODS                    0x0100u
#define MESH_FC_FROMDS                  0x0200u
#define MESH_FC_MOREFRAG                0x0400u
#define MESH_FC_RETRY                   0x0800u
#define MESH_FC_PWRMGT                  0x1000u
#define MESH_FC_MOREDATA                0x2000u
#define MESH_FC_PROTECTED               0x4000u
#define MESH_FC_ORDER                   0x8000u

/* QoS Control Flags */
#define MESH_QOS_TID_MASK               0x000Fu
#define MESH_QOS_EOSP                   0x0010u
#define MESH_QOS_ACK_POLICY_MASK        0x0060u
#define MESH_QOS_AMSDU_PRESENT          0x0080u
#define MESH_QOS_MESH_CTRL_PRESENT      0x0100u

/* Capability Information */
#define MESH_CAP_ESS                    0x0001u
#define MESH_CAP_IBSS                   0x0002u
#define MESH_CAP_PRIVACY                0x0010u
#define MESH_CAP_SHORT_PREAMBLE         0x0020u
#define MESH_CAP_SHORT_SLOT_TIME        0x0400u

/* Authentication Algorithms & Status Codes */
#define MESH_AUTH_ALG_OPEN              0u
#define MESH_AUTH_ALG_SAE               3u

#define MESH_SAE_SEQ_COMMIT             1u
#define MESH_SAE_SEQ_CONFIRM            2u

#define MESH_STATUS_SUCCESS                     0u
#define MESH_STATUS_UNSPECIFIED_FAILURE         1u
#define MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ     76u
#define MESH_STATUS_UNSUPPORTED_GROUP           77u
#define MESH_STATUS_UNKNOWN_PASSWORD_ID         123u
#define MESH_STATUS_SAE_HASH_TO_ELEMENT         126u

/* Reason Codes */
#define MESH_REASON_UNSPECIFIED                 1u
#define MESH_REASON_DEAUTH_LEAVING              3u
#define MESH_REASON_INVALID_IE                  13u
#define MESH_REASON_MESH_PEERING_CANCELLED      52u
#define MESH_REASON_MESH_MAX_PEERS              53u
#define MESH_REASON_MESH_CONFIG_POLICY          54u
#define MESH_REASON_MESH_CLOSE_RCVD             55u
#define MESH_REASON_MESH_MAX_RETRIES            56u
#define MESH_REASON_MESH_CONFIRM_TIMEOUT        57u
#define MESH_REASON_MESH_INVALID_GTK            58u
#define MESH_REASON_MESH_INCONSISTENT_PARAMS    59u
#define MESH_REASON_MESH_INVALID_SECURITY_CAP   60u

/* Action Categories & Subtypes */
#define MESH_ACTION_CAT_MESH                    13u
#define MESH_ACTION_CAT_SELF_PROTECTED          15u

#define MESH_ACTION_HWMP_LINK_METRIC            0u
#define MESH_ACTION_HWMP_PATH_SEL               1u
#define MESH_ACTION_HWMP_PREQ                   1u
#define MESH_ACTION_HWMP_PREP                   1u
#define MESH_ACTION_HWMP_PERR                   1u
#define MESH_ACTION_HWMP_RANN                   1u

#define MESH_ACTION_PEERING_OPEN                1u
#define MESH_ACTION_PEERING_CONFIRM             2u
#define MESH_ACTION_PEERING_CLOSE               3u

/* Information Element IDs */
#define MESH_EID_SSID                           0u
#define MESH_EID_SUPP_RATES                     1u
#define MESH_EID_DS_PARAMS                      3u
#define MESH_EID_RSN                            48u
#define MESH_EID_EXT_SUPP_RATES                 50u
#define MESH_EID_MMIE                           76u
#define MESH_EID_MESH_CONFIG                    113u
#define MESH_EID_MESH_ID                        114u
#define MESH_EID_MPM                            117u
#define MESH_EID_RANN                           126u
#define MESH_EID_PREQ                           130u
#define MESH_EID_PREP                           131u
#define MESH_EID_PERR                           132u
#define MESH_EID_AMPE                           139u
#define MESH_EID_MIC                            140u
#define MESH_EID_RSNX                           244u
#define MESH_EID_EXTENSION                      255u

/* Element ID Extensions (EID 255) */
#define MESH_EID_EXT_PASSWORD_ID                33u
#define MESH_EID_EXT_REJECTED_GROUPS            92u
#define MESH_EID_EXT_ANTI_CLOGGING_TOKEN        93u
#define MESH_EID_EXT_AKM_SUITE_SELECTOR         114u

/* RSN Cipher / AKM / KDE Suite Selectors (big-endian 4-byte wire format) */
#define MESH_SUITE_OUI_0                        0x00u
#define MESH_SUITE_OUI_1                        0x0Fu
#define MESH_SUITE_OUI_2                        0xACu

#define MESH_CIPHER_CCMP_128                    0x000FAC04u
#define MESH_CIPHER_BIP_CMAC_128                0x000FAC06u
#define MESH_AKM_SAE                            0x000FAC08u
#define MESH_KDE_IGTK                           0x000FAC09u

/* RSN Capabilities */
#define MESH_RSN_CAP_MFPR                       0x0040u
#define MESH_RSN_CAP_MFPC                       0x0080u

/* Mesh Configuration IE constants */
#define MESH_CFG_PATH_SEL_HWMP                  1u
#define MESH_CFG_METRIC_AIRTIME                 1u
#define MESH_CFG_CONGESTION_NONE                0u
#define MESH_CFG_SYNC_NEIGHBOR_OFFSET           1u
#define MESH_CFG_AUTH_NONE                      0u
#define MESH_CFG_AUTH_SAE                       1u

#define MESH_CFG_CAP_ACCEPT_PEERINGS            0x01u
#define MESH_CFG_CAP_FORWARDING                 0x08u

/* MPM Protocol IDs */
#define MESH_MPM_PROTO_MPM                      0x0000u
#define MESH_MPM_PROTO_AMPE                     0x0001u

/* HWMP IE Flags */
#define MESH_PREQ_FLAG_GATE                     0x01u
#define MESH_PREQ_FLAG_ADDR_MODE                0x02u
#define MESH_PREQ_FLAG_PROACTIVE_PREP           0x04u
#define MESH_PREQ_FLAG_AE                       0x40u

#define MESH_PREQ_TARGET_FLAG_TO                0x01u
#define MESH_PREQ_TARGET_FLAG_USN               0x04u

#define MESH_PREP_FLAG_AE                       0x40u
#define MESH_PERR_FLAG_AE                       0x40u

/* Mesh Control Flags */
#define MESH_CTRL_AE_MASK                       0x03u
#define MESH_CTRL_AE_NONE                       0u
#define MESH_CTRL_AE_1ADDR                      1u
#define MESH_CTRL_AE_2ADDR                      2u

/* LLC/SNAP EtherTypes */
#define MESH_ETHERTYPE_IPV4                     0x0800u
#define MESH_ETHERTYPE_ARP                      0x0806u
#define MESH_ETHERTYPE_IPV6                     0x86DDu

/* SAE Group 19 (NIST P-256) */
#define MESH_SAE_GROUP_P256                     19u

/* --------------------------------------------------------------------------
 * Bounds-Checked Buffer Reader / Writer
 * -------------------------------------------------------------------------- */

typedef struct {
    uint8_t *data;
    const uint8_t *cdata;
    size_t cap;
    size_t len;
    size_t pos;
    bool err;
} mesh_buf_t;

void mesh_buf_init_read(mesh_buf_t *b, const void *data, size_t len);
void mesh_buf_init_write(mesh_buf_t *b, void *data, size_t cap);

size_t mesh_buf_remaining(const mesh_buf_t *b);
const uint8_t *mesh_buf_read_ptr(const mesh_buf_t *b);
uint8_t *mesh_buf_write_ptr(const mesh_buf_t *b);

bool mesh_buf_read_u8(mesh_buf_t *b, uint8_t *out);
bool mesh_buf_read_le16(mesh_buf_t *b, uint16_t *out);
bool mesh_buf_read_le32(mesh_buf_t *b, uint32_t *out);
bool mesh_buf_read_le64(mesh_buf_t *b, uint64_t *out);
bool mesh_buf_read_be16(mesh_buf_t *b, uint16_t *out);
bool mesh_buf_read_be32(mesh_buf_t *b, uint32_t *out);
bool mesh_buf_read_bytes(mesh_buf_t *b, void *out, size_t n);
bool mesh_buf_skip(mesh_buf_t *b, size_t n);

bool mesh_buf_write_u8(mesh_buf_t *b, uint8_t val);
bool mesh_buf_write_le16(mesh_buf_t *b, uint16_t val);
bool mesh_buf_write_le32(mesh_buf_t *b, uint32_t val);
bool mesh_buf_write_le64(mesh_buf_t *b, uint64_t val);
bool mesh_buf_write_be16(mesh_buf_t *b, uint16_t val);
bool mesh_buf_write_be32(mesh_buf_t *b, uint32_t val);
bool mesh_buf_write_bytes(mesh_buf_t *b, const void *data, size_t n);
bool mesh_buf_write_zeros(mesh_buf_t *b, size_t n);

/* --------------------------------------------------------------------------
 * IEEE 802.11 MAC Header
 * -------------------------------------------------------------------------- */

typedef struct {
    uint16_t frame_control;
    uint8_t type;
    uint8_t subtype;
    bool to_ds;
    bool from_ds;
    bool more_frag;
    bool retry;
    bool pwr_mgmt;
    bool more_data;
    bool protected_frame;
    bool order;
    uint16_t duration;
    uint8_t addr1[MESH_MAC_ADDR_LEN];
    uint8_t addr2[MESH_MAC_ADDR_LEN];
    uint8_t addr3[MESH_MAC_ADDR_LEN];
    uint16_t seq_ctrl;
    uint16_t seq_num;
    uint8_t frag_num;
    bool has_addr4;
    uint8_t addr4[MESH_MAC_ADDR_LEN];
    bool has_qos;
    uint16_t qos_ctrl;
} mesh_mac_hdr_t;

uint16_t mesh_fc_make(uint8_t type, uint8_t subtype, uint16_t flags);
uint16_t mesh_seq_ctrl_make(uint16_t seq_num, uint8_t frag_num);

bool mesh_frame_parse_hdr(const uint8_t *frame, size_t len,
                          mesh_mac_hdr_t *hdr, size_t *hdr_len);
bool mesh_frame_write_hdr(mesh_buf_t *b, const mesh_mac_hdr_t *hdr);

/* --------------------------------------------------------------------------
 * IE Iterator & Structured IE Types
 * -------------------------------------------------------------------------- */

typedef struct {
    const uint8_t *base;
    const uint8_t *ptr;
    size_t remaining;
    bool err;
} mesh_ie_iter_t;

typedef struct {
    uint8_t id;
    uint8_t len;
    const uint8_t *val;
    size_t frame_offset; /* Byte offset of IE header from start of slice passed to iter_init */
} mesh_ie_t;

void mesh_ie_iter_init(mesh_ie_iter_t *it, const uint8_t *ies, size_t len);
bool mesh_ie_iter_next(mesh_ie_iter_t *it, mesh_ie_t *ie);

typedef struct {
    uint16_t version;
    uint32_t group_cipher;
    uint16_t pairwise_count;
    uint32_t pairwise_ciphers[MESH_RSN_MAX_CIPHERS];
    uint16_t akm_count;
    uint32_t akm_suites[MESH_RSN_MAX_AKMS];
    bool has_caps;
    uint16_t rsn_caps;
    uint16_t pmkid_count;
    uint8_t pmkids[MESH_RSN_MAX_PMKIDS][16];
    bool has_group_mgmt;
    uint32_t group_mgmt_cipher;
} mesh_rsn_ie_t;

typedef struct {
    uint8_t path_sel_proto;
    uint8_t path_sel_metric;
    uint8_t congestion_ctrl;
    uint8_t sync_method;
    uint8_t auth_proto;
    uint8_t formation_info;
    uint8_t capability;
} mesh_config_ie_t;

typedef struct {
    uint8_t len;
    uint8_t mesh_id[MESH_ID_MAX_LEN];
} mesh_id_ie_t;

typedef struct {
    uint16_t protocol_id;
    uint16_t local_link_id;
    bool has_peer_link_id;
    uint16_t peer_link_id;
    bool has_reason_code;
    uint16_t reason_code;
    bool has_chosen_pmk;
    uint8_t chosen_pmk[16];
} mesh_mpm_ie_t;

typedef struct {
    uint8_t flags;
    uint8_t hop_count;
    uint8_t ttl;
    uint8_t root_addr[MESH_MAC_ADDR_LEN];
    uint32_t hwmp_seqno;
    uint32_t interval;
    uint32_t metric;
} mesh_rann_ie_t;

typedef struct {
    uint8_t flags;
    uint8_t target_addr[MESH_MAC_ADDR_LEN];
    uint32_t target_hwmp_seqno;
} mesh_preq_target_t;

typedef struct {
    uint8_t flags;
    uint8_t hop_count;
    uint8_t ttl;
    uint32_t preq_id;
    uint8_t orig_addr[MESH_MAC_ADDR_LEN];
    uint32_t orig_hwmp_seqno;
    bool has_orig_ext_addr;
    uint8_t orig_ext_addr[MESH_MAC_ADDR_LEN];
    uint32_t lifetime;
    uint32_t metric;
    uint8_t target_count;
    mesh_preq_target_t targets[MESH_PREQ_MAX_TARGETS];
} mesh_preq_ie_t;

typedef struct {
    uint8_t flags;
    uint8_t hop_count;
    uint8_t ttl;
    uint8_t target_addr[MESH_MAC_ADDR_LEN];
    uint32_t target_hwmp_seqno;
    bool has_target_ext_addr;
    uint8_t target_ext_addr[MESH_MAC_ADDR_LEN];
    uint32_t lifetime;
    uint32_t metric;
    uint8_t orig_addr[MESH_MAC_ADDR_LEN];
    uint32_t orig_hwmp_seqno;
} mesh_prep_ie_t;

typedef struct {
    uint8_t flags;
    uint8_t dest_addr[MESH_MAC_ADDR_LEN];
    uint32_t dest_hwmp_seqno;
    bool has_dest_ext_addr;
    uint8_t dest_ext_addr[MESH_MAC_ADDR_LEN];
    uint16_t reason_code;
} mesh_perr_dest_t;

typedef struct {
    uint8_t ttl;
    uint8_t num_dests;
    mesh_perr_dest_t dests[MESH_PERR_MAX_DESTS];
} mesh_perr_ie_t;

typedef struct {
    uint32_t selected_pairwise_cipher;
    uint8_t local_nonce[MESH_NONCE_LEN];
    uint8_t peer_nonce[MESH_NONCE_LEN];
    bool has_mgtk;
    uint8_t mgtk[MESH_KEY_128_LEN];
    uint8_t key_rsc[MESH_KEY_RSC_LEN];
    uint32_t key_expiration;
    bool has_igtk;
    uint16_t igtk_key_id;
    uint8_t igtk_ipn[6];
    uint8_t igtk[MESH_KEY_128_LEN];
} mesh_ampe_ie_t;

typedef struct {
    uint16_t key_id;
    uint8_t ipn[6];
    uint8_t mic[MESH_MMIE_MIC_LEN];
} mesh_mmie_ie_t;

/* Raw & Individual IE Parse/Write Helpers */
bool mesh_write_ie_raw(mesh_buf_t *b, uint8_t id, const void *val, uint8_t len);

bool mesh_parse_ssid_ie(const uint8_t *val, size_t len, uint8_t *ssid_out, uint8_t *ssid_len_out);
bool mesh_write_ssid_ie(mesh_buf_t *b, const uint8_t *ssid, uint8_t ssid_len);

bool mesh_parse_rates_ie(const uint8_t *val, size_t len, uint8_t *rates_out, size_t max_len, uint8_t *len_out);
bool mesh_write_supp_rates_ie(mesh_buf_t *b, const uint8_t *rates, uint8_t len);
bool mesh_write_ext_rates_ie(mesh_buf_t *b, const uint8_t *rates, uint8_t len);

bool mesh_parse_ds_params_ie(const uint8_t *val, size_t len, uint8_t *channel_out);
bool mesh_write_ds_params_ie(mesh_buf_t *b, uint8_t channel);

bool mesh_parse_rsn_ie(const uint8_t *val, size_t len, mesh_rsn_ie_t *out);
bool mesh_write_rsn_ie(mesh_buf_t *b, const mesh_rsn_ie_t *rsn);

bool mesh_parse_mmie_ie(const uint8_t *val, size_t len, mesh_mmie_ie_t *out);
bool mesh_write_mmie_ie(mesh_buf_t *b, const mesh_mmie_ie_t *mmie);

bool mesh_parse_mesh_config_ie(const uint8_t *val, size_t len, mesh_config_ie_t *out);
bool mesh_write_mesh_config_ie(mesh_buf_t *b, const mesh_config_ie_t *cfg);

bool mesh_parse_mesh_id_ie(const uint8_t *val, size_t len, mesh_id_ie_t *out);
bool mesh_write_mesh_id_ie(mesh_buf_t *b, const mesh_id_ie_t *id);

bool mesh_parse_mpm_ie(const uint8_t *val, size_t len, uint8_t action_code, mesh_mpm_ie_t *out);
bool mesh_write_mpm_ie(mesh_buf_t *b, const mesh_mpm_ie_t *mpm);

bool mesh_parse_rann_ie(const uint8_t *val, size_t len, mesh_rann_ie_t *out);
bool mesh_write_rann_ie(mesh_buf_t *b, const mesh_rann_ie_t *rann);

bool mesh_parse_preq_ie(const uint8_t *val, size_t len, mesh_preq_ie_t *out);
bool mesh_write_preq_ie(mesh_buf_t *b, const mesh_preq_ie_t *preq);

bool mesh_parse_prep_ie(const uint8_t *val, size_t len, mesh_prep_ie_t *out);
bool mesh_write_prep_ie(mesh_buf_t *b, const mesh_prep_ie_t *prep);

bool mesh_parse_perr_ie(const uint8_t *val, size_t len, mesh_perr_ie_t *out);
bool mesh_write_perr_ie(mesh_buf_t *b, const mesh_perr_ie_t *perr);

bool mesh_parse_ampe_body(const uint8_t *plain, size_t len, mesh_ampe_ie_t *out);
bool mesh_write_ampe_body(mesh_buf_t *b, const mesh_ampe_ie_t *ampe);

bool mesh_parse_mic_ie(const uint8_t *val, size_t len, uint8_t mic_out[MESH_MIC_LEN]);
bool mesh_write_mic_ie(mesh_buf_t *b, const uint8_t mic[MESH_MIC_LEN]);

/* --------------------------------------------------------------------------
 * Management / Action Frame Codecs
 * -------------------------------------------------------------------------- */

typedef struct {
    uint64_t timestamp;
    uint16_t beacon_interval;
    uint16_t capability;
    bool has_ssid;
    uint8_t ssid[MESH_SSID_MAX_LEN];
    uint8_t ssid_len;
    bool has_supp_rates;
    uint8_t supp_rates[MESH_RATES_MAX_LEN];
    uint8_t supp_rates_len;
    bool has_ext_rates;
    uint8_t ext_rates[MESH_EXT_RATES_MAX_LEN];
    uint8_t ext_rates_len;
    bool has_ds_params;
    uint8_t channel;
    bool has_rsn;
    mesh_rsn_ie_t rsn;
    bool has_mesh_id;
    mesh_id_ie_t mesh_id;
    bool has_mesh_config;
    mesh_config_ie_t mesh_config;
    bool has_rsnx;
    uint8_t rsnx_caps[8];
    uint8_t rsnx_len;
} mesh_beacon_t;

typedef struct {
    bool has_ssid;
    uint8_t ssid[MESH_SSID_MAX_LEN];
    uint8_t ssid_len;
    bool has_supp_rates;
    uint8_t supp_rates[MESH_RATES_MAX_LEN];
    uint8_t supp_rates_len;
    bool has_ext_rates;
    uint8_t ext_rates[MESH_EXT_RATES_MAX_LEN];
    uint8_t ext_rates_len;
    bool has_mesh_id;
    mesh_id_ie_t mesh_id;
} mesh_probe_req_t;

typedef struct {
    uint16_t status_code;
    uint16_t group;
    bool is_h2e;
    bool has_token;
    uint8_t token[MESH_SAE_MAX_TOKEN_LEN];
    uint8_t token_len;
    bool has_scalar_elem;
    uint8_t scalar[MESH_SAE_P256_SCALAR_LEN];
    uint8_t element[MESH_SAE_P256_ELEMENT_LEN];
    bool has_rejected_groups;
    uint16_t rejected_groups[8];
    uint8_t rejected_groups_count;
} mesh_sae_commit_t;

typedef struct {
    uint16_t status_code;
    uint16_t send_confirm;
    uint8_t confirm[MESH_SAE_CONFIRM_LEN];
} mesh_sae_confirm_t;

typedef struct {
    uint8_t action_code; /* MESH_ACTION_PEERING_OPEN/CONFIRM/CLOSE */
    uint16_t capability; /* Present for Open & Confirm */
    uint16_t aid;        /* Present for Confirm */
    bool has_supp_rates;
    uint8_t supp_rates[MESH_RATES_MAX_LEN];
    uint8_t supp_rates_len;
    bool has_ext_rates;
    uint8_t ext_rates[MESH_EXT_RATES_MAX_LEN];
    uint8_t ext_rates_len;
    bool has_rsn;
    mesh_rsn_ie_t rsn;
    bool has_mesh_id;
    mesh_id_ie_t mesh_id;
    bool has_mesh_config;
    mesh_config_ie_t mesh_config;
    bool has_mpm;
    mesh_mpm_ie_t mpm;
    bool has_mic;
    uint8_t mic[MESH_MIC_LEN];
    bool has_ampe;
    const uint8_t *ampe_cipher_ptr; /* Points into parsed frame buffer */
    size_t ampe_cipher_len;
    size_t action_body_before_mic_len; /* Length from Category byte up to MIC IE */
} mesh_self_prot_frame_t;

typedef struct {
    uint8_t action_code; /* MESH_ACTION_HWMP_* */
    bool has_preq;
    mesh_preq_ie_t preq;
    bool has_prep;
    mesh_prep_ie_t prep;
    bool has_perr;
    mesh_perr_ie_t perr;
    bool has_rann;
    mesh_rann_ie_t rann;
    bool has_mmie;
    mesh_mmie_ie_t mmie;
    size_t mmie_offset; /* Byte offset of MMIE IE within frame body */
} mesh_action_frame_t;

bool mesh_frame_parse_beacon(const uint8_t *body, size_t body_len, mesh_beacon_t *out);
bool mesh_frame_build_beacon(mesh_buf_t *b, bool is_probe_resp,
                             const uint8_t ra[MESH_MAC_ADDR_LEN],
                             const uint8_t ta[MESH_MAC_ADDR_LEN],
                             uint16_t seq_num,
                             const mesh_beacon_t *beacon);

bool mesh_frame_parse_probe_req(const uint8_t *body, size_t body_len, mesh_probe_req_t *out);
bool mesh_frame_build_probe_req(mesh_buf_t *b,
                                const uint8_t ra[MESH_MAC_ADDR_LEN],
                                const uint8_t ta[MESH_MAC_ADDR_LEN],
                                const uint8_t bssid[MESH_MAC_ADDR_LEN],
                                uint16_t seq_num,
                                const mesh_probe_req_t *req);

bool mesh_frame_parse_sae_auth(const uint8_t *body, size_t body_len,
                               uint16_t *auth_seq_out,
                               mesh_sae_commit_t *commit_out,
                               mesh_sae_confirm_t *confirm_out);
bool mesh_frame_build_sae_commit(mesh_buf_t *b,
                                 const uint8_t ra[MESH_MAC_ADDR_LEN],
                                 const uint8_t ta[MESH_MAC_ADDR_LEN],
                                 uint16_t seq_num,
                                 const mesh_sae_commit_t *commit);
bool mesh_frame_build_sae_confirm(mesh_buf_t *b,
                                  const uint8_t ra[MESH_MAC_ADDR_LEN],
                                  const uint8_t ta[MESH_MAC_ADDR_LEN],
                                  uint16_t seq_num,
                                  const mesh_sae_confirm_t *confirm);

bool mesh_frame_parse_deauth(const uint8_t *body, size_t body_len,
                             uint16_t *reason_code_out,
                             bool *has_mmie_out, mesh_mmie_ie_t *mmie_out,
                             size_t *mmie_offset_out);
bool mesh_frame_build_deauth(mesh_buf_t *b,
                             const uint8_t ra[MESH_MAC_ADDR_LEN],
                             const uint8_t ta[MESH_MAC_ADDR_LEN],
                             uint16_t seq_num, uint16_t reason_code);

bool mesh_frame_parse_self_prot(const uint8_t *body, size_t body_len,
                                mesh_self_prot_frame_t *out);
bool mesh_frame_write_self_prot_prefix(mesh_buf_t *b, const mesh_self_prot_frame_t *sp);
bool mesh_frame_find_mic_offset(const uint8_t *action_body, size_t action_body_len,
                                size_t *body_before_mic_len,
                                const uint8_t **mic_val, size_t *mic_len,
                                const uint8_t **ampe_val, size_t *ampe_len);

bool mesh_frame_parse_mesh_action(const uint8_t *body, size_t body_len,
                                  mesh_action_frame_t *out);
bool mesh_frame_build_preq(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_preq_ie_t *preq);
bool mesh_frame_build_prep(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_prep_ie_t *prep);
bool mesh_frame_build_perr(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_perr_ie_t *perr);
bool mesh_frame_find_mmie_offset(const uint8_t *body, size_t body_len,
                                 size_t fixed_len,
                                 size_t *mmie_offset_out,
                                 mesh_mmie_ie_t *mmie_out);

/* --------------------------------------------------------------------------
 * Mesh Control, LLC/SNAP, and CCMP-128 Header Helpers
 * -------------------------------------------------------------------------- */

typedef struct {
    uint8_t flags;
    uint8_t ae_mode;
    uint8_t ttl;
    uint32_t seqno;
    uint8_t addr5[MESH_MAC_ADDR_LEN];
    uint8_t addr6[MESH_MAC_ADDR_LEN];
} mesh_ctrl_t;

typedef struct {
    uint16_t ethertype;
} mesh_llc_snap_t;

bool mesh_parse_mesh_ctrl(mesh_buf_t *b, mesh_ctrl_t *out);
bool mesh_write_mesh_ctrl(mesh_buf_t *b, const mesh_ctrl_t *ctrl);

bool mesh_parse_llc_snap(mesh_buf_t *b, mesh_llc_snap_t *out);
bool mesh_write_llc_snap(mesh_buf_t *b, uint16_t ethertype);

bool mesh_ccmp_write_hdr(uint8_t out[MESH_CCMP_HDR_LEN], uint64_t pn, uint8_t key_id);
bool mesh_ccmp_parse_hdr(const uint8_t hdr[MESH_CCMP_HDR_LEN], uint64_t *pn_out, uint8_t *key_id_out);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_FRAME_H */
