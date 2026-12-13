#ifndef OPENMAC_MESH_CRYPTO_H
#define OPENMAC_MESH_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "mesh_frame.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * Return / Error Codes
 * -------------------------------------------------------------------------- */

#define MESH_CRYPTO_OK                  0
#define MESH_CRYPTO_ERR_INVALID_ARG    -1
#define MESH_CRYPTO_ERR_BUFFER_SMALL   -2
#define MESH_CRYPTO_ERR_AUTH_FAILED    -3
#define MESH_CRYPTO_ERR_REPLAY         -4
#define MESH_CRYPTO_ERR_UNSUPPORTED    -5
#define MESH_CRYPTO_ERR_SILENT_DISCARD -6
#define MESH_CRYPTO_ERR_CRYPTO         -7

#define MESH_SHA256_LEN                 32u
#define MESH_SAE_KEY_LEN                32u
#define MESH_SAE_PMKID_LEN              16u
#define MESH_AMPE_AEK_LEN               32u
#define MESH_AMPE_MTK_LEN               16u
#define MESH_AES_SIV_IV_LEN             16u
#define MESH_AES_128_KEY_LEN            16u
#define MESH_CCMP_AAD_MAX_LEN           30u
#define MESH_CCMP_NONCE_LEN             13u

typedef int (*mesh_rng_fn_t)(void *ctx, uint8_t *buf, size_t len);

/* --------------------------------------------------------------------------
 * Constant-Time Helpers
 * -------------------------------------------------------------------------- */

int mesh_ct_memcmp(const void *a, const void *b, size_t len);
void mesh_ct_zeroize(void *buf, size_t len);

/* --------------------------------------------------------------------------
 * Hash / HMAC / IEEE 802.11 KDF / RFC 5869 HKDF
 * -------------------------------------------------------------------------- */

int mesh_hmac_sha256_vec(const uint8_t *key, size_t key_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t out[MESH_SHA256_LEN]);

int mesh_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[MESH_SHA256_LEN]);

/* IEEE 802.11-2020 §12.7.1.7.2 KDF (sha256_prf_bits) */
int mesh_sha256_prf_bits(const uint8_t *key, size_t key_len,
                         const char *label,
                         const uint8_t *context, size_t context_len,
                         uint8_t *out, size_t out_bits);

int mesh_sha256_prf(const uint8_t *key, size_t key_len,
                    const char *label,
                    const uint8_t *context, size_t context_len,
                    uint8_t *out, size_t out_len);

/* RFC 5869 HKDF (SHA-256) */
int mesh_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      size_t num_elem, const uint8_t *const addr[],
                      const size_t *len, uint8_t prk[MESH_SHA256_LEN]);

int mesh_hkdf_expand(const uint8_t *prk, size_t prk_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len);

/* --------------------------------------------------------------------------
 * AES-CMAC-128 & RFC 5297 AES-SIV-CMAC-256
 * -------------------------------------------------------------------------- */

int mesh_aes_cmac_128_vec(const uint8_t key[MESH_AES_128_KEY_LEN],
                          size_t num_elem, const uint8_t *const addr[],
                          const size_t *len, uint8_t mac[16]);

int mesh_aes_cmac_128(const uint8_t key[MESH_AES_128_KEY_LEN],
                      const uint8_t *data, size_t data_len,
                      uint8_t mac[16]);

/* RFC 5297 AES-SIV (key_len = 32 for AES-SIV-CMAC-256, 48, or 64)
 * out must have size >= MESH_AES_SIV_IV_LEN + pw_len (V || C). */
int mesh_aes_siv_encrypt(const uint8_t *key, size_t key_len,
                         const uint8_t *pw, size_t pw_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t *out);

/* iv_crypt has size MESH_AES_SIV_IV_LEN + plain_len; out has size iv_crypt_len - 16 */
int mesh_aes_siv_decrypt(const uint8_t *key, size_t key_len,
                         const uint8_t *iv_crypt, size_t iv_crypt_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t *out);

/* --------------------------------------------------------------------------
 * SAE Dragonfly (Group 19 / NIST P-256)
 * -------------------------------------------------------------------------- */

typedef enum {
    MESH_SAE_NOTHING = 0,
    MESH_SAE_COMMITTED = 1,
    MESH_SAE_CONFIRMED = 2,
    MESH_SAE_ACCEPTED = 3,
} mesh_sae_state_t;

typedef struct {
    mesh_sae_state_t state;
    uint16_t group;
    bool h2e;
    uint16_t send_confirm;
    uint16_t peer_rc;
    uint8_t sync;
    bool has_pwe;
    uint8_t pwe[64];
    bool has_commit;
    uint8_t sae_rand[32];
    uint8_t own_scalar[32];
    uint8_t own_element[64];
    bool has_peer_commit;
    uint8_t peer_scalar[32];
    uint8_t peer_element[64];
    bool has_peer_scalar_accepted;
    uint8_t peer_scalar_accepted[32];
    bool has_keys;
    uint8_t kck[MESH_SAE_KEY_LEN];
    uint8_t pmk[MESH_SAE_KEY_LEN];
    uint8_t pmkid[MESH_SAE_PMKID_LEN];
} mesh_sae_ctx_t;

void mesh_sae_init(mesh_sae_ctx_t *ctx);
void mesh_sae_clear(mesh_sae_ctx_t *ctx);

/* Derives PWE (H&P or H2E) + generates own_scalar / own_element. */
int mesh_sae_prepare_commit(mesh_sae_ctx_t *ctx,
                            const uint8_t own_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t *passphrase, size_t passphrase_len,
                            const uint8_t *mesh_id, size_t mesh_id_len,
                            bool use_h2e,
                            mesh_rng_fn_t rng, void *rng_ctx,
                            mesh_sae_commit_t *commit_out);

/* Re-exports existing own commit (e.g., for anti-clogging token retry). */
int mesh_sae_export_commit(const mesh_sae_ctx_t *ctx,
                           const uint8_t *token, size_t token_len,
                           mesh_sae_commit_t *commit_out);

/* Validates peer Commit (returns IEEE 802.11 status code: 0, 1, 77) and
 * computes shared secret K, keyseed, KCK, PMK, PMKID if own commit exists.
 * Sets *err_code_out to MESH_CRYPTO_OK or MESH_CRYPTO_ERR_SILENT_DISCARD / error. */
uint16_t mesh_sae_process_commit(mesh_sae_ctx_t *ctx,
                                 const mesh_sae_commit_t *peer_commit,
                                 mesh_rng_fn_t rng, void *rng_ctx,
                                 int *err_code_out);

/* Builds SAE Confirm (increments send_confirm, or sets 0xFFFF on reconfirm). */
int mesh_sae_build_confirm(mesh_sae_ctx_t *ctx, bool is_reconfirm,
                           mesh_sae_confirm_t *confirm_out);

/* Constant-time verifies peer SAE Confirm and checks send_confirm replay. */
int mesh_sae_verify_confirm(mesh_sae_ctx_t *ctx,
                            const mesh_sae_confirm_t *peer_confirm);

/* --------------------------------------------------------------------------
 * AMPE Key Derivation (IEEE 802.11-2020 §12.11.4)
 * -------------------------------------------------------------------------- */

int mesh_ampe_derive_aek(const uint8_t pmk[MESH_SAE_KEY_LEN],
                         const uint8_t local_mac[MESH_MAC_ADDR_LEN],
                         const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                         uint8_t aek_out[MESH_AMPE_AEK_LEN]);

int mesh_ampe_derive_mtk(const uint8_t pmk[MESH_SAE_KEY_LEN],
                         const uint8_t local_nonce[MESH_NONCE_LEN],
                         const uint8_t peer_nonce[MESH_NONCE_LEN],
                         uint16_t local_link_id,
                         uint16_t peer_link_id,
                         const uint8_t local_mac[MESH_MAC_ADDR_LEN],
                         const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                         uint8_t mtk_out[MESH_AMPE_MTK_LEN]);

/* --------------------------------------------------------------------------
 * CCMP-128 (AES-CCM) & BIP-CMAC-128 (AES-CMAC-128)
 * -------------------------------------------------------------------------- */

int mesh_ccmp_build_aad(const uint8_t *hdr, size_t hdr_len,
                        uint8_t aad_out[MESH_CCMP_AAD_MAX_LEN],
                        size_t *aad_len_out);

int mesh_ccmp_build_nonce(uint8_t priority, bool is_mgmt,
                          const uint8_t a2[MESH_MAC_ADDR_LEN],
                          uint64_t pn,
                          uint8_t nonce_out[MESH_CCMP_NONCE_LEN]);

/* Raw CCMP-128 encrypt/decrypt primitives */
int mesh_ccmp_encrypt_raw(const uint8_t key[MESH_AES_128_KEY_LEN],
                          const uint8_t nonce[MESH_CCMP_NONCE_LEN],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *plain, size_t plain_len,
                          uint8_t *cipher_out, uint8_t mic_out[MESH_CCMP_MIC_LEN]);

int mesh_ccmp_decrypt_raw(const uint8_t key[MESH_AES_128_KEY_LEN],
                          const uint8_t nonce[MESH_CCMP_NONCE_LEN],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *cipher, size_t cipher_len,
                          const uint8_t mic[MESH_CCMP_MIC_LEN],
                          uint8_t *plain_out);

/* Full 802.11 frame CCMP-128 encrypt/decrypt with 48-bit PN replay protection.
 * Note: hdr must be a complete unencrypted MAC header (24/26/30/32 bytes).
 * On encrypt, Protected bit is forced to 1 in the output MAC header.
 * On decrypt, last_rx_pn is updated ONLY after authentication succeeds. */
int mesh_ccmp_encrypt_frame(const uint8_t key[MESH_AES_128_KEY_LEN],
                            uint64_t pn, uint8_t key_id,
                            const uint8_t *hdr, size_t hdr_len,
                            const uint8_t *plain, size_t plain_len,
                            uint8_t *out_frame, size_t out_cap,
                            size_t *out_len);

int mesh_ccmp_decrypt_frame(const uint8_t key[MESH_AES_128_KEY_LEN],
                            uint64_t *last_rx_pn, bool check_replay,
                            const uint8_t *frame, size_t frame_len,
                            uint8_t *plain_out, size_t plain_cap,
                            size_t *plain_len_out,
                            uint64_t *rx_pn_out, uint8_t *key_id_out);

/* BIP-CMAC-128 for broadcast Management frames containing MMIE (IE 76) */
int mesh_bip_cmac_128_sign(const uint8_t igtk[MESH_AES_128_KEY_LEN],
                           uint16_t key_id, uint64_t ipn,
                           uint8_t *mgmt_frame, size_t frame_len,
                           size_t mmie_frame_offset);

int mesh_bip_cmac_128_verify(const uint8_t igtk[MESH_AES_128_KEY_LEN],
                             uint16_t expected_key_id,
                             uint64_t *last_rx_ipn, bool check_replay,
                             const uint8_t *mgmt_frame, size_t frame_len,
                             size_t mmie_frame_offset);

#ifdef __cplusplus
}
#endif

#endif /* OPENMAC_MESH_CRYPTO_H */
