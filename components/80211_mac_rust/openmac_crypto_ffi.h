#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Pure-C MbedTLS cryptographic FFI surface shared between ESP32/ESP32-S3 and Linux host tests. */

int32_t rs_crypto_fill_random(uint8_t* out, size_t len);

int32_t rs_crypto_sha256_vec(size_t num_elem,
                             const uint8_t* const* addr,
                             const size_t* len,
                             uint8_t out[32]);

int32_t rs_crypto_hmac_sha256_vec(const uint8_t* key,
                                  size_t key_len,
                                  size_t num_elem,
                                  const uint8_t* const* addr,
                                  const size_t* len,
                                  uint8_t out[32]);

int32_t rs_crypto_hmac_sha1_vec(const uint8_t* key,
                                size_t key_len,
                                size_t num_elem,
                                const uint8_t* const* addr,
                                const size_t* len,
                                uint8_t out[20]);

int32_t rs_crypto_pbkdf2_hmac_sha1(const uint8_t* password,
                                   size_t password_len,
                                   const uint8_t* salt,
                                   size_t salt_len,
                                   uint32_t iterations,
                                   uint8_t* out,
                                   size_t out_len);

int32_t rs_crypto_aes_cmac_128_vec(const uint8_t key[16],
                                   size_t num_elem,
                                   const uint8_t* const* addr,
                                   const size_t* len,
                                   uint8_t mac[16]);

int32_t rs_crypto_aes_ccm_encrypt(const uint8_t key[16],
                                  const uint8_t* nonce,
                                  size_t nonce_len,
                                  const uint8_t* aad,
                                  size_t aad_len,
                                  const uint8_t* plain,
                                  size_t plain_len,
                                  uint8_t* cipher_out,
                                  uint8_t* tag_out,
                                  size_t tag_len);

int32_t rs_crypto_aes_ccm_decrypt(const uint8_t key[16],
                                  const uint8_t* nonce,
                                  size_t nonce_len,
                                  const uint8_t* aad,
                                  size_t aad_len,
                                  const uint8_t* cipher,
                                  size_t cipher_len,
                                  const uint8_t* tag,
                                  size_t tag_len,
                                  uint8_t* plain_out);

/* NIST P-256 (Group 19) big-endian 32-byte coordinate primitives.
 * If point_xy is NULL in scalar_mul, the curve generator G is multiplied. */
int32_t rs_crypto_p256_scalar_mul(const uint8_t scalar[32],
                                  const uint8_t point_xy[64],
                                  uint8_t out_xy[64]);

int32_t rs_crypto_p256_point_add(const uint8_t p_xy[64],
                                 const uint8_t q_xy[64],
                                 uint8_t out_xy[64]);

bool rs_crypto_p256_point_is_on_curve(const uint8_t point_xy[64]);

int32_t rs_crypto_p256_solve_y_sq(const uint8_t x[32],
                                  uint8_t y_sq_out[32],
                                  bool* is_qr_out,
                                  uint8_t y_sqrt_out[32]);

int32_t rs_crypto_mod_add(const uint8_t a[32],
                          const uint8_t b[32],
                          const uint8_t modulus[32],
                          uint8_t out[32]);

int32_t rs_crypto_mod_mul(const uint8_t a[32],
                          const uint8_t b[32],
                          const uint8_t modulus[32],
                          uint8_t out[32]);

void rs_crypto_zeroize(void* buf, size_t len);

#ifdef __cplusplus
}
#endif
