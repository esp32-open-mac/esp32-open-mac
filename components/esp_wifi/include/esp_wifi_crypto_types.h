/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef __ESP_WIFI_CRYPTO_TYPES_H__
#define __ESP_WIFI_CRYPTO_TYPES_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ESP_WIFI_CRYPTO_VERSION 0x00000001

typedef int (*esp_aes_128_encrypt_t)(const unsigned char *key, const unsigned char *iv, unsigned char *data, int data_len);
typedef int (*esp_aes_128_decrypt_t)(const unsigned char *key, const unsigned char *iv, unsigned char *data, int data_len);
typedef int (*esp_hmac_sha256_vector_t)(const unsigned char *key, int key_len, int num_elem,
                                        const unsigned char *addr[], const int *len, unsigned char *mac);
typedef int (*esp_pbkdf2_sha1_t)(const char *passphrase, const char *ssid, unsigned int ssid_len,
                                 int iterations, unsigned char *buf, unsigned int buflen);
typedef int (*esp_omac1_aes_128_t)(const uint8_t *key, const uint8_t *data, size_t data_len, uint8_t *mic);
typedef uint8_t *(*esp_ccmp_decrypt_t)(const uint8_t *tk, const uint8_t *ieee80211_hdr,
                                       const uint8_t *data, size_t data_len,
                                       size_t *decrypted_len, bool espnow_pkt);
typedef uint8_t *(*esp_ccmp_encrypt_t)(const uint8_t *tk, uint8_t *frame, size_t len, size_t hdrlen,
                                       uint8_t *pn, int keyid, size_t *encrypted_len);
typedef int (*esp_aes_gmac_t)(const uint8_t *key, size_t keylen, const uint8_t *iv, size_t iv_len,
                              const uint8_t *aad, size_t aad_len, uint8_t *mic);
typedef int (*esp_sha256_vector_t)(size_t num_elem, const uint8_t *addr[], const size_t *len, uint8_t *buf);

typedef struct wpa_crypto_funcs_t {
    uint32_t                 size;
    uint32_t                 version;
    esp_hmac_sha256_vector_t hmac_sha256_vector;
    esp_pbkdf2_sha1_t        pbkdf2_sha1;
    esp_aes_128_encrypt_t    aes_128_encrypt;
    esp_aes_128_decrypt_t    aes_128_decrypt;
    esp_omac1_aes_128_t      omac1_aes_128;
    esp_ccmp_decrypt_t       ccmp_decrypt;
    esp_ccmp_encrypt_t       ccmp_encrypt;
    esp_aes_gmac_t           aes_gmac;
    esp_sha256_vector_t      sha256_vector;
} wpa_crypto_funcs_t;

#ifdef __cplusplus
}
#endif

#endif /* __ESP_WIFI_CRYPTO_TYPES_H__ */
