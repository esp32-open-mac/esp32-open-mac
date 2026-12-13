#include "mesh_crypto.h"
#include "mesh_frame.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mbedtls/md.h"

static int g_failures = 0;

#define ASSERT_TRUE(cond)                                                      \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

#define ASSERT_FALSE(cond) ASSERT_TRUE(!(cond))
#define ASSERT_EQ_I(a, b)                                                      \
    do {                                                                       \
        long long _va = (long long)(a);                                        \
        long long _vb = (long long)(b);                                        \
        if (_va != _vb) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n",            \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                     \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

#define ASSERT_NE_I(a, b)                                                      \
    do {                                                                       \
        long long _va = (long long)(a);                                        \
        long long _vb = (long long)(b);                                        \
        if (_va == _vb) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s (%lld) == %s (%lld)\n",            \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                     \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

#define ASSERT_MEM_EQ(a, b, n)                                                 \
    do {                                                                       \
        if (memcmp((a), (b), (n)) != 0) {                                      \
            fprintf(stderr, "FAIL %s:%d: memcmp(%s, %s, %zu) != 0\n",          \
                    __FILE__, __LINE__, #a, #b, (size_t)(n));                  \
            g_failures++;                                                      \
            return;                                                            \
        }                                                                      \
    } while (0)

typedef struct {
    uint8_t seed[32];
    uint32_t counter;
} det_rng_t;

static int det_rng_cb(void *ctx, uint8_t *buf, size_t len)
{
    det_rng_t *r = (det_rng_t *)ctx;
    size_t off = 0;
    while (off < len) {
        uint8_t input[36];
        memcpy(input, r->seed, 32);
        input[32] = (uint8_t)(r->counter & 0xFFu);
        input[33] = (uint8_t)((r->counter >> 8) & 0xFFu);
        input[34] = (uint8_t)((r->counter >> 16) & 0xFFu);
        input[35] = (uint8_t)((r->counter >> 24) & 0xFFu);
        r->counter++;

        uint8_t digest[32];
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        if (!md || mbedtls_md(md, input, sizeof(input), digest) != 0) {
            return -1;
        }
        size_t chunk = (len - off > 32u) ? 32u : (len - off);
        memcpy(buf + off, digest, chunk);
        off += chunk;
    }
    return 0;
}

static const uint8_t MAC_A[MESH_MAC_ADDR_LEN] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01};
static const uint8_t MAC_B[MESH_MAC_ADDR_LEN] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x02};
static const uint8_t MAC_C[MESH_MAC_ADDR_LEN] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x03};
static const uint8_t MAC_D[MESH_MAC_ADDR_LEN] = {0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x04};
static const uint8_t MAC_BCAST[MESH_MAC_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static void test_ct_and_kdf_vectors(void)
{
    const uint8_t a[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    uint8_t b[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    ASSERT_EQ_I(mesh_ct_memcmp(a, b, sizeof(a)), 0);
    b[7] ^= 0x01u;
    ASSERT_NE_I(mesh_ct_memcmp(a, b, sizeof(a)), 0);
    mesh_ct_zeroize(b, sizeof(b));
    for (size_t i = 0; i < sizeof(b); i++) {
        ASSERT_EQ_I(b[i], 0);
    }

    /* RFC 5869 Appendix A.1 HKDF-SHA256 */
    uint8_t ikm[22];
    memset(ikm, 0x0bu, sizeof(ikm));
    const uint8_t salt[13] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                              0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
    const uint8_t info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
                              0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
    const uint8_t expected_okm[42] = {
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
        0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
        0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65
    };
    const uint8_t *ikm_vec[1] = {ikm};
    const size_t ikm_len[1] = {sizeof(ikm)};
    uint8_t prk[MESH_SHA256_LEN];
    uint8_t okm[42];
    ASSERT_EQ_I(mesh_hkdf_extract(salt, sizeof(salt), 1u, ikm_vec, ikm_len, prk), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_hkdf_expand(prk, sizeof(prk), info, sizeof(info), okm, sizeof(okm)), MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(okm, expected_okm, sizeof(expected_okm));

    /* RFC 4493 AES-CMAC-128 (0 bytes and 16 bytes) */
    const uint8_t cmac_key[16] = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
        0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
    };
    const uint8_t cmac_exp0[16] = {
        0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
        0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46
    };
    const uint8_t cmac_msg16[16] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
        0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a
    };
    const uint8_t cmac_exp16[16] = {
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
        0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c
    };
    uint8_t mac[16];
    ASSERT_EQ_I(mesh_aes_cmac_128(cmac_key, NULL, 0u, mac), MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(mac, cmac_exp0, 16u);
    ASSERT_EQ_I(mesh_aes_cmac_128(cmac_key, cmac_msg16, sizeof(cmac_msg16), mac), MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(mac, cmac_exp16, 16u);
}

static void test_rfc5297_aes_siv_vectors(void)
{
    /* RFC 5297 Appendix A.1: Deterministic Authenticated Encryption */
    const uint8_t key1[32] = {
        0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8,
        0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0,
        0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
        0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
    };
    const uint8_t ad1[24] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27
    };
    const uint8_t pt1[14] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee
    };
    const uint8_t exp1[30] = {
        0x85, 0x63, 0x2d, 0x07, 0xc6, 0xe8, 0xf3, 0x7f,
        0x95, 0x0a, 0xcd, 0x32, 0x0a, 0x2e, 0xcc, 0x93,
        0x40, 0xc0, 0x2b, 0x96, 0x90, 0xc4, 0xdc, 0x04,
        0xda, 0xef, 0x7f, 0x6a, 0xfe, 0x5c
    };

    uint8_t out1[30];
    uint8_t dec1[14];
    const uint8_t *ad1_vec[1] = {ad1};
    const size_t ad1_len[1] = {sizeof(ad1)};
    ASSERT_EQ_I(mesh_aes_siv_encrypt(key1, sizeof(key1), pt1, sizeof(pt1),
                                     1u, ad1_vec, ad1_len, out1),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(out1, exp1, sizeof(exp1));
    ASSERT_EQ_I(mesh_aes_siv_decrypt(key1, sizeof(key1), out1, sizeof(out1),
                                     1u, ad1_vec, ad1_len, dec1),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(dec1, pt1, sizeof(pt1));

    /* Tamper check on V, ciphertext, and AD */
    out1[0] ^= 0x01u;
    ASSERT_EQ_I(mesh_aes_siv_decrypt(key1, sizeof(key1), out1, sizeof(out1),
                                     1u, ad1_vec, ad1_len, dec1),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    out1[0] ^= 0x01u;
    out1[20] ^= 0x80u;
    ASSERT_EQ_I(mesh_aes_siv_decrypt(key1, sizeof(key1), out1, sizeof(out1),
                                     1u, ad1_vec, ad1_len, dec1),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    out1[20] ^= 0x80u;
    uint8_t ad1_tamper[24];
    memcpy(ad1_tamper, ad1, sizeof(ad1));
    ad1_tamper[5] ^= 0x04u;
    const uint8_t *ad1_tvec[1] = {ad1_tamper};
    ASSERT_EQ_I(mesh_aes_siv_decrypt(key1, sizeof(key1), out1, sizeof(out1),
                                     1u, ad1_tvec, ad1_len, dec1),
                MESH_CRYPTO_ERR_AUTH_FAILED);

    /* RFC 5297 Appendix A.2: Nonce-Based Authenticated Encryption (3 AD elements) */
    const uint8_t key2[32] = {
        0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78,
        0x77, 0x76, 0x75, 0x74, 0x73, 0x72, 0x71, 0x70,
        0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f
    };
    const uint8_t ad2_0[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0xde, 0xad, 0xda, 0xda, 0x00, 0x11, 0x22, 0x33,
        0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb
    };
    const uint8_t ad2_1[34] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x10,
        0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90,
        0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x10, 0x20,
        0x30, 0x40
    };
    const uint8_t nonce2[16] = {
        0x09, 0xf9, 0x11, 0x02, 0x9d, 0x74, 0xe3, 0x5b,
        0xd8, 0x41, 0x56, 0xc5, 0x63, 0x56, 0x88, 0xc0
    };
    const uint8_t pt2[47] = {
        0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20,
        0x73, 0x6f, 0x6d, 0x65, 0x20, 0x70, 0x6c, 0x61,
        0x69, 0x6e, 0x74, 0x65, 0x78, 0x74, 0x20, 0x74,
        0x6f, 0x20, 0x65, 0x6e, 0x63, 0x72, 0x79, 0x70,
        0x74, 0x20, 0x75, 0x73, 0x69, 0x6e, 0x67, 0x20,
        0x53, 0x49, 0x56, 0x2d, 0x41, 0x45, 0x53
    };
    const uint8_t exp2[63] = {
        0xff, 0x19, 0xab, 0x5d, 0x99, 0xc2, 0xa3, 0x30,
        0x7c, 0xe4, 0x97, 0xc1, 0xb7, 0x4b, 0x96, 0xe9,
        0x58, 0x36, 0xf5, 0xb1, 0x4a, 0xa0, 0x06, 0xc8,
        0x1c, 0x90, 0xdd, 0x60, 0xfc, 0x24, 0x5b, 0x01,
        0x44, 0xf9, 0x36, 0x8a, 0x1c, 0x3b, 0xd4, 0x22,
        0x96, 0xe8, 0xe5, 0x45, 0xfb, 0xbb, 0x5e, 0xa2,
        0xdf, 0x26, 0x49, 0xc8, 0x1e, 0x26, 0x2d, 0x9d,
        0x94, 0xe7, 0x40, 0xa6, 0xcf, 0x68, 0x06
    };

    const uint8_t *ad2_vec[3] = {ad2_0, ad2_1, nonce2};
    const size_t ad2_len[3] = {sizeof(ad2_0), sizeof(ad2_1), sizeof(nonce2)};
    uint8_t out2[63];
    uint8_t dec2[47];
    ASSERT_EQ_I(mesh_aes_siv_encrypt(key2, sizeof(key2), pt2, sizeof(pt2),
                                     3u, ad2_vec, ad2_len, out2),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(out2, exp2, sizeof(exp2));
    ASSERT_EQ_I(mesh_aes_siv_decrypt(key2, sizeof(key2), out2, sizeof(out2),
                                     3u, ad2_vec, ad2_len, dec2),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(dec2, pt2, sizeof(pt2));
}

static void test_ccmp128_and_replay_protection(void)
{
    /* 1. RFC 3610 Packet Vector #1 on raw AES-CCM primitive */
    const uint8_t key_v1[16] = {
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf
    };
    const uint8_t nonce_v1[13] = {
        0x00, 0x00, 0x00, 0x03, 0x02, 0x01, 0x00,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5
    };
    const uint8_t aad_v1[8] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07};
    const uint8_t pt_v1[15] = {
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16
    };
    const uint8_t exp_ct_v1[15] = {
        0x58, 0x8c, 0x97, 0x9a, 0x61, 0xc6, 0x63, 0xd2,
        0xf0, 0x66, 0xd0, 0xc2, 0xc0, 0xf9, 0x89
    };
    const uint8_t exp_mic_v1[8] = {
        0x9a, 0x24, 0x9b, 0xd9, 0xc3, 0xfb, 0xd8, 0x2a
    };

    uint8_t ct_v1[15];
    uint8_t mic_v1[8];
    uint8_t dec_v1[15];
    ASSERT_EQ_I(mesh_ccmp_encrypt_raw(key_v1, nonce_v1, aad_v1, sizeof(aad_v1),
                                      pt_v1, sizeof(pt_v1), ct_v1, mic_v1),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(ct_v1, exp_ct_v1, sizeof(exp_ct_v1));
    ASSERT_MEM_EQ(mic_v1, exp_mic_v1, sizeof(exp_mic_v1));
    ASSERT_EQ_I(mesh_ccmp_decrypt_raw(key_v1, nonce_v1, aad_v1, sizeof(aad_v1),
                                      ct_v1, sizeof(ct_v1), mic_v1, dec_v1),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(dec_v1, pt_v1, sizeof(pt_v1));

    /* 2. Full 4-address QoS Mesh Data (0x0088, ToDS=1, FromDS=1) frame CCMP */
    uint8_t hdr_buf[32];
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.frame_control = mesh_fc_make(MESH_FC_TYPE_DATA, MESH_FC_STYPE_QOS_DATA,
                                     MESH_FC_TODS | MESH_FC_FROMDS);
    hdr.duration = 0x0040u;
    memcpy(hdr.addr1, MAC_B, 6);
    memcpy(hdr.addr2, MAC_A, 6);
    memcpy(hdr.addr3, MAC_C, 6);
    memcpy(hdr.addr4, MAC_D, 6);
    hdr.has_addr4 = true;
    hdr.seq_ctrl = mesh_seq_ctrl_make(42u, 0u);
    hdr.has_qos = true;
    hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT | 0x0003u; /* TID 3 */

    mesh_buf_t hb;
    mesh_buf_init_write(&hb, hdr_buf, sizeof(hdr_buf));
    ASSERT_TRUE(mesh_frame_write_hdr(&hb, &hdr));
    ASSERT_TRUE(hb.len == 32u);

    /* Verify AAD length for 4-addr QoS Data is 30 bytes (2+18+2+6+2) */
    uint8_t aad[MESH_CCMP_AAD_MAX_LEN];
    size_t aad_len = 0;
    ASSERT_EQ_I(mesh_ccmp_build_aad(hdr_buf, 32u, aad, &aad_len), MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)aad_len, 30LL);

    const uint8_t mtk[16] = {
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
        0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01
    };
    const uint8_t payload[] = "openmac-80211s-mesh-pkt!";
    uint8_t enc_frame[128];
    size_t enc_len = 0;
    const uint64_t pn1 = 0x000000010002ULL;
    ASSERT_EQ_I(mesh_ccmp_encrypt_frame(mtk, pn1, 0u, hdr_buf, 32u,
                                        payload, sizeof(payload),
                                        enc_frame, sizeof(enc_frame), &enc_len),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)enc_len, (long long)(32u + 8u + sizeof(payload) + 8u));
    /* Protected bit must be forced to 1 in encrypted frame */
    ASSERT_TRUE((enc_frame[1] & 0x40u) != 0);

    uint64_t last_rx_pn = 0;
    uint8_t dec_plain[64];
    size_t dec_len = 0;
    uint64_t rx_pn = 0;
    uint8_t rx_kid = 99u;
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc_frame, enc_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)dec_len, (long long)sizeof(payload));
    ASSERT_MEM_EQ(dec_plain, payload, sizeof(payload));
    ASSERT_EQ_I((long long)rx_pn, (long long)pn1);
    ASSERT_EQ_I((long long)last_rx_pn, (long long)pn1);
    ASSERT_EQ_I((long long)rx_kid, 0LL);

    /* Replay exact same frame (pn1 <= last_rx_pn) must be rejected */
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc_frame, enc_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_ERR_REPLAY);

    /* Encrypt pn2 = pn1 + 10, then tamper with A4, QoS TID, and ciphertext:
     * failed decrypt MUST NOT advance last_rx_pn! */
    uint8_t enc2[128];
    size_t enc2_len = 0;
    const uint64_t pn2 = pn1 + 10u;
    ASSERT_EQ_I(mesh_ccmp_encrypt_frame(mtk, pn2, 0u, hdr_buf, 32u,
                                        payload, sizeof(payload),
                                        enc2, sizeof(enc2), &enc2_len),
                MESH_CRYPTO_OK);

    /* Tamper A4 byte (offset 24) */
    enc2[25] ^= 0x01u;
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc2, enc2_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_EQ_I((long long)last_rx_pn, (long long)pn1);
    enc2[25] ^= 0x01u;

    /* Tamper QoS TID (offset 30) */
    enc2[30] ^= 0x01u;
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc2, enc2_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_EQ_I((long long)last_rx_pn, (long long)pn1);
    enc2[30] ^= 0x01u;

    /* Tamper ciphertext (offset 40) */
    enc2[42] ^= 0x80u;
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc2, enc2_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_EQ_I((long long)last_rx_pn, (long long)pn1);
    enc2[42] ^= 0x80u;

    /* Valid enc2 now succeeds and advances last_rx_pn to pn2 */
    ASSERT_EQ_I(mesh_ccmp_decrypt_frame(mtk, &last_rx_pn, true, enc2, enc2_len,
                                        dec_plain, sizeof(dec_plain), &dec_len,
                                        &rx_pn, &rx_kid),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)last_rx_pn, (long long)pn2);
}

static void test_bip_cmac_128_sign_verify_and_replay(void)
{
    uint8_t frame[256];
    mesh_buf_t b;
    mesh_preq_ie_t preq;
    memset(&preq, 0, sizeof(preq));
    preq.ttl = 31u;
    preq.preq_id = 1u;
    memcpy(preq.orig_addr, MAC_A, 6);
    preq.orig_hwmp_seqno = 5u;
    preq.lifetime = 5000u;
    preq.target_count = 1u;
    memcpy(preq.targets[0].target_addr, MAC_B, 6);

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_preq(&b, MAC_BCAST, MAC_A, 100u, &preq));

    size_t mmie_off = b.len;
    mesh_mmie_ie_t mmie_zero;
    memset(&mmie_zero, 0, sizeof(mmie_zero));
    ASSERT_TRUE(mesh_write_mmie_ie(&b, &mmie_zero));

    const uint8_t igtk[16] = {
        0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
        0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44
    };
    const uint16_t key_id = 4u;
    const uint64_t ipn1 = 10u;

    ASSERT_EQ_I(mesh_bip_cmac_128_sign(igtk, key_id, ipn1, frame, b.len, mmie_off),
                MESH_CRYPTO_OK);

    uint64_t last_ipn = 0;
    ASSERT_EQ_I(mesh_bip_cmac_128_verify(igtk, key_id, &last_ipn, true,
                                         frame, b.len, mmie_off),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)last_ipn, (long long)ipn1);

    /* Replay rejection */
    ASSERT_EQ_I(mesh_bip_cmac_128_verify(igtk, key_id, &last_ipn, true,
                                         frame, b.len, mmie_off),
                MESH_CRYPTO_ERR_REPLAY);

    /* Sign ipn2 = 11, then tamper frame body -> fail and do NOT advance last_ipn */
    ASSERT_EQ_I(mesh_bip_cmac_128_sign(igtk, key_id, 11u, frame, b.len, mmie_off),
                MESH_CRYPTO_OK);
    frame[28] ^= 0x01u;
    ASSERT_EQ_I(mesh_bip_cmac_128_verify(igtk, key_id, &last_ipn, true,
                                         frame, b.len, mmie_off),
                MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_EQ_I((long long)last_ipn, (long long)ipn1);
    frame[28] ^= 0x01u;

    /* Wrong key_id rejection */
    ASSERT_NE_I(mesh_bip_cmac_128_verify(igtk, 5u, &last_ipn, true,
                                         frame, b.len, mmie_off),
                MESH_CRYPTO_OK);

    /* Valid ipn2 passes */
    ASSERT_EQ_I(mesh_bip_cmac_128_verify(igtk, key_id, &last_ipn, true,
                                         frame, b.len, mmie_off),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I((long long)last_ipn, 11LL);
}

static void run_sae_handshake_case(bool use_h2e)
{
    const char *pass = "correct-horse-battery-staple";
    const char *mesh_id = "openmac-mesh";

    det_rng_t rng_a = {.seed = {0x11, 0x22, 0x33}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0x44, 0x55, 0x66}, .counter = 1u};

    mesh_sae_ctx_t a, b;
    mesh_sae_init(&a);
    mesh_sae_init(&b);

    mesh_sae_commit_t ca, cb;
    ASSERT_EQ_I(mesh_sae_prepare_commit(&a, MAC_A, MAC_B,
                                        (const uint8_t *)pass, strlen(pass),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        use_h2e, det_rng_cb, &rng_a, &ca),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&b, MAC_B, MAC_A,
                                        (const uint8_t *)pass, strlen(pass),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        use_h2e, det_rng_cb, &rng_b, &cb),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(ca.status_code, use_h2e ? MESH_STATUS_SAE_HASH_TO_ELEMENT : MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(cb.status_code, use_h2e ? MESH_STATUS_SAE_HASH_TO_ELEMENT : MESH_STATUS_SUCCESS);

    /* Simultaneous commit exchange */
    int err_a = -1, err_b = -1;
    ASSERT_EQ_I(mesh_sae_process_commit(&a, &cb, det_rng_cb, &rng_a, &err_a), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(err_a, MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_process_commit(&b, &ca, det_rng_cb, &rng_b, &err_b), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(err_b, MESH_CRYPTO_OK);

    /* Derived KCK, PMK, PMKID must match identically */
    ASSERT_TRUE(a.has_keys && b.has_keys);
    ASSERT_MEM_EQ(a.kck, b.kck, MESH_SAE_KEY_LEN);
    ASSERT_MEM_EQ(a.pmk, b.pmk, MESH_SAE_KEY_LEN);
    ASSERT_MEM_EQ(a.pmkid, b.pmkid, MESH_SAE_PMKID_LEN);

    /* Confirm exchange */
    mesh_sae_confirm_t cfa, cfb;
    ASSERT_EQ_I(mesh_sae_build_confirm(&a, false, &cfa), MESH_CRYPTO_OK);
    ASSERT_EQ_I(cfa.send_confirm, 1u);
    ASSERT_EQ_I(mesh_sae_build_confirm(&b, false, &cfb), MESH_CRYPTO_OK);
    ASSERT_EQ_I(cfb.send_confirm, 1u);

    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_verify_confirm(&b, &cfa), MESH_CRYPTO_OK);
    ASSERT_EQ_I(a.state, MESH_SAE_ACCEPTED);
    ASSERT_EQ_I(b.state, MESH_SAE_ACCEPTED);

    /* Replayed confirm (send_confirm <= peer_rc) in ACCEPTED state must fail */
    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb), MESH_CRYPTO_ERR_REPLAY);

    /* Post-ACCEPTED reconfirm uses send_confirm = 0xFFFF and passes */
    mesh_sae_confirm_t cfb_re;
    ASSERT_EQ_I(mesh_sae_build_confirm(&b, true, &cfb_re), MESH_CRYPTO_OK);
    ASSERT_EQ_I(cfb_re.send_confirm, 0xFFFFu);
    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb_re), MESH_CRYPTO_OK);

    /* Replay of 0xFFFF must now be rejected */
    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb_re), MESH_CRYPTO_ERR_REPLAY);

    mesh_sae_clear(&a);
    mesh_sae_clear(&b);
}

static void test_sae_handshake_and_adversarial_cases(void)
{
    run_sae_handshake_case(false); /* Hunting-and-Pecking */
    run_sae_handshake_case(true);  /* H2E */

    const char *pass_a = "mesh-passphrase-1";
    const char *pass_wrong = "mesh-passphrase-2";
    const char *mesh_id = "test-mesh";

    det_rng_t rng_a = {.seed = {0xAA}, .counter = 1u};
    det_rng_t rng_b = {.seed = {0xBB}, .counter = 1u};

    /* 1. Wrong passphrase -> confirm verification fails */
    mesh_sae_ctx_t a, b;
    mesh_sae_init(&a);
    mesh_sae_init(&b);
    mesh_sae_commit_t ca, cb;
    ASSERT_EQ_I(mesh_sae_prepare_commit(&a, MAC_A, MAC_B,
                                        (const uint8_t *)pass_a, strlen(pass_a),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        false, det_rng_cb, &rng_a, &ca),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&b, MAC_B, MAC_A,
                                        (const uint8_t *)pass_wrong, strlen(pass_wrong),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        false, det_rng_cb, &rng_b, &cb),
                MESH_CRYPTO_OK);
    int err = 0;
    ASSERT_EQ_I(mesh_sae_process_commit(&a, &cb, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(mesh_sae_process_commit(&b, &ca, det_rng_cb, &rng_b, &err), MESH_STATUS_SUCCESS);
    mesh_sae_confirm_t cfa, cfb;
    ASSERT_EQ_I(mesh_sae_build_confirm(&a, false, &cfa), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_build_confirm(&b, false, &cfb), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb), MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_EQ_I(mesh_sae_verify_confirm(&b, &cfa), MESH_CRYPTO_ERR_AUTH_FAILED);
    ASSERT_NE_I(a.state, MESH_SAE_ACCEPTED);
    mesh_sae_clear(&a);
    mesh_sae_clear(&b);

    /* 2. H2E different Mesh IDs -> different PWE -> confirm fails */
    mesh_sae_init(&a);
    mesh_sae_init(&b);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&a, MAC_A, MAC_B,
                                        (const uint8_t *)pass_a, strlen(pass_a),
                                        (const uint8_t *)"mesh-1", 6u,
                                        true, det_rng_cb, &rng_a, &ca),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&b, MAC_B, MAC_A,
                                        (const uint8_t *)pass_a, strlen(pass_a),
                                        (const uint8_t *)"mesh-2", 6u,
                                        true, det_rng_cb, &rng_b, &cb),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_process_commit(&a, &cb, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(mesh_sae_process_commit(&b, &ca, det_rng_cb, &rng_b, &err), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(mesh_sae_build_confirm(&a, false, &cfa), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_build_confirm(&b, false, &cfb), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_verify_confirm(&a, &cfb), MESH_CRYPTO_ERR_AUTH_FAILED);
    mesh_sae_clear(&a);
    mesh_sae_clear(&b);

    /* 3. Unsupported group (20), reflection attack, invalid scalar, invalid curve point,
     *    and anti-clogging token re-export */
    mesh_sae_init(&a);
    mesh_sae_init(&b);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&a, MAC_A, MAC_B,
                                        (const uint8_t *)pass_a, strlen(pass_a),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        false, det_rng_cb, &rng_a, &ca),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_sae_prepare_commit(&b, MAC_B, MAC_A,
                                        (const uint8_t *)pass_a, strlen(pass_a),
                                        (const uint8_t *)mesh_id, strlen(mesh_id),
                                        false, det_rng_cb, &rng_b, &cb),
                MESH_CRYPTO_OK);

    /* 3a. Unsupported group -> status 77 */
    mesh_sae_commit_t bad_grp = cb;
    bad_grp.group = 20u;
    ASSERT_EQ_I(mesh_sae_process_commit(&a, &bad_grp, det_rng_cb, &rng_a, &err),
                MESH_STATUS_UNSUPPORTED_GROUP);

    /* 3b. Reflection attack (peer sends own_scalar & own_element) */
    mesh_sae_commit_t refl = ca;
    uint16_t refl_status = mesh_sae_process_commit(&a, &refl, det_rng_cb, &rng_a, &err);
    ASSERT_TRUE(err == MESH_CRYPTO_ERR_SILENT_DISCARD || refl_status != MESH_STATUS_SUCCESS);

    /* 3c. Invalid scalar (0, 1, and 0xFF..FF >= r) */
    mesh_sae_commit_t bad_sc = cb;
    memset(bad_sc.scalar, 0, sizeof(bad_sc.scalar));
    ASSERT_NE_I(mesh_sae_process_commit(&a, &bad_sc, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    bad_sc.scalar[31] = 1u;
    ASSERT_NE_I(mesh_sae_process_commit(&a, &bad_sc, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    memset(bad_sc.scalar, 0xFF, sizeof(bad_sc.scalar));
    ASSERT_NE_I(mesh_sae_process_commit(&a, &bad_sc, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);

    /* 3d. Point at infinity (all zero) and point not on curve (flipped Y bit) */
    mesh_sae_commit_t bad_pt = cb;
    memset(bad_pt.element, 0, sizeof(bad_pt.element));
    ASSERT_NE_I(mesh_sae_process_commit(&a, &bad_pt, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    bad_pt = cb;
    bad_pt.element[63] ^= 0x01u;
    ASSERT_NE_I(mesh_sae_process_commit(&a, &bad_pt, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);

    /* 3e. Anti-clogging token re-export preserves scalar/element and completes */
    const uint8_t acl_tok[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
    mesh_sae_commit_t ca_tok;
    ASSERT_EQ_I(mesh_sae_export_commit(&a, acl_tok, sizeof(acl_tok), &ca_tok), MESH_CRYPTO_OK);
    ASSERT_TRUE(ca_tok.has_token);
    ASSERT_EQ_I(ca_tok.token_len, 16u);
    ASSERT_MEM_EQ(ca_tok.token, acl_tok, 16u);
    ASSERT_MEM_EQ(ca_tok.scalar, ca.scalar, MESH_SAE_P256_SCALAR_LEN);
    ASSERT_MEM_EQ(ca_tok.element, ca.element, MESH_SAE_P256_ELEMENT_LEN);

    ASSERT_EQ_I(mesh_sae_process_commit(&a, &cb, det_rng_cb, &rng_a, &err), MESH_STATUS_SUCCESS);
    ASSERT_EQ_I(mesh_sae_process_commit(&b, &ca_tok, det_rng_cb, &rng_b, &err), MESH_STATUS_SUCCESS);
    ASSERT_MEM_EQ(a.pmk, b.pmk, MESH_SAE_KEY_LEN);

    mesh_sae_clear(&a);
    mesh_sae_clear(&b);
}

static void test_ampe_kdf_and_siv_action_protection(void)
{
    const uint8_t pmk[32] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40
    };
    uint8_t aek[MESH_AMPE_AEK_LEN], aek_rev[MESH_AMPE_AEK_LEN];
    ASSERT_EQ_I(mesh_ampe_derive_aek(pmk, MAC_A, MAC_B, aek), MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_ampe_derive_aek(pmk, MAC_B, MAC_A, aek_rev), MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(aek, aek_rev, MESH_AMPE_AEK_LEN);

    uint8_t nonce_a[32], nonce_b[32];
    memset(nonce_a, 0xA1, sizeof(nonce_a));
    memset(nonce_b, 0xB2, sizeof(nonce_b));

    uint8_t mtk_ab[MESH_AMPE_MTK_LEN], mtk_ba[MESH_AMPE_MTK_LEN];
    ASSERT_EQ_I(mesh_ampe_derive_mtk(pmk, nonce_a, nonce_b, 0x1111u, 0x2222u,
                                     MAC_A, MAC_B, mtk_ab),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(mesh_ampe_derive_mtk(pmk, nonce_b, nonce_a, 0x2222u, 0x1111u,
                                     MAC_B, MAC_A, mtk_ba),
                MESH_CRYPTO_OK);
    ASSERT_MEM_EQ(mtk_ab, mtk_ba, MESH_AMPE_MTK_LEN);

    /* AMPE IE encryption with Self-Protected Action AD = [A2, A1, ActionBodyBeforeMIC] */
    mesh_self_prot_frame_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.action_code = MESH_ACTION_PEERING_CONFIRM;
    sp.capability = MESH_CAP_PRIVACY;
    sp.aid = 0x0001u;
    sp.has_mesh_id = true;
    sp.mesh_id.len = 4u;
    memcpy(sp.mesh_id.mesh_id, "mesh", 4u);
    sp.has_mpm = true;
    sp.mpm.protocol_id = MESH_MPM_PROTO_AMPE;
    sp.mpm.local_link_id = 0x1111u;
    sp.mpm.has_peer_link_id = true;
    sp.mpm.peer_link_id = 0x2222u;

    uint8_t action_prefix[128];
    mesh_buf_t pb;
    mesh_buf_init_write(&pb, action_prefix, sizeof(action_prefix));
    ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&pb, &sp));

    mesh_ampe_ie_t ampe_in;
    memset(&ampe_in, 0, sizeof(ampe_in));
    ampe_in.selected_pairwise_cipher = MESH_CIPHER_CCMP_128;
    memcpy(ampe_in.local_nonce, nonce_a, 32u);
    memcpy(ampe_in.peer_nonce, nonce_b, 32u);
    ampe_in.has_mgtk = true;
    memset(ampe_in.mgtk, 0x77, 16u);

    uint8_t ampe_ie_plain[162];
    mesh_buf_t ab;
    mesh_buf_init_write(&ab, ampe_ie_plain + 2u, sizeof(ampe_ie_plain) - 2u);
    ASSERT_TRUE(mesh_write_ampe_body(&ab, &ampe_in));
    ampe_ie_plain[0] = MESH_EID_AMPE;
    ampe_ie_plain[1] = (uint8_t)ab.len;
    size_t ampe_ie_len = 2u + ab.len;

    uint8_t siv_out[162 + MESH_AES_SIV_IV_LEN];
    const uint8_t *ad[3] = {MAC_A, MAC_B, action_prefix};
    const size_t ad_len[3] = {MESH_MAC_ADDR_LEN, MESH_MAC_ADDR_LEN, pb.len};
    ASSERT_EQ_I(mesh_aes_siv_encrypt(aek, MESH_AMPE_AEK_LEN, ampe_ie_plain, ampe_ie_len,
                                     3u, ad, ad_len, siv_out),
                MESH_CRYPTO_OK);

    /* Assemble wire Self-Protected body: prefix + MIC IE(16B) + raw AMPE IE ciphertext */
    uint8_t wire_body[384];
    mesh_buf_t wb;
    mesh_buf_init_write(&wb, wire_body, sizeof(wire_body));
    ASSERT_TRUE(mesh_buf_write_bytes(&wb, action_prefix, pb.len));
    ASSERT_TRUE(mesh_write_mic_ie(&wb, siv_out));
    ASSERT_TRUE(mesh_buf_write_bytes(&wb, siv_out + MESH_AES_SIV_IV_LEN, ampe_ie_len));

    /* Receiver parses wire body and verifies + decrypts AMPE IE */
    mesh_self_prot_frame_t rx_sp;
    ASSERT_TRUE(mesh_frame_parse_self_prot(wire_body, wb.len, &rx_sp));
    ASSERT_TRUE(rx_sp.has_mic && rx_sp.has_ampe);

    uint8_t iv_ct[182];
    memcpy(iv_ct, rx_sp.mic, MESH_MIC_LEN);
    memcpy(iv_ct + MESH_MIC_LEN, rx_sp.ampe_cipher_ptr, rx_sp.ampe_cipher_len);
    const uint8_t *rx_ad[3] = {MAC_A, MAC_B, wire_body};
    const size_t rx_ad_len[3] = {MESH_MAC_ADDR_LEN, MESH_MAC_ADDR_LEN, rx_sp.action_body_before_mic_len};

    uint8_t dec_ampe[162];
    ASSERT_EQ_I(mesh_aes_siv_decrypt(aek, MESH_AMPE_AEK_LEN, iv_ct,
                                     MESH_MIC_LEN + rx_sp.ampe_cipher_len,
                                     3u, rx_ad, rx_ad_len, dec_ampe),
                MESH_CRYPTO_OK);
    ASSERT_EQ_I(dec_ampe[0], MESH_EID_AMPE);
    ASSERT_EQ_I(dec_ampe[1], (int)ab.len);
    mesh_ampe_ie_t ampe_out;
    ASSERT_TRUE(mesh_parse_ampe_body(dec_ampe + 2u, dec_ampe[1], &ampe_out));
    ASSERT_TRUE(ampe_out.has_mgtk);
    ASSERT_MEM_EQ(ampe_out.mgtk, ampe_in.mgtk, 16u);

    /* Tamper with MPM local_link_id in action_body_before_mic -> SIV MUST reject */
    wire_body[rx_sp.action_body_before_mic_len - 1u] ^= 0x01u;
    ASSERT_EQ_I(mesh_aes_siv_decrypt(aek, MESH_AMPE_AEK_LEN, iv_ct,
                                     MESH_MIC_LEN + rx_sp.ampe_cipher_len,
                                     3u, rx_ad, rx_ad_len, dec_ampe),
                MESH_CRYPTO_ERR_AUTH_FAILED);
}

int main(void)
{
    test_ct_and_kdf_vectors();
    test_rfc5297_aes_siv_vectors();
    test_ccmp128_and_replay_protection();
    test_bip_cmac_128_sign_verify_and_replay();
    test_sae_handshake_and_adversarial_cases();
    test_ampe_kdf_and_siv_action_protection();

    if (g_failures != 0) {
        fprintf(stderr, "test_sae_crypto: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_sae_crypto: all tests passed\n");
    return 0;
}
