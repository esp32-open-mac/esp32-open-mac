#include "mesh_crypto.h"

#include <stdlib.h>
#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ccm.h"
#include "mbedtls/ecp.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#define P256_BYTES 32u
#define P256_UNCOMPRESSED_LEN 65u

/* --------------------------------------------------------------------------
 * Constant-Time Helpers
 * -------------------------------------------------------------------------- */

int mesh_ct_memcmp(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return (int)diff;
}

void mesh_ct_zeroize(void *buf, size_t len)
{
    if (buf && len > 0u) {
        mbedtls_platform_zeroize(buf, len);
    }
}

static uint8_t ct_is_zero_u32(uint32_t x)
{
    uint32_t nz = (x | (0u - x)) >> 31;
    return (uint8_t)((nz ^ 1u) * 0xFFu);
}

static uint8_t ct_eq_u8(uint8_t a, uint8_t b)
{
    return ct_is_zero_u32((uint32_t)(a ^ b));
}

static uint8_t ct_mem_eq(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint32_t diff = 0u;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint32_t)(a[i] ^ b[i]);
    }
    return ct_is_zero_u32(diff);
}

/* Returns 0xFF if a < b (unsigned big-endian), else 0x00 */
static uint8_t ct_lt_be(const uint8_t *a, const uint8_t *b, size_t len)
{
    uint32_t lt = 0u;
    uint32_t eq = 1u;
    for (size_t i = 0; i < len; i++) {
        uint32_t ai = a[i];
        uint32_t bi = b[i];
        uint32_t lti = (ai - bi) >> 31; /* 1 if ai < bi */
        lt |= eq & lti;
        eq &= (uint32_t)(ct_is_zero_u32(ai ^ bi) & 1u);
    }
    return (uint8_t)(lt * 0xFFu);
}

static uint8_t ct_select_u8(uint8_t mask, uint8_t a, uint8_t b)
{
    return (uint8_t)((mask & a) | ((uint8_t)~mask & b));
}

static void ct_select_bin(uint8_t mask, const uint8_t *a, const uint8_t *b,
                          size_t len, uint8_t *out)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = ct_select_u8(mask, a[i], b[i]);
    }
}

typedef struct {
    mesh_rng_fn_t fn;
    void *ctx;
} rng_adapter_t;

static int mbedtls_rng_cb(void *p, unsigned char *buf, size_t len)
{
    const rng_adapter_t *ad = (const rng_adapter_t *)p;
    if (!ad || !ad->fn) {
        return -1;
    }
    return ad->fn(ad->ctx, (uint8_t *)buf, len);
}

static void put_le16(uint8_t out[2], uint16_t v)
{
    out[0] = (uint8_t)(v & 0xFFu);
    out[1] = (uint8_t)((v >> 8) & 0xFFu);
}

/* --------------------------------------------------------------------------
 * Hash / HMAC / IEEE 802.11 KDF / RFC 5869 HKDF
 * -------------------------------------------------------------------------- */

int mesh_hmac_sha256_vec(const uint8_t *key, size_t key_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t out[MESH_SHA256_LEN])
{
    if (!out || (!key && key_len > 0u)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md_info) {
        return MESH_CRYPTO_ERR_CRYPTO;
    }

    mbedtls_md_context_t md;
    mbedtls_md_init(&md);
    int ret = MESH_CRYPTO_ERR_CRYPTO;

    static const uint8_t empty_key[1] = { 0 };
    const uint8_t *k = (key != NULL) ? key : empty_key;

    if (mbedtls_md_setup(&md, md_info, 1) != 0 ||
        mbedtls_md_hmac_starts(&md, k, key_len) != 0) {
        goto cleanup;
    }

    for (size_t i = 0; i < num_elem; i++) {
        if (len[i] > 0u) {
            if (!addr[i]) {
                ret = MESH_CRYPTO_ERR_INVALID_ARG;
                goto cleanup;
            }
            if (mbedtls_md_hmac_update(&md, addr[i], len[i]) != 0) {
                goto cleanup;
            }
        }
    }

    if (mbedtls_md_hmac_finish(&md, out) != 0) {
        goto cleanup;
    }
    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_md_free(&md);
    return ret;
}

int mesh_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *data, size_t data_len,
                     uint8_t out[MESH_SHA256_LEN])
{
    const uint8_t *addr[1] = { data };
    const size_t len[1] = { data_len };
    return mesh_hmac_sha256_vec(key, key_len, (data_len > 0u) ? 1u : 0u, addr, len, out);
}

int mesh_sha256_prf_bits(const uint8_t *key, size_t key_len,
                         const char *label,
                         const uint8_t *context, size_t context_len,
                         uint8_t *out, size_t out_bits)
{
    if (!label || !out || (!context && context_len > 0u) || out_bits > 0xFFFFu) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    if (out_bits == 0u) {
        return MESH_CRYPTO_OK;
    }

    size_t out_bytes = (out_bits + 7u) / 8u;
    size_t label_len = strlen(label);
    uint8_t counter_le[2];
    uint8_t length_le[2];
    put_le16(length_le, (uint16_t)out_bits);

    const uint8_t *addr[4] = {
        counter_le,
        (const uint8_t *)label,
        context ? context : (const uint8_t *)"",
        length_le
    };
    const size_t len[4] = {
        2u,
        label_len,
        context_len,
        2u
    };

    uint8_t hash[MESH_SHA256_LEN];
    size_t pos = 0u;
    uint16_t counter = 1u;
    int ret = MESH_CRYPTO_OK;

    while (pos < out_bytes) {
        put_le16(counter_le, counter);
        size_t remain = out_bytes - pos;
        if (remain >= MESH_SHA256_LEN) {
            ret = mesh_hmac_sha256_vec(key, key_len, 4u, addr, len, out + pos);
            if (ret != MESH_CRYPTO_OK) {
                goto cleanup;
            }
            pos += MESH_SHA256_LEN;
        } else {
            ret = mesh_hmac_sha256_vec(key, key_len, 4u, addr, len, hash);
            if (ret != MESH_CRYPTO_OK) {
                goto cleanup;
            }
            memcpy(out + pos, hash, remain);
            pos += remain;
        }
        counter++;
    }

    if ((out_bits % 8u) != 0u) {
        uint8_t mask = (uint8_t)(0xFFu << (8u - (out_bits % 8u)));
        out[out_bytes - 1u] &= mask;
    }

cleanup:
    mesh_ct_zeroize(hash, sizeof(hash));
    return ret;
}

int mesh_sha256_prf(const uint8_t *key, size_t key_len,
                    const char *label,
                    const uint8_t *context, size_t context_len,
                    uint8_t *out, size_t out_len)
{
    if (out_len > (0xFFFFu / 8u)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    return mesh_sha256_prf_bits(key, key_len, label, context, context_len,
                                out, out_len * 8u);
}

int mesh_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      size_t num_elem, const uint8_t *const addr[],
                      const size_t *len, uint8_t prk[MESH_SHA256_LEN])
{
    static const uint8_t zeros[MESH_SHA256_LEN] = { 0 };
    const uint8_t *s = (salt != NULL && salt_len > 0u) ? salt : zeros;
    size_t slen = (salt != NULL && salt_len > 0u) ? salt_len : sizeof(zeros);
    return mesh_hmac_sha256_vec(s, slen, num_elem, addr, len, prk);
}

int mesh_hkdf_expand(const uint8_t *prk, size_t prk_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len)
{
    if (!prk || !okm || (!info && info_len > 0u) || okm_len > (255u * MESH_SHA256_LEN)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    if (okm_len == 0u) {
        return MESH_CRYPTO_OK;
    }

    uint8_t t[MESH_SHA256_LEN];
    uint8_t iter = 1u;
    const uint8_t *addr[3] = {
        t,
        info ? info : (const uint8_t *)"",
        &iter
    };
    const size_t len[3] = {
        MESH_SHA256_LEN,
        info_len,
        1u
    };

    int ret = mesh_hmac_sha256_vec(prk, prk_len, 2u, &addr[1], &len[1], t);
    if (ret != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    size_t pos = 0u;
    for (;;) {
        size_t take = okm_len - pos;
        if (take > MESH_SHA256_LEN) {
            take = MESH_SHA256_LEN;
        }
        memcpy(okm + pos, t, take);
        pos += take;
        if (pos == okm_len) {
            break;
        }
        iter++;
        ret = mesh_hmac_sha256_vec(prk, prk_len, 3u, addr, len, t);
        if (ret != MESH_CRYPTO_OK) {
            mesh_ct_zeroize(okm, okm_len);
            goto cleanup;
        }
    }

cleanup:
    mesh_ct_zeroize(t, sizeof(t));
    return ret;
}

/* --------------------------------------------------------------------------
 * AES-CMAC-128 & RFC 5297 AES-SIV-CMAC-256
 * -------------------------------------------------------------------------- */

static void gf128_dbl(uint8_t block[16])
{
    uint8_t carry = (uint8_t)((block[0] & 0x80u) != 0u);
    for (size_t i = 0; i < 15u; i++) {
        block[i] = (uint8_t)((block[i] << 1) | (block[i + 1] >> 7));
    }
    block[15] = (uint8_t)(block[15] << 1);
    if (carry) {
        block[15] ^= 0x87u;
    }
}

static void xor16(uint8_t dst[16], const uint8_t src[16])
{
    for (size_t i = 0; i < 16u; i++) {
        dst[i] ^= src[i];
    }
}

typedef struct {
    mbedtls_aes_context aes;
    uint8_t k1[16];
    uint8_t k2[16];
    uint8_t state[16];
    uint8_t pending[16];
    size_t pending_len;
    size_t total_len;
} cmac128_ctx_t;

static int cmac128_init(cmac128_ctx_t *ctx, const uint8_t key[16])
{
    memset(ctx, 0, sizeof(*ctx));
    mbedtls_aes_init(&ctx->aes);
    if (mbedtls_aes_setkey_enc(&ctx->aes, key, 128u) != 0) {
        mbedtls_aes_free(&ctx->aes);
        return MESH_CRYPTO_ERR_CRYPTO;
    }

    uint8_t l[16] = { 0 };
    if (mbedtls_aes_crypt_ecb(&ctx->aes, MBEDTLS_AES_ENCRYPT, l, l) != 0) {
        mbedtls_aes_free(&ctx->aes);
        return MESH_CRYPTO_ERR_CRYPTO;
    }

    memcpy(ctx->k1, l, 16u);
    gf128_dbl(ctx->k1);
    memcpy(ctx->k2, ctx->k1, 16u);
    gf128_dbl(ctx->k2);
    mesh_ct_zeroize(l, sizeof(l));
    return MESH_CRYPTO_OK;
}

static void cmac128_free(cmac128_ctx_t *ctx)
{
    mbedtls_aes_free(&ctx->aes);
    mesh_ct_zeroize(ctx, sizeof(*ctx));
}

static int cmac128_update(cmac128_ctx_t *ctx, const uint8_t *data, size_t len)
{
    if (len == 0u) {
        return MESH_CRYPTO_OK;
    }
    if (!data) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    ctx->total_len += len;

    size_t off = 0u;
    while (off < len) {
        if (ctx->pending_len == 16u) {
            xor16(ctx->state, ctx->pending);
            if (mbedtls_aes_crypt_ecb(&ctx->aes, MBEDTLS_AES_ENCRYPT,
                                      ctx->state, ctx->state) != 0) {
                return MESH_CRYPTO_ERR_CRYPTO;
            }
            ctx->pending_len = 0u;
        }
        size_t space = 16u - ctx->pending_len;
        size_t copy = len - off;
        if (copy > space) {
            copy = space;
        }
        memcpy(ctx->pending + ctx->pending_len, data + off, copy);
        ctx->pending_len += copy;
        off += copy;
    }
    return MESH_CRYPTO_OK;
}

static int cmac128_finish(cmac128_ctx_t *ctx, uint8_t mac[16])
{
    uint8_t last[16];
    memset(last, 0, sizeof(last));

    if (ctx->total_len > 0u && ctx->pending_len == 16u) {
        memcpy(last, ctx->pending, 16u);
        xor16(last, ctx->k1);
    } else {
        if (ctx->pending_len > 0u) {
            memcpy(last, ctx->pending, ctx->pending_len);
        }
        last[ctx->pending_len] = 0x80u;
        xor16(last, ctx->k2);
    }

    xor16(ctx->state, last);
    int rc = mbedtls_aes_crypt_ecb(&ctx->aes, MBEDTLS_AES_ENCRYPT, ctx->state, mac);
    mesh_ct_zeroize(last, sizeof(last));
    return (rc == 0) ? MESH_CRYPTO_OK : MESH_CRYPTO_ERR_CRYPTO;
}

int mesh_aes_cmac_128_vec(const uint8_t key[MESH_AES_128_KEY_LEN],
                          size_t num_elem, const uint8_t *const addr[],
                          const size_t *len, uint8_t mac[16])
{
    if (!key || !mac) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    cmac128_ctx_t ctx;
    int ret = cmac128_init(&ctx, key);
    if (ret != MESH_CRYPTO_OK) {
        return ret;
    }
    for (size_t i = 0; i < num_elem; i++) {
        if (len[i] > 0u) {
            ret = cmac128_update(&ctx, addr[i], len[i]);
            if (ret != MESH_CRYPTO_OK) {
                goto cleanup;
            }
        }
    }
    ret = cmac128_finish(&ctx, mac);

cleanup:
    cmac128_free(&ctx);
    return ret;
}

int mesh_aes_cmac_128(const uint8_t key[MESH_AES_128_KEY_LEN],
                      const uint8_t *data, size_t data_len,
                      uint8_t mac[16])
{
    const uint8_t *addr[1] = { data };
    const size_t len[1] = { data_len };
    return mesh_aes_cmac_128_vec(key, (data_len > 0u) ? 1u : 0u, addr, len, mac);
}

static int aes_cmac_128_any(const uint8_t *key, size_t key_len,
                            const uint8_t *data, size_t data_len,
                            uint8_t mac[16])
{
    /* RFC 5297 uses AES-128 CMAC (K1 = 16B) for AES-SIV-CMAC-256,
     * and AES-192/256 CMAC for 384/512-bit keys. Support 16/24/32B K1 cleanly. */
    if (key_len == 16u) {
        return mesh_aes_cmac_128(key, data, data_len, mac);
    }

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    uint8_t l[16] = { 0 };
    uint8_t k1[16];
    uint8_t k2[16];
    uint8_t state[16] = { 0 };
    uint8_t last[16] = { 0 };

    if (mbedtls_aes_setkey_enc(&aes, key, (unsigned int)(key_len * 8u)) != 0 ||
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, l, l) != 0) {
        goto cleanup;
    }

    memcpy(k1, l, 16u);
    gf128_dbl(k1);
    memcpy(k2, k1, 16u);
    gf128_dbl(k2);

    size_t n_blocks = (data_len + 15u) / 16u;
    if (n_blocks == 0u) {
        n_blocks = 1u;
    }
    bool complete = (data_len > 0u) && ((data_len % 16u) == 0u);

    for (size_t i = 0; i < n_blocks - 1u; i++) {
        xor16(state, data + i * 16u);
        if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, state, state) != 0) {
            goto cleanup;
        }
    }

    size_t rem = data_len - (n_blocks - 1u) * 16u;
    if (complete) {
        memcpy(last, data + (n_blocks - 1u) * 16u, 16u);
        xor16(last, k1);
    } else {
        if (rem > 0u) {
            memcpy(last, data + (n_blocks - 1u) * 16u, rem);
        }
        last[rem] = 0x80u;
        xor16(last, k2);
    }
    xor16(state, last);
    if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, state, mac) != 0) {
        goto cleanup;
    }
    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_aes_free(&aes);
    mesh_ct_zeroize(l, sizeof(l));
    mesh_ct_zeroize(k1, sizeof(k1));
    mesh_ct_zeroize(k2, sizeof(k2));
    mesh_ct_zeroize(state, sizeof(state));
    mesh_ct_zeroize(last, sizeof(last));
    return ret;
}

static int aes_cmac_with_xorend(const uint8_t *key, size_t key_len,
                                const uint8_t *pw, size_t pw_len,
                                const uint8_t d[16], uint8_t mac[16])
{
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    uint8_t l[16] = { 0 };
    uint8_t k1[16];
    uint8_t k2[16];
    uint8_t state[16] = { 0 };
    uint8_t last[16] = { 0 };

    if (mbedtls_aes_setkey_enc(&aes, key, (unsigned int)(key_len * 8u)) != 0 ||
        mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, l, l) != 0) {
        goto cleanup;
    }

    memcpy(k1, l, 16u);
    gf128_dbl(k1);
    memcpy(k2, k1, 16u);
    gf128_dbl(k2);

    size_t n_blocks = (pw_len + 15u) / 16u;
    bool complete = ((pw_len % 16u) == 0u);
    size_t xorend_start = pw_len - 16u;

    for (size_t blk = 0; blk < n_blocks; blk++) {
        size_t off = blk * 16u;
        size_t take = pw_len - off;
        if (take > 16u) {
            take = 16u;
        }

        uint8_t block[16];
        memset(block, 0, sizeof(block));
        memcpy(block, pw + off, take);

        /* Apply xorend(pw, d) onto bytes [xorend_start .. pw_len - 1] */
        for (size_t j = 0; j < take; j++) {
            size_t abs_pos = off + j;
            if (abs_pos >= xorend_start) {
                block[j] ^= d[abs_pos - xorend_start];
            }
        }

        if (blk < n_blocks - 1u) {
            xor16(state, block);
            if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, state, state) != 0) {
                goto cleanup;
            }
        } else {
            if (complete) {
                xor16(block, k1);
            } else {
                block[take] = 0x80u;
                xor16(block, k2);
            }
            xor16(state, block);
            if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, state, mac) != 0) {
                goto cleanup;
            }
        }
        mesh_ct_zeroize(block, sizeof(block));
    }

    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_aes_free(&aes);
    mesh_ct_zeroize(l, sizeof(l));
    mesh_ct_zeroize(k1, sizeof(k1));
    mesh_ct_zeroize(k2, sizeof(k2));
    mesh_ct_zeroize(state, sizeof(state));
    mesh_ct_zeroize(last, sizeof(last));
    return ret;
}

static int aes_s2v_with_pw(const uint8_t *key, size_t key_len,
                           size_t num_ad, const uint8_t *const ad_addr[],
                           const size_t *ad_len,
                           const uint8_t *pw, size_t pw_len,
                           uint8_t mac[16])
{
    static const uint8_t zero[16] = { 0 };
    uint8_t d[16];
    uint8_t tmp[16];
    int ret = aes_cmac_128_any(key, key_len, zero, sizeof(zero), d);
    if (ret != MESH_CRYPTO_OK) {
        return ret;
    }

    for (size_t i = 0; i < num_ad; i++) {
        if (ad_len[i] > 0u && !ad_addr[i]) {
            ret = MESH_CRYPTO_ERR_INVALID_ARG;
            goto cleanup;
        }
        ret = aes_cmac_128_any(key, key_len,
                               ad_addr[i] ? ad_addr[i] : zero, ad_len[i], tmp);
        if (ret != MESH_CRYPTO_OK) {
            goto cleanup;
        }
        gf128_dbl(d);
        xor16(d, tmp);
    }

    if (pw_len >= 16u) {
        ret = aes_cmac_with_xorend(key, key_len, pw, pw_len, d, mac);
    } else {
        gf128_dbl(d);
        memset(tmp, 0, sizeof(tmp));
        if (pw_len > 0u) {
            memcpy(tmp, pw, pw_len);
        }
        tmp[pw_len] = 0x80u;
        xor16(d, tmp);
        ret = aes_cmac_128_any(key, key_len, d, sizeof(d), mac);
    }

cleanup:
    mesh_ct_zeroize(d, sizeof(d));
    mesh_ct_zeroize(tmp, sizeof(tmp));
    return ret;
}

static int aes_ctr_crypt(const uint8_t *key, size_t key_len,
                         const uint8_t iv[16],
                         const uint8_t *in, uint8_t *out, size_t len)
{
    if (len == 0u) {
        return MESH_CRYPTO_OK;
    }

    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    uint8_t ctr[16];
    uint8_t stream[16];
    memcpy(ctr, iv, 16u);

    if (mbedtls_aes_setkey_enc(&aes, key, (unsigned int)(key_len * 8u)) != 0) {
        goto cleanup;
    }

    size_t off = 0u;
    while (off < len) {
        if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, ctr, stream) != 0) {
            goto cleanup;
        }
        size_t take = len - off;
        if (take > 16u) {
            take = 16u;
        }
        for (size_t i = 0; i < take; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ stream[i]);
        }
        off += take;

        /* Increment 128-bit big-endian counter */
        for (size_t idx = 16u; idx > 0u; idx--) {
            ctr[idx - 1u]++;
            if (ctr[idx - 1u] != 0u) {
                break;
            }
        }
    }
    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_aes_free(&aes);
    mesh_ct_zeroize(ctr, sizeof(ctr));
    mesh_ct_zeroize(stream, sizeof(stream));
    return ret;
}

int mesh_aes_siv_encrypt(const uint8_t *key, size_t key_len,
                         const uint8_t *pw, size_t pw_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t *out)
{
    if (!key || !out || (!pw && pw_len > 0u) ||
        (key_len != 32u && key_len != 48u && key_len != 64u) ||
        (num_elem > 0u && (!addr || !len))) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    size_t klen = key_len / 2u;
    const uint8_t *k1 = key;
    const uint8_t *k2 = key + klen;
    uint8_t v[16];

    int ret = aes_s2v_with_pw(k1, klen, num_elem, addr, len, pw, pw_len, v);
    if (ret != MESH_CRYPTO_OK) {
        return ret;
    }

    memcpy(out, v, MESH_AES_SIV_IV_LEN);
    /* Clear bits 63 and 31 (bytes 8 and 12 MSB) for CTR IV */
    v[8] &= 0x7Fu;
    v[12] &= 0x7Fu;

    ret = aes_ctr_crypt(k2, klen, v, pw, out + MESH_AES_SIV_IV_LEN, pw_len);
    mesh_ct_zeroize(v, sizeof(v));
    return ret;
}

int mesh_aes_siv_decrypt(const uint8_t *key, size_t key_len,
                         const uint8_t *iv_crypt, size_t iv_crypt_len,
                         size_t num_elem, const uint8_t *const addr[],
                         const size_t *len, uint8_t *out)
{
    if (!key || !iv_crypt || iv_crypt_len < MESH_AES_SIV_IV_LEN ||
        (key_len != 32u && key_len != 48u && key_len != 64u) ||
        (num_elem > 0u && (!addr || !len))) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    size_t crypt_len = iv_crypt_len - MESH_AES_SIV_IV_LEN;
    if (crypt_len > 0u && !out) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    size_t klen = key_len / 2u;
    const uint8_t *k1 = key;
    const uint8_t *k2 = key + klen;
    uint8_t iv[16];
    uint8_t check[16];

    memcpy(iv, iv_crypt, MESH_AES_SIV_IV_LEN);
    iv[8] &= 0x7Fu;
    iv[12] &= 0x7Fu;

    int ret = aes_ctr_crypt(k2, klen, iv, iv_crypt + MESH_AES_SIV_IV_LEN, out, crypt_len);
    if (ret != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    ret = aes_s2v_with_pw(k1, klen, num_elem, addr, len, out, crypt_len, check);
    if (ret != MESH_CRYPTO_OK) {
        mesh_ct_zeroize(out, crypt_len);
        goto cleanup;
    }

    if (mesh_ct_memcmp(check, iv_crypt, MESH_AES_SIV_IV_LEN) != 0) {
        mesh_ct_zeroize(out, crypt_len);
        ret = MESH_CRYPTO_ERR_AUTH_FAILED;
        goto cleanup;
    }

    ret = MESH_CRYPTO_OK;

cleanup:
    mesh_ct_zeroize(iv, sizeof(iv));
    mesh_ct_zeroize(check, sizeof(check));
    return ret;
}

/* --------------------------------------------------------------------------
 * SAE Dragonfly (Group 19 / NIST P-256)
 * -------------------------------------------------------------------------- */

void mesh_sae_init(mesh_sae_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->state = MESH_SAE_NOTHING;
    ctx->group = MESH_SAE_GROUP_P256;
}

void mesh_sae_clear(mesh_sae_ctx_t *ctx)
{
    if (!ctx) {
        return;
    }
    mesh_ct_zeroize(ctx, sizeof(*ctx));
    ctx->state = MESH_SAE_NOTHING;
    ctx->group = MESH_SAE_GROUP_P256;
}

static void sae_max_min_mac(const uint8_t a[6], const uint8_t b[6], uint8_t out[12])
{
    if (memcmp(a, b, 6u) > 0) {
        memcpy(out, a, 6u);
        memcpy(out + 6, b, 6u);
    } else {
        memcpy(out, b, 6u);
        memcpy(out + 6, a, 6u);
    }
}

/* Compute y^2 = (x^3 - 3x + B) mod P for NIST P-256 */
static int p256_compute_y_sqr(const mbedtls_ecp_group *grp,
                              const mbedtls_mpi *x, mbedtls_mpi *y_sqr)
{
    int ret = -1;
    mbedtls_mpi t1, t2, three;
    mbedtls_mpi_init(&t1);
    mbedtls_mpi_init(&t2);
    mbedtls_mpi_init(&three);

    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&three, 3));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&t1, x, &three, &grp->P, NULL));

    /* a = -3 mod P */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_int(&t2, x, 3));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t2, &t2, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&t1, &t1, &t2));
    if (mbedtls_mpi_cmp_int(&t1, 0) < 0) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&t1, &t1, &grp->P));
    }
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&t1, &t1, &grp->B));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(y_sqr, &t1, &grp->P));

cleanup:
    mbedtls_mpi_free(&t1);
    mbedtls_mpi_free(&t2);
    mbedtls_mpi_free(&three);
    return ret;
}

/* Compute Legendre symbol val^((P-1)/2) mod P (1 = QR, P-1 = QNR, 0 = zero) */
static int p256_legendre(const mbedtls_ecp_group *grp,
                         const mbedtls_mpi *val, const mbedtls_mpi *exp_pm1_d2,
                         mbedtls_mpi *res)
{
    return mbedtls_mpi_exp_mod(res, val, exp_pm1_d2, &grp->P, NULL);
}

static int p256_export_point_xy(const mbedtls_ecp_group *grp,
                                const mbedtls_ecp_point *pt,
                                uint8_t out_xy[64])
{
    uint8_t buf[P256_UNCOMPRESSED_LEN];
    size_t olen = 0u;
    if (mbedtls_ecp_point_write_binary(grp, pt, MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &olen, buf, sizeof(buf)) != 0 ||
        olen != P256_UNCOMPRESSED_LEN || buf[0] != 0x04u) {
        mesh_ct_zeroize(buf, sizeof(buf));
        return -1;
    }
    memcpy(out_xy, buf + 1, 64u);
    mesh_ct_zeroize(buf, sizeof(buf));
    return 0;
}

static int p256_import_point_xy(const mbedtls_ecp_group *grp,
                                const uint8_t xy[64], mbedtls_ecp_point *pt)
{
    uint8_t buf[P256_UNCOMPRESSED_LEN];
    buf[0] = 0x04u;
    memcpy(buf + 1, xy, 64u);
    int rc = mbedtls_ecp_point_read_binary(grp, pt, buf, sizeof(buf));
    mesh_ct_zeroize(buf, sizeof(buf));
    return rc;
}

static int p256_derive_pwe_hp(const mbedtls_ecp_group *grp,
                              const uint8_t own_mac[6],
                              const uint8_t peer_mac[6],
                              const uint8_t *passphrase, size_t passphrase_len,
                              const rng_adapter_t *rng_ad,
                              mbedtls_ecp_point *pwe_out)
{
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    uint8_t stack_stub[128];
    uint8_t stack_tmp[128];
    uint8_t *stub_pw = stack_stub;
    uint8_t *tmp_pw = stack_tmp;
    bool heap_pw = false;

    if (passphrase_len > sizeof(stack_stub)) {
        stub_pw = (uint8_t *)malloc(passphrase_len);
        tmp_pw = (uint8_t *)malloc(passphrase_len);
        heap_pw = true;
        if (!stub_pw || !tmp_pw) {
            goto cleanup;
        }
    }

    if (rng_ad->fn(rng_ad->ctx, stub_pw, passphrase_len) != 0) {
        goto cleanup;
    }

    mbedtls_mpi exp_pm1_d2, exp_pp1_d4, qr, qnr, r, num, x_cand, y_sqr, y, p_minus_y, leg;
    mbedtls_mpi_init(&exp_pm1_d2);
    mbedtls_mpi_init(&exp_pp1_d4);
    mbedtls_mpi_init(&qr);
    mbedtls_mpi_init(&qnr);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&num);
    mbedtls_mpi_init(&x_cand);
    mbedtls_mpi_init(&y_sqr);
    mbedtls_mpi_init(&y);
    mbedtls_mpi_init(&p_minus_y);
    mbedtls_mpi_init(&leg);

    uint8_t prime_bin[P256_BYTES];
    uint8_t one_bin[P256_BYTES] = { 0 };
    one_bin[P256_BYTES - 1u] = 1u;
    uint8_t pm1_bin[P256_BYTES];
    uint8_t qr_bin[P256_BYTES];
    uint8_t qnr_bin[P256_BYTES];
    uint8_t qr_or_qnr_bin[P256_BYTES];
    uint8_t leg_bin[P256_BYTES];
    uint8_t x_bin[P256_BYTES] = { 0 };
    uint8_t x_cand_bin[P256_BYTES];
    uint8_t y1_bin[P256_BYTES];
    uint8_t y2_bin[P256_BYTES];
    uint8_t pwe_xy[64];

    if (mbedtls_mpi_write_binary(&grp->P, prime_bin, P256_BYTES) != 0 ||
        mbedtls_mpi_sub_int(&exp_pm1_d2, &grp->P, 1) != 0 ||
        mbedtls_mpi_write_binary(&exp_pm1_d2, pm1_bin, P256_BYTES) != 0 ||
        mbedtls_mpi_shift_r(&exp_pm1_d2, 1) != 0 ||
        mbedtls_mpi_add_int(&exp_pp1_d4, &grp->P, 1) != 0 ||
        mbedtls_mpi_shift_r(&exp_pp1_d4, 2) != 0) {
        goto cleanup_mpis;
    }

    /* Random QR and QNR for blinding */
    bool have_qr = false, have_qnr = false;
    for (int tries = 0; tries < 128 && (!have_qr || !have_qnr); tries++) {
        mbedtls_mpi cand;
        mbedtls_mpi_init(&cand);
        if (mbedtls_mpi_random(&cand, 2, &grp->P, mbedtls_rng_cb, (void *)rng_ad) == 0 &&
            p256_legendre(grp, &cand, &exp_pm1_d2, &leg) == 0) {
            if (!have_qr && mbedtls_mpi_cmp_int(&leg, 1) == 0) {
                if (mbedtls_mpi_copy(&qr, &cand) == 0) {
                    have_qr = true;
                }
            } else if (!have_qnr && mbedtls_mpi_cmp_int(&leg, 1) != 0 &&
                       mbedtls_mpi_cmp_int(&leg, 0) != 0) {
                if (mbedtls_mpi_copy(&qnr, &cand) == 0) {
                    have_qnr = true;
                }
            }
        }
        mbedtls_mpi_free(&cand);
    }
    if (!have_qr || !have_qnr ||
        mbedtls_mpi_write_binary(&qr, qr_bin, P256_BYTES) != 0 ||
        mbedtls_mpi_write_binary(&qnr, qnr_bin, P256_BYTES) != 0) {
        goto cleanup_mpis;
    }

    uint8_t addrs[12];
    sae_max_min_mac(own_mac, peer_mac, addrs);

    uint8_t counter = 1u;
    const uint8_t *addr[2] = { tmp_pw, &counter };
    const size_t len[2] = { passphrase_len, 1u };

    uint8_t found = 0u;
    uint8_t pwd_seed_odd = 0u;

    for (counter = 1u; counter <= 40u || found == 0u; counter++) {
        if (counter > 200u) {
            goto cleanup_mpis;
        }
        uint8_t pwd_seed[MESH_SHA256_LEN];
        ct_select_bin(found, stub_pw, passphrase, passphrase_len, tmp_pw);
        if (mesh_hmac_sha256_vec(addrs, sizeof(addrs), 2u, addr, len, pwd_seed) != MESH_CRYPTO_OK ||
            mesh_sha256_prf_bits(pwd_seed, sizeof(pwd_seed),
                                 "SAE Hunting and Pecking",
                                 prime_bin, P256_BYTES,
                                 x_cand_bin, P256_BYTES * 8u) != MESH_CRYPTO_OK) {
            mesh_ct_zeroize(pwd_seed, sizeof(pwd_seed));
            goto cleanup_mpis;
        }

        uint8_t in_range = ct_lt_be(x_cand_bin, prime_bin, P256_BYTES);

        if (mbedtls_mpi_read_binary(&x_cand, x_cand_bin, P256_BYTES) != 0 ||
            p256_compute_y_sqr(grp, &x_cand, &y_sqr) != 0 ||
            mbedtls_mpi_random(&r, 1, &grp->P, mbedtls_rng_cb, (void *)rng_ad) != 0 ||
            mbedtls_mpi_mul_mpi(&num, &y_sqr, &r) != 0 ||
            mbedtls_mpi_mod_mpi(&num, &num, &grp->P) != 0 ||
            mbedtls_mpi_mul_mpi(&num, &num, &r) != 0 ||
            mbedtls_mpi_mod_mpi(&num, &num, &grp->P) != 0) {
            mesh_ct_zeroize(pwd_seed, sizeof(pwd_seed));
            goto cleanup_mpis;
        }

        uint8_t r_is_even = ct_eq_u8((uint8_t)mbedtls_mpi_get_bit(&r, 0), 0u);
        ct_select_bin(r_is_even, qnr_bin, qr_bin, P256_BYTES, qr_or_qnr_bin);

        if (mbedtls_mpi_mul_mpi(&num, &y_sqr, &r) != 0 ||
            mbedtls_mpi_mod_mpi(&num, &num, &grp->P) != 0 ||
            mbedtls_mpi_mul_mpi(&num, &num, &r) != 0 ||
            mbedtls_mpi_mod_mpi(&num, &num, &grp->P) != 0 ||
            mbedtls_mpi_read_binary(&x_cand, qr_or_qnr_bin, P256_BYTES) != 0 ||
            mbedtls_mpi_mul_mpi(&num, &num, &x_cand) != 0 ||
            mbedtls_mpi_mod_mpi(&num, &num, &grp->P) != 0 ||
            p256_legendre(grp, &num, &exp_pm1_d2, &leg) != 0 ||
            mbedtls_mpi_write_binary(&leg, leg_bin, P256_BYTES) != 0) {
            mesh_ct_zeroize(pwd_seed, sizeof(pwd_seed));
            goto cleanup_mpis;
        }

        uint8_t is_leg_one = ct_mem_eq(leg_bin, one_bin, P256_BYTES);
        uint8_t is_leg_pm1 = ct_mem_eq(leg_bin, pm1_bin, P256_BYTES);
        uint8_t is_qr = ct_select_u8(r_is_even, is_leg_pm1, is_leg_one);
        uint8_t valid = (uint8_t)(in_range & is_qr);

        ct_select_bin(found, x_bin, x_cand_bin, P256_BYTES, x_bin);
        pwd_seed_odd = ct_select_u8(found, pwd_seed_odd,
                                    (uint8_t)(pwd_seed[MESH_SHA256_LEN - 1u] & 0x01u));
        found |= valid;
        mesh_ct_zeroize(pwd_seed, sizeof(pwd_seed));
    }

    if (mbedtls_mpi_read_binary(&x_cand, x_bin, P256_BYTES) != 0 ||
        p256_compute_y_sqr(grp, &x_cand, &y_sqr) != 0 ||
        mbedtls_mpi_exp_mod(&y, &y_sqr, &exp_pp1_d4, &grp->P, NULL) != 0 ||
        mbedtls_mpi_sub_mpi(&p_minus_y, &grp->P, &y) != 0 ||
        mbedtls_mpi_write_binary(&y, y1_bin, P256_BYTES) != 0 ||
        mbedtls_mpi_write_binary(&p_minus_y, y2_bin, P256_BYTES) != 0) {
        goto cleanup_mpis;
    }

    uint8_t y_lsb = (uint8_t)(y1_bin[P256_BYTES - 1u] & 0x01u);
    uint8_t is_eq = ct_eq_u8(pwd_seed_odd, y_lsb);
    memcpy(pwe_xy, x_bin, P256_BYTES);
    ct_select_bin(is_eq, y1_bin, y2_bin, P256_BYTES, pwe_xy + P256_BYTES);

    if (p256_import_point_xy(grp, pwe_xy, pwe_out) != 0 ||
        mbedtls_ecp_check_pubkey(grp, pwe_out) != 0) {
        goto cleanup_mpis;
    }

    ret = MESH_CRYPTO_OK;

cleanup_mpis:
    mesh_ct_zeroize(x_bin, sizeof(x_bin));
    mesh_ct_zeroize(x_cand_bin, sizeof(x_cand_bin));
    mesh_ct_zeroize(y1_bin, sizeof(y1_bin));
    mesh_ct_zeroize(y2_bin, sizeof(y2_bin));
    mesh_ct_zeroize(pwe_xy, sizeof(pwe_xy));
    mesh_ct_zeroize(qr_or_qnr_bin, sizeof(qr_or_qnr_bin));
    mbedtls_mpi_free(&exp_pm1_d2);
    mbedtls_mpi_free(&exp_pp1_d4);
    mbedtls_mpi_free(&qr);
    mbedtls_mpi_free(&qnr);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&num);
    mbedtls_mpi_free(&x_cand);
    mbedtls_mpi_free(&y_sqr);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&p_minus_y);
    mbedtls_mpi_free(&leg);

cleanup:
    if (stub_pw) {
        mesh_ct_zeroize(stub_pw, passphrase_len);
    }
    if (tmp_pw) {
        mesh_ct_zeroize(tmp_pw, passphrase_len);
    }
    if (heap_pw) {
        free(stub_pw);
        free(tmp_pw);
    }
    return ret;
}

/* SSWU for NIST P-256 (z = -10) per IEEE 802.11-2020 §12.4.4.2.2 */
static int p256_sswu(const mbedtls_ecp_group *grp, const mbedtls_mpi *u,
                     mbedtls_ecp_point *pt_out)
{
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    mbedtls_mpi a, z, u2, t1, t2, m, t, two, three, x1a, x1b, x1, x2, gx1, gx2;
    mbedtls_mpi v, y, pmy, tmp, exp_pm1_d2, exp_pp1_d4;

    mbedtls_mpi_init(&a);
    mbedtls_mpi_init(&z);
    mbedtls_mpi_init(&u2);
    mbedtls_mpi_init(&t1);
    mbedtls_mpi_init(&t2);
    mbedtls_mpi_init(&m);
    mbedtls_mpi_init(&t);
    mbedtls_mpi_init(&two);
    mbedtls_mpi_init(&three);
    mbedtls_mpi_init(&x1a);
    mbedtls_mpi_init(&x1b);
    mbedtls_mpi_init(&x1);
    mbedtls_mpi_init(&x2);
    mbedtls_mpi_init(&gx1);
    mbedtls_mpi_init(&gx2);
    mbedtls_mpi_init(&v);
    mbedtls_mpi_init(&y);
    mbedtls_mpi_init(&pmy);
    mbedtls_mpi_init(&tmp);
    mbedtls_mpi_init(&exp_pm1_d2);
    mbedtls_mpi_init(&exp_pp1_d4);

    uint8_t bin1[P256_BYTES], bin2[P256_BYTES], x_bin[P256_BYTES], pwe_xy[64];
    uint8_t zero_bin[P256_BYTES] = { 0 };
    uint8_t one_bin[P256_BYTES] = { 0 };
    one_bin[P256_BYTES - 1u] = 1u;

    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&two, 2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&three, 3));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&a, &grp->P, 3));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&z, &grp->P, 10));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&exp_pm1_d2, &grp->P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&exp_pm1_d2, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&exp_pp1_d4, &grp->P, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_shift_r(&exp_pp1_d4, 2));

    /* m = z^2 * u^4 + z * u^2 = t1 + t1^2 where t1 = z * u^2 */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&u2, u, u));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&u2, &u2, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&t1, &z, &u2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t1, &t1, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&t2, &t1, &t1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t2, &t2, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_mpi(&m, &t1, &t2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&m, &m, &grp->P));

    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&m, bin1, P256_BYTES));
    uint8_t m_is_zero = ct_mem_eq(bin1, zero_bin, P256_BYTES);

    /* t = m^(p - 2) mod p */
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&t2, &grp->P, &two));
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&t, &m, &t2, &grp->P, NULL));

    /* x1a = b / (z * a) mod p */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&t1, &z, &a));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t1, &t1, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&t1, &t1, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x1a, &grp->B, &t1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x1a, &x1a, &grp->P));

    /* x1b = (-b / a) * (1 + t) mod p */
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&t1, &grp->P, &grp->B));
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&t2, &a, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&t1, &t1, &t2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t1, &t1, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&t2, &t, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t2, &t2, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x1b, &t1, &t2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x1b, &x1b, &grp->P));

    /* x1 = CSEL(m == 0, x1a, x1b) */
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1a, bin1, P256_BYTES));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1b, bin2, P256_BYTES));
    ct_select_bin(m_is_zero, bin1, bin2, P256_BYTES, x_bin);
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&x1, x_bin, P256_BYTES));

    /* gx1 = x1^3 + a*x1 + b mod p */
    MBEDTLS_MPI_CHK(p256_compute_y_sqr(grp, &x1, &gx1));

    /* x2 = z * u^2 * x1 mod p */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&t1, &z, &u2));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&t1, &t1, &grp->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&x2, &t1, &x1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&x2, &x2, &grp->P));

    /* gx2 = x2^3 + a*x2 + b mod p */
    MBEDTLS_MPI_CHK(p256_compute_y_sqr(grp, &x2, &gx2));

    /* is_qr = gx1^((p-1)/2) mod p in {0, 1} */
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&tmp, &gx1, &exp_pm1_d2, &grp->P, NULL));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&tmp, bin1, P256_BYTES));
    uint8_t is_qr = (uint8_t)(ct_mem_eq(bin1, zero_bin, P256_BYTES) |
                              ct_mem_eq(bin1, one_bin, P256_BYTES));

    /* v = CSEL(is_qr, gx1, gx2), x = CSEL(is_qr, x1, x2) */
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&gx1, bin1, P256_BYTES));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&gx2, bin2, P256_BYTES));
    ct_select_bin(is_qr, bin1, bin2, P256_BYTES, x_bin);
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&v, x_bin, P256_BYTES));

    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x1, bin1, P256_BYTES));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&x2, bin2, P256_BYTES));
    ct_select_bin(is_qr, bin1, bin2, P256_BYTES, pwe_xy);

    /* y = v^((p+1)/4) mod p */
    MBEDTLS_MPI_CHK(mbedtls_mpi_exp_mod(&y, &v, &exp_pp1_d4, &grp->P, NULL));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&pmy, &grp->P, &y));

    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(u, bin1, P256_BYTES));
    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&y, bin2, P256_BYTES));
    uint8_t is_lsb_eq = ct_eq_u8((uint8_t)(bin1[P256_BYTES - 1u] & 0x01u),
                                 (uint8_t)(bin2[P256_BYTES - 1u] & 0x01u));

    MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&pmy, bin1, P256_BYTES));
    ct_select_bin(is_lsb_eq, bin2, bin1, P256_BYTES, pwe_xy + P256_BYTES);

    MBEDTLS_MPI_CHK(p256_import_point_xy(grp, pwe_xy, pt_out));
    ret = MESH_CRYPTO_OK;

cleanup:
    mesh_ct_zeroize(bin1, sizeof(bin1));
    mesh_ct_zeroize(bin2, sizeof(bin2));
    mesh_ct_zeroize(x_bin, sizeof(x_bin));
    mesh_ct_zeroize(pwe_xy, sizeof(pwe_xy));
    mbedtls_mpi_free(&a);
    mbedtls_mpi_free(&z);
    mbedtls_mpi_free(&u2);
    mbedtls_mpi_free(&t1);
    mbedtls_mpi_free(&t2);
    mbedtls_mpi_free(&m);
    mbedtls_mpi_free(&t);
    mbedtls_mpi_free(&two);
    mbedtls_mpi_free(&three);
    mbedtls_mpi_free(&x1a);
    mbedtls_mpi_free(&x1b);
    mbedtls_mpi_free(&x1);
    mbedtls_mpi_free(&x2);
    mbedtls_mpi_free(&gx1);
    mbedtls_mpi_free(&gx2);
    mbedtls_mpi_free(&v);
    mbedtls_mpi_free(&y);
    mbedtls_mpi_free(&pmy);
    mbedtls_mpi_free(&tmp);
    mbedtls_mpi_free(&exp_pm1_d2);
    mbedtls_mpi_free(&exp_pp1_d4);
    return ret;
}

static int p256_derive_pwe_h2e(mbedtls_ecp_group *grp,
                               const uint8_t own_mac[6],
                               const uint8_t peer_mac[6],
                               const uint8_t *passphrase, size_t passphrase_len,
                               const uint8_t *mesh_id, size_t mesh_id_len,
                               const rng_adapter_t *rng_ad,
                               mbedtls_ecp_point *pwe_out)
{
    int ret = MESH_CRYPTO_ERR_CRYPTO;
    uint8_t pwd_seed[MESH_SHA256_LEN];
    uint8_t pwd_val[48];
    uint8_t val_hash[MESH_SHA256_LEN];
    uint8_t addrs[12];
    const uint8_t *ikm_addr[1] = { passphrase };
    const size_t ikm_len[1] = { passphrase_len };

    mbedtls_mpi bn, val, r_minus_1, one;
    mbedtls_ecp_point p1, p2, pt;
    mbedtls_mpi_init(&bn);
    mbedtls_mpi_init(&val);
    mbedtls_mpi_init(&r_minus_1);
    mbedtls_mpi_init(&one);
    mbedtls_ecp_point_init(&p1);
    mbedtls_ecp_point_init(&p2);
    mbedtls_ecp_point_init(&pt);

    if (mesh_hkdf_extract(mesh_id, mesh_id_len, 1u, ikm_addr, ikm_len, pwd_seed) != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    static const char label1[] = "SAE Hash to Element u1 P1";
    if (mesh_hkdf_expand(pwd_seed, sizeof(pwd_seed),
                         (const uint8_t *)label1, sizeof(label1) - 1u,
                         pwd_val, sizeof(pwd_val)) != MESH_CRYPTO_OK ||
        mbedtls_mpi_read_binary(&bn, pwd_val, sizeof(pwd_val)) != 0 ||
        mbedtls_mpi_mod_mpi(&bn, &bn, &grp->P) != 0 ||
        p256_sswu(grp, &bn, &p1) != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    static const char label2[] = "SAE Hash to Element u2 P2";
    if (mesh_hkdf_expand(pwd_seed, sizeof(pwd_seed),
                         (const uint8_t *)label2, sizeof(label2) - 1u,
                         pwd_val, sizeof(pwd_val)) != MESH_CRYPTO_OK ||
        mbedtls_mpi_read_binary(&bn, pwd_val, sizeof(pwd_val)) != 0 ||
        mbedtls_mpi_mod_mpi(&bn, &bn, &grp->P) != 0 ||
        p256_sswu(grp, &bn, &p2) != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&one, 1));
    MBEDTLS_MPI_CHK(mbedtls_ecp_muladd(grp, &pt, &one, &p1, &one, &p2));
    if (mbedtls_ecp_is_zero(&pt)) {
        goto cleanup;
    }

    sae_max_min_mac(own_mac, peer_mac, addrs);
    const uint8_t *v_addr[1] = { addrs };
    const size_t v_len[1] = { sizeof(addrs) };
    if (mesh_hkdf_extract(NULL, 0u, 1u, v_addr, v_len, val_hash) != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&val, val_hash, sizeof(val_hash)));
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&r_minus_1, &grp->N, 1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&val, &val, &r_minus_1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_add_int(&val, &val, 1));

    MBEDTLS_MPI_CHK(mbedtls_ecp_mul(grp, pwe_out, &val, &pt,
                                    mbedtls_rng_cb, (void *)rng_ad));
    if (mbedtls_ecp_is_zero(pwe_out) || mbedtls_ecp_check_pubkey(grp, pwe_out) != 0) {
        goto cleanup;
    }

    ret = MESH_CRYPTO_OK;

cleanup:
    mesh_ct_zeroize(pwd_seed, sizeof(pwd_seed));
    mesh_ct_zeroize(pwd_val, sizeof(pwd_val));
    mesh_ct_zeroize(val_hash, sizeof(val_hash));
    mbedtls_mpi_free(&bn);
    mbedtls_mpi_free(&val);
    mbedtls_mpi_free(&r_minus_1);
    mbedtls_mpi_free(&one);
    mbedtls_ecp_point_free(&p1);
    mbedtls_ecp_point_free(&p2);
    mbedtls_ecp_point_free(&pt);
    return ret;
}

static int p256_invert_point(const mbedtls_ecp_group *grp, mbedtls_ecp_point *pt)
{
    uint8_t xy[64];
    mbedtls_mpi y;
    mbedtls_mpi_init(&y);
    int ret = -1;

    if (p256_export_point_xy(grp, pt, xy) != 0) {
        goto cleanup;
    }
    MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&y, xy + P256_BYTES, P256_BYTES));
    if (mbedtls_mpi_cmp_int(&y, 0) != 0) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_mpi(&y, &grp->P, &y));
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&y, xy + P256_BYTES, P256_BYTES));
    }
    ret = p256_import_point_xy(grp, xy, pt);

cleanup:
    mesh_ct_zeroize(xy, sizeof(xy));
    mbedtls_mpi_free(&y);
    return ret;
}

int mesh_sae_prepare_commit(mesh_sae_ctx_t *ctx,
                            const uint8_t own_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                            const uint8_t *passphrase, size_t passphrase_len,
                            const uint8_t *mesh_id, size_t mesh_id_len,
                            bool use_h2e,
                            mesh_rng_fn_t rng, void *rng_ctx,
                            mesh_sae_commit_t *commit_out)
{
    if (!ctx || !own_mac || !peer_mac || !passphrase || passphrase_len == 0u ||
        !rng || (!mesh_id && mesh_id_len > 0u) || mesh_id_len > MESH_ID_MAX_LEN) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    rng_adapter_t rng_ad = { .fn = rng, .ctx = rng_ctx };
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pwe, elem;
    mbedtls_mpi rand_mpi, mask_mpi, scalar_mpi;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pwe);
    mbedtls_ecp_point_init(&elem);
    mbedtls_mpi_init(&rand_mpi);
    mbedtls_mpi_init(&mask_mpi);
    mbedtls_mpi_init(&scalar_mpi);

    int ret = MESH_CRYPTO_ERR_CRYPTO;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }

    if (use_h2e) {
        ret = p256_derive_pwe_h2e(&grp, own_mac, peer_mac,
                                  passphrase, passphrase_len,
                                  mesh_id, mesh_id_len, &rng_ad, &pwe);
    } else {
        ret = p256_derive_pwe_hp(&grp, own_mac, peer_mac,
                                 passphrase, passphrase_len, &rng_ad, &pwe);
    }
    if (ret != MESH_CRYPTO_OK) {
        goto cleanup;
    }

    /* Select 1 < rand, mask < r such that (rand + mask) mod r > 1 */
    bool scalar_ok = false;
    for (int tries = 0; tries < 100; tries++) {
        if (mbedtls_mpi_random(&rand_mpi, 2, &grp.N, mbedtls_rng_cb, &rng_ad) == 0 &&
            mbedtls_mpi_random(&mask_mpi, 2, &grp.N, mbedtls_rng_cb, &rng_ad) == 0 &&
            mbedtls_mpi_add_mpi(&scalar_mpi, &rand_mpi, &mask_mpi) == 0 &&
            mbedtls_mpi_mod_mpi(&scalar_mpi, &scalar_mpi, &grp.N) == 0 &&
            mbedtls_mpi_cmp_int(&scalar_mpi, 1) > 0) {
            scalar_ok = true;
            break;
        }
    }
    if (!scalar_ok) {
        ret = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    /* own_element = -(mask * PWE) */
    if (mbedtls_ecp_mul(&grp, &elem, &mask_mpi, &pwe, mbedtls_rng_cb, &rng_ad) != 0 ||
        p256_invert_point(&grp, &elem) != 0 ||
        mbedtls_ecp_check_pubkey(&grp, &elem) != 0) {
        ret = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    if (p256_export_point_xy(&grp, &pwe, ctx->pwe) != 0 ||
        mbedtls_mpi_write_binary(&rand_mpi, ctx->sae_rand, P256_BYTES) != 0 ||
        mbedtls_mpi_write_binary(&scalar_mpi, ctx->own_scalar, P256_BYTES) != 0 ||
        p256_export_point_xy(&grp, &elem, ctx->own_element) != 0) {
        ret = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    ctx->state = MESH_SAE_COMMITTED;
    ctx->group = MESH_SAE_GROUP_P256;
    ctx->h2e = use_h2e;
    ctx->has_pwe = true;
    ctx->has_commit = true;
    ctx->has_peer_commit = false;
    ctx->has_peer_scalar_accepted = false;
    mesh_ct_zeroize(ctx->peer_scalar_accepted, sizeof(ctx->peer_scalar_accepted));
    ctx->has_keys = false;
    ctx->send_confirm = 0u;
    ctx->peer_rc = 0u;

    if (commit_out) {
        ret = mesh_sae_export_commit(ctx, NULL, 0u, commit_out);
    } else {
        ret = MESH_CRYPTO_OK;
    }

cleanup:
    mbedtls_ecp_group_free(&grp);
    mbedtls_ecp_point_free(&pwe);
    mbedtls_ecp_point_free(&elem);
    mbedtls_mpi_free(&rand_mpi);
    mbedtls_mpi_free(&mask_mpi);
    mbedtls_mpi_free(&scalar_mpi);
    return ret;
}

int mesh_sae_export_commit(const mesh_sae_ctx_t *ctx,
                           const uint8_t *token, size_t token_len,
                           mesh_sae_commit_t *commit_out)
{
    if (!ctx || !commit_out || !ctx->has_commit ||
        (token_len > 0u && (!token || token_len > MESH_SAE_MAX_TOKEN_LEN))) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    memset(commit_out, 0, sizeof(*commit_out));
    commit_out->status_code = ctx->h2e ? MESH_STATUS_SAE_HASH_TO_ELEMENT : MESH_STATUS_SUCCESS;
    commit_out->group = ctx->group;
    commit_out->is_h2e = ctx->h2e;
    commit_out->has_scalar_elem = true;
    memcpy(commit_out->scalar, ctx->own_scalar, MESH_SAE_P256_SCALAR_LEN);
    memcpy(commit_out->element, ctx->own_element, MESH_SAE_P256_ELEMENT_LEN);
    if (token && token_len > 0u) {
        commit_out->has_token = true;
        commit_out->token_len = (uint8_t)token_len;
        memcpy(commit_out->token, token, token_len);
    }
    return MESH_CRYPTO_OK;
}

uint16_t mesh_sae_process_commit(mesh_sae_ctx_t *ctx,
                                 const mesh_sae_commit_t *peer_commit,
                                 mesh_rng_fn_t rng, void *rng_ctx,
                                 int *err_code_out)
{
    int local_err = MESH_CRYPTO_OK;
    uint16_t status = MESH_STATUS_UNSPECIFIED_FAILURE;

    if (!ctx || !peer_commit || !rng) {
        local_err = MESH_CRYPTO_ERR_INVALID_ARG;
        if (err_code_out) {
            *err_code_out = local_err;
        }
        return MESH_STATUS_UNSPECIFIED_FAILURE;
    }

    if (peer_commit->group != MESH_SAE_GROUP_P256) {
        local_err = MESH_CRYPTO_ERR_UNSUPPORTED;
        if (err_code_out) {
            *err_code_out = local_err;
        }
        return MESH_STATUS_UNSUPPORTED_GROUP;
    }

    if (!peer_commit->has_scalar_elem) {
        local_err = MESH_CRYPTO_ERR_INVALID_ARG;
        if (err_code_out) {
            *err_code_out = local_err;
        }
        return MESH_STATUS_UNSPECIFIED_FAILURE;
    }

    if (ctx->state == MESH_SAE_ACCEPTED && ctx->has_peer_scalar_accepted &&
        mesh_ct_memcmp(peer_commit->scalar, ctx->peer_scalar_accepted,
                       MESH_SAE_P256_SCALAR_LEN) == 0) {
        local_err = MESH_CRYPTO_ERR_SILENT_DISCARD;
        if (err_code_out) {
            *err_code_out = local_err;
        }
        return MESH_STATUS_UNSPECIFIED_FAILURE;
    }

    if (ctx->has_commit &&
        mesh_ct_memcmp(peer_commit->scalar, ctx->own_scalar, MESH_SAE_P256_SCALAR_LEN) == 0 &&
        mesh_ct_memcmp(peer_commit->element, ctx->own_element, MESH_SAE_P256_ELEMENT_LEN) == 0) {
        local_err = MESH_CRYPTO_ERR_SILENT_DISCARD;
        if (err_code_out) {
            *err_code_out = local_err;
        }
        return MESH_STATUS_UNSPECIFIED_FAILURE;
    }

    rng_adapter_t rng_ad = { .fn = rng, .ctx = rng_ctx };
    mbedtls_ecp_group grp;
    mbedtls_ecp_point pwe, peer_elem, t_pt, k_pt;
    mbedtls_mpi peer_scalar, own_scalar, rand_mpi, one, sum_scalar;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&pwe);
    mbedtls_ecp_point_init(&peer_elem);
    mbedtls_ecp_point_init(&t_pt);
    mbedtls_ecp_point_init(&k_pt);
    mbedtls_mpi_init(&peer_scalar);
    mbedtls_mpi_init(&own_scalar);
    mbedtls_mpi_init(&rand_mpi);
    mbedtls_mpi_init(&one);
    mbedtls_mpi_init(&sum_scalar);

    uint8_t k_bin[P256_BYTES];
    uint8_t k_xy[64];
    uint8_t keyseed[MESH_SHA256_LEN];
    uint8_t s_sum[P256_BYTES];
    uint8_t keys[MESH_SAE_KEY_LEN * 2u];

    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        local_err = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    /* Validate 1 < peer_scalar < r */
    if (mbedtls_mpi_read_binary(&peer_scalar, peer_commit->scalar, P256_BYTES) != 0 ||
        mbedtls_mpi_cmp_int(&peer_scalar, 1) <= 0 ||
        mbedtls_mpi_cmp_mpi(&peer_scalar, &grp.N) >= 0) {
        local_err = MESH_CRYPTO_ERR_INVALID_ARG;
        goto cleanup;
    }

    /* Validate peer_element coordinates < P and point is on curve & != infinity */
    uint8_t prime_bin[P256_BYTES];
    if (mbedtls_mpi_write_binary(&grp.P, prime_bin, P256_BYTES) != 0 ||
        ct_lt_be(peer_commit->element, prime_bin, P256_BYTES) != 0xFFu ||
        ct_lt_be(peer_commit->element + P256_BYTES, prime_bin, P256_BYTES) != 0xFFu ||
        p256_import_point_xy(&grp, peer_commit->element, &peer_elem) != 0 ||
        mbedtls_ecp_is_zero(&peer_elem) ||
        mbedtls_ecp_check_pubkey(&grp, &peer_elem) != 0) {
        local_err = MESH_CRYPTO_ERR_INVALID_ARG;
        goto cleanup;
    }

    memcpy(ctx->peer_scalar, peer_commit->scalar, MESH_SAE_P256_SCALAR_LEN);
    memcpy(ctx->peer_element, peer_commit->element, MESH_SAE_P256_ELEMENT_LEN);
    ctx->has_peer_commit = true;

    if (!ctx->has_pwe || !ctx->has_commit) {
        status = MESH_STATUS_SUCCESS;
        local_err = MESH_CRYPTO_OK;
        goto cleanup;
    }

    /* K = rand * (peer_scalar * PWE + peer_element) */
    if (p256_import_point_xy(&grp, ctx->pwe, &pwe) != 0 ||
        mbedtls_mpi_read_binary(&rand_mpi, ctx->sae_rand, P256_BYTES) != 0 ||
        mbedtls_mpi_read_binary(&own_scalar, ctx->own_scalar, P256_BYTES) != 0 ||
        mbedtls_mpi_lset(&one, 1) != 0 ||
        mbedtls_ecp_muladd(&grp, &t_pt, &peer_scalar, &pwe, &one, &peer_elem) != 0 ||
        mbedtls_ecp_is_zero(&t_pt) ||
        mbedtls_ecp_mul(&grp, &k_pt, &rand_mpi, &t_pt, mbedtls_rng_cb, &rng_ad) != 0 ||
        mbedtls_ecp_is_zero(&k_pt) ||
        p256_export_point_xy(&grp, &k_pt, k_xy) != 0) {
        local_err = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    memcpy(k_bin, k_xy, P256_BYTES);

    /* keyseed = HMAC-SHA256(0^32, k) */
    static const uint8_t zero_salt[MESH_SHA256_LEN] = { 0 };
    if (mesh_hmac_sha256(zero_salt, sizeof(zero_salt), k_bin, P256_BYTES, keyseed) != MESH_CRYPTO_OK) {
        local_err = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    /* (own_scalar + peer_scalar) mod r */
    if (mbedtls_mpi_add_mpi(&sum_scalar, &own_scalar, &peer_scalar) != 0 ||
        mbedtls_mpi_mod_mpi(&sum_scalar, &sum_scalar, &grp.N) != 0 ||
        mbedtls_mpi_write_binary(&sum_scalar, s_sum, P256_BYTES) != 0) {
        local_err = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    if (mesh_sha256_prf_bits(keyseed, sizeof(keyseed),
                             "SAE KCK and PMK",
                             s_sum, P256_BYTES,
                             keys, sizeof(keys) * 8u) != MESH_CRYPTO_OK) {
        local_err = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }

    memcpy(ctx->kck, keys, MESH_SAE_KEY_LEN);
    memcpy(ctx->pmk, keys + MESH_SAE_KEY_LEN, MESH_SAE_KEY_LEN);
    memcpy(ctx->pmkid, s_sum, MESH_SAE_PMKID_LEN);
    ctx->has_keys = true;

    status = MESH_STATUS_SUCCESS;
    local_err = MESH_CRYPTO_OK;

cleanup:
    mesh_ct_zeroize(k_bin, sizeof(k_bin));
    mesh_ct_zeroize(k_xy, sizeof(k_xy));
    mesh_ct_zeroize(keyseed, sizeof(keyseed));
    mesh_ct_zeroize(s_sum, sizeof(s_sum));
    mesh_ct_zeroize(keys, sizeof(keys));
    mbedtls_ecp_group_free(&grp);
    mbedtls_ecp_point_free(&pwe);
    mbedtls_ecp_point_free(&peer_elem);
    mbedtls_ecp_point_free(&t_pt);
    mbedtls_ecp_point_free(&k_pt);
    mbedtls_mpi_free(&peer_scalar);
    mbedtls_mpi_free(&own_scalar);
    mbedtls_mpi_free(&rand_mpi);
    mbedtls_mpi_free(&one);
    mbedtls_mpi_free(&sum_scalar);
    if (err_code_out) {
        *err_code_out = local_err;
    }
    return status;
}

static int sae_compute_confirm_mac(const uint8_t kck[MESH_SAE_KEY_LEN],
                                   uint16_t send_confirm,
                                   const uint8_t scalar1[32], const uint8_t elem1[64],
                                   const uint8_t scalar2[32], const uint8_t elem2[64],
                                   uint8_t out[MESH_SAE_CONFIRM_LEN])
{
    uint8_t sc_le[2];
    put_le16(sc_le, send_confirm);
    const uint8_t *addr[5] = { sc_le, scalar1, elem1, scalar2, elem2 };
    const size_t len[5] = { 2u, 32u, 64u, 32u, 64u };
    return mesh_hmac_sha256_vec(kck, MESH_SAE_KEY_LEN, 5u, addr, len, out);
}

int mesh_sae_build_confirm(mesh_sae_ctx_t *ctx, bool is_reconfirm,
                           mesh_sae_confirm_t *confirm_out)
{
    if (!ctx || !confirm_out || !ctx->has_keys || !ctx->has_commit || !ctx->has_peer_commit) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    if (is_reconfirm) {
        ctx->send_confirm = 0xFFFFu;
    } else if (ctx->send_confirm < 0xFFFFu) {
        ctx->send_confirm++;
    }

    memset(confirm_out, 0, sizeof(*confirm_out));
    confirm_out->status_code = MESH_STATUS_SUCCESS;
    confirm_out->send_confirm = ctx->send_confirm;

    int ret = sae_compute_confirm_mac(ctx->kck, ctx->send_confirm,
                                      ctx->own_scalar, ctx->own_element,
                                      ctx->peer_scalar, ctx->peer_element,
                                      confirm_out->confirm);
    if (ret == MESH_CRYPTO_OK && ctx->state != MESH_SAE_ACCEPTED) {
        ctx->state = MESH_SAE_CONFIRMED;
    }
    return ret;
}

int mesh_sae_verify_confirm(mesh_sae_ctx_t *ctx,
                            const mesh_sae_confirm_t *peer_confirm)
{
    if (!ctx || !peer_confirm || !ctx->has_keys || !ctx->has_commit || !ctx->has_peer_commit) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    if (peer_confirm->status_code != MESH_STATUS_SUCCESS) {
        return MESH_CRYPTO_ERR_AUTH_FAILED;
    }

    if (ctx->state == MESH_SAE_ACCEPTED) {
        if (ctx->peer_rc == 0xFFFFu || peer_confirm->send_confirm <= ctx->peer_rc) {
            return MESH_CRYPTO_ERR_REPLAY;
        }
    }

    uint8_t verifier[MESH_SAE_CONFIRM_LEN];
    int ret = sae_compute_confirm_mac(ctx->kck, peer_confirm->send_confirm,
                                      ctx->peer_scalar, ctx->peer_element,
                                      ctx->own_scalar, ctx->own_element,
                                      verifier);
    if (ret != MESH_CRYPTO_OK) {
        mesh_ct_zeroize(verifier, sizeof(verifier));
        return ret;
    }

    if (mesh_ct_memcmp(verifier, peer_confirm->confirm, MESH_SAE_CONFIRM_LEN) != 0) {
        mesh_ct_zeroize(verifier, sizeof(verifier));
        return MESH_CRYPTO_ERR_AUTH_FAILED;
    }

    mesh_ct_zeroize(verifier, sizeof(verifier));
    ctx->peer_rc = peer_confirm->send_confirm;
    if (ctx->state != MESH_SAE_ACCEPTED) {
        ctx->state = MESH_SAE_ACCEPTED;
        memcpy(ctx->peer_scalar_accepted, ctx->peer_scalar, MESH_SAE_P256_SCALAR_LEN);
        ctx->has_peer_scalar_accepted = true;
    }
    return MESH_CRYPTO_OK;
}

/* --------------------------------------------------------------------------
 * AMPE Key Derivation (IEEE 802.11-2020 §12.11.4)
 * -------------------------------------------------------------------------- */

int mesh_ampe_derive_aek(const uint8_t pmk[MESH_SAE_KEY_LEN],
                         const uint8_t local_mac[MESH_MAC_ADDR_LEN],
                         const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                         uint8_t aek_out[MESH_AMPE_AEK_LEN])
{
    if (!pmk || !local_mac || !peer_mac || !aek_out) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    /* IEEE 802.11-2020 §12.11.4:
     * AEK = KDF-256(PMK, "AEK Derivation", Selected AKM Suite || min(MAC) || max(MAC)) */
    uint8_t ctx_buf[4u + MESH_MAC_ADDR_LEN * 2u];
    ctx_buf[0] = (uint8_t)((MESH_AKM_SAE >> 24) & 0xFFu);
    ctx_buf[1] = (uint8_t)((MESH_AKM_SAE >> 16) & 0xFFu);
    ctx_buf[2] = (uint8_t)((MESH_AKM_SAE >> 8) & 0xFFu);
    ctx_buf[3] = (uint8_t)(MESH_AKM_SAE & 0xFFu);

    if (memcmp(local_mac, peer_mac, MESH_MAC_ADDR_LEN) < 0) {
        memcpy(ctx_buf + 4u, local_mac, MESH_MAC_ADDR_LEN);
        memcpy(ctx_buf + 4u + MESH_MAC_ADDR_LEN, peer_mac, MESH_MAC_ADDR_LEN);
    } else {
        memcpy(ctx_buf + 4u, peer_mac, MESH_MAC_ADDR_LEN);
        memcpy(ctx_buf + 4u + MESH_MAC_ADDR_LEN, local_mac, MESH_MAC_ADDR_LEN);
    }

    int ret = mesh_sha256_prf_bits(pmk, MESH_SAE_KEY_LEN,
                                   "AEK Derivation",
                                   ctx_buf, sizeof(ctx_buf),
                                   aek_out, MESH_AMPE_AEK_LEN * 8u);
    mesh_ct_zeroize(ctx_buf, sizeof(ctx_buf));
    return ret;
}

int mesh_ampe_derive_mtk(const uint8_t pmk[MESH_SAE_KEY_LEN],
                         const uint8_t local_nonce[MESH_NONCE_LEN],
                         const uint8_t peer_nonce[MESH_NONCE_LEN],
                         uint16_t local_link_id,
                         uint16_t peer_link_id,
                         const uint8_t local_mac[MESH_MAC_ADDR_LEN],
                         const uint8_t peer_mac[MESH_MAC_ADDR_LEN],
                         uint8_t mtk_out[MESH_AMPE_MTK_LEN])
{
    if (!pmk || !local_nonce || !peer_nonce || !local_mac || !peer_mac || !mtk_out) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    /* IEEE 802.11-2020 §12.11.4:
     * MTK = KDF-Hash-Length(PMK, "Temporal Key Derivation",
     *       min(localNonce, peerNonce) || max(localNonce, peerNonce) ||
     *       min(localLinkID, peerLinkID) || max(localLinkID, peerLinkID) ||
     *       Selected AKM Suite || min(localMAC, peerMAC) || max(localMAC, peerMAC)) */
    uint8_t ctx_buf[MESH_NONCE_LEN * 2u + 4u + 4u + MESH_MAC_ADDR_LEN * 2u];
    uint8_t *p = ctx_buf;

    /* min(Nonce) || max(Nonce) */
    if (memcmp(local_nonce, peer_nonce, MESH_NONCE_LEN) < 0) {
        memcpy(p, local_nonce, MESH_NONCE_LEN);
        p += MESH_NONCE_LEN;
        memcpy(p, peer_nonce, MESH_NONCE_LEN);
        p += MESH_NONCE_LEN;
    } else {
        memcpy(p, peer_nonce, MESH_NONCE_LEN);
        p += MESH_NONCE_LEN;
        memcpy(p, local_nonce, MESH_NONCE_LEN);
        p += MESH_NONCE_LEN;
    }

    /* min(LinkID) || max(LinkID) in 2-byte LE */
    uint16_t min_id = (local_link_id < peer_link_id) ? local_link_id : peer_link_id;
    uint16_t max_id = (local_link_id < peer_link_id) ? peer_link_id : local_link_id;
    put_le16(p, min_id);
    p += 2;
    put_le16(p, max_id);
    p += 2;

    /* Selected AKM Suite: SAE (00-0F-AC-08) */
    *p++ = (uint8_t)((MESH_AKM_SAE >> 24) & 0xFFu);
    *p++ = (uint8_t)((MESH_AKM_SAE >> 16) & 0xFFu);
    *p++ = (uint8_t)((MESH_AKM_SAE >> 8) & 0xFFu);
    *p++ = (uint8_t)(MESH_AKM_SAE & 0xFFu);

    /* min(MAC) || max(MAC) */
    if (memcmp(local_mac, peer_mac, MESH_MAC_ADDR_LEN) < 0) {
        memcpy(p, local_mac, MESH_MAC_ADDR_LEN);
        p += MESH_MAC_ADDR_LEN;
        memcpy(p, peer_mac, MESH_MAC_ADDR_LEN);
    } else {
        memcpy(p, peer_mac, MESH_MAC_ADDR_LEN);
        p += MESH_MAC_ADDR_LEN;
        memcpy(p, local_mac, MESH_MAC_ADDR_LEN);
    }

    int ret = mesh_sha256_prf_bits(pmk, MESH_SAE_KEY_LEN,
                                   "Temporal Key Derivation",
                                   ctx_buf, sizeof(ctx_buf),
                                   mtk_out, MESH_AMPE_MTK_LEN * 8u);
    mesh_ct_zeroize(ctx_buf, sizeof(ctx_buf));
    return ret;
}

/* --------------------------------------------------------------------------
 * CCMP-128 (AES-CCM) & BIP-CMAC-128
 * -------------------------------------------------------------------------- */

int mesh_ccmp_build_aad(const uint8_t *hdr, size_t hdr_len,
                        uint8_t aad_out[MESH_CCMP_AAD_MAX_LEN],
                        size_t *aad_len_out)
{
    if (!hdr || !aad_out || !aad_len_out || hdr_len < 24u) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    mesh_mac_hdr_t mh;
    size_t parsed_len = 0u;
    if (!mesh_frame_parse_hdr(hdr, hdr_len, &mh, &parsed_len) || parsed_len != hdr_len) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    size_t pos = 0u;
    /* FC byte 0: mask subtype bits 4..6 for Data frames; preserve for Mgmt */
    aad_out[pos++] = (mh.type == MESH_FC_TYPE_DATA) ? (uint8_t)(hdr[0] & 0x8Fu) : hdr[0];
    /* FC byte 1: preserve ToDS, FromDS, MoreFrag; mask Retry/PwrMgmt/MoreData/Order=0; Protected=1 */
    aad_out[pos++] = (uint8_t)((hdr[1] & 0x47u) | 0x40u);

    /* A1, A2, A3 */
    memcpy(aad_out + pos, hdr + 4, 18u);
    pos += 18u;

    /* Sequence Control: preserve FragNum (bits 0..3), mask SeqNum = 0 */
    aad_out[pos++] = (uint8_t)(hdr[22] & 0x0Fu);
    aad_out[pos++] = 0x00u;

    /* A4 if ToDS && FromDS */
    size_t offset = 24u;
    if (mh.has_addr4) {
        memcpy(aad_out + pos, hdr + offset, MESH_MAC_ADDR_LEN);
        pos += MESH_MAC_ADDR_LEN;
        offset += MESH_MAC_ADDR_LEN;
    }

    /* QoS Control masked to 0x000F (TID only) if QoS frame */
    if (mh.has_qos) {
        aad_out[pos++] = (uint8_t)(hdr[offset] & 0x0Fu);
        aad_out[pos++] = 0x00u;
    }

    *aad_len_out = pos;
    return MESH_CRYPTO_OK;
}

int mesh_ccmp_build_nonce(uint8_t priority, bool is_mgmt,
                          const uint8_t a2[MESH_MAC_ADDR_LEN],
                          uint64_t pn,
                          uint8_t nonce_out[MESH_CCMP_NONCE_LEN])
{
    if (!a2 || !nonce_out) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }
    nonce_out[0] = (uint8_t)((priority & 0x0Fu) | (is_mgmt ? 0x10u : 0x00u));
    memcpy(nonce_out + 1, a2, MESH_MAC_ADDR_LEN);
    nonce_out[7]  = (uint8_t)((pn >> 40) & 0xFFu);
    nonce_out[8]  = (uint8_t)((pn >> 32) & 0xFFu);
    nonce_out[9]  = (uint8_t)((pn >> 24) & 0xFFu);
    nonce_out[10] = (uint8_t)((pn >> 16) & 0xFFu);
    nonce_out[11] = (uint8_t)((pn >> 8) & 0xFFu);
    nonce_out[12] = (uint8_t)(pn & 0xFFu);
    return MESH_CRYPTO_OK;
}

int mesh_ccmp_encrypt_raw(const uint8_t key[MESH_AES_128_KEY_LEN],
                          const uint8_t nonce[MESH_CCMP_NONCE_LEN],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *plain, size_t plain_len,
                          uint8_t *cipher_out, uint8_t mic_out[MESH_CCMP_MIC_LEN])
{
    if (!key || !nonce || !mic_out ||
        (aad_len > 0u && !aad) || (plain_len > 0u && (!plain || !cipher_out))) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int ret = MESH_CRYPTO_ERR_CRYPTO;

    if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key, 128u) != 0) {
        goto cleanup;
    }
    if (mbedtls_ccm_encrypt_and_tag(&ccm, plain_len,
                                    nonce, MESH_CCMP_NONCE_LEN,
                                    aad, aad_len,
                                    plain, cipher_out,
                                    mic_out, MESH_CCMP_MIC_LEN) != 0) {
        goto cleanup;
    }
    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_ccm_free(&ccm);
    return ret;
}

int mesh_ccmp_decrypt_raw(const uint8_t key[MESH_AES_128_KEY_LEN],
                          const uint8_t nonce[MESH_CCMP_NONCE_LEN],
                          const uint8_t *aad, size_t aad_len,
                          const uint8_t *cipher, size_t cipher_len,
                          const uint8_t mic[MESH_CCMP_MIC_LEN],
                          uint8_t *plain_out)
{
    if (!key || !nonce || !mic ||
        (aad_len > 0u && !aad) || (cipher_len > 0u && (!cipher || !plain_out))) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int ret = MESH_CRYPTO_ERR_CRYPTO;

    if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key, 128u) != 0) {
        goto cleanup;
    }
    int rc = mbedtls_ccm_auth_decrypt(&ccm, cipher_len,
                                      nonce, MESH_CCMP_NONCE_LEN,
                                      aad, aad_len,
                                      cipher, plain_out,
                                      mic, MESH_CCMP_MIC_LEN);
    if (rc == MBEDTLS_ERR_CCM_AUTH_FAILED) {
        if (cipher_len > 0u) {
            mesh_ct_zeroize(plain_out, cipher_len);
        }
        ret = MESH_CRYPTO_ERR_AUTH_FAILED;
        goto cleanup;
    } else if (rc != 0) {
        if (cipher_len > 0u) {
            mesh_ct_zeroize(plain_out, cipher_len);
        }
        ret = MESH_CRYPTO_ERR_CRYPTO;
        goto cleanup;
    }
    ret = MESH_CRYPTO_OK;

cleanup:
    mbedtls_ccm_free(&ccm);
    return ret;
}

int mesh_ccmp_encrypt_frame(const uint8_t key[MESH_AES_128_KEY_LEN],
                            uint64_t pn, uint8_t key_id,
                            const uint8_t *hdr, size_t hdr_len,
                            const uint8_t *plain, size_t plain_len,
                            uint8_t *out_frame, size_t out_cap,
                            size_t *out_len)
{
    if (!key || !hdr || !out_frame || !out_len ||
        (plain_len > 0u && !plain) || key_id > 3u) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    mesh_mac_hdr_t mh;
    size_t parsed_len = 0u;
    if (!mesh_frame_parse_hdr(hdr, hdr_len, &mh, &parsed_len) || parsed_len != hdr_len) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    size_t needed = hdr_len + MESH_CCMP_HDR_LEN + plain_len + MESH_CCMP_MIC_LEN;
    if (needed > out_cap) {
        return MESH_CRYPTO_ERR_BUFFER_SMALL;
    }

    uint8_t aad[MESH_CCMP_AAD_MAX_LEN];
    size_t aad_len = 0u;
    if (mesh_ccmp_build_aad(hdr, hdr_len, aad, &aad_len) != MESH_CRYPTO_OK) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    uint8_t prio = mh.has_qos ? (uint8_t)(mh.qos_ctrl & MESH_QOS_TID_MASK) : 0u;
    bool is_mgmt = (mh.type == MESH_FC_TYPE_MGMT);
    uint8_t nonce[MESH_CCMP_NONCE_LEN];
    mesh_ccmp_build_nonce(prio, is_mgmt, mh.addr2, pn, nonce);

    memcpy(out_frame, hdr, hdr_len);
    out_frame[1] |= 0x40u; /* Ensure Protected bit is set */

    if (!mesh_ccmp_write_hdr(out_frame + hdr_len, pn, key_id)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    uint8_t *cipher_dst = out_frame + hdr_len + MESH_CCMP_HDR_LEN;
    uint8_t *mic_dst = cipher_dst + plain_len;

    int ret = mesh_ccmp_encrypt_raw(key, nonce, aad, aad_len,
                                    plain, plain_len, cipher_dst, mic_dst);
    mesh_ct_zeroize(aad, sizeof(aad));
    mesh_ct_zeroize(nonce, sizeof(nonce));
    if (ret == MESH_CRYPTO_OK) {
        *out_len = needed;
    }
    return ret;
}

int mesh_ccmp_decrypt_frame(const uint8_t key[MESH_AES_128_KEY_LEN],
                            uint64_t *last_rx_pn, bool check_replay,
                            const uint8_t *frame, size_t frame_len,
                            uint8_t *plain_out, size_t plain_cap,
                            size_t *plain_len_out,
                            uint64_t *rx_pn_out, uint8_t *key_id_out)
{
    if (!key || !frame || !plain_len_out || (check_replay && !last_rx_pn)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    mesh_mac_hdr_t mh;
    size_t hdr_len = 0u;
    if (!mesh_frame_parse_hdr(frame, frame_len, &mh, &hdr_len) || !mh.protected_frame) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    if (frame_len < hdr_len + MESH_CCMP_HDR_LEN + MESH_CCMP_MIC_LEN) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    uint64_t pn = 0u;
    uint8_t kid = 0u;
    if (!mesh_ccmp_parse_hdr(frame + hdr_len, &pn, &kid)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    if (check_replay && pn <= *last_rx_pn) {
        return MESH_CRYPTO_ERR_REPLAY;
    }

    size_t payload_len = frame_len - hdr_len - MESH_CCMP_HDR_LEN - MESH_CCMP_MIC_LEN;
    if (payload_len > plain_cap || (payload_len > 0u && !plain_out)) {
        return MESH_CRYPTO_ERR_BUFFER_SMALL;
    }

    uint8_t aad[MESH_CCMP_AAD_MAX_LEN];
    size_t aad_len = 0u;
    if (mesh_ccmp_build_aad(frame, hdr_len, aad, &aad_len) != MESH_CRYPTO_OK) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    uint8_t prio = mh.has_qos ? (uint8_t)(mh.qos_ctrl & MESH_QOS_TID_MASK) : 0u;
    bool is_mgmt = (mh.type == MESH_FC_TYPE_MGMT);
    uint8_t nonce[MESH_CCMP_NONCE_LEN];
    mesh_ccmp_build_nonce(prio, is_mgmt, mh.addr2, pn, nonce);

    const uint8_t *cipher = frame + hdr_len + MESH_CCMP_HDR_LEN;
    const uint8_t *mic = cipher + payload_len;

    int ret = mesh_ccmp_decrypt_raw(key, nonce, aad, aad_len,
                                    cipher, payload_len, mic, plain_out);
    mesh_ct_zeroize(aad, sizeof(aad));
    mesh_ct_zeroize(nonce, sizeof(nonce));
    if (ret != MESH_CRYPTO_OK) {
        return ret;
    }

    /* Update replay counter ONLY after decryption & MIC verification succeed */
    if (check_replay && last_rx_pn) {
        *last_rx_pn = pn;
    }
    *plain_len_out = payload_len;
    if (rx_pn_out) {
        *rx_pn_out = pn;
    }
    if (key_id_out) {
        *key_id_out = kid;
    }
    return MESH_CRYPTO_OK;
}

static int bip_compute_mic(const uint8_t igtk[MESH_AES_128_KEY_LEN],
                           const uint8_t *mgmt_frame, size_t frame_len,
                           size_t mmie_frame_offset,
                           uint8_t mic_out[MESH_MMIE_MIC_LEN])
{
    /* MMIE = [ID=76 (1B)][Len=16 (1B)][KeyID (2B)][IPN (6B)][MIC (8B)] = 18 bytes */
    if (!igtk || !mgmt_frame || !mic_out || frame_len < 24u + 18u ||
        mmie_frame_offset < 24u || (mmie_frame_offset + 18u) != frame_len) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    /* IEEE 802.11-2020 §12.5.4.3 BIP AAD (20 bytes):
     * FC[0] | (FC[1] & 0x47) | A1(6) | A2(6) | A3(6) */
    uint8_t aad[20];
    aad[0] = mgmt_frame[0];
    aad[1] = (uint8_t)(mgmt_frame[1] & 0x47u);
    memcpy(aad + 2, mgmt_frame + 4, 18u);

    /* Body up to MMIE MIC field (i.e. body bytes [24 .. mmie_frame_offset + 10)) */
    const uint8_t *body_part = mgmt_frame + 24u;
    size_t body_part_len = (mmie_frame_offset + 10u) - 24u;
    static const uint8_t zero_mic[MESH_MMIE_MIC_LEN] = { 0 };

    const uint8_t *addr[3] = { aad, body_part, zero_mic };
    const size_t len[3] = { sizeof(aad), body_part_len, sizeof(zero_mic) };
    uint8_t full_mac[16];

    int ret = mesh_aes_cmac_128_vec(igtk, 3u, addr, len, full_mac);
    if (ret == MESH_CRYPTO_OK) {
        memcpy(mic_out, full_mac, MESH_MMIE_MIC_LEN);
    }
    mesh_ct_zeroize(full_mac, sizeof(full_mac));
    return ret;
}

int mesh_bip_cmac_128_sign(const uint8_t igtk[MESH_AES_128_KEY_LEN],
                           uint16_t key_id, uint64_t ipn,
                           uint8_t *mgmt_frame, size_t frame_len,
                           size_t mmie_frame_offset)
{
    if (!igtk || !mgmt_frame || (mmie_frame_offset + 18u) != frame_len ||
        mmie_frame_offset < 24u) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    uint8_t *mmie = mgmt_frame + mmie_frame_offset;
    mmie[0] = MESH_EID_MMIE;
    mmie[1] = MESH_MMIE_LEN;
    put_le16(mmie + 2, key_id);
    for (unsigned i = 0; i < 6u; i++) {
        mmie[4u + i] = (uint8_t)((ipn >> (i * 8u)) & 0xFFu);
    }
    memset(mmie + 10, 0, MESH_MMIE_MIC_LEN);

    return bip_compute_mic(igtk, mgmt_frame, frame_len, mmie_frame_offset, mmie + 10);
}

int mesh_bip_cmac_128_verify(const uint8_t igtk[MESH_AES_128_KEY_LEN],
                             uint16_t expected_key_id,
                             uint64_t *last_rx_ipn, bool check_replay,
                             const uint8_t *mgmt_frame, size_t frame_len,
                             size_t mmie_frame_offset)
{
    if (!igtk || !mgmt_frame || (check_replay && !last_rx_ipn) ||
        mmie_frame_offset < 24u || (mmie_frame_offset + 18u) != frame_len) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    const uint8_t *mmie = mgmt_frame + mmie_frame_offset;
    mesh_mmie_ie_t parsed;
    if (mmie[0] != MESH_EID_MMIE || mmie[1] != MESH_MMIE_LEN ||
        !mesh_parse_mmie_ie(mmie + 2, MESH_MMIE_LEN, &parsed)) {
        return MESH_CRYPTO_ERR_INVALID_ARG;
    }

    if (parsed.key_id != expected_key_id) {
        return MESH_CRYPTO_ERR_AUTH_FAILED;
    }

    uint64_t ipn = 0u;
    for (unsigned i = 0; i < 6u; i++) {
        ipn |= ((uint64_t)parsed.ipn[i]) << (i * 8u);
    }

    if (check_replay && ipn <= *last_rx_ipn) {
        return MESH_CRYPTO_ERR_REPLAY;
    }

    uint8_t expected_mic[MESH_MMIE_MIC_LEN];
    int ret = bip_compute_mic(igtk, mgmt_frame, frame_len, mmie_frame_offset, expected_mic);
    if (ret != MESH_CRYPTO_OK) {
        mesh_ct_zeroize(expected_mic, sizeof(expected_mic));
        return ret;
    }

    if (mesh_ct_memcmp(expected_mic, parsed.mic, MESH_MMIE_MIC_LEN) != 0) {
        mesh_ct_zeroize(expected_mic, sizeof(expected_mic));
        return MESH_CRYPTO_ERR_AUTH_FAILED;
    }

    mesh_ct_zeroize(expected_mic, sizeof(expected_mic));
    if (check_replay && last_rx_ipn) {
        *last_rx_ipn = ipn;
    }
    return MESH_CRYPTO_OK;
}
