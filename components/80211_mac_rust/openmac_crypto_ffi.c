#include "openmac_crypto_ffi.h"

#include <string.h>

#include "mbedtls/aes.h"
#include "mbedtls/bignum.h"
#include "mbedtls/ccm.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#define RS_CRYPTO_OK           0
#define RS_CRYPTO_ERR_ARG     -1
#define RS_CRYPTO_ERR_INTERNAL -2
#define RS_CRYPTO_ERR_AUTH    -3

static int load_p256_point(const mbedtls_ecp_group* grp, mbedtls_ecp_point* pt, const uint8_t xy[64]) {
    if (!grp || !pt || !xy) {
        return -1;
    }
    uint8_t buf[65];
    buf[0] = 0x04u;
    memcpy(buf + 1, xy, 64u);
    if (mbedtls_ecp_point_read_binary(grp, pt, buf, sizeof(buf)) != 0) {
        return -1;
    }
    if (mbedtls_ecp_check_pubkey(grp, pt) != 0) {
        return -1;
    }
    return 0;
}

static int store_p256_point(const mbedtls_ecp_group* grp, const mbedtls_ecp_point* pt, uint8_t out_xy[64]) {
    if (!grp || !pt || !out_xy || mbedtls_ecp_is_zero((mbedtls_ecp_point*)pt)) {
        return -1;
    }
    uint8_t buf[65];
    size_t olen = 0u;
    if (mbedtls_ecp_point_write_binary(grp, pt, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, buf, sizeof(buf)) != 0 ||
        olen != 65u || buf[0] != 0x04u) {
        return -1;
    }
    memcpy(out_xy, buf + 1, 64u);
    return 0;
}

int32_t rs_crypto_fill_random(uint8_t* out, size_t len) {
    if (len == 0u) {
        return RS_CRYPTO_OK;
    }
    if (!out) {
        return RS_CRYPTO_ERR_ARG;
    }

    static const uint8_t pers[] = "openmac-rs";
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, pers, sizeof(pers) - 1u) != 0) {
        goto cleanup;
    }

    size_t offset = 0u;
    while (offset < len) {
        size_t chunk = len - offset;
        if (chunk > MBEDTLS_CTR_DRBG_MAX_REQUEST) {
            chunk = MBEDTLS_CTR_DRBG_MAX_REQUEST;
        }
        if (mbedtls_ctr_drbg_random(&ctr_drbg, out + offset, chunk) != 0) {
            goto cleanup;
        }
        offset += chunk;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    return rc;
}

int32_t rs_crypto_sha256_vec(size_t num_elem,
                             const uint8_t* const* addr,
                             const size_t* len,
                             uint8_t out[32]) {
    if (!out || (num_elem > 0u && (!addr || !len))) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    int32_t rc = RS_CRYPTO_ERR_INTERNAL;

    if (mbedtls_sha256_starts(&ctx, 0) != 0) {
        goto cleanup;
    }
    for (size_t i = 0; i < num_elem; i++) {
        if (len[i] > 0u) {
            if (!addr[i]) {
                rc = RS_CRYPTO_ERR_ARG;
                goto cleanup;
            }
            if (mbedtls_sha256_update(&ctx, addr[i], len[i]) != 0) {
                goto cleanup;
            }
        }
    }
    if (mbedtls_sha256_finish(&ctx, out) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_sha256_free(&ctx);
    return rc;
}

static int32_t hmac_vec_common(mbedtls_md_type_t md_type,
                               const uint8_t* key,
                               size_t key_len,
                               size_t num_elem,
                               const uint8_t* const* addr,
                               const size_t* len,
                               uint8_t* out) {
    if (!out || (!key && key_len > 0u) || (num_elem > 0u && (!addr || !len))) {
        return RS_CRYPTO_ERR_ARG;
    }
    const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(md_type);
    if (!md_info) {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    static const uint8_t empty_key[1] = {0};
    const uint8_t* k = (key != NULL) ? key : empty_key;

    mbedtls_md_context_t md;
    mbedtls_md_init(&md);
    int32_t rc = RS_CRYPTO_ERR_INTERNAL;

    if (mbedtls_md_setup(&md, md_info, 1) != 0 ||
        mbedtls_md_hmac_starts(&md, k, key_len) != 0) {
        goto cleanup;
    }
    for (size_t i = 0; i < num_elem; i++) {
        if (len[i] > 0u) {
            if (!addr[i]) {
                rc = RS_CRYPTO_ERR_ARG;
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
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_md_free(&md);
    return rc;
}

int32_t rs_crypto_hmac_sha256_vec(const uint8_t* key,
                                  size_t key_len,
                                  size_t num_elem,
                                  const uint8_t* const* addr,
                                  const size_t* len,
                                  uint8_t out[32]) {
    return hmac_vec_common(MBEDTLS_MD_SHA256, key, key_len, num_elem, addr, len, out);
}

int32_t rs_crypto_hmac_sha1_vec(const uint8_t* key,
                                size_t key_len,
                                size_t num_elem,
                                const uint8_t* const* addr,
                                const size_t* len,
                                uint8_t out[20]) {
    return hmac_vec_common(MBEDTLS_MD_SHA1, key, key_len, num_elem, addr, len, out);
}

int32_t rs_crypto_pbkdf2_hmac_sha1(const uint8_t* password,
                                   size_t password_len,
                                   const uint8_t* salt,
                                   size_t salt_len,
                                   uint32_t iterations,
                                   uint8_t* out,
                                   size_t out_len) {
    if ((!password && password_len > 0u) || (!salt && salt_len > 0u) ||
        (!out && out_len > 0u) || iterations == 0u) {
        return RS_CRYPTO_ERR_ARG;
    }
    if (out_len == 0u) {
        return RS_CRYPTO_OK;
    }

    static const uint8_t empty[1] = {0};
    const uint8_t* pw = password ? password : empty;
    const uint8_t* sl = salt ? salt : empty;

    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1, pw, password_len, sl, salt_len,
                                      (unsigned int)iterations, (uint32_t)out_len, out) != 0) {
        return RS_CRYPTO_ERR_INTERNAL;
    }
    return RS_CRYPTO_OK;
}

int32_t rs_crypto_aes_cmac_128_vec(const uint8_t key[16],
                                   size_t num_elem,
                                   const uint8_t* const* addr,
                                   const size_t* len,
                                   uint8_t mac[16]) {
    if (!key || !mac || (num_elem > 0u && (!addr || !len))) {
        return RS_CRYPTO_ERR_ARG;
    }
    const mbedtls_cipher_info_t* cipher_info = mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
    if (!cipher_info) {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    mbedtls_cipher_context_t ctx;
    mbedtls_cipher_init(&ctx);
    int32_t rc = RS_CRYPTO_ERR_INTERNAL;

    if (mbedtls_cipher_setup(&ctx, cipher_info) != 0 ||
        mbedtls_cipher_cmac_starts(&ctx, key, 128u) != 0) {
        goto cleanup;
    }
    for (size_t i = 0; i < num_elem; i++) {
        if (len[i] > 0u) {
            if (!addr[i]) {
                rc = RS_CRYPTO_ERR_ARG;
                goto cleanup;
            }
            if (mbedtls_cipher_cmac_update(&ctx, addr[i], len[i]) != 0) {
                goto cleanup;
            }
        }
    }
    if (mbedtls_cipher_cmac_finish(&ctx, mac) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_cipher_free(&ctx);
    return rc;
}

int32_t rs_crypto_aes_ccm_encrypt(const uint8_t key[16],
                                  const uint8_t* nonce,
                                  size_t nonce_len,
                                  const uint8_t* aad,
                                  size_t aad_len,
                                  const uint8_t* plain,
                                  size_t plain_len,
                                  uint8_t* cipher_out,
                                  uint8_t* tag_out,
                                  size_t tag_len) {
    if (!key || !nonce || nonce_len == 0u || !tag_out || tag_len == 0u ||
        (aad_len > 0u && !aad) || (plain_len > 0u && (!plain || !cipher_out))) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int32_t rc = RS_CRYPTO_ERR_INTERNAL;

    if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key, 128u) != 0) {
        goto cleanup;
    }
    if (mbedtls_ccm_encrypt_and_tag(&ccm, plain_len, nonce, nonce_len,
                                    aad, aad_len, plain, cipher_out,
                                    tag_out, tag_len) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_ccm_free(&ccm);
    return rc;
}

int32_t rs_crypto_aes_ccm_decrypt(const uint8_t key[16],
                                  const uint8_t* nonce,
                                  size_t nonce_len,
                                  const uint8_t* aad,
                                  size_t aad_len,
                                  const uint8_t* cipher,
                                  size_t cipher_len,
                                  const uint8_t* tag,
                                  size_t tag_len,
                                  uint8_t* plain_out) {
    if (!key || !nonce || nonce_len == 0u || !tag || tag_len == 0u ||
        (aad_len > 0u && !aad) || (cipher_len > 0u && (!cipher || !plain_out))) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_ccm_context ccm;
    mbedtls_ccm_init(&ccm);
    int32_t rc = RS_CRYPTO_ERR_INTERNAL;

    if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key, 128u) != 0) {
        goto cleanup;
    }
    int dec = mbedtls_ccm_auth_decrypt(&ccm, cipher_len, nonce, nonce_len,
                                       aad, aad_len, cipher, plain_out,
                                       tag, tag_len);
    if (dec == MBEDTLS_ERR_CCM_AUTH_FAILED) {
        rc = RS_CRYPTO_ERR_AUTH;
        goto cleanup;
    }
    if (dec != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_ccm_free(&ccm);
    return rc;
}

int32_t rs_crypto_p256_scalar_mul(const uint8_t scalar[32],
                                  const uint8_t point_xy[64],
                                  uint8_t out_xy[64]) {
    if (!scalar || !out_xy) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi k;
    mbedtls_ecp_point P;
    mbedtls_ecp_point R;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    static const uint8_t pers[] = "openmac-ecp";

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&k);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&R);
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&ctr_drbg);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&k, scalar, 32) != 0 ||
        mbedtls_mpi_cmp_int(&k, 1) < 0 ||
        mbedtls_mpi_cmp_mpi(&k, &grp.N) >= 0) {
        rc = RS_CRYPTO_ERR_ARG;
        goto cleanup;
    }

    const mbedtls_ecp_point* base = &grp.G;
    if (point_xy != NULL) {
        if (load_p256_point(&grp, &P, point_xy) != 0) {
            rc = RS_CRYPTO_ERR_ARG;
            goto cleanup;
        }
        base = &P;
    }

    if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy, pers, sizeof(pers) - 1u) != 0) {
        goto cleanup;
    }
    if (mbedtls_ecp_mul(&grp, &R, &k, base, mbedtls_ctr_drbg_random, &ctr_drbg) != 0) {
        goto cleanup;
    }
    if (store_p256_point(&grp, &R, out_xy) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_ctr_drbg_free(&ctr_drbg);
    mbedtls_entropy_free(&entropy);
    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&k);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int32_t rs_crypto_p256_point_add(const uint8_t p_xy[64],
                                 const uint8_t q_xy[64],
                                 uint8_t out_xy[64]) {
    if (!p_xy || !q_xy || !out_xy) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi one;
    mbedtls_ecp_point P;
    mbedtls_ecp_point Q;
    mbedtls_ecp_point R;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&one);
    mbedtls_ecp_point_init(&P);
    mbedtls_ecp_point_init(&Q);
    mbedtls_ecp_point_init(&R);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (load_p256_point(&grp, &P, p_xy) != 0 || load_p256_point(&grp, &Q, q_xy) != 0) {
        rc = RS_CRYPTO_ERR_ARG;
        goto cleanup;
    }
    if (mbedtls_mpi_lset(&one, 1) != 0 ||
        mbedtls_ecp_muladd(&grp, &R, &one, &P, &one, &Q) != 0) {
        goto cleanup;
    }
    if (store_p256_point(&grp, &R, out_xy) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_ecp_point_free(&R);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_point_free(&P);
    mbedtls_mpi_free(&one);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

bool rs_crypto_p256_point_is_on_curve(const uint8_t point_xy[64]) {
    if (!point_xy) {
        return false;
    }
    mbedtls_ecp_group grp;
    mbedtls_ecp_point P;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&P);

    bool ok = false;
    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
        load_p256_point(&grp, &P, point_xy) == 0) {
        ok = true;
    }

    mbedtls_ecp_point_free(&P);
    mbedtls_ecp_group_free(&grp);
    return ok;
}

int32_t rs_crypto_p256_solve_y_sq(const uint8_t x[32],
                                  uint8_t y_sq_out[32],
                                  bool* is_qr_out,
                                  uint8_t y_sqrt_out[32]) {
    if (!x || !y_sq_out || !is_qr_out) {
        return RS_CRYPTO_ERR_ARG;
    }

    mbedtls_ecp_group grp;
    mbedtls_mpi X;
    mbedtls_mpi y2;
    mbedtls_mpi tmp;
    mbedtls_mpi exp;
    mbedtls_mpi res;

    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&X);
    mbedtls_mpi_init(&y2);
    mbedtls_mpi_init(&tmp);
    mbedtls_mpi_init(&exp);
    mbedtls_mpi_init(&res);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    *is_qr_out = false;
    if (y_sqrt_out) {
        memset(y_sqrt_out, 0, 32);
    }

    if (mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_SECP256R1) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_read_binary(&X, x, 32) != 0 || mbedtls_mpi_cmp_mpi(&X, &grp.P) >= 0) {
        rc = RS_CRYPTO_ERR_ARG;
        goto cleanup;
    }

    /* P-256 uses a = -3 mod p: y^2 = x^3 - 3x + b (mod p) */
    if (mbedtls_mpi_mul_mpi(&tmp, &X, &X) != 0 || mbedtls_mpi_mod_mpi(&tmp, &tmp, &grp.P) != 0 ||
        mbedtls_mpi_mul_mpi(&y2, &tmp, &X) != 0 || mbedtls_mpi_mod_mpi(&y2, &y2, &grp.P) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_mul_int(&tmp, &X, 3) != 0 || mbedtls_mpi_mod_mpi(&tmp, &tmp, &grp.P) != 0 ||
        mbedtls_mpi_sub_mpi(&y2, &y2, &tmp) != 0) {
        goto cleanup;
    }
    if (mbedtls_mpi_cmp_int(&y2, 0) < 0 && mbedtls_mpi_add_mpi(&y2, &y2, &grp.P) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_add_mpi(&y2, &y2, &grp.B) != 0 || mbedtls_mpi_mod_mpi(&y2, &y2, &grp.P) != 0 ||
        mbedtls_mpi_write_binary(&y2, y_sq_out, 32) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_cmp_int(&y2, 0) == 0) {
        *is_qr_out = true;
        rc = RS_CRYPTO_OK;
        goto cleanup;
    }

    /* Euler's criterion: y2^((p - 1) / 2) mod p == 1 */
    if (mbedtls_mpi_sub_int(&exp, &grp.P, 1) != 0 ||
        mbedtls_mpi_shift_r(&exp, 1) != 0 ||
        mbedtls_mpi_exp_mod(&res, &y2, &exp, &grp.P, NULL) != 0) {
        goto cleanup;
    }

    if (mbedtls_mpi_cmp_int(&res, 1) == 0) {
        *is_qr_out = true;
        if (y_sqrt_out != NULL) {
            /* P-256 prime satisfies p == 3 (mod 4), so sqrt(y2) = y2^((p + 1) / 4) mod p */
            if (mbedtls_mpi_add_int(&exp, &grp.P, 1) != 0 ||
                mbedtls_mpi_shift_r(&exp, 2) != 0 ||
                mbedtls_mpi_exp_mod(&res, &y2, &exp, &grp.P, NULL) != 0 ||
                mbedtls_mpi_write_binary(&res, y_sqrt_out, 32) != 0) {
                goto cleanup;
            }
        }
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_mpi_free(&res);
    mbedtls_mpi_free(&exp);
    mbedtls_mpi_free(&tmp);
    mbedtls_mpi_free(&y2);
    mbedtls_mpi_free(&X);
    mbedtls_ecp_group_free(&grp);
    return rc;
}

int32_t rs_crypto_mod_add(const uint8_t a[32],
                          const uint8_t b[32],
                          const uint8_t modulus[32],
                          uint8_t out[32]) {
    if (!a || !b || !modulus || !out) {
        return RS_CRYPTO_ERR_ARG;
    }
    mbedtls_mpi A, B, M, R;
    mbedtls_mpi_init(&A);
    mbedtls_mpi_init(&B);
    mbedtls_mpi_init(&M);
    mbedtls_mpi_init(&R);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    if (mbedtls_mpi_read_binary(&A, a, 32) != 0 ||
        mbedtls_mpi_read_binary(&B, b, 32) != 0 ||
        mbedtls_mpi_read_binary(&M, modulus, 32) != 0 ||
        mbedtls_mpi_cmp_int(&M, 0) <= 0) {
        rc = RS_CRYPTO_ERR_ARG;
        goto cleanup;
    }
    if (mbedtls_mpi_add_mpi(&R, &A, &B) != 0 ||
        mbedtls_mpi_mod_mpi(&R, &R, &M) != 0 ||
        mbedtls_mpi_write_binary(&R, out, 32) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_mpi_free(&R);
    mbedtls_mpi_free(&M);
    mbedtls_mpi_free(&B);
    mbedtls_mpi_free(&A);
    return rc;
}

int32_t rs_crypto_mod_mul(const uint8_t a[32],
                          const uint8_t b[32],
                          const uint8_t modulus[32],
                          uint8_t out[32]) {
    if (!a || !b || !modulus || !out) {
        return RS_CRYPTO_ERR_ARG;
    }
    mbedtls_mpi A, B, M, R;
    mbedtls_mpi_init(&A);
    mbedtls_mpi_init(&B);
    mbedtls_mpi_init(&M);
    mbedtls_mpi_init(&R);

    int32_t rc = RS_CRYPTO_ERR_INTERNAL;
    if (mbedtls_mpi_read_binary(&A, a, 32) != 0 ||
        mbedtls_mpi_read_binary(&B, b, 32) != 0 ||
        mbedtls_mpi_read_binary(&M, modulus, 32) != 0 ||
        mbedtls_mpi_cmp_int(&M, 0) <= 0) {
        rc = RS_CRYPTO_ERR_ARG;
        goto cleanup;
    }
    if (mbedtls_mpi_mul_mpi(&R, &A, &B) != 0 ||
        mbedtls_mpi_mod_mpi(&R, &R, &M) != 0 ||
        mbedtls_mpi_write_binary(&R, out, 32) != 0) {
        goto cleanup;
    }
    rc = RS_CRYPTO_OK;

cleanup:
    mbedtls_mpi_free(&R);
    mbedtls_mpi_free(&M);
    mbedtls_mpi_free(&B);
    mbedtls_mpi_free(&A);
    return rc;
}

void rs_crypto_zeroize(void* buf, size_t len) {
    if (buf && len > 0u) {
        mbedtls_platform_zeroize(buf, len);
    }
}
