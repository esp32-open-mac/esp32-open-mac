#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

#[allow(non_camel_case_types, non_snake_case, non_upper_case_globals, dead_code, clippy::all)]
mod sys {
    include!(concat!(env!("OUT_DIR"), "/mbedtls_bindings.rs"));
}

use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;
use sys::*;

const RS_CRYPTO_OK: i32 = 0;
const RS_CRYPTO_ERR_ARG: i32 = -1;
const RS_CRYPTO_ERR_INTERNAL: i32 = -2;
const RS_CRYPTO_ERR_AUTH: i32 = -3;

unsafe fn load_p256_point(
    grp: *const mbedtls_ecp_group,
    pt: *mut mbedtls_ecp_point,
    xy: *const u8,
) -> i32 {
    if grp.is_null() || pt.is_null() || xy.is_null() {
        return -1;
    }
    let mut buf = [0u8; 65];
    buf[0] = 0x04;
    ptr::copy_nonoverlapping(xy, buf.as_mut_ptr().add(1), 64);
    if mbedtls_ecp_point_read_binary(grp, pt, buf.as_ptr(), buf.len()) != 0 {
        return -1;
    }
    if mbedtls_ecp_check_pubkey(grp, pt) != 0 {
        return -1;
    }
    0
}

unsafe fn store_p256_point(
    grp: *const mbedtls_ecp_group,
    pt: *const mbedtls_ecp_point,
    out_xy: *mut u8,
) -> i32 {
    if grp.is_null() || pt.is_null() || out_xy.is_null() || mbedtls_ecp_is_zero(pt as *mut _) != 0 {
        return -1;
    }
    let mut buf = [0u8; 65];
    let mut olen: usize = 0;
    if mbedtls_ecp_point_write_binary(
        grp,
        pt,
        MBEDTLS_ECP_PF_UNCOMPRESSED as core::ffi::c_int,
        &mut olen,
        buf.as_mut_ptr(),
        buf.len(),
    ) != 0
        || olen != 65
        || buf[0] != 0x04
    {
        return -1;
    }
    ptr::copy_nonoverlapping(buf.as_ptr().add(1), out_xy, 64);
    0
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_fill_random(out: *mut u8, len: usize) -> i32 {
    if len == 0 {
        return RS_CRYPTO_OK;
    }
    if out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    const PERS: &[u8] = b"openmac-rs";
    let mut entropy = MaybeUninit::<mbedtls_entropy_context>::uninit();
    let mut ctr_drbg = MaybeUninit::<mbedtls_ctr_drbg_context>::uninit();
    mbedtls_entropy_init(entropy.as_mut_ptr());
    mbedtls_ctr_drbg_init(ctr_drbg.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    if mbedtls_ctr_drbg_seed(
        ctr_drbg.as_mut_ptr(),
        Some(mbedtls_entropy_func),
        entropy.as_mut_ptr() as *mut c_void,
        PERS.as_ptr(),
        PERS.len(),
    ) == 0
    {
        let mut offset = 0usize;
        let max_req = MBEDTLS_CTR_DRBG_MAX_REQUEST as usize;
        let mut ok = true;
        while offset < len {
            let chunk = (len - offset).min(max_req);
            if mbedtls_ctr_drbg_random(
                ctr_drbg.as_mut_ptr() as *mut c_void,
                out.add(offset),
                chunk,
            ) != 0
            {
                ok = false;
                break;
            }
            offset += chunk;
        }
        if ok {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_ctr_drbg_free(ctr_drbg.as_mut_ptr());
    mbedtls_entropy_free(entropy.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_sha256_vec(
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    if out.is_null() || (num_elem > 0 && (addr.is_null() || len.is_null())) {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut ctx = MaybeUninit::<mbedtls_sha256_context>::uninit();
    mbedtls_sha256_init(ctx.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_sha256_starts(ctx.as_mut_ptr(), 0) == 0 {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_sha256_update(ctx.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_sha256_finish(ctx.as_mut_ptr(), out) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_sha256_free(ctx.as_mut_ptr());
    rc
}

unsafe fn hmac_vec_common(
    md_type: mbedtls_md_type_t,
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    if out.is_null()
        || (key.is_null() && key_len > 0)
        || (num_elem > 0 && (addr.is_null() || len.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }
    let md_info = mbedtls_md_info_from_type(md_type);
    if md_info.is_null() {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    static EMPTY_KEY: [u8; 1] = [0];
    let k = if key.is_null() { EMPTY_KEY.as_ptr() } else { key };

    let mut md = MaybeUninit::<mbedtls_md_context_t>::uninit();
    mbedtls_md_init(md.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_md_setup(md.as_mut_ptr(), md_info, 1) == 0
        && mbedtls_md_hmac_starts(md.as_mut_ptr(), k, key_len) == 0
    {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_md_hmac_update(md.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_md_hmac_finish(md.as_mut_ptr(), out) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_md_free(md.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_hmac_sha256_vec(
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    hmac_vec_common(
        mbedtls_md_type_t_MBEDTLS_MD_SHA256,
        key,
        key_len,
        num_elem,
        addr,
        len,
        out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_hmac_sha1_vec(
    key: *const u8,
    key_len: usize,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    out: *mut u8,
) -> i32 {
    hmac_vec_common(
        mbedtls_md_type_t_MBEDTLS_MD_SHA1,
        key,
        key_len,
        num_elem,
        addr,
        len,
        out,
    )
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_pbkdf2_hmac_sha1(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    if (password.is_null() && password_len > 0)
        || (salt.is_null() && salt_len > 0)
        || (out.is_null() && out_len > 0)
        || iterations == 0
    {
        return RS_CRYPTO_ERR_ARG;
    }
    if out_len == 0 {
        return RS_CRYPTO_OK;
    }

    static EMPTY: [u8; 1] = [0];
    let pw = if password.is_null() { EMPTY.as_ptr() } else { password };
    let sl = if salt.is_null() { EMPTY.as_ptr() } else { salt };

    if mbedtls_pkcs5_pbkdf2_hmac_ext(
        mbedtls_md_type_t_MBEDTLS_MD_SHA1,
        pw,
        password_len,
        sl,
        salt_len,
        iterations as core::ffi::c_uint,
        out_len as u32,
        out,
    ) != 0
    {
        return RS_CRYPTO_ERR_INTERNAL;
    }
    RS_CRYPTO_OK
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_aes_cmac_128_vec(
    key: *const u8,
    num_elem: usize,
    addr: *const *const u8,
    len: *const usize,
    mac: *mut u8,
) -> i32 {
    if key.is_null() || mac.is_null() || (num_elem > 0 && (addr.is_null() || len.is_null())) {
        return RS_CRYPTO_ERR_ARG;
    }
    let cipher_info = mbedtls_cipher_info_from_type(mbedtls_cipher_type_t_MBEDTLS_CIPHER_AES_128_ECB);
    if cipher_info.is_null() {
        return RS_CRYPTO_ERR_INTERNAL;
    }

    let mut ctx = MaybeUninit::<mbedtls_cipher_context_t>::uninit();
    mbedtls_cipher_init(ctx.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_cipher_setup(ctx.as_mut_ptr(), cipher_info) == 0
        && mbedtls_cipher_cmac_starts(ctx.as_mut_ptr(), key, 128) == 0
    {
        let mut ok = true;
        for i in 0..num_elem {
            let l = *len.add(i);
            if l > 0 {
                let p = *addr.add(i);
                if p.is_null() {
                    rc = RS_CRYPTO_ERR_ARG;
                    ok = false;
                    break;
                }
                if mbedtls_cipher_cmac_update(ctx.as_mut_ptr(), p, l) != 0 {
                    ok = false;
                    break;
                }
            }
        }
        if ok && mbedtls_cipher_cmac_finish(ctx.as_mut_ptr(), mac) == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_cipher_free(ctx.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_aes_ccm_encrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    plain: *const u8,
    plain_len: usize,
    cipher_out: *mut u8,
    tag_out: *mut u8,
    tag_len: usize,
) -> i32 {
    if key.is_null()
        || nonce.is_null()
        || nonce_len == 0
        || tag_out.is_null()
        || tag_len == 0
        || (aad_len > 0 && aad.is_null())
        || (plain_len > 0 && (plain.is_null() || cipher_out.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut ccm = MaybeUninit::<mbedtls_ccm_context>::uninit();
    mbedtls_ccm_init(ccm.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_ccm_setkey(ccm.as_mut_ptr(), mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES, key, 128) == 0
        && mbedtls_ccm_encrypt_and_tag(
            ccm.as_mut_ptr(),
            plain_len,
            nonce,
            nonce_len,
            aad,
            aad_len,
            plain,
            cipher_out,
            tag_out,
            tag_len,
        ) == 0
    {
        rc = RS_CRYPTO_OK;
    }

    mbedtls_ccm_free(ccm.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_aes_ccm_decrypt(
    key: *const u8,
    nonce: *const u8,
    nonce_len: usize,
    aad: *const u8,
    aad_len: usize,
    cipher: *const u8,
    cipher_len: usize,
    tag: *const u8,
    tag_len: usize,
    plain_out: *mut u8,
) -> i32 {
    if key.is_null()
        || nonce.is_null()
        || nonce_len == 0
        || tag.is_null()
        || tag_len == 0
        || (aad_len > 0 && aad.is_null())
        || (cipher_len > 0 && (cipher.is_null() || plain_out.is_null()))
    {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut ccm = MaybeUninit::<mbedtls_ccm_context>::uninit();
    mbedtls_ccm_init(ccm.as_mut_ptr());
    let mut rc = RS_CRYPTO_ERR_INTERNAL;

    if mbedtls_ccm_setkey(ccm.as_mut_ptr(), mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES, key, 128) == 0 {
        let dec = mbedtls_ccm_auth_decrypt(
            ccm.as_mut_ptr(),
            cipher_len,
            nonce,
            nonce_len,
            aad,
            aad_len,
            cipher,
            plain_out,
            tag,
            tag_len,
        );
        if dec == MBEDTLS_ERR_CCM_AUTH_FAILED {
            rc = RS_CRYPTO_ERR_AUTH;
        } else if dec == 0 {
            rc = RS_CRYPTO_OK;
        }
    }

    mbedtls_ccm_free(ccm.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_scalar_mul(
    scalar: *const u8,
    point_xy: *const u8,
    out_xy: *mut u8,
) -> i32 {
    if scalar.is_null() || out_xy.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    const PERS: &[u8] = b"openmac-ecp";
    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut k = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut p_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut r_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut entropy = MaybeUninit::<mbedtls_entropy_context>::uninit();
    let mut ctr_drbg = MaybeUninit::<mbedtls_ctr_drbg_context>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(k.as_mut_ptr());
    mbedtls_ecp_point_init(p_pt.as_mut_ptr());
    mbedtls_ecp_point_init(r_pt.as_mut_ptr());
    mbedtls_entropy_init(entropy.as_mut_ptr());
    mbedtls_ctr_drbg_init(ctr_drbg.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        let grp_ref = grp.assume_init_ref();
        if mbedtls_mpi_read_binary(k.as_mut_ptr(), scalar, 32) != 0
            || mbedtls_mpi_cmp_int(k.as_ptr(), 1) < 0
            || mbedtls_mpi_cmp_mpi(k.as_ptr(), &grp_ref.N) >= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }

        let base: *const mbedtls_ecp_point = if !point_xy.is_null() {
            if load_p256_point(grp.as_ptr(), p_pt.as_mut_ptr(), point_xy) != 0 {
                rc = RS_CRYPTO_ERR_ARG;
                break 'work;
            }
            p_pt.as_ptr()
        } else {
            &grp_ref.G as *const mbedtls_ecp_point
        };

        if mbedtls_ctr_drbg_seed(
            ctr_drbg.as_mut_ptr(),
            Some(mbedtls_entropy_func),
            entropy.as_mut_ptr() as *mut c_void,
            PERS.as_ptr(),
            PERS.len(),
        ) != 0
        {
            break 'work;
        }
        if mbedtls_ecp_mul(
            grp.as_mut_ptr(),
            r_pt.as_mut_ptr(),
            k.as_ptr(),
            base,
            Some(mbedtls_ctr_drbg_random),
            ctr_drbg.as_mut_ptr() as *mut c_void,
        ) != 0
        {
            break 'work;
        }
        if store_p256_point(grp.as_ptr(), r_pt.as_ptr(), out_xy) != 0 {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_ctr_drbg_free(ctr_drbg.as_mut_ptr());
    mbedtls_entropy_free(entropy.as_mut_ptr());
    mbedtls_ecp_point_free(r_pt.as_mut_ptr());
    mbedtls_ecp_point_free(p_pt.as_mut_ptr());
    mbedtls_mpi_free(k.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_point_add(
    p_xy: *const u8,
    q_xy: *const u8,
    out_xy: *mut u8,
) -> i32 {
    if p_xy.is_null() || q_xy.is_null() || out_xy.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut one = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut p_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut q_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    let mut r_pt = MaybeUninit::<mbedtls_ecp_point>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(one.as_mut_ptr());
    mbedtls_ecp_point_init(p_pt.as_mut_ptr());
    mbedtls_ecp_point_init(q_pt.as_mut_ptr());
    mbedtls_ecp_point_init(r_pt.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        if load_p256_point(grp.as_ptr(), p_pt.as_mut_ptr(), p_xy) != 0
            || load_p256_point(grp.as_ptr(), q_pt.as_mut_ptr(), q_xy) != 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_lset(one.as_mut_ptr(), 1) != 0
            || mbedtls_ecp_muladd(
                grp.as_mut_ptr(),
                r_pt.as_mut_ptr(),
                one.as_ptr(),
                p_pt.as_ptr(),
                one.as_ptr(),
                q_pt.as_ptr(),
            ) != 0
        {
            break 'work;
        }
        if store_p256_point(grp.as_ptr(), r_pt.as_ptr(), out_xy) != 0 {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_ecp_point_free(r_pt.as_mut_ptr());
    mbedtls_ecp_point_free(q_pt.as_mut_ptr());
    mbedtls_ecp_point_free(p_pt.as_mut_ptr());
    mbedtls_mpi_free(one.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_point_is_on_curve(point_xy: *const u8) -> bool {
    if point_xy.is_null() {
        return false;
    }
    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut pt = MaybeUninit::<mbedtls_ecp_point>::uninit();
    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_ecp_point_init(pt.as_mut_ptr());

    let ok = mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) == 0
        && load_p256_point(grp.as_ptr(), pt.as_mut_ptr(), point_xy) == 0;

    mbedtls_ecp_point_free(pt.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    ok
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_p256_solve_y_sq(
    x: *const u8,
    y_sq_out: *mut u8,
    is_qr_out: *mut bool,
    y_sqrt_out: *mut u8,
) -> i32 {
    if x.is_null() || y_sq_out.is_null() || is_qr_out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }

    let mut grp = MaybeUninit::<mbedtls_ecp_group>::uninit();
    let mut x_mpi = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut y2 = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut tmp = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut exp = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut res = MaybeUninit::<mbedtls_mpi>::uninit();

    mbedtls_ecp_group_init(grp.as_mut_ptr());
    mbedtls_mpi_init(x_mpi.as_mut_ptr());
    mbedtls_mpi_init(y2.as_mut_ptr());
    mbedtls_mpi_init(tmp.as_mut_ptr());
    mbedtls_mpi_init(exp.as_mut_ptr());
    mbedtls_mpi_init(res.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    *is_qr_out = false;
    if !y_sqrt_out.is_null() {
        ptr::write_bytes(y_sqrt_out, 0, 32);
    }

    'work: {
        if mbedtls_ecp_group_load(grp.as_mut_ptr(), mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1) != 0 {
            break 'work;
        }
        let grp_ref = grp.assume_init_ref();
        if mbedtls_mpi_read_binary(x_mpi.as_mut_ptr(), x, 32) != 0
            || mbedtls_mpi_cmp_mpi(x_mpi.as_ptr(), &grp_ref.P) >= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }

        if mbedtls_mpi_mul_mpi(tmp.as_mut_ptr(), x_mpi.as_ptr(), x_mpi.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(tmp.as_mut_ptr(), tmp.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_mul_mpi(y2.as_mut_ptr(), tmp.as_ptr(), x_mpi.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_mul_int(tmp.as_mut_ptr(), x_mpi.as_ptr(), 3) != 0
            || mbedtls_mpi_mod_mpi(tmp.as_mut_ptr(), tmp.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_sub_mpi(y2.as_mut_ptr(), y2.as_ptr(), tmp.as_ptr()) != 0
        {
            break 'work;
        }
        if mbedtls_mpi_cmp_int(y2.as_ptr(), 0) < 0
            && mbedtls_mpi_add_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_add_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.B) != 0
            || mbedtls_mpi_mod_mpi(y2.as_mut_ptr(), y2.as_ptr(), &grp_ref.P) != 0
            || mbedtls_mpi_write_binary(y2.as_ptr(), y_sq_out, 32) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_cmp_int(y2.as_ptr(), 0) == 0 {
            *is_qr_out = true;
            rc = RS_CRYPTO_OK;
            break 'work;
        }

        if mbedtls_mpi_sub_int(exp.as_mut_ptr(), &grp_ref.P, 1) != 0
            || mbedtls_mpi_shift_r(exp.as_mut_ptr(), 1) != 0
            || mbedtls_mpi_exp_mod(res.as_mut_ptr(), y2.as_ptr(), exp.as_ptr(), &grp_ref.P, ptr::null_mut()) != 0
        {
            break 'work;
        }

        if mbedtls_mpi_cmp_int(res.as_ptr(), 1) == 0 {
            *is_qr_out = true;
            if !y_sqrt_out.is_null() {
                if mbedtls_mpi_add_int(exp.as_mut_ptr(), &grp_ref.P, 1) != 0
                    || mbedtls_mpi_shift_r(exp.as_mut_ptr(), 2) != 0
                    || mbedtls_mpi_exp_mod(res.as_mut_ptr(), y2.as_ptr(), exp.as_ptr(), &grp_ref.P, ptr::null_mut()) != 0
                    || mbedtls_mpi_write_binary(res.as_ptr(), y_sqrt_out, 32) != 0
                {
                    break 'work;
                }
            }
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(res.as_mut_ptr());
    mbedtls_mpi_free(exp.as_mut_ptr());
    mbedtls_mpi_free(tmp.as_mut_ptr());
    mbedtls_mpi_free(y2.as_mut_ptr());
    mbedtls_mpi_free(x_mpi.as_mut_ptr());
    mbedtls_ecp_group_free(grp.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_mod_add(
    a: *const u8,
    b: *const u8,
    modulus: *const u8,
    out: *mut u8,
) -> i32 {
    if a.is_null() || b.is_null() || modulus.is_null() || out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }
    let mut a_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut b_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut m_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut r_m = MaybeUninit::<mbedtls_mpi>::uninit();
    mbedtls_mpi_init(a_m.as_mut_ptr());
    mbedtls_mpi_init(b_m.as_mut_ptr());
    mbedtls_mpi_init(m_m.as_mut_ptr());
    mbedtls_mpi_init(r_m.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_mpi_read_binary(a_m.as_mut_ptr(), a, 32) != 0
            || mbedtls_mpi_read_binary(b_m.as_mut_ptr(), b, 32) != 0
            || mbedtls_mpi_read_binary(m_m.as_mut_ptr(), modulus, 32) != 0
            || mbedtls_mpi_cmp_int(m_m.as_ptr(), 0) <= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_add_mpi(r_m.as_mut_ptr(), a_m.as_ptr(), b_m.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(r_m.as_mut_ptr(), r_m.as_ptr(), m_m.as_ptr()) != 0
            || mbedtls_mpi_write_binary(r_m.as_ptr(), out, 32) != 0
        {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(r_m.as_mut_ptr());
    mbedtls_mpi_free(m_m.as_mut_ptr());
    mbedtls_mpi_free(b_m.as_mut_ptr());
    mbedtls_mpi_free(a_m.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_mod_mul(
    a: *const u8,
    b: *const u8,
    modulus: *const u8,
    out: *mut u8,
) -> i32 {
    if a.is_null() || b.is_null() || modulus.is_null() || out.is_null() {
        return RS_CRYPTO_ERR_ARG;
    }
    let mut a_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut b_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut m_m = MaybeUninit::<mbedtls_mpi>::uninit();
    let mut r_m = MaybeUninit::<mbedtls_mpi>::uninit();
    mbedtls_mpi_init(a_m.as_mut_ptr());
    mbedtls_mpi_init(b_m.as_mut_ptr());
    mbedtls_mpi_init(m_m.as_mut_ptr());
    mbedtls_mpi_init(r_m.as_mut_ptr());

    let mut rc = RS_CRYPTO_ERR_INTERNAL;
    'work: {
        if mbedtls_mpi_read_binary(a_m.as_mut_ptr(), a, 32) != 0
            || mbedtls_mpi_read_binary(b_m.as_mut_ptr(), b, 32) != 0
            || mbedtls_mpi_read_binary(m_m.as_mut_ptr(), modulus, 32) != 0
            || mbedtls_mpi_cmp_int(m_m.as_ptr(), 0) <= 0
        {
            rc = RS_CRYPTO_ERR_ARG;
            break 'work;
        }
        if mbedtls_mpi_mul_mpi(r_m.as_mut_ptr(), a_m.as_ptr(), b_m.as_ptr()) != 0
            || mbedtls_mpi_mod_mpi(r_m.as_mut_ptr(), r_m.as_ptr(), m_m.as_ptr()) != 0
            || mbedtls_mpi_write_binary(r_m.as_ptr(), out, 32) != 0
        {
            break 'work;
        }
        rc = RS_CRYPTO_OK;
    }

    mbedtls_mpi_free(r_m.as_mut_ptr());
    mbedtls_mpi_free(m_m.as_mut_ptr());
    mbedtls_mpi_free(b_m.as_mut_ptr());
    mbedtls_mpi_free(a_m.as_mut_ptr());
    rc
}

#[no_mangle]
pub unsafe extern "C" fn rs_crypto_zeroize(buf: *mut c_void, len: usize) {
    if !buf.is_null() && len > 0 {
        mbedtls_platform_zeroize(buf, len);
    }
}
