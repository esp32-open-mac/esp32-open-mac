#include "mesh_frame.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
#define ASSERT_EQ_U(a, b)                                                      \
    do {                                                                       \
        uint64_t _va = (uint64_t)(a);                                          \
        uint64_t _vb = (uint64_t)(b);                                          \
        if (_va != _vb) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n",            \
                    __FILE__, __LINE__, #a, (unsigned long long)_va,           \
                    #b, (unsigned long long)_vb);                              \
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

static const uint8_t MAC_A[MESH_MAC_ADDR_LEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x01};
static const uint8_t MAC_B[MESH_MAC_ADDR_LEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x02};
static const uint8_t MAC_C[MESH_MAC_ADDR_LEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x03};
static const uint8_t MAC_D[MESH_MAC_ADDR_LEN] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x04};
static const uint8_t MAC_BCAST[MESH_MAC_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

static void test_buf_primitives_and_bounds(void)
{
    uint8_t raw[32];
    mesh_buf_t wb;
    mesh_buf_init_write(&wb, raw, sizeof(raw));

    ASSERT_EQ_U(mesh_buf_remaining(&wb), sizeof(raw));
    ASSERT_TRUE(mesh_buf_write_u8(&wb, 0xA5u));
    ASSERT_TRUE(mesh_buf_write_le16(&wb, 0x1234u));
    ASSERT_TRUE(mesh_buf_write_be16(&wb, 0x5678u));
    ASSERT_TRUE(mesh_buf_write_le32(&wb, 0x9ABCDEF0u));
    ASSERT_TRUE(mesh_buf_write_be32(&wb, 0x0F1E2D3Cu));
    ASSERT_TRUE(mesh_buf_write_le64(&wb, 0x0102030405060708ULL));
    ASSERT_TRUE(mesh_buf_write_zeros(&wb, 3u));
    const uint8_t tail[4] = {0xDEu, 0xADu, 0xBEu, 0xEFu};
    ASSERT_TRUE(mesh_buf_write_bytes(&wb, tail, sizeof(tail)));
    ASSERT_EQ_U(wb.len, 28u);
    ASSERT_EQ_U(mesh_buf_remaining(&wb), 4u);
    ASSERT_FALSE(wb.err);

    /* Overflow check must set sticky error */
    ASSERT_FALSE(mesh_buf_write_le64(&wb, 0ULL));
    ASSERT_TRUE(wb.err);
    ASSERT_FALSE(mesh_buf_write_u8(&wb, 0x00u));
    ASSERT_EQ_U(mesh_buf_remaining(&wb), 0u);

    mesh_buf_t rb;
    mesh_buf_init_read(&rb, raw, 28u);
    uint8_t u8v = 0;
    uint16_t u16v = 0;
    uint32_t u32v = 0;
    uint64_t u64v = 0;
    uint8_t out_tail[4] = {0};

    ASSERT_TRUE(mesh_buf_read_u8(&rb, &u8v));
    ASSERT_EQ_U(u8v, 0xA5u);
    ASSERT_TRUE(mesh_buf_read_le16(&rb, &u16v));
    ASSERT_EQ_U(u16v, 0x1234u);
    ASSERT_TRUE(mesh_buf_read_be16(&rb, &u16v));
    ASSERT_EQ_U(u16v, 0x5678u);
    ASSERT_TRUE(mesh_buf_read_le32(&rb, &u32v));
    ASSERT_EQ_U(u32v, 0x9ABCDEF0u);
    ASSERT_TRUE(mesh_buf_read_be32(&rb, &u32v));
    ASSERT_EQ_U(u32v, 0x0F1E2D3Cu);
    ASSERT_TRUE(mesh_buf_read_le64(&rb, &u64v));
    ASSERT_EQ_U(u64v, 0x0102030405060708ULL);
    ASSERT_TRUE(mesh_buf_skip(&rb, 3u));
    ASSERT_TRUE(mesh_buf_read_bytes(&rb, out_tail, sizeof(out_tail)));
    ASSERT_MEM_EQ(out_tail, tail, sizeof(tail));
    ASSERT_EQ_U(mesh_buf_remaining(&rb), 0u);

    /* Read past end must fail cleanly */
    ASSERT_FALSE(mesh_buf_read_u8(&rb, &u8v));
    ASSERT_TRUE(rb.err);

    /* NULL data with non-zero len must flag error */
    mesh_buf_init_read(&rb, NULL, 5u);
    ASSERT_TRUE(rb.err);
    ASSERT_FALSE(mesh_buf_read_u8(&rb, &u8v));
    mesh_buf_init_write(&wb, NULL, 5u);
    ASSERT_TRUE(wb.err);
    ASSERT_FALSE(mesh_buf_write_u8(&wb, 1u));
}

static void test_mac_headers_3addr_4addr_qos(void)
{
    uint8_t buf[64];
    mesh_buf_t b;

    /* 3-address Mgmt header (24 bytes) */
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.frame_control = mesh_fc_make(MESH_FC_TYPE_MGMT, MESH_FC_STYPE_BEACON, 0u);
    hdr.duration = 0x002Cu;
    memcpy(hdr.addr1, MAC_BCAST, 6);
    memcpy(hdr.addr2, MAC_A, 6);
    memcpy(hdr.addr3, MAC_A, 6);
    hdr.seq_ctrl = mesh_seq_ctrl_make(1234u, 0u);

    mesh_buf_init_write(&b, buf, sizeof(buf));
    ASSERT_TRUE(mesh_frame_write_hdr(&b, &hdr));
    ASSERT_EQ_U(b.len, 24u);

    mesh_mac_hdr_t parsed;
    size_t hdr_len = 0;
    ASSERT_TRUE(mesh_frame_parse_hdr(buf, b.len, &parsed, &hdr_len));
    ASSERT_EQ_U(hdr_len, 24u);
    ASSERT_EQ_U(parsed.type, MESH_FC_TYPE_MGMT);
    ASSERT_EQ_U(parsed.subtype, MESH_FC_STYPE_BEACON);
    ASSERT_FALSE(parsed.has_addr4);
    ASSERT_FALSE(parsed.has_qos);
    ASSERT_EQ_U(parsed.seq_num, 1234u);
    ASSERT_EQ_U(parsed.frag_num, 0u);
    ASSERT_MEM_EQ(parsed.addr1, MAC_BCAST, 6);
    ASSERT_MEM_EQ(parsed.addr2, MAC_A, 6);
    ASSERT_MEM_EQ(parsed.addr3, MAC_A, 6);

    /* 4-address QoS Data header (32 bytes) */
    memset(&hdr, 0, sizeof(hdr));
    hdr.frame_control = mesh_fc_make(MESH_FC_TYPE_DATA, MESH_FC_STYPE_QOS_DATA,
                                     MESH_FC_TODS | MESH_FC_FROMDS | MESH_FC_PROTECTED);
    hdr.duration = 0x0100u;
    memcpy(hdr.addr1, MAC_B, 6);
    memcpy(hdr.addr2, MAC_A, 6);
    memcpy(hdr.addr3, MAC_C, 6);
    memcpy(hdr.addr4, MAC_D, 6);
    hdr.has_addr4 = true;
    hdr.seq_ctrl = mesh_seq_ctrl_make(4095u, 3u);
    hdr.has_qos = true;
    hdr.qos_ctrl = MESH_QOS_MESH_CTRL_PRESENT | 0x0005u;

    mesh_buf_init_write(&b, buf, sizeof(buf));
    ASSERT_TRUE(mesh_frame_write_hdr(&b, &hdr));
    ASSERT_EQ_U(b.len, 32u);

    ASSERT_TRUE(mesh_frame_parse_hdr(buf, b.len, &parsed, &hdr_len));
    ASSERT_EQ_U(hdr_len, 32u);
    ASSERT_TRUE(parsed.to_ds);
    ASSERT_TRUE(parsed.from_ds);
    ASSERT_TRUE(parsed.protected_frame);
    ASSERT_TRUE(parsed.has_addr4);
    ASSERT_TRUE(parsed.has_qos);
    ASSERT_EQ_U(parsed.qos_ctrl, MESH_QOS_MESH_CTRL_PRESENT | 0x0005u);
    ASSERT_EQ_U(parsed.seq_num, 4095u);
    ASSERT_EQ_U(parsed.frag_num, 3u);
    ASSERT_MEM_EQ(parsed.addr4, MAC_D, 6);

    /* Truncation checks for every length < expected */
    for (size_t trunc = 0; trunc < 32u; trunc++) {
        ASSERT_FALSE(mesh_frame_parse_hdr(buf, trunc, &parsed, &hdr_len));
    }
    /* Control frame (non-mgmt/data) rejection or truncated non-QoS 4-addr (<30) */
    buf[0] = (uint8_t)((MESH_FC_STYPE_DATA << 4) | (MESH_FC_TYPE_DATA << 2));
    for (size_t trunc = 0; trunc < 30u; trunc++) {
        ASSERT_FALSE(mesh_frame_parse_hdr(buf, trunc, &parsed, &hdr_len));
    }
    ASSERT_TRUE(mesh_frame_parse_hdr(buf, 30u, &parsed, &hdr_len));
    ASSERT_EQ_U(hdr_len, 30u);
}

static void test_beacon_and_probe_roundtrip(void)
{
    uint8_t frame[512];
    mesh_buf_t b;
    mesh_beacon_t in;
    memset(&in, 0, sizeof(in));

    in.timestamp = 0x1122334455667788ULL;
    in.beacon_interval = 100u;
    in.capability = MESH_CAP_PRIVACY | MESH_CAP_SHORT_SLOT_TIME;
    in.has_ssid = true;
    in.ssid_len = 0u; /* Wildcard SSID for 802.11s */

    static const uint8_t supp[8] = {0x82u, 0x84u, 0x8Bu, 0x96u, 0x0Cu, 0x12u, 0x18u, 0x24u};
    static const uint8_t ext[4] = {0x30u, 0x48u, 0x60u, 0x6Cu};
    in.has_supp_rates = true;
    in.supp_rates_len = sizeof(supp);
    memcpy(in.supp_rates, supp, sizeof(supp));
    in.has_ext_rates = true;
    in.ext_rates_len = sizeof(ext);
    memcpy(in.ext_rates, ext, sizeof(ext));

    in.has_ds_params = true;
    in.channel = 6u;

    in.has_rsn = true;
    in.rsn.version = 1u;
    in.rsn.group_cipher = MESH_CIPHER_CCMP_128;
    in.rsn.pairwise_count = 1u;
    in.rsn.pairwise_ciphers[0] = MESH_CIPHER_CCMP_128;
    in.rsn.akm_count = 1u;
    in.rsn.akm_suites[0] = MESH_AKM_SAE;
    in.rsn.has_caps = true;
    in.rsn.rsn_caps = MESH_RSN_CAP_MFPC | MESH_RSN_CAP_MFPR;
    in.rsn.has_group_mgmt = true;
    in.rsn.group_mgmt_cipher = MESH_CIPHER_BIP_CMAC_128;

    in.has_mesh_id = true;
    const char *mid = "openmac-sae-mesh";
    in.mesh_id.len = (uint8_t)strlen(mid);
    memcpy(in.mesh_id.mesh_id, mid, in.mesh_id.len);

    in.has_mesh_config = true;
    in.mesh_config.path_sel_proto = MESH_CFG_PATH_SEL_HWMP;
    in.mesh_config.path_sel_metric = MESH_CFG_METRIC_AIRTIME;
    in.mesh_config.congestion_ctrl = MESH_CFG_CONGESTION_NONE;
    in.mesh_config.sync_method = MESH_CFG_SYNC_NEIGHBOR_OFFSET;
    in.mesh_config.auth_proto = MESH_CFG_AUTH_SAE;
    in.mesh_config.formation_info = (3u << 1);
    in.mesh_config.capability = MESH_CFG_CAP_ACCEPT_PEERINGS | MESH_CFG_CAP_FORWARDING;

    in.has_rsnx = true;
    in.rsnx_len = 1u;
    in.rsnx_caps[0] = 0x20u; /* SAE H2E capability bit 5 */

    for (int is_probe = 0; is_probe <= 1; is_probe++) {
        mesh_buf_init_write(&b, frame, sizeof(frame));
        ASSERT_TRUE(mesh_frame_build_beacon(&b, is_probe != 0,
                                            is_probe ? MAC_B : MAC_BCAST,
                                            MAC_A, 77u, &in));
        mesh_mac_hdr_t hdr;
        size_t hdr_len = 0;
        ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
        ASSERT_EQ_U(hdr.type, MESH_FC_TYPE_MGMT);
        ASSERT_EQ_U(hdr.subtype, is_probe ? MESH_FC_STYPE_PROBE_RESP : MESH_FC_STYPE_BEACON);
        ASSERT_EQ_U(hdr.seq_num, 77u);

        mesh_beacon_t out;
        ASSERT_TRUE(mesh_frame_parse_beacon(frame + hdr_len, b.len - hdr_len, &out));
        ASSERT_EQ_U(out.timestamp, in.timestamp);
        ASSERT_EQ_U(out.beacon_interval, in.beacon_interval);
        ASSERT_EQ_U(out.capability, in.capability);
        ASSERT_TRUE(out.has_ssid);
        ASSERT_EQ_U(out.ssid_len, 0u);
        ASSERT_TRUE(out.has_supp_rates);
        ASSERT_EQ_U(out.supp_rates_len, in.supp_rates_len);
        ASSERT_MEM_EQ(out.supp_rates, in.supp_rates, in.supp_rates_len);
        ASSERT_TRUE(out.has_ext_rates);
        ASSERT_EQ_U(out.ext_rates_len, in.ext_rates_len);
        ASSERT_MEM_EQ(out.ext_rates, in.ext_rates, in.ext_rates_len);
        ASSERT_TRUE(out.has_ds_params);
        ASSERT_EQ_U(out.channel, 6u);
        ASSERT_TRUE(out.has_rsn);
        ASSERT_EQ_U(out.rsn.version, 1u);
        ASSERT_EQ_U(out.rsn.group_cipher, MESH_CIPHER_CCMP_128);
        ASSERT_EQ_U(out.rsn.pairwise_count, 1u);
        ASSERT_EQ_U(out.rsn.pairwise_ciphers[0], MESH_CIPHER_CCMP_128);
        ASSERT_EQ_U(out.rsn.akm_count, 1u);
        ASSERT_EQ_U(out.rsn.akm_suites[0], MESH_AKM_SAE);
        ASSERT_TRUE(out.rsn.has_caps);
        ASSERT_EQ_U(out.rsn.rsn_caps, in.rsn.rsn_caps);
        ASSERT_TRUE(out.rsn.has_group_mgmt);
        ASSERT_EQ_U(out.rsn.group_mgmt_cipher, MESH_CIPHER_BIP_CMAC_128);
        ASSERT_TRUE(out.has_mesh_id);
        ASSERT_EQ_U(out.mesh_id.len, in.mesh_id.len);
        ASSERT_MEM_EQ(out.mesh_id.mesh_id, in.mesh_id.mesh_id, in.mesh_id.len);
        ASSERT_TRUE(out.has_mesh_config);
        ASSERT_EQ_U(out.mesh_config.auth_proto, MESH_CFG_AUTH_SAE);
        ASSERT_EQ_U(out.mesh_config.formation_info, (3u << 1));
        ASSERT_EQ_U(out.mesh_config.capability, in.mesh_config.capability);
        ASSERT_TRUE(out.has_rsnx);
        ASSERT_EQ_U(out.rsnx_len, 1u);
        ASSERT_EQ_U(out.rsnx_caps[0], 0x20u);

        /* Truncation fuzzing on beacon body */
        for (size_t t = 0; t < 12u; t++) {
            ASSERT_FALSE(mesh_frame_parse_beacon(frame + hdr_len, t, &out));
        }
    }

    /* Probe Request round-trip */
    mesh_probe_req_t preq_in;
    memset(&preq_in, 0, sizeof(preq_in));
    preq_in.has_ssid = true;
    preq_in.ssid_len = 0u;
    preq_in.has_supp_rates = true;
    preq_in.supp_rates_len = 4u;
    memcpy(preq_in.supp_rates, supp, 4u);
    preq_in.has_mesh_id = true;
    preq_in.mesh_id = in.mesh_id;

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_probe_req(&b, MAC_BCAST, MAC_A, MAC_BCAST, 88u, &preq_in));
    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0;
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_EQ_U(hdr.subtype, MESH_FC_STYPE_PROBE_REQ);

    mesh_probe_req_t preq_out;
    ASSERT_TRUE(mesh_frame_parse_probe_req(frame + hdr_len, b.len - hdr_len, &preq_out));
    ASSERT_TRUE(preq_out.has_ssid);
    ASSERT_EQ_U(preq_out.ssid_len, 0u);
    ASSERT_TRUE(preq_out.has_supp_rates);
    ASSERT_EQ_U(preq_out.supp_rates_len, 4u);
    ASSERT_TRUE(preq_out.has_mesh_id);
    ASSERT_EQ_U(preq_out.mesh_id.len, in.mesh_id.len);
    ASSERT_MEM_EQ(preq_out.mesh_id.mesh_id, in.mesh_id.mesh_id, in.mesh_id.len);
}

static void test_sae_auth_roundtrip(void)
{
    uint8_t frame[512];
    mesh_buf_t b;
    mesh_sae_commit_t c_in;
    memset(&c_in, 0, sizeof(c_in));

    /* 1. H&P Commit with anti-clogging token */
    c_in.status_code = MESH_STATUS_SUCCESS;
    c_in.group = MESH_SAE_GROUP_P256;
    c_in.is_h2e = false;
    c_in.has_token = true;
    c_in.token_len = 32u;
    for (size_t i = 0; i < 32u; i++) {
        c_in.token[i] = (uint8_t)(0xA0u + i);
    }
    c_in.has_scalar_elem = true;
    for (size_t i = 0; i < MESH_SAE_P256_SCALAR_LEN; i++) {
        c_in.scalar[i] = (uint8_t)(0x10u + i);
    }
    for (size_t i = 0; i < MESH_SAE_P256_ELEMENT_LEN; i++) {
        c_in.element[i] = (uint8_t)(0x40u + i);
    }

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_sae_commit(&b, MAC_B, MAC_A, 10u, &c_in));

    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0;
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_EQ_U(hdr.subtype, MESH_FC_STYPE_AUTH);

    uint16_t auth_seq = 0;
    mesh_sae_commit_t c_out;
    mesh_sae_confirm_t conf_out;
    ASSERT_TRUE(mesh_frame_parse_sae_auth(frame + hdr_len, b.len - hdr_len,
                                          &auth_seq, &c_out, &conf_out));
    ASSERT_EQ_U(auth_seq, MESH_SAE_SEQ_COMMIT);
    ASSERT_EQ_U(c_out.status_code, MESH_STATUS_SUCCESS);
    ASSERT_EQ_U(c_out.group, MESH_SAE_GROUP_P256);
    ASSERT_FALSE(c_out.is_h2e);
    ASSERT_TRUE(c_out.has_token);
    ASSERT_EQ_U(c_out.token_len, 32u);
    ASSERT_MEM_EQ(c_out.token, c_in.token, 32u);
    ASSERT_TRUE(c_out.has_scalar_elem);
    ASSERT_MEM_EQ(c_out.scalar, c_in.scalar, MESH_SAE_P256_SCALAR_LEN);
    ASSERT_MEM_EQ(c_out.element, c_in.element, MESH_SAE_P256_ELEMENT_LEN);

    /* 2. H2E Commit without token, with rejected groups */
    memset(&c_in, 0, sizeof(c_in));
    c_in.status_code = MESH_STATUS_SAE_HASH_TO_ELEMENT;
    c_in.group = MESH_SAE_GROUP_P256;
    c_in.is_h2e = true;
    c_in.has_scalar_elem = true;
    memset(c_in.scalar, 0x55, MESH_SAE_P256_SCALAR_LEN);
    memset(c_in.element, 0x77, MESH_SAE_P256_ELEMENT_LEN);

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_sae_commit(&b, MAC_B, MAC_A, 11u, &c_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_TRUE(mesh_frame_parse_sae_auth(frame + hdr_len, b.len - hdr_len,
                                          &auth_seq, &c_out, &conf_out));
    ASSERT_EQ_U(auth_seq, MESH_SAE_SEQ_COMMIT);
    ASSERT_EQ_U(c_out.status_code, MESH_STATUS_SAE_HASH_TO_ELEMENT);
    ASSERT_TRUE(c_out.is_h2e);
    ASSERT_FALSE(c_out.has_token);
    ASSERT_TRUE(c_out.has_scalar_elem);
    ASSERT_MEM_EQ(c_out.scalar, c_in.scalar, MESH_SAE_P256_SCALAR_LEN);
    ASSERT_MEM_EQ(c_out.element, c_in.element, MESH_SAE_P256_ELEMENT_LEN);

    /* 3. Anti-clogging token request (status 76, no scalar/elem) */
    memset(&c_in, 0, sizeof(c_in));
    c_in.status_code = MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ;
    c_in.group = MESH_SAE_GROUP_P256;
    c_in.has_token = true;
    c_in.token_len = 16u;
    memset(c_in.token, 0xCD, 16u);
    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_sae_commit(&b, MAC_B, MAC_A, 12u, &c_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_TRUE(mesh_frame_parse_sae_auth(frame + hdr_len, b.len - hdr_len,
                                          &auth_seq, &c_out, &conf_out));
    ASSERT_EQ_U(c_out.status_code, MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ);
    ASSERT_TRUE(c_out.has_token);
    ASSERT_EQ_U(c_out.token_len, 16u);
    ASSERT_FALSE(c_out.has_scalar_elem);

    /* 4. SAE Confirm round-trip */
    mesh_sae_confirm_t conf_in;
    conf_in.status_code = MESH_STATUS_SUCCESS;
    conf_in.send_confirm = 1u;
    for (size_t i = 0; i < MESH_SAE_CONFIRM_LEN; i++) {
        conf_in.confirm[i] = (uint8_t)(0xF0u - i);
    }
    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_sae_confirm(&b, MAC_B, MAC_A, 13u, &conf_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_TRUE(mesh_frame_parse_sae_auth(frame + hdr_len, b.len - hdr_len,
                                          &auth_seq, &c_out, &conf_out));
    ASSERT_EQ_U(auth_seq, MESH_SAE_SEQ_CONFIRM);
    ASSERT_EQ_U(conf_out.status_code, MESH_STATUS_SUCCESS);
    ASSERT_EQ_U(conf_out.send_confirm, 1u);
    ASSERT_MEM_EQ(conf_out.confirm, conf_in.confirm, MESH_SAE_CONFIRM_LEN);
}

static void test_self_prot_mpm_ampe_and_mic(void)
{
    uint8_t body[512];
    mesh_buf_t b;

    static const uint8_t rates[4] = {0x82u, 0x84u, 0x8Bu, 0x96u};

    const uint8_t actions[3] = {
        MESH_ACTION_PEERING_OPEN,
        MESH_ACTION_PEERING_CONFIRM,
        MESH_ACTION_PEERING_CLOSE
    };

    for (size_t idx = 0; idx < 3u; idx++) {
        mesh_self_prot_frame_t sp;
        memset(&sp, 0, sizeof(sp));
        sp.action_code = actions[idx];
        sp.capability = MESH_CAP_PRIVACY;
        sp.aid = (actions[idx] == MESH_ACTION_PEERING_CONFIRM) ? 0x0042u : 0u;

        if (actions[idx] != MESH_ACTION_PEERING_CLOSE) {
            sp.has_supp_rates = true;
            sp.supp_rates_len = 4u;
            memcpy(sp.supp_rates, rates, 4u);
            sp.has_rsn = true;
            sp.rsn.version = 1u;
            sp.rsn.group_cipher = MESH_CIPHER_CCMP_128;
            sp.rsn.pairwise_count = 1u;
            sp.rsn.pairwise_ciphers[0] = MESH_CIPHER_CCMP_128;
            sp.rsn.akm_count = 1u;
            sp.rsn.akm_suites[0] = MESH_AKM_SAE;
        }
        sp.has_mesh_id = true;
        sp.mesh_id.len = 4u;
        memcpy(sp.mesh_id.mesh_id, "mesh", 4u);

        if (actions[idx] != MESH_ACTION_PEERING_CLOSE) {
            sp.has_mesh_config = true;
            sp.mesh_config.path_sel_proto = MESH_CFG_PATH_SEL_HWMP;
            sp.mesh_config.path_sel_metric = MESH_CFG_METRIC_AIRTIME;
            sp.mesh_config.sync_method = MESH_CFG_SYNC_NEIGHBOR_OFFSET;
            sp.mesh_config.auth_proto = MESH_CFG_AUTH_SAE;
            sp.mesh_config.capability = MESH_CFG_CAP_ACCEPT_PEERINGS | MESH_CFG_CAP_FORWARDING;
        }

        sp.has_mpm = true;
        sp.mpm.protocol_id = MESH_MPM_PROTO_AMPE;
        sp.mpm.local_link_id = 0x1234u;
        if (actions[idx] == MESH_ACTION_PEERING_CONFIRM) {
            sp.mpm.has_peer_link_id = true;
            sp.mpm.peer_link_id = 0x5678u;
        } else if (actions[idx] == MESH_ACTION_PEERING_CLOSE) {
            sp.mpm.has_peer_link_id = true;
            sp.mpm.peer_link_id = 0x5678u;
            sp.mpm.has_reason_code = true;
            sp.mpm.reason_code = MESH_REASON_MESH_CLOSE_RCVD;
        }

        mesh_buf_init_write(&b, body, sizeof(body));
        ASSERT_TRUE(mesh_frame_write_self_prot_prefix(&b, &sp));
        size_t expected_before_mic = b.len;

        uint8_t mic[MESH_MIC_LEN];
        memset(mic, 0x3Au, sizeof(mic));
        ASSERT_TRUE(mesh_write_mic_ie(&b, mic));

        /* Write AMPE IE (plaintext or ciphertext blob) */
        mesh_ampe_ie_t ampe_in;
        memset(&ampe_in, 0, sizeof(ampe_in));
        ampe_in.selected_pairwise_cipher = MESH_CIPHER_CCMP_128;
        memset(ampe_in.local_nonce, 0x11, MESH_NONCE_LEN);
        memset(ampe_in.peer_nonce, 0x22, MESH_NONCE_LEN);
        ampe_in.has_mgtk = true;
        memset(ampe_in.mgtk, 0x33, MESH_KEY_128_LEN);
        memset(ampe_in.key_rsc, 0x44, MESH_KEY_RSC_LEN);
        ampe_in.key_expiration = 3600u;
        ampe_in.has_igtk = true;
        ampe_in.igtk_key_id = 4u;
        memset(ampe_in.igtk_ipn, 0x55, 6u);
        memset(ampe_in.igtk, 0x66, MESH_KEY_128_LEN);

        uint8_t ampe_plain[192];
        mesh_buf_t ab;
        mesh_buf_init_write(&ab, ampe_plain + 2u, sizeof(ampe_plain) - 2u);
        ASSERT_TRUE(mesh_write_ampe_body(&ab, &ampe_in));
        ampe_plain[0] = MESH_EID_AMPE;
        ampe_plain[1] = (uint8_t)ab.len;
        size_t ampe_ie_len = 2u + ab.len;
        ASSERT_TRUE(mesh_buf_write_bytes(&b, ampe_plain, ampe_ie_len));

        /* Parse back */
        mesh_self_prot_frame_t out;
        ASSERT_TRUE(mesh_frame_parse_self_prot(body, b.len, &out));
        ASSERT_EQ_U(out.action_code, actions[idx]);
        ASSERT_EQ_U(out.action_body_before_mic_len, expected_before_mic);
        ASSERT_TRUE(out.has_mpm);
        ASSERT_EQ_U(out.mpm.protocol_id, MESH_MPM_PROTO_AMPE);
        ASSERT_EQ_U(out.mpm.local_link_id, 0x1234u);
        if (actions[idx] == MESH_ACTION_PEERING_CONFIRM) {
            ASSERT_EQ_U(out.aid, 0x0042u);
            ASSERT_TRUE(out.mpm.has_peer_link_id);
            ASSERT_EQ_U(out.mpm.peer_link_id, 0x5678u);
        }
        if (actions[idx] == MESH_ACTION_PEERING_CLOSE) {
            ASSERT_TRUE(out.mpm.has_reason_code);
            ASSERT_EQ_U(out.mpm.reason_code, MESH_REASON_MESH_CLOSE_RCVD);
        }
        ASSERT_TRUE(out.has_mic);
        ASSERT_MEM_EQ(out.mic, mic, MESH_MIC_LEN);
        ASSERT_TRUE(out.has_ampe);
        ASSERT_EQ_U(out.ampe_cipher_len, ampe_ie_len);
        ASSERT_MEM_EQ(out.ampe_cipher_ptr, ampe_plain, ampe_ie_len);

        /* Verify mesh_frame_find_mic_offset */
        size_t before_mic = 0;
        const uint8_t *mic_ptr = NULL;
        size_t mic_len = 0;
        const uint8_t *ampe_ptr = NULL;
        size_t ampe_len = 0;
        ASSERT_TRUE(mesh_frame_find_mic_offset(body, b.len, &before_mic,
                                               &mic_ptr, &mic_len,
                                               &ampe_ptr, &ampe_len));
        ASSERT_EQ_U(before_mic, expected_before_mic);
        ASSERT_EQ_U(mic_len, MESH_MIC_LEN);
        ASSERT_EQ_U(ampe_len, ampe_ie_len);
        ASSERT_MEM_EQ(mic_ptr, mic, MESH_MIC_LEN);

        /* Verify AMPE body parse round-trip */
        ASSERT_EQ_U(out.ampe_cipher_ptr[0], MESH_EID_AMPE);
        ASSERT_EQ_U(out.ampe_cipher_ptr[1], ab.len);
        mesh_ampe_ie_t ampe_out;
        ASSERT_TRUE(mesh_parse_ampe_body(out.ampe_cipher_ptr + 2u, out.ampe_cipher_ptr[1], &ampe_out));
        ASSERT_EQ_U(ampe_out.selected_pairwise_cipher, MESH_CIPHER_CCMP_128);
        ASSERT_MEM_EQ(ampe_out.local_nonce, ampe_in.local_nonce, MESH_NONCE_LEN);
        ASSERT_MEM_EQ(ampe_out.peer_nonce, ampe_in.peer_nonce, MESH_NONCE_LEN);
        ASSERT_TRUE(ampe_out.has_mgtk);
        ASSERT_MEM_EQ(ampe_out.mgtk, ampe_in.mgtk, MESH_KEY_128_LEN);
        ASSERT_MEM_EQ(ampe_out.key_rsc, ampe_in.key_rsc, MESH_KEY_RSC_LEN);
        ASSERT_EQ_U(ampe_out.key_expiration, 3600u);
        ASSERT_TRUE(ampe_out.has_igtk);
        ASSERT_EQ_U(ampe_out.igtk_key_id, 4u);
        ASSERT_MEM_EQ(ampe_out.igtk_ipn, ampe_in.igtk_ipn, 6u);
        ASSERT_MEM_EQ(ampe_out.igtk, ampe_in.igtk, MESH_KEY_128_LEN);
    }
}

static void test_hwmp_and_deauth_mmie_roundtrip(void)
{
    uint8_t frame[512];
    mesh_buf_t b;
    mesh_mac_hdr_t hdr;
    size_t hdr_len = 0;

    /* 1. PREQ with AE=1 (orig_ext_addr) and 2 targets + trailing MMIE */
    mesh_preq_ie_t preq_in;
    memset(&preq_in, 0, sizeof(preq_in));
    preq_in.flags = MESH_PREQ_FLAG_AE | MESH_PREQ_FLAG_PROACTIVE_PREP;
    preq_in.hop_count = 1u;
    preq_in.ttl = 30u;
    preq_in.preq_id = 0x11223344u;
    memcpy(preq_in.orig_addr, MAC_A, 6);
    preq_in.orig_hwmp_seqno = 99u;
    preq_in.has_orig_ext_addr = true;
    memcpy(preq_in.orig_ext_addr, MAC_D, 6);
    preq_in.lifetime = 5000u;
    preq_in.metric = 12345u;
    preq_in.target_count = 2u;
    preq_in.targets[0].flags = MESH_PREQ_TARGET_FLAG_TO;
    memcpy(preq_in.targets[0].target_addr, MAC_B, 6);
    preq_in.targets[0].target_hwmp_seqno = 10u;
    preq_in.targets[1].flags = MESH_PREQ_TARGET_FLAG_USN;
    memcpy(preq_in.targets[1].target_addr, MAC_C, 6);
    preq_in.targets[1].target_hwmp_seqno = 20u;

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_preq(&b, MAC_BCAST, MAC_A, 50u, &preq_in));

    mesh_mmie_ie_t mmie_in;
    memset(&mmie_in, 0, sizeof(mmie_in));
    mmie_in.key_id = 4u;
    mmie_in.ipn[0] = 0x07u;
    memset(mmie_in.mic, 0xAB, MESH_MMIE_MIC_LEN);
    size_t mmie_frame_off = b.len;
    ASSERT_TRUE(mesh_write_mmie_ie(&b, &mmie_in));

    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    mesh_action_frame_t act_out;
    ASSERT_TRUE(mesh_frame_parse_mesh_action(frame + hdr_len, b.len - hdr_len, &act_out));
    ASSERT_EQ_U(act_out.action_code, MESH_ACTION_HWMP_PREQ);
    ASSERT_TRUE(act_out.has_preq);
    ASSERT_EQ_U(act_out.preq.preq_id, 0x11223344u);
    ASSERT_TRUE(act_out.preq.has_orig_ext_addr);
    ASSERT_MEM_EQ(act_out.preq.orig_ext_addr, MAC_D, 6);
    ASSERT_EQ_U(act_out.preq.target_count, 2u);
    ASSERT_MEM_EQ(act_out.preq.targets[1].target_addr, MAC_C, 6);
    ASSERT_TRUE(act_out.has_mmie);
    ASSERT_EQ_U(hdr_len + act_out.mmie_offset, mmie_frame_off);
    ASSERT_EQ_U(act_out.mmie.key_id, 4u);
    ASSERT_MEM_EQ(act_out.mmie.mic, mmie_in.mic, MESH_MMIE_MIC_LEN);

    size_t found_off = 0;
    mesh_mmie_ie_t found_mmie;
    ASSERT_TRUE(mesh_frame_find_mmie_offset(frame + hdr_len, b.len - hdr_len, 2u,
                                            &found_off, &found_mmie));
    ASSERT_EQ_U(hdr_len + found_off, mmie_frame_off);

    /* 2. PREP with AE=1 */
    mesh_prep_ie_t prep_in;
    memset(&prep_in, 0, sizeof(prep_in));
    prep_in.flags = MESH_PREP_FLAG_AE;
    prep_in.hop_count = 2u;
    prep_in.ttl = 29u;
    memcpy(prep_in.target_addr, MAC_B, 6);
    prep_in.target_hwmp_seqno = 15u;
    prep_in.has_target_ext_addr = true;
    memcpy(prep_in.target_ext_addr, MAC_D, 6);
    prep_in.lifetime = 5000u;
    prep_in.metric = 400u;
    memcpy(prep_in.orig_addr, MAC_A, 6);
    prep_in.orig_hwmp_seqno = 99u;

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_prep(&b, MAC_A, MAC_B, 51u, &prep_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_TRUE(mesh_frame_parse_mesh_action(frame + hdr_len, b.len - hdr_len, &act_out));
    ASSERT_EQ_U(act_out.action_code, MESH_ACTION_HWMP_PREP);
    ASSERT_TRUE(act_out.has_prep);
    ASSERT_TRUE(act_out.prep.has_target_ext_addr);
    ASSERT_MEM_EQ(act_out.prep.target_ext_addr, MAC_D, 6);
    ASSERT_EQ_U(act_out.prep.metric, 400u);

    /* 3. PERR with 2 dests (1 with AE=1, 1 without) */
    mesh_perr_ie_t perr_in;
    memset(&perr_in, 0, sizeof(perr_in));
    perr_in.ttl = 31u;
    perr_in.num_dests = 2u;
    perr_in.dests[0].flags = MESH_PERR_FLAG_AE;
    memcpy(perr_in.dests[0].dest_addr, MAC_C, 6);
    perr_in.dests[0].dest_hwmp_seqno = 55u;
    perr_in.dests[0].has_dest_ext_addr = true;
    memcpy(perr_in.dests[0].dest_ext_addr, MAC_D, 6);
    perr_in.dests[0].reason_code = 1u;
    perr_in.dests[1].flags = 0u;
    memcpy(perr_in.dests[1].dest_addr, MAC_B, 6);
    perr_in.dests[1].dest_hwmp_seqno = 66u;
    perr_in.dests[1].reason_code = 2u;

    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_perr(&b, MAC_BCAST, MAC_A, 52u, &perr_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    ASSERT_TRUE(mesh_frame_parse_mesh_action(frame + hdr_len, b.len - hdr_len, &act_out));
    ASSERT_EQ_U(act_out.action_code, MESH_ACTION_HWMP_PERR);
    ASSERT_TRUE(act_out.has_perr);
    ASSERT_EQ_U(act_out.perr.num_dests, 2u);
    ASSERT_TRUE(act_out.perr.dests[0].has_dest_ext_addr);
    ASSERT_MEM_EQ(act_out.perr.dests[0].dest_ext_addr, MAC_D, 6);
    ASSERT_FALSE(act_out.perr.dests[1].has_dest_ext_addr);
    ASSERT_EQ_U(act_out.perr.dests[1].reason_code, 2u);

    /* 4. RANN IE round-trip */
    mesh_rann_ie_t rann_in = {
        .flags = 0x01u,
        .hop_count = 3u,
        .ttl = 28u,
        .hwmp_seqno = 0xAABBCCDDu,
        .interval = 2000u,
        .metric = 512u,
    };
    memcpy(rann_in.root_addr, MAC_A, 6);
    uint8_t rann_buf[64];
    mesh_buf_init_write(&b, rann_buf, sizeof(rann_buf));
    ASSERT_TRUE(mesh_write_rann_ie(&b, &rann_in));
    ASSERT_EQ_U(b.len, 23u); /* EID(1)+Len(1)+21 */
    mesh_rann_ie_t rann_out;
    ASSERT_TRUE(mesh_parse_rann_ie(rann_buf + 2, b.len - 2, &rann_out));
    ASSERT_EQ_U(rann_out.hwmp_seqno, 0xAABBCCDDu);
    ASSERT_EQ_U(rann_out.metric, 512u);

    /* 5. Deauth + MMIE round-trip */
    mesh_buf_init_write(&b, frame, sizeof(frame));
    ASSERT_TRUE(mesh_frame_build_deauth(&b, MAC_BCAST, MAC_A, 53u, MESH_REASON_DEAUTH_LEAVING));
    ASSERT_TRUE(mesh_write_mmie_ie(&b, &mmie_in));
    ASSERT_TRUE(mesh_frame_parse_hdr(frame, b.len, &hdr, &hdr_len));
    uint16_t reason_out = 0;
    bool has_mmie = false;
    mesh_mmie_ie_t mmie_out;
    size_t mmie_off = 0;
    ASSERT_TRUE(mesh_frame_parse_deauth(frame + hdr_len, b.len - hdr_len,
                                        &reason_out, &has_mmie, &mmie_out, &mmie_off));
    ASSERT_EQ_U(reason_out, MESH_REASON_DEAUTH_LEAVING);
    ASSERT_TRUE(has_mmie);
    ASSERT_EQ_U(mmie_out.key_id, 4u);
    ASSERT_MEM_EQ(mmie_out.mic, mmie_in.mic, MESH_MMIE_MIC_LEN);
}

static void test_mesh_data_4addr_6addr_and_ccmp_hdr(void)
{
    uint8_t buf[128];
    mesh_buf_t b;

    /* AE=0 (6 bytes Mesh Control), AE=1 (12 bytes), AE=2 (18 bytes) */
    const uint8_t ae_modes[3] = {MESH_CTRL_AE_NONE, MESH_CTRL_AE_1ADDR, MESH_CTRL_AE_2ADDR};
    const size_t expected_len[3] = {6u, 12u, 18u};

    for (size_t i = 0; i < 3u; i++) {
        mesh_ctrl_t in;
        memset(&in, 0, sizeof(in));
        in.flags = ae_modes[i];
        in.ae_mode = ae_modes[i];
        in.ttl = 31u;
        in.seqno = 0x01020304u + (uint32_t)i;
        memcpy(in.addr5, MAC_C, 6);
        memcpy(in.addr6, MAC_D, 6);

        mesh_buf_init_write(&b, buf, sizeof(buf));
        ASSERT_TRUE(mesh_write_mesh_ctrl(&b, &in));
        ASSERT_EQ_U(b.len, expected_len[i]);
        ASSERT_TRUE(mesh_write_llc_snap(&b, MESH_ETHERTYPE_IPV4));

        mesh_buf_t rb;
        mesh_buf_init_read(&rb, buf, b.len);
        mesh_ctrl_t out;
        mesh_llc_snap_t llc;
        ASSERT_TRUE(mesh_parse_mesh_ctrl(&rb, &out));
        ASSERT_EQ_U(out.ae_mode, ae_modes[i]);
        ASSERT_EQ_U(out.ttl, 31u);
        ASSERT_EQ_U(out.seqno, in.seqno);
        if (ae_modes[i] >= MESH_CTRL_AE_1ADDR) {
            ASSERT_MEM_EQ(out.addr5, MAC_C, 6);
        }
        if (ae_modes[i] == MESH_CTRL_AE_2ADDR) {
            ASSERT_MEM_EQ(out.addr6, MAC_D, 6);
        }
        ASSERT_TRUE(mesh_parse_llc_snap(&rb, &llc));
        ASSERT_EQ_U(llc.ethertype, MESH_ETHERTYPE_IPV4);
        ASSERT_EQ_U(mesh_buf_remaining(&rb), 0u);
    }

    /* Invalid AE=3 must be rejected */
    buf[0] = 0x03u;
    mesh_buf_t rb;
    mesh_buf_init_read(&rb, buf, 24u);
    mesh_ctrl_t bad_ctrl;
    ASSERT_FALSE(mesh_parse_mesh_ctrl(&rb, &bad_ctrl));

    /* CCMP header 48-bit PN + ExtIV + KeyID */
    uint8_t ccmp_hdr[MESH_CCMP_HDR_LEN];
    const uint64_t pn_in = 0x0000A1B2C3D4E5F6ULL;
    ASSERT_TRUE(mesh_ccmp_write_hdr(ccmp_hdr, pn_in, 2u));
    ASSERT_EQ_U(ccmp_hdr[0], 0xF6u); /* PN0 */
    ASSERT_EQ_U(ccmp_hdr[1], 0xE5u); /* PN1 */
    ASSERT_EQ_U(ccmp_hdr[2], 0x00u); /* Rsvd */
    ASSERT_EQ_U(ccmp_hdr[3], (uint8_t)((2u << 6) | 0x20u)); /* KeyID + ExtIV=1 */
    ASSERT_EQ_U(ccmp_hdr[4], 0xD4u); /* PN2 */
    ASSERT_EQ_U(ccmp_hdr[5], 0xC3u); /* PN3 */
    ASSERT_EQ_U(ccmp_hdr[6], 0xB2u); /* PN4 */
    ASSERT_EQ_U(ccmp_hdr[7], 0xA1u); /* PN5 */

    uint64_t pn_out = 0;
    uint8_t key_id_out = 0;
    ASSERT_TRUE(mesh_ccmp_parse_hdr(ccmp_hdr, &pn_out, &key_id_out));
    ASSERT_EQ_U(pn_out, pn_in);
    ASSERT_EQ_U(key_id_out, 2u);

    /* Reject ExtIV=0 */
    ccmp_hdr[3] &= (uint8_t)~0x20u;
    ASSERT_FALSE(mesh_ccmp_parse_hdr(ccmp_hdr, &pn_out, &key_id_out));
}

static void test_malformed_and_truncated_ie_bounds(void)
{
    /* 1. IE length exceeds remaining bytes */
    const uint8_t bad_ie_len[] = {MESH_EID_MESH_ID, 10u, 'a', 'b', 'c'};
    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, bad_ie_len, sizeof(bad_ie_len));
    ASSERT_FALSE(mesh_ie_iter_next(&it, &ie));
    ASSERT_TRUE(it.err);

    /* 2. Dangling 1-byte IE header */
    const uint8_t dangling_ie[] = {MESH_EID_MESH_ID};
    mesh_ie_iter_init(&it, dangling_ie, sizeof(dangling_ie));
    ASSERT_FALSE(mesh_ie_iter_next(&it, &ie));
    ASSERT_TRUE(it.err);

    /* 3. Mesh ID > 32 bytes */
    uint8_t long_mid[33];
    memset(long_mid, 'X', sizeof(long_mid));
    mesh_id_ie_t mid_out;
    ASSERT_FALSE(mesh_parse_mesh_id_ie(long_mid, sizeof(long_mid), &mid_out));

    /* 4. Mesh Config != 7 bytes */
    const uint8_t short_cfg[6] = {1, 1, 0, 1, 1, 0};
    mesh_config_ie_t cfg_out;
    ASSERT_FALSE(mesh_parse_mesh_config_ie(short_cfg, sizeof(short_cfg), &cfg_out));

    /* 5. RSN IE overflow pairwise count / akm count / truncated */
    uint8_t bad_rsn[12];
    memset(bad_rsn, 0, sizeof(bad_rsn));
    bad_rsn[0] = 1; /* version 1 */
    bad_rsn[6] = 0xFF; /* pairwise_count = 0xFFFF */
    bad_rsn[7] = 0xFF;
    mesh_rsn_ie_t rsn_out;
    ASSERT_FALSE(mesh_parse_rsn_ie(bad_rsn, sizeof(bad_rsn), &rsn_out));
    ASSERT_FALSE(mesh_parse_rsn_ie(bad_rsn, 1u, &rsn_out));

    /* 6. MPM IE length mismatch and 16-byte Chosen PMK support for action codes */
    const uint8_t mpm_4b[4] = {0, 0, 1, 0};
    const uint8_t mpm_6b[6] = {0, 0, 1, 0, 2, 0};
    uint8_t mpm_20b[20] = {1, 0, 0x34, 0x12};
    memset(mpm_20b + 4, 0xAB, 16u);
    mesh_mpm_ie_t mpm_out;
    ASSERT_TRUE(mesh_parse_mpm_ie(mpm_4b, sizeof(mpm_4b), MESH_ACTION_PEERING_OPEN, &mpm_out));
    ASSERT_FALSE(mpm_out.has_chosen_pmk);
    ASSERT_TRUE(mesh_parse_mpm_ie(mpm_20b, sizeof(mpm_20b), MESH_ACTION_PEERING_OPEN, &mpm_out));
    ASSERT_TRUE(mpm_out.has_chosen_pmk);
    ASSERT_EQ_U(mpm_out.local_link_id, 0x1234u);
    ASSERT_MEM_EQ(mpm_out.chosen_pmk, mpm_20b + 4, 16u);
    ASSERT_FALSE(mesh_parse_mpm_ie(mpm_4b, sizeof(mpm_4b), MESH_ACTION_PEERING_CONFIRM, &mpm_out));
    ASSERT_TRUE(mesh_parse_mpm_ie(mpm_6b, sizeof(mpm_6b), MESH_ACTION_PEERING_CONFIRM, &mpm_out));
    ASSERT_FALSE(mesh_parse_mpm_ie(mpm_4b, sizeof(mpm_4b), MESH_ACTION_PEERING_CLOSE, &mpm_out));
    ASSERT_FALSE(mesh_parse_mpm_ie(mpm_4b, 3u, MESH_ACTION_PEERING_OPEN, &mpm_out));

    /* 7. PREQ / PERR count overflow */
    uint8_t bad_preq[32];
    memset(bad_preq, 0, sizeof(bad_preq));
    bad_preq[25] = 0xFFu; /* target_count = 255 > remaining */
    mesh_preq_ie_t preq_out;
    ASSERT_FALSE(mesh_parse_preq_ie(bad_preq, sizeof(bad_preq), &preq_out));

    uint8_t bad_perr[16];
    memset(bad_perr, 0, sizeof(bad_perr));
    bad_perr[1] = 0xFFu; /* num_dests = 255 > remaining */
    mesh_perr_ie_t perr_out;
    ASSERT_FALSE(mesh_parse_perr_ie(bad_perr, sizeof(bad_perr), &perr_out));

    /* 8. MIC / MMIE wrong lengths */
    uint8_t mic15[15] = {0};
    uint8_t mic_out[MESH_MIC_LEN];
    ASSERT_FALSE(mesh_parse_mic_ie(mic15, sizeof(mic15), mic_out));
    mesh_mmie_ie_t mmie_out;
    ASSERT_FALSE(mesh_parse_mmie_ie(mic15, sizeof(mic15), &mmie_out));

    /* 9. Systematic prefix truncation fuzzing of SAE Auth, Self-Prot, Mesh Action */
    uint8_t fuzz_buf[256];
    mesh_buf_t b;
    mesh_sae_commit_t c = {.status_code = 0, .group = MESH_SAE_GROUP_P256, .has_scalar_elem = true};
    mesh_buf_init_write(&b, fuzz_buf, sizeof(fuzz_buf));
    ASSERT_TRUE(mesh_frame_build_sae_commit(&b, MAC_B, MAC_A, 1u, &c));
    for (size_t len = 0; len < b.len - 24u; len++) {
        uint16_t seq = 0;
        mesh_sae_commit_t co;
        mesh_sae_confirm_t cfo;
        /* Must never crash or trigger ASan/UBSan regardless of return value */
        (void)mesh_frame_parse_sae_auth(fuzz_buf + 24u, len, &seq, &co, &cfo);
    }

    mesh_preq_ie_t preq = {.ttl = 31u, .target_count = 1u};
    mesh_buf_init_write(&b, fuzz_buf, sizeof(fuzz_buf));
    ASSERT_TRUE(mesh_frame_build_preq(&b, MAC_BCAST, MAC_A, 2u, &preq));
    for (size_t len = 0; len < b.len - 24u; len++) {
        mesh_action_frame_t ao;
        (void)mesh_frame_parse_mesh_action(fuzz_buf + 24u, len, &ao);
    }
}

int main(void)
{
    test_buf_primitives_and_bounds();
    test_mac_headers_3addr_4addr_qos();
    test_beacon_and_probe_roundtrip();
    test_sae_auth_roundtrip();
    test_self_prot_mpm_ampe_and_mic();
    test_hwmp_and_deauth_mmie_roundtrip();
    test_mesh_data_4addr_6addr_and_ccmp_hdr();
    test_malformed_and_truncated_ie_bounds();

    if (g_failures != 0) {
        fprintf(stderr, "test_mesh_frame: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_mesh_frame: all tests passed\n");
    return 0;
}
