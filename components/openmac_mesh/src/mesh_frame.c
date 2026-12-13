#include "mesh_frame.h"

#include <string.h>

/* --------------------------------------------------------------------------
 * Bounds-Checked Buffer Reader / Writer
 * -------------------------------------------------------------------------- */

void mesh_buf_init_read(mesh_buf_t *b, const void *data, size_t len)
{
    if (!b) {
        return;
    }
    b->data = NULL;
    b->cdata = (const uint8_t *)data;
    b->cap = len;
    b->len = len;
    b->pos = 0;
    b->err = (data == NULL && len > 0);
}

void mesh_buf_init_write(mesh_buf_t *b, void *data, size_t cap)
{
    if (!b) {
        return;
    }
    b->data = (uint8_t *)data;
    b->cdata = (const uint8_t *)data;
    b->cap = cap;
    b->len = 0;
    b->pos = 0;
    b->err = (data == NULL && cap > 0);
}

size_t mesh_buf_remaining(const mesh_buf_t *b)
{
    if (!b || b->err) {
        return 0;
    }
    if (b->data != NULL) {
        return (b->len <= b->cap) ? (b->cap - b->len) : 0;
    }
    return (b->pos <= b->len) ? (b->len - b->pos) : 0;
}

const uint8_t *mesh_buf_read_ptr(const mesh_buf_t *b)
{
    if (!b || !b->cdata || b->pos > b->len) {
        return NULL;
    }
    return b->cdata + b->pos;
}

uint8_t *mesh_buf_write_ptr(const mesh_buf_t *b)
{
    if (!b || !b->data || b->len > b->cap) {
        return NULL;
    }
    return b->data + b->len;
}

static bool buf_can_read(mesh_buf_t *b, size_t n)
{
    if (!b || b->err || !b->cdata || b->pos > b->len || n > (b->len - b->pos)) {
        if (b) {
            b->err = true;
        }
        return false;
    }
    return true;
}

static bool buf_can_write(mesh_buf_t *b, size_t n)
{
    if (!b || b->err || !b->data || b->len > b->cap || n > (b->cap - b->len)) {
        if (b) {
            b->err = true;
        }
        return false;
    }
    return true;
}

bool mesh_buf_read_u8(mesh_buf_t *b, uint8_t *out)
{
    if (!buf_can_read(b, 1)) {
        return false;
    }
    if (out) {
        *out = b->cdata[b->pos];
    }
    b->pos += 1;
    return true;
}

bool mesh_buf_read_le16(mesh_buf_t *b, uint16_t *out)
{
    if (!buf_can_read(b, 2)) {
        return false;
    }
    const uint8_t *p = b->cdata + b->pos;
    if (out) {
        *out = (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
    }
    b->pos += 2;
    return true;
}

bool mesh_buf_read_le32(mesh_buf_t *b, uint32_t *out)
{
    if (!buf_can_read(b, 4)) {
        return false;
    }
    const uint8_t *p = b->cdata + b->pos;
    if (out) {
        *out = ((uint32_t)p[0]) |
               ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
    }
    b->pos += 4;
    return true;
}

bool mesh_buf_read_le64(mesh_buf_t *b, uint64_t *out)
{
    if (!buf_can_read(b, 8)) {
        return false;
    }
    const uint8_t *p = b->cdata + b->pos;
    if (out) {
        *out = ((uint64_t)p[0]) |
               ((uint64_t)p[1] << 8) |
               ((uint64_t)p[2] << 16) |
               ((uint64_t)p[3] << 24) |
               ((uint64_t)p[4] << 32) |
               ((uint64_t)p[5] << 40) |
               ((uint64_t)p[6] << 48) |
               ((uint64_t)p[7] << 56);
    }
    b->pos += 8;
    return true;
}

bool mesh_buf_read_be16(mesh_buf_t *b, uint16_t *out)
{
    if (!buf_can_read(b, 2)) {
        return false;
    }
    const uint8_t *p = b->cdata + b->pos;
    if (out) {
        *out = (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    }
    b->pos += 2;
    return true;
}

bool mesh_buf_read_be32(mesh_buf_t *b, uint32_t *out)
{
    if (!buf_can_read(b, 4)) {
        return false;
    }
    const uint8_t *p = b->cdata + b->pos;
    if (out) {
        *out = ((uint32_t)p[0] << 24) |
               ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) |
               ((uint32_t)p[3]);
    }
    b->pos += 4;
    return true;
}

bool mesh_buf_read_bytes(mesh_buf_t *b, void *out, size_t n)
{
    if (!buf_can_read(b, n)) {
        return false;
    }
    if (out && n > 0) {
        memcpy(out, b->cdata + b->pos, n);
    }
    b->pos += n;
    return true;
}

bool mesh_buf_skip(mesh_buf_t *b, size_t n)
{
    if (!buf_can_read(b, n)) {
        return false;
    }
    b->pos += n;
    return true;
}

bool mesh_buf_write_u8(mesh_buf_t *b, uint8_t val)
{
    if (!buf_can_write(b, 1)) {
        return false;
    }
    b->data[b->len++] = val;
    return true;
}

bool mesh_buf_write_le16(mesh_buf_t *b, uint16_t val)
{
    if (!buf_can_write(b, 2)) {
        return false;
    }
    b->data[b->len++] = (uint8_t)(val & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 8) & 0xFFu);
    return true;
}

bool mesh_buf_write_le32(mesh_buf_t *b, uint32_t val)
{
    if (!buf_can_write(b, 4)) {
        return false;
    }
    b->data[b->len++] = (uint8_t)(val & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 24) & 0xFFu);
    return true;
}

bool mesh_buf_write_le64(mesh_buf_t *b, uint64_t val)
{
    if (!buf_can_write(b, 8)) {
        return false;
    }
    for (unsigned i = 0; i < 8u; i++) {
        b->data[b->len++] = (uint8_t)((val >> (i * 8u)) & 0xFFu);
    }
    return true;
}

bool mesh_buf_write_be16(mesh_buf_t *b, uint16_t val)
{
    if (!buf_can_write(b, 2)) {
        return false;
    }
    b->data[b->len++] = (uint8_t)((val >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(val & 0xFFu);
    return true;
}

bool mesh_buf_write_be32(mesh_buf_t *b, uint32_t val)
{
    if (!buf_can_write(b, 4)) {
        return false;
    }
    b->data[b->len++] = (uint8_t)((val >> 24) & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 16) & 0xFFu);
    b->data[b->len++] = (uint8_t)((val >> 8) & 0xFFu);
    b->data[b->len++] = (uint8_t)(val & 0xFFu);
    return true;
}

bool mesh_buf_write_bytes(mesh_buf_t *b, const void *data, size_t n)
{
    if (n > 0 && data == NULL) {
        if (b) {
            b->err = true;
        }
        return false;
    }
    if (!buf_can_write(b, n)) {
        return false;
    }
    if (n > 0) {
        memcpy(b->data + b->len, data, n);
        b->len += n;
    }
    return true;
}

bool mesh_buf_write_zeros(mesh_buf_t *b, size_t n)
{
    if (!buf_can_write(b, n)) {
        return false;
    }
    if (n > 0) {
        memset(b->data + b->len, 0, n);
        b->len += n;
    }
    return true;
}

/* --------------------------------------------------------------------------
 * IEEE 802.11 MAC Header
 * -------------------------------------------------------------------------- */

uint16_t mesh_fc_make(uint8_t type, uint8_t subtype, uint16_t flags)
{
    uint16_t fc = (uint16_t)(((uint16_t)(type & 0x03u) << 2) |
                             ((uint16_t)(subtype & 0x0Fu) << 4) |
                             (flags & 0xFF00u));
    return fc;
}

uint16_t mesh_seq_ctrl_make(uint16_t seq_num, uint8_t frag_num)
{
    return (uint16_t)(((seq_num & 0x0FFFu) << 4) | (frag_num & 0x0Fu));
}

bool mesh_frame_parse_hdr(const uint8_t *frame, size_t len,
                          mesh_mac_hdr_t *hdr, size_t *hdr_len)
{
    if (!frame || !hdr) {
        return false;
    }

    mesh_buf_t b;
    mesh_buf_init_read(&b, frame, len);
    memset(hdr, 0, sizeof(*hdr));

    uint16_t fc = 0;
    if (!mesh_buf_read_le16(&b, &fc)) {
        return false;
    }
    if ((fc & MESH_FC_PVER_MASK) != 0u) {
        return false;
    }

    hdr->frame_control = fc;
    hdr->type = (uint8_t)((fc & MESH_FC_TYPE_MASK) >> 2);
    hdr->subtype = (uint8_t)((fc & MESH_FC_STYPE_MASK) >> 4);
    hdr->to_ds = (fc & MESH_FC_TODS) != 0u;
    hdr->from_ds = (fc & MESH_FC_FROMDS) != 0u;
    hdr->more_frag = (fc & MESH_FC_MOREFRAG) != 0u;
    hdr->retry = (fc & MESH_FC_RETRY) != 0u;
    hdr->pwr_mgmt = (fc & MESH_FC_PWRMGT) != 0u;
    hdr->more_data = (fc & MESH_FC_MOREDATA) != 0u;
    hdr->protected_frame = (fc & MESH_FC_PROTECTED) != 0u;
    hdr->order = (fc & MESH_FC_ORDER) != 0u;

    /* Control frames are not parsed by this 802.11s Mgmt/Data codec */
    if (hdr->type != MESH_FC_TYPE_MGMT && hdr->type != MESH_FC_TYPE_DATA) {
        return false;
    }

    if (!mesh_buf_read_le16(&b, &hdr->duration) ||
        !mesh_buf_read_bytes(&b, hdr->addr1, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_bytes(&b, hdr->addr2, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_bytes(&b, hdr->addr3, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_le16(&b, &hdr->seq_ctrl)) {
        return false;
    }

    hdr->frag_num = (uint8_t)(hdr->seq_ctrl & 0x0Fu);
    hdr->seq_num = (uint16_t)((hdr->seq_ctrl >> 4) & 0x0FFFu);

    if (hdr->type == MESH_FC_TYPE_DATA && hdr->to_ds && hdr->from_ds) {
        hdr->has_addr4 = true;
        if (!mesh_buf_read_bytes(&b, hdr->addr4, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }

    if (hdr->type == MESH_FC_TYPE_DATA && (hdr->subtype & 0x08u) != 0u) {
        hdr->has_qos = true;
        if (!mesh_buf_read_le16(&b, &hdr->qos_ctrl)) {
            return false;
        }
    }

    if (hdr_len) {
        *hdr_len = b.pos;
    }
    return true;
}

bool mesh_frame_write_hdr(mesh_buf_t *b, const mesh_mac_hdr_t *hdr)
{
    if (!b || !hdr) {
        return false;
    }

    uint16_t flags = 0;
    if (hdr->to_ds) {
        flags |= MESH_FC_TODS;
    }
    if (hdr->from_ds) {
        flags |= MESH_FC_FROMDS;
    }
    if (hdr->more_frag) {
        flags |= MESH_FC_MOREFRAG;
    }
    if (hdr->retry) {
        flags |= MESH_FC_RETRY;
    }
    if (hdr->pwr_mgmt) {
        flags |= MESH_FC_PWRMGT;
    }
    if (hdr->more_data) {
        flags |= MESH_FC_MOREDATA;
    }
    if (hdr->protected_frame) {
        flags |= MESH_FC_PROTECTED;
    }
    if (hdr->order) {
        flags |= MESH_FC_ORDER;
    }

    uint16_t fc = (hdr->frame_control != 0u)
                  ? hdr->frame_control
                  : mesh_fc_make(hdr->type, hdr->subtype, flags);
    uint16_t seq_ctrl = (hdr->seq_ctrl != 0u)
                        ? hdr->seq_ctrl
                        : mesh_seq_ctrl_make(hdr->seq_num, hdr->frag_num);

    if (!mesh_buf_write_le16(b, fc) ||
        !mesh_buf_write_le16(b, hdr->duration) ||
        !mesh_buf_write_bytes(b, hdr->addr1, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_bytes(b, hdr->addr2, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_bytes(b, hdr->addr3, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_le16(b, seq_ctrl)) {
        return false;
    }

    bool need_a4 = hdr->has_addr4 ||
                   (((fc & MESH_FC_TYPE_MASK) >> 2) == MESH_FC_TYPE_DATA &&
                    (fc & MESH_FC_TODS) != 0u &&
                    (fc & MESH_FC_FROMDS) != 0u);
    if (need_a4) {
        if (!mesh_buf_write_bytes(b, hdr->addr4, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }

    bool need_qos = hdr->has_qos ||
                    (((fc & MESH_FC_TYPE_MASK) >> 2) == MESH_FC_TYPE_DATA &&
                     (((fc & MESH_FC_STYPE_MASK) >> 4) & 0x08u) != 0u);
    if (need_qos) {
        if (!mesh_buf_write_le16(b, hdr->qos_ctrl)) {
            return false;
        }
    }

    return true;
}

/* --------------------------------------------------------------------------
 * IE Iterator & Structured IE Codecs
 * -------------------------------------------------------------------------- */

void mesh_ie_iter_init(mesh_ie_iter_t *it, const uint8_t *ies, size_t len)
{
    if (!it) {
        return;
    }
    it->base = ies;
    it->ptr = ies;
    it->remaining = len;
    it->err = (ies == NULL && len > 0);
}

bool mesh_ie_iter_next(mesh_ie_iter_t *it, mesh_ie_t *ie)
{
    if (!it || it->err || !it->ptr || it->remaining == 0u) {
        return false;
    }
    if (it->remaining < 2u) {
        it->err = true;
        return false;
    }
    uint8_t id = it->ptr[0];
    uint8_t len = it->ptr[1];
    if ((size_t)len > (it->remaining - 2u)) {
        it->err = true;
        return false;
    }
    if (ie) {
        ie->id = id;
        ie->len = len;
        ie->val = it->ptr + 2;
        ie->frame_offset = (it->base != NULL && it->ptr >= it->base)
                           ? (size_t)(it->ptr - it->base)
                           : 0u;
    }
    it->ptr += 2u + (size_t)len;
    it->remaining -= 2u + (size_t)len;
    return true;
}

bool mesh_write_ie_raw(mesh_buf_t *b, uint8_t id, const void *val, uint8_t len)
{
    if (!mesh_buf_write_u8(b, id) || !mesh_buf_write_u8(b, len)) {
        return false;
    }
    if (len > 0u) {
        return mesh_buf_write_bytes(b, val, len);
    }
    return true;
}

bool mesh_parse_ssid_ie(const uint8_t *val, size_t len, uint8_t *ssid_out, uint8_t *ssid_len_out)
{
    if (len > MESH_SSID_MAX_LEN || (len > 0u && !val)) {
        return false;
    }
    if (ssid_out && len > 0u) {
        memcpy(ssid_out, val, len);
    }
    if (ssid_len_out) {
        *ssid_len_out = (uint8_t)len;
    }
    return true;
}

bool mesh_write_ssid_ie(mesh_buf_t *b, const uint8_t *ssid, uint8_t ssid_len)
{
    if (ssid_len > MESH_SSID_MAX_LEN) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_SSID, ssid, ssid_len);
}

bool mesh_parse_rates_ie(const uint8_t *val, size_t len, uint8_t *rates_out, size_t max_len, uint8_t *len_out)
{
    if (!val || len == 0u || len > max_len || len > 255u) {
        return false;
    }
    if (rates_out) {
        memcpy(rates_out, val, len);
    }
    if (len_out) {
        *len_out = (uint8_t)len;
    }
    return true;
}

bool mesh_write_supp_rates_ie(mesh_buf_t *b, const uint8_t *rates, uint8_t len)
{
    if (!rates || len == 0u || len > MESH_RATES_MAX_LEN) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_SUPP_RATES, rates, len);
}

bool mesh_write_ext_rates_ie(mesh_buf_t *b, const uint8_t *rates, uint8_t len)
{
    if (!rates || len == 0u || len > MESH_EXT_RATES_MAX_LEN) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_EXT_SUPP_RATES, rates, len);
}

bool mesh_parse_ds_params_ie(const uint8_t *val, size_t len, uint8_t *channel_out)
{
    if (!val || len != 1u) {
        return false;
    }
    if (channel_out) {
        *channel_out = val[0];
    }
    return true;
}

bool mesh_write_ds_params_ie(mesh_buf_t *b, uint8_t channel)
{
    return mesh_write_ie_raw(b, MESH_EID_DS_PARAMS, &channel, 1u);
}

bool mesh_parse_rsn_ie(const uint8_t *val, size_t len, mesh_rsn_ie_t *out)
{
    if (!val || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);

    if (!mesh_buf_read_le16(&b, &out->version) || out->version != 1u) {
        return false;
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }
    if (!mesh_buf_read_be32(&b, &out->group_cipher)) {
        return false;
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    if (!mesh_buf_read_le16(&b, &out->pairwise_count)) {
        return false;
    }
    if (out->pairwise_count == 0u || out->pairwise_count > MESH_RSN_MAX_CIPHERS) {
        return false;
    }
    for (uint16_t i = 0; i < out->pairwise_count; i++) {
        if (!mesh_buf_read_be32(&b, &out->pairwise_ciphers[i])) {
            return false;
        }
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    if (!mesh_buf_read_le16(&b, &out->akm_count)) {
        return false;
    }
    if (out->akm_count == 0u || out->akm_count > MESH_RSN_MAX_AKMS) {
        return false;
    }
    for (uint16_t i = 0; i < out->akm_count; i++) {
        if (!mesh_buf_read_be32(&b, &out->akm_suites[i])) {
            return false;
        }
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    out->has_caps = true;
    if (!mesh_buf_read_le16(&b, &out->rsn_caps)) {
        return false;
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    uint16_t pmkid_cnt = 0;
    if (!mesh_buf_read_le16(&b, &pmkid_cnt)) {
        return false;
    }
    if (pmkid_cnt > MESH_RSN_MAX_PMKIDS) {
        /* Skip excess PMKIDs safely while checking bounds */
        for (uint16_t i = 0; i < pmkid_cnt; i++) {
            uint8_t tmp[16];
            if (!mesh_buf_read_bytes(&b, tmp, sizeof(tmp))) {
                return false;
            }
            if (i < MESH_RSN_MAX_PMKIDS) {
                memcpy(out->pmkids[i], tmp, sizeof(tmp));
            }
        }
        out->pmkid_count = MESH_RSN_MAX_PMKIDS;
    } else {
        out->pmkid_count = pmkid_cnt;
        for (uint16_t i = 0; i < pmkid_cnt; i++) {
            if (!mesh_buf_read_bytes(&b, out->pmkids[i], 16u)) {
                return false;
            }
        }
    }
    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    out->has_group_mgmt = true;
    if (!mesh_buf_read_be32(&b, &out->group_mgmt_cipher)) {
        return false;
    }
    return true;
}

bool mesh_write_rsn_ie(mesh_buf_t *b, const mesh_rsn_ie_t *rsn)
{
    if (!b || !rsn || rsn->pairwise_count > MESH_RSN_MAX_CIPHERS ||
        rsn->akm_count > MESH_RSN_MAX_AKMS || rsn->pmkid_count > MESH_RSN_MAX_PMKIDS) {
        return false;
    }

    uint8_t body[128];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));

    uint16_t ver = (rsn->version != 0u) ? rsn->version : 1u;
    if (!mesh_buf_write_le16(&ib, ver) ||
        !mesh_buf_write_be32(&ib, rsn->group_cipher) ||
        !mesh_buf_write_le16(&ib, rsn->pairwise_count)) {
        return false;
    }
    for (uint16_t i = 0; i < rsn->pairwise_count; i++) {
        if (!mesh_buf_write_be32(&ib, rsn->pairwise_ciphers[i])) {
            return false;
        }
    }
    if (!mesh_buf_write_le16(&ib, rsn->akm_count)) {
        return false;
    }
    for (uint16_t i = 0; i < rsn->akm_count; i++) {
        if (!mesh_buf_write_be32(&ib, rsn->akm_suites[i])) {
            return false;
        }
    }

    if (rsn->has_caps || rsn->pmkid_count > 0u || rsn->has_group_mgmt) {
        if (!mesh_buf_write_le16(&ib, rsn->rsn_caps)) {
            return false;
        }
    }
    if (rsn->pmkid_count > 0u || rsn->has_group_mgmt) {
        if (!mesh_buf_write_le16(&ib, rsn->pmkid_count)) {
            return false;
        }
        for (uint16_t i = 0; i < rsn->pmkid_count; i++) {
            if (!mesh_buf_write_bytes(&ib, rsn->pmkids[i], 16u)) {
                return false;
            }
        }
    }
    if (rsn->has_group_mgmt) {
        if (!mesh_buf_write_be32(&ib, rsn->group_mgmt_cipher)) {
            return false;
        }
    }

    return mesh_write_ie_raw(b, MESH_EID_RSN, body, (uint8_t)ib.len);
}

bool mesh_parse_mmie_ie(const uint8_t *val, size_t len, mesh_mmie_ie_t *out)
{
    if (!val || !out || len != MESH_MMIE_LEN) {
        return false;
    }
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);
    return mesh_buf_read_le16(&b, &out->key_id) &&
           mesh_buf_read_bytes(&b, out->ipn, 6u) &&
           mesh_buf_read_bytes(&b, out->mic, MESH_MMIE_MIC_LEN);
}

bool mesh_write_mmie_ie(mesh_buf_t *b, const mesh_mmie_ie_t *mmie)
{
    if (!b || !mmie) {
        return false;
    }
    uint8_t body[MESH_MMIE_LEN];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));
    if (!mesh_buf_write_le16(&ib, mmie->key_id) ||
        !mesh_buf_write_bytes(&ib, mmie->ipn, 6u) ||
        !mesh_buf_write_bytes(&ib, mmie->mic, MESH_MMIE_MIC_LEN)) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_MMIE, body, MESH_MMIE_LEN);
}

bool mesh_parse_mesh_config_ie(const uint8_t *val, size_t len, mesh_config_ie_t *out)
{
    if (!val || !out || len != 7u) {
        return false;
    }
    out->path_sel_proto = val[0];
    out->path_sel_metric = val[1];
    out->congestion_ctrl = val[2];
    out->sync_method = val[3];
    out->auth_proto = val[4];
    out->formation_info = val[5];
    out->capability = val[6];
    return true;
}

bool mesh_write_mesh_config_ie(mesh_buf_t *b, const mesh_config_ie_t *cfg)
{
    if (!b || !cfg) {
        return false;
    }
    uint8_t body[7] = {
        cfg->path_sel_proto,
        cfg->path_sel_metric,
        cfg->congestion_ctrl,
        cfg->sync_method,
        cfg->auth_proto,
        cfg->formation_info,
        cfg->capability
    };
    return mesh_write_ie_raw(b, MESH_EID_MESH_CONFIG, body, sizeof(body));
}

bool mesh_parse_mesh_id_ie(const uint8_t *val, size_t len, mesh_id_ie_t *out)
{
    if (!out || len > MESH_ID_MAX_LEN || (len > 0u && !val)) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    out->len = (uint8_t)len;
    if (len > 0u) {
        memcpy(out->mesh_id, val, len);
    }
    return true;
}

bool mesh_write_mesh_id_ie(mesh_buf_t *b, const mesh_id_ie_t *id)
{
    if (!b || !id || id->len > MESH_ID_MAX_LEN) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_MESH_ID, id->mesh_id, id->len);
}

bool mesh_parse_mpm_ie(const uint8_t *val, size_t len, uint8_t action_code, mesh_mpm_ie_t *out)
{
    if (!val || !out || len < 4u || (len & 1u) != 0u) {
        return false;
    }

    bool has_chosen_pmk = false;
    size_t base_len = len;
    if (len >= 20u) {
        has_chosen_pmk = true;
        base_len = len - 16u;
    }

    switch (action_code) {
    case MESH_ACTION_PEERING_OPEN:
        if (base_len != 4u) {
            return false;
        }
        break;
    case MESH_ACTION_PEERING_CONFIRM:
        if (base_len != 6u) {
            return false;
        }
        break;
    case MESH_ACTION_PEERING_CLOSE:
        if (base_len != 6u && base_len != 8u) {
            return false;
        }
        break;
    case 0u:
        if (base_len != 4u && base_len != 6u && base_len != 8u) {
            return false;
        }
        break;
    default:
        return false;
    }

    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, base_len);

    if (!mesh_buf_read_le16(&b, &out->protocol_id) ||
        !mesh_buf_read_le16(&b, &out->local_link_id)) {
        return false;
    }

    if (base_len == 6u) {
        uint16_t field2 = 0;
        if (!mesh_buf_read_le16(&b, &field2)) {
            return false;
        }
        if (action_code == MESH_ACTION_PEERING_CLOSE) {
            out->has_reason_code = true;
            out->reason_code = field2;
        } else {
            out->has_peer_link_id = true;
            out->peer_link_id = field2;
        }
    } else if (base_len == 8u) {
        out->has_peer_link_id = true;
        out->has_reason_code = true;
        if (!mesh_buf_read_le16(&b, &out->peer_link_id) ||
            !mesh_buf_read_le16(&b, &out->reason_code)) {
            return false;
        }
    }

    if (has_chosen_pmk) {
        out->has_chosen_pmk = true;
        memcpy(out->chosen_pmk, val + base_len, 16u);
    }
    return true;
}

bool mesh_write_mpm_ie(mesh_buf_t *b, const mesh_mpm_ie_t *mpm)
{
    if (!b || !mpm) {
        return false;
    }
    uint8_t body[24];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));

    if (!mesh_buf_write_le16(&ib, mpm->protocol_id) ||
        !mesh_buf_write_le16(&ib, mpm->local_link_id)) {
        return false;
    }
    if (mpm->has_peer_link_id) {
        if (!mesh_buf_write_le16(&ib, mpm->peer_link_id)) {
            return false;
        }
    }
    if (mpm->has_reason_code) {
        if (!mesh_buf_write_le16(&ib, mpm->reason_code)) {
            return false;
        }
    }
    if (mpm->has_chosen_pmk) {
        if (!mesh_buf_write_bytes(&ib, mpm->chosen_pmk, 16u)) {
            return false;
        }
    }
    return mesh_write_ie_raw(b, MESH_EID_MPM, body, (uint8_t)ib.len);
}

bool mesh_parse_rann_ie(const uint8_t *val, size_t len, mesh_rann_ie_t *out)
{
    if (!val || !out || len != 21u) {
        return false;
    }
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);
    return mesh_buf_read_u8(&b, &out->flags) &&
           mesh_buf_read_u8(&b, &out->hop_count) &&
           mesh_buf_read_u8(&b, &out->ttl) &&
           mesh_buf_read_bytes(&b, out->root_addr, MESH_MAC_ADDR_LEN) &&
           mesh_buf_read_le32(&b, &out->hwmp_seqno) &&
           mesh_buf_read_le32(&b, &out->interval) &&
           mesh_buf_read_le32(&b, &out->metric);
}

bool mesh_write_rann_ie(mesh_buf_t *b, const mesh_rann_ie_t *rann)
{
    if (!b || !rann) {
        return false;
    }
    uint8_t body[21];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));
    if (!mesh_buf_write_u8(&ib, rann->flags) ||
        !mesh_buf_write_u8(&ib, rann->hop_count) ||
        !mesh_buf_write_u8(&ib, rann->ttl) ||
        !mesh_buf_write_bytes(&ib, rann->root_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_le32(&ib, rann->hwmp_seqno) ||
        !mesh_buf_write_le32(&ib, rann->interval) ||
        !mesh_buf_write_le32(&ib, rann->metric)) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_RANN, body, sizeof(body));
}

bool mesh_parse_preq_ie(const uint8_t *val, size_t len, mesh_preq_ie_t *out)
{
    if (!val || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);

    if (!mesh_buf_read_u8(&b, &out->flags) ||
        !mesh_buf_read_u8(&b, &out->hop_count) ||
        !mesh_buf_read_u8(&b, &out->ttl) ||
        !mesh_buf_read_le32(&b, &out->preq_id) ||
        !mesh_buf_read_bytes(&b, out->orig_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_le32(&b, &out->orig_hwmp_seqno)) {
        return false;
    }

    if ((out->flags & MESH_PREQ_FLAG_AE) != 0u) {
        out->has_orig_ext_addr = true;
        if (!mesh_buf_read_bytes(&b, out->orig_ext_addr, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }

    if (!mesh_buf_read_le32(&b, &out->lifetime) ||
        !mesh_buf_read_le32(&b, &out->metric) ||
        !mesh_buf_read_u8(&b, &out->target_count)) {
        return false;
    }

    if (out->target_count > MESH_PREQ_MAX_TARGETS) {
        return false;
    }
    for (uint8_t i = 0; i < out->target_count; i++) {
        if (!mesh_buf_read_u8(&b, &out->targets[i].flags) ||
            !mesh_buf_read_bytes(&b, out->targets[i].target_addr, MESH_MAC_ADDR_LEN) ||
            !mesh_buf_read_le32(&b, &out->targets[i].target_hwmp_seqno)) {
            return false;
        }
    }

    return mesh_buf_remaining(&b) == 0u;
}

bool mesh_write_preq_ie(mesh_buf_t *b, const mesh_preq_ie_t *preq)
{
    if (!b || !preq || preq->target_count > MESH_PREQ_MAX_TARGETS) {
        return false;
    }
    uint8_t body[255];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));

    uint8_t flags = preq->flags;
    if (preq->has_orig_ext_addr) {
        flags |= MESH_PREQ_FLAG_AE;
    } else {
        flags &= (uint8_t)~MESH_PREQ_FLAG_AE;
    }

    if (!mesh_buf_write_u8(&ib, flags) ||
        !mesh_buf_write_u8(&ib, preq->hop_count) ||
        !mesh_buf_write_u8(&ib, preq->ttl) ||
        !mesh_buf_write_le32(&ib, preq->preq_id) ||
        !mesh_buf_write_bytes(&ib, preq->orig_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_le32(&ib, preq->orig_hwmp_seqno)) {
        return false;
    }
    if (preq->has_orig_ext_addr) {
        if (!mesh_buf_write_bytes(&ib, preq->orig_ext_addr, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    if (!mesh_buf_write_le32(&ib, preq->lifetime) ||
        !mesh_buf_write_le32(&ib, preq->metric) ||
        !mesh_buf_write_u8(&ib, preq->target_count)) {
        return false;
    }
    for (uint8_t i = 0; i < preq->target_count; i++) {
        if (!mesh_buf_write_u8(&ib, preq->targets[i].flags) ||
            !mesh_buf_write_bytes(&ib, preq->targets[i].target_addr, MESH_MAC_ADDR_LEN) ||
            !mesh_buf_write_le32(&ib, preq->targets[i].target_hwmp_seqno)) {
            return false;
        }
    }
    return mesh_write_ie_raw(b, MESH_EID_PREQ, body, (uint8_t)ib.len);
}

bool mesh_parse_prep_ie(const uint8_t *val, size_t len, mesh_prep_ie_t *out)
{
    if (!val || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);

    if (!mesh_buf_read_u8(&b, &out->flags) ||
        !mesh_buf_read_u8(&b, &out->hop_count) ||
        !mesh_buf_read_u8(&b, &out->ttl) ||
        !mesh_buf_read_bytes(&b, out->target_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_le32(&b, &out->target_hwmp_seqno)) {
        return false;
    }

    if ((out->flags & MESH_PREP_FLAG_AE) != 0u) {
        out->has_target_ext_addr = true;
        if (!mesh_buf_read_bytes(&b, out->target_ext_addr, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }

    if (!mesh_buf_read_le32(&b, &out->lifetime) ||
        !mesh_buf_read_le32(&b, &out->metric) ||
        !mesh_buf_read_bytes(&b, out->orig_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_read_le32(&b, &out->orig_hwmp_seqno)) {
        return false;
    }

    return mesh_buf_remaining(&b) == 0u;
}

bool mesh_write_prep_ie(mesh_buf_t *b, const mesh_prep_ie_t *prep)
{
    if (!b || !prep) {
        return false;
    }
    uint8_t body[64];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));

    uint8_t flags = prep->flags;
    if (prep->has_target_ext_addr) {
        flags |= MESH_PREP_FLAG_AE;
    } else {
        flags &= (uint8_t)~MESH_PREP_FLAG_AE;
    }

    if (!mesh_buf_write_u8(&ib, flags) ||
        !mesh_buf_write_u8(&ib, prep->hop_count) ||
        !mesh_buf_write_u8(&ib, prep->ttl) ||
        !mesh_buf_write_bytes(&ib, prep->target_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_le32(&ib, prep->target_hwmp_seqno)) {
        return false;
    }
    if (prep->has_target_ext_addr) {
        if (!mesh_buf_write_bytes(&ib, prep->target_ext_addr, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    if (!mesh_buf_write_le32(&ib, prep->lifetime) ||
        !mesh_buf_write_le32(&ib, prep->metric) ||
        !mesh_buf_write_bytes(&ib, prep->orig_addr, MESH_MAC_ADDR_LEN) ||
        !mesh_buf_write_le32(&ib, prep->orig_hwmp_seqno)) {
        return false;
    }

    return mesh_write_ie_raw(b, MESH_EID_PREP, body, (uint8_t)ib.len);
}

bool mesh_parse_perr_ie(const uint8_t *val, size_t len, mesh_perr_ie_t *out)
{
    if (!val || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, val, len);

    if (!mesh_buf_read_u8(&b, &out->ttl) ||
        !mesh_buf_read_u8(&b, &out->num_dests)) {
        return false;
    }
    if (out->num_dests > MESH_PERR_MAX_DESTS) {
        return false;
    }
    for (uint8_t i = 0; i < out->num_dests; i++) {
        mesh_perr_dest_t *d = &out->dests[i];
        if (!mesh_buf_read_u8(&b, &d->flags) ||
            !mesh_buf_read_bytes(&b, d->dest_addr, MESH_MAC_ADDR_LEN) ||
            !mesh_buf_read_le32(&b, &d->dest_hwmp_seqno)) {
            return false;
        }
        if ((d->flags & MESH_PERR_FLAG_AE) != 0u) {
            d->has_dest_ext_addr = true;
            if (!mesh_buf_read_bytes(&b, d->dest_ext_addr, MESH_MAC_ADDR_LEN)) {
                return false;
            }
        }
        if (!mesh_buf_read_le16(&b, &d->reason_code)) {
            return false;
        }
    }

    return mesh_buf_remaining(&b) == 0u;
}

bool mesh_write_perr_ie(mesh_buf_t *b, const mesh_perr_ie_t *perr)
{
    if (!b || !perr || perr->num_dests > MESH_PERR_MAX_DESTS) {
        return false;
    }
    uint8_t body[255];
    mesh_buf_t ib;
    mesh_buf_init_write(&ib, body, sizeof(body));

    if (!mesh_buf_write_u8(&ib, perr->ttl) ||
        !mesh_buf_write_u8(&ib, perr->num_dests)) {
        return false;
    }
    for (uint8_t i = 0; i < perr->num_dests; i++) {
        const mesh_perr_dest_t *d = &perr->dests[i];
        uint8_t flags = d->flags;
        if (d->has_dest_ext_addr) {
            flags |= MESH_PERR_FLAG_AE;
        } else {
            flags &= (uint8_t)~MESH_PERR_FLAG_AE;
        }
        if (!mesh_buf_write_u8(&ib, flags) ||
            !mesh_buf_write_bytes(&ib, d->dest_addr, MESH_MAC_ADDR_LEN) ||
            !mesh_buf_write_le32(&ib, d->dest_hwmp_seqno)) {
            return false;
        }
        if (d->has_dest_ext_addr) {
            if (!mesh_buf_write_bytes(&ib, d->dest_ext_addr, MESH_MAC_ADDR_LEN)) {
                return false;
            }
        }
        if (!mesh_buf_write_le16(&ib, d->reason_code)) {
            return false;
        }
    }
    return mesh_write_ie_raw(b, MESH_EID_PERR, body, (uint8_t)ib.len);
}

bool mesh_parse_ampe_body(const uint8_t *plain, size_t len, mesh_ampe_ie_t *out)
{
    if (!plain || !out || len < 68u) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, plain, len);

    if (!mesh_buf_read_be32(&b, &out->selected_pairwise_cipher) ||
        !mesh_buf_read_bytes(&b, out->local_nonce, MESH_NONCE_LEN) ||
        !mesh_buf_read_bytes(&b, out->peer_nonce, MESH_NONCE_LEN)) {
        return false;
    }

    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    /* GTKdata: MGTK (16B) + Key RSC (8B) + GTKExpirationTime (4B) = 28 bytes */
    if (mesh_buf_remaining(&b) < 28u) {
        return false;
    }
    out->has_mgtk = true;
    if (!mesh_buf_read_bytes(&b, out->mgtk, MESH_KEY_128_LEN) ||
        !mesh_buf_read_bytes(&b, out->key_rsc, MESH_KEY_RSC_LEN) ||
        !mesh_buf_read_le32(&b, &out->key_expiration)) {
        return false;
    }

    if (mesh_buf_remaining(&b) == 0u) {
        return true;
    }

    /* IGTKdata (IEEE 802.11-2020 §9.4.2.126): Key ID (2B LE) + IPN (6B) + IGTK (16B) = 24 bytes */
    if (mesh_buf_remaining(&b) == 24u) {
        out->has_igtk = true;
        return mesh_buf_read_le16(&b, &out->igtk_key_id) &&
               mesh_buf_read_bytes(&b, out->igtk_ipn, 6u) &&
               mesh_buf_read_bytes(&b, out->igtk, MESH_KEY_128_LEN);
    }

    return false;
}

bool mesh_write_ampe_body(mesh_buf_t *b, const mesh_ampe_ie_t *ampe)
{
    if (!b || !ampe) {
        return false;
    }
    if (!mesh_buf_write_be32(b, ampe->selected_pairwise_cipher) ||
        !mesh_buf_write_bytes(b, ampe->local_nonce, MESH_NONCE_LEN) ||
        !mesh_buf_write_bytes(b, ampe->peer_nonce, MESH_NONCE_LEN)) {
        return false;
    }
    if (ampe->has_mgtk) {
        if (!mesh_buf_write_bytes(b, ampe->mgtk, MESH_KEY_128_LEN) ||
            !mesh_buf_write_bytes(b, ampe->key_rsc, MESH_KEY_RSC_LEN) ||
            !mesh_buf_write_le32(b, ampe->key_expiration)) {
            return false;
        }
    }
    if (ampe->has_igtk) {
        /* Raw IGTKdata: Key ID (2B LE) || IPN (6B) || IGTK (16B) */
        if (!mesh_buf_write_le16(b, ampe->igtk_key_id) ||
            !mesh_buf_write_bytes(b, ampe->igtk_ipn, 6u) ||
            !mesh_buf_write_bytes(b, ampe->igtk, MESH_KEY_128_LEN)) {
            return false;
        }
    }
    return true;
}

bool mesh_parse_mic_ie(const uint8_t *val, size_t len, uint8_t mic_out[MESH_MIC_LEN])
{
    if (!val || !mic_out || len != MESH_MIC_LEN) {
        return false;
    }
    memcpy(mic_out, val, MESH_MIC_LEN);
    return true;
}

bool mesh_write_mic_ie(mesh_buf_t *b, const uint8_t mic[MESH_MIC_LEN])
{
    if (!b || !mic) {
        return false;
    }
    return mesh_write_ie_raw(b, MESH_EID_MIC, mic, MESH_MIC_LEN);
}

/* --------------------------------------------------------------------------
 * Management / Action Frame Codecs
 * -------------------------------------------------------------------------- */

bool mesh_frame_parse_beacon(const uint8_t *body, size_t body_len, mesh_beacon_t *out)
{
    if (!body || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, body, body_len);

    if (!mesh_buf_read_le64(&b, &out->timestamp) ||
        !mesh_buf_read_le16(&b, &out->beacon_interval) ||
        !mesh_buf_read_le16(&b, &out->capability)) {
        return false;
    }

    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, mesh_buf_read_ptr(&b), mesh_buf_remaining(&b));
    while (mesh_ie_iter_next(&it, &ie)) {
        switch (ie.id) {
        case MESH_EID_SSID:
            if (!mesh_parse_ssid_ie(ie.val, ie.len, out->ssid, &out->ssid_len)) {
                return false;
            }
            out->has_ssid = true;
            break;
        case MESH_EID_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->supp_rates,
                                     sizeof(out->supp_rates), &out->supp_rates_len)) {
                return false;
            }
            out->has_supp_rates = true;
            break;
        case MESH_EID_EXT_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->ext_rates,
                                     sizeof(out->ext_rates), &out->ext_rates_len)) {
                return false;
            }
            out->has_ext_rates = true;
            break;
        case MESH_EID_DS_PARAMS:
            if (!mesh_parse_ds_params_ie(ie.val, ie.len, &out->channel)) {
                return false;
            }
            out->has_ds_params = true;
            break;
        case MESH_EID_RSN:
            if (!mesh_parse_rsn_ie(ie.val, ie.len, &out->rsn)) {
                return false;
            }
            out->has_rsn = true;
            break;
        case MESH_EID_MESH_ID:
            if (!mesh_parse_mesh_id_ie(ie.val, ie.len, &out->mesh_id)) {
                return false;
            }
            out->has_mesh_id = true;
            break;
        case MESH_EID_MESH_CONFIG:
            if (!mesh_parse_mesh_config_ie(ie.val, ie.len, &out->mesh_config)) {
                return false;
            }
            out->has_mesh_config = true;
            break;
        case MESH_EID_RSNX:
            if (ie.len <= sizeof(out->rsnx_caps)) {
                out->has_rsnx = true;
                out->rsnx_len = ie.len;
                if (ie.len > 0u) {
                    memcpy(out->rsnx_caps, ie.val, ie.len);
                }
            }
            break;
        default:
            break;
        }
    }

    return !it.err;
}

bool mesh_frame_build_beacon(mesh_buf_t *b, bool is_probe_resp,
                             const uint8_t ra[MESH_MAC_ADDR_LEN],
                             const uint8_t ta[MESH_MAC_ADDR_LEN],
                             uint16_t seq_num,
                             const mesh_beacon_t *beacon)
{
    if (!b || !ra || !ta || !beacon) {
        return false;
    }

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = is_probe_resp ? MESH_FC_STYPE_PROBE_RESP : MESH_FC_STYPE_BEACON;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ta, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    if (!mesh_frame_write_hdr(b, &hdr) ||
        !mesh_buf_write_le64(b, beacon->timestamp) ||
        !mesh_buf_write_le16(b, beacon->beacon_interval) ||
        !mesh_buf_write_le16(b, beacon->capability)) {
        return false;
    }

    if (beacon->has_ssid) {
        if (!mesh_write_ssid_ie(b, beacon->ssid, beacon->ssid_len)) {
            return false;
        }
    }
    if (beacon->has_supp_rates) {
        if (!mesh_write_supp_rates_ie(b, beacon->supp_rates, beacon->supp_rates_len)) {
            return false;
        }
    }
    if (beacon->has_ds_params) {
        if (!mesh_write_ds_params_ie(b, beacon->channel)) {
            return false;
        }
    }
    if (beacon->has_ext_rates) {
        if (!mesh_write_ext_rates_ie(b, beacon->ext_rates, beacon->ext_rates_len)) {
            return false;
        }
    }
    if (beacon->has_rsn) {
        if (!mesh_write_rsn_ie(b, &beacon->rsn)) {
            return false;
        }
    }
    if (beacon->has_mesh_id) {
        if (!mesh_write_mesh_id_ie(b, &beacon->mesh_id)) {
            return false;
        }
    }
    if (beacon->has_mesh_config) {
        if (!mesh_write_mesh_config_ie(b, &beacon->mesh_config)) {
            return false;
        }
    }
    if (beacon->has_rsnx && beacon->rsnx_len > 0u) {
        if (!mesh_write_ie_raw(b, MESH_EID_RSNX, beacon->rsnx_caps, beacon->rsnx_len)) {
            return false;
        }
    }

    return true;
}

bool mesh_frame_parse_probe_req(const uint8_t *body, size_t body_len, mesh_probe_req_t *out)
{
    if (!body || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, body, body_len);
    while (mesh_ie_iter_next(&it, &ie)) {
        switch (ie.id) {
        case MESH_EID_SSID:
            if (!mesh_parse_ssid_ie(ie.val, ie.len, out->ssid, &out->ssid_len)) {
                return false;
            }
            out->has_ssid = true;
            break;
        case MESH_EID_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->supp_rates,
                                     sizeof(out->supp_rates), &out->supp_rates_len)) {
                return false;
            }
            out->has_supp_rates = true;
            break;
        case MESH_EID_EXT_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->ext_rates,
                                     sizeof(out->ext_rates), &out->ext_rates_len)) {
                return false;
            }
            out->has_ext_rates = true;
            break;
        case MESH_EID_MESH_ID:
            if (!mesh_parse_mesh_id_ie(ie.val, ie.len, &out->mesh_id)) {
                return false;
            }
            out->has_mesh_id = true;
            break;
        default:
            break;
        }
    }
    return !it.err;
}

bool mesh_frame_build_probe_req(mesh_buf_t *b,
                                const uint8_t ra[MESH_MAC_ADDR_LEN],
                                const uint8_t ta[MESH_MAC_ADDR_LEN],
                                const uint8_t bssid[MESH_MAC_ADDR_LEN],
                                uint16_t seq_num,
                                const mesh_probe_req_t *req)
{
    if (!b || !ra || !ta || !bssid || !req) {
        return false;
    }
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_PROBE_REQ;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, bssid, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    if (!mesh_frame_write_hdr(b, &hdr)) {
        return false;
    }
    if (req->has_ssid && !mesh_write_ssid_ie(b, req->ssid, req->ssid_len)) {
        return false;
    }
    if (req->has_supp_rates && !mesh_write_supp_rates_ie(b, req->supp_rates, req->supp_rates_len)) {
        return false;
    }
    if (req->has_ext_rates && !mesh_write_ext_rates_ie(b, req->ext_rates, req->ext_rates_len)) {
        return false;
    }
    if (req->has_mesh_id && !mesh_write_mesh_id_ie(b, &req->mesh_id)) {
        return false;
    }
    return true;
}

bool mesh_frame_parse_sae_auth(const uint8_t *body, size_t body_len,
                               uint16_t *auth_seq_out,
                               mesh_sae_commit_t *commit_out,
                               mesh_sae_confirm_t *confirm_out)
{
    if (!body || !auth_seq_out) {
        return false;
    }
    mesh_buf_t b;
    mesh_buf_init_read(&b, body, body_len);

    uint16_t auth_alg = 0;
    uint16_t auth_seq = 0;
    uint16_t status_code = 0;
    if (!mesh_buf_read_le16(&b, &auth_alg) ||
        !mesh_buf_read_le16(&b, &auth_seq) ||
        !mesh_buf_read_le16(&b, &status_code)) {
        return false;
    }
    if (auth_alg != MESH_AUTH_ALG_SAE) {
        return false;
    }

    *auth_seq_out = auth_seq;

    if (auth_seq == MESH_SAE_SEQ_COMMIT) {
        if (!commit_out) {
            return false;
        }
        memset(commit_out, 0, sizeof(*commit_out));
        commit_out->status_code = status_code;
        commit_out->is_h2e = (status_code == MESH_STATUS_SAE_HASH_TO_ELEMENT);

        /* Reject/failure status without body (e.g., status 1 or status 77 with group) */
        if (mesh_buf_remaining(&b) == 0u) {
            return (status_code != MESH_STATUS_SUCCESS &&
                    status_code != MESH_STATUS_SAE_HASH_TO_ELEMENT);
        }

        if (!mesh_buf_read_le16(&b, &commit_out->group)) {
            return false;
        }

        if (status_code == MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
            size_t rem = mesh_buf_remaining(&b);
            const uint8_t *rem_ptr = mesh_buf_read_ptr(&b);
            if (rem == 0u || !rem_ptr) {
                return false;
            }
            /* IEEE 802.11-2020 §12.4.7.2: H2E wraps token inside Anti-Clogging
             * Token Container (EID 255, len = 1 + token_len, ExtID 93). */
            if (rem >= 3u && rem_ptr[0] == MESH_EID_EXTENSION &&
                (size_t)rem_ptr[1] + 2u == rem &&
                rem_ptr[1] >= 1u &&
                rem_ptr[2] == MESH_EID_EXT_ANTI_CLOGGING_TOKEN) {
                size_t tlen = (size_t)rem_ptr[1] - 1u;
                if (tlen == 0u || tlen > MESH_SAE_MAX_TOKEN_LEN) {
                    return false;
                }
                commit_out->is_h2e = true;
                commit_out->has_token = true;
                commit_out->token_len = (uint8_t)tlen;
                memcpy(commit_out->token, rem_ptr + 3, tlen);
                return mesh_buf_skip(&b, rem);
            }
            if (rem > MESH_SAE_MAX_TOKEN_LEN) {
                return false;
            }
            commit_out->is_h2e = false;
            commit_out->has_token = true;
            commit_out->token_len = (uint8_t)rem;
            return mesh_buf_read_bytes(&b, commit_out->token, rem);
        }

        if (status_code != MESH_STATUS_SUCCESS &&
            status_code != MESH_STATUS_SAE_HASH_TO_ELEMENT) {
            return true;
        }

        /* Only Group 19 scalar(32) + element(64) layout when group == 19 */
        if (commit_out->group != MESH_SAE_GROUP_P256) {
            /* Still valid parse so caller can reply with status 77 (UNSUPPORTED_GROUP) */
            return true;
        }

        size_t rem = mesh_buf_remaining(&b);
        size_t se_len = MESH_SAE_P256_SCALAR_LEN + MESH_SAE_P256_ELEMENT_LEN;
        if (rem < se_len) {
            return false;
        }

        if (!commit_out->is_h2e) {
            if (rem > se_len) {
                size_t tlen = rem - se_len;
                if (tlen > MESH_SAE_MAX_TOKEN_LEN) {
                    return false;
                }
                commit_out->has_token = true;
                commit_out->token_len = (uint8_t)tlen;
                if (!mesh_buf_read_bytes(&b, commit_out->token, tlen)) {
                    return false;
                }
            }
            commit_out->has_scalar_elem = true;
            return mesh_buf_read_bytes(&b, commit_out->scalar, MESH_SAE_P256_SCALAR_LEN) &&
                   mesh_buf_read_bytes(&b, commit_out->element, MESH_SAE_P256_ELEMENT_LEN);
        }

        /* H2E: scalar + element followed by optional Extension IEs */
        commit_out->has_scalar_elem = true;
        if (!mesh_buf_read_bytes(&b, commit_out->scalar, MESH_SAE_P256_SCALAR_LEN) ||
            !mesh_buf_read_bytes(&b, commit_out->element, MESH_SAE_P256_ELEMENT_LEN)) {
            return false;
        }

        if (mesh_buf_remaining(&b) > 0u) {
            mesh_ie_iter_t it;
            mesh_ie_t ie;
            mesh_ie_iter_init(&it, mesh_buf_read_ptr(&b), mesh_buf_remaining(&b));
            while (mesh_ie_iter_next(&it, &ie)) {
                if (ie.id == MESH_EID_EXTENSION && ie.len >= 1u) {
                    uint8_t ext_id = ie.val[0];
                    const uint8_t *eval = ie.val + 1;
                    size_t elen = (size_t)ie.len - 1u;
                    if (ext_id == MESH_EID_EXT_ANTI_CLOGGING_TOKEN &&
                        elen > 0u && elen <= MESH_SAE_MAX_TOKEN_LEN) {
                        commit_out->has_token = true;
                        commit_out->token_len = (uint8_t)elen;
                        memcpy(commit_out->token, eval, elen);
                    } else if (ext_id == MESH_EID_EXT_REJECTED_GROUPS &&
                               (elen & 1u) == 0u) {
                        commit_out->has_rejected_groups = true;
                        size_t cnt = elen / 2u;
                        if (cnt > 8u) {
                            cnt = 8u;
                        }
                        commit_out->rejected_groups_count = (uint8_t)cnt;
                        for (size_t i = 0; i < cnt; i++) {
                            commit_out->rejected_groups[i] =
                                (uint16_t)((uint16_t)eval[i * 2u] |
                                           ((uint16_t)eval[i * 2u + 1u] << 8));
                        }
                    }
                }
            }
            if (it.err) {
                return false;
            }
        }
        return true;
    }

    if (auth_seq == MESH_SAE_SEQ_CONFIRM) {
        if (!confirm_out) {
            return false;
        }
        memset(confirm_out, 0, sizeof(*confirm_out));
        confirm_out->status_code = status_code;
        if (mesh_buf_remaining(&b) == 0u && status_code != MESH_STATUS_SUCCESS) {
            return true;
        }
        return mesh_buf_read_le16(&b, &confirm_out->send_confirm) &&
               mesh_buf_read_bytes(&b, confirm_out->confirm, MESH_SAE_CONFIRM_LEN);
    }

    return false;
}

bool mesh_frame_build_sae_commit(mesh_buf_t *b,
                                 const uint8_t ra[MESH_MAC_ADDR_LEN],
                                 const uint8_t ta[MESH_MAC_ADDR_LEN],
                                 uint16_t seq_num,
                                 const mesh_sae_commit_t *commit)
{
    if (!b || !ra || !ta || !commit) {
        return false;
    }

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_AUTH;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ta, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    if (!mesh_frame_write_hdr(b, &hdr) ||
        !mesh_buf_write_le16(b, MESH_AUTH_ALG_SAE) ||
        !mesh_buf_write_le16(b, MESH_SAE_SEQ_COMMIT) ||
        !mesh_buf_write_le16(b, commit->status_code)) {
        return false;
    }

    if (commit->status_code == MESH_STATUS_ANTI_CLOGGING_TOKEN_REQ) {
        if (!commit->has_token || commit->token_len == 0u ||
            commit->token_len > MESH_SAE_MAX_TOKEN_LEN) {
            return false;
        }
        if (!mesh_buf_write_le16(b, commit->group)) {
            return false;
        }
        if (commit->is_h2e) {
            uint8_t ext_buf[1u + MESH_SAE_MAX_TOKEN_LEN];
            ext_buf[0] = MESH_EID_EXT_ANTI_CLOGGING_TOKEN;
            memcpy(ext_buf + 1, commit->token, commit->token_len);
            return mesh_write_ie_raw(b, MESH_EID_EXTENSION, ext_buf,
                                     (uint8_t)(1u + commit->token_len));
        }
        return mesh_buf_write_bytes(b, commit->token, commit->token_len);
    }

    if (commit->status_code != MESH_STATUS_SUCCESS &&
        commit->status_code != MESH_STATUS_SAE_HASH_TO_ELEMENT) {
        if (commit->status_code == MESH_STATUS_UNSUPPORTED_GROUP && commit->group != 0u) {
            return mesh_buf_write_le16(b, commit->group);
        }
        return true;
    }

    if (!commit->has_scalar_elem) {
        return false;
    }

    if (!mesh_buf_write_le16(b, commit->group)) {
        return false;
    }

    bool h2e = commit->is_h2e || (commit->status_code == MESH_STATUS_SAE_HASH_TO_ELEMENT);
    if (!h2e && commit->has_token && commit->token_len > 0u) {
        if (commit->token_len > MESH_SAE_MAX_TOKEN_LEN ||
            !mesh_buf_write_bytes(b, commit->token, commit->token_len)) {
            return false;
        }
    }

    if (!mesh_buf_write_bytes(b, commit->scalar, MESH_SAE_P256_SCALAR_LEN) ||
        !mesh_buf_write_bytes(b, commit->element, MESH_SAE_P256_ELEMENT_LEN)) {
        return false;
    }

    if (h2e && commit->has_rejected_groups && commit->rejected_groups_count > 0u) {
        if (commit->rejected_groups_count > 8u) {
            return false;
        }
        uint8_t ext_buf[1u + 16u];
        mesh_buf_t eb;
        mesh_buf_init_write(&eb, ext_buf, sizeof(ext_buf));
        if (!mesh_buf_write_u8(&eb, MESH_EID_EXT_REJECTED_GROUPS)) {
            return false;
        }
        for (uint8_t i = 0; i < commit->rejected_groups_count; i++) {
            if (!mesh_buf_write_le16(&eb, commit->rejected_groups[i])) {
                return false;
            }
        }
        if (!mesh_write_ie_raw(b, MESH_EID_EXTENSION, ext_buf, (uint8_t)eb.len)) {
            return false;
        }
    }

    if (h2e && commit->has_token && commit->token_len > 0u) {
        if (commit->token_len > MESH_SAE_MAX_TOKEN_LEN) {
            return false;
        }
        uint8_t ext_buf[1u + MESH_SAE_MAX_TOKEN_LEN];
        ext_buf[0] = MESH_EID_EXT_ANTI_CLOGGING_TOKEN;
        memcpy(ext_buf + 1, commit->token, commit->token_len);
        if (!mesh_write_ie_raw(b, MESH_EID_EXTENSION, ext_buf,
                               (uint8_t)(1u + commit->token_len))) {
            return false;
        }
    }

    return true;
}

bool mesh_frame_build_sae_confirm(mesh_buf_t *b,
                                  const uint8_t ra[MESH_MAC_ADDR_LEN],
                                  const uint8_t ta[MESH_MAC_ADDR_LEN],
                                  uint16_t seq_num,
                                  const mesh_sae_confirm_t *confirm)
{
    if (!b || !ra || !ta || !confirm) {
        return false;
    }

    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_AUTH;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ta, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    return mesh_frame_write_hdr(b, &hdr) &&
           mesh_buf_write_le16(b, MESH_AUTH_ALG_SAE) &&
           mesh_buf_write_le16(b, MESH_SAE_SEQ_CONFIRM) &&
           mesh_buf_write_le16(b, confirm->status_code) &&
           mesh_buf_write_le16(b, confirm->send_confirm) &&
           mesh_buf_write_bytes(b, confirm->confirm, MESH_SAE_CONFIRM_LEN);
}

bool mesh_frame_parse_deauth(const uint8_t *body, size_t body_len,
                             uint16_t *reason_code_out,
                             bool *has_mmie_out, mesh_mmie_ie_t *mmie_out,
                             size_t *mmie_offset_out)
{
    if (!body || !reason_code_out) {
        return false;
    }
    mesh_buf_t b;
    mesh_buf_init_read(&b, body, body_len);
    if (!mesh_buf_read_le16(&b, reason_code_out)) {
        return false;
    }
    if (has_mmie_out) {
        *has_mmie_out = false;
    }
    if (mesh_buf_remaining(&b) > 0u) {
        size_t off = 0u;
        mesh_mmie_ie_t tmp;
        if (mesh_frame_find_mmie_offset(body, body_len, 2u, &off, &tmp)) {
            if (has_mmie_out) {
                *has_mmie_out = true;
            }
            if (mmie_out) {
                *mmie_out = tmp;
            }
            if (mmie_offset_out) {
                *mmie_offset_out = off;
            }
        }
    }
    return true;
}

bool mesh_frame_build_deauth(mesh_buf_t *b,
                             const uint8_t ra[MESH_MAC_ADDR_LEN],
                             const uint8_t ta[MESH_MAC_ADDR_LEN],
                             uint16_t seq_num, uint16_t reason_code)
{
    if (!b || !ra || !ta) {
        return false;
    }
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_DEAUTH;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ta, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    return mesh_frame_write_hdr(b, &hdr) &&
           mesh_buf_write_le16(b, reason_code);
}

bool mesh_frame_find_mic_offset(const uint8_t *action_body, size_t action_body_len,
                                size_t *body_before_mic_len,
                                const uint8_t **mic_val, size_t *mic_len,
                                const uint8_t **ampe_val, size_t *ampe_len)
{
    if (!action_body || action_body_len < 2u) {
        return false;
    }
    uint8_t cat = action_body[0];
    uint8_t act = action_body[1];
    if (cat != MESH_ACTION_CAT_SELF_PROTECTED) {
        return false;
    }
    size_t ie_start = 2u;
    if (act == MESH_ACTION_PEERING_OPEN) {
        ie_start = 4u; /* category + action + capability(2) */
    } else if (act == MESH_ACTION_PEERING_CONFIRM) {
        ie_start = 6u; /* category + action + capability(2) + aid(2) */
    } else if (act == MESH_ACTION_PEERING_CLOSE) {
        ie_start = 2u; /* category + action */
    } else {
        return false;
    }

    if (action_body_len < ie_start) {
        return false;
    }

    bool found_mic = false;
    if (mic_val) {
        *mic_val = NULL;
    }
    if (mic_len) {
        *mic_len = 0u;
    }
    if (ampe_val) {
        *ampe_val = NULL;
    }
    if (ampe_len) {
        *ampe_len = 0u;
    }
    if (body_before_mic_len) {
        *body_before_mic_len = action_body_len;
    }

    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, action_body + ie_start, action_body_len - ie_start);
    while (mesh_ie_iter_next(&it, &ie)) {
        size_t abs_off = ie_start + ie.frame_offset;
        if (ie.id == MESH_EID_MIC) {
            if (body_before_mic_len) {
                *body_before_mic_len = abs_off;
            }
            if (mic_val) {
                *mic_val = ie.val;
            }
            if (mic_len) {
                *mic_len = ie.len;
            }
            /* IEEE 802.11s §12.11.5: everything after MIC IE is encrypted AMPE IE */
            if (ampe_val) {
                *ampe_val = (it.remaining > 0u) ? it.ptr : NULL;
            }
            if (ampe_len) {
                *ampe_len = it.remaining;
            }
            found_mic = true;
            break;
        }
    }

    return !it.err && found_mic;
}

bool mesh_frame_parse_self_prot(const uint8_t *body, size_t body_len,
                                mesh_self_prot_frame_t *out)
{
    if (!body || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, body, body_len);

    uint8_t category = 0;
    if (!mesh_buf_read_u8(&b, &category) ||
        !mesh_buf_read_u8(&b, &out->action_code)) {
        return false;
    }
    if (category != MESH_ACTION_CAT_SELF_PROTECTED) {
        return false;
    }

    if (out->action_code == MESH_ACTION_PEERING_OPEN) {
        if (!mesh_buf_read_le16(&b, &out->capability)) {
            return false;
        }
    } else if (out->action_code == MESH_ACTION_PEERING_CONFIRM) {
        if (!mesh_buf_read_le16(&b, &out->capability) ||
            !mesh_buf_read_le16(&b, &out->aid)) {
            return false;
        }
    } else if (out->action_code != MESH_ACTION_PEERING_CLOSE) {
        return false;
    }

    size_t ie_start = b.pos;
    out->action_body_before_mic_len = body_len;

    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, mesh_buf_read_ptr(&b), mesh_buf_remaining(&b));
    while (mesh_ie_iter_next(&it, &ie)) {
        size_t abs_off = ie_start + ie.frame_offset;
        switch (ie.id) {
        case MESH_EID_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->supp_rates,
                                     sizeof(out->supp_rates), &out->supp_rates_len)) {
                return false;
            }
            out->has_supp_rates = true;
            break;
        case MESH_EID_EXT_SUPP_RATES:
            if (!mesh_parse_rates_ie(ie.val, ie.len, out->ext_rates,
                                     sizeof(out->ext_rates), &out->ext_rates_len)) {
                return false;
            }
            out->has_ext_rates = true;
            break;
        case MESH_EID_RSN:
            if (!mesh_parse_rsn_ie(ie.val, ie.len, &out->rsn)) {
                return false;
            }
            out->has_rsn = true;
            break;
        case MESH_EID_MESH_ID:
            if (!mesh_parse_mesh_id_ie(ie.val, ie.len, &out->mesh_id)) {
                return false;
            }
            out->has_mesh_id = true;
            break;
        case MESH_EID_MESH_CONFIG:
            if (!mesh_parse_mesh_config_ie(ie.val, ie.len, &out->mesh_config)) {
                return false;
            }
            out->has_mesh_config = true;
            break;
        case MESH_EID_MPM:
            if (!mesh_parse_mpm_ie(ie.val, ie.len, out->action_code, &out->mpm)) {
                return false;
            }
            out->has_mpm = true;
            break;
        case MESH_EID_MIC:
            if (!mesh_parse_mic_ie(ie.val, ie.len, out->mic)) {
                return false;
            }
            out->has_mic = true;
            out->action_body_before_mic_len = abs_off;
            /* Stop IE parsing at MIC: trailing bytes are AES-SIV ciphertext of the AMPE IE */
            if (it.remaining > 0u) {
                out->has_ampe = true;
                out->ampe_cipher_ptr = it.ptr;
                out->ampe_cipher_len = it.remaining;
            }
            return true;
        default:
            break;
        }
    }

    return !it.err;
}

bool mesh_frame_write_self_prot_prefix(mesh_buf_t *b, const mesh_self_prot_frame_t *sp)
{
    if (!b || !sp) {
        return false;
    }
    if (!mesh_buf_write_u8(b, MESH_ACTION_CAT_SELF_PROTECTED) ||
        !mesh_buf_write_u8(b, sp->action_code)) {
        return false;
    }
    if (sp->action_code == MESH_ACTION_PEERING_OPEN) {
        if (!mesh_buf_write_le16(b, sp->capability)) {
            return false;
        }
    } else if (sp->action_code == MESH_ACTION_PEERING_CONFIRM) {
        if (!mesh_buf_write_le16(b, sp->capability) ||
            !mesh_buf_write_le16(b, sp->aid)) {
            return false;
        }
    } else if (sp->action_code != MESH_ACTION_PEERING_CLOSE) {
        return false;
    }

    if (sp->has_supp_rates &&
        !mesh_write_supp_rates_ie(b, sp->supp_rates, sp->supp_rates_len)) {
        return false;
    }
    if (sp->has_ext_rates &&
        !mesh_write_ext_rates_ie(b, sp->ext_rates, sp->ext_rates_len)) {
        return false;
    }
    if (sp->has_rsn && !mesh_write_rsn_ie(b, &sp->rsn)) {
        return false;
    }
    if (sp->has_mesh_id && !mesh_write_mesh_id_ie(b, &sp->mesh_id)) {
        return false;
    }
    if (sp->has_mesh_config && !mesh_write_mesh_config_ie(b, &sp->mesh_config)) {
        return false;
    }
    if (sp->has_mpm && !mesh_write_mpm_ie(b, &sp->mpm)) {
        return false;
    }
    return true;
}

bool mesh_frame_find_mmie_offset(const uint8_t *body, size_t body_len,
                                 size_t fixed_len,
                                 size_t *mmie_offset_out,
                                 mesh_mmie_ie_t *mmie_out)
{
    if (!body || body_len < fixed_len) {
        return false;
    }
    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, body + fixed_len, body_len - fixed_len);
    while (mesh_ie_iter_next(&it, &ie)) {
        if (ie.id == MESH_EID_MMIE) {
            mesh_mmie_ie_t tmp;
            if (!mesh_parse_mmie_ie(ie.val, ie.len, &tmp)) {
                return false;
            }
            if (mmie_offset_out) {
                *mmie_offset_out = fixed_len + ie.frame_offset;
            }
            if (mmie_out) {
                *mmie_out = tmp;
            }
            return true;
        }
    }
    return false;
}

bool mesh_frame_parse_mesh_action(const uint8_t *body, size_t body_len,
                                  mesh_action_frame_t *out)
{
    if (!body || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    mesh_buf_t b;
    mesh_buf_init_read(&b, body, body_len);

    uint8_t category = 0;
    if (!mesh_buf_read_u8(&b, &category) ||
        !mesh_buf_read_u8(&b, &out->action_code)) {
        return false;
    }
    if (category != MESH_ACTION_CAT_MESH) {
        return false;
    }

    size_t ie_start = b.pos;
    mesh_ie_iter_t it;
    mesh_ie_t ie;
    mesh_ie_iter_init(&it, mesh_buf_read_ptr(&b), mesh_buf_remaining(&b));
    while (mesh_ie_iter_next(&it, &ie)) {
        switch (ie.id) {
        case MESH_EID_PREQ:
            if (!mesh_parse_preq_ie(ie.val, ie.len, &out->preq)) {
                return false;
            }
            out->has_preq = true;
            break;
        case MESH_EID_PREP:
            if (!mesh_parse_prep_ie(ie.val, ie.len, &out->prep)) {
                return false;
            }
            out->has_prep = true;
            break;
        case MESH_EID_PERR:
            if (!mesh_parse_perr_ie(ie.val, ie.len, &out->perr)) {
                return false;
            }
            out->has_perr = true;
            break;
        case MESH_EID_RANN:
            if (!mesh_parse_rann_ie(ie.val, ie.len, &out->rann)) {
                return false;
            }
            out->has_rann = true;
            break;
        case MESH_EID_MMIE:
            if (!mesh_parse_mmie_ie(ie.val, ie.len, &out->mmie)) {
                return false;
            }
            out->has_mmie = true;
            out->mmie_offset = ie_start + ie.frame_offset;
            break;
        default:
            break;
        }
    }

    return !it.err;
}

static bool write_mesh_action_hdr(mesh_buf_t *b,
                                  const uint8_t ra[MESH_MAC_ADDR_LEN],
                                  const uint8_t ta[MESH_MAC_ADDR_LEN],
                                  uint16_t seq_num, uint8_t action_code)
{
    mesh_mac_hdr_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.type = MESH_FC_TYPE_MGMT;
    hdr.subtype = MESH_FC_STYPE_ACTION;
    memcpy(hdr.addr1, ra, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr2, ta, MESH_MAC_ADDR_LEN);
    memcpy(hdr.addr3, ta, MESH_MAC_ADDR_LEN);
    hdr.seq_num = seq_num;

    return mesh_frame_write_hdr(b, &hdr) &&
           mesh_buf_write_u8(b, MESH_ACTION_CAT_MESH) &&
           mesh_buf_write_u8(b, action_code);
}

bool mesh_frame_build_preq(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_preq_ie_t *preq)
{
    if (!b || !ra || !ta || !preq) {
        return false;
    }
    return write_mesh_action_hdr(b, ra, ta, seq_num, MESH_ACTION_HWMP_PATH_SEL) &&
           mesh_write_preq_ie(b, preq);
}

bool mesh_frame_build_prep(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_prep_ie_t *prep)
{
    if (!b || !ra || !ta || !prep) {
        return false;
    }
    return write_mesh_action_hdr(b, ra, ta, seq_num, MESH_ACTION_HWMP_PATH_SEL) &&
           mesh_write_prep_ie(b, prep);
}

bool mesh_frame_build_perr(mesh_buf_t *b,
                           const uint8_t ra[MESH_MAC_ADDR_LEN],
                           const uint8_t ta[MESH_MAC_ADDR_LEN],
                           uint16_t seq_num,
                           const mesh_perr_ie_t *perr)
{
    if (!b || !ra || !ta || !perr) {
        return false;
    }
    return write_mesh_action_hdr(b, ra, ta, seq_num, MESH_ACTION_HWMP_PATH_SEL) &&
           mesh_write_perr_ie(b, perr);
}

/* --------------------------------------------------------------------------
 * Mesh Control, LLC/SNAP, and CCMP-128 Header Helpers
 * -------------------------------------------------------------------------- */

bool mesh_parse_mesh_ctrl(mesh_buf_t *b, mesh_ctrl_t *out)
{
    if (!b || !out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (!mesh_buf_read_u8(b, &out->flags) ||
        !mesh_buf_read_u8(b, &out->ttl) ||
        !mesh_buf_read_le32(b, &out->seqno)) {
        return false;
    }
    out->ae_mode = (uint8_t)(out->flags & MESH_CTRL_AE_MASK);
    if (out->ae_mode == 3u) {
        return false;
    }
    if (out->ae_mode >= MESH_CTRL_AE_1ADDR) {
        if (!mesh_buf_read_bytes(b, out->addr5, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    if (out->ae_mode == MESH_CTRL_AE_2ADDR) {
        if (!mesh_buf_read_bytes(b, out->addr6, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    return true;
}

bool mesh_write_mesh_ctrl(mesh_buf_t *b, const mesh_ctrl_t *ctrl)
{
    if (!b || !ctrl || ctrl->ae_mode > MESH_CTRL_AE_2ADDR) {
        return false;
    }
    uint8_t flags = (uint8_t)((ctrl->flags & ~MESH_CTRL_AE_MASK) | (ctrl->ae_mode & MESH_CTRL_AE_MASK));
    if (!mesh_buf_write_u8(b, flags) ||
        !mesh_buf_write_u8(b, ctrl->ttl) ||
        !mesh_buf_write_le32(b, ctrl->seqno)) {
        return false;
    }
    if (ctrl->ae_mode >= MESH_CTRL_AE_1ADDR) {
        if (!mesh_buf_write_bytes(b, ctrl->addr5, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    if (ctrl->ae_mode == MESH_CTRL_AE_2ADDR) {
        if (!mesh_buf_write_bytes(b, ctrl->addr6, MESH_MAC_ADDR_LEN)) {
            return false;
        }
    }
    return true;
}

bool mesh_parse_llc_snap(mesh_buf_t *b, mesh_llc_snap_t *out)
{
    if (!b || !out) {
        return false;
    }
    uint8_t hdr[6];
    if (!mesh_buf_read_bytes(b, hdr, sizeof(hdr)) ||
        !mesh_buf_read_be16(b, &out->ethertype)) {
        return false;
    }
    return hdr[0] == 0xAAu && hdr[1] == 0xAAu && hdr[2] == 0x03u &&
           hdr[3] == 0x00u && hdr[4] == 0x00u && hdr[5] == 0x00u;
}

bool mesh_write_llc_snap(mesh_buf_t *b, uint16_t ethertype)
{
    static const uint8_t snap[6] = { 0xAAu, 0xAAu, 0x03u, 0x00u, 0x00u, 0x00u };
    return mesh_buf_write_bytes(b, snap, sizeof(snap)) &&
           mesh_buf_write_be16(b, ethertype);
}

bool mesh_ccmp_write_hdr(uint8_t out[MESH_CCMP_HDR_LEN], uint64_t pn, uint8_t key_id)
{
    if (!out || key_id > 3u) {
        return false;
    }
    out[0] = (uint8_t)(pn & 0xFFu);
    out[1] = (uint8_t)((pn >> 8) & 0xFFu);
    out[2] = 0x00u;
    out[3] = (uint8_t)(((key_id & 0x03u) << 6) | 0x20u); /* ExtIV = 1 */
    out[4] = (uint8_t)((pn >> 16) & 0xFFu);
    out[5] = (uint8_t)((pn >> 24) & 0xFFu);
    out[6] = (uint8_t)((pn >> 32) & 0xFFu);
    out[7] = (uint8_t)((pn >> 40) & 0xFFu);
    return true;
}

bool mesh_ccmp_parse_hdr(const uint8_t hdr[MESH_CCMP_HDR_LEN], uint64_t *pn_out, uint8_t *key_id_out)
{
    if (!hdr) {
        return false;
    }
    /* ExtIV bit (bit 5 of byte 3) MUST be 1 for CCMP */
    if ((hdr[3] & 0x20u) == 0u) {
        return false;
    }
    if (pn_out) {
        *pn_out = ((uint64_t)hdr[0]) |
                  ((uint64_t)hdr[1] << 8) |
                  ((uint64_t)hdr[4] << 16) |
                  ((uint64_t)hdr[5] << 24) |
                  ((uint64_t)hdr[6] << 32) |
                  ((uint64_t)hdr[7] << 40);
    }
    if (key_id_out) {
        *key_id_out = (uint8_t)((hdr[3] >> 6) & 0x03u);
    }
    return true;
}
