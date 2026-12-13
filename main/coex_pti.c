#include "coex_pti.h"

void openmac_coex_classify_tx_frame(const uint8_t *frame,
                                    size_t len,
                                    openmac_coex_tx_policy_t *out)
{
    if (!out) {
        return;
    }

    out->tx_class = OPENMAC_COEX_TX_DATA;
    out->pti_event = OPENMAC_COEX_EVT_WIFI_NORMAL;
    out->req_event = 0U;
    out->fallback_pti = OPENMAC_COEX_PTI_FALLBACK_NORMAL;
    out->tx_dur_us = 0U;

    if (!frame || len < 2U) {
        return;
    }

    uint8_t fc0 = frame[0];
    uint8_t type = (fc0 >> 2) & 0x03U;
    uint8_t subtype = (fc0 >> 4) & 0x0fU;

    if (type == 0U) {
        /* 802.11 Management frames */
        if (subtype == 8U) {
            /* Beacon */
            out->tx_class = OPENMAC_COEX_TX_BEACON;
            out->pti_event = OPENMAC_COEX_EVT_WIFI_BEACON_TX;
            out->req_event = 0U;
            out->fallback_pti = OPENMAC_COEX_PTI_FALLBACK_BEACON_TX;
            out->tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
        } else if (subtype == 4U) {
            /* Probe Request */
            out->tx_class = OPENMAC_COEX_TX_PROBE_REQ;
            out->pti_event = OPENMAC_COEX_EVT_WIFI_PROBE_REQ;
            out->req_event = OPENMAC_COEX_EVT_WIFI_PROBE_REQ;
            out->fallback_pti = OPENMAC_COEX_PTI_FALLBACK_PROBE_REQ;
            out->tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
        } else if (subtype == 11U || subtype == 13U ||
                   subtype == 0U || subtype == 1U ||
                   subtype == 2U || subtype == 3U ||
                   subtype == 5U || subtype == 10U ||
                   subtype == 12U) {
            /* Auth (SAE), Action (MPM/HWMP), Assoc/Reassoc, ProbeResp, Disassoc, Deauth */
            out->tx_class = OPENMAC_COEX_TX_CRITICAL_MGMT;
            out->pti_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
            out->req_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
            out->fallback_pti = OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT;
            out->tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
        } else {
            /* Other management subtypes: high per-TX PTI without HW timer boost */
            out->tx_class = OPENMAC_COEX_TX_CRITICAL_MGMT;
            out->pti_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
            out->req_event = 0U;
            out->fallback_pti = OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT;
            out->tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
        }
    }
}

void openmac_coex_compute_tx_pti(uint8_t base_pti,
                                 uint8_t frame_pti,
                                 uint16_t dur_us,
                                 openmac_coex_tx_pti_regs_t *out)
{
    if (!out) {
        return;
    }

    uint8_t b = base_pti & 0x0fU;
    uint8_t f = frame_pti & 0x0fU;

    out->pti_a = (b < f) ? b : f;
    out->pti_b = f;
    out->pti_c = f;
    out->pti_d = f;
    out->pti_e = f;
    out->dur_us = (dur_us > 0x0fffU) ? 0x0fffU : dur_us;
}

uint32_t openmac_coex_pack_tx_config_pti(uint32_t orig_tx_cfg, uint8_t pti_a)
{
    return (orig_tx_cfg & 0x0fffffffU) | (((uint32_t)(pti_a & 0x0fU)) << 28);
}

uint32_t openmac_coex_pack_tx_plcp2_pti(uint32_t orig_plcp2,
                                        uint8_t pti_b,
                                        uint8_t pti_c,
                                        uint8_t pti_d,
                                        uint8_t pti_e,
                                        uint16_t dur_us)
{
    uint32_t val = orig_plcp2 & 0x0000000fU;
    val |= ((uint32_t)(pti_d & 0x0fU)) << 4;
    val |= ((uint32_t)(pti_c & 0x0fU)) << 8;
    val |= ((uint32_t)(pti_b & 0x0fU)) << 12;
    val |= ((uint32_t)(pti_e & 0x0fU)) << 16;
    val |= ((uint32_t)(dur_us & 0x0fffU)) << 20;
    return val;
}

uint32_t openmac_coex_pack_rx_pti(uint32_t orig_reg,
                                  uint8_t rx_active_pti,
                                  uint8_t rx_ack_pti)
{
    return (orig_reg & 0xffffff00U) |
           ((uint32_t)(rx_active_pti & 0x0fU)) |
           (((uint32_t)(rx_ack_pti & 0x0fU)) << 4);
}

uint32_t openmac_coex_pack_default_pti(uint32_t orig_reg, uint8_t default_pti)
{
    return (orig_reg & 0xfffff0ffU) | (((uint32_t)(default_pti & 0x0fU)) << 8);
}

uint32_t openmac_coex_pack_rx_beacon_pti(uint32_t orig_reg, uint8_t beacon_pti)
{
    return (orig_reg & 0xffff0fffU) | (((uint32_t)(beacon_pti & 0x0fU)) << 12);
}

uint32_t openmac_coex_calc_schm_slice_us(uint8_t duration,
                                         uint8_t period,
                                         uint32_t interval_us)
{
    uint64_t us = (uint64_t)duration * (uint64_t)period * (uint64_t)interval_us;
    if (us > 0x00ffffffULL) {
        return 0x00ffffffU;
    }
    return (uint32_t)us;
}
