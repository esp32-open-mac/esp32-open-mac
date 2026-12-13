#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "coex_pti.h"

static void test_classify_frames(void)
{
    openmac_coex_tx_policy_t pol;
    uint8_t frame[24] = {0};

    /* NULL / truncated frames default to normal Data */
    openmac_coex_classify_tx_frame(NULL, 0U, &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_DATA);
    assert(pol.pti_event == OPENMAC_COEX_EVT_WIFI_NORMAL);
    assert(pol.req_event == 0U);
    assert(pol.fallback_pti == OPENMAC_COEX_PTI_FALLBACK_NORMAL);
    assert(pol.tx_dur_us == 0U);

    frame[0] = 0x80U;
    openmac_coex_classify_tx_frame(frame, 1U, &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_DATA);

    /* Beacon (type=0, subtype=8 -> fc0=0x80) */
    frame[0] = 0x80U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_BEACON);
    assert(pol.pti_event == OPENMAC_COEX_EVT_WIFI_BEACON_TX);
    assert(pol.req_event == 0U);
    assert(pol.fallback_pti == 14U);
    assert(pol.tx_dur_us == 4000U);

    /* Probe Request (type=0, subtype=4 -> fc0=0x40) */
    frame[0] = 0x40U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_PROBE_REQ);
    assert(pol.pti_event == OPENMAC_COEX_EVT_WIFI_PROBE_REQ);
    assert(pol.req_event == OPENMAC_COEX_EVT_WIFI_PROBE_REQ);
    assert(pol.fallback_pti == 14U);
    assert(pol.tx_dur_us == 4000U);

    /* SAE Authentication (type=0, subtype=11 -> fc0=0xB0) */
    frame[0] = 0xB0U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_CRITICAL_MGMT);
    assert(pol.pti_event == OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);
    assert(pol.req_event == OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);
    assert(pol.fallback_pti == 14U);
    assert(pol.tx_dur_us == 4000U);

    /* MPM/HWMP Action (type=0, subtype=13 -> fc0=0xD0) */
    frame[0] = 0xD0U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_CRITICAL_MGMT);
    assert(pol.req_event == OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);

    /* Assoc / Disassoc / Deauth (0x00, 0xA0, 0xC0) */
    const uint8_t critical_fc0[] = {0x00U, 0x10U, 0x20U, 0x30U, 0x50U, 0xA0U, 0xC0U};
    for (size_t i = 0; i < sizeof(critical_fc0); i++) {
        frame[0] = critical_fc0[i];
        openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
        assert(pol.tx_class == OPENMAC_COEX_TX_CRITICAL_MGMT);
        assert(pol.req_event == OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);
        assert(pol.tx_dur_us == 4000U);
    }

    /* 4-addr Mesh Data (0x08) and QoS Data (0x88) */
    frame[0] = 0x08U;
    frame[1] = 0x03U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_DATA);
    assert(pol.pti_event == OPENMAC_COEX_EVT_WIFI_NORMAL);
    assert(pol.req_event == 0U);
    assert(pol.fallback_pti == 10U);
    assert(pol.tx_dur_us == 0U);

    frame[0] = 0x88U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_DATA);
    assert(pol.req_event == 0U);

    /* Control ACK (type=1, subtype=13 -> fc0=0xD4) */
    frame[0] = 0xD4U;
    openmac_coex_classify_tx_frame(frame, sizeof(frame), &pol);
    assert(pol.tx_class == OPENMAC_COEX_TX_DATA);
    assert(pol.req_event == 0U);
}

static void test_compute_tx_pti(void)
{
    openmac_coex_tx_pti_regs_t regs;

    /* base=10, frame=14 -> pti_a=min(10,14)=10, pti_b..e=14, dur=4000 */
    openmac_coex_compute_tx_pti(10U, 14U, 4000U, &regs);
    assert(regs.pti_a == 10U);
    assert(regs.pti_b == 14U);
    assert(regs.pti_c == 14U);
    assert(regs.pti_d == 14U);
    assert(regs.pti_e == 14U);
    assert(regs.dur_us == 4000U);

    /* base=10, frame=6 -> pti_a=min(10,6)=6, pti_b..e=6 */
    openmac_coex_compute_tx_pti(10U, 6U, 0U, &regs);
    assert(regs.pti_a == 6U);
    assert(regs.pti_b == 6U);
    assert(regs.dur_us == 0U);

    /* 4-bit masking and 12-bit duration clamp */
    openmac_coex_compute_tx_pti(0xFAU, 0xFEU, 0xFFFFU, &regs);
    assert(regs.pti_a == 0x0AU);
    assert(regs.pti_b == 0x0EU);
    assert(regs.dur_us == 0x0FFFU);
}

static void test_register_packing(void)
{
    /* TX config: bits 28..31 replaced, bits 0..27 preserved */
    uint32_t tx_cfg = openmac_coex_pack_tx_config_pti(0xF234567AU, 0x0AU);
    assert(tx_cfg == 0xA234567AU);

    /* TX PLCP2: bits 0..3 preserved; 4..7=d, 8..11=c, 12..15=b, 16..19=e, 20..31=dur */
    uint32_t plcp2 = openmac_coex_pack_tx_plcp2_pti(0xFFFFFFF5U, 0xBU, 0xCU, 0xDU, 0xEU, 0xFA0U);
    assert(plcp2 == 0xFA0EBCD5U);

    /* RX PTI (0x600332ac): bits 0..3=active, 4..7=ack, upper 24 bits preserved */
    uint32_t rx_reg = openmac_coex_pack_rx_pti(0x123456FFU, 0x0U, 0xCU);
    assert(rx_reg == 0x123456C0U);

    /* Default PTI (0x60035094 bits 8..11) and RX beacon PTI (bits 12..15) */
    uint32_t def_reg = openmac_coex_pack_default_pti(0xABCDFF99U, 0x1U);
    assert(def_reg == 0xABCDF199U);

    uint32_t bcn_reg = openmac_coex_pack_rx_beacon_pti(def_reg, 0xCU);
    assert(bcn_reg == 0xABCDC199U);
}

static void test_schm_slice_calc(void)
{
    assert(openmac_coex_calc_schm_slice_us(50U, 1U, 1024U) == 51200U);
    assert(openmac_coex_calc_schm_slice_us(50U, 1U, 1000U) == 50000U);
    assert(openmac_coex_calc_schm_slice_us(255U, 255U, 100000U) == 0x00FFFFFFU);
}

int main(void)
{
    test_classify_frames();
    test_compute_tx_pti();
    test_register_packing();
    test_schm_slice_calc();
    printf("test_coex_pti: ALL PASSED\n");
    return 0;
}
