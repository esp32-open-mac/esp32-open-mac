/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_private/phy_esp32_rom.h"

/* ==========================================================================
 * Calibration Data Serialisation Layout inside esp_phy_calibration_data_t
 * ========================================================================== */

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t vdd33;
    int16_t  noisefloor;
    int16_t  freq_offset;
    uint8_t  txcap_tbl[9];
    uint8_t  tx_pwr_cal_out[14];
    int8_t   rxiq_mis[2];
    int8_t   txiq_mis[2];
    int16_t  txdc_cal[4];
    uint16_t pbus_dco_tbl[16];
    uint32_t rx_gain_mem[32];
} phy_esp32_cal_payload_t;

#define PHY_ESP32_CAL_CSUM_OFFSET  (offsetof(esp_phy_calibration_data_t, opaque) + sizeof(phy_esp32_cal_payload_t))

static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t calc_cal_checksum(const uint8_t *bytes, size_t len)
{
    uint32_t sum = 0x5a5a5a5au;
    for (size_t i = 0; i < len; i++) {
        sum = ((sum << 5) | (sum >> 27)) ^ bytes[i];
    }
    return sum ^ 0xffffffffu;
}

/* ==========================================================================
 * Open-Source ESP32 RF / Baseband Calibration Routines (ROM-backed)
 * ========================================================================== */

void phy_esp32_run_full_cal(void)
{
    uint16_t dco_init[4] = { 256u, 256u, 256u, 256u };
    uint16_t rxdc_buf[4] = { 1u, 1u, 1u, 1u };

    phy_set_pwdet_power(true);

    /* Reset PBUS to clean work state and measure supply voltage */
    rom_pbus_debugmode();
    rom_pbus_set_dco(dco_init);
    rom_pbus_xpd_tx_off();
    rom_pbus_xpd_rx_off();
    rom_pbus_workmode();

    g_phy_esp32_state.vdd33 = rom_phy_get_vdd33();

    /* RX DC offset calibration */
    rom_pbus_rx_dco_cal(4000u, rxdc_buf, 10u, 0u, 0u);
    rom_set_cal_rxdc(0u, 0u, 0u);

    /* TX DC offset & TX IQ imbalance calibration */
    rom_txdc_cal_init(g_phy_esp32_state.pbus_dco_tbl, 15u, 32u, 0u);
    rom_txdc_cal_v70(g_phy_esp32_state.txdc_cal);
    rom_txiq_cover(0u, 0, g_phy_esp32_state.txiq_mis);
    (void)rom_txiq_set_reg(g_phy_esp32_state.txiq_mis[0], 0u);
    (void)rom_txiq_set_reg(g_phy_esp32_state.txiq_mis[1], 1u);
    rom_txcal_work_mode();

    /* TX capacitor bank & power control calibration */
    rom_rfcal_txcap(0u, 0u, 0u, g_phy_esp32_state.txcap_tbl);
    rom_set_txcap_reg(g_phy_esp32_state.txcap_tbl, g_phy_esp32_state.cur_chan);
    rom_en_pwdet();
    rom_rfcal_pwrctrl(g_phy_esp32_state.cur_chan, g_phy_esp32_state.tx_pwr_limit,
                      14u, 0u, g_phy_esp32_state.tx_pwr_cal_out,
                      g_phy_esp32_state.vdd33, g_phy_esp32_state.most_tpw, 0u);

    /* RX IQ imbalance & noise floor calibration */
    rom_rfcal_rxiq(0u, 0, 0u, g_phy_esp32_state.rxiq_mis, 0u);
    (void)rom_rxiq_set_reg(g_phy_esp32_state.rxiq_mis[0], 0u);
    (void)rom_rxiq_set_reg(g_phy_esp32_state.rxiq_mis[1], 1u);

    rom_noise_floor_auto_set();
    g_phy_esp32_state.noisefloor = rom_check_noise_floor();
    (void)rom_set_noise_floor(g_phy_esp32_state.noisefloor);

    phy_set_pwdet_power(false);
    g_phy_esp32_state.cal_done = true;
}

void phy_esp32_run_partial_cal(void)
{
    uint16_t rxdc_buf[4] = { 1u, 1u, 1u, 1u };

    phy_set_pwdet_power(true);

    g_phy_esp32_state.vdd33 = rom_phy_get_vdd33();
    rom_pbus_rx_dco_cal(4000u, rxdc_buf, 10u, 0u, 0u);
    rom_set_txcap_reg(g_phy_esp32_state.txcap_tbl, g_phy_esp32_state.cur_chan);

    rom_noise_floor_auto_set();
    g_phy_esp32_state.noisefloor = rom_check_noise_floor();
    (void)rom_set_noise_floor(g_phy_esp32_state.noisefloor);

    phy_set_pwdet_power(false);
    g_phy_esp32_state.cal_done = true;
}

void phy_esp32_apply_cal_state(void)
{
    (void)rom_txiq_set_reg(g_phy_esp32_state.txiq_mis[0], 0u);
    (void)rom_txiq_set_reg(g_phy_esp32_state.txiq_mis[1], 1u);
    (void)rom_rxiq_set_reg(g_phy_esp32_state.rxiq_mis[0], 0u);
    (void)rom_rxiq_set_reg(g_phy_esp32_state.rxiq_mis[1], 1u);
    rom_set_txcap_reg(g_phy_esp32_state.txcap_tbl, g_phy_esp32_state.cur_chan);
    (void)rom_set_noise_floor(g_phy_esp32_state.noisefloor);
    g_phy_esp32_state.cal_done = true;
}

uint8_t phy_esp32_cal_data_verify_or_sign(bool verify, esp_phy_calibration_data_t *cal_data, uint32_t version)
{
    if (cal_data == NULL) {
        return 1u;
    }

    uint8_t *raw = (uint8_t *)cal_data;
    if (verify) {
        uint32_t stored_ver = read_le32(cal_data->version);
        if ((stored_ver & ~0x00010000u) != (version & ~0x00010000u)) {
            return 1u;
        }
        phy_esp32_cal_payload_t payload;
        memcpy(&payload, cal_data->opaque, sizeof(payload));
        if (payload.magic != PHY_ESP32_CAL_MAGIC) {
            return 1u;
        }
        uint32_t expected = calc_cal_checksum(raw, PHY_ESP32_CAL_CSUM_OFFSET);
        uint32_t stored = read_le32(raw + PHY_ESP32_CAL_CSUM_OFFSET);
        return (expected != stored) ? 1u : 0u;
    }

    write_le32(cal_data->version, version & ~0x00010000u);
    uint32_t csum = calc_cal_checksum(raw, PHY_ESP32_CAL_CSUM_OFFSET);
    write_le32(raw + PHY_ESP32_CAL_CSUM_OFFSET, csum);
    return 0u;
}

void phy_esp32_cal_data_save(esp_phy_calibration_data_t *cal_data)
{
    if (cal_data == NULL) {
        return;
    }

    phy_esp32_cal_payload_t payload;
    memset(&payload, 0, sizeof(payload));
    payload.magic = PHY_ESP32_CAL_MAGIC;
    payload.vdd33 = g_phy_esp32_state.vdd33;
    payload.noisefloor = g_phy_esp32_state.noisefloor;
    payload.freq_offset = g_phy_esp32_state.freq_offset;
    memcpy(payload.txcap_tbl, g_phy_esp32_state.txcap_tbl, sizeof(payload.txcap_tbl));
    memcpy(payload.tx_pwr_cal_out, g_phy_esp32_state.tx_pwr_cal_out, sizeof(payload.tx_pwr_cal_out));
    memcpy(payload.rxiq_mis, g_phy_esp32_state.rxiq_mis, sizeof(payload.rxiq_mis));
    memcpy(payload.txiq_mis, g_phy_esp32_state.txiq_mis, sizeof(payload.txiq_mis));
    memcpy(payload.txdc_cal, g_phy_esp32_state.txdc_cal, sizeof(payload.txdc_cal));
    memcpy(payload.pbus_dco_tbl, g_phy_esp32_state.pbus_dco_tbl, sizeof(payload.pbus_dco_tbl));
    memcpy(payload.rx_gain_mem, g_phy_esp32_state.rx_gain_mem, sizeof(payload.rx_gain_mem));

    memcpy(cal_data->opaque, &payload, sizeof(payload));
}

void phy_esp32_cal_data_restore(const esp_phy_calibration_data_t *cal_data)
{
    if (cal_data == NULL) {
        return;
    }

    phy_esp32_cal_payload_t payload;
    memcpy(&payload, cal_data->opaque, sizeof(payload));
    if (payload.magic != PHY_ESP32_CAL_MAGIC) {
        return;
    }

    g_phy_esp32_state.vdd33 = payload.vdd33;
    g_phy_esp32_state.noisefloor = payload.noisefloor;
    g_phy_esp32_state.freq_offset = payload.freq_offset;
    memcpy(g_phy_esp32_state.txcap_tbl, payload.txcap_tbl, sizeof(g_phy_esp32_state.txcap_tbl));
    memcpy(g_phy_esp32_state.tx_pwr_cal_out, payload.tx_pwr_cal_out, sizeof(g_phy_esp32_state.tx_pwr_cal_out));
    memcpy(g_phy_esp32_state.rxiq_mis, payload.rxiq_mis, sizeof(g_phy_esp32_state.rxiq_mis));
    memcpy(g_phy_esp32_state.txiq_mis, payload.txiq_mis, sizeof(g_phy_esp32_state.txiq_mis));
    memcpy(g_phy_esp32_state.txdc_cal, payload.txdc_cal, sizeof(g_phy_esp32_state.txdc_cal));
    memcpy(g_phy_esp32_state.pbus_dco_tbl, payload.pbus_dco_tbl, sizeof(g_phy_esp32_state.pbus_dco_tbl));
    memcpy(g_phy_esp32_state.rx_gain_mem, payload.rx_gain_mem, sizeof(g_phy_esp32_state.rx_gain_mem));
}
