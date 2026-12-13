/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_private/phy_s3_rom.h"

/* ==========================================================================
 * Global PHY ROM table pointer, control buffer, and DRAM parameter block
 * ========================================================================== */

DRAM_ATTR phy_rom_funcs_t *g_phyFuns = NULL;
DRAM_ATTR uint8_t chip7_phy_init_ctrl[42];

/*
 * Exact 0x2e4-byte initialiser for phy_param in DRAM (.data, not .bss).
 * Non-zero defaults at 0x068..0x0f1 and 0x2dc..0x2df hold gain, temperature,
 * AGC saturation, bias, and channel defaults expected by mask ROM functions.
 */
DRAM_ATTR phy_param_t phy_param = {
    .raw = {
        /* 0x000..0x05f */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* 0x060..0x0ff */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0x6f, 0x5f, 0x4f, 0x3f, 0x2f, 0x1f, 0x0f,
        0x0b, 0x07, 0x03, 0x02, 0x01, 0x00, 0x2b, 0x00, 0x28, 0x00, 0x23, 0x00, 0x1d, 0x00, 0x16, 0x00,
        0x0d, 0x00, 0x00, 0x00, 0xe9, 0xff, 0xde, 0xff, 0xd0, 0xff, 0xb8, 0xff, 0xb0, 0xff, 0xa4, 0xff,
        0x8c, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xd8, 0xff,
        0x5f, 0x00, 0xd8, 0xff, 0x55, 0x00, 0xed, 0xed, 0xed, 0x25, 0x25, 0x25, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x9e, 0x01, 0x00, 0x3b, 0x2e, 0x1c, 0x00, 0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        /* 0x100..0x2db: implicitly zero-initialised; 0x2dc..0x2e3 */
        [0x2dc] = 0x30, 0x24, 0x17, 0x06, 0x00, 0x00, 0x00, 0x00
    }
};

/* ==========================================================================
 * Internal helper tables (default TX power cap tables by chip package ver)
 * ========================================================================== */

static const uint8_t s_pwr_limit_default[14] = {
    82, 82, 80, 76, 76, 72, 76, 72, 72, 70, 74, 70, 70, 68
};

static const uint8_t s_pwr_limit_ver1[14] = {
    80, 80, 76, 74, 74, 70, 74, 70, 70, 68, 72, 68, 68, 66
};

static inline uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline void write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

/* ==========================================================================
 * IRAM PHY wakeup / sleep / register init routines (from phy_init.o)
 * ========================================================================== */

IRAM_ATTR void rom_phy_xpd_rf(void)
{
    uint32_t state = g_phyFuns->enter_critical_phy();
    g_phyFuns->disable_agc();
    PHY_REG_CLR_BITS(0x6002600cu, 0x00000002u);
    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_force_test(1u, 1u, 0u);
    g_phyFuns->pbus_workmode();
    PHY_REG_CLR_BITS(0x60008034u, ~0x27ffffffu);
    PHY_REG_CLR_SET_BITS(0x600061c0u, 0x0000ffffu, 0x00005555u);
    g_phyFuns->exit_critical_phy(state);
}

IRAM_ATTR void rom_phy_reg_init(void)
{
    g_phyFuns->iq_corr_enable();
    g_phyFuns->agc_reg_init(phy_param.rx_gain_1f6, phy_param.rx_gain_1f5);
    g_phyFuns->wifi_agc_sat_gain(phy_param.agc_sat_gain);
    g_phyFuns->bb_reg_init();
    g_phyFuns->bb_wdg_cfg();
    g_phyFuns->tx_paon_set();
    g_phyFuns->phy_set_bbfreq_init();
    g_phyFuns->tx_pwctrl_bg_init();
    g_phyFuns->noise_floor_auto_set();
    g_phyFuns->phy_ant_init();
    g_phyFuns->bt_filter_reg();
    g_phyFuns->mac_enable_bb();
}

IRAM_ATTR void ram_phy_wakeup_init(void)
{
    uint32_t state = g_phyFuns->enter_critical_phy();

    bias_reg_set(1u);
    PHY_REG_CLR_BITS(0x6000e130u, 0x00020000u);
    PHY_REG_SET_BITS(0x6000e130u, 0x00020000u);
    g_phyFuns->phy_dis_hw_set_freq();
    phy_set_tsens_power(true);
    PHY_REG_CLR_SET_BITS(0x60006110u, 0x00000300u, 0x00000200u);

    g_phyFuns->i2c_writeReg(102u, 0u, 9u, phy_param.bbpll_reg9);
    g_phyFuns->i2c_writeReg(102u, 0u, 10u, phy_param.bbpll_reg10);

    g_phyFuns->set_pbus_reg();
    g_phyFuns->fe_reg_init();
    g_phyFuns->fe_i2c_reg_renew();
    g_phyFuns->write_txrate_power_offset();
    g_phyFuns->wifi_tx_dig_gain(phy_param.wifi_tx_dig_gain);
    g_phyFuns->bt_tx_dig_gain(phy_param.bt_tx_dig_gain);
    g_phyFuns->fe_txrx_reset();
    g_phyFuns->tx_pwctrl_bg_init();
    g_phyFuns->open_i2c_xpd();
    g_phyFuns->phy_i2c_init1();
    g_phyFuns->write_chan_freq(phy_param.cur_chan);
    g_phyFuns->phy_reg_init();
    rx_11b_opt(1u);
    g_phyFuns->set_chan_reg(0u);
    wait_freq_set_busy();
    phy_i2c_bbtop_wakeup();
    PHY_REG_CLR_BITS(0x60006110u, 0x00000200u);

    g_phyFuns->enable_agc();
    g_phyFuns->phy_en_hw_set_freq();
    g_phyFuns->phy_bbpll_cal(0u);

    phy_param.phy_wakeup_flag = 0u;
    phy_param.tsens_xpd_flag = 0u;
    if (phy_param.combo_module != 0u) {
        phy_wifi_enable_set(0u);
    }

    g_phyFuns->exit_critical_phy(state);
}

IRAM_ATTR void ram_phy_close_rf(void)
{
    if (phy_param.tsens_xpd_flag == 0u) {
        (void)g_phyFuns->tsens_temp_read();
    }
    g_phyFuns->phy_xpd_rf();
    bias_reg_set(0u);
    g_phyFuns->i2c_writeReg(103u, 0u, 2u, 6u);
    g_phyFuns->phy_bbpll_cal(1u);
    g_phyFuns->phy_dis_hw_set_freq();
    phy_param.phy_wakeup_flag = 1u;
}

/* ==========================================================================
 * ROM Table Binding & Init Helpers (from phy_init.o)
 * ========================================================================== */

void phy_get_romfunc_addr(void)
{
    phy_rom_funcs_t *funcs = phy_get_romfuncs();
    g_phyFuns = funcs;

    funcs->temp_to_power       = ram_temp_to_power;
    funcs->pll_vol_cal         = ram_pll_vol_cal;
    funcs->wifi_set_tx_gain    = ram_wifi_set_tx_gain;
    funcs->wifi_get_tx_gain    = ram_wifi_get_tx_gain;
    funcs->bt_get_tx_gain      = ram_bt_get_tx_gain;
    funcs->get_i2c_hostid      = ram_get_i2c_hostid;
    funcs->txpwr_cal_track     = ram_txpwr_cal_track;
    funcs->wifi_tx_dig_gain    = ram_wifi_tx_dig_gain;
    funcs->disable_wifi_agc    = ram_disable_wifi_agc;
    funcs->enable_wifi_agc     = ram_enable_wifi_agc;
    funcs->read_sar2_code      = ram_read_sar2_code;
    funcs->fe_i2c_reg_renew    = ram_fe_i2c_reg_renew;
    funcs->wrtie_pll_cap       = ram_write_pll_cap;
    funcs->bt_track_tx_power   = ram_bt_track_tx_power;
    funcs->wifi_track_tx_power = ram_wifi_track_tx_power;
    funcs->tsens_code_read     = ram_tsens_code_read;
    funcs->tsens_temp_read     = ram_tsens_temp_read;
    funcs->set_pbus_reg        = ram_set_pbus_reg;
    funcs->phy_dis_hw_set_freq = ram_phy_dis_hw_set_freq;
    funcs->phy_en_hw_set_freq  = ram_phy_en_hw_set_freq;
    funcs->set_noise_floor     = ram_set_noise_floor;
    funcs->bt_set_tx_gain      = ram_bt_set_tx_gain;
    funcs->chip_i2c_writeReg   = ram_chip_i2c_writeReg;
    funcs->chip_i2c_readReg    = ram_chip_i2c_readReg;
    funcs->phy_i2c_init1       = ram_phy_i2c_init1;
    funcs->i2c_master_reset    = ram_i2c_master_reset;
    funcs->set_chan_cal_interp = ram_set_chan_cal_interp;
    funcs->spur_coef_cfg       = spur_coef_cfg_new;
    funcs->set_txcap_reg       = ram_set_txcap_reg;
    funcs->iq_est_enable       = ram_iq_est_enable;

    rom_phy_param_addr(&phy_param);
}

void get_chip_version(void)
{
    phy_param.chip_ver_20d = (uint8_t)esp_phy_efuse_get_chip_ver_pkg();
}

void get_txcap_data(void)
{
}

void phy_get_mac_addr(uint8_t *mac)
{
    if (mac == NULL) {
        return;
    }
    uint8_t efuse_mac[6];
    memset(efuse_mac, 0, sizeof(efuse_mac));
    esp_phy_efuse_get_mac(efuse_mac);
    mac[0] = efuse_mac[5];
    mac[1] = efuse_mac[4];
    mac[2] = efuse_mac[3];
    mac[3] = efuse_mac[2];
    mac[4] = efuse_mac[1];
    mac[5] = efuse_mac[0];
}

void phy_set_mac_data(uint8_t *dst, uint32_t val)
{
    if (dst == NULL) {
        return;
    }
    write_le32(dst, val);
}

void pwr_limit_force(uint8_t *dst)
{
    if (dst == NULL) {
        return;
    }
    const uint8_t *tbl = (phy_param.chip_ver_20d == 1u) ? s_pwr_limit_ver1 : s_pwr_limit_default;
    memcpy(dst + 2, tbl, 14);
}

int register_chipv7_phy_init_param(const esp_phy_init_data_t *init_data)
{
    if (init_data == NULL) {
        return -1;
    }

    uint8_t limit_buf[20];
    memset(limit_buf, 0, sizeof(limit_buf));
    memcpy(limit_buf + 2, s_pwr_limit_default, 14);

    phy_param.init_param_f2 = init_data->params[0];
    phy_param.xtal_freq     = init_data->params[1];

    pwr_limit_force(limit_buf);

    for (size_t i = 0; i < 14; i++) {
        uint8_t val = init_data->params[2 + i];
        phy_param.tx_pwr_limit[i] = val;
        if ((int32_t)(int8_t)val > (int32_t)limit_buf[2 + i]) {
            phy_param.tx_pwr_limit[i] = limit_buf[2 + i];
        }
    }

    phy_param.feature_104 = init_data->params[18];

    memcpy(chip7_phy_init_ctrl, &init_data->params[19], 42);
    memcpy(&phy_param.raw[0x105], &init_data->params[61], 9);

    phy_param.spur_param_118 = (uint16_t)(((uint16_t)init_data->params[70] << 8) | init_data->params[71]);
    phy_param.spur_param_11a = init_data->params[72];
    phy_param.spur_param_11c = (uint16_t)((((uint16_t)init_data->params[73] & 0x7fu) << 8) | init_data->params[74]);
    phy_param.rfpll_flag_11e = init_data->params[75];
    phy_param.rfpll_flag_11f = init_data->params[76];

    return 0;
}

void phy_rfcal_data_sub(uint8_t *cal_bytes, uint8_t backup_en)
{
    if (cal_bytes == NULL) {
        return;
    }
    uint8_t *dst = cal_bytes + 12;
    for (size_t off = 0; off < sizeof(phy_param.raw); off += 4) {
        if (backup_en != 0u) {
            uint32_t word;
            memcpy(&word, &phy_param.raw[off], sizeof(word));
            write_le32(dst, word);
        } else {
            uint32_t word = g_phyFuns->phy_byte_to_word(dst);
            memcpy(&phy_param.raw[off], &word, sizeof(word));
        }
        dst += 4;
    }
}

void rf_cal_data_recovery(const uint8_t *cal_bytes)
{
    if (cal_bytes == NULL) {
        return;
    }
    memcpy(&phy_param.raw[0x120], cal_bytes + 0x12c, 236);
    phy_param.pwdet_ref_da = read_le16(cal_bytes + 230);
    phy_param.pwdet_ref_dc = read_le16(cal_bytes + 232);
}

uint16_t phy_rfcal_data_check_value(uint8_t *cal_bytes, uint8_t *cal_buf, uint8_t check_en)
{
    if (cal_bytes == NULL || cal_buf == NULL) {
        return (check_en != 0u) ? 1u : 0u;
    }
    if (check_en == 0u) {
        rf_cal_data_recovery(cal_bytes);

        for (size_t i = 0; i < 20; i++) {
            uint16_t v;
            memcpy(&v, &phy_param.raw[0x124 + i * 2], sizeof(v));
            write_le16(cal_buf + i * 2, v);
        }
        for (size_t i = 0; i < 12; i++) {
            uint16_t v;
            memcpy(&v, &phy_param.raw[0x182 + i * 2], sizeof(v));
            write_le16(cal_buf + 40 + i * 2, v);
        }
        for (size_t i = 0; i < 6; i++) {
            write_le16(cal_buf + 64 + i * 2, phy_param.rx_cal_iq[i]);
        }
        write_le16(cal_buf + 76, phy_param.tx_cal_17e[1]);

        cal_buf[78] = phy_param.raw[0x172];
        cal_buf[79] = phy_param.raw[0x173];
        cal_buf[80] = phy_param.raw[0x174];
        cal_buf[81] = phy_param.raw[0x176];
        cal_buf[82] = phy_param.raw[0x177];
        cal_buf[83] = phy_param.raw[0x178];

        memcpy(cal_buf + 84, phy_param.txcap_tbl, 9);
        return 0u;
    }

    uint16_t mismatch_cnt = 0u;

    for (size_t blk = 0; blk < 5; blk++) {
        size_t base = blk * 8;
        for (size_t j = 0; j < 2; j++) {
            uint16_t saved = read_le16(cal_buf + base + j * 2);
            uint16_t cur;
            memcpy(&cur, &phy_param.raw[0x124 + base + j * 2], sizeof(cur));
            if (g_phyFuns->abs_temp((int32_t)saved - (int32_t)cur) >= 5) {
                mismatch_cnt++;
            }
        }
    }

    for (size_t blk = 0; blk < 3; blk++) {
        size_t base = blk * 8;
        for (size_t j = 0; j < 2; j++) {
            uint16_t saved = read_le16(cal_buf + 40 + base + j * 2);
            uint16_t cur;
            memcpy(&cur, &phy_param.raw[0x182 + base + j * 2], sizeof(cur));
            if (g_phyFuns->abs_temp((int32_t)saved - (int32_t)cur) >= 5) {
                mismatch_cnt++;
            }
        }
    }

    for (size_t i = 0; i < 2; i++) {
        int8_t iq_saved[2];
        int8_t iq_cur[2];
        get_iq_value(iq_saved, read_le16(cal_buf + 64 + i * 2), 0u);
        get_iq_value(iq_cur, phy_param.rx_cal_iq[i], 0u);
        for (size_t k = 0; k < 2; k++) {
            if (g_phyFuns->abs_temp((int32_t)iq_saved[k] - (int32_t)iq_cur[k]) >= 5) {
                mismatch_cnt++;
            }
        }
    }

    for (size_t i = 0; i < 4; i++) {
        int8_t iq_saved[2];
        int8_t iq_cur[2];
        get_iq_value(iq_saved, read_le16(cal_buf + 68 + i * 2), 1u);
        get_iq_value(iq_cur, phy_param.rx_cal_iq[2 + i], 1u);
        for (size_t k = 0; k < 2; k++) {
            if (g_phyFuns->abs_temp((int32_t)iq_saved[k] - (int32_t)iq_cur[k]) >= 5) {
                mismatch_cnt++;
            }
        }
    }

    {
        int8_t iq_saved[2];
        int8_t iq_cur[2];
        get_iq_value(iq_saved, read_le16(cal_buf + 76), 0u);
        get_iq_value(iq_cur, phy_param.tx_cal_17e[1], 0u);
        for (size_t k = 0; k < 2; k++) {
            if (g_phyFuns->abs_temp((int32_t)iq_saved[k] - (int32_t)iq_cur[k]) >= 5) {
                mismatch_cnt++;
            }
        }
    }

    for (size_t i = 0; i < 3; i++) {
        int32_t diff = (int32_t)(int8_t)cal_buf[78 + i] - (int32_t)(int8_t)phy_param.raw[0x172 + i];
        if (g_phyFuns->abs_temp(diff) >= 5) {
            mismatch_cnt++;
        }
    }

    for (size_t i = 0; i < 3; i++) {
        int32_t diff = (int32_t)(int8_t)cal_buf[81 + i] - (int32_t)(int8_t)phy_param.raw[0x176 + i];
        if (g_phyFuns->abs_temp(diff) >= 5) {
            mismatch_cnt++;
        }
    }

    for (size_t i = 0; i < 9; i++) {
        int32_t diff = (int32_t)cal_buf[84 + i] - (int32_t)phy_param.txcap_tbl[i];
        if (g_phyFuns->abs_temp(diff) >= 5) {
            mismatch_cnt++;
        }
    }

    return mismatch_cnt;
}

int rf_cal_data_backup(uint8_t *cal_bytes)
{
    if (cal_bytes == NULL) {
        return -1;
    }
    phy_rfcal_data_sub(cal_bytes, 1u);
    return 0;
}

uint8_t phy_rfcal_data_check(uint8_t check_en, uint8_t *cal_bytes, uint32_t version)
{
    if (cal_bytes == NULL || g_phyFuns == NULL || g_phyFuns->phy_byte_to_word == NULL) {
        return 1u;
    }

    phy_set_mac_data(cal_bytes, version);

    uint32_t sum = 0u;
    for (size_t off = 0; off < 0x2f0u; off += 4u) {
        sum += g_phyFuns->phy_byte_to_word(cal_bytes + off);
    }

    uint32_t checksum = sum ^ 0xffffffffu;
    uint32_t stored = g_phyFuns->phy_byte_to_word(cal_bytes + 0x2f0u);

    if (check_en != 0u) {
        return (checksum != stored) ? 1u : 0u;
    }

    write_le32(cal_bytes + 0x2f0u, checksum);
    return 0u;
}

void rf_init(void)
{
    uint16_t dco[4] = { 256u, 256u, 256u, 256u };

    get_chip_version();
    bias_reg_set(1u);
    g_phyFuns->open_i2c_xpd();
    i2c_bbpll_set();

    PHY_REG_CLR_BITS(0x6000e130u, 0x00020000u);
    PHY_REG_SET_BITS(0x6000e130u, 0x00020000u);

    g_phyFuns->i2cmst_reg_init();
    g_phyFuns->fe_reg_init();
    tsens_read_init_new();
    g_phyFuns->tx_pwctrl_bg_init();
    g_phyFuns->fe_i2c_reg_renew();

    PHY_REG_CLR_BITS(0x60006110u, 0x00000300u);

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_set_dco(dco);
    g_phyFuns->pbus_xpd_tx_off();
    g_phyFuns->pbus_xpd_rx_off();
    g_phyFuns->pbus_workmode();

    phy_get_i2c_data();
    g_phyFuns->phy_i2c_init1();
    rc_cal();
    phy_i2c_init2();
    set_chan_freq_hw_init(2u, 4u);
}

void bb_init(void)
{
    phy_set_pwdet_power(true);

    if ((phy_param.phy_status_bits & 0x00010000u) == 0u) {
        set_pbus_mem();
        phy_param.phy_status_bits |= 0x00010000u;
    }

    tx_gain_set();

    if ((phy_param.phy_status_bits & 0x00080000u) == 0u) {
        txdc_cal_init(phy_param.pbus_dco_tbl, 15u, 32u, 0u);
        phy_param.phy_status_bits |= 0x00080000u;
    }

    pwdet_code_cal();
    tx_cap_init();
    freq_i2c_data_write();
    txpwr_offset();
    tx_pwctrl_init();
    txiq_cal_init();
    g_phyFuns->write_txrate_power_offset();
    bt_tx_gain_init();
    (void)g_phyFuns->tsens_temp_read();
    phy_rx_table_init();
    rfrx_sat_rst(0u);
    phy_check_rx_sat();
    set_rx_gain_table(0x985u, 0u);
    rfrx_sat_rst(1u);
    g_phyFuns->phy_reg_init();
    rx_11b_opt(1u);

    phy_set_tx_seed((phy_param.signal_test_en != 0u) ? 76u : 37u);
    g_phyFuns->enable_agc();
    phy_2448m_spur_pwr(0u);

    phy_param.noisefloor_164 = (int16_t)-384;
    phy_param.rx_cal_1f8     = (uint16_t)(int16_t)-384;
    chip_v7_set_chan(11u, 0u);
    phy_set_pwdet_power(false);

    if (phy_param.combo_module != 0u) {
        phy_wifi_enable_set(0u);
    }
}

int register_chipv7_phy(const esp_phy_init_data_t *init_data,
                        esp_phy_calibration_data_t *cal_data,
                        esp_phy_calibration_mode_t cal_mode)
{
    uint8_t default_init_data[128];
    uint8_t cal_check_buf[96];

    memset(default_init_data, 0, sizeof(default_init_data));
    memcpy(default_init_data + 2, s_pwr_limit_default, 14);

    get_chip_version();
    pwr_limit_force(default_init_data);
    phy_get_romfunc_addr();

    uint8_t mode = (uint8_t)cal_mode;
    g_phyFuns->phy_dis_hw_set_freq();
    g_phyFuns->i2c_master_reset();

    if (phy_param.cal_flag_e5 == 0u) {
        const esp_phy_init_data_t *src_init =
            (init_data != NULL) ? init_data : (const esp_phy_init_data_t *)default_init_data;
        register_chipv7_phy_init_param(src_init);
    }

    uint8_t check_fail = 0u;
    uint8_t *cal_bytes = (uint8_t *)cal_data;

    if (phy_param.cal_flag_e5 == 0u) {
        if (cal_bytes == NULL) {
            check_fail = 1u;
            mode = 2u;
            phy_param.phy_status_bits = 0u;
        } else {
            uint32_t ver = phy_get_rf_cal_version();
            check_fail = phy_rfcal_data_check(1u, cal_bytes, ver);

            if ((mode == 1u) && (check_fail != 0u)) {
                mode = 2u;
            }

            if ((mode != 1u) && (check_fail == 0u)) {
                phy_rfcal_data_check_value(cal_bytes, cal_check_buf, 0u);
                phy_param.phy_status_bits = 0u;
            } else if (mode == 1u) {
                rf_cal_data_recovery(cal_bytes);
                phy_param.phy_status_bits &= 0xfffefddfu;
            } else {
                phy_param.phy_status_bits = 0u;
            }
        }
    }

    uint32_t saved_status = phy_param.phy_status_bits;

    rf_init();
    bb_init();

    get_temp_init((uint8_t)(((saved_status >> 5) & 1u) ^ 1u),
                  (uint8_t)(((saved_status >> 20) & 1u) ^ 1u));

    if ((phy_param.cal_flag_e5 == 0u) && (mode != 1u) && (cal_bytes != NULL)) {
        if (check_fail == 0u) {
            uint16_t diff_cnt = phy_rfcal_data_check_value(cal_bytes, cal_check_buf, 1u);
            if (diff_cnt != 0u) {
                check_fail = 1u;
            }
        }
        rf_cal_data_backup(cal_bytes);
        uint32_t ver = phy_get_rf_cal_version();
        phy_rfcal_data_check(0u, cal_bytes, ver);
    }

    if ((phy_param.cal_flag_e5 == 0u) && (phy_param.rfpll_flag_11e != 0u)) {
        chip_v7_set_chan_offset(0);
    }

    g_phyFuns->phy_bbpll_cal(0u);
    PHY_REG_WRITE(0x6001cd0cu, 23u);
    (void)g_phyFuns->i2c_readReg(99u, 1u, 0u);

    phy_param.cal_flag_e5 = 1u;
    g_phyFuns->phy_en_hw_set_freq();

    return (int)check_fail;
}

/* ==========================================================================
 * Public & Internal PHY API Wrappers (from phy_api.o)
 * ========================================================================== */

IRAM_ATTR void phy_wakeup_init(void)
{
    ram_phy_wakeup_init();
    if ((phy_param.phy_status_bits & (1u << 5)) == 0u) {
        get_rf_freq_init();
        g_phyFuns->write_chan_freq(phy_param.cur_chan);
        phy_param.phy_status_bits |= (1u << 5);
    }
}

IRAM_ATTR void phy_close_rf(void)
{
    ram_phy_close_rf();
}

IRAM_ATTR void phy_xpd_tsens(void)
{
    if (phy_param.tsens_xpd_flag == 0u) {
        phy_set_tsens_power(false);
    }
    phy_param.tsens_xpd_flag = 1u;
}

void RFChannelSel(int8_t chan, int8_t bw)
{
    chip_v7_set_chan((uint8_t)chan, (uint8_t)bw);
}

int phy_change_channel(uint16_t freq, int8_t bw)
{
    set_chanfreq(freq, (uint8_t)bw);
    return 0;
}

void phy_rx_rifs_en(uint8_t en)
{
    wifi_rifs_mode_en(en != 0u);
}

void phy_bbpll_en_usb(bool en)
{
    phy_param.enable_usb = en ? 1u : 0u;
}

void phy_bt_power_track(uint8_t en)
{
    phy_param.bt_power_track_en = en;
}

uint32_t phy_get_rf_cal_version(void)
{
    return 0x2c7u;
}

void noise_check_loop(uint8_t a, uint8_t b)
{
    (void)a;
    (void)b;
}

void tx_pwctrl_background(int a, int b)
{
    ram_tx_pwctrl_background((uint8_t)a, (uint8_t)b);
}

void phy_force_rx_gain(uint8_t en, uint8_t gain)
{
    rom_rx_gain_force(en, gain);
}

uint8_t phy_get_rx_gain(int8_t arg)
{
    int32_t sat = g_phyFuns->get_data_sat((int32_t)arg, 0, -100);
    int32_t res = g_phyFuns->get_data_sat((int32_t)(int8_t)sat + 95,
                                          (int32_t)phy_param.rx_gain_1f6, 0);
    return (uint8_t)res;
}

void phy_rx_band_set(uint8_t mode, uint8_t arg)
{
    if (mode == 0u) {
        g_phyFuns->i2c_writeReg(103u, 0u, 4u, phy_param.raw[0x167]);
        g_phyFuns->i2c_writeReg(103u, 0u, 5u, phy_param.raw[0x167]);
        return;
    }

    uint32_t base = (uint32_t)phy_param.raw[0x167] + 8u;
    uint32_t div = (arg < 19u) ? (uint32_t)arg : 19u;
    int32_t scaled = (div != 0u) ? (int32_t)((base * 19u) / div) - 8 : -8;
    uint8_t reg_val = (uint8_t)g_phyFuns->get_data_sat((int32_t)(uint16_t)scaled, 60, 2);
    g_phyFuns->i2c_writeReg(103u, 0u, 4u, reg_val);
    g_phyFuns->i2c_writeReg(103u, 0u, 5u, reg_val);
}

void phy_param_set(uint8_t val)
{
    phy_param.analog_cal_2a5 = (val != 0u) ? 1u : 0u;
}

void phy_init_param_set(uint8_t param)
{
    phy_param.combo_module = param & 1u;
}

uint32_t phy_get_rfdata_num(void)
{
    return 0x2f4u;
}

void ant_tx_cfg(uint8_t ant0)
{
    ant_wifitx_cfg(ant0, ant0);
    ant_bttx_cfg(ant0);
}

void ant_rx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1)
{
    ant_wifirx_cfg(auto_en, ant0, ant1);
    ant_btrx_cfg(auto_en, ant0, ant1);
}

void phy_wftx_ref_set(uint8_t a0, uint8_t a1, uint8_t a2, uint8_t a3,
                      uint8_t a4, uint8_t a5, uint32_t a6, uint32_t a7, uint32_t a8)
{
    phy_param.raw[0x2c8] = a0;
    phy_param.raw[0x2c9] = a1;
    phy_param.raw[0x2ca] = a2;
    phy_param.raw[0x2cb] = a3;
    phy_param.raw[0x2cc] = a4;
    phy_param.raw[0x2cd] = a5;
    phy_param.raw[0x2ce] = (uint8_t)(a6 & 0xffu);
    phy_param.raw[0x2cf] = (uint8_t)((a6 >> 8) & 0xffu);
    phy_param.raw[0x2d0] = (uint8_t)((a6 >> 16) & 0xffu);
    phy_param.raw[0x2d1] = (uint8_t)(a7 & 0xffu);
    phy_param.raw[0x2d2] = (uint8_t)((a7 >> 8) & 0xffu);
    phy_param.raw[0x2d3] = (uint8_t)((a7 >> 16) & 0xffu);
    phy_param.raw[0x2d4] = (uint8_t)(a8 & 0xffu);
    phy_param.raw[0x2d5] = (uint8_t)((a8 >> 8) & 0xffu);
    phy_param.raw[0x2d6] = (uint8_t)((a8 >> 16) & 0xffu);
}

void phy_set_tx_seed(uint8_t seed)
{
    PHY_REG_CLR_SET_BITS(0x6001c400u, 0x0000007fu, (uint32_t)seed & 0x7fu);
}

uint8_t phy_get_tx_seed(void)
{
    return (uint8_t)(PHY_REG_READ(0x6001c400u) & 0x7fu);
}

void phy_set_signal_test(uint8_t en)
{
    phy_param.signal_test_en = en;
}
