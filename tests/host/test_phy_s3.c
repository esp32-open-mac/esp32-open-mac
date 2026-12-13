/*
 * SPDX-FileCopyrightText: 2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_private/phy_s3_rom.h"

/* Declarations for internal phy_s3_*.c symbols tested directly */
void     get_chip_version(void);
void     phy_get_mac_addr(uint8_t *mac);
void     phy_set_mac_data(uint8_t *dst, uint32_t val);
void     pwr_limit_force(uint8_t *dst);
void     phy_rfcal_data_sub(uint8_t *cal_bytes, uint8_t backup_en);
void     rf_cal_data_recovery(const uint8_t *cal_bytes);
uint16_t phy_rfcal_data_check_value(uint8_t *cal_bytes, uint8_t *cal_buf, uint8_t check_en);
int      rf_cal_data_backup(uint8_t *cal_bytes);
uint8_t  phy_rfcal_data_check(uint8_t check_en, uint8_t *cal_bytes, uint32_t version);
void     RFChannelSel(int8_t chan, int8_t bw);
int      phy_change_channel(uint16_t freq, int8_t bw);
uint32_t phy_get_rfdata_num(void);
void     phy_rx_band_set(uint8_t mode, uint8_t arg);
uint8_t  phy_get_tx_seed(void);
void     noise_check_loop(uint8_t a, uint8_t b);
uint8_t  tsens_dac_to_index(uint8_t dac);
void     ram_get_rate_fcc_index(uint8_t chan, uint8_t *out,
                                const uint8_t *t1, const uint8_t *t2);
void     wr_rx_gain_mem(uint8_t mode, const uint16_t *b, const uint8_t *c,
                        const uint32_t *d, const uint32_t *e, const uint32_t *f,
                        uint8_t g, const uint32_t *h);

/* --------------------------------------------------------------------------
 * Host MMIO register bank (replaces hardware register reads/writes)
 * -------------------------------------------------------------------------- */
typedef struct {
    uintptr_t addr;
    uint32_t  val;
} mmio_entry_t;

static mmio_entry_t s_mmio[1024];
static size_t s_mmio_count = 0;

static void mmio_reset(void)
{
    memset(s_mmio, 0, sizeof(s_mmio));
    s_mmio_count = 0;
    /* Pre-seed hardware ready status bits so polling loops terminate cleanly */
    phy_host_reg_write(0x6001c018u, (1u << 24));
    phy_host_reg_write(0x6000e050u, (7u << 24));
    phy_host_reg_write(0x60006174u, 0x00010000u);
    phy_host_reg_write(0x6000e04cu, 0x01000000u);
}

uint32_t phy_host_reg_read(uintptr_t addr)
{
    for (size_t i = 0; i < s_mmio_count; i++) {
        if (s_mmio[i].addr == addr) {
            return s_mmio[i].val;
        }
    }
    return 0u;
}

void phy_host_reg_write(uintptr_t addr, uint32_t val)
{
    for (size_t i = 0; i < s_mmio_count; i++) {
        if (s_mmio[i].addr == addr) {
            s_mmio[i].val = val;
            return;
        }
    }
    assert(s_mmio_count < (sizeof(s_mmio) / sizeof(s_mmio[0])));
    s_mmio[s_mmio_count].addr = addr;
    s_mmio[s_mmio_count].val  = val;
    s_mmio_count++;
}

/* --------------------------------------------------------------------------
 * Mock ROM / IDF / M2 dependencies for host linking
 * -------------------------------------------------------------------------- */
static phy_rom_funcs_t s_mock_rom;
static void *s_bound_phy_param = NULL;
static uint8_t s_last_chan = 0;
static uint8_t s_last_i2c_block = 0;
static uint8_t s_last_i2c_reg = 0;
static uint8_t s_last_i2c_data = 0;
static bool s_tsens_power = true;
static uint8_t s_mock_rc_dout = 0u;
static uint16_t s_mock_pbus_rd_val = 0u;
static uint8_t s_mock_tsens_dac = 15u;
static uint8_t s_i2c_block_regs[16][32];

static uint32_t mock_phy_byte_to_word(const uint8_t *b)
{
    return (uint32_t)b[0]
         | ((uint32_t)b[1] << 8)
         | ((uint32_t)b[2] << 16)
         | ((uint32_t)b[3] << 24);
}

static int32_t mock_abs_temp(int32_t t)
{
    return (t < 0) ? -t : t;
}

static uint32_t mock_enter_critical(void) { return 0x1234u; }
static void mock_exit_critical(uint32_t s) { (void)s; }
static void mock_noop_v(void) {}
static void mock_noop_u8(uint8_t a) { (void)a; }
static void mock_noop_u16p(const uint16_t *p) { (void)p; }
static void mock_noop_u8p(const uint8_t *p) { (void)p; }
static void mock_noop_u32(uint32_t v) { (void)v; }
static void mock_noop_agc(uint8_t a, uint8_t b) { (void)a; (void)b; }
static uint16_t mock_pbus_force(uint8_t a, uint8_t b, uint16_t c) { (void)a; (void)b; (void)c; return 0u; }

static int32_t mock_get_data_sat(int32_t a, int32_t b, int32_t c)
{
    if (a > b) {
        return b;
    }
    if (a < c) {
        return c;
    }
    return a;
}

static void mock_i2c_write_reg(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t data)
{
    (void)host_id;
    s_last_i2c_block = block;
    s_last_i2c_reg   = reg;
    s_last_i2c_data  = data;
    if (block >= 96u && block < 112u && reg < 32u) {
        s_i2c_block_regs[block - 96u][reg] = data;
    }
}

static void mock_i2c_write_reg_mask(uint8_t block, uint8_t host_id, uint8_t reg,
                                    uint8_t msb, uint8_t lsb, uint8_t data)
{
    (void)host_id;
    s_last_i2c_block = block;
    s_last_i2c_reg   = reg;
    s_last_i2c_data  = data;
    if (block >= 96u && block < 112u && reg < 32u) {
        uint8_t width = (uint8_t)(msb - lsb + 1u);
        uint8_t mask = (width >= 8u) ? 0xffu : (uint8_t)(((1u << width) - 1u) << lsb);
        uint8_t cur = s_i2c_block_regs[block - 96u][reg];
        s_i2c_block_regs[block - 96u][reg] =
            (uint8_t)((cur & (uint8_t)~mask) | ((uint8_t)(data << lsb) & mask));
    }
}

static uint8_t mock_i2c_read_reg(uint8_t block, uint8_t host_id, uint8_t reg)
{
    (void)host_id;
    if (block == 105u && reg == 6u) {
        return s_mock_tsens_dac;
    }
    if (block >= 96u && block < 112u && reg < 32u) {
        return s_i2c_block_regs[block - 96u][reg];
    }
    return 0u;
}

static void mock_write_chan_freq(uint8_t chan)
{
    s_last_chan = chan;
}

static uint8_t s_last_rx_comp_chan = 0xffu;

static void mock_bb_bss_cbw40(int8_t off) { (void)off; }
static void mock_set_rx_comp(uint8_t chan, const uint8_t *b, const uint8_t *c, uint8_t d)
{
    (void)b; (void)c; (void)d;
    s_last_rx_comp_chan = chan;
}
static int32_t mock_spur_coef_cfg(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                                  uint16_t c, uint16_t d, uint8_t e)
{
    (void)chan; (void)bw; (void)a; (void)b; (void)c; (void)d; (void)e;
    return 0;
}
static void mock_i2c_paral_write_num(const uint8_t *b0, const uint8_t *r0, const uint8_t *d0,
                                     const uint8_t *b1, const uint8_t *r1, const uint8_t *d1,
                                     uint8_t count, uint8_t wr_en)
{
    (void)b0; (void)r0; (void)d0; (void)b1; (void)r1; (void)d1; (void)count; (void)wr_en;
}
static uint8_t mock_i2c_read_reg_mask(uint8_t block, uint8_t host_id, uint8_t reg,
                                      uint8_t msb, uint8_t lsb)
{
    (void)host_id; (void)msb; (void)lsb;
    if (block == 106u && reg == 5u) {
        return s_mock_rc_dout;
    }
    return 0u;
}
static uint32_t mock_get_mask(uint8_t block) { (void)block; return 0u; }
static uint16_t mock_u16_u8(uint8_t a) { (void)a; return 0u; }
static void mock_noop_u16(uint16_t a) { (void)a; }
static void mock_noop_u16_u16(uint16_t a, uint16_t b) { (void)a; (void)b; }
static uint8_t mock_chip_i2c_read_org(uint8_t b, uint32_t m, uint8_t h, uint8_t r)
{
    (void)b; (void)m; (void)h; (void)r;
    return 0u;
}
static uint8_t mock_bt_index_to_bb(uint8_t idx) { return idx; }
static uint8_t mock_bt_bb_to_index(uint8_t bb) { return bb; }
static uint16_t mock_index_to_txbbgain(uint8_t idx) { return (uint16_t)(0x10u + idx); }
static uint16_t mock_txbbgain_to_index(uint16_t gain) { return (uint16_t)(gain & 0x0fu); }
static uint16_t mock_chan_to_freq(int8_t chan)
{
    if (chan == 14) {
        return 2484u;
    }
    if (chan >= 1 && chan <= 13) {
        return (uint16_t)(2407u + (uint16_t)chan * 5u);
    }
    return 2412u;
}
static uint8_t mock_mhz2ieee(uint16_t freq_mhz)
{
    if (freq_mhz == 2484u) {
        return 14u;
    }
    if (freq_mhz >= 2412u && freq_mhz <= 2472u) {
        return (uint8_t)(((freq_mhz - 2407u) + 2u) / 5u);
    }
    return 0u;
}
static int16_t mock_code_to_temp(int16_t code, uint8_t dac_idx)
{
    (void)dac_idx;
    return (int16_t)(code + 25);
}
static void mock_dc_iq_est(uint8_t a, uint16_t b, int32_t *out)
{
    (void)a; (void)b;
    if (out != NULL) {
        out[0] = 10;
        out[1] = 10;
        out[2] = 34;
    }
}
static int32_t mock_linear_to_db(int32_t val, uint8_t shift)
{
    (void)shift;
    if (val >= 3300) {
        return 20;
    }
    return (val > 0) ? 12 : 0;
}
static uint16_t mock_pbus_rd(uint8_t a, uint8_t b)
{
    (void)a; (void)b;
    return s_mock_pbus_rd_val;
}
static uint8_t s_mock_txiq_plant_en = 0u;
static int32_t s_mock_txiq_bias_g = 0;
static int32_t s_mock_txiq_bias_p = 0;

static uint16_t mock_pkdet_vol_start(void) { return 128u; }
static void mock_read_sar_dout(uint16_t *out)
{
    if (out != NULL) {
        if (s_mock_txiq_plant_en != 0u) {
            uint32_t r6040 = phy_host_reg_read(0x60006040u);
            uint32_t r607c = phy_host_reg_read(0x6000607cu);
            int32_t g_raw = (int32_t)(r607c & 0x1fu);
            int32_t cur_g = (g_raw >= 16) ? (g_raw - 32) : g_raw;
            int32_t p_raw = (int32_t)((r607c >> 5) & 0x3fu);
            int32_t cur_p = (p_raw >= 32) ? (p_raw - 64) : p_raw;
            uint32_t nib = (r6040 >> 24) & 0x0fu;
            int32_t imbal_g = s_mock_txiq_bias_g + cur_g;
            int32_t imbal_p = s_mock_txiq_bias_p + cur_p;
            int32_t score = 250;
            if (nib == 4u) {
                score = 250 - imbal_g * 2;
            } else if (nib == 8u) {
                score = 250 + imbal_g * 2;
            } else if (nib == 0u) {
                score = 250 + imbal_p * 2;
            } else if (nib == 1u) {
                score = 250 - imbal_p * 2;
            }
            if (score < 60) {
                score = 60;
            }
            out[0] = (uint16_t)score;
            out[1] = (uint16_t)score;
            return;
        }
        /* Produce a cap-dependent curve peaking at c0=5, c1=7, c2=6 in block 107 */
        uint8_t r1 = s_i2c_block_regs[107u - 96u][1];
        uint8_t r2 = s_i2c_block_regs[107u - 96u][2];
        int32_t d0 = (int32_t)(r1 & 0x0fu) - 5;
        int32_t d1 = (int32_t)(r2 & 0x0fu) - 7;
        int32_t d2 = (int32_t)((r2 >> 4) & 0x0fu) - 6;
        int32_t score = 300 - (d0 * d0 * 4) - (d1 * d1 * 4) - (d2 * d2 * 4);
        if (score < 10) {
            score = 10;
        }
        out[0] = (uint16_t)score;
        out[1] = (uint16_t)score;
    }
}
static void mock_rx_gain_force(uint8_t en, uint8_t gain) { (void)en; (void)gain; }
static void mock_set_loopback_gain(uint8_t a, uint16_t b, uint8_t c) { (void)a; (void)b; (void)c; }
static void mock_set_tx_gain_mem(uint8_t mode, uint8_t count, const uint8_t *dig_gain,
                                 const uint16_t *b, const uint16_t *c, const uint16_t *d)
{
    (void)mode; (void)count; (void)dig_gain; (void)b; (void)c; (void)d;
}
static int32_t mock_spur_cal(uint16_t a, uint8_t b, uint16_t c, uint8_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    return 0;
}
static uint32_t s_last_gain_mem_hi = 0;
static uint32_t s_last_gain_mem_lo = 0;
static uint8_t  s_last_gain_mem_idx = 0xffu;

static void mock_spur_reg_write_one_tone(uint16_t freq, uint16_t coef) { (void)freq; (void)coef; }
static void mock_write_gain_mem(uint32_t a, uint32_t b, uint8_t idx)
{
    s_last_gain_mem_hi  = a;
    s_last_gain_mem_lo  = b;
    s_last_gain_mem_idx = idx;
}

static void init_mock_rom(void)
{
    memset(&s_mock_rom, 0, sizeof(s_mock_rom));
    memset(s_i2c_block_regs, 0, sizeof(s_i2c_block_regs));
    s_mock_rc_dout = 0u;
    s_mock_pbus_rd_val = 0u;
    s_mock_tsens_dac = 15u;
    s_last_gain_mem_hi = 0u;
    s_last_gain_mem_lo = 0u;
    s_last_gain_mem_idx = 0xffu;
    s_mock_txiq_plant_en = 0u;
    s_mock_txiq_bias_g = 0;
    s_mock_txiq_bias_p = 0;

    s_mock_rom.disable_agc               = mock_noop_v;
    s_mock_rom.enable_agc                = mock_noop_v;
    s_mock_rom.disable_wifi_agc          = mock_noop_v;
    s_mock_rom.enable_wifi_agc           = mock_noop_v;
    s_mock_rom.set_txclk_en              = mock_noop_u8;
    s_mock_rom.set_rxclk_en              = mock_noop_u8;
    s_mock_rom.spur_reg_write_one_tone   = mock_spur_reg_write_one_tone;
    s_mock_rom.spur_cal                  = mock_spur_cal;
    s_mock_rom.spur_coef_cfg             = mock_spur_coef_cfg;
    s_mock_rom.mhz2ieee                  = mock_mhz2ieee;
    s_mock_rom.bb_bss_cbw40              = mock_bb_bss_cbw40;
    s_mock_rom.set_rx_comp               = mock_set_rx_comp;
    s_mock_rom.set_loopback_gain         = mock_set_loopback_gain;
    s_mock_rom.loopback_mode_en          = mock_noop_u8;
    s_mock_rom.write_gain_mem            = mock_write_gain_mem;
    s_mock_rom.bt_index_to_bb            = mock_bt_index_to_bb;
    s_mock_rom.bt_bb_to_index            = mock_bt_bb_to_index;
    s_mock_rom.rx_gain_force             = mock_rx_gain_force;
    s_mock_rom.txbbgain_to_index         = mock_txbbgain_to_index;
    s_mock_rom.index_to_txbbgain         = mock_index_to_txbbgain;
    s_mock_rom.en_pwdet                  = mock_noop_v;
    s_mock_rom.pkdet_vol_start           = mock_pkdet_vol_start;
    s_mock_rom.read_sar_dout             = mock_read_sar_dout;
    s_mock_rom.get_sar2_vol              = mock_u16_u8;
    s_mock_rom.get_i2c_read_mask         = mock_get_mask;
    s_mock_rom.get_i2c_mst0_mask         = mock_get_mask;
    s_mock_rom.chip_i2c_readReg_org      = mock_chip_i2c_read_org;
    s_mock_rom.i2c_paral_write_num       = mock_i2c_paral_write_num;
    s_mock_rom.i2c_readReg_Mask          = mock_i2c_read_reg_mask;
    s_mock_rom.pbus_xpd_rx_on            = mock_noop_u8;
    s_mock_rom.pbus_xpd_tx_on            = mock_noop_u16_u16;
    s_mock_rom.i2c_sar2_init_code        = mock_noop_u16;
    s_mock_rom.get_data_sat              = mock_get_data_sat;
    s_mock_rom.noise_floor_auto_set      = mock_noop_v;
    s_mock_rom.tx_paon_set               = mock_noop_v;
    s_mock_rom.i2cmst_reg_init           = mock_noop_v;
    s_mock_rom.iq_corr_enable            = mock_noop_v;
    s_mock_rom.fe_reg_init               = mock_noop_v;
    s_mock_rom.agc_reg_init              = mock_noop_agc;
    s_mock_rom.bb_reg_init               = mock_noop_v;
    s_mock_rom.mac_enable_bb             = mock_noop_v;
    s_mock_rom.bb_wdg_cfg                = mock_noop_v;
    s_mock_rom.fe_txrx_reset             = mock_noop_v;
    s_mock_rom.write_chan_freq           = mock_write_chan_freq;
    s_mock_rom.abs_temp                  = mock_abs_temp;
    s_mock_rom.iq_est_disable            = mock_noop_v;
    s_mock_rom.dc_iq_est                 = mock_dc_iq_est;
    s_mock_rom.linear_to_db              = mock_linear_to_db;
    s_mock_rom.phy_byte_to_word          = mock_phy_byte_to_word;
    s_mock_rom.write_txrate_power_offset = mock_noop_v;
    s_mock_rom.phy_set_bbfreq_init       = mock_noop_v;
    s_mock_rom.tx_pwctrl_bg_init         = mock_noop_v;
    s_mock_rom.enter_critical_phy        = mock_enter_critical;
    s_mock_rom.exit_critical_phy         = mock_exit_critical;
    s_mock_rom.i2c_writeReg              = mock_i2c_write_reg;
    s_mock_rom.i2c_writeReg_Mask         = mock_i2c_write_reg_mask;
    s_mock_rom.i2c_readReg               = mock_i2c_read_reg;
    s_mock_rom.pbus_force_test           = mock_pbus_force;
    s_mock_rom.pbus_rd                   = mock_pbus_rd;
    s_mock_rom.pbus_debugmode            = mock_noop_v;
    s_mock_rom.pbus_workmode             = mock_noop_v;
    s_mock_rom.pbus_set_rxgain           = mock_noop_u16;
    s_mock_rom.pbus_xpd_rx_off           = mock_noop_v;
    s_mock_rom.pbus_xpd_tx_off           = mock_noop_v;
    s_mock_rom.pbus_set_dco              = mock_noop_u16p;
    s_mock_rom.chan_to_freq              = mock_chan_to_freq;
    s_mock_rom.open_i2c_xpd              = mock_noop_v;
    s_mock_rom.code_to_temp              = mock_code_to_temp;
    s_mock_rom.set_tx_gain_mem           = mock_set_tx_gain_mem;
    s_mock_rom.wifi_agc_sat_gain         = mock_noop_u32;
    s_mock_rom.bt_filter_reg             = mock_noop_v;
    s_mock_rom.bt_tx_dig_gain            = mock_noop_u8p;
    s_mock_rom.phy_bbpll_cal             = mock_noop_u8;
    s_mock_rom.phy_reg_init              = mock_noop_v;
    s_mock_rom.set_chan_reg              = mock_noop_u8;
    s_mock_rom.phy_xpd_rf                = mock_noop_v;
    s_mock_rom.phy_ant_init              = mock_noop_v;
}

int phy_printf(const char *format, ...)
{
    (void)format;
    return 0;
}
uint32_t phy_enter_critical(void) { return 0x5678u; }
void phy_exit_critical(uint32_t level) { (void)level; }

phy_rom_funcs_t *phy_get_romfuncs(void) { return &s_mock_rom; }
void rom_phy_param_addr(void *param) { s_bound_phy_param = param; }
void rom_rx_gain_force(uint8_t en, uint8_t gain) { (void)en; (void)gain; }
void ets_delay_us(uint32_t us) { (void)us; }

void phy_set_pwdet_power(bool en) { (void)en; }
void phy_set_tsens_power(bool en) { s_tsens_power = en; }
void esp_phy_efuse_get_mac(uint8_t *mac)
{
    static const uint8_t m[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
    memcpy(mac, m, 6);
}
uint32_t esp_phy_efuse_get_chip_ver_pkg(void) { return 1u; }

/* All M2 functions are now linked directly from phy_s3_reg_i2c.c,
 * phy_s3_rfpll_freq.c, and phy_s3_cal.c. */

/* --------------------------------------------------------------------------
 * Tests
 * -------------------------------------------------------------------------- */

static void test_struct_layout(void)
{
    assert(sizeof(phy_param_t) == 0x2e4u);
    assert(sizeof(phy_param) == 0x2e4u);
    assert(sizeof(chip7_phy_init_ctrl) == 42u);

    assert(offsetof(phy_param_t, track_flag_9b) == 0x09bu);
    assert(offsetof(phy_param_t, agc_sat_gain) == 0x0d4u);
    assert(offsetof(phy_param_t, cal_flag_e5) == 0x0e5u);
    assert(offsetof(phy_param_t, init_param_f2) == 0x0f2u);
    assert(offsetof(phy_param_t, xtal_freq) == 0x0f3u);
    assert(offsetof(phy_param_t, tx_pwr_limit) == 0x0f4u);
    assert(offsetof(phy_param_t, phy_status_bits) == 0x120u);
    assert(offsetof(phy_param_t, txcap_tbl) == 0x158u);
    assert(offsetof(phy_param_t, bt_tx_dig_gain) == 0x1aau);
    assert(offsetof(phy_param_t, wifi_tx_dig_gain) == 0x1bau);
    assert(offsetof(phy_param_t, cur_chan) == 0x1f2u);
    assert(offsetof(phy_param_t, chip_ver_20d) == 0x20du);
    assert(offsetof(phy_param_t, bbpll_reg5_val) == 0x2a1u);
    assert(offsetof(phy_param_t, tsens_xpd_flag) == 0x2a2u);
    assert(offsetof(phy_param_t, enable_usb) == 0x2a6u);
    assert(offsetof(phy_param_t, combo_module) == 0x2a7u);
    assert(offsetof(phy_param_t, rx_gain_2dc) == 0x2dcu);

    /* Verify ROM table has 165 function pointer slots */
    assert(sizeof(phy_rom_funcs_t) == 165u * sizeof(void (*)(void)));
    assert(offsetof(phy_rom_funcs_t, disable_wifi_agc)    / sizeof(void *) == 0x008u / 4u);
    assert(offsetof(phy_rom_funcs_t, enable_wifi_agc)     / sizeof(void *) == 0x00cu / 4u);
    assert(offsetof(phy_rom_funcs_t, spur_coef_cfg)       / sizeof(void *) == 0x054u / 4u);
    assert(offsetof(phy_rom_funcs_t, set_noise_floor)     / sizeof(void *) == 0x080u / 4u);
    assert(offsetof(phy_rom_funcs_t, set_chan_cal_interp) / sizeof(void *) == 0x0fcu / 4u);
    assert(offsetof(phy_rom_funcs_t, set_txcap_reg)       / sizeof(void *) == 0x100u / 4u);
    assert(offsetof(phy_rom_funcs_t, phy_en_hw_set_freq)  / sizeof(void *) == 0x200u / 4u);
    assert(offsetof(phy_rom_funcs_t, wifi_set_tx_gain)    / sizeof(void *) == 0x264u / 4u);
    assert(offsetof(phy_rom_funcs_t, phy_dig_reg_backup)  / sizeof(void *) == 0x290u / 4u);
}

static void test_phy_param_defaults(void)
{
    static const uint8_t expected_68_f3[0x8c] = {
        0x7f, 0x6f, 0x5f, 0x4f, 0x3f, 0x2f, 0x1f, 0x0f,
        0x0b, 0x07, 0x03, 0x02, 0x01, 0x00, 0x2b, 0x00,
        0x28, 0x00, 0x23, 0x00, 0x1d, 0x00, 0x16, 0x00,
        0x0d, 0x00, 0x00, 0x00, 0xe9, 0xff, 0xde, 0xff,
        0xd0, 0xff, 0xb8, 0xff, 0xb0, 0xff, 0xa4, 0xff,
        0x8c, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x64, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0xd8, 0xff,
        0x5f, 0x00, 0xd8, 0xff, 0x55, 0x00, 0xed, 0xed,
        0xed, 0x25, 0x25, 0x25, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x9e, 0x01, 0x00, 0x3b, 0x2e, 0x1c, 0x00,
        0x50, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0xfe, 0x00, 0x00
    };

    for (size_t i = 0; i < 0x68u; i++) {
        assert(phy_param.raw[i] == 0u);
    }
    assert(memcmp(&phy_param.raw[0x68], expected_68_f3, sizeof(expected_68_f3)) == 0);
    for (size_t i = 0xf4u; i < 0x2dcu; i++) {
        assert(phy_param.raw[i] == 0u);
    }
    assert(phy_param.raw[0x2dc] == 0x30u);
    assert(phy_param.raw[0x2dd] == 0x24u);
    assert(phy_param.raw[0x2de] == 0x17u);
    assert(phy_param.raw[0x2df] == 0x06u);
    assert(phy_param.rx_gain_2dc == 0x06172430u);
    for (size_t i = 0x2e0u; i < 0x2e4u; i++) {
        assert(phy_param.raw[i] == 0u);
    }
}

static void test_rf_cal_version_and_str(void)
{
    assert(phy_get_rf_cal_version() == 0x2c7u);
    assert(phy_get_rfdata_num() == 0x2f4u);

    const char *ver = get_phy_version_str();
    assert(ver != NULL);
    assert(strncmp(ver, "711,open-s3,", 12) == 0);
}

static void test_rfcal_checksum_and_value_check(void)
{
    phy_param_t saved = phy_param;

    init_mock_rom();
    phy_get_romfunc_addr();
    assert(g_phyFuns == &s_mock_rom);
    assert(s_bound_phy_param == &phy_param);
    assert(g_phyFuns->disable_wifi_agc == ram_disable_wifi_agc);
    assert(g_phyFuns->enable_wifi_agc == ram_enable_wifi_agc);
    assert(g_phyFuns->set_chan_cal_interp == ram_set_chan_cal_interp);
    assert(g_phyFuns->set_txcap_reg == ram_set_txcap_reg);

    esp_phy_calibration_data_t cal;
    memset(&cal, 0, sizeof(cal));
    uint8_t *cal_bytes = (uint8_t *)&cal;

    /* Populate representative calibrated fields in phy_param */
    phy_param.pbus_dco_tbl[0]  = 0x0120u;
    phy_param.rx_cal_iq[0]     = 0x0041u;
    phy_param.rx_cal_iq[2]     = 0x0082u;
    phy_param.tx_cal_17e[1]    = 0x0023u;
    phy_param.raw[0x172]       = 0x0au;
    phy_param.raw[0x176]       = 0x0cu;
    phy_param.txcap_tbl[3]     = 0x18u;

    assert(rf_cal_data_backup(cal_bytes) == 0);
    assert(phy_rfcal_data_check(0u, cal_bytes, phy_get_rf_cal_version()) == 0u);

    /* Version written at cal_bytes[0..3] in little-endian (0x02c7) */
    assert(cal.version[0] == 0xc7u);
    assert(cal.version[1] == 0x02u);
    assert(cal.version[2] == 0x00u);
    assert(cal.version[3] == 0x00u);

    /* Checksum validates cleanly */
    assert(phy_rfcal_data_check(1u, cal_bytes, phy_get_rf_cal_version()) == 0u);

    /* Flipping a byte inside payload breaks checksum */
    cal_bytes[100] ^= 0x01u;
    assert(phy_rfcal_data_check(1u, cal_bytes, phy_get_rf_cal_version()) == 1u);
    cal_bytes[100] ^= 0x01u;
    assert(phy_rfcal_data_check(1u, cal_bytes, phy_get_rf_cal_version()) == 0u);

    /* Snapshot values then check tolerance < 5 vs >= 5 */
    uint8_t check_buf[96];
    memset(check_buf, 0, sizeof(check_buf));
    assert(phy_rfcal_data_check_value(cal_bytes, check_buf, 0u) == 0u);
    assert(phy_rfcal_data_check_value(cal_bytes, check_buf, 1u) == 0u);

    /* Small drift (4) still passes */
    phy_param.pbus_dco_tbl[0] += 4u;
    assert(phy_rfcal_data_check_value(cal_bytes, check_buf, 1u) == 0u);

    /* Drift >= 5 on pbus_dco_tbl[0] and txcap_tbl[3] reports 2 mismatches */
    phy_param.pbus_dco_tbl[0] += 1u;
    phy_param.txcap_tbl[3] += 5u;
    assert(phy_rfcal_data_check_value(cal_bytes, check_buf, 1u) == 2u);

    /* NULL pointer safety */
    assert(phy_rfcal_data_check(1u, NULL, 0x2c7u) == 1u);
    assert(phy_rfcal_data_check_value(NULL, check_buf, 1u) == 1u);
    assert(phy_rfcal_data_check_value(cal_bytes, NULL, 0u) == 0u);
    assert(rf_cal_data_backup(NULL) == -1);
    noise_check_loop(0u, 0u);

    phy_param = saved;
}

static void test_mmio_and_api_flags(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();

    /* phy_wifi_enable_set: bit 1 of 0x6002600c, preserving other bits */
    phy_host_reg_write(0x6002600cu, 0xa5a50001u);
    phy_wifi_enable_set(1u);
    assert(phy_host_reg_read(0x6002600cu) == 0xa5a50003u);
    phy_wifi_enable_set(0u);
    assert(phy_host_reg_read(0x6002600cu) == 0xa5a50001u);

    /* phy_set_tx_seed / phy_get_tx_seed: bits 0..6 of 0x6001c400 */
    phy_host_reg_write(0x6001c400u, 0xdeadbe80u);
    phy_set_tx_seed(0xdau); /* masked to 7 bits -> 0x5a */
    assert(phy_host_reg_read(0x6001c400u) == 0xdeadbedau);
    assert(phy_get_tx_seed() == 0x5au);

    /* USB & combo flags */
    phy_bbpll_en_usb(true);
    assert(phy_param.enable_usb == 1u);
    phy_bbpll_en_usb(false);
    assert(phy_param.enable_usb == 0u);

    phy_init_param_set(0x03u);
    assert(phy_param.combo_module == 1u);
    phy_init_param_set(0x02u);
    assert(phy_param.combo_module == 0u);

    /* Antenna configuration MMIO */
    ant_tx_cfg(2u);
    assert((phy_host_reg_read(0x600060b0u) & 0x00ffff00u) == 0x00020200u);
    assert((phy_host_reg_read(0x600060b4u) & 0xff000000u) == 0x02000000u);
    assert((phy_host_reg_read(0x600060b8u) & 0x000000ffu) == 0x00000002u);

    ant_rx_cfg(true, 1u, 3u);
    assert((phy_host_reg_read(0x6001c11cu) & 0x0000000au) == 0x0000000au);
    assert((phy_host_reg_read(0x600060b4u) & 0x00ffffffu) == 0x00030301u);
    assert((phy_host_reg_read(0x600060b8u) & 0xffffff00u) == 0x03010100u);

    phy_param = saved;
}

static void test_channel_and_rfpll_math(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* Channel forwarding through real chip_v7_set_chan / set_chanfreq */
    RFChannelSel(6, 0);
    assert(phy_param.cur_chan == 6u && phy_param.cur_bw == 0u);
    assert(phy_change_channel(2462u, 1) == 0);
    assert(phy_param.cur_chan == 11u && phy_param.cur_bw == 1u);

    /* Channel calibration linear interpolation across channels 1, 6, 11, 12..14 */
    static const int8_t cal_tbl[3] = { 0, 10, 20 };
    assert(ram_set_chan_cal_interp(cal_tbl, 1u) == 0);
    assert(ram_set_chan_cal_interp(cal_tbl, 4u) == 6);
    assert(ram_set_chan_cal_interp(cal_tbl, 6u) == 10);
    assert(ram_set_chan_cal_interp(cal_tbl, 8u) == 14);
    assert(ram_set_chan_cal_interp(cal_tbl, 11u) == 20);
    assert(ram_set_chan_cal_interp(cal_tbl, 14u) == 22);

    /* Channel register setup for 20 MHz vs 40 MHz */
    phy_param.cur_chan = 9u;
    phy_param.txcap_tbl[6] = 0x05u;
    phy_param.txcap_tbl[7] = 0x03u;
    phy_param.txcap_tbl[8] = 0x02u;
    s_last_rx_comp_chan = 0xffu;
    s_last_i2c_block = 0u;
    rom_set_chan_reg(0u);
    assert(s_last_rx_comp_chan == 9u);
    assert(s_last_i2c_block == 0u);
    s_last_rx_comp_chan = 0xffu;
    rom_set_chan_reg(1u);
    assert(s_last_rx_comp_chan == 9u);
    assert(s_last_i2c_block == 107u);
    assert((phy_param.i2c_data[0] & 0x0fu) == 0x05u);
    assert(phy_param.i2c_data[1] == 0x23u);

    /* phy_rx_band_set scaling math */
    phy_param.raw[0x167] = 10u;
    phy_rx_band_set(0u, 0u);
    assert(s_last_i2c_block == 103u && s_last_i2c_reg == 5u && s_last_i2c_data == 10u);

    /* mode=1, arg=10 -> ((10+8)*19)/10 - 8 = 34 - 8 = 26 (clamped in [2..60]) */
    phy_rx_band_set(1u, 10u);
    assert(s_last_i2c_data == 26u);

    phy_param = saved;
}

static void test_init_param_and_lifecycle(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* Chip version & pwr_limit_force */
    get_chip_version();
    assert(phy_param.chip_ver_20d == 1u);

    esp_phy_init_data_t init_data;
    memset(&init_data, 0, sizeof(init_data));
    init_data.params[0] = 6u;
    init_data.params[1] = 0u;
    /* Request above ver1 limit (80, 80, 76, 74...) -> clamped */
    for (size_t i = 0; i < 14u; i++) {
        init_data.params[2u + i] = 100u;
    }
    for (size_t i = 0; i < 42u; i++) {
        init_data.params[19u + i] = (uint8_t)(i + 1u);
    }
    init_data.params[70] = 0x12u;
    init_data.params[71] = 0x34u;
    init_data.params[72] = 0x56u;
    init_data.params[73] = 0x8au; /* bit 7 masked off -> 0x0a */
    init_data.params[74] = 0xbcu;
    init_data.params[75] = 1u;
    init_data.params[76] = 2u;

    assert(register_chipv7_phy_init_param(NULL) == -1);
    assert(register_chipv7_phy_init_param(&init_data) == 0);
    assert(phy_param.init_param_f2 == 6u);
    assert(phy_param.xtal_freq == 0u);
    assert(phy_param.raw[0x0f4] == 80u);
    assert(phy_param.raw[0x0f6] == 76u);
    assert(phy_param.raw[0x101] == 66u);
    assert(chip7_phy_init_ctrl[0] == 1u);
    assert(chip7_phy_init_ctrl[41] == 42u);
    assert(phy_param.spur_param_118 == 0x1234u);
    assert(phy_param.spur_param_11a == 0x56u);
    assert(phy_param.spur_param_11c == 0x0abcu);
    assert(phy_param.rfpll_flag_11e == 1u);
    assert(phy_param.rfpll_flag_11f == 2u);

    /* MAC address byte-reversal helper */
    uint8_t mac[6] = {0};
    phy_get_mac_addr(mac);
    assert(mac[0] == 0x66u && mac[5] == 0x11u);

    /* Wakeup / close / tsens lifecycle */
    phy_param.cur_chan = 7u;
    phy_param.phy_status_bits = 0u;
    phy_wakeup_init();
    assert((phy_param.phy_status_bits & (1u << 5)) != 0u);
    assert(phy_param.phy_wakeup_flag == 0u);
    assert(phy_param.tsens_xpd_flag == 0u);
    assert(s_last_chan == 7u);
    assert(s_tsens_power == true);

    phy_xpd_tsens();
    assert(s_tsens_power == false);
    assert(phy_param.tsens_xpd_flag == 1u);

    phy_close_rf();
    assert(phy_param.phy_wakeup_flag == 1u);

    /* Full register_chipv7_phy() flow: FULL then PARTIAL */
    phy_param = saved;
    mmio_reset();
    init_mock_rom();
    esp_phy_calibration_data_t cal;
    memset(&cal, 0, sizeof(cal));
    int rc = register_chipv7_phy(&init_data, &cal, PHY_RF_CAL_FULL);
    assert(rc == 1); /* empty cal fails initial checksum -> calibrated and backed up */
    assert(phy_param.cal_flag_e5 == 1u);
    assert(phy_host_reg_read(0x6001cd0cu) == 23u);
    assert(phy_rfcal_data_check(1u, (uint8_t *)&cal, phy_get_rf_cal_version()) == 0u);

    /* Second cold boot with PARTIAL mode validates saved cal cleanly (returns 0) */
    phy_param = saved;
    mmio_reset();
    init_mock_rom();
    rc = register_chipv7_phy(&init_data, &cal, PHY_RF_CAL_PARTIAL);
    assert(rc == 0);
    assert(phy_param.cal_flag_e5 == 1u);

    /* NULL pointer safety */
    assert(phy_rfcal_data_check(1u, NULL, 0x2c7u) == 1u);
    assert(phy_rfcal_data_check_value(NULL, NULL, 1u) == 1u);
    assert(rf_cal_data_backup(NULL) == -1);
    phy_param = saved;
    rc = register_chipv7_phy(&init_data, NULL, PHY_RF_CAL_PARTIAL);
    assert(rc == 1);
    noise_check_loop(0u, 0u);

    phy_param = saved;
}

static void test_gate2_bb_init_and_rx_gain_table(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* Guard phy_param[0x2a0..0x2d7] except legitimate rx_cal_2da check:
     * set_rx_gain_param / set_rx_gain_cal_dc must stay inside rf_gain_mem_210
     * and i2c_data_ptr_290 and never overflow into 0x2a0..0x2d7. */
    phy_param.rx_cal_2da = 0u;
    for (size_t i = 0x2a0u; i <= 0x2d7u; i++) {
        phy_param.raw[i] = (uint8_t)(0xa5u ^ (i & 0xffu));
    }

    set_rx_gain_table(0x985u, 0u);
    assert((phy_param.phy_status_bits & 0x200u) != 0u);
    for (size_t i = 0x2a0u; i <= 0x2d7u; i++) {
        assert(phy_param.raw[i] == (uint8_t)(0xa5u ^ (i & 0xffu)));
    }

    /* Full bb_init() under ASan/UBSan exercises dco[4] in set_rx_gain_cal_dc */
    phy_param = saved;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();
    bb_init();
    assert((phy_param.phy_status_bits & 0x00010000u) != 0u);
    assert((phy_param.phy_status_bits & 0x00080000u) != 0u);
    assert((phy_param.phy_status_bits & 0x00040000u) != 0u);
    assert(phy_param.noisefloor_164 == (int16_t)-384);

    phy_param = saved;
}

static void test_gate2_set_chan_preserves_tx_pwr_and_xtal(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    uint8_t expected_pwr[14];
    for (size_t i = 0; i < 14u; i++) {
        expected_pwr[i] = (uint8_t)(82u - i);
        phy_param.tx_pwr_limit[i] = expected_pwr[i];
    }
    phy_param.xtal_freq = 40u;

    for (uint8_t ch = 1u; ch <= 13u; ch++) {
        chip_v7_set_chan(ch, 0u);
        assert(phy_param.cur_chan == ch);
        assert(phy_param.cur_bw == 0u);
        assert(phy_param.xtal_freq == 40u);
        assert(memcmp(phy_param.tx_pwr_limit, expected_pwr, sizeof(expected_pwr)) == 0);
    }

    phy_param = saved;
}

static void test_gate2_tx_gain_and_dig_gain_offsets(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    assert(offsetof(phy_param_t, bt_tx_dig_gain) == 0x1aau);
    assert(offsetof(phy_param_t, wifi_tx_dig_gain) == 0x1bau);
    assert(offsetof(phy_param_t, bt_tx_dig_gain) != offsetof(phy_param_t, wifi_tx_dig_gain));

    static const int8_t chan_cal[3] = { 0, 8, 16 };
    static const int8_t low_target[14]  = { 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30 };
    static const int8_t high_target[14] = { 76, 76, 76, 76, 76, 76, 76, 76, 76, 76, 76, 76, 76, 76 };

    uint8_t  f[18];
    uint16_t g[18];
    uint16_t h[18];
    for (uint8_t i = 0; i < 18u; i++) {
        f[i] = (uint8_t)(i * 2u);
        g[i] = (uint16_t)(0x20u + i);
        h[i] = (uint16_t)(20u + i * 4u);
    }

    uint8_t  i_low[14], k_low[14];
    uint16_t j_low[14];
    int8_t bias = ram_wifi_get_tx_gain(6u, (const uint8_t *)chan_cal, low_target,
                                       0, 0, f, g, h, i_low, j_low, k_low, NULL, 0u);
    assert(bias == -8); /* -ram_set_chan_cal_interp(chan_cal, 6) == -8 */

    uint8_t  i_high[14], k_high[14];
    uint16_t j_high[14];
    (void)ram_wifi_get_tx_gain(6u, (const uint8_t *)chan_cal, high_target,
                               0, 0, f, g, h, i_high, j_high, k_high, NULL, 0u);
    /* Higher target_pwr must select higher gain table level / BB gain */
    assert((k_high[0] > k_low[0]) || (j_high[0] > j_low[0]));

    phy_param = saved;
}

static void test_gate2_tx_cap_init_stride3(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    memset(phy_param.txcap_tbl, 0, sizeof(phy_param.txcap_tbl));
    phy_param.phy_status_bits &= ~0x00040000u;

    tx_cap_init();
    /* Each of the 3 calibration channels writes 3 entries at stride 3 ([0..2], [3..5], [6..8]).
     * Mock SAR peaks at cap=(5, 7, 6) across all 3 channels. */
    for (uint8_t ch = 0; ch < 3u; ch++) {
        assert(phy_param.txcap_tbl[ch * 3u + 0u] == 5u);
        assert(phy_param.txcap_tbl[ch * 3u + 1u] == 7u);
        assert(phy_param.txcap_tbl[ch * 3u + 2u] == 6u);
    }

    phy_param = saved;
}

static void test_gate2_tsens_oob_and_rc_cal(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    assert(tsens_dac_to_index(0u) == 5u);
    assert(tsens_dac_to_index(99u) == 5u);

    /* Invalid/0 DAC from I2C reg (105, 0, 6) must not OOB read phy_tsens_attribute[5] */
    s_mock_tsens_dac = 0u;
    int16_t temp = ram_tsens_temp_read();
    assert(phy_param.tsens_dac_idx == 5u);
    assert(temp == 25);

    /* Realistic mid-range SAR dout (20) with * 82 scaling yields realistic non-clamped
     * values in [7..32] across all 8 entries phy_param.raw[0x167..0x16e] */
    phy_param.phy_status_bits &= ~0x00800000u;
    phy_param.xtal_freq = 40u;
    phy_param.analog_cal_2a5 = 1u;
    s_mock_rc_dout = 20u;
    rc_cal();
    assert((phy_param.phy_status_bits & 0x00800000u) != 0u);
    assert(phy_param.raw[0x167] == 24u);
    assert(phy_param.raw[0x168] == 32u);
    assert(phy_param.raw[0x169] == 7u);
    assert(phy_param.raw[0x16a] == 9u);
    assert(phy_param.raw[0x16b] == 15u);
    assert(phy_param.raw[0x16c] == 11u);
    assert(phy_param.raw[0x16d] == 23u);
    assert(phy_param.raw[0x16e] == 11u);

    phy_param = saved;
}

static void test_challenger_oob_and_null_guards(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* Out-of-range chan (0, 15, 255) in ram_get_rate_fcc_index */
    uint8_t t1[42];
    uint8_t t2[9];
    for (size_t i = 0; i < sizeof(t1); i++) {
        t1[i] = (uint8_t)(40u + i);
    }
    for (size_t i = 0; i < sizeof(t2); i++) {
        t2[i] = (uint8_t)(60u + i);
    }
    uint8_t fcc_out[4] = {0};
    const uint8_t bad_chans[3] = { 0u, 15u, 255u };
    for (size_t i = 0; i < 3u; i++) {
        ram_get_rate_fcc_index(bad_chans[i], fcc_out, t1, t2);
        assert(fcc_out[0] <= 100u && fcc_out[3] <= 100u);
    }

    /* Out-of-range cur_chan in wr_rx_gain_mem */
    uint32_t rx_mem[46];
    memset(rx_mem, 0, sizeof(rx_mem));
    uint8_t c_tbl[9] = {0};
    uint32_t d_tbl[9] = {0};
    uint32_t e_tbl[16] = {0};
    uint32_t f_tbl[14];
    for (size_t i = 0; i < 14u; i++) {
        f_tbl[i] = 0x01000100u;
    }
    for (size_t i = 0; i < 3u; i++) {
        phy_param.cur_chan = bad_chans[i];
        wr_rx_gain_mem(0u, NULL, c_tbl, d_tbl, e_tbl, f_tbl, 4u, rx_mem);
    }

    /* Out-of-range chan in spur_coef_cfg_new */
    for (size_t i = 0; i < 3u; i++) {
        (void)spur_coef_cfg_new(bad_chans[i], 2, 1u, 0u, 0xffffu, 10u, 1u);
    }

    /* pbus_rx_dco_cal with (r >> 6) >= 6 must clamp coarse_idx without OOB access */
    int16_t dco[4] = { 0, 0, 0, 0 };
    s_mock_pbus_rd_val = (uint16_t)(7u << 6);
    pbus_rx_dco_cal(0u, dco, 0u, 0u, 0u);
    s_mock_pbus_rd_val = (uint16_t)(255u << 6);
    pbus_rx_dco_cal(0u, dco, 0u, 0u, 0u);

    /* NULL pointer guards on backup / cal check entry points */
    assert(phy_rfcal_data_check(1u, NULL, 0x2c7u) == 1u);
    assert(phy_dig_reg_backup(true, NULL) == 0u);
    phy_freq_mem_backup(true, NULL);

    phy_param = saved;
}

static void test_disasm_audit_fixes(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* 1. txpwr_offset() with low VDD (<= 3299) and negative diff: zero UBSan shift errors */
    phy_param.phy_status_bits &= ~0x00400000u;
    phy_param.rfpll_val_200 = 0u;
    txpwr_offset();
    assert((phy_param.phy_status_bits & 0x00400000u) != 0u);
    assert((uint16_t)(phy_param.rfpll_val_200 >> 16) <= 3299u);

    /* rxiq_set_reg negative values under UBSan */
    assert(rxiq_set_reg(-15, (uint8_t)-5) == -14);
    assert(rxiq_set_reg(-15, 0u) == -15);
    assert(rxiq_set_reg(-5, 0u) == -5);

    /* 2. tx_pwctrl_init() writes 0x16f..0x171 (a) and 0x172 (c),
     *    bt_tx_pwctrl_init() writes 0x179..0x17b (a) and 0x176 (c),
     *    matching rf_cal_data_backup -> phy_rfcal_data_check_value */
    phy_param = saved;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();
    phy_param.phy_status_bits &= ~(0x00100000u | 0x00008000u);
    phy_param.tsens_en_flag = 0u;
    phy_param.feature_104 = 0u;
    memset(&phy_param.raw[0x16f], 0x5au, 16u);

    tx_pwctrl_init();
    assert((phy_param.phy_status_bits & 0x00100000u) != 0u);
    assert(phy_param.raw[0x16f] != 0x5au);
    assert(phy_param.raw[0x170] != 0x5au);
    assert(phy_param.raw[0x171] != 0x5au);
    assert(phy_param.raw[0x172] != 0x5au);

    bt_tx_pwctrl_init();
    assert((phy_param.phy_status_bits & 0x00008000u) != 0u);
    assert(phy_param.raw[0x179] != 0x5au);
    assert(phy_param.raw[0x176] != 0x5au);

    esp_phy_calibration_data_t cal;
    memset(&cal, 0, sizeof(cal));
    uint8_t check_buf[96];
    memset(check_buf, 0, sizeof(check_buf));
    assert(rf_cal_data_backup((uint8_t *)&cal) == 0);
    assert(phy_rfcal_data_check_value((uint8_t *)&cal, check_buf, 0u) == 0u);
    assert(check_buf[78] == phy_param.raw[0x172]);
    assert(check_buf[81] == phy_param.raw[0x176]);
    assert(phy_rfcal_data_check_value((uint8_t *)&cal, check_buf, 1u) == 0u);

    /* 3. txiq_cal_init() preserves phy_param.pbus_dco_tbl[0..3] (0x124..0x12b) */
    phy_param.phy_status_bits &= ~0x00004000u;
    phy_param.pbus_dco_tbl[0] = 0x1111u;
    phy_param.pbus_dco_tbl[1] = 0x2222u;
    phy_param.pbus_dco_tbl[2] = 0x3333u;
    phy_param.pbus_dco_tbl[3] = 0x4444u;
    txiq_cal_init();
    assert((phy_param.phy_status_bits & 0x00004000u) != 0u);
    assert(phy_param.pbus_dco_tbl[0] == 0x1111u);
    assert(phy_param.pbus_dco_tbl[1] == 0x2222u);
    assert(phy_param.pbus_dco_tbl[2] == 0x3333u);
    assert(phy_param.pbus_dco_tbl[3] == 0x4444u);

    /* 4. get_tone_sar_dout(0), rxiq_get_mis(0, ...), freq_i2c_write_set(..., 25, ...) */
    assert(get_tone_sar_dout(0u) == 0u);

    int8_t mis[2] = { 0, 0 };
    phy_host_reg_write(0x60006148u, 0x100u);
    phy_host_reg_write(0x6000614cu, 0x010u);
    phy_host_reg_write(0x60006150u, 0x010u);
    phy_host_reg_write(0x60006154u, 0x100u);
    rxiq_get_mis(0u, mis, 0u);
    rxiq_get_mis(0u, mis, 1u);

    uint8_t wr_en[20];
    uint8_t block[20];
    uint8_t reg_addr[20];
    uint8_t idx0[20];
    uint8_t data0[20];
    uint8_t idx1[20];
    uint8_t data1[20];
    uint8_t flag[20];
    for (uint8_t i = 0; i < 20u; i++) {
        wr_en[i]    = (uint8_t)(i & 1u);
        block[i]    = 103u;
        reg_addr[i] = i;
        idx0[i]     = i;
        data0[i]    = (uint8_t)(0x10u + i);
        idx1[i]     = i;
        data1[i]    = (uint8_t)(0x20u + i);
        flag[i]     = (uint8_t)((i & 1u) == 0u);
    }
    freq_i2c_write_set(wr_en, block, reg_addr, idx0, data0, idx1, data1, 25u, flag);
    assert(((phy_host_reg_read(0x6000e0c4u) >> 10) & 0x1fu) == 20u);

    phy_param = saved;
}

static void test_rx_cal_fixes(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* 1. wr_rx_gain_mem places (iq_packed & 0x7ff) << 2 in mem_lo bits [12:2] */
    uint32_t rx_mem[46];
    memset(rx_mem, 0, sizeof(rx_mem));
    uint8_t c_tbl[9] = {0};
    uint32_t d_tbl[9] = {0};
    uint32_t e_tbl[16];
    uint32_t f_tbl[14] = {0};
    for (size_t i = 0; i < 16u; i++) {
        e_tbl[i] = 0x01000100u;
    }
    phy_param.cur_chan = 1u;
    /* rx_cal_iq[2] packs top 5 bits at [11:7] and bottom 6 bits at [5:0] */
    phy_param.rx_cal_iq[2] = (uint16_t)((0x12u << 7) | 0x15u);
    const uint16_t expected_iq = (uint16_t)((0x12u << 6) | 0x15u); /* 0x495 */

    wr_rx_gain_mem(0u, NULL, c_tbl, d_tbl, e_tbl, f_tbl, 1u, rx_mem);
    assert(s_last_gain_mem_idx == 0u);
    assert((s_last_gain_mem_hi & 0xffffffffu) != 0u);
    assert((s_last_gain_mem_lo & 0x3u) == 0u);
    assert(((s_last_gain_mem_lo >> 2) & 0x7ffu) == (expected_iq & 0x7ffu));

    /* 2. rxiq_get_mis with asymmetric r1 != r2 confirms qm = r1 - r2 sign:
     *    With r0 == r3 == 100 (ip = 200, im = 0):
     *    r1 = 25, r2 = 5 => qp = 30, qm = +20 => num_g = -600 (mg < 0),
     *    and r1 = 5, r2 = 25 => qm = -20 => num_g = +600 (mg > 0). */
    int8_t mis[2] = { 0, 0 };
    phy_host_reg_write(0x60006148u, 100u);
    phy_host_reg_write(0x6000614cu, 25u);  /* r1 */
    phy_host_reg_write(0x60006150u, 5u);   /* r2 */
    phy_host_reg_write(0x60006154u, 100u);
    rxiq_get_mis(2u, mis, 0u);
    assert(mis[0] == -3);
    assert(mis[1] == 38);

    phy_host_reg_write(0x6000614cu, 5u);   /* r1 */
    phy_host_reg_write(0x60006150u, 25u);  /* r2 */
    rxiq_get_mis(2u, mis, 0u);
    assert(mis[0] == 4);
    assert(mis[1] == 38);

    phy_param = saved;
}

static void test_txiq_cover_and_bt_tx_gain(void)
{
    phy_param_t saved = phy_param;
    mmio_reset();
    init_mock_rom();
    phy_get_romfunc_addr();

    /* 1. txiq_cover() convergence signs under UBSan:
     *    With ref_da=100, ref_dc=300:
     *    - Case A: p1 > p0 on gain (bias_g = +4) and p0 > p1 on phase (bias_p = +4)
     *      must drive cur_g < 0 and cur_p < 0 (not diverging to +15). */
    phy_param.pwdet_ref_da = 100u;
    phy_param.pwdet_ref_dc = 300u;
    s_mock_txiq_plant_en = 1u;
    s_mock_txiq_bias_g = 4;
    s_mock_txiq_bias_p = 4;
    int8_t iq_out[2] = { 0, 0 };
    txiq_cover(80u, 128, iq_out);
    assert(iq_out[0] < 0 && iq_out[0] > -15);
    assert(iq_out[1] < 0 && iq_out[1] > -15);

    /*    - Case B: p1 < p0 (negative p1 - p0) and p0 < p1 (negative p0 - p1)
     *      must run with zero UBSan shift errors and converge positive. */
    s_mock_txiq_bias_g = -4;
    s_mock_txiq_bias_p = -4;
    txiq_cover(80u, 128, iq_out);
    assert(iq_out[0] > 0 && iq_out[0] < 15);
    assert(iq_out[1] > 0 && iq_out[1] < 15);

    /* 2. ram_bt_get_tx_gain() applies non-zero bias a[1] */
    s_mock_txiq_plant_en = 0u;
    uint8_t  d[18];
    uint16_t e[18];
    int16_t  f[18];
    for (uint8_t i = 0; i < 18u; i++) {
        d[i] = (uint8_t)(i * 2u);
        e[i] = (uint16_t)(0x20u + i);
        f[i] = (int16_t)(20 + (int16_t)i * 4);
    }
    static const uint8_t a_zero[4] = { 0u, 0u, 0u, 0u };
    static const uint8_t a_bias[4] = { 0u, 12u, 0u, 0u };
    uint8_t g0[16], h0[16];
    uint8_t g1[16], h1[16];
    ram_bt_get_tx_gain(a_zero, 20, 40, d, e, f, g0, h0, 0, 4, 0u);
    ram_bt_get_tx_gain(a_bias, 20, 40, d, e, f, g1, h1, 0, 4, 0u);
    assert(memcmp(g0, g1, sizeof(g0)) != 0 || memcmp(h0, h1, sizeof(h0)) != 0);

    phy_param = saved;
}

int main(void)
{
    test_struct_layout();
    test_phy_param_defaults();
    test_rf_cal_version_and_str();
    test_rfcal_checksum_and_value_check();
    test_mmio_and_api_flags();
    test_channel_and_rfpll_math();
    test_init_param_and_lifecycle();
    test_gate2_bb_init_and_rx_gain_table();
    test_gate2_set_chan_preserves_tx_pwr_and_xtal();
    test_gate2_tx_gain_and_dig_gain_offsets();
    test_gate2_tx_cap_init_stride3();
    test_gate2_tsens_oob_and_rc_cal();
    test_challenger_oob_and_null_guards();
    test_disasm_audit_fixes();
    test_rx_cal_fixes();
    test_txiq_cover_and_bt_tx_gain();

    printf("test_phy_s3: ALL PASSED\n");
    return 0;
}
