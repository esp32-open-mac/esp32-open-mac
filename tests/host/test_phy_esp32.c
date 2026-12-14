/*
 * SPDX-FileCopyrightText: 2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_private/phy_esp32_rom.h"

/* --------------------------------------------------------------------------
 * Host MMIO register bank
 * -------------------------------------------------------------------------- */
typedef struct {
    uintptr_t addr;
    uint32_t  val;
} mmio_entry_t;

static mmio_entry_t s_mmio[512];
static size_t s_mmio_count = 0;

static void mmio_reset(void)
{
    memset(s_mmio, 0, sizeof(s_mmio));
    s_mmio_count = 0;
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
 * Mock ESP32 Mask ROM Table & Primitives
 * -------------------------------------------------------------------------- */
phy_esp32_rom_funcs_t *rom_phyFuns = NULL;
phy_esp32_rom_funcs_t  g_phyFuns_instance;
static phy_esp32_rom_funcs_t s_mock_rom;

typedef struct {
    uint32_t agc_disable_calls;
    uint32_t agc_enable_calls;
    uint32_t rfpll_reset_calls;
    uint32_t wait_rfpll_calls;
    uint32_t pbus_mem_calls;
    uint32_t rx_init_calls;
    uint32_t tx_init_calls;
    uint32_t bt_init_calls;
    uint32_t xpd_tx_off_calls;
    uint32_t xpd_rx_off_calls;
    uint32_t full_cal_steps;
    uint32_t rtc_backup_calls;
    uint32_t rtc_recovery_calls;
    uint32_t i2c_crit_depth;
    uint32_t crit_depth;
    int8_t   last_chan_freq;
    int8_t   last_spur_bw;
    uint8_t  last_cbw40_dig;
    uint8_t  last_cbw40_en;
    uint8_t  last_cbw2040_cfg;
    uint8_t  last_rx_ht20_cen;
    uint8_t  last_tx_ht20_cen;
    int8_t   last_backoff;
    uint8_t  last_backoff_chan;
    bool     pwdet_power;
    int16_t  last_noisefloor_written;
    int8_t   last_txiq_reg[2];
    int8_t   last_rxiq_reg[2];
    uint8_t  i2c_regs[16][32];
} mock_state_t;

static mock_state_t s_mock;
static uint16_t s_mock_vdd33 = 3250u;
static int16_t  s_mock_noisefloor = -360;
static int32_t  s_mock_pwctrl_corr = 4;

static void mock_reset(void)
{
    memset(&s_mock, 0, sizeof(s_mock));
    memset(&s_mock_rom, 0, sizeof(s_mock_rom));
    memset(&g_phyFuns_instance, 0, sizeof(g_phyFuns_instance));
    rom_phyFuns = NULL;
    s_mock_vdd33 = 3250u;
    s_mock_noisefloor = -360;
    s_mock_pwctrl_corr = 4;
}

phy_esp32_rom_funcs_t *phy_get_romfuncs(void) { return &s_mock_rom; }
void phy_i2c_enter_critical(void) { s_mock.i2c_crit_depth++; }
void phy_i2c_exit_critical(void) { assert(s_mock.i2c_crit_depth > 0u); s_mock.i2c_crit_depth--; }
uint32_t phy_enter_critical(void) { s_mock.crit_depth++; return 0x42u; }
void phy_exit_critical(uint32_t level) { assert(level == 0x42u); assert(s_mock.crit_depth > 0u); s_mock.crit_depth--; }
void phy_set_pwdet_power(bool en) { s_mock.pwdet_power = en; }

void rom_phy_disable_agc(void) { s_mock.agc_disable_calls++; }
void rom_phy_enable_agc(void) { s_mock.agc_enable_calls++; }
void rom_set_pbus_mem(void) { s_mock.pbus_mem_calls++; }
void rom_chip_v7_rx_init(void) { s_mock.rx_init_calls++; }
void rom_chip_v7_tx_init(void) { s_mock.tx_init_calls++; }
void rom_chip_v7_bt_init(void) { s_mock.bt_init_calls++; }
void rom_tx_pwctrl_bg_init(void) { s_mock.full_cal_steps++; }
void rom_noise_floor_auto_set(void) { s_mock.full_cal_steps++; }
void rom_pbus_debugmode(void) {}
void rom_pbus_workmode(void) {}
void rom_pbus_xpd_tx_off(void) { s_mock.xpd_tx_off_calls++; }
void rom_pbus_xpd_rx_off(void) { s_mock.xpd_rx_off_calls++; }
void rom_pbus_set_dco(const uint16_t *dco) { (void)dco; }
void rom_pbus_rx_dco_cal(uint16_t a, void *b, uint16_t c, uint8_t d, uint8_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    s_mock.full_cal_steps++;
}
void rom_set_cal_rxdc(uint8_t a, uint8_t b, uint8_t c) { (void)a; (void)b; (void)c; }

uint16_t rom_phy_get_vdd33(void) { return s_mock_vdd33; }
int16_t rom_phy_get_noisefloor(void) { return s_mock_noisefloor; }
int16_t rom_check_noise_floor(void) { return s_mock_noisefloor; }
uint8_t rom_set_noise_floor(int16_t nf)
{
    s_mock.last_noisefloor_written = nf;
    return 0u;
}

uint8_t rom_i2c_readReg(uint8_t block, uint8_t host_id, uint8_t reg_addr)
{
    (void)host_id;
    if (block >= 96u && block < 112u && reg_addr < 32u) {
        return s_mock.i2c_regs[block - 96u][reg_addr];
    }
    return 0u;
}

void rom_i2c_writeReg(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t data)
{
    (void)host_id;
    if (block >= 96u && block < 112u && reg_addr < 32u) {
        s_mock.i2c_regs[block - 96u][reg_addr] = data;
    }
}

uint8_t rom_i2c_readReg_Mask(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t msb, uint8_t lsb)
{
    uint8_t v = rom_i2c_readReg(block, host_id, reg_addr);
    uint8_t width = (uint8_t)(msb - lsb + 1u);
    uint8_t mask = (width >= 8u) ? 0xffu : (uint8_t)((1u << width) - 1u);
    return (uint8_t)((v >> lsb) & mask);
}

void rom_i2c_writeReg_Mask(uint8_t block, uint8_t host_id, uint8_t reg_addr,
                           uint8_t msb, uint8_t lsb, uint8_t data)
{
    uint8_t cur = rom_i2c_readReg(block, host_id, reg_addr);
    uint8_t width = (uint8_t)(msb - lsb + 1u);
    uint8_t mask = (width >= 8u) ? 0xffu : (uint8_t)(((1u << width) - 1u) << lsb);
    uint8_t next = (uint8_t)((cur & (uint8_t)~mask) | ((uint8_t)(data << lsb) & mask));
    rom_i2c_writeReg(block, host_id, reg_addr, next);
}

void rom_rtc_mem_backup(uint8_t backup_en, uint32_t *mem)
{
    (void)backup_en;
    s_mock.rtc_backup_calls++;
    if (mem != NULL) {
        mem[0] = 0xdead0001u;
        mem[1] = 0xdead0002u;
    }
}

void rom_rtc_mem_recovery(uint8_t rec_en, uint32_t *mem)
{
    (void)rec_en;
    (void)mem;
    s_mock.rtc_recovery_calls++;
}

void rom_rfpll_reset(void) { s_mock.rfpll_reset_calls++; }
void rom_wait_rfpll_cal_end(void) { s_mock.wait_rfpll_calls++; }
void rom_set_channel_freq(int8_t chan, uint8_t bw, int16_t off)
{
    (void)bw; (void)off;
    s_mock.last_chan_freq = chan;
}

uint8_t rom_bb_bss_cbw40_dig(uint8_t cbw40) { s_mock.last_cbw40_dig = cbw40; return cbw40; }
void rom_bb_bss_bw_40_en(uint8_t en) { s_mock.last_cbw40_en = en; }
void rom_cbw2040_cfg(uint8_t cbw40) { s_mock.last_cbw2040_cfg = cbw40; }
void rom_bb_rx_ht20_cen_bcov_en(uint8_t en) { s_mock.last_rx_ht20_cen = en; }
void rom_bb_tx_ht20_cen(uint8_t en) { s_mock.last_tx_ht20_cen = en; }

void rom_set_txcap_reg(const uint8_t *txcap_tbl, uint8_t chan) { (void)txcap_tbl; (void)chan; }
void rom_tx_atten_set_interp(uint8_t a, uint8_t b) { (void)a; (void)b; }
int32_t rom_spur_coef_cfg(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                          uint16_t c, uint16_t d, uint8_t e)
{
    (void)chan; (void)a; (void)b; (void)c; (void)d; (void)e;
    s_mock.last_spur_bw = bw;
    return 0;
}

uint8_t rom_mhz2ieee(uint16_t freq_mhz)
{
    if (freq_mhz == 2484u) {
        return 14u;
    }
    if (freq_mhz >= 2412u && freq_mhz <= 2472u && ((freq_mhz - 2407u) % 5u) == 0u) {
        return (uint8_t)((freq_mhz - 2407u) / 5u);
    }
    return 0u;
}

int32_t rom_get_pwctrl_correct(int32_t a, int32_t b, int32_t c, int32_t d)
{
    (void)a; (void)b; (void)c; (void)d;
    return s_mock_pwctrl_corr;
}

int32_t rom_get_data_sat(int32_t val, int32_t max_val, int32_t min_val)
{
    if (val > max_val) return max_val;
    if (val < min_val) return min_val;
    return val;
}

void rom_target_power_add_backoff(uint8_t a, uint8_t b, int8_t c)
{
    (void)b;
    s_mock.last_backoff_chan = a;
    s_mock.last_backoff = c;
}

void rom_txdc_cal_init(uint16_t *a, uint16_t b, uint16_t c, uint8_t d)
{
    (void)b; (void)c; (void)d;
    for (size_t i = 0; i < 16u; i++) {
        a[i] = (uint16_t)(0x100u + i);
    }
}

void rom_txdc_cal_v70(int16_t *out)
{
    for (size_t i = 0; i < 4u; i++) {
        out[i] = (int16_t)(-10 + (int16_t)i * 5);
    }
}

void rom_txiq_cover(uint8_t gain, int16_t freq, int8_t *iq_out)
{
    (void)gain; (void)freq;
    iq_out[0] = -3;
    iq_out[1] = 4;
}

int8_t rom_txiq_set_reg(int8_t val, uint8_t phase_en)
{
    s_mock.last_txiq_reg[phase_en ? 1 : 0] = val;
    return val;
}

void rom_txcal_work_mode(void) {}

void rom_rfcal_txcap(uint8_t a, uint8_t b, uint8_t c, uint8_t *d)
{
    (void)a; (void)b; (void)c;
    for (size_t i = 0; i < 9u; i++) {
        d[i] = (uint8_t)(4u + i);
    }
}

void rom_en_pwdet(void) {}

void rom_rfcal_pwrctrl(uint8_t freq, uint8_t *target_tbl, uint8_t count, uint8_t d,
                       uint8_t *out, uint16_t ref, int8_t g, uint8_t print_en)
{
    (void)freq; (void)target_tbl; (void)d; (void)ref; (void)g; (void)print_en;
    for (uint8_t i = 0; i < count; i++) {
        out[i] = (uint8_t)(40u + i);
    }
}

void rom_rfcal_rxiq(uint8_t a, int16_t b, uint8_t c, int8_t *d, uint8_t e)
{
    (void)a; (void)b; (void)c; (void)e;
    d[0] = 2;
    d[1] = -2;
}

int8_t rom_rxiq_set_reg(int8_t val, uint8_t phase_en)
{
    s_mock.last_rxiq_reg[phase_en ? 1 : 0] = val;
    return val;
}

/* --------------------------------------------------------------------------
 * Tests
 * -------------------------------------------------------------------------- */
static void test_rom_binding_and_version(void)
{
    phy_esp32_state_t saved = g_phy_esp32_state;
    mock_reset();

    phy_get_romfunc_addr();
    assert(g_phy_esp32_state.rom_funcs == &s_mock_rom);
    assert(rom_phyFuns == &g_phyFuns_instance);

    phy_set_wifi_mode_only(false);
    assert(phy_get_rf_cal_version() == PHY_ESP32_CAL_DATA_VERSION);
    phy_set_wifi_mode_only(true);
    assert(phy_get_rf_cal_version() == (PHY_ESP32_CAL_DATA_VERSION | (1u << 16)));

    const char *ver = get_phy_version_str();
    assert(ver != NULL);
    assert(strstr(ver, ",open-esp32,") != NULL);

    phy_init_param_set(0x03u);
    assert(g_phy_esp32_state.combo_module == 1u);
    phy_init_param_set(0x02u);
    assert(g_phy_esp32_state.combo_module == 0u);

    s_mock_vdd33 = 3315u;
    assert(phy_get_vdd33() == 3315u);
    assert(g_phy_esp32_state.vdd33 == 3315u);
    assert(s_mock.crit_depth == 0u);

    g_phy_esp32_state = saved;
}

static void test_channel_bw_and_agc(void)
{
    phy_esp32_state_t saved = g_phy_esp32_state;
    mmio_reset();
    mock_reset();

    /* 20 MHz tuning (bw = 0) */
    chip_v7_set_chan_nomac(6u, 0u);
    assert(g_phy_esp32_state.cur_chan == 6u);
    assert(g_phy_esp32_state.cur_bw == 0u);
    assert(s_mock.last_chan_freq == 6);
    assert(s_mock.last_cbw40_dig == 0u);
    assert(s_mock.last_cbw40_en == 0u);
    assert(s_mock.last_cbw2040_cfg == 0u);
    assert(s_mock.last_rx_ht20_cen == 1u);
    assert(s_mock.last_tx_ht20_cen == 1u);
    assert(s_mock.last_spur_bw == 0);
    assert(s_mock.agc_disable_calls == 1u);
    assert(s_mock.agc_enable_calls == 1u);
    assert(s_mock.wait_rfpll_calls == 1u);

    /* HT40 above (bw = +1) */
    chip_v7_set_chan_nomac(3u, 1u);
    assert(g_phy_esp32_state.cur_chan == 3u);
    assert(g_phy_esp32_state.cur_bw == 1u);
    assert(s_mock.last_cbw40_dig == 1u);
    assert(s_mock.last_cbw40_en == 1u);
    assert(s_mock.last_cbw2040_cfg == 1u);
    assert(s_mock.last_rx_ht20_cen == 0u);
    assert(s_mock.last_tx_ht20_cen == 0u);
    assert(s_mock.last_spur_bw == 1);

    /* HT40 below (bw = -1 -> 0xffu) */
    chip_v7_set_chan_nomac(11u, (uint8_t)(int8_t)-1);
    assert(g_phy_esp32_state.cur_chan == 11u);
    assert(g_phy_esp32_state.cur_bw == 0xffu);
    assert(s_mock.last_cbw40_dig == 1u);
    assert(s_mock.last_spur_bw == -1);

    /* Invalid channels ignored cleanly */
    chip_v7_set_chan_nomac(0u, 0u);
    chip_v7_set_chan_nomac(15u, 0u);
    assert(g_phy_esp32_state.cur_chan == 11u);

    /* Direct RFChannelSel and phy_change_channel */
    RFChannelSel(1, 0);
    assert(g_phy_esp32_state.cur_chan == 1u);
    assert(phy_change_channel(2437u, 1) == 0);
    assert(g_phy_esp32_state.cur_chan == 6u);
    assert(g_phy_esp32_state.cur_bw == 1u);
    assert(phy_change_channel(5180u, 0) == -1);
    assert(g_phy_esp32_state.cur_chan == 6u);

    /* Explicit AGC enable/disable wrappers */
    uint32_t d_before = s_mock.agc_disable_calls;
    uint32_t e_before = s_mock.agc_enable_calls;
    disable_wifi_agc();
    enable_wifi_agc();
    assert(s_mock.agc_disable_calls == d_before + 1u);
    assert(s_mock.agc_enable_calls == e_before + 1u);
    assert(s_mock.crit_depth == 0u);

    g_phy_esp32_state = saved;
}

static void test_tx_power_tracking_and_antenna_i2c(void)
{
    phy_esp32_state_t saved = g_phy_esp32_state;
    mmio_reset();
    mock_reset();

    /* TX power tracking gated while rf_enabled or cal_done is false */
    g_phy_esp32_state.rf_enabled = false;
    g_phy_esp32_state.cal_done = false;
    s_mock.last_backoff = 99;
    tx_pwctrl_background(1, 0);
    assert(s_mock.last_backoff == 99);

    /* Active TX power tracking clamps backoff to [-12, 12] and updates noisefloor */
    g_phy_esp32_state.rf_enabled = true;
    g_phy_esp32_state.cal_done = true;
    g_phy_esp32_state.cur_chan = 9u;
    s_mock_vdd33 = 3100u;
    s_mock_pwctrl_corr = 25;
    s_mock_noisefloor = -345;
    phy_param_track_tot(true, false);
    assert(g_phy_esp32_state.vdd33 == 3100u);
    assert(s_mock.last_backoff_chan == 9u);
    assert(s_mock.last_backoff == 12);
    assert(g_phy_esp32_state.noisefloor == -345);

    s_mock_pwctrl_corr = -30;
    tx_pwctrl_background(1, 0);
    assert(s_mock.last_backoff == -12);

    /* Antenna configuration MMIO */
    ant_dft_cfg(true);
    assert((phy_host_reg_read(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x00000800u) == 0x00000800u);
    ant_dft_cfg(false);
    assert((phy_host_reg_read(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x00000800u) == 0u);

    ant_tx_cfg(2u);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_TX0_CTRL) & 0x00ffff00u) == 0x00020200u);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_TX1_CTRL) & 0xff000000u) == 0x02000000u);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_BT0_CTRL) & 0x000000ffu) == 0x00000002u);

    ant_rx_cfg(true, 1u, 3u);
    assert((phy_host_reg_read(PHY_ESP32_BB_AGC_ANT_CTRL) & 0x0000000au) == 0x0000000au);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_TX1_CTRL) & 0x00ffffffu) == 0x00030301u);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_BT0_CTRL) & 0xffffff00u) == 0x03010100u);
    assert((phy_host_reg_read(PHY_ESP32_FE_ANT_BT1_CTRL) & 0x000000ffu) == 0x00000003u);

    /* Wi-Fi BB enable/disable DPORT bits */
    phy_host_reg_write(PHY_ESP32_DPORT_WIFI_BB_CFG_REG, 0x12340000u);
    phy_wifi_enable_set(1u);
    assert(phy_host_reg_read(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) == 0x12340002u);
    phy_wifi_enable_set(0u);
    assert(phy_host_reg_read(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) == 0x12340000u);

    /* Analogue I2C read/write/mask with critical sections */
    phy_esp32_i2c_write(103u, 1u, 4u, 0x5au);
    assert(phy_esp32_i2c_read(103u, 1u, 4u) == 0x5au);
    phy_esp32_i2c_write_mask(103u, 1u, 4u, 7u, 4u, 0x0cu);
    assert(phy_esp32_i2c_read(103u, 1u, 4u) == 0xcau);
    assert(phy_esp32_i2c_read_mask(103u, 1u, 4u, 3u, 0u) == 0x0au);
    assert(s_mock.i2c_crit_depth == 0u);
    assert(s_mock.crit_depth == 0u);

    /* Digital register backup/restore and frequency memory backup */
    static const uint32_t dig_addrs[PHY_ESP32_DIG_REG_COUNT] = {
        0x3ff5cd0cu, 0x3ff5cc0cu, 0x3ff5cd08u, 0x3ff5cd04u,
        0x3ff5c074u, 0x3ff5c11cu, 0x3ff460b0u, 0x3ff460b4u,
        0x3ff460b8u, 0x3ff460bcu, 0x3ff5c860u, 0x3ff5c87cu,
        0x3ff5c02cu, 0x3ff5c018u, 0x3ff5c01cu, 0x3ff5c010u,
        0x3ff5c014u, 0x3ff5c044u, 0x3ff5c108u, 0x3ff5c0ccu,
        0x3ff5c124u
    };
    uint32_t dig_mem[PHY_ESP32_DIG_REG_COUNT];
    for (size_t i = 0; i < PHY_ESP32_DIG_REG_COUNT; i++) {
        phy_host_reg_write(dig_addrs[i], (uint32_t)(0xa000u + i));
    }
    assert(phy_dig_reg_backup(true, NULL) == 0u);
    assert(phy_dig_reg_backup(true, dig_mem) == PHY_ESP32_DIG_REG_COUNT);
    for (size_t i = 0; i < PHY_ESP32_DIG_REG_COUNT; i++) {
        phy_host_reg_write(dig_addrs[i], 0u);
    }
    assert(phy_dig_reg_backup(false, dig_mem) == PHY_ESP32_DIG_REG_COUNT);
    for (size_t i = 0; i < PHY_ESP32_DIG_REG_COUNT; i++) {
        assert(phy_host_reg_read(dig_addrs[i]) == (uint32_t)(0xa000u + i));
    }

    uint32_t freq_mem[4] = {0};
    phy_freq_mem_backup(true, NULL);
    phy_freq_mem_backup(true, freq_mem);
    phy_freq_mem_backup(false, freq_mem);
    assert(s_mock.rtc_backup_calls == 1u);
    assert(s_mock.rtc_recovery_calls == 1u);

    g_phy_esp32_state = saved;
}

static void test_cal_checksum_save_restore_and_lifecycle(void)
{
    phy_esp32_state_t saved = g_phy_esp32_state;
    mmio_reset();
    mock_reset();

    /* Init param clamping */
    esp_phy_init_data_t init_data;
    memset(&init_data, 0, sizeof(init_data));
    init_data.params[1] = 1u; /* 26 MHz XTAL */
    for (size_t i = 0; i < 14u; i++) {
        init_data.params[2u + i] = 120u;
    }
    assert(register_chipv7_phy_init_param(NULL) == -1);
    assert(register_chipv7_phy_init_param(&init_data) == 0);
    assert(g_phy_esp32_state.xtal_freq == 1u);
    assert(g_phy_esp32_state.tx_pwr_limit[0] == 80u);
    assert(g_phy_esp32_state.tx_pwr_limit[13] == 66u);
    assert(g_phy_esp32_state.most_tpw == 80);

    /* Full registration with empty cal_data -> triggers full cal & writes checksum */
    esp_phy_calibration_data_t cal;
    memset(&cal, 0, sizeof(cal));
    int rc = register_chipv7_phy(&init_data, &cal, PHY_RF_CAL_PARTIAL);
    assert(rc == 1); /* initial empty cal failed verification -> ran FULL cal */
    assert(g_phy_esp32_state.cal_done == true);
    assert(g_phy_esp32_state.rf_enabled == true);
    assert(g_phy_esp32_state.cur_chan == 11u);
    assert(s_mock.pwdet_power == false);
    assert(s_mock.rfpll_reset_calls == 1u);
    assert(phy_esp32_cal_data_verify_or_sign(true, &cal, phy_get_rf_cal_version()) == 0u);

    /* Bit flip invalidates checksum; NULL or wrong version fails */
    uint8_t *raw = (uint8_t *)&cal;
    raw[24] ^= 0x80u;
    assert(phy_esp32_cal_data_verify_or_sign(true, &cal, phy_get_rf_cal_version()) == 1u);
    raw[24] ^= 0x80u;
    assert(phy_esp32_cal_data_verify_or_sign(true, &cal, phy_get_rf_cal_version() + 1u) == 1u);
    assert(phy_esp32_cal_data_verify_or_sign(true, NULL, phy_get_rf_cal_version()) == 1u);

    /* Second boot with PHY_RF_CAL_NONE restores saved cal cleanly (returns 0) */
    phy_esp32_state_t cal_snapshot = g_phy_esp32_state;
    g_phy_esp32_state = saved;
    mmio_reset();
    mock_reset();
    rc = register_chipv7_phy(&init_data, &cal, PHY_RF_CAL_NONE);
    assert(rc == 0);
    assert(g_phy_esp32_state.cal_done == true);
    assert(g_phy_esp32_state.rf_enabled == true);
    assert(memcmp(g_phy_esp32_state.txcap_tbl, cal_snapshot.txcap_tbl, sizeof(cal_snapshot.txcap_tbl)) == 0);
    assert(memcmp(g_phy_esp32_state.pbus_dco_tbl, cal_snapshot.pbus_dco_tbl, sizeof(cal_snapshot.pbus_dco_tbl)) == 0);
    assert(s_mock.last_txiq_reg[0] == cal_snapshot.txiq_mis[0]);
    assert(s_mock.last_rxiq_reg[1] == cal_snapshot.rxiq_mis[1]);

    /* Close RF then wake up on custom channel/BW */
    chip_v7_set_chan_nomac(6u, 1u);
    phy_close_rf();
    assert(g_phy_esp32_state.rf_enabled == false);
    assert(s_mock.xpd_tx_off_calls >= 1u);
    assert(s_mock.xpd_rx_off_calls >= 1u);
    assert((phy_host_reg_read(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) & 0x2u) == 0u);

    phy_wakeup_init();
    assert(g_phy_esp32_state.rf_enabled == true);
    assert(g_phy_esp32_state.cur_chan == 6u);
    assert(g_phy_esp32_state.cur_bw == 1u);
    assert(s_mock.last_chan_freq == 6);
    assert((phy_host_reg_read(PHY_ESP32_DPORT_WIFI_BB_CFG_REG) & 0x2u) == 0x2u);

    /* wifi_only=true skips BT init */
    phy_set_wifi_mode_only(true);
    uint32_t bt_before = s_mock.bt_init_calls;
    phy_wakeup_init();
    assert(s_mock.bt_init_calls == bt_before);

    g_phy_esp32_state = saved;
}

int main(void)
{
    test_rom_binding_and_version();
    test_channel_bw_and_agc();
    test_tx_power_tracking_and_antenna_i2c();
    test_cal_checksum_save_restore_and_lifecycle();
    printf("test_phy_esp32: ALL PASSED\n");
    return 0;
}
