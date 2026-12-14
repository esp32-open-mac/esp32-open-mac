/*
 * SPDX-FileCopyrightText: 2023-2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef PHY_ESP32_HOST_TEST
#ifndef IRAM_ATTR
#define IRAM_ATTR
#endif
#ifndef DRAM_ATTR
#define DRAM_ATTR
#endif
#ifndef BIT
#define BIT(nr) (1UL << (nr))
#endif
#if defined(__has_include)
#if __has_include("esp_err.h") && __has_include("sdkconfig.h")
#include "esp_phy_init.h"
#define PHY_ESP32_HAVE_ESP_PHY_INIT 1
#endif
#endif
#ifndef PHY_ESP32_HAVE_ESP_PHY_INIT
#define ESP_CAL_DATA_CHECK_FAIL 1

typedef struct {
    uint8_t params[128];
} esp_phy_init_data_t;

typedef struct {
    uint8_t version[4];
    uint8_t mac[6];
    uint8_t opaque[1894];
} esp_phy_calibration_data_t;

typedef enum {
    PHY_RF_CAL_PARTIAL = 0x00000000,
    PHY_RF_CAL_NONE    = 0x00000001,
    PHY_RF_CAL_FULL    = 0x00000002,
} esp_phy_calibration_mode_t;
#endif
#else
#include "sdkconfig.h"
#include "esp_attr.h"
#include "esp_bit_defs.h"
#include "esp_phy_init.h"
#include "esp_private/phy.h"
#include "soc/dport_access.h"
#include "soc/dport_reg.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * MMIO & DPORT access helpers (overridable in host unit tests)
 * -------------------------------------------------------------------------- */
#ifndef PHY_REG_READ
#define PHY_REG_READ(addr) (*(volatile uint32_t *)(uintptr_t)(addr))
#endif

#ifndef PHY_REG_WRITE
#define PHY_REG_WRITE(addr, val) (*(volatile uint32_t *)(uintptr_t)(addr) = (uint32_t)(val))
#endif

#ifndef PHY_REG_SET_BITS
#define PHY_REG_SET_BITS(addr, mask) \
    PHY_REG_WRITE((addr), PHY_REG_READ(addr) | (uint32_t)(mask))
#endif

#ifndef PHY_REG_CLR_BITS
#define PHY_REG_CLR_BITS(addr, mask) \
    PHY_REG_WRITE((addr), PHY_REG_READ(addr) & ~(uint32_t)(mask))
#endif

#ifndef PHY_REG_CLR_SET_BITS
#define PHY_REG_CLR_SET_BITS(addr, clr_mask, set_bits) \
    PHY_REG_WRITE((addr), (PHY_REG_READ(addr) & ~(uint32_t)(clr_mask)) | (uint32_t)(set_bits))
#endif

#ifdef PHY_ESP32_HOST_TEST
#define PHY_DPORT_READ(addr)            PHY_REG_READ(addr)
#define PHY_DPORT_WRITE(addr, val)      PHY_REG_WRITE((addr), (val))
#define PHY_DPORT_SET_BITS(addr, mask)  PHY_REG_SET_BITS((addr), (mask))
#define PHY_DPORT_CLR_BITS(addr, mask)  PHY_REG_CLR_BITS((addr), (mask))
#define PHY_DPORT_CLR_SET_BITS(addr, clr_mask, set_bits) \
    PHY_REG_CLR_SET_BITS((addr), (clr_mask), (set_bits))
#else
#define PHY_DPORT_READ(addr)            DPORT_READ_PERI_REG(addr)
#define PHY_DPORT_WRITE(addr, val)      DPORT_WRITE_PERI_REG((addr), (val))
#define PHY_DPORT_SET_BITS(addr, mask)  DPORT_SET_PERI_REG_MASK((addr), (mask))
#define PHY_DPORT_CLR_BITS(addr, mask)  DPORT_CLEAR_PERI_REG_MASK((addr), (mask))
#define PHY_DPORT_CLR_SET_BITS(addr, clr_mask, set_bits) \
    DPORT_WRITE_PERI_REG((addr), (DPORT_READ_PERI_REG(addr) & ~(uint32_t)(clr_mask)) | (uint32_t)(set_bits))
#endif

/* --------------------------------------------------------------------------
 * ESP32 Peripheral Register Addresses (DPORT / FE / AGC / NRX / BB / I2C)
 * -------------------------------------------------------------------------- */
#define PHY_ESP32_DPORT_WIFI_BB_CFG_REG    0x3ff00024u
#define PHY_ESP32_DPORT_WIFI_BB_CFG_2_REG  0x3ff00028u

#define PHY_ESP32_FE_BASE                  0x3ff46000u
#define PHY_ESP32_FE_TX_DIG_GAIN_CTRL      (PHY_ESP32_FE_BASE + 0x0000u)
#define PHY_ESP32_FE_ANT_TX0_CTRL          (PHY_ESP32_FE_BASE + 0x00b0u)
#define PHY_ESP32_FE_ANT_TX1_CTRL          (PHY_ESP32_FE_BASE + 0x00b4u)
#define PHY_ESP32_FE_ANT_BT0_CTRL          (PHY_ESP32_FE_BASE + 0x00b8u)
#define PHY_ESP32_FE_ANT_BT1_CTRL          (PHY_ESP32_FE_BASE + 0x00bcu)

#define PHY_ESP32_ANA_I2C_BASE             0x6000e000u
#define PHY_ESP32_ANA_CONFIG_REG           (PHY_ESP32_ANA_I2C_BASE + 0x0044u)
#define PHY_ESP32_I2C_BBPLL_MASK           BIT(17)
#define PHY_ESP32_I2C_APLL_MASK            BIT(14)
#define PHY_ESP32_FREQ_MEM_ADDR_REG        (PHY_ESP32_ANA_I2C_BASE + 0x00c4u)
#define PHY_ESP32_FREQ_MEM_RDATA_REG       (PHY_ESP32_ANA_I2C_BASE + 0x00c0u)
#define PHY_ESP32_FREQ_MEM_WDATA_REG       (PHY_ESP32_ANA_I2C_BASE + 0x0148u)

#define PHY_ESP32_BB_AGC_BASE              0x3ff5c000u
#define PHY_ESP32_BB_AGC_GAIN_CTRL         (PHY_ESP32_BB_AGC_BASE + 0x001cu)
#define PHY_ESP32_BB_AGC_CTRL              (PHY_ESP32_BB_AGC_BASE + 0x0034u)
#define PHY_ESP32_BB_AGC_SAT_GAIN          (PHY_ESP32_BB_AGC_BASE + 0x0064u)
#define PHY_ESP32_BB_AGC_FORCE_OFF         (PHY_ESP32_BB_AGC_BASE + 0x0080u)
#define PHY_ESP32_BB_AGC_ANT_CTRL          (PHY_ESP32_BB_AGC_BASE + 0x011cu)
#define PHY_ESP32_BB_TX_SEED_CTRL          (PHY_ESP32_BB_AGC_BASE + 0x0400u)

#define PHY_ESP32_NRX_BASE                 0x3ff5cc00u
#define PHY_ESP32_BB_BASE                  0x3ff5d000u

/* --------------------------------------------------------------------------
 * ESP32 Mask ROM PHY Function Table (verified in esp32.rom.ld)
 *   phy_get_romfuncs    = 0x40004100
 *   rom_phyFuns         = 0x3ffae0c0
 *   g_phyFuns_instance  = 0x3ffae0c4 (0x1ac bytes before g_rom_flashchip)
 * -------------------------------------------------------------------------- */
#define PHY_ESP32_ROM_PHY_GET_ROMFUNCS_ADDR  0x40004100u
#define PHY_ESP32_ROM_PHYFUNS_ADDR           0x3ffae0c0u
#define PHY_ESP32_ROM_GFUN_INSTANCE_ADDR     0x3ffae0c4u

typedef struct {
    void *slots[107]; /* 0x1ac bytes: 0x3ffae0c4..0x3ffae26f */
} phy_esp32_rom_funcs_t;

#if !defined(PHY_ESP32_HOST_TEST) && (!defined(__SIZEOF_POINTER__) || __SIZEOF_POINTER__ == 4)
_Static_assert(sizeof(phy_esp32_rom_funcs_t) == 0x1ac, "ESP32 g_phyFuns_instance span must be 0x1ac bytes");
#endif

extern phy_esp32_rom_funcs_t *rom_phyFuns;
extern phy_esp32_rom_funcs_t  g_phyFuns_instance;

phy_esp32_rom_funcs_t *phy_get_romfuncs(void);

/* --------------------------------------------------------------------------
 * ESP32 Mask ROM Primitives (verified in esp32.rom.ld)
 * -------------------------------------------------------------------------- */
/* AGC & CCA */
void     rom_phy_disable_agc(void);
void     rom_phy_enable_agc(void);
void     rom_disable_agc(void);
void     rom_enable_agc(void);
void     rom_phy_disable_cca(void);
void     rom_phy_enable_cca(void);

/* Math, utility, and loopback */
uint32_t rom_pow_usr(int32_t a, int32_t b);
void     rom_set_loopback_gain(uint8_t a, uint16_t b, uint8_t c);
void     rom_set_cal_rxdc(uint8_t a, uint8_t b, uint8_t c);
void     rom_loopback_mode_en(uint8_t en);
int32_t  rom_get_data_sat(int32_t val, int32_t max_val, int32_t min_val);
int32_t  rom_abs_temp(int32_t t);
int32_t  rom_linear_to_db(int32_t val, uint8_t shift);
uint8_t  rom_mhz2ieee(uint16_t freq_mhz);

/* PBUS, gain memory, and clocks */
void     rom_set_pbus_mem(void);
void     rom_write_gain_mem(uint32_t a, uint32_t b, uint8_t idx);
void     rom_rx_gain_force(uint8_t en, uint8_t gain);
void     rom_set_txclk_en(uint8_t en);
void     rom_set_rxclk_en(uint8_t en);
void     rom_pbus_force_mode(uint8_t en);
uint16_t rom_pbus_rd_addr(uint8_t a, uint8_t b);
uint16_t rom_pbus_rd_shift(uint8_t a, uint8_t b);
uint16_t rom_pbus_force_test(uint8_t bus_id, uint8_t bus_en, uint16_t val);
uint16_t rom_pbus_rd(uint8_t a, uint8_t b);
void     rom_pbus_debugmode(void);
void     rom_pbus_workmode(void);
void     rom_pbus_set_rxgain(uint16_t gain);
void     rom_pbus_xpd_rx_off(void);
void     rom_pbus_xpd_rx_on(uint8_t en);
void     rom_pbus_xpd_tx_off(void);
void     rom_pbus_xpd_tx_on(uint16_t a, uint16_t b);
void     rom_pbus_set_dco(const uint16_t *dco);

/* Tones, baseband, HT20/HT40, spur, noise floor, and backup */
void     rom_start_tx_tone_step(uint8_t en0, int16_t freq0, uint8_t gain0,
                                uint8_t en1, int16_t freq1, uint8_t gain1);
void     rom_start_tx_tone(uint8_t en0, int16_t freq0_khz, uint8_t gain0,
                           uint8_t en1, int16_t freq1_khz, uint8_t gain1);
void     rom_stop_tx_tone(uint8_t mode);
void     rom_clk_force_on_vit(uint8_t en);
void     rom_bb_rx_ht20_cen_bcov_en(uint8_t en);
void     rom_bb_tx_ht20_cen(uint8_t en);
void     rom_spur_reg_write_one_tone(uint16_t freq, uint16_t coef);
int32_t  rom_spur_coef_cfg(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                           uint16_t c, uint16_t d, uint8_t e);
void     rom_bb_wdg_test_en(uint8_t a, uint8_t b, uint8_t c,
                            uint8_t d, uint8_t e, uint8_t f);
uint8_t  rom_bb_bss_cbw40_dig(uint8_t cbw40);
void     rom_bb_bss_bw_40_en(uint8_t en);
void     rom_cbw2040_cfg(uint8_t cbw40);
void     rom_noise_floor_auto_set(void);
int16_t  rom_phy_get_noisefloor(void);
int16_t  rom_check_noise_floor(void);
uint8_t  rom_set_noise_floor(int16_t nf);
void     rom_chip_v7_rx_rifs_en(uint8_t en);
void     rom_rtc_mem_backup(uint8_t backup_en, uint32_t *mem);
void     rom_rtc_mem_recovery(uint8_t rec_en, uint32_t *mem);
uint8_t  rom_gen_rx_gain_table(uint32_t *rx_mem, uint8_t max_gain, const uint8_t *t1,
                               const uint8_t *t2, const uint8_t *t3, uint8_t len, uint8_t print_en);

/* Analog I2C */
uint8_t  rom_chip_i2c_readReg(uint8_t block, uint8_t host_id, uint8_t reg_addr);
uint8_t  rom_i2c_readReg(uint8_t block, uint8_t host_id, uint8_t reg_addr);
void     rom_chip_i2c_writeReg(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t data);
void     rom_i2c_writeReg(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t data);
uint8_t  rom_i2c_readReg_Mask(uint8_t block, uint8_t host_id, uint8_t reg_addr,
                              uint8_t msb, uint8_t lsb);
void     rom_i2c_writeReg_Mask(uint8_t block, uint8_t host_id, uint8_t reg_addr,
                               uint8_t msb, uint8_t lsb, uint8_t data);

/* RFPLL & frequency synthesis */
void     rom_rfpll_reset(void);
void     rom_restart_cal(void);
void     rom_write_rfpll_sdm(const uint8_t *sdm);
void     rom_wait_rfpll_cal_end(void);
void     rom_rfpll_set_freq(uint16_t freq, uint8_t xtal_freq, int16_t off, int8_t *sdm_out);
void     rom_set_channel_freq(int8_t chan, uint8_t bw, int16_t off);
void     rom_phy_freq_correct(uint8_t en, int16_t offset);
void     rom_set_rf_freq_offset(uint8_t xtal_freq, uint16_t freq, int16_t off);

/* Chip v7 init, TX/RX gain, IQ, DC, TXCAP, and power control */
void     rom_chip_v7_rx_init(void);
void     rom_chip_v7_tx_init(void);
void     rom_chip_v7_bt_init(void);
uint16_t rom_txbbgain_to_index(uint16_t gain);
uint16_t rom_index_to_txbbgain(uint8_t idx);
void     rom_txdc_cal_init(uint16_t *a, uint16_t b, uint16_t c, uint8_t d);
void     rom_txdc_cal_v70(int16_t *out);
void     rom_en_pwdet(void);
void     rom_txcal_work_mode(void);
int8_t   rom_txiq_set_reg(int8_t val, uint8_t phase_en);
void     rom_read_sar_dout(uint16_t *out);
uint16_t rom_get_fm_sar_dout(int16_t *sig, int16_t *ref);
int32_t  rom_txtone_linear_pwr(void);
void     rom_txiq_get_mis_pwr(uint8_t a, uint8_t b, int16_t freq, int16_t *p0, int16_t *p1);
void     rom_txiq_cover(uint8_t gain, int16_t freq, int8_t *iq_out);
void     rom_iq_est_enable(uint8_t a, uint16_t b);
void     rom_iq_est_disable(void);
void     rom_dc_iq_est(uint8_t a, uint16_t b, int32_t *out);
void     rom_pbus_rx_dco_cal(uint16_t a, void *b, uint16_t c, uint8_t d, uint8_t e);
void     rom_rxiq_get_mis(uint8_t a, int8_t *out, uint8_t print_en);
int8_t   rom_rxiq_set_reg(int8_t val, uint8_t phase_en);
void     rom_rxiq_cover_mg_mp(uint8_t a, int8_t *out_g, int8_t *out_p, uint8_t print_en);
void     rom_rfcal_rxiq(uint8_t a, int16_t b, uint8_t c, int8_t *d, uint8_t e);
uint16_t rom_get_rfcal_rxiq_data(int16_t freq, uint8_t gain, uint8_t print_en);
int8_t   rom_set_chan_cal_interp(const int8_t *tbl, uint8_t chan);
void     rom_set_txcap_reg(const uint8_t *txcap_tbl, uint8_t chan);
void     rom_rfcal_txcap(uint8_t a, uint8_t b, uint8_t c, uint8_t *d);
int32_t  rom_get_power_db(uint16_t val);
int32_t  rom_meas_tone_pwr_db(void);
void     rom_rfcal_pwrctrl(uint8_t freq, uint8_t *target_tbl, uint8_t count, uint8_t d,
                           uint8_t *out, uint16_t ref, int8_t g, uint8_t print_en);
void     rom_tx_atten_set_interp(uint8_t a, uint8_t b);
void     rom_target_power_add_backoff(uint8_t a, uint8_t b, int8_t c);
int16_t  rom_get_rf_gain_qdb(uint8_t idx);
void     rom_correct_rf_ana_gain(uint8_t a, uint8_t b);
uint16_t rom_phy_get_vdd33(void);
void     rom_get_sar_dout(uint16_t *out);
int32_t  rom_get_pwctrl_correct(int32_t a, int32_t b, int32_t c, int32_t d);
void     rom_tx_pwctrl_bg_init(void);

/* ROM delay primitive */
void     ets_delay_us(uint32_t us);

/* --------------------------------------------------------------------------
 * Open-source esp_phy hooks (phy_override.c / lib_printf.c / phy_init.c)
 * -------------------------------------------------------------------------- */
void     phy_i2c_enter_critical(void);
void     phy_i2c_exit_critical(void);
int      phy_printf(const char *format, ...);
void     phy_set_pwdet_power(bool en);
void     phy_set_tsens_power(bool en);
uint32_t phy_enter_critical(void);
void     phy_exit_critical(uint32_t level);

/* --------------------------------------------------------------------------
 * ESP32 Open-Source PHY State Structure
 * -------------------------------------------------------------------------- */
#define PHY_ESP32_CAL_DATA_VERSION   0x101u
#define PHY_ESP32_DIG_REG_COUNT      21u
#define PHY_ESP32_CAL_MAGIC          0x32504859u /* "2PHY" */

typedef struct {
    phy_esp32_rom_funcs_t *rom_funcs;
    uint8_t  cur_chan;
    uint8_t  cur_bw;          /* 0=20MHz, 1=40MHz above, 0xff(-1)=40MHz below */
    uint8_t  xtal_freq;       /* 0=40MHz, 1=26MHz, 2=32MHz */
    uint8_t  combo_module;
    bool     wifi_only;
    bool     cal_done;
    bool     rf_enabled;
    int8_t   most_tpw;
    int16_t  freq_offset;
    int16_t  noisefloor;
    uint16_t vdd33;
    uint8_t  tx_pwr_limit[14];
    uint8_t  txcap_tbl[9];
    uint8_t  tx_pwr_cal_out[14];
    int8_t   rxiq_mis[2];
    int8_t   txiq_mis[2];
    int16_t  txdc_cal[4];
    uint16_t pbus_dco_tbl[16];
    uint32_t rx_gain_mem[32];
} phy_esp32_state_t;

extern phy_esp32_state_t g_phy_esp32_state;

/* --------------------------------------------------------------------------
 * ESP32 Open-Source PHY Module Functions (src/esp32)
 * -------------------------------------------------------------------------- */
/* phy_esp32_reg_i2c.c */
char    *get_phy_version_str(void);
uint16_t phy_get_vdd33(void);
void     disable_wifi_agc(void);
void     enable_wifi_agc(void);
void     phy_wifi_enable_set(uint8_t enable);
void     coex_bt_high_prio(void);
void     phy_set_wifi_mode_only(bool wifi_only);
uint8_t  phy_dig_reg_backup(bool backup_en, uint32_t *mem_addr);
void     phy_freq_mem_backup(bool backup_en, uint32_t *mem);
void     ant_dft_cfg(bool default_ant);
void     ant_tx_cfg(uint8_t ant0);
void     ant_rx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1);
uint8_t  phy_esp32_i2c_read(uint8_t block, uint8_t host_id, uint8_t reg);
void     phy_esp32_i2c_write(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t data);
uint8_t  phy_esp32_i2c_read_mask(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t msb, uint8_t lsb);
void     phy_esp32_i2c_write_mask(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t msb, uint8_t lsb, uint8_t data);
void     phy_esp32_fe_bb_init(void);
void     phy_esp32_xpd_rf(void);

/* phy_esp32_rfpll.c */
void     chip_v7_set_chan_nomac(uint8_t channel, uint8_t bw);
void     chip_v7_set_chan(uint8_t channel, uint8_t bw);
void     RFChannelSel(int8_t chan, int8_t bw);
int      phy_change_channel(uint16_t freq, int8_t bw);
void     tx_pwctrl_background(int a, int b);
void     phy_param_track_tot(bool en_wifi, bool en_ble_154);

/* phy_esp32_cal.c */
void     phy_esp32_run_full_cal(void);
void     phy_esp32_run_partial_cal(void);
void     phy_esp32_apply_cal_state(void);
uint8_t  phy_esp32_cal_data_verify_or_sign(bool verify, esp_phy_calibration_data_t *cal_data, uint32_t version);
void     phy_esp32_cal_data_save(esp_phy_calibration_data_t *cal_data);
void     phy_esp32_cal_data_restore(const esp_phy_calibration_data_t *cal_data);

/* phy_esp32_init.c */
void     phy_get_romfunc_addr(void);
uint32_t phy_get_rf_cal_version(void);
void     phy_init_param_set(uint8_t param);
int      register_chipv7_phy_init_param(const esp_phy_init_data_t *init_data);
int      register_chipv7_phy(const esp_phy_init_data_t *init_data,
                             esp_phy_calibration_data_t *cal_data,
                             esp_phy_calibration_mode_t cal_mode);
void     phy_wakeup_init(void);
void     phy_close_rf(void);

#ifdef __cplusplus
}
#endif
