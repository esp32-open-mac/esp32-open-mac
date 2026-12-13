/*
 * MIT License
 *
 * Copyright (c) 2023-2026 "The esp32-open-mac project"
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef PHY_S3_HOST_TEST
#ifndef IRAM_ATTR
#define IRAM_ATTR
#endif
#ifndef DRAM_ATTR
#define DRAM_ATTR
#endif
#if defined(__has_include)
#if __has_include("esp_err.h") && __has_include("sdkconfig.h")
#include "esp_phy_init.h"
#define PHY_S3_HAVE_ESP_PHY_INIT 1
#endif
#endif
#ifndef PHY_S3_HAVE_ESP_PHY_INIT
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
#include "esp_attr.h"
#include "esp_phy_init.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------------
 * MMIO access helpers (overridable in host unit tests via PHY_S3_HOST_TEST)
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

/* --------------------------------------------------------------------------
 * ESP32-S3 Mask ROM PHY function table (phy_get_romfuncs() at 0x40005c58)
 * Layout matches g_phyFuns_instance (0x3fcef3d8, 165 slots, 0x000..0x290).
 * -------------------------------------------------------------------------- */
typedef struct {
    void     (*disable_agc)(void);                                                                  /* 0x000 */
    void     (*enable_agc)(void);                                                                   /* 0x004 */
    void     (*disable_wifi_agc)(void);                                                             /* 0x008 */
    void     (*enable_wifi_agc)(void);                                                              /* 0x00c */
    void     (*phy_disable_cca)(void);                                                              /* 0x010 */
    void     (*phy_enable_cca)(void);                                                               /* 0x014 */
    uint32_t (*pow_usr)(int32_t a, int32_t b);                                                      /* 0x018 */
    void     (*set_loopback_gain)(uint8_t a, uint16_t b, uint8_t c);                                /* 0x01c */
    void     (*set_cal_rxdc)(uint8_t a, uint8_t b, uint8_t c);                                      /* 0x020 */
    void     (*loopback_mode_en)(uint8_t en);                                                       /* 0x024 */
    int32_t  (*get_data_sat)(int32_t val, int32_t max_val, int32_t min_val);                        /* 0x028 */
    void     (*write_gain_mem)(uint32_t a, uint32_t b, uint8_t idx);                                /* 0x02c */
    uint8_t  (*bt_index_to_bb)(uint8_t idx);                                                        /* 0x030 */
    uint8_t  (*bt_bb_to_index)(uint8_t bb);                                                         /* 0x034 */
    int16_t  (*get_bbgain_db)(uint8_t idx);                                                         /* 0x038 */
    void     (*set_tx_dig_gain)(uint8_t force_en, uint16_t gain);                                   /* 0x03c */
    void     (*rx_gain_force)(uint8_t en, uint8_t gain);                                            /* 0x040 */
    void     (*set_txclk_en)(uint8_t en);                                                           /* 0x044 */
    void     (*set_rxclk_en)(uint8_t en);                                                           /* 0x048 */
    void     (*spur_reg_write_one_tone)(uint16_t freq, uint16_t coef);                              /* 0x04c */
    int32_t  (*spur_cal)(uint16_t a, uint8_t b, uint16_t c, uint8_t d);                             /* 0x050 */
    int32_t  (*spur_coef_cfg)(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                              uint16_t c, uint16_t d, uint8_t e);                                   /* 0x054 */
    void     (*bb_wdg_test_en)(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e, uint8_t f);   /* 0x058 */
    uint8_t  (*mhz2ieee)(uint16_t freq_mhz);                                                        /* 0x05c */
    uint8_t  (*bb_bss_cbw40_dig)(uint8_t cbw40);                                                    /* 0x060 */
    void     (*cbw2040_cfg)(uint8_t cbw40);                                                         /* 0x064 */
    uint8_t  (*mac_tx_chan_offset)(uint8_t chan_off);                                               /* 0x068 */
    void     (*bb_bss_cbw40)(int8_t chan_off);                                                      /* 0x06c */
    void     (*noise_floor_auto_set)(void);                                                         /* 0x070 */
    int16_t  (*phy_get_noisefloor)(void);                                                           /* 0x074 */
    int16_t  (*check_noise_floor)(void);                                                            /* 0x078 */
    int16_t  (*read_hw_noisefloor)(void);                                                           /* 0x07c */
    uint8_t  (*set_noise_floor)(int16_t nf);                                                        /* 0x080 */
    void     (*set_cca)(uint8_t a, uint8_t b);                                                      /* 0x084 */
    void     (*bb_wdt_rst_enable)(uint8_t en);                                                      /* 0x088 */
    void     (*bb_wdt_int_enable)(uint8_t en);                                                      /* 0x08c */
    void     (*bb_wdt_timeout_clear)(void);                                                         /* 0x090 */
    uint32_t (*bb_wdt_get_status)(void);                                                            /* 0x094 */
    uint32_t (*phy_byte_to_word)(const uint8_t *bytes);                                             /* 0x098 */
    void     (*tx_paon_set)(void);                                                                  /* 0x09c */
    void     (*i2cmst_reg_init)(void);                                                              /* 0x0a0 */
    void     (*iq_corr_enable)(void);                                                               /* 0x0a4 */
    void     (*fe_reg_init)(void);                                                                  /* 0x0a8 */
    void     (*agc_reg_init)(uint8_t a, uint8_t b);                                                 /* 0x0ac */
    void     (*bb_reg_init)(void);                                                                  /* 0x0b0 */
    void     (*mac_enable_bb)(void);                                                                /* 0x0b4 */
    void     (*bb_wdg_cfg)(void);                                                                   /* 0x0b8 */
    void     (*force_txon)(uint8_t on);                                                             /* 0x0bc */
    void     (*fe_txrx_reset)(void);                                                                /* 0x0c0 */
    void     (*set_rx_comp)(uint8_t chan, const uint8_t *b, const uint8_t *c, uint8_t d);         /* 0x0c4 */
    void     (*set_pbus_reg)(void);                                                                 /* 0x0c8 */
    void     (*write_chan_freq)(uint8_t chan);                                                      /* 0x0cc */
    uint16_t (*phy_get_rx_freq)(uint8_t a, uint8_t b);                                              /* 0x0d0 */
    void     (*phy_xpd_rf)(void);                                                                   /* 0x0d4 */
    void     (*set_xpd_sar)(uint8_t en);                                                            /* 0x0d8 */
    uint16_t (*txbbgain_to_index)(uint16_t gain);                                                   /* 0x0dc */
    uint16_t (*index_to_txbbgain)(uint8_t idx);                                                     /* 0x0e0 */
    void     (*pwdet_sar2_init)(void);                                                              /* 0x0e4 */
    void     (*en_pwdet)(void);                                                                     /* 0x0e8 */
    int32_t  (*abs_temp)(int32_t t);                                                                /* 0x0ec */
    void     (*iq_est_enable)(uint8_t a, uint16_t b);                                               /* 0x0f0 */
    void     (*iq_est_disable)(void);                                                               /* 0x0f4 */
    void     (*dc_iq_est)(uint8_t a, uint16_t b, int32_t *out);                                     /* 0x0f8 */
    int8_t   (*set_chan_cal_interp)(const int8_t *tbl, uint8_t chan);                               /* 0x0fc */
    void     (*set_txcap_reg)(const uint8_t *txcap_tbl, uint8_t chan);                              /* 0x100 */
    int32_t  (*linear_to_db)(int32_t val, uint8_t shift);                                           /* 0x104 */
    uint8_t  (*wifi_11g_rate_chg)(uint8_t rate);                                                    /* 0x108 */
    int8_t   (*get_target_power_offset)(uint8_t idx);                                               /* 0x10c */
    void     (*write_txrate_power_offset)(void);                                                    /* 0x110 */
    void     (*get_rate_fcc_index)(uint8_t a, uint8_t *b, uint8_t c, uint8_t *d);                   /* 0x114 */
    int8_t   (*get_rate_target_power)(uint8_t a, uint8_t b);                                        /* 0x118 */
    void     (*target_power_add_backoff)(uint8_t a, uint8_t b, int8_t c);                           /* 0x11c */
    uint16_t (*pkdet_vol_start)(void);                                                              /* 0x120 */
    void     (*read_sar_dout)(uint16_t *out);                                                       /* 0x124 */
    uint16_t (*read_sar2_code)(void);                                                               /* 0x128 */
    uint16_t (*get_sar2_vol)(uint8_t idx);                                                          /* 0x12c */
    uint16_t (*get_pll_vol)(uint8_t a);                                                             /* 0x130 */
    void     (*phy_set_bbfreq_init)(void);                                                          /* 0x134 */
    int32_t  (*get_pwctrl_correct)(int32_t a, int32_t b, int32_t c, int32_t d);                     /* 0x138 */
    void     (*tx_pwctrl_bg_init)(void);                                                            /* 0x13c */
    int8_t   (*get_phy_target_power)(uint8_t a, uint8_t b, uint8_t c, uint8_t d);                   /* 0x140 */
    int8_t   (*temp_to_power)(int16_t temp, int16_t init_temp);                                     /* 0x144 */
    void     (*phy_track_pll_cap)(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e);           /* 0x148 */
    void     (*phy_pwdet_always_en)(uint8_t en);                                                    /* 0x14c */
    void     (*phy_pwdet_onetime_en)(void);                                                         /* 0x150 */
    uint32_t (*get_i2c_read_mask)(uint8_t block);                                                   /* 0x154 */
    uint32_t (*get_i2c_mst0_mask)(uint8_t block);                                                   /* 0x158 */
    uint8_t  (*get_i2c_hostid)(uint8_t block);                                                      /* 0x15c */
    uint32_t (*enter_critical_phy)(void);                                                           /* 0x160 */
    void     (*exit_critical_phy)(uint32_t state);                                                  /* 0x164 */
    uint8_t  (*chip_i2c_readReg_org)(uint8_t block, uint32_t mask, uint8_t host_id, uint8_t reg);   /* 0x168 */
    uint8_t  (*chip_i2c_readReg)(uint8_t block, uint8_t host_id, uint8_t reg);                      /* 0x16c */
    void     (*i2c_paral_set_mst0)(uint8_t a, uint8_t b);                                           /* 0x170 */
    void     (*i2c_paral_set_read)(uint8_t a, uint8_t b);                                           /* 0x174 */
    void     (*i2c_paral_read)(uint8_t b0, uint8_t r0, uint8_t m0, uint8_t *d0,
                               uint8_t b1, uint8_t r1, uint8_t *d1);                                /* 0x178 */
    void     (*i2c_paral_write)(uint8_t b0, uint8_t r0, uint8_t d0,
                                uint8_t b1, uint8_t r1, uint8_t d1, uint8_t wr_en);                 /* 0x17c */
    void     (*i2c_paral_write_num)(const uint8_t *b0, const uint8_t *r0, const uint8_t *d0,
                                    const uint8_t *b1, const uint8_t *r1, const uint8_t *d1,
                                    uint8_t count, uint8_t wr_en);                                  /* 0x180 */
    void     (*i2c_paral_write_mask)(uint8_t b0, uint8_t r0, uint8_t msb0, uint8_t lsb0,
                                     uint8_t d0, uint8_t b1, uint8_t r1, uint8_t msb1,
                                     uint8_t lsb1, uint8_t d1, uint8_t wr_en);                      /* 0x184 */
    uint8_t  (*i2c_readReg)(uint8_t block, uint8_t host_id, uint8_t reg);                           /* 0x188 */
    void     (*chip_i2c_writeReg)(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t data);      /* 0x18c */
    void     (*i2c_writeReg)(uint8_t block, uint8_t host_id, uint8_t reg, uint8_t data);          /* 0x190 */
    uint8_t  (*i2c_readReg_Mask)(uint8_t block, uint8_t host_id, uint8_t reg,
                                 uint8_t msb, uint8_t lsb);                                         /* 0x194 */
    void     (*i2c_writeReg_Mask)(uint8_t block, uint8_t host_id, uint8_t reg,
                                  uint8_t msb, uint8_t lsb, uint8_t data);                          /* 0x198 */
    void     (*pbus_force_mode)(uint8_t en);                                                        /* 0x19c */
    uint16_t (*pbus_rd_addr)(uint8_t a, uint8_t b);                                                 /* 0x1a0 */
    uint16_t (*pbus_rd_shift)(uint8_t a, uint8_t b);                                                /* 0x1a4 */
    uint16_t (*pbus_force_test)(uint8_t bus_id, uint8_t bus_en, uint16_t val);                      /* 0x1a8 */
    uint16_t (*pbus_rd)(uint8_t a, uint8_t b);                                                      /* 0x1ac */
    void     (*pbus_debugmode)(void);                                                               /* 0x1b0 */
    void     (*pbus_workmode)(void);                                                                /* 0x1b4 */
    void     (*pbus_set_rxgain)(uint16_t gain);                                                     /* 0x1b8 */
    void     (*pbus_xpd_rx_off)(void);                                                              /* 0x1bc */
    void     (*pbus_xpd_rx_on)(uint8_t en);                                                         /* 0x1c0 */
    void     (*pbus_xpd_tx_off)(void);                                                              /* 0x1c4 */
    void     (*pbus_xpd_tx_on)(uint16_t a, uint16_t b);                                             /* 0x1c8 */
    void     (*pbus_set_dco)(const uint16_t *dco);                                                  /* 0x1cc */
    void     (*bb_bss_cbw40_ana)(uint8_t cbw40);                                                    /* 0x1d0 */
    uint16_t (*chan_to_freq)(int8_t chan);                                                          /* 0x1d4 */
    void     (*open_i2c_xpd)(void);                                                                 /* 0x1d8 */
    void     (*dac_rate_set)(void);                                                                 /* 0x1dc */
    void     (*tsens_read_init)(void);                                                              /* 0x1e0 */
    int16_t  (*tsens_code_read)(void);                                                              /* 0x1e4 */
    uint8_t  (*tsens_index_to_dac)(uint8_t idx);                                                    /* 0x1e8 */
    int8_t   (*tsens_index_to_offset)(uint8_t idx);                                                 /* 0x1ec */
    int16_t  (*tsens_dac_cal)(int16_t a, uint8_t b);                                                /* 0x1f0 */
    int16_t  (*code_to_temp)(int16_t code, uint8_t dac_idx);                                        /* 0x1f4 */
    void     (*write_pll_cap_mem)(uint8_t a, uint8_t b);                                            /* 0x1f8 */
    void     (*pll_correct_dcap)(uint8_t a, uint8_t b);                                             /* 0x1fc */
    void     (*phy_en_hw_set_freq)(void);                                                           /* 0x200 */
    void     (*phy_dis_hw_set_freq)(void);                                                          /* 0x204 */
    void     (*pll_vol_cal)(void);                                                                  /* 0x208 */
    void     (*wrtie_pll_cap)(uint16_t cap);                                                        /* 0x20c */
    void     (*set_tx_gain_mem)(uint8_t mode, uint8_t count, const uint8_t *dig_gain,
                                const uint16_t *b, const uint16_t *c, const uint16_t *d);           /* 0x210 */
    void     (*bt_tx_dig_gain)(const uint8_t *gain);                                                /* 0x214 */
    void     (*bt_get_tx_gain)(const uint8_t *a, int8_t b, int8_t c, const uint8_t *d,
                               const uint16_t *e, const int16_t *f, uint8_t *g, uint8_t *h,
                               int8_t i, int8_t j, uint8_t k);                                      /* 0x218 */
    void     (*get_chan_target_power)(uint8_t a, uint8_t b, uint8_t c, int8_t *d,
                                      uint8_t e, uint8_t f, uint8_t g);                             /* 0x21c */
    void     (*get_tx_gain_value)(int16_t a, int16_t b, int16_t c, int8_t *d,
                                  int16_t *e, int8_t *f, const int16_t *g, uint8_t h);              /* 0x220 */
    void     (*wifi_tx_dig_gain)(const uint8_t *gain);                                              /* 0x224 */
    int8_t   (*wifi_get_tx_gain)(uint8_t chan, const uint8_t *b, const int8_t *target_pwr,
                                 int8_t d, int8_t e, const uint8_t *f, const uint16_t *g,
                                 const uint16_t *h, uint8_t *i_out, uint16_t *j_out,
                                 uint8_t *k_out, const uint8_t *l, uint8_t bw);                     /* 0x228 */
    void     (*fe_i2c_reg_renew)(void);                                                             /* 0x22c */
    void     (*wifi_agc_sat_gain)(uint32_t val);                                                    /* 0x230 */
    void     (*i2c_master_reset)(void);                                                             /* 0x234 */
    void     (*bt_filter_reg)(void);                                                                /* 0x238 */
    void     (*i2c_sar2_init_code)(uint16_t code);                                                  /* 0x23c */
    void     (*phy_bbpll_cal)(uint8_t en);                                                          /* 0x240 */
    void     (*phy_param_addr)(void *param);                                                        /* 0x244 */
    void     (*phy_reg_init)(void);                                                                 /* 0x248 */
    void     (*set_chan_reg)(uint8_t cbw40);                                                        /* 0x24c */
    void     (*phy_wakeup_init)(void);                                                              /* 0x250 */
    void     (*phy_i2c_init1)(void);                                                                /* 0x254 */
    int16_t  (*tsens_temp_read)(void);                                                              /* 0x258 */
    void     (*bt_track_pll_cap)(void);                                                             /* 0x25c */
    void     (*wifi_track_pll_cap)(void);                                                           /* 0x260 */
    void     (*wifi_set_tx_gain)(uint8_t chan, uint8_t bw);                                         /* 0x264 */
    void     (*txpwr_cal_track)(uint8_t a, uint8_t b, uint8_t c);                                   /* 0x268 */
    void     (*tx_pwctrl_background)(uint8_t a, uint8_t b);                                         /* 0x26c */
    void     (*bt_set_tx_gain)(uint8_t a);                                                          /* 0x270 */
    void     (*noise_check_loop)(uint8_t a, uint8_t b);                                             /* 0x274 */
    void     (*phy_close_rf)(void);                                                                 /* 0x278 */
    void     (*phy_xpd_tsens)(void);                                                                /* 0x27c */
    void     (*phy_freq_mem_backup)(uint8_t backup_en, uint32_t *mem);                              /* 0x280 */
    void     (*phy_ant_init)(void);                                                                 /* 0x284 */
    void     (*bt_track_tx_power)(uint8_t a, uint8_t b);                                            /* 0x288 */
    void     (*wifi_track_tx_power)(uint8_t a, uint8_t b);                                          /* 0x28c */
    uint8_t  (*phy_dig_reg_backup)(uint8_t backup_en, uint32_t *mem);                               /* 0x290 */
} phy_rom_funcs_t;

#if !defined(PHY_S3_HOST_TEST) && (!defined(__SIZEOF_POINTER__) || __SIZEOF_POINTER__ == 4)
_Static_assert(sizeof(phy_rom_funcs_t) == 0x294, "phy_rom_funcs_t must be 0x294 bytes");
_Static_assert(offsetof(phy_rom_funcs_t, disable_wifi_agc) == 0x008, "slot 0x008 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, enable_wifi_agc) == 0x00c, "slot 0x00c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, spur_coef_cfg) == 0x054, "slot 0x054 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, set_noise_floor) == 0x080, "slot 0x080 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, set_pbus_reg) == 0x0c8, "slot 0x0c8 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, iq_est_enable) == 0x0f0, "slot 0x0f0 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, set_chan_cal_interp) == 0x0fc, "slot 0x0fc mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, set_txcap_reg) == 0x100, "slot 0x100 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, read_sar2_code) == 0x128, "slot 0x128 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, temp_to_power) == 0x144, "slot 0x144 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, get_i2c_hostid) == 0x15c, "slot 0x15c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, chip_i2c_readReg) == 0x16c, "slot 0x16c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, chip_i2c_writeReg) == 0x18c, "slot 0x18c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, tsens_code_read) == 0x1e4, "slot 0x1e4 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, phy_en_hw_set_freq) == 0x200, "slot 0x200 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, phy_dis_hw_set_freq) == 0x204, "slot 0x204 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, pll_vol_cal) == 0x208, "slot 0x208 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, wrtie_pll_cap) == 0x20c, "slot 0x20c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, bt_get_tx_gain) == 0x218, "slot 0x218 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, wifi_tx_dig_gain) == 0x224, "slot 0x224 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, wifi_get_tx_gain) == 0x228, "slot 0x228 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, fe_i2c_reg_renew) == 0x22c, "slot 0x22c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, i2c_master_reset) == 0x234, "slot 0x234 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, phy_i2c_init1) == 0x254, "slot 0x254 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, tsens_temp_read) == 0x258, "slot 0x258 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, wifi_set_tx_gain) == 0x264, "slot 0x264 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, txpwr_cal_track) == 0x268, "slot 0x268 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, bt_set_tx_gain) == 0x270, "slot 0x270 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, bt_track_tx_power) == 0x288, "slot 0x288 mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, wifi_track_tx_power) == 0x28c, "slot 0x28c mismatch");
_Static_assert(offsetof(phy_rom_funcs_t, phy_dig_reg_backup) == 0x290, "slot 0x290 mismatch");
#endif

/* --------------------------------------------------------------------------
 * PHY Parameter State Block (phy_param, 0x2e4 = 740 bytes in DRAM .data)
 * Initialised with exact non-zero ROM/RAM defaults in phy_s3_init.c.
 * -------------------------------------------------------------------------- */
typedef union {
    uint8_t raw[0x2e4];
    struct {
        uint8_t  rsvd_000[0x0e];        /* 0x000..0x00d */
        uint8_t  txcal_pbus_param[0x12];/* 0x00e..0x01f */
        uint16_t txcal_pbus_gain[18];   /* 0x020..0x043 */
        uint16_t tx_gain_param[18];     /* 0x044..0x067 */
        uint8_t  tx_gain_lvl_tbl[14];   /* 0x068..0x075 */
        int16_t  tx_gain_db_tbl[14];    /* 0x076..0x091 */
        uint16_t tsens_init_temp;       /* 0x092..0x093 */
        uint16_t tsens_track_val0;      /* 0x094..0x095 */
        uint16_t tsens_track_val1;      /* 0x096..0x097 */
        int8_t   most_tpw;              /* 0x098 */
        uint8_t  tx_gain_flag_99;       /* 0x099 */
        uint8_t  tx_gain_flag_9a;       /* 0x09a */
        uint8_t  track_flag_9b;         /* 0x09b */
        uint8_t  track_flag_9c;         /* 0x09c */
        uint8_t  bt_power_track_en;     /* 0x09d */
        uint8_t  rsvd_09e;              /* 0x09e */
        uint8_t  ulp_code_ref;          /* 0x09f */
        uint8_t  ulp_code_cur;          /* 0x0a0 */
        uint8_t  rsvd_0a1[9];           /* 0x0a1..0x0a9 */
        uint8_t  tsens_dac_idx;         /* 0x0aa */
        uint8_t  rx_cal_flag_ab;        /* 0x0ab */
        uint16_t rx_cal_val_ac;         /* 0x0ac..0x0ad */
        int16_t  temp_thresh[4];        /* 0x0ae..0x0b5 */
        uint8_t  chan_reg_b6[3];        /* 0x0b6..0x0b8 */
        uint8_t  chan_reg_b9[3];        /* 0x0b9..0x0bb */
        uint8_t  chan_reg_bc;           /* 0x0bc */
        uint8_t  i2c_data[20];          /* 0x0bd..0x0d0 */
        uint8_t  bbpll_reg9;            /* 0x0d1 */
        uint8_t  bbpll_reg10;           /* 0x0d2 */
        uint8_t  rsvd_0d3;              /* 0x0d3 */
        uint32_t agc_sat_gain;          /* 0x0d4..0x0d7 */
        uint8_t  tx_cal_state_d8;       /* 0x0d8 */
        uint8_t  rsvd_0d9;              /* 0x0d9 */
        uint16_t pwdet_ref_da;          /* 0x0da..0x0db */
        uint16_t pwdet_ref_dc;          /* 0x0dc..0x0dd */
        uint16_t bias_ref_code;         /* 0x0de..0x0df */
        uint16_t rfpll_param_e0;        /* 0x0e0..0x0e1 */
        uint16_t hw_freq_cap;           /* 0x0e2..0x0e3 */
        int8_t   chan14_mic_pwr;        /* 0x0e4 */
        uint8_t  cal_flag_e5;           /* 0x0e5 */
        uint8_t  chan14_mic_dis;        /* 0x0e6 */
        uint8_t  rsvd_0e7;              /* 0x0e7 */
        uint32_t feature_val_e8;        /* 0x0e8..0x0eb */
        uint8_t  rsvd_0ec;              /* 0x0ec */
        uint8_t  rc_cal_ed;             /* 0x0ed */
        uint8_t  rc_cal_ee;             /* 0x0ee */
        uint8_t  phy_11p_en;            /* 0x0ef */
        uint8_t  phy_11p_bw5m;          /* 0x0f0 */
        uint8_t  rx_gain_f1;            /* 0x0f1 */
        uint8_t  init_param_f2;         /* 0x0f2: init_data->params[0] */
        uint8_t  xtal_freq;             /* 0x0f3: XTAL freq selector (0=40MHz, 1=26MHz, 2=32MHz) */
        uint8_t  tx_pwr_limit[14];      /* 0x0f4..0x101: 14 TX target power limits (init_data->params[2..15]) */
        uint8_t  rsvd_102[2];           /* 0x102..0x103: init_data->params[16..17] / reserved */
        uint8_t  feature_104;           /* 0x104 */
        uint8_t  feature_105;           /* 0x105 */
        uint8_t  rsvd_106[0x12];        /* 0x106..0x117 */
        uint16_t spur_param_118;        /* 0x118..0x119 */
        uint8_t  spur_param_11a;        /* 0x11a */
        uint8_t  rsvd_11b;              /* 0x11b */
        uint16_t spur_param_11c;        /* 0x11c..0x11d */
        uint8_t  rfpll_flag_11e;        /* 0x11e */
        uint8_t  rfpll_flag_11f;        /* 0x11f */
        uint32_t phy_status_bits;       /* 0x120..0x123 */
        uint16_t pbus_dco_tbl[16];      /* 0x124..0x143 */
        uint8_t  rsvd_144[8];           /* 0x144..0x14b */
        uint16_t rx_cal_iq[6];          /* 0x14c..0x157 */
        uint8_t  txcap_tbl[9];          /* 0x158..0x160 */
        uint8_t  rsvd_161;              /* 0x161 */
        uint16_t cal_val_162;           /* 0x162..0x163 */
        int16_t  noisefloor_164;        /* 0x164..0x165 */
        uint8_t  rsvd_166[9];           /* 0x166..0x16e */
        uint8_t  tx_gain_tbl_16f[15];   /* 0x16f..0x17d */
        uint16_t tx_cal_17e[9];         /* 0x17e..0x18f */
        uint32_t track_val_190;         /* 0x190..0x193 */
        uint32_t hw_freq_val_194;       /* 0x194..0x197 */
        uint8_t  rsvd_198[10];          /* 0x198..0x1a1 */
        uint8_t  tx_gain_1a2;           /* 0x1a2 */
        uint8_t  rsvd_1a3[3];           /* 0x1a3..0x1a5 */
        uint8_t  tx_gain_1a6;           /* 0x1a6 */
        uint8_t  tx_gain_1a7;           /* 0x1a7 */
        uint8_t  tx_gain_1a8;           /* 0x1a8 */
        uint8_t  rsvd_1a9;              /* 0x1a9 */
        uint8_t  bt_tx_dig_gain[16];    /* 0x1aa..0x1b9 */
        uint8_t  wifi_tx_dig_gain[14];  /* 0x1ba..0x1c7 */
        uint8_t  rsvd_1c8[2];           /* 0x1c8..0x1c9 */
        uint8_t  rsvd_1ca[0x28];        /* 0x1ca..0x1f1 */
        uint8_t  cur_chan;              /* 0x1f2: active Wi-Fi channel */
        uint8_t  rfpll_chan_1f3;        /* 0x1f3: active RFPLL channel */
        uint8_t  cur_bw;                /* 0x1f4: active Wi-Fi bandwidth / cbw40 */
        uint8_t  rx_gain_1f5;           /* 0x1f5 */
        uint8_t  rx_gain_1f6;           /* 0x1f6 */
        uint8_t  rsvd_1f7;              /* 0x1f7 */
        uint16_t rx_cal_1f8;            /* 0x1f8..0x1f9 */
        uint8_t  track_1fa;             /* 0x1fa */
        uint8_t  track_1fb;             /* 0x1fb */
        uint8_t  track_1fc;             /* 0x1fc */
        uint8_t  rsvd_1fd[3];           /* 0x1fd..0x1ff */
        uint32_t rfpll_val_200;         /* 0x200..0x203 */
        uint8_t  tsens_en_flag;         /* 0x204 */
        uint8_t  rsvd_205;              /* 0x205 */
        uint16_t tsens_val_206;         /* 0x206..0x207 */
        uint16_t rfpll_val_208;         /* 0x208..0x209 */
        uint16_t tsens_val_20a;         /* 0x20a..0x20b */
        uint8_t  txcal_pbus_idx;        /* 0x20c */
        uint8_t  chip_ver_20d;          /* 0x20d */
        uint8_t  rsvd_20e[2];           /* 0x20e..0x20f */
        uint32_t rf_gain_mem_210[32];   /* 0x210..0x28f: [0..13]=stage-2, [14..31]=stage-0 RX gain mem */
        uint32_t i2c_data_ptr_290[4];   /* 0x290..0x29f: stage-1 RX gain mem */
        uint8_t  track_val_2a0;         /* 0x2a0 */
        uint8_t  bbpll_reg5_val;        /* 0x2a1 */
        uint8_t  tsens_xpd_flag;        /* 0x2a2 */
        uint8_t  phy_wakeup_flag;       /* 0x2a3 */
        uint8_t  track_2a4;             /* 0x2a4 */
        uint8_t  analog_cal_2a5;        /* 0x2a5 */
        uint8_t  enable_usb;            /* 0x2a6 */
        uint8_t  combo_module;          /* 0x2a7 */
        uint8_t  rfpll_cap_track_flag;  /* 0x2a8 */
        uint8_t  rsvd_2a9;              /* 0x2a9 */
        uint16_t hw_freq_val_2aa;       /* 0x2aa..0x2ab */
        uint32_t pbus_reg[6];           /* 0x2ac..0x2c3 */
        uint16_t tsens_val_2c4;         /* 0x2c4..0x2c5 */
        uint16_t tsens_val_2c6;         /* 0x2c6..0x2c7 */
        uint8_t  tx_gain_2c8[5];        /* 0x2c8..0x2cc */
        uint8_t  txcap_override_en;     /* 0x2cd */
        uint8_t  txcap_override[9];     /* 0x2ce..0x2d6 */
        uint8_t  rx_cal_2d7;            /* 0x2d7 */
        uint8_t  rx_cal_2d8;            /* 0x2d8 */
        uint8_t  signal_test_en;        /* 0x2d9 */
        uint8_t  rx_cal_2da;            /* 0x2da */
        uint8_t  rsvd_2db;              /* 0x2db */
        uint32_t rx_gain_2dc;           /* 0x2dc..0x2df */
        uint16_t rx_cal_2e0;            /* 0x2e0..0x2e1 */
        uint8_t  rsvd_2e2[2];           /* 0x2e2..0x2e3 */
    };
} phy_param_t;

_Static_assert(sizeof(phy_param_t) == 0x2e4, "phy_param_t must be 0x2e4 bytes");
_Static_assert(offsetof(phy_param_t, track_flag_9b) == 0x09b, "0x09b mismatch");
_Static_assert(offsetof(phy_param_t, track_flag_9c) == 0x09c, "0x09c mismatch");
_Static_assert(offsetof(phy_param_t, bt_power_track_en) == 0x09d, "0x09d mismatch");
_Static_assert(offsetof(phy_param_t, i2c_data) == 0x0bd, "0x0bd mismatch");
_Static_assert(offsetof(phy_param_t, agc_sat_gain) == 0x0d4, "0x0d4 mismatch");
_Static_assert(offsetof(phy_param_t, rfpll_param_e0) == 0x0e0, "0x0e0 mismatch");
_Static_assert(offsetof(phy_param_t, cal_flag_e5) == 0x0e5, "0x0e5 mismatch");
_Static_assert(offsetof(phy_param_t, init_param_f2) == 0x0f2, "0x0f2 mismatch");
_Static_assert(offsetof(phy_param_t, xtal_freq) == 0x0f3, "0x0f3 mismatch");
_Static_assert(offsetof(phy_param_t, tx_pwr_limit) == 0x0f4, "0x0f4 mismatch");
_Static_assert(offsetof(phy_param_t, phy_status_bits) == 0x120, "0x120 mismatch");
_Static_assert(offsetof(phy_param_t, txcap_tbl) == 0x158, "0x158 mismatch");
_Static_assert(offsetof(phy_param_t, noisefloor_164) == 0x164, "0x164 mismatch");
_Static_assert(offsetof(phy_param_t, tx_gain_1a2) == 0x1a2, "0x1a2 mismatch");
_Static_assert(offsetof(phy_param_t, tx_gain_1a6) == 0x1a6, "0x1a6 mismatch");
_Static_assert(offsetof(phy_param_t, tx_gain_1a7) == 0x1a7, "0x1a7 mismatch");
_Static_assert(offsetof(phy_param_t, tx_gain_1a8) == 0x1a8, "0x1a8 mismatch");
_Static_assert(offsetof(phy_param_t, bt_tx_dig_gain) == 0x1aa, "0x1aa mismatch");
_Static_assert(offsetof(phy_param_t, wifi_tx_dig_gain) == 0x1ba, "0x1ba mismatch");
_Static_assert(offsetof(phy_param_t, cur_chan) == 0x1f2, "0x1f2 mismatch");
_Static_assert(offsetof(phy_param_t, cur_bw) == 0x1f4, "0x1f4 mismatch");
_Static_assert(offsetof(phy_param_t, chip_ver_20d) == 0x20d, "0x20d mismatch");
_Static_assert(offsetof(phy_param_t, track_val_2a0) == 0x2a0, "0x2a0 mismatch");
_Static_assert(offsetof(phy_param_t, bbpll_reg5_val) == 0x2a1, "0x2a1 mismatch");
_Static_assert(offsetof(phy_param_t, tsens_xpd_flag) == 0x2a2, "0x2a2 mismatch");
_Static_assert(offsetof(phy_param_t, enable_usb) == 0x2a6, "0x2a6 mismatch");
_Static_assert(offsetof(phy_param_t, combo_module) == 0x2a7, "0x2a7 mismatch");
_Static_assert(offsetof(phy_param_t, pbus_reg) == 0x2ac, "0x2ac mismatch");
_Static_assert(offsetof(phy_param_t, txcap_override_en) == 0x2cd, "0x2cd mismatch");
_Static_assert(offsetof(phy_param_t, txcap_override) == 0x2ce, "0x2ce mismatch");
_Static_assert(offsetof(phy_param_t, rx_gain_2dc) == 0x2dc, "0x2dc mismatch");

/* --------------------------------------------------------------------------
 * Global PHY state & ROM entrypoints
 * -------------------------------------------------------------------------- */
extern phy_rom_funcs_t *g_phyFuns;
extern phy_param_t phy_param;

phy_rom_funcs_t *phy_get_romfuncs(void);
void rom_phy_param_addr(void *param);
void rom_rx_gain_force(uint8_t en, uint8_t gain);
void ets_delay_us(uint32_t us);

/* Open-source esp_phy hooks (phy_override.c / lib_printf.c) */
void phy_i2c_enter_critical(void);
void phy_i2c_exit_critical(void);
int  phy_printf(const char *format, ...);
void phy_set_pwdet_power(bool en);
void phy_set_tsens_power(bool en);
void esp_phy_efuse_get_mac(uint8_t *mac);
uint32_t esp_phy_efuse_get_chip_ver_pkg(void);
uint32_t phy_enter_critical(void);
void     phy_exit_critical(uint32_t level);

/* --------------------------------------------------------------------------
 * M1: phy_s3_reg_i2c.c (phy_reg, phy_i2c, phy_pbus, phy_basic, phy_feature, phy_debug)
 * -------------------------------------------------------------------------- */
/* phy_debug */
char    *get_phy_version_str(void);
uint16_t get_bias_ref_code(void);
uint16_t phy_get_vdd33(void);
void     get_iq_value(int8_t *iq, uint16_t reg_val, uint8_t type);

/* phy_reg (defined with IRAM_ATTR) */
void    rx_agc_reg_opt(void);
void    rx_11b_opt(uint8_t en);
void    ram_set_pbus_reg(void);
void    rom_write_txrate_power_offset(void);
void    rom_open_i2c_xpd(void);
void    rom_set_tx_dig_gain(uint8_t force_en, uint16_t gain);
void    rom_bt_tx_dig_gain(const uint8_t *gain);
void    rom_wifi_agc_sat_gain(uint32_t val);
void    rom_bt_filter_reg(void);
void    ram_wifi_tx_dig_gain_reg(const uint8_t *gain);
void    rom_phy_xpd_tsens(void);
void    rom_phy_freq_mem_backup(uint8_t backup_en, uint32_t *mem);
void    rom_phy_ant_init(void);
uint8_t rom_phy_dig_reg_backup(uint8_t backup_en, uint32_t *mem);
void    ram_disable_wifi_agc(void);
void    ram_enable_wifi_agc(void);
void    btbb_wifi_bb_cfg2(void);
void    ram_fe_i2c_reg_renew(void);
void    phy_wifi_enable_set(uint8_t enable);

/* phy_reg (Flash .text) */
void     rom_agc_reg_init(uint8_t a, uint8_t b);
void     ram_bb_reg_init(void);
int8_t   txiq_set_reg(int8_t val, uint8_t phase_en);
int8_t   rxiq_set_reg(int8_t val, uint8_t phase_en);
void     start_tx_tone_step(uint8_t en0, int16_t freq0, uint8_t gain0,
                            uint8_t en1, int16_t freq1, uint8_t gain1);
void     start_tx_tone(uint8_t en0, int16_t freq0_khz, uint8_t gain0,
                       uint8_t en1, int16_t freq1_khz, uint8_t gain1);
void     stop_tx_tone(uint8_t mode);
int16_t  read_hw_noisefloor(void);
int16_t  ram_check_noise_floor(void);
uint8_t  ram_set_noise_floor(int16_t nf);
void     rom_phy_bbpll_cal(uint8_t en);
void     phy_rx_sense_set(uint8_t val);
void     tx_state_set(uint8_t state);
void     phy_close_pa(uint8_t close);
uint16_t phy_get_fetx_delay(void);
void     phy_fft_scale_force(uint8_t en, uint8_t scale);
void     phy_freq_correct(uint8_t en, int16_t offset);
void     wifi_rifs_mode_en(bool en);
void     force_txrx_off(uint8_t mode);

/* phy_i2c (first six defined with IRAM_ATTR) */
void              ram_set_txcap_reg(const uint8_t *txcap_tbl, uint8_t chan);
void              ram_phy_i2c_init1(void);
uint8_t           ram_get_i2c_hostid(uint8_t block);
uint8_t           ram_chip_i2c_readReg(uint8_t block, uint8_t host_id, uint8_t reg_addr);
void              ram_chip_i2c_writeReg(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t data);
void              phy_i2c_bbtop_wakeup(void);
void              rom_i2c_sar2_init_code(uint16_t code);
void              phy_i2c_init2(void);
void              phy_get_i2c_data(void);
void              i2c_bbpll_set(void);
void              bias_reg_set(uint8_t en);

/* phy_pbus */
void ram_pbus_force_mode(uint8_t en);
void rom_pbus_xpd_tx_on(uint16_t a, uint16_t b);
void txcal_debuge_mode(void);
void txcal_work_mode(void);
void save_pbus_reg(void);
void set_pbus_mem(void);

/* phy_basic (first two defined with IRAM_ATTR) */
void           ram_i2c_master_reset(void);
void           rom_set_chan_reg(uint8_t cbw40);
int8_t         ram_set_chan_cal_interp(const int8_t *tbl, uint8_t chan);
void           chan14_mic_cfg(uint8_t mode);
void           chan14_mic_enable(uint8_t disable, uint8_t val);
void           set_adc_rand(uint8_t en);

/* phy_feature (first two defined with IRAM_ATTR) */
void              phy_freq_mem_backup(bool backup_en, uint32_t *mem);
uint8_t           phy_dig_reg_backup(bool backup_en, uint32_t *mem_addr);
void              phy_set_most_tpw(int8_t max_tpw);
void              phy_11p_set(uint8_t en, uint8_t bw_5m);
void              ant_dft_cfg(bool default_ant);
void              ant_wifitx_cfg(uint8_t ant0, uint8_t ant1);
void              ant_wifirx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1);
void              ant_bttx_cfg(uint8_t ant0);
void              ant_btrx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1);
void              phy_set_wifi_mode_only(bool wifi_only);
void              phy_init_flag(void);
int16_t           phy_get_noise_floor(void);

/* --------------------------------------------------------------------------
 * M2: phy_s3_rfpll_freq.c (phy_rfpll, phy_hw_freq, phy_track)
 * -------------------------------------------------------------------------- */
/* phy_hw_freq (first three defined with IRAM_ATTR) */
void           wait_freq_set_busy(void);
void           ram_phy_en_hw_set_freq(void);
void           ram_phy_dis_hw_set_freq(void);
void           wr_rf_freq_mem(uint8_t chan, const uint32_t *data);
void           write_freq_mem_all(const uint32_t *data);
void           freq_i2c_write_set(const uint8_t *wr_en, const uint8_t *block,
                                  const uint8_t *reg_addr, const uint8_t *idx0,
                                  const uint8_t *data0, const uint8_t *idx1,
                                  const uint8_t *data1, uint8_t count, const uint8_t *flag);
void           pll_cap_mem_update(int16_t cap);
void           get_rf_freq_cap(uint16_t freq, int16_t off, int8_t *sdm, uint8_t *cap_out);
void           get_rf_freq_init(void);
void           freq_get_i2c_data(uint8_t *wr_en, uint8_t *block, uint8_t *reg_addr,
                                 uint8_t *idx0, uint8_t *data0, uint8_t *idx1,
                                 uint8_t *data1, uint8_t count, uint8_t *flag);
void           freq_i2c_data_write(void);
void           set_chan_freq_hw_init(uint8_t a, uint8_t b);
void           set_chan_freq_sw_start(uint8_t a, int16_t b, uint8_t c);

/* phy_rfpll */
void     restart_cal(void);
void     write_rfpll_sdm(const uint8_t *sdm);
void     wait_rfpll_cal_end(void);
void     rfpll_set_freq(uint16_t freq, uint8_t a, int16_t b, int8_t *out);
void     correct_rfpll_offset(int16_t freq, uint8_t a, int16_t *b);
void     ram_pll_vol_cal(void);
void     ram_write_pll_cap(uint16_t cap);
uint16_t read_pll_cap(void);
uint16_t rfpll_cap_correct(uint8_t a, uint8_t b);
uint32_t rfpll_cap_init_cal(void);
void     set_rfpll_freq(uint8_t a, uint16_t freq, int16_t off, uint8_t *sdm);
void     set_rf_freq_offset(uint8_t a, uint16_t freq, int16_t off);
void     set_channel_rfpll_freq(int8_t chan, uint8_t bw, int16_t off);
void     phy_set_freq(uint16_t freq, int16_t off);
void     chip_v7_set_chan_misc(uint8_t chan);
void     chip_v7_set_chan(uint8_t channel, uint8_t bw);
void     chip_v7_set_chan_offset(int16_t off);
void     chip_v7_set_chan_ana(uint8_t bw);
void     set_chanfreq(uint16_t freq, uint8_t bw);
void     get_pll_ref_code(void);

/* phy_track */
void    wait_hw_freq_busy(void);
void    phy_param_track(uint8_t en_wifi, uint8_t en_ble);
void    ram_txpwr_cal_track(uint8_t a, uint8_t b, uint8_t c);
void    ram_bt_track_tx_power(uint8_t a, uint8_t b);
void    ram_wifi_track_tx_power(uint8_t a, uint8_t b);
void    ulp_ext_code_set(uint8_t a, uint8_t b);
void    ulp_code_track(uint8_t a);
void    rfpll_cap_track(uint8_t a);
void    ram_bt_track_pll_cap(void);
void    bt_track_pll_cap(void);
void    ram_tx_pwctrl_background(uint8_t a, uint8_t b);
void    txpwr_offset(void);
int16_t pocket_sar_power(uint8_t a);
void    rom_wifi_track_pll_cap(void);
void    phy_param_track_tot(bool en_wifi, bool en_ble_154);

/* --------------------------------------------------------------------------
 * M2: phy_s3_cal.c (phy_analog_cal, phy_tsens, phy_pwdet, phy_rx_gain,
 *                   phy_tx_gain, phy_rx_cal, phy_tx_cal)
 * -------------------------------------------------------------------------- */
/* phy_analog_cal */
uint8_t get_rc_dout(uint8_t bw);
void    rc_cal(void);
void    phy_analog_delay_cal(void);

/* phy_tsens */
void    tsens_read_init_new(void);
int16_t ram_tsens_code_read(void);
int16_t ram_tsens_temp_read(void);
int8_t  ram_temp_to_power(int16_t temp, int16_t ref_temp);
void    get_temp_init(uint8_t a, uint8_t b);

/* phy_pwdet */
void     get_sar_sig_ref(uint16_t dout, int16_t *sig, int16_t *ref);
void     pwdet_tone_start(void);
uint16_t get_tone_sar_dout(uint8_t a);
uint16_t get_fm_sar_dout(int16_t *sig, int16_t *ref);
int32_t  txtone_linear_pwr(void);
int32_t  get_power_db(uint16_t val);
uint16_t ram_read_sar2_code(void);

/* phy_rx_gain */
uint8_t gen_rx_gain_table(uint32_t *rx_mem, uint8_t max_gain, const uint8_t *t1,
                          const uint8_t *t2, const uint8_t *t3, uint8_t len, uint8_t print_en);
void    wr_rx_gain_mem(uint8_t mode, const uint16_t *b, const uint8_t *c,
                       const uint32_t *d, const uint32_t *e, const uint32_t *f,
                       uint8_t g, const uint32_t *h);
void    set_rx_gain_param(uint8_t mode, uint32_t *status, const uint8_t *c,
                          uint8_t d_len, uint32_t *rx_mem, uint8_t f_len);
void    set_rx_gain_table(uint16_t freq, uint8_t rx_comp_en);
void    phy_rx_table_init(void);

/* phy_tx_gain (first two defined with IRAM_ATTR) */
void    ram_wifi_tx_dig_gain(const uint8_t *gain);
void    ram_bt_set_tx_gain(uint8_t a);
void    dig_gain_check(int16_t *a, int16_t *b);
int8_t  bt_chan_pwr_interp(const uint8_t *a, uint8_t b);
void    rom_set_tx_gain_mem(uint8_t mode, uint8_t count, const uint8_t *c,
                            const uint16_t *d, const uint16_t *e, const uint16_t *f);
void    target_power_backoff(int8_t a);
void    ram_get_rate_fcc_index(uint8_t chan, uint8_t *out, const uint8_t *t1, const uint8_t *t2);
void    ram_get_chan_target_power(uint8_t chan, int8_t max_pwr, int8_t *out,
                                  const uint8_t *init_pwr, uint8_t f,
                                  const uint8_t *t1, const uint8_t *t2);
uint8_t get_tx_gain_value(uint8_t idx, int16_t b, int16_t target, uint8_t *out_lvl,
                          int16_t *out_db, int16_t *out_diff, const uint8_t *tbl_lvl,
                          const int16_t *tbl_16, const int16_t *tbl_db, uint8_t len, int8_t max_dig);
void    ram_bt_get_tx_gain(const uint8_t *a, int8_t b, int8_t c, const uint8_t *d,
                           const uint16_t *e, const int16_t *f, uint8_t *g, uint8_t *h,
                           int8_t i, int8_t j, uint8_t k);
int8_t  ram_wifi_get_tx_gain(uint8_t chan, const uint8_t *b, const int8_t *target_pwr,
                             int8_t d, int8_t e, const uint8_t *f, const uint16_t *g,
                             const uint16_t *h, uint8_t *i_out, uint16_t *j_out,
                             uint8_t *k_out, const uint8_t *l, uint8_t bw);
void    ram_wifi_set_tx_gain(uint8_t chan, uint8_t bw);
void    bt_tx_gain_init(void);
void    tx_gain_set(void);

/* phy_rx_cal */
void     phy_force_rx_gain_trig(void);
void     ram_iq_est_enable(uint8_t a, uint16_t b);
void     rxiq_get_mis(uint8_t a, int8_t *out, uint8_t print_en);
void     rxiq_cover_mg_mp(uint8_t a, int8_t *out_g, int8_t *out_p, uint8_t print_en);
void     rfcal_rxiq(uint8_t a, int16_t b, uint8_t c, int8_t *d, uint8_t e);
uint16_t get_rfcal_rxiq_data(int16_t freq, uint8_t gain, uint8_t print_en);
void     pbus_rx_dco_cal(uint16_t a, void *b, uint16_t c, uint8_t d, uint8_t e);
void     rxdc_est_min(uint16_t a, uint8_t b, uint32_t *c);
void     pbus_rx_dco_cal_1step(uint8_t a, uint8_t mode, uint16_t cycles,
                               int16_t *rx_dc, int32_t *est, uint8_t *flag_out);
void     set_rx_gain_cal_iq(uint8_t a, int16_t b, uint16_t *c, uint8_t d);
void     rx_chan_dc_sort(void *a, void *b);
void     set_rx_gain_cal_dc(uint8_t a, uint8_t b, uint8_t c, const uint8_t *c_tbl,
                            uint32_t *p_290, uint32_t *p_248, uint32_t *p_210,
                            uint8_t f_len, uint8_t i_val);
int32_t  spur_coef_cfg_new(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                           uint16_t c, uint16_t d, uint8_t e);
void     rfrx_sat_rst(uint8_t a);
void     phy_2448m_spur_pwr(uint8_t a);
void     phy_check_rx_sat(void);

/* phy_tx_cal */
void    txdc_cal_v70(int16_t *out);
void    bt_txdc_cal(void);
void    txdc_cal_init(uint16_t *a, uint16_t b, uint16_t c, uint8_t d);
void    txiq_get_mis_pwr(uint8_t a, uint8_t b, int16_t freq, int16_t *p0, int16_t *p1);
void    txiq_cover(uint8_t gain, int16_t freq, int8_t *iq_out);
int16_t get_power_atten(int16_t freq, int8_t gain, uint8_t target_pwr,
                        uint16_t ref, uint8_t print_en);
void    rfcal_txiq(uint16_t a, const uint16_t *b, uint16_t *c,
                   uint8_t d, int8_t e, uint8_t f);
void    bt_txiq_cal(void);
void    txiq_cal_init(void);
void    pwdet_ref_code(uint8_t a);
void    pwdet_code_cal(void);
void    rfcal_txcap(uint8_t a, uint8_t b, uint8_t c, uint8_t *d);
void    tx_cap_init(void);
void    rfcal_pwrctrl(uint8_t freq, uint8_t *target_tbl, uint8_t count, uint8_t d,
                      uint8_t *out, uint16_t ref, int8_t g, uint8_t print_en);
void    tx_pwctrl_init_cal(uint8_t mode, uint8_t *a, uint8_t *b, uint8_t *c);
void tx_pwctrl_init(void);
void bt_tx_pwctrl_init(void);
void bt_txpwr_freq(const uint8_t *a);

/* --------------------------------------------------------------------------
 * M3: phy_s3_init.c (phy_init, phy_api) — first seven defined with IRAM_ATTR
 * -------------------------------------------------------------------------- */
void rom_phy_xpd_rf(void);
void rom_phy_reg_init(void);
void ram_phy_wakeup_init(void);
void ram_phy_close_rf(void);
void phy_wakeup_init(void);
void phy_close_rf(void);
void phy_xpd_tsens(void);

void     phy_get_romfunc_addr(void);
extern uint8_t chip7_phy_init_ctrl[42];
void     bb_init(void);
void     rf_init(void);
int      register_chipv7_phy(const esp_phy_init_data_t *init_data,
                             esp_phy_calibration_data_t *cal_data,
                             esp_phy_calibration_mode_t cal_mode);
int      register_chipv7_phy_init_param(const esp_phy_init_data_t *init_data);
uint32_t phy_get_rf_cal_version(void);
void     phy_bbpll_en_usb(bool en);
void     phy_init_param_set(uint8_t param);
void     phy_set_tx_seed(uint8_t seed);
void     tx_pwctrl_background(int a, int b);
void     ant_tx_cfg(uint8_t ant0);
void     ant_rx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1);

#ifdef __cplusplus
}
#endif
