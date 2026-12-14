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

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_private/phy_s3_rom.h"

/* ==========================================================================
 * 1. Hardware Frequency Memory & Sequencer Control (from phy_hw_freq.o)
 * ========================================================================== */

IRAM_ATTR void wait_freq_set_busy(void)
{
    while ((int32_t)PHY_REG_READ(0x6000e168u) < 0) {
    }
}

IRAM_ATTR void ram_phy_en_hw_set_freq(void)
{
    PHY_REG_CLR_BITS(0x6000e0c4u, 0x02000000u);
}

IRAM_ATTR void ram_phy_dis_hw_set_freq(void)
{
    PHY_REG_SET_BITS(0x6000e0c4u, 0x02000000u);
    ets_delay_us(2);
}

IRAM_ATTR void wr_rf_freq_mem(uint8_t chan, const uint32_t *data)
{
    uint8_t base = (uint8_t)(chan * 3u);
    for (uint8_t i = 0; i < 3u; i++) {
        uint8_t addr = (uint8_t)(base + i);
        PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000000ffu, addr);
        PHY_REG_WRITE(0x6000e148u, data[i]);
        PHY_REG_SET_BITS(0x6000e0c4u, 0x00000200u);
        PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000200u);
    }
}

IRAM_ATTR void write_freq_mem_all(const uint32_t *data)
{
    if ((phy_param.phy_status_bits & 0x30u) != 0x20u) {
        return;
    }

    const uint8_t *p = (const uint8_t *)data;
    for (uint8_t chan = 0; chan < 85u; chan++) {
        uint32_t mem[3];
        mem[0] = g_phyFuns->phy_byte_to_word(p);
        mem[1] = g_phyFuns->phy_byte_to_word(p + 4);
        mem[2] = 0u;
        wr_rf_freq_mem(chan, mem);
        p += 8;
    }

    phy_param.phy_status_bits |= 0x10u;
}

IRAM_ATTR void freq_i2c_write_set(const uint8_t *wr_en, const uint8_t *block,
                                  const uint8_t *reg_addr, const uint8_t *idx0,
                                  const uint8_t *data0, const uint8_t *idx1,
                                  const uint8_t *data1, uint8_t count,
                                  const uint8_t *flag)
{
    if (count > 20u) {
        count = 20u;
    }

    PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x00007c00u,
                         ((uint32_t)(count & 0x1fu)) << 10);

    uint32_t flag_mask = 0u;
    for (uint8_t k = 0; k < count; k++) {
        if (flag[k] == 1u) {
            flag_mask += (1u << k);
        }
    }
    PHY_REG_WRITE(0x6000e164u, flag_mask);

    for (uint8_t k = 0; k < count; k++) {
        uint8_t reg_idx = k >> 3;
        uint32_t shift = (uint32_t)(k & 7u) << 2;
        uint32_t val4 = (uint32_t)(wr_en[k] & 0x0fu);
        uint32_t addr;
        if (reg_idx == 0u) {
            shift = (uint32_t)k << 2;
            addr = 0x6000e100u;
        } else if (reg_idx == 1u) {
            addr = 0x6000e104u;
        } else {
            addr = 0x6000e108u;
        }
        PHY_REG_CLR_SET_BITS(addr, 0x0fu << shift, val4 << shift);
    }

    for (uint8_t k = 0; k < count; k++) {
        uint32_t pair = ((uint32_t)reg_addr[k] << 8) | (uint32_t)block[k];
        uint32_t word_idx = (uint32_t)k >> 1;
        uint32_t shift = (uint32_t)(k & 1u) << 4;
        uint32_t addr;
        if (word_idx == 0u) {
            shift = (uint32_t)k << 4;
            addr = 0x6000e0d8u;
        } else if (word_idx <= 7u) {
            addr = 0x6000e0d8u + (word_idx << 2);
        } else if (word_idx == 8u) {
            addr = 0x6000e10cu;
        } else {
            addr = 0x6000e110u;
        }
        PHY_REG_CLR_SET_BITS(addr, 0xffffu << shift, pair << shift);
    }

    for (uint8_t k = 0; k < count; k++) {
        uint32_t bit1 = ((uint32_t)idx1[k] >> 4) & 1u;
        uint32_t bit0 = ((uint32_t)idx0[k] >> 4) & 1u;
        PHY_REG_CLR_SET_BITS(0x6000e128u, 1u << k, bit1 << k);
        PHY_REG_CLR_SET_BITS(0x6000e12cu, 1u << k, bit0 << k);

        uint8_t reg_idx = k >> 3;
        uint32_t v1 = (uint32_t)(idx1[k] & 0x0fu);
        uint32_t v0 = (uint32_t)(idx0[k] & 0x0fu);
        if (reg_idx == 0u) {
            uint32_t shift = (uint32_t)k << 2;
            PHY_REG_CLR_SET_BITS(0x6000e0d0u, 0x0fu << shift, v1 << shift);
            PHY_REG_CLR_SET_BITS(0x6000e11cu, 0x0fu << shift, v0 << shift);
        } else if (reg_idx == 1u) {
            uint32_t shift = (uint32_t)(k & 7u) << 2;
            PHY_REG_CLR_SET_BITS(0x6000e0d4u, 0x0fu << shift, v1 << shift);
            PHY_REG_CLR_SET_BITS(0x6000e120u, 0x0fu << shift, v0 << shift);
        } else {
            uint32_t shift = (uint32_t)(k & 7u) << 2;
            PHY_REG_CLR_SET_BITS(0x6000e124u, 0x0fu << shift, v1 << shift);
            PHY_REG_CLR_SET_BITS(0x6000e124u, 0x0fu << (shift + 16u),
                                 v0 << (shift + 16u));
        }
    }

    for (uint8_t k = 0; k < count; k++) {
        uint8_t v1 = idx1[k];
        uint8_t sel1 = v1 >> 2;
        uint32_t shift1 = (uint32_t)(v1 & 3u) << 3;
        if (sel1 == 0u) {
            shift1 = (uint32_t)v1 << 3;
            PHY_REG_CLR_SET_BITS(0x6000e0c8u, 0xffu << shift1,
                                 (uint32_t)data1[k] << shift1);
        } else if (sel1 == 1u) {
            PHY_REG_CLR_SET_BITS(0x6000e0ccu, 0xffu << shift1,
                                 (uint32_t)data1[k] << shift1);
        } else if (sel1 == 2u) {
            PHY_REG_CLR_SET_BITS(0x6000e114u, 0xffu << shift1,
                                 (uint32_t)data1[k] << shift1);
        } else if (sel1 == 3u) {
            PHY_REG_CLR_SET_BITS(0x6000e118u, 0xffu << shift1,
                                 (uint32_t)data1[k] << shift1);
        }

        uint8_t v0 = idx0[k];
        uint8_t sel0 = v0 >> 2;
        uint32_t shift0 = (uint32_t)(v0 & 3u) << 3;
        if (sel0 == 0u) {
            shift0 = (uint32_t)v0 << 3;
            PHY_REG_CLR_SET_BITS(0x6000e0c8u, 0xffu << shift0,
                                 (uint32_t)data0[k] << shift0);
        } else if (sel0 == 1u) {
            PHY_REG_CLR_SET_BITS(0x6000e0ccu, 0xffu << shift0,
                                 (uint32_t)data0[k] << shift0);
        } else if (sel0 == 2u) {
            PHY_REG_CLR_SET_BITS(0x6000e114u, 0xffu << shift0,
                                 (uint32_t)data0[k] << shift0);
        } else if (sel0 == 3u) {
            PHY_REG_CLR_SET_BITS(0x6000e118u, 0xffu << shift0,
                                 (uint32_t)data0[k] << shift0);
        }
    }
}

IRAM_ATTR void pll_cap_mem_update(int16_t cap)
{
    uint8_t addr = 0u;
    for (uint32_t i = 0; i < 85u; i++) {
        PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000000ffu, addr);
        uint32_t word = PHY_REG_READ(0x6000e0c0u);
        addr = (uint8_t)(addr + 3u);

        int16_t cur = (int16_t)((((word >> 12) & 1u) << 8) | (word & 0xffu));
        int16_t next = (int16_t)(cur + cap);
        int32_t hi = (next >= 0) ? ((int32_t)next >> 8) : -((-(int32_t)next + 255) >> 8);
        uint32_t updated = (word & 0x0000ef00u)
                         | ((uint32_t)next & 0x000000ffu)
                         | ((uint32_t)hi << 12);

        PHY_REG_WRITE(0x6000e148u, updated);
        PHY_REG_SET_BITS(0x6000e0c4u, 0x00000200u);
        PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000200u);
    }
}

IRAM_ATTR void get_rf_freq_cap(uint16_t freq, int16_t off, int8_t *sdm, uint8_t *cap_out)
{
    set_rfpll_freq(phy_param.xtal_freq, freq, off, (uint8_t *)sdm);
    cap_out[0] = g_phyFuns->i2c_readReg_Mask(98, 1, 5, 7, 0);
    uint8_t bit = g_phyFuns->i2c_readReg_Mask(98, 1, 7, 2, 2);
    uint8_t lo = g_phyFuns->i2c_readReg_Mask(98, 1, 6, 3, 0);
    cap_out[1] = (uint8_t)((bit << 4) | lo | 0x80u);
}

IRAM_ATTR void get_rf_freq_init(void)
{
    if ((phy_param.phy_status_bits & 0x20u) != 0u) {
        return;
    }

    uint8_t sdm[4] = {0, 0, 0, 0};

    g_phyFuns->wrtie_pll_cap(200);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 2, 7, 7, 0);
    set_rfpll_freq(phy_param.xtal_freq, 2437u, 0, sdm);
    uint8_t cap_lo = g_phyFuns->i2c_readReg_Mask(98, 1, 6, 3, 0);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 2, 3, 0, cap_lo);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 2, 7, 7, 1);

    set_rfpll_freq(phy_param.xtal_freq, 2400u, 0, sdm);
    int16_t cap_2400 = (int16_t)read_pll_cap();

    set_rfpll_freq(phy_param.xtal_freq, 2464u, 0, sdm);
    int16_t cap_2464 = (int16_t)read_pll_cap();

    int32_t cap_diff = (int32_t)cap_2464 - (int32_t)cap_2400;
    uint8_t cap_hi_nibble = (uint8_t)(cap_lo | 0x80u);
    int32_t acc = 0;

    for (uint8_t i = 0; i < 85u; i++) {
        rfpll_set_freq((uint16_t)(2400u + i), phy_param.xtal_freq, 0, (int8_t *)sdm);

        int32_t interp = acc / 64;
        int16_t cap_raw = (int16_t)(cap_2400 + interp);
        int16_t cap = (int16_t)g_phyFuns->get_data_sat((uint32_t)(int32_t)cap_raw, 0x1ffu, 0u);

        uint32_t byte1 = ((((uint32_t)(cap >> 8)) << 4) | cap_hi_nibble) & 0xffu;
        uint32_t mem[3];
        mem[0] = (byte1 << 8) | ((uint32_t)cap & 0xffu);
        mem[1] = ((uint32_t)sdm[0] << 16) | ((uint32_t)sdm[1] << 8) | (uint32_t)sdm[2];
        mem[2] = 0u;
        wr_rf_freq_mem(i, mem);

        acc += cap_diff;
    }

    phy_param.phy_status_bits |= 0x20u;
    phy_param.hw_freq_cap = 0u;
}

IRAM_ATTR void freq_get_i2c_data(uint8_t *wr_en, uint8_t *block, uint8_t *reg_addr,
                                 uint8_t *idx0, uint8_t *data0, uint8_t *idx1,
                                 uint8_t *data1, uint8_t count, uint8_t *flag)
{
    g_phyFuns->i2c_writeReg_Mask(98, 1, 11, 6, 6, 1);
    uint8_t r98_11 = g_phyFuns->i2c_readReg(98, 1, 11);
    uint8_t r99_0 = g_phyFuns->i2c_readReg(99, 1, 0);
    uint8_t r99_0_clr = (uint8_t)(r99_0 & 0xefu);
    uint8_t r99_0_set = (uint8_t)(r99_0 | 0x10u);

    g_phyFuns->set_txcap_reg(phy_param.txcap_tbl, 6);

    for (uint8_t k = 0; k < count; k++) {
        flag[k] = 0u;
        switch (k) {
        case 0:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 0u;
            idx0[k] = 15u;
            idx1[k] = 15u;
            data0[k] = 0u;
            data1[k] = 0u;
            flag[k] = 1u;
            break;
        case 1:
            wr_en[k] = 1u;
            block[k] = 98u;
            reg_addr[k] = 1u;
            idx0[k] = 16u;
            idx1[k] = 16u;
            data0[k] = 0u;
            data1[k] = 0u;
            break;
        case 2:
            wr_en[k] = 1u;
            block[k] = 98u;
            reg_addr[k] = 2u;
            idx0[k] = 17u;
            idx1[k] = 17u;
            data0[k] = 0u;
            data1[k] = 0u;
            break;
        case 3:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 0u;
            idx0[k] = 0u;
            idx1[k] = 0u;
            data0[k] = r99_0_clr;
            data1[k] = 0u;
            break;
        case 4:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 3u;
            idx0[k] = 22u;
            idx1[k] = 22u;
            data0[k] = 0u;
            data1[k] = 0u;
            break;
        case 5:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 5u;
            idx0[k] = 20u;
            idx1[k] = 20u;
            data0[k] = 0u;
            data1[k] = 0u;
            break;
        case 6:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 4u;
            idx0[k] = 21u;
            idx1[k] = 21u;
            data0[k] = 0u;
            data1[k] = 0u;
            break;
        case 7:
            wr_en[k] = 1u;
            block[k] = 99u;
            reg_addr[k] = 0u;
            idx0[k] = 1u;
            idx1[k] = 1u;
            data0[k] = r99_0_set;
            data1[k] = 0u;
            break;
        case 8:
            wr_en[k] = 1u;
            block[k] = 98u;
            reg_addr[k] = 11u;
            idx0[k] = 2u;
            idx1[k] = 2u;
            data0[k] = r98_11;
            data1[k] = 0u;
            break;
        case 9:
            wr_en[k] = 0u;
            block[k] = 103u;
            reg_addr[k] = 3u;
            idx0[k] = 3u;
            idx1[k] = 4u;
            data0[k] = 0xf0u;
            data1[k] = 0xf4u;
            break;
        default:
            break;
        }
    }
}

IRAM_ATTR void freq_i2c_data_write(void)
{
    uint8_t wr_en[10];
    uint8_t block[10];
    uint8_t reg_addr[10];
    uint8_t idx0[10];
    uint8_t data0[10];
    uint8_t idx1[10];
    uint8_t data1[10];
    uint8_t flag[10];

    freq_get_i2c_data(wr_en, block, reg_addr, idx0, data0, idx1, data1, 10u, flag);
    freq_i2c_write_set(wr_en, block, reg_addr, idx0, data0, idx1, data1, 10u, flag);
}

void set_chan_freq_hw_init(uint8_t a, uint8_t b)
{
    phy_param.bias_ref_code = get_bias_ref_code();
    get_rf_freq_init();
    freq_i2c_data_write();

    PHY_REG_WRITE(0x6003509cu, (PHY_REG_READ(0x6003509cu) & 0x0000ffffu) | 0x0c800000u);
    PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000f0000u, ((uint32_t)(a & 0x0fu)) << 16);
    PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x00f00000u, ((uint32_t)(b & 0x0fu)) << 20);
    PHY_REG_SET_BITS(0x6000e0c4u, 0x01000000u);
    PHY_REG_SET_BITS(0x6000e0c4u, 0x40000000u);
    PHY_REG_CLR_BITS(0x6000e0c4u, 0x20000000u);
}

IRAM_ATTR void set_chan_freq_sw_start(uint8_t a, int16_t b, uint8_t c)
{
    PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000100u);
    correct_rfpll_offset(b, c, (int16_t *)&phy_param.hw_freq_cap);

    PHY_REG_CLR_SET_BITS(0x6000e150u, 0x0ff00000u, ((uint32_t)a) << 20);
    PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000000ffu, (uint8_t)(a << 1));

    for (uint8_t retry = 3u; retry != 0u; retry--) {
        while ((int32_t)PHY_REG_READ(0x6000e168u) < 0) {
        }
        PHY_REG_SET_BITS(0x6000e0c4u, 0x00000100u);
        PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000100u);
        ets_delay_us(1);
        while ((int32_t)PHY_REG_READ(0x6000e168u) < 0) {
        }
        uint32_t cur = (PHY_REG_READ(0x6000e170u) >> 17) & 0x7fu;
        if (cur == a) {
            break;
        }
    }

    phy_param.hw_freq_val_2aa = read_pll_cap();
}

/* ==========================================================================
 * 2. RFPLL Synthesis, SDM & Capacitor Calibration (from phy_rfpll.o)
 * ========================================================================== */

IRAM_ATTR void restart_cal(void)
{
    g_phyFuns->i2c_writeReg_Mask(98, 1, 0, 6, 6, 1);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 0, 5, 5, 0);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 0, 5, 5, 1);
    g_phyFuns->i2c_writeReg_Mask(98, 1, 0, 6, 6, 0);
}

IRAM_ATTR void write_rfpll_sdm(const uint8_t *sdm)
{
    g_phyFuns->i2c_writeReg(99, 1, 0, 7);
    g_phyFuns->i2c_writeReg(99, 1, 3, sdm[0]);
    g_phyFuns->i2c_writeReg(99, 1, 4, sdm[1]);
    g_phyFuns->i2c_writeReg(99, 1, 5, sdm[2]);
    g_phyFuns->i2c_writeReg(99, 1, 0, 23);
}

IRAM_ATTR void wait_rfpll_cal_end(void)
{
    for (uint8_t i = 0; i < 100u; i++) {
        ets_delay_us(20);
        if (g_phyFuns->i2c_readReg_Mask(98, 1, 7, 1, 1) != 0u) {
            break;
        }
    }
}

IRAM_ATTR void rfpll_set_freq(uint16_t freq, uint8_t a, int16_t b, int8_t *out)
{
    int32_t xtal = (a == 1u) ? 26 : ((a == 2u) ? 32 : 40);
    int32_t denom = xtal * 3000;
    int32_t num = (((int32_t)freq * 1000) + (int32_t)b) * 4 - (denom << 5);

    uint8_t n = (uint8_t)(num / denom);
    out[0] = (int8_t)n;

    int32_t rem = (num - (int32_t)n * denom) << 8;
    uint8_t f1 = (uint8_t)(rem / denom);
    out[1] = (int8_t)f1;

    rem = (rem - (int32_t)f1 * denom) << 8;
    out[2] = (int8_t)(rem / denom);
}

IRAM_ATTR void correct_rfpll_offset(int16_t freq, uint8_t a, int16_t *b)
{
    int32_t new_off_32;
    if (a == 0u) {
        int32_t v = (int32_t)freq * 9;
        new_off_32 = (v >= 0) ? (v >> 2) : -((-v + 3) >> 2);
    } else {
        int32_t v = (int32_t)freq * 27;
        new_off_32 = (v >= 0) ? (v >> 3) : -((-v + 7) >> 3);
    }
    int16_t new_off = (int16_t)new_off_32;
    int16_t old_off = *b;
    if (new_off == old_off) {
        return;
    }

    int32_t delta = (int32_t)new_off - (int32_t)old_off;
    uint8_t addr = 1u;
    for (uint32_t i = 0; i < 85u; i++) {
        PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000000ffu, addr);
        uint32_t word = PHY_REG_READ(0x6000e0c0u);
        addr = (uint8_t)(addr + 3u);

        uint32_t sdm = (uint32_t)(delta + (int32_t)(word & 0x00ffffffu));
        PHY_REG_WRITE(0x6000e148u, (word & 0xff000000u) | sdm);

        PHY_REG_SET_BITS(0x6000e0c4u, 0x00000200u);
        PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000200u);
    }

    *b = new_off;
}

IRAM_ATTR void ram_pll_vol_cal(void)
{
}

IRAM_ATTR void ram_write_pll_cap(uint16_t cap)
{
    /* Reg 1 holds OR_PLL_CAP[7:0] (reg 5 is read-only cap readback). */
    g_phyFuns->i2c_writeReg(98, 1, 1, (uint8_t)(cap & 0xffu));
    g_phyFuns->i2c_writeReg_Mask(98, 1, 2, 4, 4, (uint8_t)(cap >> 8));
}

IRAM_ATTR uint16_t read_pll_cap(void)
{
    uint8_t lo = g_phyFuns->i2c_readReg(98, 1, 5);
    uint16_t hi = g_phyFuns->i2c_readReg_Mask(98, 1, 7, 2, 2);
    return (uint16_t)((hi << 8) + lo);
}

uint16_t rfpll_cap_correct(uint8_t a, uint8_t b)
{
    uint16_t init_cap = read_pll_cap();
    uint32_t st = (g_phyFuns->i2c_readReg(98, 1, 12) >> 2) & 3u;
    uint8_t flag_b = (b != 0u) ? 1u : 0u;
    int8_t step = (st == 2u) ? (int8_t)(-2) : (int8_t)2;

    uint8_t iter_cnt = 10u;
    uint8_t step_idx = 0u;
    uint8_t found = 0u;
    uint8_t fast_exit = 0u;
    uint32_t st_cur = 0u;
    int16_t cur_cap = (int16_t)init_cap;

    for (;;) {
        int32_t target = (int16_t)init_cap + ((int32_t)step * (int32_t)step_idx);
        cur_cap = (int16_t)g_phyFuns->get_data_sat((uint32_t)target, 0x1ffu, 0u);

        if ((phy_param.rfpll_cap_track_flag != 0u) && (flag_b != 0u)) {
            fast_exit = 1u;
            cur_cap = (int16_t)init_cap;
            found = 0u;
            break;
        }

        g_phyFuns->wrtie_pll_cap((uint16_t)cur_cap);
        ets_delay_us(20);

        st_cur = (g_phyFuns->i2c_readReg(98, 1, 12) >> 2) & 3u;
        if ((st == 1u) && (st_cur == 0u)) {
            found = 1u;
            step = 2;
            st_cur = 0u;
            break;
        }
        if ((st == 0u) && (st_cur == 2u)) {
            found = 1u;
            step = -6;
            st_cur = 2u;
            break;
        }
        if ((st == 2u) && (st_cur == 0u)) {
            found = 1u;
            step = -4;
            st_cur = 0u;
            break;
        }

        iter_cnt--;
        if (iter_cnt == 0u) {
            g_phyFuns->wrtie_pll_cap(init_cap);
            step_idx = 10u;
            found = 0u;
            cur_cap = (int16_t)init_cap;
            break;
        }
        step_idx++;
    }

    int16_t delta_cap = 0;
    if ((phy_param.rfpll_cap_track_flag != 0u) && ((fast_exit != 0u) || (flag_b != 0u))) {
        g_phyFuns->wrtie_pll_cap(phy_param.hw_freq_val_2aa);
    } else if (found != 0u) {
        int16_t new_cap = (int16_t)g_phyFuns->get_data_sat(
            (uint32_t)((int32_t)cur_cap + (int32_t)step), 0x1ffu, 0u);
        cur_cap = new_cap;
        g_phyFuns->wrtie_pll_cap((uint16_t)new_cap);
        ets_delay_us(20);
        if (((g_phyFuns->i2c_readReg(98, 1, 12) >> 2) & 3u) == 0u) {
            delta_cap = (int16_t)(new_cap - (int16_t)init_cap);
            if (delta_cap != 0) {
                pll_cap_mem_update(delta_cap);
            }
        }
    }

    if (a != 0u) {
        phy_printf("%d,%d,%d,%d,%d,%d\n", delta_cap, (int16_t)init_cap, cur_cap,
                   step_idx, st, st_cur);
    }

    return (uint16_t)delta_cap;
}

IRAM_ATTR uint32_t rfpll_cap_init_cal(void)
{
    uint16_t init_cap = read_pll_cap();
    g_phyFuns->i2c_writeReg_Mask(98, 1, 11, 6, 6, 1);

    uint16_t start_2 = (uint16_t)((init_cap << 1) + 1u);
    uint16_t cap_min = (uint16_t)(init_cap + 1u);
    uint16_t cap_max = (uint16_t)(init_cap + 11u);
    uint8_t cnt = 0u;
    uint16_t sum = 0u;

    for (uint8_t pass = 0u; pass < 2u; pass++) {
        for (uint16_t k = cap_min; k != cap_max; k++) {
            uint16_t c = (pass == 0u) ? (uint16_t)(start_2 - k) : k;
            g_phyFuns->wrtie_pll_cap(c);
            ets_delay_us(20);

            if (((g_phyFuns->i2c_readReg(98, 1, 12) >> 2) & 3u) == 0u) {
                sum = (uint16_t)(sum + c);
                cnt++;
            } else if (cnt != 0u) {
                break;
            }
        }
    }

    uint16_t final_cap = (cnt != 0u) ? (uint16_t)(sum / cnt) : init_cap;
    g_phyFuns->wrtie_pll_cap(final_cap);
    ets_delay_us(5);

    return ((uint32_t)init_cap << 16) | (uint32_t)final_cap;
}

IRAM_ATTR void set_rfpll_freq(uint8_t a, uint16_t freq, int16_t off, uint8_t *sdm)
{
    g_phyFuns->i2c_writeReg_Mask(98, 1, 11, 6, 6, 0);
    rfpll_set_freq(freq, a, off, (int8_t *)sdm);
    write_rfpll_sdm(sdm);
    restart_cal();
    wait_rfpll_cal_end();
    ets_delay_us(5);
    (void)rfpll_cap_init_cal();
}

IRAM_ATTR void set_rf_freq_offset(uint8_t a, uint16_t freq, int16_t off)
{
    uint8_t sdm[4] = {0, 0, 0, 0};
    set_rfpll_freq(a, freq, off, sdm);
}

void set_channel_rfpll_freq(int8_t chan, uint8_t bw, int16_t off)
{
    uint16_t freq = g_phyFuns->chan_to_freq(chan);
    if (freq == 0u) {
        return;
    }

    if (((phy_param.phy_status_bits & 0x20u) != 0u) &&
        (freq >= 2400u) && ((freq - 2400u) < 85u)) {
        set_chan_freq_sw_start((uint8_t)(freq - 2400u), off, bw);
    } else {
        set_rf_freq_offset(bw, freq, off);
    }
}

void phy_set_freq(uint16_t freq, int16_t off)
{
    uint8_t sdm[4] = {0, 0, 0, 0};
    set_rfpll_freq(phy_param.xtal_freq, freq, off, sdm);
}

void chip_v7_set_chan_misc(uint8_t chan)
{
    if ((chan < 1u) || (chan > 14u)) {
        return;
    }

    uint8_t rx_gain = phy_param.rx_gain_f1;
    wr_rx_gain_mem(0u, (const uint16_t *)(uintptr_t)1u, &rx_gain,
                   &phy_param.rf_gain_mem_210[23],
                   phy_param.i2c_data_ptr_290,
                   phy_param.rf_gain_mem_210,
                   (uint8_t)(phy_param.rx_gain_1f6 + 1u),
                   NULL);

    g_phyFuns->set_chan_reg(1);
    g_phyFuns->wifi_set_tx_gain(chan, 0);
}

void chip_v7_set_chan(uint8_t channel, uint8_t bw)
{
    if ((channel < 1u) || (channel > 14u)) {
        return;
    }

    uint32_t crit = g_phyFuns->enter_critical_phy();
    int8_t ch = (int8_t)channel;
    int16_t off = (int16_t)phy_param.rfpll_param_e0;

    if ((int8_t)phy_param.cur_chan != ch) {
        PHY_REG_SET_BITS(0x6001c130u, 0x00001000u);
    }

    int8_t bw_s = (int8_t)bw;
    phy_param.cur_bw = bw;
    phy_param.cur_chan = channel;
    phy_param.rfpll_chan_1f3 = (bw_s != 0) ? 1u : 0u;
    phy_param.rfpll_cap_track_flag = 1u;

    g_phyFuns->disable_wifi_agc();
    force_txrx_off(1);
    set_channel_rfpll_freq(ch, phy_param.xtal_freq, off);
    g_phyFuns->bb_bss_cbw40(bw_s);
    chip_v7_set_chan_misc(channel);

    if (phy_param.chan14_mic_dis != 0u) {
        chan14_mic_cfg((ch == 14) ? 1u : 0u);
    }
    if (phy_param.phy_11p_en != 0u) {
        phy_11p_set(phy_param.phy_11p_en, phy_param.phy_11p_bw5m);
    }

    force_txrx_off(0);
    g_phyFuns->enable_wifi_agc();
    g_phyFuns->exit_critical_phy(crit);
}

void chip_v7_set_chan_offset(int16_t off)
{
    uint32_t crit = g_phyFuns->enter_critical_phy();
    int16_t aligned = (int16_t)((off + 2) & ~3);

    phy_param.rfpll_param_e0 = (uint16_t)aligned;
    if (phy_param.rfpll_flag_11e != 0u) {
        aligned = (int16_t)(((int8_t)phy_param.rfpll_flag_11f * 8) + aligned);
        phy_param.rfpll_param_e0 = (uint16_t)aligned;
    }

    phy_freq_correct(1, (int16_t)phy_param.rfpll_param_e0);
    g_phyFuns->disable_wifi_agc();
    set_channel_rfpll_freq((int8_t)phy_param.cur_chan, phy_param.xtal_freq,
                           (int16_t)phy_param.rfpll_param_e0);
    g_phyFuns->enable_wifi_agc();
    g_phyFuns->exit_critical_phy(crit);
}

void chip_v7_set_chan_ana(uint8_t bw)
{
    if ((bw < 1u) || (bw > 14u)) {
        return;
    }

    set_channel_rfpll_freq((int8_t)bw, phy_param.xtal_freq, 0);
    phy_param.cur_chan = bw;
}

void set_chanfreq(uint16_t freq, uint8_t bw)
{
    uint8_t ch = g_phyFuns->mhz2ieee(freq);
    if ((ch < 1u) || (ch > 14u)) {
        return;
    }

    chip_v7_set_chan(ch, bw);
}

IRAM_ATTR void get_pll_ref_code(void)
{
}

/* ==========================================================================
 * 3. Temperature, RFPLL Capacitor & TX Power Tracking (from phy_track.o)
 * ========================================================================== */

void wait_hw_freq_busy(void)
{
    uint8_t waited = 0u;
    while ((int32_t)PHY_REG_READ(0x6000e168u) < 0) {
        waited = 1u;
    }
    if (waited != 0u) {
        ets_delay_us(50);
    }
}

void phy_param_track(uint8_t en_wifi, uint8_t en_ble)
{
    uint32_t state = phy_enter_critical();

    g_phyFuns->tsens_temp_read();
    g_phyFuns->wifi_track_tx_power(en_wifi, en_ble);
    g_phyFuns->bt_track_tx_power(en_wifi, en_ble);

    phy_exit_critical(state);
}

void ram_txpwr_cal_track(uint8_t a, uint8_t b, uint8_t c)
{
    int16_t init_temp;
    if ((a == 0u) && (phy_param.tsens_en_flag == 1u)) {
        init_temp = (int16_t)phy_param.tsens_val_206;
    } else if ((a == 1u) && (phy_param.tsens_en_flag == 16u)) {
        init_temp = (int16_t)phy_param.rfpll_val_208;
    } else {
        init_temp = (int16_t)phy_param.tsens_val_2c4;
    }

    int16_t cur_temp = (int16_t)phy_param.tsens_init_temp;
    int32_t dtemp_init = g_phyFuns->abs_temp((int32_t)cur_temp - (int32_t)init_temp);
    int32_t thresh = (dtemp_init < 8) ? 2 : 4;

    int16_t lo = (a != 0u) ? phy_param.temp_thresh[2] : phy_param.temp_thresh[0];
    int16_t hi = (a != 0u) ? phy_param.temp_thresh[3] : phy_param.temp_thresh[1];
    int16_t sat_temp = (int16_t)g_phyFuns->get_data_sat(
        (uint32_t)(int32_t)cur_temp, (uint32_t)(int32_t)hi, (uint32_t)(int32_t)lo);

    int16_t prev_temp = (int16_t)phy_param.tsens_track_val1;
    int32_t dtemp_prev = g_phyFuns->abs_temp((int32_t)sat_temp - (int32_t)prev_temp);

    int8_t pwr;
    if (dtemp_prev >= thresh) {
        pwr = ram_temp_to_power(sat_temp, init_temp);
    } else {
        pwr = (int8_t)phy_param.track_1fa;
    }

    if (b == 0u) {
        return;
    }

    int8_t old_pwr = (a != 0u) ? (int8_t)phy_param.track_1fc : (int8_t)phy_param.track_1fb;
    if (old_pwr == pwr) {
        return;
    }

    g_phyFuns->phy_bbpll_cal(1);
    phy_param.track_1fa = (uint8_t)pwr;
    phy_param.tsens_track_val1 = phy_param.tsens_init_temp;

    if (a != 0u) {
        phy_param.track_1fc = (uint8_t)pwr;
        g_phyFuns->bt_set_tx_gain(0);
    } else {
        phy_param.track_1fb = (uint8_t)pwr;
        g_phyFuns->wifi_set_tx_gain(phy_param.cur_chan, 0);
    }

    if (c != 0u) {
        phy_printf("correct_power=%d,%d,temp=%d %d\n",
                   (int8_t)phy_param.track_1fc,
                   (int8_t)phy_param.track_1fb,
                   (int16_t)phy_param.tsens_init_temp,
                   init_temp);
    }

    g_phyFuns->phy_bbpll_cal(0);
}

void ram_bt_track_tx_power(uint8_t a, uint8_t b)
{
    g_phyFuns->txpwr_cal_track(1, a, b);
}

void ram_wifi_track_tx_power(uint8_t a, uint8_t b)
{
    g_phyFuns->txpwr_cal_track(0, a, b);
}

void ulp_ext_code_set(uint8_t a, uint8_t b)
{
    if (a != 0u) {
        uint8_t code = g_phyFuns->i2c_readReg(97, 0, 4);
        phy_param.ulp_code_ref = code;
        phy_param.ulp_code_cur = code;
        g_phyFuns->i2c_writeReg(97, 0, 6, code);
        g_phyFuns->i2c_writeReg_Mask(97, 0, 5, 6, 6, 1);
    } else {
        g_phyFuns->i2c_writeReg(97, 0, 6, b);
    }
}

void ulp_code_track(uint8_t a)
{
    int16_t diff = (int16_t)((int16_t)phy_param.tsens_track_val0
                           - (int16_t)phy_param.tsens_val_2c6);
    int16_t step = (diff >= 0) ? (int16_t)(diff >> 3) : (int16_t)(diff / 6);
    int16_t clamped = (int16_t)g_phyFuns->get_data_sat(
        (uint32_t)(int32_t)step, 15u, (uint32_t)(int32_t)(-15));

    int16_t target = (int16_t)((int32_t)phy_param.ulp_code_ref + (int32_t)clamped);
    if (target != (int16_t)phy_param.ulp_code_cur) {
        phy_param.ulp_code_cur = (uint8_t)target;
        ulp_ext_code_set(0u, (uint8_t)target);
    }

    if (a != 0u) {
        phy_printf("ulp:set=%d,init=%d\n", phy_param.ulp_code_cur,
                   phy_param.ulp_code_ref);
    }
}

void rfpll_cap_track(uint8_t a)
{
    int16_t cur_temp = (int16_t)phy_param.tsens_init_temp;
    int16_t prev_temp = (int16_t)phy_param.tsens_track_val0;
    int32_t dtemp = g_phyFuns->abs_temp((int32_t)cur_temp - (int32_t)prev_temp);

    if ((dtemp <= 9) || (phy_param.track_2a4 != 0u)) {
        return;
    }

    phy_param.track_2a4 = 1u;
    phy_param.rfpll_cap_track_flag = 0u;
    g_phyFuns->phy_dis_hw_set_freq();
    wait_hw_freq_busy();

    int16_t delta_cap = (int16_t)rfpll_cap_correct(phy_param.track_flag_9b, 1u);
    if (a != 0u) {
        uint8_t stg1 = g_phyFuns->i2c_readReg_Mask(107, 0, 4, 7, 4);
        phy_printf("temp=%d,%d,delta=%d,stg1=%d\n",
                   (int16_t)phy_param.tsens_init_temp,
                   (int16_t)phy_param.tsens_track_val0,
                   delta_cap, stg1);
    }

    phy_param.tsens_track_val0 = phy_param.tsens_init_temp;
    if (phy_param.ulp_code_ref != 0u) {
        ulp_code_track(a);
    }

    g_phyFuns->phy_en_hw_set_freq();
    phy_param.track_2a4 = 0u;
}

void ram_bt_track_pll_cap(void)
{
    uint32_t crit = g_phyFuns->enter_critical_phy();

    if ((phy_param.tsens_xpd_flag == 0u) && (phy_param.phy_wakeup_flag == 0u)) {
        g_phyFuns->tsens_temp_read();
        if (phy_param.track_flag_9c != 0u) {
            rfpll_cap_track(phy_param.track_flag_9b);
        }
        if (phy_param.bt_power_track_en != 0u) {
            g_phyFuns->bt_track_tx_power(1, phy_param.track_flag_9b);
        }
    }

    g_phyFuns->exit_critical_phy(crit);
}

void bt_track_pll_cap(void)
{
    ram_bt_track_pll_cap();
}

void ram_tx_pwctrl_background(uint8_t a, uint8_t b)
{
    uint32_t crit = g_phyFuns->enter_critical_phy();

    if ((phy_param.tsens_xpd_flag == 0u) && (phy_param.phy_wakeup_flag == 0u)) {
        g_phyFuns->tsens_temp_read();
        g_phyFuns->wifi_track_tx_power(a, b);
        if (phy_param.track_flag_9c != 0u) {
            rfpll_cap_track(phy_param.track_flag_9b);
        }
    }

    g_phyFuns->exit_critical_phy(crit);
}

void txpwr_offset(void)
{
    if ((phy_param.phy_status_bits & 0x00400000u) != 0u) {
        return;
    }

    uint16_t vdd = phy_get_vdd33();
    uint8_t offset = 0u;

    if (vdd <= 3299u) {
        int32_t db_vdd = g_phyFuns->linear_to_db((int32_t)vdd, 3u);
        int32_t db_ref = g_phyFuns->linear_to_db(3300, 3u);
        int8_t diff = (int8_t)((db_vdd - db_ref) * 2);
        offset = (uint8_t)(((uint32_t)((int32_t)diff + 2) >> 2) & 0xffu);
    }

    phy_param.rfpll_val_200 = ((uint32_t)vdd << 16) | ((uint32_t)offset << 8);
    phy_param.phy_status_bits |= 0x00400000u;
}

int16_t pocket_sar_power(uint8_t a)
{
    uint16_t sar_buf[8] = {0};
    g_phyFuns->read_sar_dout(sar_buf);

    int16_t sig = 0;
    int16_t ref = 0;
    get_sar_sig_ref(sar_buf[1], &sig, &ref);

    sig = (int16_t)(sig - 40);
    int32_t extra = (a >= 8u) ? 8 : 0;

    int32_t db_sig = g_phyFuns->linear_to_db((int32_t)(uint16_t)sig, 3u);
    int32_t db_ref = g_phyFuns->linear_to_db((int32_t)ref, 3u);

    return (int16_t)(db_sig + extra + 218 - db_ref);
}

void rom_wifi_track_pll_cap(void)
{
}

void phy_param_track_tot(bool en_wifi, bool en_ble_154)
{
    uint32_t crit = g_phyFuns->enter_critical_phy();

    if ((phy_param.tsens_xpd_flag == 0u) && (phy_param.phy_wakeup_flag == 0u)) {
        if (phy_param.track_flag_9c != 0u) {
            rfpll_cap_track(phy_param.track_flag_9b);
        }
        if (en_ble_154 && (phy_param.bt_power_track_en != 0u)) {
            g_phyFuns->bt_track_tx_power(1, phy_param.track_flag_9b);
        }
        if (en_wifi) {
            g_phyFuns->wifi_track_tx_power(1, phy_param.track_flag_9b);
        }
        g_phyFuns->tsens_temp_read();
    }

    g_phyFuns->exit_critical_phy(crit);
}
