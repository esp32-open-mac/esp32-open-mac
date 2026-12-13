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
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_private/phy_s3_rom.h"

/* ==========================================================================
 * 1. Version & Debug Helpers (minimal open-source replacement of phy_debug.o)
 *    Omits coex_pti_print / phy_version_print to break libbtbb.a dependency.
 * ========================================================================== */

DRAM_ATTR char phy_version_str[40];

char *get_phy_version_str(void)
{
    snprintf(phy_version_str, sizeof(phy_version_str), "%u,%s,%s,%s",
             (unsigned int)phy_get_rf_cal_version(),
             "open-s3", __DATE__, __TIME__);
    return phy_version_str;
}

uint16_t get_bias_ref_code(void)
{
    g_phyFuns->i2c_writeReg_Mask(106, 0, 2, 1, 1, 1);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 7, 3, 2, 1);
    uint16_t ref = g_phyFuns->get_sar2_vol(3);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 2, 1, 1, 0);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 7, 3, 2, 0);
    return ref;
}

uint16_t phy_get_vdd33(void)
{
    uint16_t bias_ref = get_bias_ref_code();
    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_force_test(4, 1, 2);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 9, 7, 7, 1);

    uint16_t sar2_vol = g_phyFuns->get_sar2_vol(3);
    uint16_t vdd33 = sar2_vol;
    if (bias_ref != 0) {
        vdd33 = (uint16_t)(((uint32_t)sar2_vol * 3840u) / (uint32_t)bias_ref);
    }

    g_phyFuns->i2c_writeReg_Mask(107, 0, 9, 7, 7, 0);
    g_phyFuns->pbus_force_test(4, 1, 0);
    g_phyFuns->pbus_workmode();
    return vdd33;
}

void get_iq_value(int8_t *iq, uint16_t reg_val, uint8_t type)
{
    int8_t val_i;
    uint32_t shifted = (uint32_t)(reg_val >> 6);
    if (type != 0) {
        uint32_t v = shifted & 0x3fu;
        val_i = (v > 31u) ? (int8_t)((int32_t)v - 64) : (int8_t)v;
    } else {
        uint32_t v = shifted & 0x1fu;
        val_i = (v > 15u) ? (int8_t)((int32_t)v - 32) : (int8_t)v;
    }
    iq[0] = val_i;

    uint32_t q_raw = reg_val & 0x3fu;
    iq[1] = (q_raw > 31u) ? (int8_t)((int32_t)q_raw - 64) : (int8_t)q_raw;
}

/* ==========================================================================
 * 2. Register / AGC / Tone / Backup Control (from phy_reg.o)
 * ========================================================================== */

IRAM_ATTR void rx_agc_reg_opt(void)
{
    PHY_REG_CLR_SET_BITS(0x6001c1b0u, ~0xf01fffffu, 0x04000000u);
    (void)PHY_REG_READ(0x6001c068u);
    PHY_REG_WRITE(0x6001c068u, 0x404u);
    PHY_REG_CLR_SET_BITS(0x6001c05cu, ~0xfff80000u, 0x4e20u);
    PHY_REG_CLR_SET_BITS(0x6001c134u, ~0xfffff000u, 0xa60u);
    PHY_REG_CLR_SET_BITS(0x6001c134u, ~0xf8ffffffu, 0x05000000u);
}

IRAM_ATTR void rx_11b_opt(uint8_t en)
{
    if (en != 0) {
        PHY_REG_SET_BITS(0x6001c044u, 0x003f0000u);
        PHY_REG_CLR_SET_BITS(0x6001c044u, ~0xffffc0ffu, 0x00002100u);
        PHY_REG_CLR_SET_BITS(0x6001c124u, ~0xffff03ffu, 0x00008400u);
        PHY_REG_CLR_SET_BITS(0x6001c124u, 0x0000000fu, 0x00000003u);
        PHY_REG_CLR_SET_BITS(0x6001c804u, ~0xffff0fffu, 0x00009000u);
        PHY_REG_CLR_SET_BITS(0x6001c104u, 0x000001ffu, 0x000001e2u);
    } else {
        PHY_REG_CLR_SET_BITS(0x6001c044u, ~0xffc0ffffu, 0x003e0000u);
        PHY_REG_CLR_SET_BITS(0x6001c044u, ~0xffffc0ffu, 0x00001800u);
        PHY_REG_CLR_SET_BITS(0x6001c124u, ~0xffff03ffu, 0x00006000u);
        PHY_REG_CLR_SET_BITS(0x6001c124u, 0x0000000fu, 0x00000004u);
        PHY_REG_CLR_SET_BITS(0x6001c804u, ~0xffff0fffu, 0x00006000u);
        PHY_REG_CLR_SET_BITS(0x6001c104u, 0x000001ffu, 0x000001c8u);
    }
    PHY_REG_SET_BITS(0x60026010u, 0x00020000u);
    rx_agc_reg_opt();
}

IRAM_ATTR void ram_set_pbus_reg(void)
{
    PHY_REG_WRITE(0x600060e0u, phy_param.pbus_reg[0]);
    PHY_REG_WRITE(0x600060e4u, phy_param.pbus_reg[1]);
    PHY_REG_WRITE(0x600060e8u, phy_param.pbus_reg[2]);
    PHY_REG_WRITE(0x600060ecu, phy_param.pbus_reg[3]);
    PHY_REG_WRITE(0x600060f0u, phy_param.pbus_reg[4]);
    PHY_REG_WRITE(0x600060f4u, phy_param.pbus_reg[5]);
}

IRAM_ATTR void rom_write_txrate_power_offset(void)
{
    PHY_REG_WRITE(0x60006180u, 0x00000000u);
    PHY_REG_WRITE(0x60006184u, 0x11111111u);
    PHY_REG_WRITE(0x60006188u, 0x00000000u);
    PHY_REG_WRITE(0x6000618cu, 0x11111111u);
    PHY_REG_WRITE(0x60006190u, 0x44445555u);
    PHY_REG_WRITE(0x60006194u, 0x22223333u);
    PHY_REG_WRITE(0x60006198u, 0x44445555u);
    PHY_REG_WRITE(0x6000619cu, 0x22223333u);
    PHY_REG_WRITE(0x600061a0u, 0xa666a666u);
    PHY_REG_WRITE(0x600061a4u, 0xb777b777u);
    PHY_REG_WRITE(0x600061a8u, 0xc888c888u);
    PHY_REG_WRITE(0x600061acu, 0xd999d999u);
    PHY_REG_WRITE(0x600061b0u, 0x76543210u);
    PHY_REG_WRITE(0x600061b4u, 0xfedcba98u);
    PHY_REG_WRITE(0x600061b8u, 0x76543210u);
    PHY_REG_WRITE(0x600061bcu, 0xfedcba98u);
}

IRAM_ATTR void rom_open_i2c_xpd(void)
{
    PHY_REG_SET_BITS(0x60008034u, 0xf8000000u);
    PHY_REG_SET_BITS(0x60008000u, 0x00000080u);
}

IRAM_ATTR void rom_set_tx_dig_gain(uint8_t force_en, uint16_t gain)
{
    if (force_en != 0) {
        PHY_REG_CLR_BITS(0x60006000u, 0x04000000u);
        PHY_REG_CLR_SET_BITS(0x60006088u, ~0xffff00ffu, ((uint32_t)(gain & 0xffu)) << 8);
    } else {
        PHY_REG_SET_BITS(0x60006000u, 0x04000000u);
        PHY_REG_CLR_BITS(0x60006088u, ~0xffff00ffu);
    }
}

static IRAM_ATTR uint32_t pack_le32_bytes(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

IRAM_ATTR void rom_bt_tx_dig_gain(const uint8_t *gain)
{
    PHY_REG_WRITE(0x60006014u, pack_le32_bytes(&gain[0]));
    PHY_REG_WRITE(0x60006018u, pack_le32_bytes(&gain[4]));
    PHY_REG_WRITE(0x6000601cu, pack_le32_bytes(&gain[8]));
    PHY_REG_WRITE(0x60006020u, pack_le32_bytes(&gain[12]));
}

IRAM_ATTR void rom_wifi_agc_sat_gain(uint32_t val)
{
    PHY_REG_WRITE(0x6001c064u, val);
    PHY_REG_WRITE(0x6001c114u, val);
}

IRAM_ATTR void rom_bt_filter_reg(void)
{
    PHY_REG_SET_BITS(0x6001104cu, 0x00000010u);
    PHY_REG_SET_BITS(0x60006100u, 0x00400000u);
    PHY_REG_SET_BITS(0x60006100u, 0x02000000u);
    PHY_REG_CLR_SET_BITS(0x60006100u, ~0xfe7fffffu, 0x00800000u);
}

IRAM_ATTR void ram_wifi_tx_dig_gain_reg(const uint8_t *gain)
{
    PHY_REG_WRITE(0x60006024u, pack_le32_bytes(&gain[0]));
    PHY_REG_WRITE(0x60006028u, pack_le32_bytes(&gain[4]));
    PHY_REG_WRITE(0x6000602cu, pack_le32_bytes(&gain[8]));

    uint32_t g13 = (uint32_t)gain[13];
    uint32_t w3 = (uint32_t)gain[12] | (g13 << 8) | (g13 << 16) | (g13 << 24);
    PHY_REG_WRITE(0x60006030u, w3);
}

IRAM_ATTR void rom_phy_xpd_tsens(void)
{
}

IRAM_ATTR void rom_phy_freq_mem_backup(uint8_t backup_en, uint32_t *mem)
{
    if (mem == NULL) {
        return;
    }
    uint32_t base = PHY_REG_READ(0x6000e0c4u) & 0xfffffd00u;
    for (uint32_t i = 0; i < 85u; i++) {
        uint32_t idx = i * 3u;
        PHY_REG_WRITE(0x6000e0c4u, base | idx);
        if (backup_en != 0) {
            mem[0] = PHY_REG_READ(0x6000e0c0u);
            PHY_REG_WRITE(0x6000e0c4u, base | (idx + 1u));
            mem[1] = PHY_REG_READ(0x6000e0c0u);
        } else {
            PHY_REG_WRITE(0x6000e148u, mem[0]);
            PHY_REG_WRITE(0x6000e0c4u, base | idx | 0x200u);
            PHY_REG_WRITE(0x6000e0c4u, base | idx);
            PHY_REG_WRITE(0x6000e0c4u, base | (idx + 1u));
            PHY_REG_WRITE(0x6000e148u, mem[1]);
            PHY_REG_WRITE(0x6000e0c4u, base | (idx + 1u) | 0x200u);
            PHY_REG_WRITE(0x6000e0c4u, base | (idx + 1u));
        }
        mem += 2;
    }
}

IRAM_ATTR void rom_phy_ant_init(void)
{
    PHY_REG_CLR_BITS(0x6001c11cu, ~0xffffe800u);
    PHY_REG_CLR_SET_BITS(0x6001c030u, ~0xfffc07ffu, 0x0001a000u);
    PHY_REG_CLR_SET_BITS(0x6001c120u, ~0x00ff00ffu, 0x1e001e00u);
}

IRAM_ATTR uint8_t rom_phy_dig_reg_backup(uint8_t backup_en, uint32_t *mem)
{
    static DRAM_ATTR const uint32_t dig_regs[21] = {
        0x6001cd0cu, 0x6001cc0cu, 0x6001cd08u, 0x6001cd04u,
        0x6001c074u, 0x6001c11cu, 0x600060b0u, 0x600060b4u,
        0x600060b8u, 0x600060bcu, 0x6001c860u, 0x6001c87cu,
        0x6001c02cu, 0x6001c018u, 0x6001c01cu, 0x6001c010u,
        0x6001c014u, 0x6001c044u, 0x6001c108u, 0x6001c0ccu,
        0x6001c124u
    };

    if (mem == NULL) {
        return 0u;
    }
    if (backup_en != 0) {
        for (size_t i = 0; i < 21u; i++) {
            mem[i] = PHY_REG_READ(dig_regs[i]);
        }
    } else {
        for (size_t i = 0; i < 21u; i++) {
            PHY_REG_WRITE(dig_regs[i], mem[i]);
        }
    }
    return 21u;
}

IRAM_ATTR void ram_disable_wifi_agc(void)
{
    PHY_REG_CLR_SET_BITS(0x6001c01cu, ~0xff00ffffu, 0x007f0000u);
    PHY_REG_SET_BITS(0x6001c034u, 0x00000080u);
    PHY_REG_SET_BITS(0x6001c080u, 0x00000001u);
}

IRAM_ATTR void ram_enable_wifi_agc(void)
{
    PHY_REG_CLR_BITS(0x6001c080u, 0x00000001u);
    PHY_REG_CLR_SET_BITS(0x6001c01cu, ~0xff00ffffu, 0x00200000u);
    PHY_REG_SET_BITS(0x6001c034u, 0x00000080u);
}

IRAM_ATTR void btbb_wifi_bb_cfg2(void)
{
    PHY_REG_SET_BITS(0x60026010u, 0x000f000bu);
}

IRAM_ATTR void ram_fe_i2c_reg_renew(void)
{
    PHY_REG_CLR_SET_BITS(0x6000e058u, 0x000000ffu, 100u);
    PHY_REG_CLR_SET_BITS(0x6000e060u, ~0xffff00ffu, 0x00005000u);
    PHY_REG_SET_BITS(0x60006000u, 0x04000000u);
    PHY_REG_SET_BITS(0x60006000u, 0x08000000u);
    PHY_REG_CLR_SET_BITS(0x6000e048u, ~0xfffe000fu, 0x0001fe00u);
    PHY_REG_CLR_SET_BITS(0x600060fcu, ~0xffff00ffu, 0x0000c800u);
    btbb_wifi_bb_cfg2();
    g_phyFuns->i2c_writeReg(102, 0, 5, phy_param.bbpll_reg5_val);
}

IRAM_ATTR void phy_wifi_enable_set(uint8_t enable)
{
    if (enable != 0) {
        PHY_REG_SET_BITS(0x6002600cu, 0x00000002u);
    } else {
        PHY_REG_CLR_BITS(0x6002600cu, 0x00000002u);
    }
}

void rom_agc_reg_init(uint8_t a, uint8_t b)
{
    uint32_t v = (uint32_t)(a - 3u) & 0x7fu;
    PHY_REG_CLR_SET_BITS(0x6001c13cu, ~0xfe03ffffu, v << 18);
    PHY_REG_CLR_SET_BITS(0x6001c094u, 0x000001fcu, v << 2);
    PHY_REG_WRITE(0x6001c0a4u, ((uint32_t)b << 15) | 0x2346u);
    PHY_REG_CLR_SET_BITS(0x6001c02cu, ~0x007f80ffu,
                         0x32800000u | (((uint32_t)a << 8) & 0xcd007f00u));
    PHY_REG_CLR_BITS(0x6001c02cu, 0x00800000u);
    PHY_REG_CLR_SET_BITS(0x6001c05cu, ~0xfff80000u, 0x00000bb8u);
}

void ram_bb_reg_init(void)
{
    PHY_REG_WRITE(0x6001cc48u, 0x170433afu);
    PHY_REG_SET_BITS(0x6001c400u, 0x00006000u);
}

int8_t txiq_set_reg(int8_t val, uint8_t phase_en)
{
    int32_t v = val;
    if (phase_en != 0) {
        if (v > 15) {
            v = 15;
        } else if (v < -15) {
            v = -15;
        }
        PHY_REG_CLR_SET_BITS(0x6000607cu, 0x0000001fu, (uint32_t)v & 0x1fu);
    } else {
        if (v > 31) {
            v = 31;
        } else if (v < -31) {
            v = -31;
        }
        PHY_REG_CLR_SET_BITS(0x6000607cu, ~0xfffff81fu, ((uint32_t)v & 0x3fu) << 5);
    }
    return (int8_t)v;
}

int8_t rxiq_set_reg(int8_t val, uint8_t phase_en)
{
    int32_t v = val;
    if (phase_en != 0) {
        v /= 2;
        if (v > 15) {
            v = 15;
        } else if (v < -15) {
            v = -15;
        }
        PHY_REG_CLR_SET_BITS(0x6000607cu, ~0xffe0ffffu, ((uint32_t)v & 0x1fu) << 16);
        return (int8_t)(v * 2);
    } else {
        if (v > 31) {
            v = 31;
        } else if (v < -31) {
            v = -31;
        }
        PHY_REG_CLR_SET_BITS(0x6000607cu, ~0xf81fffffu, ((uint32_t)v & 0x3fu) << 21);
        return (int8_t)v;
    }
}

void start_tx_tone_step(uint8_t en0, int16_t freq0, uint8_t gain0,
                        uint8_t en1, int16_t freq1, uint8_t gain1)
{
    uint32_t bit29 = (PHY_REG_READ(0x60006040u) >> 29) & 1u;

    if ((en0 | en1) != 0u) {
        PHY_REG_CLR_BITS(0x60006000u, 0x04000000u);
        PHY_REG_SET_BITS(0x600061e4u, 0x00000400u);
    } else {
        PHY_REG_SET_BITS(0x60006000u, 0x04000000u);
        PHY_REG_CLR_BITS(0x600061e4u, 0x00000400u);
    }

    uint32_t g0_neg = (uint32_t)((uint8_t)(-(int8_t)gain0)) << 10;
    uint32_t g1_neg = (uint32_t)((uint8_t)(-(int8_t)gain1)) << 10;
    uint32_t en0_bits = (uint32_t)en0 << 18;
    uint32_t en1_bits = (uint32_t)en1 << 18;

    if (bit29 != 0u) {
        PHY_REG_CLR_SET_BITS(0x60006050u, 0x00000003u, (uint32_t)freq0 & 0x3u);
        PHY_REG_CLR_SET_BITS(0x60006050u, 0x0000000cu, ((uint32_t)freq1 & 0x3u) << 2);

        uint32_t w0 = (en0_bits | (uint32_t)(freq0 >> 2) | g0_neg) & 0x0fffffffu;
        uint32_t w1 = (en1_bits | (uint32_t)(freq1 >> 2) | g1_neg) & 0x0fffffffu;
        PHY_REG_CLR_SET_BITS(0x60006040u, 0x0fffffffu, w0);
        PHY_REG_CLR_SET_BITS(0x60006044u, 0x0fffffffu, w1);
    } else {
        uint32_t w0 = (en0_bits | (uint32_t)(int32_t)freq0 | g0_neg) & 0x0fffffffu;
        uint32_t w1 = (en1_bits | (uint32_t)(int32_t)freq1 | g1_neg) & 0x0fffffffu;
        PHY_REG_CLR_SET_BITS(0x60006040u, 0x0fffffffu, w0);
        PHY_REG_CLR_SET_BITS(0x60006044u, 0x0fffffffu, w1);
    }
}

void start_tx_tone(uint8_t en0, int16_t freq0_khz, uint8_t gain0,
                   uint8_t en1, int16_t freq1_khz, uint8_t gain1)
{
    int16_t f0, f1;
    if ((PHY_REG_READ(0x60006040u) & (1u << 29)) != 0u) {
        f0 = (int16_t)((((int32_t)freq0_khz << 7) / 5) & 0xfff);
        f1 = (int16_t)((((int32_t)freq1_khz << 7) / 5) & 0xfff);
    } else {
        f0 = (int16_t)((((int32_t)freq0_khz << 5) / 5) & 0x3ff);
        f1 = (int16_t)((((int32_t)freq1_khz << 5) / 5) & 0x3ff);
    }
    start_tx_tone_step(en0, f0, gain0, en1, f1, gain1);
}

void stop_tx_tone(uint8_t mode)
{
    if (mode == 1u) {
        PHY_REG_CLR_BITS(0x60006040u, 0x00040000u);
    } else if (mode == 2u) {
        PHY_REG_CLR_BITS(0x60006044u, 0x00040000u);
        PHY_REG_CLR_BITS(0x6000604cu, 0x00040000u);
    } else if (mode == 3u) {
        PHY_REG_CLR_BITS(0x6000604cu, 0x00040000u);
    } else {
        PHY_REG_CLR_BITS(0x60006040u, 0x00040000u);
        PHY_REG_CLR_BITS(0x60006044u, 0x00040000u);
        PHY_REG_CLR_BITS(0x6000604cu, 0x00040000u);
    }
    PHY_REG_SET_BITS(0x60006000u, 0x04000000u);
    PHY_REG_CLR_BITS(0x600061e4u, 0x00000400u);
}

IRAM_ATTR int16_t read_hw_noisefloor(void)
{
    uint32_t raw = PHY_REG_READ(0x6001c08cu) & 0xfffu;
    int32_t signed_val = (int32_t)(raw - 0x1000u);
    return (int16_t)(signed_val >> 2);
}

IRAM_ATTR int16_t ram_check_noise_floor(void)
{
    PHY_REG_CLR_BITS(0x6001c018u, 0x00800000u);
    PHY_REG_SET_BITS(0x6001c018u, 0x02000000u);
    PHY_REG_CLR_BITS(0x6001c018u, 0x02000000u);
    PHY_REG_SET_BITS(0x6001c018u, 0x00800000u);

    uint32_t t0 = PHY_REG_READ(0x60035000u);
    uint8_t timeout = 0u;
    while ((PHY_REG_READ(0x6001c018u) & (1u << 24)) == 0u) {
        if ((PHY_REG_READ(0x60035000u) - t0) > 10000u) {
            timeout = 1u;
            break;
        }
    }

    int32_t raw = (int32_t)(PHY_REG_READ(0x6001c050u) & 0x3ffu) - 1024;
    int16_t nf;
    if (raw < -351) {
        nf = (raw < -400) ? -400 : (int16_t)raw;
    } else {
        nf = -352;
    }
    if (timeout != 0u) {
        nf = (int16_t)(-nf);
    }
    return nf;
}

IRAM_ATTR uint8_t ram_set_noise_floor(int16_t nf)
{
    (void)nf;
    return 0u;
}

void rom_phy_bbpll_cal(uint8_t en)
{
    PHY_REG_CLR_SET_BITS(0x6000e040u, 0x0000000cu, (en != 0u) ? 0x8u : 0x4u);
}

void phy_rx_sense_set(uint8_t val)
{
    uint32_t shifted = (uint32_t)val << 23;
    PHY_REG_CLR_SET_BITS(0x6001c010u, ~0x007fffffu, shifted);
    PHY_REG_CLR_SET_BITS(0x6001c014u, ~0x007fffffu, shifted);
    PHY_REG_CLR_SET_BITS(0x6001c044u, 0x000000ffu, (uint32_t)val);
    if (val == 0u) {
        PHY_REG_SET_BITS(0x6001c108u, 0x00000200u);
    } else {
        PHY_REG_CLR_BITS(0x6001c108u, 0x00000200u);
    }
}

void tx_state_set(uint8_t state)
{
    PHY_REG_CLR_SET_BITS(0x600060b0u, ~0x3f3f3f3fu, 0x00404000u);
    PHY_REG_CLR_SET_BITS(0x600060b4u, ~0x3f3f3f3fu, (uint32_t)state << 30);
    PHY_REG_CLR_SET_BITS(0x600060b8u, ~0x3f3f3f3fu, ((uint32_t)state << 6) & 0xc0c0c0c0u);
    PHY_REG_CLR_BITS(0x600060bcu, 0x000000c0u);
}

void phy_close_pa(uint8_t close)
{
    if (close != 0u) {
        PHY_REG_CLR_SET_BITS(0x60006110u, ~0xfffff3ffu, 0x00000800u);
        PHY_REG_CLR_BITS(0x6000610cu, 0x00000004u);
        PHY_REG_CLR_BITS(0x6000610cu, 0x00000010u);
    } else {
        PHY_REG_SET_BITS(0x6000610cu, 0x00000004u);
        PHY_REG_SET_BITS(0x6000610cu, 0x00000010u);
        PHY_REG_CLR_BITS(0x60006110u, ~0xfffff3ffu);
    }
}

uint16_t phy_get_fetx_delay(void)
{
    uint32_t v0 = PHY_REG_READ(0x60006070u);
    uint32_t v1 = PHY_REG_READ(0x60006090u);
    if ((v0 & (1u << 30)) != 0u) {
        return 0u;
    }
    return (uint16_t)(v1 & 0x1ffu);
}

void phy_fft_scale_force(uint8_t en, uint8_t scale)
{
    PHY_REG_CLR_SET_BITS(0x6001cc00u, ~0xf00fffffu, (uint32_t)scale << 20);
    PHY_REG_CLR_BITS(0x6001cc00u, 0x00080000u);
    PHY_REG_CLR_SET_BITS(0x6001cc00u, 0x00080000u, ((uint32_t)en << 19) & 0x00080000u);
}

void phy_freq_correct(uint8_t en, int16_t offset)
{
    if (en != 0u) {
        int32_t step = ((int32_t)offset * 2) / 5;
        PHY_REG_CLR_SET_BITS(0x6001d030u, 0x000003ffu, 250u);
        PHY_REG_CLR_SET_BITS(0x60006090u, 0x000001ffu, 250u);
        PHY_REG_CLR_BITS(0x60006070u, 0x40000000u);
        PHY_REG_CLR_SET_BITS(0x60006064u, 0x000fffffu, 0x000f4240u);
        PHY_REG_CLR_SET_BITS(0x60006068u, 0x000fffffu,
                             (uint32_t)(0x000f4240 + step) & 0x000fffffu);

        uint32_t gain_code;
        if (step > 100) {
            gain_code = 2u;
        } else if (step < -100) {
            gain_code = 61u;
        } else {
            gain_code = 31u;
        }
        PHY_REG_CLR_SET_BITS(0x6001c850u, ~0xffff81ffu, gain_code << 9);
        PHY_REG_CLR_SET_BITS(0x6001c850u, 0x000001ffu, (uint32_t)step & 0x1ffu);
        PHY_REG_CLR_SET_BITS(0x6001cc98u, 0x000003ffu, (uint32_t)step & 0x3ffu);
    } else {
        PHY_REG_CLR_BITS(0x6001d030u, 0x000003ffu);
        PHY_REG_CLR_BITS(0x60006090u, 0x000001ffu);
        PHY_REG_SET_BITS(0x60006070u, 0x40000000u);
        PHY_REG_CLR_SET_BITS(0x6001c850u, ~0xffff81ffu, 0x00003e00u);
        PHY_REG_CLR_BITS(0x6001c850u, 0x000001ffu);
        PHY_REG_CLR_BITS(0x6001cc98u, 0x000003ffu);
    }
}

void wifi_rifs_mode_en(bool en)
{
    PHY_REG_CLR_SET_BITS(0x6001c0f4u, 0x00000001u, en ? 1u : 0u);
}

void force_txrx_off(uint8_t mode)
{
    uint32_t val = PHY_REG_READ(0x60006110u) & 0xfffff0ffu;
    if (mode != 0u) {
        PHY_REG_WRITE(0x60006110u, val | 0x00000800u);
        ets_delay_us(1u);
        val = (PHY_REG_READ(0x60006110u) & 0xfffff0ffu) | 0x00000a00u;
    } else {
        PHY_REG_WRITE(0x60006110u, val | 0x00000200u);
        ets_delay_us(1u);
        val = PHY_REG_READ(0x60006110u) & 0xfffff0ffu;
    }
    PHY_REG_WRITE(0x60006110u, val);
    ets_delay_us(1u);
}

/* ==========================================================================
 * 3. Analog I2C Master & Calibration Control (from phy_i2c.o)
 * ========================================================================== */

__attribute__((weak)) IRAM_ATTR void phy_i2c_enter_critical(void)
{
}

__attribute__((weak)) IRAM_ATTR void phy_i2c_exit_critical(void)
{
}

IRAM_ATTR void ram_set_txcap_reg(const uint8_t *txcap_tbl, uint8_t chan)
{
    uint8_t val[3];
    uint8_t override_en = phy_param.txcap_override_en;
    const uint8_t *ovr = phy_param.txcap_override;

    for (size_t i = 0; i < 3u; i++) {
        uint8_t tmp[3];
        if (override_en != 0u) {
            tmp[0] = ovr[i * 3u + 0u];
            tmp[1] = ovr[i * 3u + 1u];
            tmp[2] = ovr[i * 3u + 2u];
        } else {
            tmp[0] = txcap_tbl[i + 0u];
            tmp[1] = txcap_tbl[i + 3u];
            tmp[2] = txcap_tbl[i + 6u];
        }

        size_t band_idx;
        if (chan < 4u) {
            band_idx = 0u;
        } else if (chan <= 8u) {
            band_idx = 1u;
        } else {
            band_idx = 2u;
        }
        val[i] = tmp[band_idx];
    }

    g_phyFuns->i2c_writeReg_Mask(107, 0, 1, 3, 0, val[0]);
    uint8_t reg2 = (uint8_t)(((int8_t)val[2] << 4) | val[1]);
    g_phyFuns->i2c_writeReg(107, 0, 2, reg2);

    phy_param.i2c_data[0] = (uint8_t)((phy_param.i2c_data[0] & 0xf0u) | val[0]);
    phy_param.i2c_data[1] = reg2;
}

IRAM_ATTR void ram_phy_i2c_init1(void)
{
    uint8_t mst0_block[10];
    uint8_t mst0_addr[10];
    uint8_t mst0_data[10];
    uint8_t mst1_block[10];
    uint8_t mst1_addr[10];
    uint8_t mst1_data[10];

    memset(mst0_block, 107, sizeof(mst0_block));
    memset(mst1_block, 0, sizeof(mst1_block));

    phy_i2c_enter_critical();

    mst0_addr[0] = 1u;
    mst0_addr[1] = 2u;
    mst0_addr[2] = 3u;
    mst0_addr[3] = 4u;
    mst0_addr[4] = 5u;
    mst0_addr[5] = 6u;
    mst0_addr[6] = 7u;
    mst0_addr[7] = 8u;
    mst0_addr[8] = 10u;
    mst0_addr[9] = 11u;

    for (size_t i = 0; i < 10u; i++) {
        mst0_data[i] = phy_param.i2c_data[i];
        mst1_data[i] = phy_param.i2c_data[10u + i];
    }

    mst1_block[0] = 98u;
    mst1_block[1] = 98u;
    mst1_block[2] = 98u;
    mst1_block[3] = 98u;
    mst1_block[4] = 98u;
    mst1_block[5] = 98u;
    mst1_block[6] = 99u;
    mst1_block[7] = 100u;
    mst1_block[8] = 100u;
    mst1_block[9] = 103u;

    mst1_addr[0] = 3u;
    mst1_addr[1] = 8u;
    mst1_addr[2] = 10u;
    mst1_addr[3] = 9u;
    mst1_addr[4] = 4u;
    mst1_addr[5] = 0u;
    mst1_addr[6] = 1u;
    mst1_addr[7] = 8u;
    mst1_addr[8] = 4u;
    mst1_addr[9] = 2u;

    uint32_t mst0_mask = g_phyFuns->get_i2c_mst0_mask(107);
    PHY_REG_CLR_SET_BITS(0x6000e048u, ~0xfffe000fu, mst0_mask & 0x0001fff0u);

    g_phyFuns->i2c_paral_write_num(mst0_block, mst0_addr, mst0_data,
                                   mst1_block, mst1_addr, mst1_data, 10u, 0u);

    PHY_REG_CLR_SET_BITS(0x6000e048u, ~0xfffe000fu, 0x0001fe00u);

    if (g_phyFuns->i2c_readReg_Mask(105, 0, 4, 3, 0) == 0u) {
        g_phyFuns->i2c_sar2_init_code(0x578u);
    }

    phy_i2c_exit_critical();
}

IRAM_ATTR uint8_t ram_get_i2c_hostid(uint8_t block)
{
    uint8_t idx = (uint8_t)(block - 98u);
    uint8_t host_id = 0u;
    if (idx <= 9u && ((0x227u >> idx) & 1u) != 0u) {
        host_id = 1u;
    }
    PHY_REG_CLR_SET_BITS(0x6000e048u, ~0xfffe000fu, 0x0001fe00u);
    return host_id;
}

IRAM_ATTR uint8_t ram_chip_i2c_readReg(uint8_t block, uint8_t host_id, uint8_t reg_addr)
{
    (void)host_id;
    uint32_t crit = g_phyFuns->enter_critical_phy();
    phy_i2c_enter_critical();
    uint32_t mask = g_phyFuns->get_i2c_read_mask(block);
    uint8_t resolved_host = g_phyFuns->get_i2c_hostid(block);
    uint8_t val = g_phyFuns->chip_i2c_readReg_org(block, mask, resolved_host, reg_addr);
    phy_i2c_exit_critical();
    g_phyFuns->exit_critical_phy(crit);
    return val;
}

IRAM_ATTR void ram_chip_i2c_writeReg(uint8_t block, uint8_t host_id, uint8_t reg_addr, uint8_t data)
{
    (void)host_id;
    uint32_t crit = g_phyFuns->enter_critical_phy();
    phy_i2c_enter_critical();
    uint8_t resolved_host = g_phyFuns->get_i2c_hostid(block);
    uint32_t reg_ptr = (0x18003800u + (uint32_t)resolved_host) << 2;
    uint32_t cmd = 0x05000000u |
                   ((uint32_t)data << 16) |
                   ((uint32_t)reg_addr << 8) |
                   (uint32_t)block;
    PHY_REG_WRITE(reg_ptr, cmd);
    while ((PHY_REG_READ(reg_ptr) & 0x02000000u) != 0u) {
    }
    phy_i2c_exit_critical();
    g_phyFuns->exit_critical_phy(crit);
}

IRAM_ATTR void phy_i2c_bbtop_wakeup(void)
{
    uint8_t r4 = g_phyFuns->i2c_readReg(103, 0, 4);
    uint8_t r6 = g_phyFuns->i2c_readReg(103, 0, 6);
    if (r4 == 16u && r6 == 16u) {
        phy_i2c_init2();
    }
}

void rom_i2c_sar2_init_code(uint16_t code)
{
    g_phyFuns->i2c_writeReg_Mask(105, 0, 4, 3, 0, (uint8_t)(code >> 8));
    g_phyFuns->i2c_writeReg(105, 0, 3, (uint8_t)(code & 0xffu));
}

IRAM_ATTR void phy_i2c_init2(void)
{
    g_phyFuns->i2c_writeReg(103, 0, 36, 72);
    g_phyFuns->i2c_writeReg(103, 0, 40, 72);
    g_phyFuns->i2c_writeReg(103, 0, 37, 8);
    g_phyFuns->i2c_writeReg(103, 0, 41, 8);
    g_phyFuns->i2c_writeReg(103, 0, 44, 136);
    g_phyFuns->i2c_writeReg(103, 0, 48, 136);
    g_phyFuns->i2c_writeReg(103, 0, 45, 136);
    g_phyFuns->i2c_writeReg(103, 0, 49, 136);
    g_phyFuns->i2c_writeReg(103, 0, 52, 17);
    g_phyFuns->i2c_writeReg(103, 0, 53, 17);
    g_phyFuns->i2c_writeReg(103, 0, 54, 0);
    g_phyFuns->i2c_writeReg(103, 0, 55, 0);

    uint8_t v103 = phy_param.raw[0x167];
    uint8_t v109 = phy_param.raw[0x16d];
    g_phyFuns->i2c_writeReg(103, 0, 4, v103);
    g_phyFuns->i2c_writeReg(103, 0, 5, v103);

    uint16_t tmp = (uint16_t)(v109 - 10u);
    uint8_t v29 = (tmp > 5u) ? (uint8_t)tmp : 5u;

    g_phyFuns->i2c_writeReg(103, 0, 12, phy_param.raw[0x168]);
    g_phyFuns->i2c_writeReg(103, 0, 13, phy_param.raw[0x168]);
    g_phyFuns->i2c_writeReg(103, 0, 6,  phy_param.raw[0x169]);
    g_phyFuns->i2c_writeReg(103, 0, 7,  phy_param.raw[0x169]);
    g_phyFuns->i2c_writeReg(103, 0, 14, phy_param.raw[0x16a]);
    g_phyFuns->i2c_writeReg(103, 0, 15, phy_param.raw[0x16a]);
    g_phyFuns->i2c_writeReg(103, 0, 20, phy_param.raw[0x16b]);
    g_phyFuns->i2c_writeReg(103, 0, 21, phy_param.raw[0x16b]);
    g_phyFuns->i2c_writeReg(103, 0, 28, phy_param.raw[0x16d]);
    g_phyFuns->i2c_writeReg(103, 0, 29, v29);
    g_phyFuns->i2c_writeReg(103, 0, 22, phy_param.raw[0x16c]);
    g_phyFuns->i2c_writeReg(103, 0, 23, phy_param.raw[0x16c]);
    g_phyFuns->i2c_writeReg(103, 0, 30, phy_param.raw[0x16e]);
    g_phyFuns->i2c_writeReg(103, 0, 31, phy_param.raw[0x16e]);
    g_phyFuns->i2c_writeReg(103, 0, 56, 255);
    g_phyFuns->i2c_writeReg_Mask(103, 0, 2, 3, 1, 2);

    g_phyFuns->i2c_writeReg(98, 1, 0, 168);
    g_phyFuns->i2c_writeReg(98, 1, 11, 72);
    g_phyFuns->i2c_writeReg(98, 1, 2, 136);
}

void phy_get_i2c_data(void)
{
    uint8_t ver = phy_param.chip_ver_20d;
    phy_param.i2c_data[0] = 27u;
    phy_param.i2c_data[1] = 119u;
    phy_param.i2c_data[2] = (ver == 1u) ? 7u : 8u;
    phy_param.i2c_data[3] = (ver == 1u) ? 148u : 164u;
    phy_param.i2c_data[4] = 10u;
    phy_param.i2c_data[5] = 8u;
    phy_param.i2c_data[6] = 95u;
    phy_param.i2c_data[7] = 10u;
    phy_param.i2c_data[8] = 116u;
    phy_param.i2c_data[9] = 5u;
    phy_param.i2c_data[10] = 127u;
    phy_param.i2c_data[11] = 0u;
    phy_param.i2c_data[12] = 0xf0u; /* -16 */
    phy_param.i2c_data[13] = 2u;
    phy_param.i2c_data[14] = 63u;
    phy_param.i2c_data[15] = 0xa8u; /* -88 */
    phy_param.i2c_data[16] = 0xf3u; /* -13 */
    phy_param.i2c_data[17] = 0x94u; /* -108 */
    phy_param.i2c_data[18] = 68u;
    phy_param.i2c_data[19] = 38u;
}

void i2c_bbpll_set(void)
{
    g_phyFuns->i2c_writeReg_Mask(102, 0, 9, 3, 2, 3);
    g_phyFuns->i2c_writeReg_Mask(102, 0, 9, 5, 4, 2);
    g_phyFuns->i2c_writeReg_Mask(102, 0, 10, 1, 0, 1);

    phy_param.bbpll_reg9 = g_phyFuns->i2c_readReg(102, 0, 9);
    phy_param.bbpll_reg10 = g_phyFuns->i2c_readReg(102, 0, 10);

    if (phy_param.enable_usb == 0u) {
        g_phyFuns->i2c_writeReg_Mask(102, 0, 5, 7, 7, 0);
    }
    phy_param.bbpll_reg5_val = g_phyFuns->i2c_readReg(102, 0, 5);
}

IRAM_ATTR void bias_reg_set(uint8_t en)
{
    if (en != 0u) {
        g_phyFuns->i2c_writeReg(106, 0, 0, 252);
        uint8_t v = (phy_param.chip_ver_20d == 1u) ? 127u : 124u;
        g_phyFuns->i2c_writeReg(106, 0, 1, v);
    } else {
        g_phyFuns->i2c_writeReg(106, 0, 0, 119);
        g_phyFuns->i2c_writeReg(106, 0, 1, 119);
    }
}

/* ==========================================================================
 * 4. PBUS Control (from phy_pbus.o)
 * ========================================================================== */

void ram_pbus_force_mode(uint8_t en)
{
    if (en != 0u) {
        PHY_REG_CLR_BITS(0x6000610cu, 0x08000000u);
        PHY_REG_SET_BITS(0x60006104u, 0x00000001u);
    } else {
        PHY_REG_CLR_BITS(0x60006104u, 0x00000001u);
        PHY_REG_SET_BITS(0x6000610cu, 0x08000000u);
        if ((PHY_REG_READ(0x6002600cu) & 0x00000002u) != 0u) {
            ets_delay_us(1u);
            PHY_REG_CLR_SET_BITS(0x6001c02cu, 0xff000000u, 0x32000000u);
            PHY_REG_SET_BITS(0x6001c02cu, 0x00800000u);
            ets_delay_us(2u);
            PHY_REG_CLR_BITS(0x6001c02cu, 0x00800000u);
        }
    }
}

void rom_pbus_xpd_tx_on(uint16_t a, uint16_t b)
{
    static DRAM_ATTR const uint16_t dco_init[4] = { 1, 1, 1, 1 };
    uint16_t dco[4];
    dco[0] = dco_init[0];
    dco[1] = dco_init[1];
    dco[2] = dco_init[2];
    dco[3] = dco_init[3];

    g_phyFuns->pbus_set_dco(dco);
    g_phyFuns->pbus_force_test(0, 1, 1);
    g_phyFuns->pbus_force_test(1, 1, 124);
    g_phyFuns->pbus_force_test(1, 2, b);
    g_phyFuns->pbus_force_test(4, 1, 127);
    g_phyFuns->pbus_force_test(5, 1, a);
    g_phyFuns->pbus_force_test(4, 2, 0);
}

void txcal_debuge_mode(void)
{
    uint8_t idx = phy_param.txcal_pbus_idx;
    uint8_t p1 = phy_param.txcal_pbus_param[idx];
    uint16_t p2 = phy_param.txcal_pbus_gain[idx];

    g_phyFuns->set_txclk_en(1);
    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_tx_on(p1, p2);
    uint16_t tx_idx = g_phyFuns->txbbgain_to_index(p2);
    g_phyFuns->pbus_set_dco(&phy_param.pbus_dco_tbl[tx_idx * 4u]);
    g_phyFuns->en_pwdet();
}

void txcal_work_mode(void)
{
    stop_tx_tone(1);
    g_phyFuns->set_txclk_en(0);
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();
}

void save_pbus_reg(void)
{
    phy_param.pbus_reg[0] = PHY_REG_READ(0x600060e0u);
    phy_param.pbus_reg[1] = PHY_REG_READ(0x600060e4u);
    phy_param.pbus_reg[2] = PHY_REG_READ(0x600060e8u);
    phy_param.pbus_reg[3] = PHY_REG_READ(0x600060ecu);
    phy_param.pbus_reg[4] = PHY_REG_READ(0x600060f0u);
    phy_param.pbus_reg[5] = PHY_REG_READ(0x600060f4u);
}

void set_pbus_mem(void)
{
    static DRAM_ATTR const uint32_t seq_tx_on[4] = {
        0x000709ffu, 0x001713ffu, 0x00f50000u, 0x00f60000u
    };
    static DRAM_ATTR const uint32_t seq_tx_on_17[4] = {
        0x000709ffu, 0x001717ffu, 0x00f50000u, 0x00f60000u
    };
    static DRAM_ATTR const uint32_t seq_off_3[3] = {
        0x000401ffu, 0x001801ffu, 0x001401ffu
    };
    static DRAM_ATTR const uint32_t seq_rx_on[8] = {
        0x000403ffu, 0x0014f9ffu, 0x001801ffu, 0x004801ffu,
        0x00f00000u, 0x00f10000u, 0x00f20000u, 0x00f40000u
    };
    static DRAM_ATTR const uint32_t seq_rx_on_4831[8] = {
        0x000403ffu, 0x0014f9ffu, 0x001801ffu, 0x004831ffu,
        0x00f00000u, 0x00f10000u, 0x00f20000u, 0x00f40000u
    };
    static DRAM_ATTR const uint32_t seq_tx_off_f9[3] = {
        0x0014f9ffu, 0x0044ffffu, 0x00f30000u
    };
    static DRAM_ATTR const uint32_t seq_tx_off_fd[3] = {
        0x0014fdffu, 0x0044ffffu, 0x00f30000u
    };
    static DRAM_ATTR const uint32_t seq_bt_off[2] = {
        0x004401ffu, 0x005401ffu
    };

    typedef struct {
        uint32_t        reg;
        uint8_t         shift;
        uint8_t         len;
        const uint32_t *words;
    } pbus_seg_t;

    const pbus_seg_t segs[12] = {
        { 0x600060e0u, 0u,  4u, seq_tx_on },
        { 0x600060e0u, 16u, 3u, seq_off_3 },
        { 0x600060e4u, 0u,  8u, seq_rx_on },
        { 0x600060e4u, 16u, 3u, seq_off_3 },
        { 0x600060e8u, 0u,  3u, seq_tx_off_f9 },
        { 0x600060e8u, 16u, 2u, seq_bt_off },
        { 0x600060ecu, 0u,  4u, seq_tx_on_17 },
        { 0x600060ecu, 16u, 3u, seq_off_3 },
        { 0x600060f0u, 0u,  8u, seq_rx_on_4831 },
        { 0x600060f0u, 16u, 3u, seq_off_3 },
        { 0x600060f4u, 0u,  3u, seq_tx_off_fd },
        { 0x600060f4u, 16u, 2u, seq_bt_off },
    };

    uint32_t idx = 0u;
    for (size_t s = 0; s < 12u; s++) {
        uint32_t start = idx;
        uint32_t len = segs[s].len;
        idx += len;
        uint32_t packed = ((((idx - 1u) << 8) | start) & 0xffffu) << segs[s].shift;
        uint32_t mask = 0xffffu << segs[s].shift;
        PHY_REG_CLR_SET_BITS(segs[s].reg, mask, packed);

        for (uint32_t w = 0; w < len; w++) {
            uint32_t mem_addr = (0x200u + start + w) & 0x3ffu;
            PHY_REG_WRITE(0x600060ccu, segs[s].words[w]);
            PHY_REG_CLR_SET_BITS(0x600060c8u, ~0xfffc00ffu, mem_addr << 8);
            PHY_REG_CLR_BITS(0x600060c8u, ~0xfffcffffu);
        }
    }

    save_pbus_reg();
}

/* ==========================================================================
 * 5. Basic Channel / Interpolation / I2C Reset Helpers (from phy_basic.o)
 * ========================================================================== */

IRAM_ATTR void ram_i2c_master_reset(void)
{
    phy_i2c_enter_critical();
    if ((PHY_REG_READ(0x6000e000u) & (1u << 25)) != 0u) {
        PHY_REG_WRITE(0x6000e000u, 0x04000000u);
        while ((PHY_REG_READ(0x6000e000u) & 0x02000000u) != 0u) {
        }
    }
    if ((PHY_REG_READ(0x6000e004u) & (1u << 25)) != 0u) {
        PHY_REG_WRITE(0x6000e004u, 0x04000000u);
        while ((PHY_REG_READ(0x6000e004u) & 0x02000000u) != 0u) {
        }
    }
    phy_i2c_exit_critical();
}

IRAM_ATTR void rom_set_chan_reg(uint8_t cbw40)
{
    g_phyFuns->bb_bss_cbw40((int8_t)phy_param.cur_bw);

    uint8_t arg_stack = phy_param.spur_param_11a;
    g_phyFuns->spur_coef_cfg(
        (uint8_t)(int8_t)phy_param.cur_chan,
        (int8_t)phy_param.cur_bw,
        0,
        phy_param.xtal_freq,
        phy_param.spur_param_11c,
        phy_param.spur_param_118,
        arg_stack);

    g_phyFuns->set_rx_comp(
        phy_param.cur_chan,
        phy_param.chan_reg_b6,
        phy_param.chan_reg_b9,
        phy_param.chan_reg_bc);

    g_phyFuns->set_noise_floor(phy_param.noisefloor_164);

    if (cbw40 != 0u) {
        g_phyFuns->set_txcap_reg(phy_param.txcap_tbl, phy_param.cur_chan);
    }
}

int8_t ram_set_chan_cal_interp(const int8_t *tbl, uint8_t chan)
{
    uint8_t idx = (uint8_t)(chan - 1u);
    if (idx < 6u) {
        int32_t v0 = tbl[0];
        int32_t v1 = tbl[1];
        return (int8_t)(v0 + (((v1 - v0) * (int32_t)idx) / 5));
    }
    if (idx <= 10u) {
        int32_t v1 = tbl[1];
        int32_t v2 = tbl[2];
        return (int8_t)(v1 + (((v2 - v1) * ((int32_t)idx - 5)) / 5));
    }
    return (int8_t)(tbl[2] + 2);
}

void chan14_mic_cfg(uint8_t mode)
{
    if (mode == 1u) {
        PHY_REG_CLR_SET_BITS(0x6001c400u, ~0xffff9fffu, 0x00002000u);
        phy_set_most_tpw(phy_param.chan14_mic_pwr);
    } else {
        PHY_REG_SET_BITS(0x6001c400u, 0x00006000u);
        phy_set_most_tpw(phy_param.most_tpw);
    }
}

void chan14_mic_enable(uint8_t disable, uint8_t val)
{
    phy_param.chan14_mic_dis = disable;
    if (disable == 0u) {
        chan14_mic_cfg(0);
    } else {
        int8_t pwr = (int8_t)val;
        if (pwr > 48) {
            pwr = 48;
        }
        phy_param.chan14_mic_pwr = pwr;
    }
}

void set_adc_rand(uint8_t en)
{
    static DRAM_ATTR const uint16_t dco_init[4] = { 1, 1, 1, 1 };
    uint16_t dco[4];
    dco[0] = dco_init[0];
    dco[1] = dco_init[1];
    dco[2] = dco_init[2];
    dco[3] = dco_init[3];

    if (en != 0u) {
        g_phyFuns->set_rxclk_en(1);
        g_phyFuns->set_txclk_en(1);
        PHY_REG_SET_BITS(0x60008034u, 0xf8000000u);
        PHY_REG_SET_BITS(0x60006110u, 0x01000000u);
        g_phyFuns->pbus_debugmode();
        g_phyFuns->pbus_set_dco(dco);
        g_phyFuns->pbus_xpd_rx_on(0);
        g_phyFuns->pbus_force_test(0, 1, 0);
        uint16_t dummy_buf[4] = { 1, 1, 1, 1 };
        pbus_rx_dco_cal(4000u, dummy_buf, 10u, 0u, 0u);
    } else {
        g_phyFuns->pbus_xpd_rx_off();
        g_phyFuns->pbus_workmode();
        g_phyFuns->set_rxclk_en(en);
        g_phyFuns->set_txclk_en(en);
    }
}

/* ==========================================================================
 * 6. Feature / Antenna / Backup APIs (from phy_feature.o)
 * ========================================================================== */

IRAM_ATTR void phy_freq_mem_backup(bool backup_en, uint32_t *mem)
{
    if (mem == NULL) {
        return;
    }
    rom_phy_freq_mem_backup(backup_en ? 1u : 0u, mem);
}

IRAM_ATTR uint8_t phy_dig_reg_backup(bool backup_en, uint32_t *mem_addr)
{
    if (mem_addr == NULL) {
        return 0u;
    }
    return rom_phy_dig_reg_backup(backup_en ? 1u : 0u, mem_addr);
}

void phy_set_most_tpw(int8_t max_tpw)
{
    phy_param.most_tpw = max_tpw;
    g_phyFuns->wifi_set_tx_gain(phy_param.cur_chan, 0);
}

void phy_11p_set(uint8_t en, uint8_t bw_5m)
{
    phy_param.phy_11p_en = en;
    phy_param.phy_11p_bw5m = bw_5m;

    if (en != 0u) {
        uint32_t div = (bw_5m != 0u) ? 50u : 100u;
        uint32_t clk_sel = (bw_5m != 0u) ? 5u : 4u;
        PHY_REG_CLR_SET_BITS(0x6002600cu, 0x0000001cu, clk_sel << 2);
        PHY_REG_CLR_BITS(0x6001c030u, 0x00000020u);

        uint32_t a = (uint32_t)phy_param.rsvd_166[0] + 56u;
        uint32_t num = a * 103u;
        uint32_t val = (num / div) - 8u;
        if (val > 63u) {
            val = 63u;
        }
        uint8_t r = (uint8_t)val;
        g_phyFuns->i2c_writeReg(103, 0, 4,  r);
        g_phyFuns->i2c_writeReg(103, 0, 5,  r);
        g_phyFuns->i2c_writeReg(103, 0, 12, r);
        g_phyFuns->i2c_writeReg(103, 0, 13, r);
        g_phyFuns->i2c_writeReg(103, 0, 6,  r);
        g_phyFuns->i2c_writeReg(103, 0, 7,  r);
        g_phyFuns->i2c_writeReg(103, 0, 14, r);
        g_phyFuns->i2c_writeReg(103, 0, 15, r);
    } else {
        PHY_REG_CLR_BITS(0x6002600cu, 0x0000001cu);
        PHY_REG_SET_BITS(0x6001c030u, 0x00000020u);

        uint8_t v103 = phy_param.raw[0x167];
        uint8_t v104 = phy_param.raw[0x168];
        g_phyFuns->i2c_writeReg(103, 0, 4,  v103);
        g_phyFuns->i2c_writeReg(103, 0, 5,  v103);
        g_phyFuns->i2c_writeReg(103, 0, 12, v103);
        g_phyFuns->i2c_writeReg(103, 0, 13, v103);
        g_phyFuns->i2c_writeReg(103, 0, 6,  v104);
        g_phyFuns->i2c_writeReg(103, 0, 7,  v104);
        g_phyFuns->i2c_writeReg(103, 0, 14, v104);
        g_phyFuns->i2c_writeReg(103, 0, 15, v104);
    }
}

void ant_dft_cfg(bool default_ant)
{
    PHY_REG_CLR_SET_BITS(0x6001c11cu, 0x00000800u,
                         ((uint32_t)(default_ant ? 1u : 0u)) << 11);
}

void ant_wifitx_cfg(uint8_t ant0, uint8_t ant1)
{
    PHY_REG_CLR_SET_BITS(0x600060b0u, ~0xffff00ffu, (uint32_t)ant0 << 8);
    PHY_REG_CLR_SET_BITS(0x600060b0u, ~0xff00ffffu, (uint32_t)ant1 << 16);
}

void ant_wifirx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1)
{
    PHY_REG_CLR_SET_BITS(0x6001c11cu, 0x00000002u,
                         ((uint32_t)(auto_en ? 1u : 0u)) << 1);
    PHY_REG_CLR_SET_BITS(0x600060b0u, ~0x00ffffffu, (uint32_t)ant0 << 24);
    PHY_REG_CLR_SET_BITS(0x600060b4u, 0x000000ffu, (uint32_t)ant0);
    PHY_REG_CLR_SET_BITS(0x600060b4u, ~0xffff00ffu, (uint32_t)ant1 << 8);
    PHY_REG_CLR_SET_BITS(0x600060b4u, ~0xff00ffffu, (uint32_t)ant1 << 16);
}

void ant_bttx_cfg(uint8_t ant0)
{
    PHY_REG_CLR_SET_BITS(0x600060b4u, ~0x00ffffffu, (uint32_t)ant0 << 24);
    PHY_REG_CLR_SET_BITS(0x600060b8u, 0x000000ffu, (uint32_t)ant0);
}

void ant_btrx_cfg(bool auto_en, uint8_t ant0, uint8_t ant1)
{
    PHY_REG_CLR_SET_BITS(0x6001c11cu, 0x00000008u,
                         ((uint32_t)(auto_en ? 1u : 0u)) << 3);
    PHY_REG_CLR_SET_BITS(0x600060b8u, ~0xffff00ffu, (uint32_t)ant0 << 8);
    PHY_REG_CLR_SET_BITS(0x600060b8u, ~0xff00ffffu, (uint32_t)ant0 << 16);
    PHY_REG_CLR_SET_BITS(0x600060b8u, ~0x00ffffffu, (uint32_t)ant1 << 24);
    PHY_REG_CLR_SET_BITS(0x600060bcu, 0x000000ffu, (uint32_t)ant1);
}

void phy_set_wifi_mode_only(bool wifi_only)
{
    (void)wifi_only;
}

void phy_init_flag(void)
{
    phy_param.phy_status_bits &= ~(1u << 5);
}

int16_t phy_get_noise_floor(void)
{
    uint32_t raw = PHY_REG_READ(0x6001c050u) & 0x3ffu;
    return (int16_t)(raw - 1024u);
}
