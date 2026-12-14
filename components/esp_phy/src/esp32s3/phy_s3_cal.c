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
#include <string.h>

#include "esp_private/phy_s3_rom.h"

/* ==========================================================================
 * 1. Analog RC & Filter Delay Calibration (from phy_analog_cal.o)
 * ========================================================================== */

static DRAM_ATTR const uint16_t s_analog_dco_init[4] = { 1, 1, 1, 1 };

static DRAM_ATTR const uint8_t s_analog_delay_tbl0[21] = {
    0x34, 0x37, 0x3a, 0x3c, 0x40, 0x43, 0x46,
    0x4a, 0x4d, 0x52, 0x56, 0x5a, 0x5f, 0x65,
    0x6a, 0x70, 0x77, 0x7f, 0x87, 0x90, 0x9a
};

static DRAM_ATTR const uint8_t s_analog_delay_tbl1[21] = {
    0x09, 0x0b, 0x0c, 0x0e, 0x10, 0x11, 0x13,
    0x15, 0x16, 0x18, 0x1a, 0x1c, 0x1e, 0x20,
    0x22, 0x24, 0x26, 0x28, 0x2a, 0x2d, 0x2f
};

uint8_t get_rc_dout(uint8_t bw)
{
    g_phyFuns->i2c_writeReg_Mask(106, 0, 6, 5, 2, 2);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 6, 4, 0, 2);

    uint8_t bw_cfg;
    if (bw == 1) {
        bw_cfg = 7;
    } else if (bw == 2) {
        bw_cfg = 6;
    } else {
        bw_cfg = 11;
    }

    g_phyFuns->i2c_writeReg_Mask(106, 0, 4, 7, 4, bw_cfg);
    g_phyFuns->i2c_writeReg_Mask(97, 0, 8, 2, 2, 1);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 4, 0, 0, 1);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 4, 3, 3, 0);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 4, 3, 3, 1);
    ets_delay_us(100);
    uint8_t dout = g_phyFuns->i2c_readReg_Mask(106, 0, 5, 5, 0);
    g_phyFuns->i2c_writeReg_Mask(97, 0, 8, 2, 2, 0);
    g_phyFuns->i2c_writeReg_Mask(106, 0, 4, 0, 0, 0);
    return dout;
}

void rc_cal(void)
{
    if ((phy_param.phy_status_bits & 0x00800000u) != 0u) {
        return;
    }

    uint8_t flag = phy_param.analog_cal_2a5;
    int32_t d1 = (flag != 0) ? 155 : 190;
    int32_t d2 = (flag != 0) ? 355 : 410;

    uint8_t dout = get_rc_dout(phy_param.xtal_freq);
    phy_param.raw[0x166] = dout;

    int32_t scaled = ((int32_t)dout + 56) * 82;

    int16_t rc0[4];
    rc0[0] = (int16_t)(scaled / 190 - 8);
    rc0[1] = (int16_t)(scaled / d1 - 8);
    rc0[2] = (int16_t)(scaled / 410 - 8);
    rc0[3] = (int16_t)(scaled / d2 - 8);

    for (int i = 0; i < 4; i++) {
        if (rc0[i] > 63) {
            rc0[i] = 63;
        } else if (rc0[i] < 2) {
            rc0[i] = 2;
        }
        phy_param.raw[0x167 + i] = (uint8_t)rc0[i];
    }

    double d_scaled = (double)scaled;
    int16_t v312 = (int16_t)(scaled / 312 - 8);

    int16_t rc1[4];
    rc1[0] = (int16_t)(d_scaled / 260.0 - 8.0);
    rc1[1] = v312;
    rc1[2] = (int16_t)(d_scaled / 197.6 - 8.0);
    rc1[3] = v312;

    for (int i = 0; i < 4; i++) {
        if (rc1[i] > 63) {
            rc1[i] = 63;
        } else if (rc1[i] < 2) {
            rc1[i] = 2;
        }
        phy_param.raw[0x16b + i] = (uint8_t)rc1[i];
    }

    phy_param.phy_status_bits |= 0x00800000u;
}

void phy_analog_delay_cal(void)
{
    uint16_t dco_init[4];
    uint8_t tbl0[21];
    uint8_t tbl1[21];
    uint8_t res_k[2] = { 0, 0 };

    memcpy(dco_init, s_analog_dco_init, sizeof(dco_init));
    memcpy(tbl0, s_analog_delay_tbl0, sizeof(tbl0));
    memcpy(tbl1, s_analog_delay_tbl1, sizeof(tbl1));

    if ((phy_param.phy_status_bits & 0x02000000u) != 0u) {
        return;
    }

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_force_test(0, 1, 0x104);
    g_phyFuns->pbus_force_test(1, 2, 0x20);
    g_phyFuns->pbus_force_test(1, 1, 0x1c9);
    g_phyFuns->set_txclk_en(1);
    g_phyFuns->set_rxclk_en(1);

    PHY_REG_CLR_BITS(0x6000607cu, 0x08000800u);
    PHY_REG_CLR_BITS(0x60006078u, 0x02000000u);

    for (int k = 0; k < 2; k++) {
        g_phyFuns->pbus_force_test(4, 2, (uint16_t)(k << 5));
        pbus_rx_dco_cal(4000u, dco_init, 10u, 0u, 0u);
        start_tx_tone_step(1, 64, 24, 0, 0, 0);
        ets_delay_us(1);
        g_phyFuns->iq_est_enable(1, 0xfff);

        int32_t r0 = (int32_t)PHY_REG_READ(0x60006148u);
        int32_t r1 = (int32_t)PHY_REG_READ(0x6000614cu);
        int32_t r2 = (int32_t)PHY_REG_READ(0x60006150u);
        int32_t r3 = (int32_t)PHY_REG_READ(0x60006154u);

        int32_t sum = r0 + r3;
        int32_t diff = r2 - r1;

        g_phyFuns->iq_est_disable();
        stop_tx_tone(1);

        int32_t ratio = diff / (sum >> 6);
        const uint8_t *tbl = (k == 0) ? tbl0 : tbl1;
        int32_t base = (k == 0) ? 156 : 134;

        uint8_t idx = 0;
        if (ratio < (int32_t)tbl[0]) {
            idx = 0;
        } else if (ratio > (int32_t)tbl[20]) {
            idx = 20;
        } else {
            for (int i = 0; i < 20; i++) {
                if (ratio >= (int32_t)tbl[i] && ratio < (int32_t)tbl[i + 1]) {
                    break;
                }
                idx++;
            }
        }

        res_k[k] = (uint8_t)((int32_t)idx + base - 88);
        if (idx == 0 || idx == 20) {
            phy_printf("phy_filt_delay fail!!!, k=%d\n", k);
        }
    }

    uint8_t r0 = res_k[0];
    uint8_t r1 = res_k[1];
    int8_t d = (int8_t)(r0 - r1);
    uint8_t m = (uint8_t)(r1 - (uint8_t)((d > 0) ? d : 0));

    uint8_t c0;
    uint8_t c1;
    if ((int8_t)(m - 28) > 4) {
        c1 = (uint8_t)(m - 32);
        c0 = 4;
    } else {
        int8_t dm = (int8_t)(m - 28);
        c1 = 0;
        c0 = (uint8_t)((dm > 0) ? dm : 0);
    }

    phy_param.rc_cal_ed = (uint8_t)((r0 - 2u * c0) - 28u - c1);
    phy_param.rc_cal_ee = (uint8_t)((r1 - 2u * c0) - 28u - c1);

    PHY_REG_SET_BITS(0x6000607cu, 0x08000800u);
    PHY_REG_SET_BITS(0x60006078u, 0x02000000u);

    g_phyFuns->set_txclk_en(0);
    g_phyFuns->set_rxclk_en(0);
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();

    phy_param.phy_status_bits |= 0x02000000u;
}

/* ==========================================================================
 * 2. Temperature Sensor Calibration & Conversion (from phy_tsens.o)
 * ========================================================================== */

typedef struct {
    int8_t  offset;
    uint8_t dac;
    int16_t min_temp;
    int16_t max_temp;
} phy_tsens_attr_t;

_Static_assert(sizeof(phy_tsens_attr_t) == 6, "phy_tsens_attr_t must be 6 bytes");

DRAM_ATTR const phy_tsens_attr_t phy_tsens_attribute[5] = {
    { -2,  5,  50, 125 },
    { -1,  7,  20, 100 },
    {  0, 15, -10,  80 },
    {  1, 11, -30,  50 },
    {  2, 10, -40,  20 },
};

__attribute__((weak)) IRAM_ATTR void phy_set_tsens_power(bool en)
{
    PHY_REG_CLR_SET_BITS(0x60008850u, 0x00c00000u, en ? 0x00c00000u : 0u);
}

IRAM_ATTR void tsens_read_init_new(void)
{
    PHY_REG_SET_BITS(0x60008034u, 0x00400000u);
    PHY_REG_SET_BITS(0x60008904u, 0x80000000u);
    PHY_REG_SET_BITS(0x60008904u, 0x20000000u);
    phy_set_tsens_power(true);
    PHY_REG_CLR_BITS(0x60008850u, 0x01000000u);
}

IRAM_ATTR uint8_t tsens_dac_to_index(uint8_t dac)
{
    switch (dac) {
    case 5:  return 0;
    case 7:  return 1;
    case 15: return 2;
    case 11: return 3;
    case 10: return 4;
    default: return 5;
    }
}

IRAM_ATTR uint8_t tsens_dac_cal_new(int16_t temp, uint8_t idx)
{
    int16_t min_t = (idx < 5u) ? phy_tsens_attribute[idx].min_temp : 10;
    int16_t max_t = (idx < 5u) ? phy_tsens_attribute[idx].max_temp : 55;

    if (temp >= min_t && temp <= max_t) {
        return (idx < 5u) ? phy_tsens_attribute[idx].dac : 15u;
    }

    uint8_t dac;
    if (temp > 99) {
        dac = 5;
    } else if (temp > 79) {
        dac = 7;
    } else if (temp >= -9) {
        dac = 15;
    } else if (temp >= -29) {
        dac = 11;
    } else {
        dac = 10;
    }

    g_phyFuns->i2c_writeReg_Mask(105, 0, 6, 3, 0, dac);
    return dac;
}

__attribute__((weak)) IRAM_ATTR uint8_t phy_set_tsens_range(int16_t temp)
{
    return tsens_dac_cal_new(temp, phy_param.tsens_dac_idx);
}

IRAM_ATTR int16_t ram_tsens_code_read(void)
{
    PHY_REG_SET_BITS(0x60008850u, 0x01000000u);
    PHY_REG_CLR_BITS(0x60008850u, 0x01000000u);
    return (int16_t)(PHY_REG_READ(0x60008850u) & 0xffu);
}

IRAM_ATTR int16_t ram_tsens_temp_read_new(void)
{
    uint8_t dac = (uint8_t)(g_phyFuns->i2c_readReg(105, 0, 6) & 0x0fu);
    phy_param.tsens_dac_idx = tsens_dac_to_index(dac);

    int16_t code = g_phyFuns->tsens_code_read();
    uint8_t idx = phy_param.tsens_dac_idx;
    int8_t offset = (idx < 5u) ? phy_tsens_attribute[idx].offset : 0;
    int16_t temp = g_phyFuns->code_to_temp(code, (uint8_t)offset);
    tsens_dac_cal_new(temp, idx);
    return temp;
}

__attribute__((weak)) IRAM_ATTR int16_t phy_get_tsens_value(void)
{
    return ram_tsens_temp_read_new();
}

IRAM_ATTR int16_t ram_tsens_temp_read(void)
{
    int16_t temp = phy_get_tsens_value();
    phy_param.tsens_init_temp = (uint16_t)temp;
    return temp;
}

int8_t ram_temp_to_power(int16_t temp, int16_t ref_temp)
{
    int16_t diff = (int16_t)(temp - ref_temp);
    int32_t adj;

    if (diff > 0) {
        adj = (int32_t)diff / 5;
    } else {
        adj = (int32_t)diff / 4;
        if ((int8_t)adj < -12) {
            adj--;
        }
    }
    return (int8_t)(uint8_t)adj;
}

void get_temp_init(uint8_t a, uint8_t b)
{
    (void)a;
    g_phyFuns->tsens_temp_read();

    if (phy_param.tsens_en_flag == 17) {
        phy_param.tsens_val_20a = phy_param.tsens_val_206;
    } else if (b != 0) {
        phy_param.tsens_val_20a = phy_param.tsens_init_temp;
    }

    uint16_t v20a = phy_param.tsens_val_20a;
    uint16_t init_t = phy_param.tsens_init_temp;
    phy_param.tsens_val_2c4 = v20a;
    phy_param.tsens_val_2c6 = init_t;
    phy_param.tsens_track_val1 = v20a;
    phy_param.tsens_track_val0 = init_t;
}

/* ==========================================================================
 * 3. Power Detector & SAR2 Readings (from phy_pwdet.o)
 * ========================================================================== */

__attribute__((weak)) void phy_set_pwdet_power(bool en)
{
    (void)en;
}

void get_sar_sig_ref(uint16_t dout, int16_t *sig, int16_t *ref)
{
    uint16_t d = (uint16_t)(dout + 50u);
    uint16_t ref_da = phy_param.pwdet_ref_da;
    uint16_t ref_dc = phy_param.pwdet_ref_dc;

    *sig = (d >= ref_da) ? (int16_t)(d - ref_da) : 0;
    *ref = (ref_dc >= ref_da) ? (int16_t)(ref_dc - ref_da) : 0;
}

void pwdet_tone_start(void)
{
    PHY_REG_SET_BITS(0x60006040u, 0x00040000u);
    ets_delay_us(1);
    PHY_REG_CLR_BITS(0x6000e050u, 0x00000002u);
    PHY_REG_SET_BITS(0x6000e050u, 0x00000002u);
    ets_delay_us(2);
    while (((PHY_REG_READ(0x6000e050u) >> 24) & 7u) != 7u) {
    }
    PHY_REG_CLR_BITS(0x60006040u, 0x00040000u);
}

uint16_t get_tone_sar_dout(uint8_t count)
{
    if (count == 0u) {
        return 0u;
    }
    uint32_t sum = 0;
    for (uint8_t i = 0; i < count; i++) {
        uint16_t tmp[2] = { 0, 0 };
        pwdet_tone_start();
        g_phyFuns->read_sar_dout(tmp);
        sum += tmp[1];
    }
    return (uint16_t)(sum / count);
}

uint16_t get_fm_sar_dout(int16_t *sig, int16_t *ref)
{
    uint16_t dout = get_tone_sar_dout(2);
    get_sar_sig_ref(dout, sig, ref);
    return 0;
}

int32_t txtone_linear_pwr(void)
{
    int16_t acc = 0;
    for (int i = 0; i < 2; i++) {
        uint16_t dout = get_tone_sar_dout(2);
        int16_t sig = 0;
        int16_t ref = 0;
        get_sar_sig_ref(dout, &sig, &ref);
        if (ref == 0) {
            ref = 1;
        }
        acc = (int16_t)(acc + ((int32_t)sig << 10) / (int32_t)ref);
    }
    return (int32_t)acc;
}

int32_t get_power_db(uint16_t val)
{
    int16_t sig = 0;
    int16_t ref = 0;
    get_fm_sar_dout(&sig, &ref);

    int32_t db_sig = g_phyFuns->linear_to_db((int32_t)sig, 3);
    int32_t db_ref = g_phyFuns->linear_to_db((int32_t)ref, 3);
    return (int32_t)(int16_t)((int32_t)val + db_sig - db_ref);
}

int16_t meas_tone_pwr_db(uint8_t gain, int16_t freq, uint16_t val)
{
    start_tx_tone_step(1, freq, gain, 0, 0, 0);

    int16_t sum = 0;
    for (int i = 0; i < 4; i++) {
        sum = (int16_t)(sum + get_power_db(val));
    }

    int32_t adj = (int32_t)sum + 4;
    if (adj < 0) {
        adj = (int32_t)sum + 11;
    }

    stop_tx_tone(1);
    return (int16_t)(adj >> 3);
}

uint16_t ram_read_sar2_code(void)
{
    uint16_t tmp[2] = { 0, 0 };
    g_phyFuns->pkdet_vol_start();
    g_phyFuns->read_sar_dout(tmp);
    return tmp[1];
}

/* ==========================================================================
 * 4. RX Gain Table Generation & Memory Programming (from phy_rx_gain.o)
 * ========================================================================== */

static DRAM_ATTR const uint16_t s_rx_gain_d[5] = { 0, 1, 5, 13, 29 };

static DRAM_ATTR const uint8_t s_rx_len15[15] = {
    7, 13, 10, 5, 12, 8, 5, 9, 0, 0, 0, 0, 0, 0, 0
};

static DRAM_ATTR const uint8_t s_rx_tbl_1e5[9] = {
    0xa0, 0x84, 0x8e, 0xe8, 0xee, 0xd2, 0xf2, 0xf8, 0xfe
};

static DRAM_ATTR const uint8_t s_rx_tbl_1dc[9] = {
    0xa0, 0x84, 0x86, 0xe2, 0xe8, 0xd0, 0xf4, 0xf8, 0xfe
};

static DRAM_ATTR const uint8_t s_rx_tbl_1be[15] = {
    7, 9, 8, 5, 8, 12, 11, 7, 0, 0, 0, 0, 0, 0, 0
};

static DRAM_ATTR const uint8_t s_rx_tbl_1af[15] = {
    0, 0, 0, 0, 0, 0, 4, 4, 8, 0, 0, 0, 0, 0, 0
};

static DRAM_ATTR const uint8_t s_rx_tbl_1a0[15] = {
    0, 0, 0, 0, 0, 0, 4, 8, 10, 0, 0, 0, 0, 0, 0
};

uint8_t gen_rx_gain_table(uint32_t *rx_mem, uint8_t max_gain,
                          const uint8_t *t1, const uint8_t *t2,
                          const uint8_t *t3, uint8_t len, uint8_t print_en)
{
    uint16_t d[5];
    memcpy(d, s_rx_gain_d, sizeof(d));

    uint8_t idx = 0;
    uint8_t cur_g = t3[0];
    uint8_t gain_idx = 0;

    for (gain_idx = 0; gain_idx < 127; gain_idx++) {
        int32_t next_sum = (int32_t)(int8_t)t2[idx] + (int32_t)(int8_t)t3[idx];
        if ((uint8_t)cur_g == next_sum && idx < (uint8_t)(len - 1u)) {
            do {
                idx++;
            } while (t2[idx] == 0 && idx < (uint8_t)(len - 1u));
            cur_g = t3[idx];
        }

        uint8_t q = (uint8_t)(cur_g / 6u);
        uint8_t r = (uint8_t)(cur_g - q * 6u);
        uint16_t val = (uint16_t)(((uint32_t)t1[idx] << 8) + ((uint32_t)d[q] << 3) + r);

        if ((gain_idx & 1u) != 0u) {
            rx_mem[gain_idx >> 1] += ((uint32_t)val << 16);
        } else {
            rx_mem[gain_idx >> 1] = (uint32_t)val;
        }

        if (print_en != 0) {
            phy_printf("index: %d value: 0x%x 0x%x 0x%x %d %d %d %d\n",
                       gain_idx, idx, (int)(int8_t)t2[idx], t1[idx], len,
                       (int)(int8_t)cur_g, q, r);
        }

        if (max_gain < cur_g) {
            if (print_en != 0) {
                phy_printf("max_gain: %d\n", gain_idx);
            }
            return gain_idx;
        }

        cur_g++;
    }

    return 85;
}

void wr_rx_gain_mem(uint8_t mode, const uint16_t *b, const uint8_t *c,
                    const uint32_t *d, const uint32_t *e, const uint32_t *f,
                    uint8_t g, const uint32_t *h)
{
    uint8_t len15[15];
    uint16_t d_tbl[5];

    memcpy(d_tbl, s_rx_gain_d, sizeof(d_tbl));
    memcpy(len15, s_rx_len15, sizeof(len15));

    uint8_t sum = 0;
    for (int i = 0; i < 8; i++) {
        sum = (uint8_t)(sum + len15[i]);
    }

    uint8_t base = (mode != 0) ? 83u : 0u;
    uint8_t k = (b != NULL) ? sum : 0u;
    uint8_t flag60 = (mode != 0) ? 1u : 0u;
    uint8_t idx = 8u;
    uint8_t r_idx = 0u;

    while (k < g) {
        uint16_t gain_val;
        if (b != NULL) {
            uint8_t q = (uint8_t)(idx / 6u);
            uint8_t r = (uint8_t)(idx - q * 6u);
            uint8_t low = (uint8_t)(((d_tbl[q] & 0xffu) << 3) + r);
            gain_val = (uint16_t)(((uint32_t)c[0] << 8) | low);
        } else {
            uint32_t word = h[k >> 1];
            gain_val = (uint16_t)(((k & 1u) != 0u) ? (word >> 16) : (word & 0xffffu));

            uint8_t cnt = 0;
            for (int bit = 3; bit < 9; bit++) {
                cnt = (uint8_t)(cnt + ((gain_val >> bit) & 1u));
            }
            idx = (uint8_t)(cnt * 6u + (gain_val & 7u));
        }

        uint16_t w_lo;
        uint16_t w_hi;
        uint16_t e_lo = 0x100;
        uint16_t e_hi = 0x100;

        if (flag60 == 0 && k >= sum) {
            uint8_t ch = phy_param.cur_chan;
            uint8_t ch_idx = (ch >= 1u && ch <= 14u) ? (uint8_t)(ch - 1u) : 0u;
            uint32_t fw = f[ch_idx];
            w_hi = (uint16_t)(fw >> 16);
            w_lo = (uint16_t)(fw & 0xffffu);
        } else {
            if (r_idx < 8u && (gain_val & 0xffffff00u) != ((uint32_t)c[r_idx] << 8)) {
                r_idx++;
            }
            uint32_t dw = d[r_idx];
            w_hi = (uint16_t)(dw >> 16);
            w_lo = (uint16_t)(dw & 0xffffu);
        }

        if (mode == 0) {
            uint8_t cnt = 0;
            for (int bit = 3; bit < 9; bit++) {
                cnt = (uint8_t)(cnt + ((gain_val >> bit) & 1u));
            }
            if (cnt > 3u) {
                cnt = 3u;
            }
            uint32_t ew = e[cnt];
            e_hi = (uint16_t)(ew >> 16);
            e_lo = (uint16_t)(ew & 0xffffu);
        }

        uint16_t iq_packed = 0;
        if (mode == 0) {
            uint16_t u = (gain_val >> 3) & 0x1fu;
            uint8_t pop = (uint8_t)(((u >> 4) & 1u) + ((u >> 3) & 1u) +
                                    ((u >> 2) & 1u) + ((u >> 1) & 1u) + (u & 1u));
            if (pop > 1u) {
                pop = 1u;
            }
            uint16_t iq_raw = phy_param.rx_cal_iq[2 + pop];
            iq_packed = (uint16_t)(((iq_raw >> 7) << 6) | (iq_raw & 0x3fu));
        }

        uint32_t mem_hi = ((uint32_t)gain_val << 17) + ((uint32_t)w_hi << 8) + ((uint32_t)e_hi >> 1);
        uint32_t mem_lo = (((uint32_t)e_hi & 1u) << 31) + ((uint32_t)w_lo << 22) +
                          ((uint32_t)e_lo << 13) + ((uint32_t)(iq_packed & 0x7ffu) << 2);
        g_phyFuns->write_gain_mem(mem_hi, mem_lo, (uint8_t)(base + k));

        if (b != NULL) {
            idx++;
        }
        k++;
    }
}

void set_rx_gain_param(uint8_t mode, uint32_t *status,
                       const uint8_t *c, uint8_t d_len,
                       uint32_t *rx_mem, uint8_t f_len)
{
    uint8_t i_val = (mode == 0) ? 4u : 0u;
    (void)status;
    (void)d_len;
    (void)rx_mem;

    PHY_REG_SET_BITS(0x60006110u, 0x00004000u);
    PHY_REG_SET_BITS(0x60006110u, 0x00008000u);

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_rx_on(0);

    if (mode != 0) {
        uint16_t v = g_phyFuns->pbus_rd(1, 1);
        g_phyFuns->pbus_force_test(1, 1, (uint16_t)(v | 2u));
    } else if ((phy_param.phy_status_bits & 0x400u) == 0u) {
        set_rx_gain_cal_iq(0, 128, &phy_param.rx_cal_iq[2], 0);
        phy_param.phy_status_bits |= 0x400u;
    }

    PHY_REG_CLR_BITS(0x6000607cu, 0x08000000u);
    g_phyFuns->pbus_xpd_rx_on(0);

    if (mode != 0) {
        uint16_t v = g_phyFuns->pbus_rd(1, 1);
        g_phyFuns->pbus_force_test(1, 1, (uint16_t)(v | 2u));
        g_phyFuns->pbus_force_test(4, 2, 0);
        set_rx_gain_cal_dc(1, 0, 1, c,
                           &phy_param.rf_gain_mem_210[14],
                           phy_param.i2c_data_ptr_290,
                           phy_param.rf_gain_mem_210,
                           f_len, i_val);
    } else {
        set_rx_gain_cal_dc(0, 0, 3, c,
                           &phy_param.rf_gain_mem_210[14],
                           phy_param.i2c_data_ptr_290,
                           phy_param.rf_gain_mem_210,
                           f_len, i_val);
    }

    PHY_REG_CLR_BITS(0x60006110u, 0x00008000u);

    if (mode != 0) {
        g_phyFuns->pbus_force_test(4, 2, 0);
    }

    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();
}

void set_rx_gain_table(uint16_t freq, uint8_t rx_comp_en)
{
    uint32_t rx_mem1[46];
    uint32_t rx_mem2[46];
    uint8_t t_1a0[15];
    uint8_t t_1af[15];
    uint8_t t_1be[15];
    uint8_t t_1cd[15];
    uint8_t t_1dc[9];
    uint8_t t_1e5[9];

    memcpy(t_1e5, s_rx_tbl_1e5, sizeof(t_1e5));
    memcpy(t_1dc, s_rx_tbl_1dc, sizeof(t_1dc));
    memcpy(t_1cd, s_rx_len15, sizeof(t_1cd));
    memcpy(t_1be, s_rx_tbl_1be, sizeof(t_1be));
    memcpy(t_1af, s_rx_tbl_1af, sizeof(t_1af));
    memcpy(t_1a0, s_rx_tbl_1a0, sizeof(t_1a0));

    uint8_t len_adj = (uint8_t)(9u - rx_comp_en);
    phy_param.rx_gain_f1 = t_1e5[len_adj - 1u];

    if ((phy_param.phy_status_bits & 0x200u) == 0u) {
        uint8_t g1 = gen_rx_gain_table(rx_mem1, 22, t_1dc, t_1be, t_1a0, 9, 0);
        phy_param.rx_gain_1f5 = (g1 <= 76u) ? g1 : 76u;

        uint8_t g2 = gen_rx_gain_table(rx_mem2, 25, t_1e5, t_1cd, t_1af, 9, 0);
        phy_param.rx_gain_1f6 = (g2 <= 82u) ? g2 : 82u;

        set_rf_freq_offset(phy_param.xtal_freq, freq, 0);
        set_rx_gain_param(1, &phy_param.phy_status_bits, t_1dc,
                          (uint8_t)(phy_param.rx_gain_1f5 + 1u), rx_mem1, 9);

        set_rf_freq_offset(phy_param.xtal_freq, freq, 0);
        set_rx_gain_param(0, &phy_param.phy_status_bits, t_1e5,
                          (uint8_t)(phy_param.rx_gain_1f6 + 1u), rx_mem2, len_adj);

        wr_rx_gain_mem(1, NULL, t_1dc, &phy_param.rf_gain_mem_210[14],
                       phy_param.i2c_data_ptr_290, phy_param.rf_gain_mem_210,
                       (uint8_t)(phy_param.rx_gain_1f5 + 1u), rx_mem1);
        wr_rx_gain_mem(0, NULL, t_1e5, &phy_param.rf_gain_mem_210[23],
                       phy_param.i2c_data_ptr_290, phy_param.rf_gain_mem_210,
                       (uint8_t)(phy_param.rx_gain_1f6 + 1u), rx_mem2);

        phy_param.phy_status_bits |= 0x200u;
    }

    PHY_REG_CLR_SET_BITS(0x6001c02cu, 0x00007f00u,
                         ((uint32_t)(phy_param.rx_gain_1f6 & 0x7fu) << 8));
    uint8_t g_lim = (phy_param.rx_gain_1f6 < 76u) ? phy_param.rx_gain_1f6 : 76u;
    PHY_REG_CLR_SET_BITS(0x6001c13cu, 0x01fc0000u, ((uint32_t)g_lim << 18));
    PHY_REG_CLR_SET_BITS(0x6001c0d0u, 0x01fe0000u, 0x00a60000u);
    PHY_REG_CLR_SET_BITS(0x60011848u, 0x00ff0000u, 0x00530000u);
    PHY_REG_CLR_SET_BITS(0x6001c0a4u, 0x003f8000u,
                         ((uint32_t)(phy_param.rx_gain_1f5 & 0x7fu) << 15));

    PHY_REG_SET_BITS(0x6000607cu, 0x00000800u);
    PHY_REG_SET_BITS(0x6000607cu, 0x00001000u);
    PHY_REG_SET_BITS(0x6000607cu, 0x08000000u);
    PHY_REG_SET_BITS(0x6000607cu, 0x10000000u);

    if (phy_param.rx_cal_2da != 0u) {
        uint8_t v1 = (uint8_t)(phy_param.rx_gain_1f6 - 5u);
        phy_param.agc_sat_gain = ((uint32_t)v1 << 24) | ((uint32_t)v1 << 16) |
                                 ((uint32_t)v1 << 8) | (uint32_t)v1;
        uint8_t v2 = (uint8_t)(phy_param.rx_gain_1f5 - 5u);
        phy_param.rx_gain_2dc = ((uint32_t)v2 << 24) | ((uint32_t)v2 << 16) |
                                ((uint32_t)v2 << 8) | (uint32_t)v2;
    }
}

void rx_blocking_set(uint8_t a)
{
    phy_param.phy_status_bits &= ~0x00020240u;
    set_rx_gain_table(0x985u, a);
}

void phy_rx_table_init(void)
{
    phy_param.rx_gain_1f6 = 82;
    phy_param.rx_gain_1f5 = 76;

    for (uint8_t i = 0; i < 82; i++) {
        g_phyFuns->write_gain_mem(0x00010080u, 0x40200000u, i);
    }

    g_phyFuns->phy_reg_init();
    g_phyFuns->enable_agc();
}

/* ==========================================================================
 * 5. TX Gain Tables & Digital/RF Gain Control (from phy_tx_gain.o)
 * ========================================================================== */

static DRAM_ATTR const uint8_t s_tx_fcc_default[4] = { 100, 100, 100, 100 };

static DRAM_ATTR const uint8_t s_tx_pbus_param_v0[18] = {
    0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x6f, 0x5f, 0x6b, 0x77,
    0x57, 0x73, 0x52, 0x51, 0x31, 0x30, 0x20, 0x10, 0x00
};

static DRAM_ATTR const uint16_t s_tx_pbus_gain_v0[18] = {
    0xa0, 0x20, 0x100, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
};

static DRAM_ATTR const int16_t s_tx_gain_db_v0[18] = {
    48, 40, 32, 24, 16, 12, 6, 0, -7, -16, -30, -53, -63, -78, -99, -110, -124, -148
};

static DRAM_ATTR const uint16_t s_tx_pbus_param_v1[18] = {
    0x7f, 0x7f, 0x7f, 0x7f, 0x6f, 0x5f, 0x4f, 0x4b, 0x47,
    0x37, 0x36, 0x43, 0x33, 0x32, 0x13, 0x06, 0x03, 0x02
};

static DRAM_ATTR const int16_t s_tx_gain_db_v1[18] = {
    40, 32, 24, 16, 12, 6, 0, -10, -24, -31, -40, -47, -55, -64, -79, -88, -103, -112
};

static DRAM_ATTR const uint16_t s_tx_bbgain_tbl[5] = { 0, 128, 256, 32, 160 };

IRAM_ATTR void ram_wifi_tx_dig_gain(const uint8_t *gain)
{
    uint8_t buf[16];
    for (int i = 0; i < 14; i++) {
        buf[i] = (uint8_t)(gain[i] + phy_param.raw[i]);
    }
    buf[0] = (uint8_t)(buf[0] + 3u);
    buf[1] = (uint8_t)(buf[1] + 3u);
    for (int i = 0; i < 4; i++) {
        buf[10 + i] = (uint8_t)(buf[10 + i] + 3u);
    }
    ram_wifi_tx_dig_gain_reg(buf);
}

IRAM_ATTR void ram_bt_set_tx_gain(uint8_t a)
{
    g_phyFuns->bt_get_tx_gain(
        &phy_param.raw[0x179],
        (int8_t)phy_param.raw[0x17c],
        (int8_t)(phy_param.raw[0x1fc] - phy_param.tx_gain_flag_9a),
        phy_param.tx_gain_lvl_tbl,
        phy_param.txcal_pbus_gain,
        phy_param.tx_gain_db_tbl,
        phy_param.bt_tx_dig_gain,
        &phy_param.raw[0x19a],
        -96,
        3,
        a);

    g_phyFuns->set_tx_gain_mem(
        1, 16,
        &phy_param.raw[0x19a],
        (const uint16_t *)&phy_param.raw[0x17e],
        (const uint16_t *)&phy_param.raw[0x182],
        (const uint16_t *)&phy_param.raw[0x180]);

    g_phyFuns->bt_tx_dig_gain(phy_param.bt_tx_dig_gain);
}

uint8_t rom_txbbgain_to_index(uint16_t gain)
{
    switch (gain) {
    case 128: return 1;
    case 256: return 2;
    case 32:  return 3;
    case 160: return 4;
    default:  return 0;
    }
}

uint16_t rom_index_to_txbbgain(uint8_t idx)
{
    if (idx >= 5u) {
        return 128;
    }
    return s_tx_bbgain_tbl[idx];
}

void dig_gain_check(int16_t *a, int16_t *b)
{
    uint16_t idx = g_phyFuns->txbbgain_to_index((uint16_t)*a);
    uint8_t v = (uint8_t)*b;

    while (idx < 4u && v != 0u && (v & 0x80u) == 0u) {
        idx++;
        v = (uint8_t)(v - 8u);
    }

    *a = (int16_t)g_phyFuns->index_to_txbbgain((uint8_t)idx);
    *b = (int16_t)(int8_t)v;
}

int8_t bt_chan_pwr_interp(const uint8_t *a, uint8_t b)
{
    int32_t res;
    if (b <= 37u) {
        int32_t bias = (b <= 12u) ? -12 : 12;
        res = (int32_t)(int8_t)a[0] +
              (((int32_t)(int8_t)a[1] - (int32_t)(int8_t)a[0]) * ((int32_t)b - 12) + bias) / 25;
    } else {
        res = (int32_t)(int8_t)a[1] +
              (((int32_t)(int8_t)a[2] - (int32_t)(int8_t)a[1]) * ((int32_t)b - 37) + 12) / 25;
    }
    return (int8_t)(uint8_t)res;
}

void rom_set_tx_gain_mem(uint8_t mode, uint8_t count,
                         const uint8_t *c, const uint16_t *d,
                         const uint16_t *e, const uint16_t *f)
{
    uint8_t off = (mode != 0u) ? 16u : 0u;
    uint8_t base = (uint8_t)(((PHY_REG_READ(0x60006000u) >> 18) & 0xffu) + off);

    for (uint8_t i = 0; i < count; i++) {
        uint16_t d_val = (mode != 0u) ? d[0] : d[i];
        uint16_t idx = (mode != 0u)
                       ? g_phyFuns->bt_bb_to_index((uint8_t)d_val)
                       : g_phyFuns->txbbgain_to_index(d_val);

        uint16_t w[4];
        for (int k = 0; k < 4; k++) {
            w[k] = f[idx * 4u + (uint32_t)k];
        }

        uint32_t mem_hi = ((uint32_t)e[0] << 21) | ((uint32_t)w[0] << 12) |
                          ((uint32_t)w[1] << 3) | ((uint32_t)w[2] >> 6);
        uint32_t mem_lo = ((uint32_t)w[2] << 26) | ((uint32_t)w[3] << 17) |
                          ((uint32_t)c[i] << 10) | ((uint32_t)(d_val >> 6) & 0xffu) |
                          ((uint32_t)(d_val & 0x3fu) << 3);

        g_phyFuns->write_gain_mem(mem_hi, mem_lo, (uint8_t)(base + i));
    }
}

void phy_get_txpwr_param(uint8_t a, uint8_t *b, uint8_t c, uint8_t *d)
{
    (void)a;
    (void)c;
    d[0] = phy_param.tx_gain_tbl_16f[0];
    d[1] = phy_param.tx_gain_tbl_16f[1];
    d[2] = phy_param.tx_gain_tbl_16f[2];
    b[0] = 0;
    b[1] = 0;
}

void target_power_backoff(int8_t a)
{
    phy_param.tx_gain_flag_9a = (uint8_t)a;
    g_phyFuns->wifi_set_tx_gain(phy_param.cur_chan, 0);
    g_phyFuns->bt_set_tx_gain(0);
}

void ram_get_rate_fcc_index(uint8_t chan, uint8_t *out,
                            const uint8_t *t1, const uint8_t *t2)
{
    if (chan < 1u) {
        chan = 1u;
    } else if (chan > 14u) {
        chan = 14u;
    }

    uint8_t v0 = t1[chan - 1];
    uint8_t v1 = t1[chan + 13];
    uint8_t v2 = t1[chan + 27];
    uint8_t v3;
    if ((uint8_t)(chan - 3u) <= 8u) {
        v3 = t2[chan - 3];
    } else if (chan < 3u) {
        v3 = t2[0];
    } else {
        v3 = t2[8];
    }

    out[0] = (v0 < 100u) ? v0 : 100u;
    out[1] = (v1 < 100u) ? v1 : 100u;
    out[2] = (v2 < 100u) ? v2 : 100u;
    out[3] = (v3 < 100u) ? v3 : 100u;
}

void ram_get_chan_target_power(uint8_t chan, int8_t max_pwr, int8_t *out,
                               const uint8_t *init_pwr, uint8_t f,
                               const uint8_t *t1, const uint8_t *t2)
{
    uint8_t fcc[4];
    fcc[0] = s_tx_fcc_default[0];
    fcc[1] = s_tx_fcc_default[1];
    fcc[2] = s_tx_fcc_default[2];
    fcc[3] = s_tx_fcc_default[3];

    if (f == 1u) {
        ram_get_rate_fcc_index(chan, fcc, t1, t2);
    }

    for (uint8_t i = 0; i < 14u; i++) {
        int8_t p = (int8_t)init_pwr[i];
        int8_t lim;
        if (i < 2u) {
            lim = (int8_t)fcc[0];
        } else if (i < 6u) {
            lim = (int8_t)fcc[1];
        } else if (i <= 9u) {
            lim = (int8_t)fcc[2];
        } else {
            lim = (int8_t)fcc[3];
        }

        if (p > lim) {
            p = lim;
        }
        if (p > max_pwr) {
            p = max_pwr;
        }
        out[i] = p;
    }
}

uint8_t get_tx_gain_value(uint8_t idx, int16_t b, int16_t target,
                          uint8_t *out_lvl, int16_t *out_db,
                          int16_t *out_diff, const uint8_t *tbl_lvl,
                          const int16_t *tbl_16, const int16_t *tbl_db,
                          uint8_t len, int8_t max_dig)
{
    for (uint8_t cnt = 0; cnt < len; cnt++) {
        if (target >= tbl_db[idx]) {
            if (idx == 0u || target >= tbl_db[idx - 1u]) {
                break;
            }
            idx--;
        } else {
            if (idx == (uint8_t)(len - 1u)) {
                break;
            }
            idx++;
            if (target >= tbl_db[idx]) {
                break;
            }
        }
    }

    int16_t diff = (int16_t)(target - tbl_db[idx]);
    *out_diff = diff;

    if ((int32_t)b + (int32_t)diff > (int32_t)max_dig && idx != 0u) {
        idx--;
        diff = (int16_t)(target - tbl_db[idx]);
    }

    *out_diff = diff;
    *out_lvl = tbl_lvl[idx];
    *out_db = tbl_16[idx];
    return idx;
}

void ram_bt_get_tx_gain(const uint8_t *a, int8_t b, int8_t c,
                        const uint8_t *d, const uint16_t *e,
                        const int16_t *f, uint8_t *g, uint8_t *h,
                        int8_t i, int8_t j, uint8_t k)
{
    uint8_t idx = 0;
    int16_t pwr_off = (int16_t)((int16_t)c - (int16_t)b);
    int16_t a_bias = (int16_t)(int8_t)a[1];
    int16_t cur_db = 0;

    for (uint8_t lvl = 0; lvl < 16u; lvl++) {
        int32_t sat_in = (int32_t)cur_db + (int32_t)i;
        int16_t sat = (int16_t)g_phyFuns->get_data_sat(sat_in, 80, -96);

        uint8_t out_lvl = 0;
        int16_t out_db = 0;
        int16_t out_diff = 0;
        idx = get_tx_gain_value(idx, (int16_t)(-a_bias), (int16_t)(pwr_off + sat),
                                &out_lvl, &out_db, &out_diff,
                                d, (const int16_t *)e, f, 14, -8);

        int16_t dig = (int16_t)(out_diff - a_bias);
        if (dig < -64) {
            dig = -64;
        }
        h[lvl] = out_lvl;
        g[lvl] = (uint8_t)(int8_t)dig;

        if (k != 0u) {
            phy_printf("%d,0x%x,%d, %d, power=%d, %d\n",
                       lvl, out_lvl, (int)(int8_t)dig,
                       (int)out_diff, (int)sat, (int)(int16_t)(pwr_off + sat));
        }

        cur_db = (int16_t)(cur_db + ((int16_t)j << 2));
    }
}

int8_t ram_wifi_get_tx_gain(uint8_t chan, const uint8_t *b,
                            const int8_t *target_pwr, int8_t d,
                            int8_t e, const uint8_t *f,
                            const uint16_t *g, const uint16_t *h,
                            uint8_t *i_out, uint16_t *j_out,
                            uint8_t *k_out, const uint8_t *l,
                            uint8_t bw)
{
    int8_t chg = g_phyFuns->set_chan_cal_interp((const int8_t *)b, chan);
    int16_t dig_bias = (int16_t)(-(int16_t)chg);
    uint8_t idx = 0;

    for (uint8_t r = 0; r < 14u; r++) {
        int16_t target = (int16_t)((int16_t)target_pwr[r] - (int16_t)d + (int16_t)e);
        uint8_t out_lvl = 0;
        int16_t out_db = 0;
        int16_t out_diff = 0;

        idx = get_tx_gain_value(idx, dig_bias, target,
                                &out_lvl, &out_db, &out_diff,
                                f, (const int16_t *)g, (const int16_t *)h, 18, 0);

        int16_t dig = (int16_t)(out_diff - (int16_t)chg);
        if (dig > 0) {
            dig_gain_check(&out_db, &dig);
        }

        i_out[r] = (uint8_t)(int8_t)dig;
        j_out[r] = (uint16_t)out_db;
        k_out[r] = out_lvl;

        if (bw != 0u) {
            phy_printf("%d,0x%x,0x%x,%d, %d, power=%d, %d\n",
                       r, out_lvl, (uint16_t)out_db, (int)(int8_t)dig,
                       target, (int)target_pwr[r], out_diff);
        }
    }

    (void)l;
    return (int8_t)dig_bias;
}

void ram_wifi_set_tx_gain(uint8_t chan, uint8_t bw)
{
    if (phy_param.tx_gain_flag_99 != 0u) {
        return;
    }

    int8_t target_pwr[14];
    uint8_t backoff = (uint8_t)(phy_param.raw[0x1fb] - phy_param.tx_gain_flag_9a);

    ram_get_chan_target_power(chan, phy_param.most_tpw, target_pwr,
                              phy_param.tx_pwr_limit, phy_param.feature_104,
                              chip7_phy_init_ctrl,
                              &phy_param.feature_105);

    const uint8_t *b_ptr;
    int8_t d_val;
    if (phy_param.raw[0x2c8] == 1u) {
        d_val = (int8_t)phy_param.raw[0x2c9];
        b_ptr = &phy_param.raw[0x2ca];
    } else {
        d_val = (int8_t)phy_param.raw[0x175];
        b_ptr = &phy_param.raw[0x16f];
    }

    g_phyFuns->wifi_get_tx_gain(
        chan, b_ptr, target_pwr, d_val, (int8_t)backoff,
        phy_param.txcal_pbus_param,
        phy_param.txcal_pbus_gain,
        phy_param.tx_gain_param,
        phy_param.wifi_tx_dig_gain,
        (uint16_t *)&phy_param.raw[0x1c8],
        &phy_param.raw[0x1e4],
        chip7_phy_init_ctrl,
        bw);

    g_phyFuns->set_tx_gain_mem(
        0, 14,
        &phy_param.raw[0x1e4],
        (const uint16_t *)&phy_param.raw[0x1c8],
        (const uint16_t *)&phy_param.raw[0x124],
        (const uint16_t *)&phy_param.raw[0x14c]);

    g_phyFuns->wifi_tx_dig_gain(phy_param.wifi_tx_dig_gain);
}

void bt_tx_gain_init(void)
{
    bt_txdc_cal();
    bt_txiq_cal();
    bt_tx_pwctrl_init();
    g_phyFuns->bt_set_tx_gain(0);
    bt_txpwr_freq(&phy_param.raw[0x179]);
}

void tx_gain_set(void)
{
    uint8_t pbus_v0[18];
    uint16_t gain_v0[18];
    int16_t db_v0[18];
    uint16_t pbus_v1[18];
    uint16_t gain_v1[18];
    int16_t db_v1[18];

    memcpy(pbus_v0, s_tx_pbus_param_v0, sizeof(pbus_v0));
    memcpy(gain_v0, s_tx_pbus_gain_v0, sizeof(gain_v0));
    memcpy(db_v0, s_tx_gain_db_v0, sizeof(db_v0));
    memcpy(pbus_v1, s_tx_pbus_param_v1, sizeof(pbus_v1));
    memset(gain_v1, 0, sizeof(gain_v1));
    gain_v1[0] = 32;
    gain_v1[1] = 256;
    gain_v1[2] = 128;
    memcpy(db_v1, s_tx_gain_db_v1, sizeof(db_v1));

    uint8_t ver = phy_param.chip_ver_20d;
    for (int i = 0; i < 18; i++) {
        phy_param.txcal_pbus_param[i] = (ver == 1u) ? (uint8_t)(pbus_v1[i] & 0xffu) : pbus_v0[i];
        phy_param.txcal_pbus_gain[i] = (ver == 1u) ? gain_v1[i] : gain_v0[i];
        phy_param.tx_gain_param[i] = (uint16_t)((ver == 1u) ? db_v1[i] : db_v0[i]);
    }

    uint8_t ref_idx = (ver == 1u) ? 6u : 8u;
    phy_param.txcal_pbus_idx = ref_idx;
    int16_t ref_db = (int16_t)phy_param.tx_gain_param[ref_idx];
    for (int i = 0; i < 18; i++) {
        phy_param.tx_gain_param[i] = (uint16_t)((int16_t)phy_param.tx_gain_param[i] - ref_db);
    }
}

/* ==========================================================================
 * 6. RX DC / IQ / Spur / Saturation Calibration (from phy_rx_cal.o)
 * ========================================================================== */

static DRAM_ATTR const uint8_t s_rx_cal_iq_mask[7] = { 63, 31, 15, 7, 3, 1, 0 };
static DRAM_ATTR const uint8_t s_rx_cal_iq_gain[5] = { 0, 32, 40, 44, 46 };
static DRAM_ATTR const uint16_t s_rx_cal_dc_d[5] = { 0, 1, 5, 13, 29 };
static DRAM_ATTR const uint8_t s_rfrx_sat_gains[4] = { 200, 200, 200, 200 };
static DRAM_ATTR const uint16_t s_rx_sat_dco[4] = { 1, 1, 1, 1 };
static DRAM_ATTR const uint8_t dco_gain_coarse[6] = { 80, 71, 63, 56, 50, 44 };

void phy_force_rx_gain_trig(void)
{
    PHY_REG_CLR_SET_BITS(0x6001c02cu, 0xff000000u, 0x46000000u);
    PHY_REG_SET_BITS(0x6001c02cu, 0x00800000u);
    ets_delay_us(1);
    PHY_REG_CLR_BITS(0x6001c02cu, 0x00800000u);
}

void ram_iq_est_enable(uint8_t a, uint16_t b)
{
    (void)a;
    phy_param.rx_cal_2e0 = 0;

    PHY_REG_CLR_SET_BITS(0x60006140u, 0x0c000000u, 0x04000000u);
    PHY_REG_CLR_SET_BITS(0x60006144u, 0x00180000u, 0x00100000u);
    PHY_REG_CLR_SET_BITS(0x60006144u, 0x0001fffcu, ((uint32_t)(b & 0x7fffu) << 2));
    PHY_REG_SET_BITS(0x60006144u, 0x00000001u);

    ets_delay_us(1);

    PHY_REG_SET_BITS(0x60006144u, 0x00000002u);
    phy_force_rx_gain_trig();

    uint16_t sat_cnt = phy_param.rx_cal_2e0;
    uint8_t sat_seen = 0;
    while ((PHY_REG_READ(0x60006174u) & 0x00010000u) == 0u) {
        if (((PHY_REG_READ(0x6001c08cu) >> 12) & 0x7fu) <= 69u) {
            sat_cnt++;
            sat_seen = 1;
        }
    }
    if (sat_seen != 0u) {
        phy_param.rx_cal_2e0 = sat_cnt;
    }
}

void rxiq_get_mis(uint8_t a, int8_t *out, uint8_t print_en)
{
    int32_t r0 = (int32_t)PHY_REG_READ(0x60006148u);
    int32_t r1 = (int32_t)PHY_REG_READ(0x6000614cu);
    int32_t r2 = (int32_t)PHY_REG_READ(0x60006150u);
    int32_t r3 = (int32_t)PHY_REG_READ(0x60006154u);

    uint8_t sh = (a >= 2u) ? (uint8_t)(a - 2u) : 0u;
    r0 >>= sh;
    r1 >>= sh;
    r2 >>= sh;
    r3 >>= sh;

    int32_t ip = r0 + r3;
    int32_t im = r0 - r3;
    int32_t qp = r2 + r1;
    int32_t qm = r1 - r2;

    int64_t denom = (int64_t)ip * (int64_t)ip + (int64_t)qm * (int64_t)qm;
    int64_t num_g = (int64_t)ip * (int64_t)im - (int64_t)qm * (int64_t)qp;
    int64_t num_p = (int64_t)qm * (int64_t)im + (int64_t)ip * (int64_t)qp;

    if (denom == 0) {
        denom = 1;
    }

    int8_t mg_q = (int8_t)(int32_t)((num_g * 512) / denom);
    int8_t mp_q = (int8_t)(int32_t)((num_p * 512) / denom);
    int8_t mg = (int8_t)(((int32_t)mg_q + 1) >> 1);
    int8_t mp = (int8_t)(((int32_t)mp_q + 1) >> 1);
    out[0] = mg;
    out[1] = mp;

    if (print_en != 0u) {
        uint8_t sh_acc = (a >= 3u) ? (uint8_t)(a - 3u) : 0u;
        int32_t acc = (int32_t)PHY_REG_READ(0x60006164u) >> sh_acc;
        phy_printf("%d, %d-%d, ", acc, mg, mp);
    }
}

void rxiq_cover_mg_mp(uint8_t a, int8_t *out_g, int8_t *out_p, uint8_t print_en)
{
    uint16_t est_len = (uint16_t)(1u << a);
    int8_t cur_g = 0;
    int8_t cur_p = 0;

    for (uint8_t iter = 2u; iter > 0u; iter--) {
        int8_t mis[2] = { 0, 0 };
        int8_t corr = (int8_t)(((int16_t)cur_p * (int16_t)cur_p + 128) >> 8);
        int8_t reg_g = (int8_t)(cur_g - corr);
        cur_g = rxiq_set_reg(reg_g, 1);
        cur_p = rxiq_set_reg(cur_p, 0);

        g_phyFuns->iq_est_enable(1, est_len);
        rxiq_get_mis(a, mis, print_en);
        cur_g = (int8_t)(cur_g + corr + mis[0]);
        cur_p = (int8_t)(cur_p - mis[1]);
        g_phyFuns->iq_est_disable();
    }

    if (cur_g < -31) {
        cur_g = -31;
    } else if (cur_g > 31) {
        cur_g = 31;
    }
    if (cur_p < -31) {
        cur_p = -31;
    } else if (cur_p > 31) {
        cur_p = 31;
    }

    rxiq_set_reg(cur_g, 1);
    rxiq_set_reg(cur_p, 0);
    *out_g = cur_g;
    *out_p = cur_p;
}

void rfcal_rxiq(uint8_t a, int16_t b, uint8_t c, int8_t *d, uint8_t e)
{
    int8_t g_val = 0;
    int8_t p_val = 0;

    PHY_REG_SET_BITS(0x6000607cu, 0x08000000u);
    PHY_REG_CLR_BITS(0x6000607cu, 0x10000000u);

    start_tx_tone_step(1, b, c, 0, 0, 0);
    rxiq_cover_mg_mp(a, &g_val, &p_val, e);
    stop_tx_tone(1);

    d[0] = g_val;
    d[1] = p_val;
}

uint16_t get_rfcal_rxiq_data(int16_t freq, uint8_t gain, uint8_t print_en)
{
    int8_t iq[2] = { 0, 0 };
    int8_t prev0 = 0;
    int8_t prev1 = 0;
    int16_t sum0 = 0;
    int16_t sum1 = 0;
    int8_t avg0;
    int8_t avg1;

    for (int i = 0; i < 4; i++) {
        rfcal_rxiq(14, freq, gain, iq, print_en);
        if (print_en != 0u) {
            phy_printf("%d_%d_%d\n", i, (int)iq[0], (int)iq[1]);
        }

        if (i != 0 &&
            g_phyFuns->abs_temp((int32_t)prev0 - (int32_t)iq[0]) < 2 &&
            g_phyFuns->abs_temp((int32_t)prev1 - (int32_t)iq[1]) < 2) {
            avg0 = (int8_t)(((int32_t)iq[0] + (int32_t)prev0 + 1) >> 1);
            avg1 = (int8_t)(((int32_t)iq[1] + (int32_t)prev1 + 1) >> 1);
            goto clamp_pack;
        }

        prev0 = iq[0];
        prev1 = iq[1];
        sum0 = (int16_t)(sum0 + iq[0]);
        sum1 = (int16_t)(sum1 + iq[1]);
    }

    avg0 = (int8_t)((sum0 + 2) >> 2);
    avg1 = (int8_t)((sum1 + 2) >> 2);

clamp_pack:
    if (avg0 < -31) {
        avg0 = -31;
    } else if (avg0 > 31) {
        avg0 = 31;
    }
    if (avg1 < -31) {
        avg1 = -31;
    } else if (avg1 > 31) {
        avg1 = 31;
    }

    return (uint16_t)((((uint32_t)(uint8_t)avg0 & 0x3fu) << 6) |
                      ((uint32_t)(uint8_t)avg1 & 0x3fu));
}

void pbus_rx_dco_cal(uint16_t a, void *b, uint16_t c, uint8_t d, uint8_t e)
{
    int16_t *dco = (int16_t *)b;
    uint16_t r = g_phyFuns->pbus_rd(1, 2);

    uint8_t cgain_popcnt = 0;
    for (uint8_t m = (uint8_t)(r & 0x30u); m != 0u; m >>= 1) {
        cgain_popcnt = (uint8_t)(cgain_popcnt + (m & 1u));
    }
    uint8_t fgain_popcnt = 0;
    for (uint8_t m = (uint8_t)(r & 0x0fu); m != 0u; m >>= 1) {
        fgain_popcnt = (uint8_t)(fgain_popcnt + (m & 1u));
    }
    uint8_t popcnt = (uint8_t)(cgain_popcnt + fgain_popcnt);

    uint8_t coarse_idx = (uint8_t)((r >> 6) & 0xffu);
    if (coarse_idx >= 6u) {
        coarse_idx = 5u;
    }
    g_phyFuns->pbus_force_test(2, 2, 0x100);
    g_phyFuns->pbus_force_test(3, 2, 0x100);

    int32_t thresh = (popcnt < 3u) ? 5 : 15;
    uint8_t sh2 = (uint8_t)(((fgain_popcnt == 0u) ? 4u : (uint8_t)(fgain_popcnt + 5u)) + 2u);
    int32_t thresh2 = (popcnt >= 4u) ? 5 : 2;
    uint8_t sh1 = (uint8_t)(popcnt + 6u);

    for (uint8_t stage = 0; stage < 2u; stage++) {
        int16_t dc_i;
        int16_t dc_q;
        uint8_t max_iter;

        if (stage == 0u) {
            dc_i = (int16_t)(dco[0] * 2);
            dc_q = (int16_t)(dco[1] * 2);
            max_iter = 12u;
        } else {
            dc_i = 0x200;
            dc_q = 0x200;
            max_iter = 4u;
            thresh = thresh2;
        }

        int32_t prev_i = 0;
        int32_t prev_q = 0;
        uint8_t iter;

        for (iter = 0; iter < max_iter; iter++) {
            dco[0] = (int16_t)((dc_i + 1) >> 1);
            dco[1] = (int16_t)((dc_q + 1) >> 1);
            g_phyFuns->pbus_force_test(2, (uint8_t)(stage + 1u), (uint16_t)dco[0]);
            g_phyFuns->pbus_force_test(3, (uint8_t)(stage + 1u), (uint16_t)dco[1]);
            ets_delay_us(c);

            int32_t est[3] = { 0, 0, 0 };
            g_phyFuns->dc_iq_est(1, a, est);

            if (e != 0u) {
                phy_printf(" (%d,%d) ", dco[0], dco[1]);
                phy_printf("%d,%d ", est[0], est[1]);
            }

            if (g_phyFuns->abs_temp(est[0]) <= thresh &&
                g_phyFuns->abs_temp(est[1]) <= thresh) {
                break;
            }

            if (iter == 0u) {
                prev_i = est[0];
                prev_q = est[1];
            }

            if (stage == 0u) {
                uint8_t s = sh1;
                if (g_phyFuns->abs_temp(est[0]) > thresh) {
                    if (g_phyFuns->abs_temp(est[0] - prev_i) >
                        g_phyFuns->abs_temp((est[0] * 3) / 2)) {
                        s = (uint8_t)(popcnt + 7u);
                    }
                    dc_i = (int16_t)(dc_i - (((int32_t)dco_gain_coarse[coarse_idx] * est[0] * 6) >> (s + 2u)));
                }
                if (g_phyFuns->abs_temp(est[1]) > thresh) {
                    if (g_phyFuns->abs_temp(est[1] - prev_q) >
                        g_phyFuns->abs_temp((est[1] * 3) / 2)) {
                        s = (uint8_t)(s + 1u);
                    }
                    dc_q = (int16_t)(dc_q - (((int32_t)dco_gain_coarse[coarse_idx] * est[1] * 6) >> (s + 2u)));
                }
            } else {
                if (g_phyFuns->abs_temp(est[0]) > thresh) {
                    dc_i = (int16_t)(dc_i - ((280 * est[0]) >> sh2));
                }
                if (g_phyFuns->abs_temp(est[1]) > thresh) {
                    dc_q = (int16_t)(dc_q - ((280 * est[1]) >> sh2));
                }
            }

            if (dc_i > 0x3fe) {
                dc_i = 0x3fe;
            } else if (dc_i < 0) {
                dc_i = 0;
            }
            if (dc_q > 0x3fe) {
                dc_q = 0x3fe;
            } else if (dc_q < 0) {
                dc_q = 0;
            }

            prev_i = est[0];
            prev_q = est[1];
        }

        if (d != 0u) {
            phy_printf("stage %d: CGAIN=%d FGAIN=%d, (%d,%d) %d; ",
                       (int)(stage + 1u), popcnt, coarse_idx,
                       dco[0], dco[1], iter);
        }
        if (e != 0u) {
            phy_printf("\n");
        }

        dco += 2;
    }

    if (d != 0u) {
        phy_printf("\n");
    }
}

void rxdc_est_min(uint16_t a, uint8_t b, uint32_t *c)
{
    (void)b;
    int32_t *out = (int32_t *)c;
    int32_t best_max = 100;

    for (uint8_t i = 0; i < 8u; i++) {
        int32_t est[3] = { 0, 0, 0 };
        g_phyFuns->dc_iq_est(1, a, est);

        if (est[2] < best_max &&
            (phy_param.rx_cal_2e0 == 0u || phy_param.rx_cal_2da != 1u)) {
            out[0] = est[0];
            out[1] = est[1];
            out[2] = est[2];
            best_max = est[2];
        }

        if ((best_max <= 47 && i >= 2u) || best_max <= 35) {
            return;
        }
    }

    out[2] = 56;
    out[0] = 0;
    out[1] = 0;
}

void pbus_rx_dco_cal_1step(uint8_t a, uint8_t mode, uint16_t cycles,
                           int16_t *rx_dc, int32_t *est, uint8_t *flag_out)
{
    uint8_t mode_flag = (mode == 1u) ? 1u : 0u;
    uint8_t max_iter = (mode == 1u) ? 8u : 16u;

    uint16_t r1 = g_phyFuns->pbus_rd(1, 2);
    uint16_t r0 = g_phyFuns->pbus_rd(0, 1);

    uint8_t popcnt = 0;
    for (int bit = 0; bit < 6; bit++) {
        popcnt = (uint8_t)(popcnt + ((r1 >> bit) & 1u));
    }

    uint8_t thresh;
    if (mode == 1u) {
        thresh = (popcnt < 3u) ? popcnt : (uint8_t)(popcnt - 1u);
    } else {
        thresh = (a != 0u) ? 10u : 1u;
    }

    *flag_out = 0u;
    int32_t max_val = 0;

    for (int8_t iter = 0; iter < (int8_t)max_iter; iter++) {
        g_phyFuns->pbus_force_test(2, (uint8_t)(mode_flag + 1u), (uint16_t)rx_dc[0]);
        g_phyFuns->pbus_force_test(3, (uint8_t)(mode_flag + 1u), (uint16_t)rx_dc[1]);

        uint8_t sh;
        int32_t est1[3] = { 0, 0, 0 };
        int32_t est2[3] = { 0, 0, 0 };
        if (mode == 1u) {
            ets_delay_us(10);
            rxdc_est_min(cycles, 1, (uint32_t *)est);
            max_val = est[2];
            sh = (popcnt < 2u) ? 0u : (uint8_t)(popcnt - 1u);
        } else {
            g_phyFuns->pbus_force_test(1, 2, 0);
            ets_delay_us(10);
            rxdc_est_min(cycles, 1, (uint32_t *)est1);

            g_phyFuns->pbus_force_test(1, 2, 32);
            ets_delay_us(10);
            rxdc_est_min(cycles, 1, (uint32_t *)est2);

            est[0] = est2[0] - est1[0];
            est[1] = est2[1] - est1[1];
            max_val = (est1[2] > est2[2]) ? est1[2] : est2[2];

            if (a != 0u) {
                sh = 3u;
            } else {
                int32_t av = g_phyFuns->abs_temp(est[0]);
                sh = (av < 5) ? 1u : a;
            }
        }

        int32_t thresh_i = (int32_t)(int8_t)thresh;
        int16_t di = 0;
        if (g_phyFuns->abs_temp(est[0]) >= thresh_i) {
            di = (int16_t)(est[0] >> sh);
        }

        int16_t dq;
        if (g_phyFuns->abs_temp(est[1]) >= thresh_i) {
            dq = (int16_t)(est[1] >> sh);
        } else {
            dq = 0;
        }

        if (di == 0) {
            int32_t av = g_phyFuns->abs_temp(est1[0]);
            if (av <= 49) {
                di = (est[0] >= 1) ? 1 : ((est[0] != 0) ? -1 : 0);
            } else {
                di = (int16_t)(est1[0] >> sh);
            }
        }
        if (dq == 0) {
            int32_t av = g_phyFuns->abs_temp(est1[1]);
            if (av <= 49) {
                dq = (est[1] >= 1) ? 1 : ((est[1] != 0) ? -1 : 0);
            } else {
                dq = (int16_t)(est1[1] >> sh);
            }
        }

        if (max_val > 44 && mode != 1u) {
            di = 0;
            dq = 0;
        }
        if (r0 > 0x1b4u && mode != 1u) {
            di = (int16_t)g_phyFuns->get_data_sat((int32_t)di, 5, -5);
            dq = (int16_t)g_phyFuns->get_data_sat((int32_t)dq, 5, -5);
        }

        if (g_phyFuns->abs_temp(est[0]) <= 4 &&
            g_phyFuns->abs_temp(est[1]) <= 4 &&
            max_val <= 45) {
            *flag_out = 1u;
            break;
        }

        int16_t next_i = rx_dc[0];
        int16_t next_q = rx_dc[1];
        if (g_phyFuns->abs_temp(est[0]) > 4) {
            next_i = (int16_t)(rx_dc[0] - di);
        }
        if (g_phyFuns->abs_temp(est[1]) > 4) {
            next_q = (int16_t)(rx_dc[1] - dq);
        }

        if (next_i > 0x1ff) {
            next_i = 0x1ff;
        } else if (next_i < 0) {
            next_i = 0;
        }
        if (next_q > 0x1ff) {
            next_q = 0x1ff;
        } else if (next_q < 0) {
            next_q = 0;
        }
        rx_dc[0] = next_i;
        rx_dc[1] = next_q;
    }

    if (rx_dc[0] < 0) {
        rx_dc[0] = 0;
    } else if (rx_dc[0] > 0x1ff) {
        rx_dc[0] = 0x1ff;
    }
    if (rx_dc[1] < 0) {
        rx_dc[1] = 0;
    } else if (rx_dc[1] > 0x1ff) {
        rx_dc[1] = 0x1ff;
    }

    g_phyFuns->pbus_force_test(2, (uint8_t)(mode_flag + 1u), (uint16_t)rx_dc[0]);
    g_phyFuns->pbus_force_test(3, (uint8_t)(mode_flag + 1u), (uint16_t)rx_dc[1]);
}

void set_rx_gain_cal_iq(uint8_t a, int16_t b, uint16_t *c, uint8_t d)
{
    uint8_t iq_mask[7];
    uint8_t iq_gain[5];
    memcpy(iq_mask, s_rx_cal_iq_mask, sizeof(iq_mask));
    memcpy(iq_gain, s_rx_cal_iq_gain, sizeof(iq_gain));

    uint8_t saved_103 = 0;
    if (a != 0u) {
        saved_103 = g_phyFuns->i2c_readReg_Mask(103, 0, 3, 2, 2);
        g_phyFuns->i2c_writeReg_Mask(103, 0, 3, 2, 2, 0);
    }

    g_phyFuns->loopback_mode_en(1);
    g_phyFuns->set_rxclk_en(1);
    g_phyFuns->set_txclk_en(1);

    PHY_REG_SET_BITS(0x6000607cu, 0x08000000u);
    PHY_REG_CLR_BITS(0x6000607cu, 0x10000000u);
    PHY_REG_CLR_BITS(0x6000607cu, 0x00001000u);

    uint16_t tx_iq = phy_param.rx_cal_iq[0];
    int8_t tx_i = (int8_t)((tx_iq >> 6) & 0x1fu);
    if (tx_i > 15) {
        tx_i = (int8_t)(tx_i - 32);
    }
    int8_t tx_q = (int8_t)(tx_iq & 0x3fu);
    if (tx_q > 31) {
        tx_q = (int8_t)(tx_q - 64);
    }
    txiq_set_reg(tx_i, 1);
    txiq_set_reg(tx_q, 0);

    uint16_t dco[4] = { 0x100, 0x100, 0x100, 0x100 };
    for (int step = 0; step < 2; step++) {
        uint8_t rx_gain = (uint8_t)(iq_gain[step] + 128u);
        int8_t mask_idx = (int8_t)(step + 2);
        uint8_t lna = 0u;
        uint8_t atten = 24u;

        for (int tries = 4; tries > 0; tries--) {
            lna = iq_mask[mask_idx];
            g_phyFuns->set_loopback_gain(lna, 0x104, rx_gain);

            pbus_rx_dco_cal(4000u, dco, 10u, 0u, 0u);
            g_phyFuns->pbus_force_test(1, 1, 0x1f1);
            g_phyFuns->pbus_force_test(1, 1, 0x1f9);

            start_tx_tone_step(1, b, atten, 0, 0, 0);
            g_phyFuns->iq_est_enable(1, 0x3ff);

            int32_t total_pwr = (int32_t)PHY_REG_READ(0x60006164u) >> 7;
            if (d != 0u) {
                uint16_t rftx = g_phyFuns->pbus_rd(5, 1);
                uint16_t rfrx = g_phyFuns->pbus_rd(1, 2);
                int32_t dc_i = (int32_t)PHY_REG_READ(0x6000615cu) >> 16;
                int32_t dc_q = (int32_t)PHY_REG_READ(0x60006160u) >> 16;
                phy_printf("total_pwr=%ld, min=%ld, max=%ld, rftx=0x%x, bb=0x%x, att=%d, dc_i=%d, dc_q=%d\n",
                           (long)total_pwr, 0x4000L, 0x20000L, rftx, rfrx, atten, dc_i, dc_q);
            }

            g_phyFuns->iq_est_disable();
            stop_tx_tone(1);

            if (total_pwr > 0x20000) {
                if (mask_idx < 6) {
                    mask_idx++;
                } else {
                    atten = (uint8_t)(atten + 20u);
                }
            } else if (total_pwr <= 0x3fff) {
                if (mask_idx > 0) {
                    mask_idx--;
                } else {
                    atten = (uint8_t)((atten >= 20u) ? (atten - 20u) : 0u);
                }
            } else {
                break;
            }
            if (atten > 120u) {
                atten = 120u;
            }
        }

        if (d != 0u) {
            phy_printf("rxiq: rftx=0x%x, rfrx=x%x, att=%d, bb=0x%x, %d, %d\n",
                       lna, 0x104, atten, rx_gain, step, 2);
        }

        c[step] = get_rfcal_rxiq_data(b, atten, d);
    }

    if (a != 0u) {
        g_phyFuns->i2c_writeReg_Mask(103, 0, 3, 2, 2, saved_103);
    }

    g_phyFuns->loopback_mode_en(0);
    PHY_REG_SET_BITS(0x6000607cu, 0x10000000u);
    PHY_REG_SET_BITS(0x6000607cu, 0x00001000u);
}

void rx_chan_dc_sort(void *a, void *b)
{
    uint32_t *dc_tbl = (uint32_t *)a;
    const uint8_t *flags = (const uint8_t *)b;

    uint8_t ones = 0;
    for (int i = 0; i < 14; i++) {
        if (flags[i] == 1u) {
            ones++;
        }
    }
    uint8_t target = (ones != 0u) ? 1u : 2u;

    for (uint8_t i = 0; i < 14u; i++) {
        if (flags[i] == 1u) {
            continue;
        }
        uint8_t best_j = i;
        uint8_t best_d = 20u;
        for (uint8_t j = 0; j < 14u; j++) {
            if (flags[j] != target) {
                continue;
            }
            uint8_t dist = (uint8_t)g_phyFuns->abs_temp((int32_t)i - (int32_t)j);
            if (dist < best_d) {
                best_j = j;
                best_d = dist;
            }
        }
        uint32_t src = dc_tbl[best_j];
        dc_tbl[i] = ((src >> 16) << 16) | (src & 0x1ffu);
    }
}

void set_rx_gain_cal_dc(uint8_t a, uint8_t b, uint8_t c,
                        const uint8_t *c_tbl, uint32_t *stage0_mem,
                        uint32_t *stage1_mem, uint32_t *stage2_mem,
                        uint8_t f_len, uint8_t i_val)
{
    uint16_t d_tbl[5];
    uint16_t rx_dc[2] = { 0x100, 0x100 };
    int32_t est[3] = { 0, 0, 0 };
    uint8_t flags[14];

    memcpy(d_tbl, s_rx_cal_dc_d, sizeof(d_tbl));
    memset(flags, 0, sizeof(flags));

    g_phyFuns->set_rxclk_en(1);
    g_phyFuns->set_txclk_en(1);
    chip_v7_set_chan_ana(14);

    uint8_t saved_103 = 0;
    if (a != 0u) {
        saved_103 = g_phyFuns->i2c_readReg_Mask(103, 0, 3, 2, 2);
        g_phyFuns->i2c_writeReg_Mask(103, 0, 3, 2, 2, 0);
    }

    uint8_t base_k = (a == 0u) ? 9u : 0u;
    uint8_t end_k = (f_len > 0u) ? (uint8_t)(f_len - 1u) : 0u;

    for (uint8_t stage = b; stage < c; stage++) {
        uint8_t outer_n;
        uint8_t inner_n;

        if (stage == 0u) {
            inner_n = f_len;
            rx_dc[0] = 0x100;
            rx_dc[1] = 0x100;
            outer_n = 1u;
        } else if (stage == 1u) {
            inner_n = (i_val <= 5u) ? i_val : 5u;
            rx_dc[0] = 0x100;
            rx_dc[1] = 0x100;
            outer_n = 1u;
        } else {
            inner_n = 1u;
            outer_n = (stage == 2u) ? 7u : 1u;
        }

        uint8_t idx0 = base_k;
        uint8_t idx1 = 0u;
        uint8_t idx2 = 0u;

        for (uint8_t o = 0; o < outer_n; o++) {
            if (stage == 2u) {
                chip_v7_set_chan_ana((uint8_t)((o + 1u) * 2u));
                if (a != 0u) {
                    g_phyFuns->i2c_writeReg_Mask(103, 0, 3, 2, 2, 2);
                }
            }

            for (uint8_t in = 0; in < inner_n; in++) {
                uint16_t rx_gain;
                if (stage == 0u) {
                    rx_gain = (uint16_t)((uint32_t)c_tbl[in] << 8);
                } else if (stage == 1u) {
                    rx_gain = (uint16_t)(((uint32_t)d_tbl[in] << 3) | ((uint32_t)c_tbl[2] << 8));
                } else {
                    rx_gain = (uint16_t)((uint32_t)c_tbl[end_k] << 8);
                }

                g_phyFuns->pbus_set_rxgain(rx_gain);

                if (stage == 1u) {
                    uint32_t w = stage0_mem[11];
                    g_phyFuns->pbus_force_test(2, 1, (uint16_t)(w >> 16));
                    g_phyFuns->pbus_force_test(3, 1, (uint16_t)(w & 0xffffu));
                } else if (stage == 2u) {
                    uint32_t w1 = stage1_mem[1];
                    g_phyFuns->pbus_force_test(2, 2, (uint16_t)(w1 >> 16));
                    g_phyFuns->pbus_force_test(3, 2, (uint16_t)(w1 & 0xffffu));
                    uint32_t w0 = stage0_mem[11];
                    rx_dc[0] = (uint16_t)(w0 >> 16);
                    rx_dc[1] = (uint16_t)(w0 & 0xffffu);
                } else {
                    g_phyFuns->pbus_force_test(2, 2, 0x100);
                    g_phyFuns->pbus_force_test(3, 2, 0x100);
                }

                pbus_rx_dco_cal_1step(a, stage, 0x800u, (int16_t *)rx_dc,
                                      est, &flags[idx2 * 2u]);

                uint32_t packed = ((uint32_t)(uint16_t)rx_dc[0] << 16) |
                                  (uint32_t)(uint16_t)rx_dc[1];
                if (stage == 1u) {
                    stage1_mem[idx1++] = packed;
                } else if (stage == 0u) {
                    stage0_mem[idx0++] = packed;
                } else {
                    stage2_mem[idx2 * 2u] = packed;
                    stage2_mem[idx2 * 2u + 1u] = packed;
                    flags[idx2 * 2u + 1u] = flags[idx2 * 2u];
                    idx2++;
                }
            }
        }
    }

    if (a == 0u) {
        rx_chan_dc_sort((void *)stage2_mem, flags);
    } else {
        g_phyFuns->i2c_writeReg_Mask(103, 0, 3, 2, 2, saved_103);
    }

    g_phyFuns->set_rxclk_en(0);
    g_phyFuns->set_txclk_en(0);
}

IRAM_ATTR int32_t spur_coef_cfg_new(uint8_t chan, int8_t bw, uint8_t a, uint8_t b,
                                    uint16_t c, uint16_t d, uint8_t e)
{
    uint8_t bw_mhz = (bw >= 2) ? 20u : 10u;
    uint16_t freq = g_phyFuns->chan_to_freq((int8_t)chan);

    uint8_t coef_a;
    if (b == 0u) {
        coef_a = 40u;
    } else if (b == 1u) {
        coef_a = 26u;
    } else if (b == 2u) {
        coef_a = 24u;
    } else {
        coef_a = 40u;
    }

    if (a != 0u || (phy_param.enable_usb != 0u && phy_param.rx_cal_2d7 > 10u)) {
        uint8_t arg2 = (phy_param.enable_usb != 0u) ? 48u : coef_a;
        int32_t spur = g_phyFuns->spur_cal(freq, bw_mhz, arg2, 1u);
        int16_t tone_coef = (int16_t)((spur << 10) / 25);
        g_phyFuns->spur_reg_write_one_tone(0, (uint16_t)tone_coef);
    } else {
        PHY_REG_CLR_BITS(0x6001d014u, 0x00002000u);
    }

    if (c != 0u) {
        int32_t spur = g_phyFuns->spur_cal(freq, bw_mhz, d, e);
        uint8_t bit_en = (chan >= 1u && chan <= 14u)
                         ? (uint8_t)((c >> 14) & ((uint32_t)c >> (chan - 1u)) & 1u)
                         : 0u;
        int16_t tone_coef = (spur != 0 && bit_en != 0u) ? (int16_t)((spur << 10) / 25) : 0;
        g_phyFuns->spur_reg_write_one_tone(1, (uint16_t)tone_coef);
    } else {
        PHY_REG_CLR_BITS(0x6001d018u, 0x00002000u);
    }

    if (freq != 0u) {
        uint32_t shift = (PHY_REG_READ(0x6001cc48u) >> 24) & 0x1fu;
        uint32_t val = (80u << shift) / (uint32_t)freq;
        PHY_REG_CLR_SET_BITS(0x6001cc48u, 0x00ffffffu, val & 0x00ffffffu);
    }
    return 0;
}

void rfrx_sat_rst(uint8_t a)
{
    PHY_REG_WRITE(0x6001c068u, 0x404u);
    if (a != 0u) {
        PHY_REG_SET_BITS(0x6001c05cu, 0xd1080000u);
        PHY_REG_CLR_SET_BITS(0x6001c05cu, 0x0007ffffu, 0x00000800u);
    } else {
        PHY_REG_CLR_BITS(0x6001c05cu, ~0x2ef7ffffu);
        PHY_REG_CLR_SET_BITS(0x6001c05cu, 0x0007ffffu, 0x00000400u);
    }
}

uint8_t get_rfrx_sat(void)
{
    uint8_t cnt = 0;
    for (int i = 0; i < 100; i++) {
        uint32_t v = (PHY_REG_READ(0x6001c08cu) >> 12) & 0x7fu;
        if (v == 49u) {
            cnt++;
        }
    }
    return cnt;
}

void rfrx_sat_check(uint8_t print_en)
{
    uint8_t gains[4];
    memcpy(gains, s_rfrx_sat_gains, sizeof(gains));

    chip_v7_set_chan(14, 0);

    uint8_t r0 = g_phyFuns->i2c_readReg_Mask(107, 0, 7, 3, 0);
    uint8_t r1 = g_phyFuns->i2c_readReg_Mask(107, 0, 7, 7, 4);
    uint8_t r2 = g_phyFuns->i2c_readReg_Mask(107, 0, 8, 3, 0);
    uint8_t r3 = g_phyFuns->i2c_readReg_Mask(107, 0, 3, 3, 0);
    uint8_t r4 = g_phyFuns->i2c_readReg_Mask(107, 0, 5, 3, 0);

    g_phyFuns->i2c_writeReg_Mask(107, 0, 7, 3, 0, 0);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 7, 7, 4, 0);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 8, 3, 0, 0);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 3, 3, 0, 0);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 5, 3, 0, 0);

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->loopback_mode_en(1);
    rfrx_sat_rst(0);
    g_phyFuns->set_loopback_gain(0, 0x1d0, 0);
    g_phyFuns->pbus_force_test(1, 1, 0);
    g_phyFuns->pbus_force_test(1, 1, 0x1f9);

    uint16_t dco_buf[4] = { 0, 0, 0, 0 };
    pbus_rx_dco_cal(4000u, dco_buf, 10u, 0u, 0u);
    g_phyFuns->i2c_writeReg_Mask(100, 1, 8, 2, 0, 0);

    uint16_t atten = 0;
    int iter = 0;
    int32_t est[3] = { 0, 0, 0 };

    while (1) {
        start_tx_tone_step(1, 64, (uint8_t)atten, 0, 0, 0);
        g_phyFuns->dc_iq_est(1, 0x400, est);

        if (print_en != 0u) {
            phy_printf("%d, atten=%d, %d, %d %d\n", iter, atten, est[0], est[1], est[2]);
        }

        if ((uint32_t)(est[2] - 33) < 3u) {
            break;
        }
        int32_t new_att = (int32_t)atten + (est[2] - 34) * 4;
        if (new_att < 120) {
            new_att = 120;
        }
        atten = (uint16_t)new_att;
        iter++;
        if (iter == 20) {
            break;
        }
    }

    uint16_t base_atten = atten;
    uint16_t high_atten = (uint16_t)(atten + 8u);
    uint8_t dac_idx = 20u;

    while (1) {
        g_phyFuns->i2c_writeReg_Mask(100, 1, 8, 7, 3, dac_idx);
        ets_delay_us(10);

        int16_t att_cur = (int16_t)high_atten;
        uint8_t a_clamped = 0u;
        uint8_t sat_sum = 0;
        for (int k = 0; k < 4; k++) {
            a_clamped = (uint8_t)((att_cur > 127) ? 127 : ((att_cur < 0) ? 0 : att_cur));
            start_tx_tone_step(1, 64, a_clamped, 0, 0, 0);
            ets_delay_us(1);
            (void)get_rfrx_sat();
            gains[k] = get_rfrx_sat();
            if (gains[0] != 0u) {
                break;
            }
            att_cur = (int16_t)(att_cur - 8);
        }
        start_tx_tone_step(0, 64, a_clamped, 0, 0, 0);

        sat_sum = 0;
        for (int k = 0; k < 4; k++) {
            if (gains[k] != 0u) {
                sat_sum++;
            }
        }

        if (print_en != 0u) {
            phy_printf("dac=%d, atten=%d, sat=%d, %d, %d %d, num=%d\n",
                       dac_idx, (int)a_clamped,
                       gains[0], gains[1], gains[2], gains[3], sat_sum);
        }

        if (sat_sum < 3u) {
            break;
        }
        dac_idx--;
        if (dac_idx == 0u) {
            break;
        }
    }

    g_phyFuns->i2c_writeReg_Mask(100, 1, 8, 7, 3, dac_idx);
    rfrx_sat_rst(1);
    g_phyFuns->loopback_mode_en(0);
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();

    g_phyFuns->i2c_writeReg_Mask(107, 0, 7, 3, 0, r0);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 7, 7, 4, r1);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 8, 3, 0, r2);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 3, 3, 0, r3);
    g_phyFuns->i2c_writeReg_Mask(107, 0, 5, 3, 0, r4);
    (void)base_atten;
}

void rom_noise_check_loop(uint8_t a, uint8_t b)
{
    PHY_REG_CLR_BITS(0x6001d044u, 0x00000001u);
    PHY_REG_SET_BITS(0x6001d050u, 0x00000001u);
    PHY_REG_SET_BITS(0x6001c018u, 0x08000000u);
    PHY_REG_CLR_BITS(0x6001c018u, 0x08000000u);

    uint32_t raw = PHY_REG_READ(0x6001c050u) & 0x3ffu;
    int16_t nf = (int16_t)((int32_t)raw - 1024);
    int16_t prev = (int16_t)phy_param.rx_cal_1f8;
    phy_param.rx_cal_val_ac = (uint16_t)nf;

    if (a == 255u) {
        phy_printf("noise value: %d, %d, %d\n", nf, prev, phy_param.noisefloor_164);
    }

    if ((uint16_t)(raw - 621u) <= 62u) {
        int32_t lim = (nf >= -351) ? -352 : ((nf > -392) ? nf : -392);
        if (prev < lim) {
            int32_t avg = lim + (prev * 3);
            if (avg >= 2) {
                avg -= 2;
            } else {
                avg += 1;
            }
            phy_param.rx_cal_1f8 = (uint16_t)(avg >> 2);
        } else if (prev <= lim) {
            /* keep */
        } else if (lim >= prev - 16) {
            int32_t avg = (lim * 3) + prev;
            if (avg >= 2) {
                avg -= 2;
            } else {
                avg += 1;
            }
            phy_param.rx_cal_1f8 = (uint16_t)(avg >> 2);
        } else {
            phy_param.rx_cal_1f8 = (uint16_t)(prev - 12);
        }
    }

    int16_t old_nf = phy_param.noisefloor_164;
    uint8_t changed = 0;
    if (phy_param.rx_cal_flag_ab != 0u) {
        int16_t cur = (int16_t)phy_param.rx_cal_1f8;
        if (cur < -383) {
            phy_param.noisefloor_164 = cur;
        } else {
            int32_t d = (int32_t)cur - 384;
            phy_param.noisefloor_164 = (int16_t)((d + ((d < 0) ? 1 : 0)) >> 1);
        }
        changed = 1;
    } else {
        int16_t cur = (int16_t)phy_param.rx_cal_1f8;
        if (cur > old_nf + 4 || cur < old_nf - 4) {
            phy_param.noisefloor_164 = cur;
            changed = 1;
        }
    }

    if (b != 0u && changed != 0u) {
        uint8_t ret = g_phyFuns->set_noise_floor(phy_param.noisefloor_164);
        if (ret == 255u) {
            phy_printf("rx noise set : old=%d, new=%d\n", old_nf, phy_param.noisefloor_164);
        }
    }

    PHY_REG_SET_BITS(0x6001d044u, 0x00000001u);
}

void phy_2448m_spur_pwr(uint8_t a)
{
    uint32_t t0 = PHY_REG_READ(0x60035000u);

    chip_v7_set_chan(7, 0);
    phy_set_freq(2443, 0);
    g_phyFuns->rx_gain_force(1, 54);

    start_tx_tone_step(1, 128, 0, 0, 0, 0);

    uint8_t k = 0;
    int32_t best_sig = 0;
    int32_t best = 0;

    for (k = 0; k < 10u; k++) {
        g_phyFuns->iq_est_enable(1, 0xfff);

        int32_t r0 = (int32_t)PHY_REG_READ(0x60006148u);
        int32_t r1 = (int32_t)PHY_REG_READ(0x6000614cu);
        int32_t r2 = (int32_t)PHY_REG_READ(0x60006150u);
        int32_t r3 = (int32_t)PHY_REG_READ(0x60006154u);

        int64_t ip = (int64_t)r0 + (int64_t)r3;
        int64_t qm = (int64_t)r1 - (int64_t)r2;
        int64_t pwr = ip * ip + qm * qm;

        int32_t db1 = g_phyFuns->linear_to_db((int32_t)(pwr >> 38), 0);
        int32_t db2 = g_phyFuns->linear_to_db((int32_t)PHY_REG_READ(0x60006164u) >> 9, 0);
        int32_t val = (db2 + 8) >> 4;

        g_phyFuns->iq_est_disable();

        if (k == 0u || (uint32_t)val < (uint32_t)best) {
            best_sig = (db1 + 8) >> 4;
            best = val;
        }
        if ((uint32_t)best <= 24u) {
            break;
        }
    }

    start_tx_tone_step(0, 128, 0, 0, 0, 0);
    g_phyFuns->rx_gain_force(0, 54);

    phy_param.raw[0x2d7] = (uint8_t)best_sig;
    phy_param.raw[0x2d8] = (uint8_t)best;

    if (a != 0u) {
        phy_printf("i=%d,%d,%d,%d\n", k, (int32_t)(PHY_REG_READ(0x60035000u) - t0),
                   best_sig, best);
    }
}

void phy_check_rx_sat(void)
{
    uint16_t dco[4];
    memcpy(dco, s_rx_sat_dco, sizeof(dco));

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_set_dco(dco);
    phy_force_rx_gain_trig();
    ets_delay_us(5);

    uint16_t sat_cnt = 0;
    for (int i = 0; i < 100; i++) {
        if (((PHY_REG_READ(0x6001c08cu) >> 12) & 0x7fu) <= 69u) {
            sat_cnt++;
        }
    }

    if (sat_cnt != 0u) {
        phy_param.rx_cal_2da = 1u;
    }

    g_phyFuns->pbus_workmode();
}

/* ==========================================================================
 * 7. TX DC / IQ / Cap / Power Control Calibration (from phy_tx_cal.o)
 * ========================================================================== */

static DRAM_ATTR const uint8_t s_tx_cal_chans[3] = { 1, 6, 11 };

void txdc_cal_v70(int16_t *out)
{
    g_phyFuns->pbus_force_test(2, 2, 0x100);
    g_phyFuns->pbus_force_test(3, 2, 0x100);

    for (uint8_t stage = 1u; stage < 3u; stage++) {
        int16_t cur_i = 0x100;
        int16_t cur_q = 0x100;
        int16_t acc_i = 0;
        int16_t acc_q = 0;
        int16_t step = 124;

        for (uint8_t iter = 0; iter < 12u; iter++) {
            g_phyFuns->pbus_force_test(3, stage, (uint16_t)cur_q);
            g_phyFuns->pbus_force_test(2, stage, (uint16_t)cur_i);
            ets_delay_us(2);

            PHY_REG_CLR_SET_BITS(0x6000e04cu, 0x00ffffffu, 0x00113cf1u);
            PHY_REG_CLR_SET_BITS(0x6000e04cu, 0x00ffffffu, 0x00113cf3u);
            while ((PHY_REG_READ(0x6000e04cu) & 0x01000000u) == 0u) {
            }

            uint32_t res = PHY_REG_READ(0x6000e04cu);
            if ((int32_t)res < 0) {
                cur_i = (int16_t)(cur_i - step);
                if (cur_i < 0) {
                    cur_i = 0;
                }
            } else {
                cur_i = (int16_t)(cur_i + step);
                if (cur_i > 0x1ff) {
                    cur_i = 0x1ff;
                }
            }

            if ((res & 0x40000000u) != 0u) {
                cur_q = (int16_t)(cur_q - step);
                if (cur_q < 0) {
                    cur_q = 0;
                }
            } else {
                cur_q = (int16_t)(cur_q + step);
                if (cur_q > 0x1ff) {
                    cur_q = 0x1ff;
                }
            }

            step = (step == 2) ? 1 : (int16_t)((step >> 1) + 1);

            if (iter >= 8u) {
                acc_i = (int16_t)(acc_i + cur_i);
                acc_q = (int16_t)(acc_q + cur_q);
            }
        }

        cur_i = (int16_t)((acc_i + 2) >> 2);
        cur_q = (int16_t)((acc_q + 2) >> 2);
        g_phyFuns->pbus_force_test(3, stage, (uint16_t)cur_q);
        g_phyFuns->pbus_force_test(2, stage, (uint16_t)cur_i);
        out[0] = cur_i;
        out[1] = cur_q;
        out += 2;
    }

    PHY_REG_CLR_SET_BITS(0x6000e04cu, 0x00ffffffu, 0x00113cf0u);
}

void bt_txdc_cal(void)
{
    if ((phy_param.phy_status_bits & 0x1000u) != 0u) {
        return;
    }

    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_tx_on(15, 32);

    uint16_t r1 = g_phyFuns->pbus_rd(1, 1);
    g_phyFuns->pbus_force_test(1, 1, (uint16_t)(r1 | 2u));
    g_phyFuns->pbus_force_test(4, 2, 24);
    uint8_t bb = g_phyFuns->bt_index_to_bb(0);
    g_phyFuns->pbus_force_test(1, 2, bb);

    txdc_cal_v70((int16_t *)&phy_param.raw[0x182]);

    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();

    for (int i = 0; i < 8; i++) {
        phy_param.raw[0x18a + i * 2] = 0x00;
        phy_param.raw[0x18a + i * 2 + 1] = 0x01;
    }

    phy_param.phy_status_bits |= 0x1000u;
}

void txdc_cal_init(uint16_t *pbus_dco, uint16_t a, uint16_t b, uint8_t c)
{
    g_phyFuns->pbus_debugmode();
    g_phyFuns->pbus_xpd_tx_on(a, b);

    if (c != 0u) {
        uint16_t r1 = g_phyFuns->pbus_rd(1, 1);
        g_phyFuns->pbus_force_test(1, 1, (uint16_t)(r1 | 2u));
    }

    for (uint8_t i = 0; i < 5u; i++) {
        uint16_t g = g_phyFuns->index_to_txbbgain(i);
        g_phyFuns->pbus_force_test(1, 2, g);
        txdc_cal_v70((int16_t *)(pbus_dco + i * 4u));
    }

    g_phyFuns->pbus_xpd_rx_on(0);
    g_phyFuns->pbus_workmode();
}

void txiq_get_mis_pwr(uint8_t a, uint8_t b, int16_t freq, int16_t *p0, int16_t *p1)
{
    uint32_t neg_b = (uint32_t)(uint8_t)(-(int8_t)b);
    uint32_t v = ((uint32_t)a << 26) | 0x002c0000u | (neg_b << 10) |
                 ((uint32_t)(freq >> 2) & 0x3ffu);
    PHY_REG_CLR_SET_BITS(0x60006040u, 0x0fffffffu, v & 0x0fffffffu);
    PHY_REG_CLR_SET_BITS(0x60006050u, 0x00000003u, (uint32_t)(freq & 3));

    ets_delay_us(2);
    *p0 = (int16_t)txtone_linear_pwr();

    uint32_t v2 = (((uint32_t)a << 3) | (uint32_t)(a ^ 1u)) & 0x0fu;
    PHY_REG_CLR_SET_BITS(0x60006040u, 0x0f000000u, v2 << 24);

    ets_delay_us(2);
    *p1 = (int16_t)txtone_linear_pwr();
}

void txiq_cover(uint8_t gain, int16_t freq, int8_t *iq_out)
{
    int8_t att = (int8_t)(gain - 12u);
    if (att < 0) {
        att = 0;
    }

    int8_t cur_g = 0;
    int8_t cur_p = 0;
    int8_t sum_g = 0;
    int8_t sum_p = 0;

    for (uint8_t iter = 0; iter < 7u; iter++) {
        cur_g = txiq_set_reg(cur_g, 1);
        cur_p = txiq_set_reg(cur_p, 0);

        int16_t p0 = 0;
        int16_t p1 = 0;
        txiq_get_mis_pwr(1, (uint8_t)att, freq, &p0, &p1);

        int32_t denom_g = (p0 < p1) ? p0 : p1;
        if (denom_g == 0) {
            denom_g = 1;
        }
        int8_t mg = (int8_t)(((((int32_t)(p1 - p0) * 2048) / denom_g) + 16) >> 5);
        iq_out[0] = mg;

        txiq_get_mis_pwr(0, (uint8_t)att, freq, &p0, &p1);
        int32_t denom_p = (int16_t)((uint16_t)p1 + (uint16_t)p0);
        if (denom_p == 0) {
            denom_p = 1;
        }
        int8_t mp = (int8_t)(((((int32_t)(p0 - p1) * 4096) / denom_p) + 16) >> 5);
        iq_out[1] = mp;

        if (iter < 3u) {
            cur_g = (int8_t)(cur_g - mg);
            cur_p = (int8_t)(cur_p - mp);
        } else {
            sum_g = (int8_t)(sum_g + mg);
            sum_p = (int8_t)(sum_p + mp);
            if (g_phyFuns->abs_temp(mg) < 2 &&
                g_phyFuns->abs_temp(mp) < 2) {
                break;
            }
            if (iter == 6u) {
                cur_g = (int8_t)(cur_g - ((sum_g + 2) >> 2));
                cur_p = (int8_t)(cur_p - ((sum_p + 2) >> 2));
            }
        }
    }

    txiq_set_reg(cur_g, 1);
    txiq_set_reg(cur_p, 0);
    iq_out[0] = cur_g;
    iq_out[1] = cur_p;
}

int16_t get_power_atten(int16_t freq, int8_t gain, uint8_t target_pwr,
                        uint16_t ref, uint8_t print_en)
{
    int16_t cur_gain = gain;
    int16_t prev_gain = 0;
    int16_t prev_pwr = 0;

    for (uint8_t iter = 0; iter < 6u; iter++) {
        start_tx_tone_step(1, freq, (uint8_t)cur_gain, 0, 0, 0);
        ets_delay_us(2);

        int16_t pwr = (int16_t)(get_power_db(ref) >> 2);
        int16_t diff = (int16_t)(pwr - (int16_t)target_pwr);

        if (iter != 0u && prev_gain < cur_gain && prev_pwr < pwr) {
            cur_gain = (int16_t)(prev_gain - 20);
        }

        if (print_en != 0u) {
            phy_printf("%d, atten=%d, pwr=%d, %d, %d\n",
                       iter, cur_gain, pwr, target_pwr, diff);
        }

        if ((uint16_t)(diff + 3) < 7u) {
            return cur_gain;
        }

        int16_t step = (diff < 1) ? ((diff * 3 + ((diff < 0) ? 3 : 0)) >> 2) : diff;
        int16_t next = (int16_t)(cur_gain + step);
        if (next < 0) {
            return 0;
        }
        if (next > 120) {
            return 120;
        }

        prev_gain = cur_gain;
        prev_pwr = pwr;
        cur_gain = next;
    }

    return cur_gain;
}

void rfcal_txiq(uint16_t a, const uint16_t *b, uint16_t *c,
                uint8_t d, int8_t e, uint8_t f)
{
    PHY_REG_SET_BITS(0x6000607cu, 0x00000800u);
    PHY_REG_CLR_BITS(0x6000607cu, 0x00001000u);

    txcal_debuge_mode();
    g_phyFuns->pbus_force_test(1, 2, a);

    if (f == 1u) {
        uint16_t r1 = g_phyFuns->pbus_rd(1, 1);
        g_phyFuns->pbus_force_test(1, 1, (uint16_t)(r1 | 2u));
        g_phyFuns->pbus_force_test(4, 2, 24);
    } else if (f == 2u) {
        g_phyFuns->loopback_mode_en(1);
        txdc_cal_v70((int16_t *)(uintptr_t)b);
    } else {
        g_phyFuns->pbus_set_dco(b);
    }

    uint32_t saved_6040 = PHY_REG_READ(0x60006040u);
    int16_t atten = get_power_atten((int16_t)d, e, 56u, 224u, 0u);
    int8_t iq[2] = { 0, 0 };
    txiq_cover((uint8_t)atten, (int16_t)d, iq);
    txcal_work_mode();

    if (iq[0] > 15) {
        iq[0] = 15;
    } else if (iq[0] < -15) {
        iq[0] = -15;
    }
    if (iq[1] > 31) {
        iq[1] = 31;
    } else if (iq[1] < -31) {
        iq[1] = -31;
    }

    *c = (uint16_t)((((uint32_t)(uint8_t)iq[0] & 0x1fu) << 6) | ((uint32_t)(uint8_t)iq[1] & 0x3fu));
    PHY_REG_WRITE(0x60006040u, saved_6040);

    if (f == 2u) {
        g_phyFuns->loopback_mode_en(0);
    }

    PHY_REG_SET_BITS(0x6000607cu, 0x00001000u);
}

void bt_txiq_cal(void)
{
    if ((phy_param.phy_status_bits & 0x800u) != 0u) {
        return;
    }

    uint8_t r28 = g_phyFuns->i2c_readReg(103, 0, 28);
    uint8_t r29 = g_phyFuns->i2c_readReg(103, 0, 29);

    g_phyFuns->i2c_writeReg(103, 0, 28, 0);
    g_phyFuns->i2c_writeReg(103, 0, 29, 0);

    rfcal_txiq(0, (const uint16_t *)&phy_param.raw[0x182],
               (uint16_t *)&phy_param.raw[0x180], 32,
               (int8_t)phy_param.raw[0xd8], 1);

    phy_param.phy_status_bits |= 0x800u;

    g_phyFuns->i2c_writeReg(103, 0, 28, r28);
    g_phyFuns->i2c_writeReg(103, 0, 29, r29);
}

void txiq_cal_init(void)
{
    if ((phy_param.phy_status_bits & 0x4000u) != 0u) {
        return;
    }

    int8_t g0 = (int8_t)phy_param.raw[0xd8];
    if (g0 < 0) {
        g0 = 0;
    }

    rfcal_txiq(0, (const uint16_t *)&phy_param.raw[0x124],
               &phy_param.rx_cal_iq[0], 128, g0, 0);

    int16_t g1 = (int16_t)((int8_t)phy_param.raw[0xd8] - 20);
    if (g1 < 0) {
        g1 = 0;
    }

    uint16_t dummy_dco[4] = { 0, 0, 0, 0 };
    rfcal_txiq(0, dummy_dco,
               &phy_param.cal_val_162, 128, (int8_t)g1, 2);

    phy_param.phy_status_bits |= 0x4000u;
}

void pwdet_ref_code(uint8_t a)
{
    start_tx_tone_step(1, 128, a, 0, 0, 0);

    PHY_REG_CLR_BITS(0x6000e05cu, 0x0000ffffu);
    phy_param.pwdet_ref_da = get_tone_sar_dout(4);

    PHY_REG_CLR_SET_BITS(0x6000e05cu, 0x0000ffffu, 0x00005555u);
    phy_param.pwdet_ref_dc = get_tone_sar_dout(4);

    PHY_REG_CLR_SET_BITS(0x6000e05cu, 0x0000ffffu, 0x0000aaaau);
}

void pwdet_code_cal(void)
{
    if ((phy_param.phy_status_bits & 0x01000000u) != 0u) {
        return;
    }

    txcal_debuge_mode();
    pwdet_ref_code(80);
    txcal_work_mode();
    phy_param.phy_status_bits |= 0x01000000u;
}

void rfcal_txcap(uint8_t a, uint8_t b, uint8_t c, uint8_t *d)
{
    start_tx_tone_step(1, (int16_t)a, b, 0, 0, 0);

    uint8_t best_cap = 15u;
    int8_t stage = 0;

    while (1) {
        d[stage] = best_cap;
        int16_t best_dout = 0;

        for (int8_t cap = (int8_t)best_cap; cap >= 0; cap--) {
            if (stage == 1) {
                g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 3, 0, (uint8_t)cap);
            } else if (stage == 2) {
                g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 7, 4, (uint8_t)cap);
            } else {
                g_phyFuns->i2c_writeReg_Mask(107, 0, 1, 3, 0, (uint8_t)cap);
            }

            int16_t dout = (int16_t)get_tone_sar_dout(1);
            if (c != 0u) {
                phy_printf("%d, %d; ", cap, dout);
            }

            if (dout > best_dout) {
                d[stage] = (uint8_t)cap;
                best_dout = dout;
            }

            if (best_dout - dout > 20 && (uint8_t)cap < d[stage]) {
                if (c != 0u) {
                    phy_printf("reg_i=%d, indata=%d\n", stage, d[stage]);
                }
                break;
            }
        }

        if (stage == 1) {
            g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 3, 0, d[1]);
        } else if (stage == 2) {
            g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 7, 4, d[2]);
        } else {
            g_phyFuns->i2c_writeReg_Mask(107, 0, 1, 3, 0, d[0]);
        }

        if (stage == 2) {
            break;
        }
        stage++;
        best_cap = (stage == 2) ? 7u : 15u;
    }

    stop_tx_tone(1);
}

void tx_cap_init(void)
{
    if ((phy_param.phy_status_bits & 0x40000u) != 0u) {
        return;
    }

    txcal_debuge_mode();
    uint8_t atten = 80u;

    for (uint8_t i = 0; i < 3u; i++) {
        set_channel_rfpll_freq((int8_t)s_tx_cal_chans[i], phy_param.xtal_freq, 0);

        g_phyFuns->i2c_writeReg_Mask(107, 0, 1, 3, 0, 10);
        g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 3, 0, 13);
        g_phyFuns->i2c_writeReg_Mask(107, 0, 2, 7, 4, 4);

        if (i == 0u) {
            atten = (uint8_t)get_power_atten(128, (int8_t)atten, 40u, 224u, 0u);
        }

        rfcal_txcap(128, atten, 0, &phy_param.txcap_tbl[i * 3u]);
    }

    txcal_work_mode();
    phy_param.phy_status_bits |= 0x40000u;
}

void rfcal_pwrctrl(uint8_t freq, uint8_t *target_tbl, uint8_t count,
                   uint8_t d, uint8_t *out, uint16_t ref,
                   int8_t g, uint8_t print_en)
{
    int16_t delta = 0;

    for (int8_t idx = (int8_t)(count - 1u); idx >= 0; idx--) {
        uint8_t target = target_tbl[idx];
        if (idx < (int8_t)(count - 1u)) {
            delta = (int16_t)(delta + ((int16_t)target_tbl[idx + 1] - (int16_t)target));
        }

        uint8_t atten = 0;
        uint8_t limit = 2u;
        int16_t err = 0;

        for (int iter = 0; iter < 10; iter++) {
            int32_t raw_att = (int32_t)g + (int32_t)delta;
            if (raw_att < 0) {
                raw_att = 0;
            } else if (raw_att > 100) {
                raw_att = 100;
            }
            atten = (uint8_t)raw_att;

            start_tx_tone_step(1, (int16_t)freq, atten, 0, 0, 0);
            PHY_REG_CLR_BITS(0x60006040u, 0x00040000u);

            int16_t p_sum = (int16_t)(get_power_db(ref) + get_power_db(ref));
            int16_t p = (int16_t)((p_sum + 4) >> 3);
            if (p < 0) {
                p = 0;
            }
            err = (int16_t)(p - (int16_t)target);

            if (err > 24 || err < -24) {
                if (print_en != 0u) {
                    phy_printf("i=%02d  acc=%03d  tgt=%03d  err=%03d  ser=%03d att=%03d\n",
                               iter, p, target, err, delta, atten);
                }
            } else {
                if (print_en != 0u) {
                    phy_printf("i=%02d  acc=%03d  tgt=%03d  err=%03d  ser=%03d att=%03d\n",
                               iter, p, target, err, delta, atten);
                }
                if (err == 0 && iter > 0) {
                    break;
                }
            }

            if ((err == -1 && limit == 1u) || limit == 0u) {
                break;
            }
            if (atten == 0u && err < 0) {
                atten = 0u;
                break;
            }
            if (atten == 100u && err > 0) {
                atten = 100u;
                break;
            }

            delta = (int16_t)(delta + err);
            if ((uint16_t)(err + 2) >= 5u) {
                delta = (int16_t)(delta - (err >> 2));
            }
            limit = (uint8_t)err;
        }

        int8_t val = (int8_t)((int32_t)atten - (int32_t)d);
        if (val < -24) {
            val = -24;
        }
        out[idx] = (uint8_t)val;
    }

    stop_tx_tone(1);
}

void tx_pwctrl_init_cal(uint8_t mode, uint8_t *a, uint8_t *b, uint8_t *c)
{
    uint8_t tgt_tbl[16];
    tgt_tbl[0] = 56u;

    uint8_t freq;
    uint8_t ref_att;
    int8_t thr_hi;
    int8_t thr_lo;
    uint8_t d_val;

    if (mode != 0u) {
        freq = 32u;
        g_phyFuns->set_txcap_reg(phy_param.txcap_tbl, 6);
        ref_att = 19u;
        thr_hi = 40;
        thr_lo = 12;
        d_val = 6u;
    } else {
        freq = 128u;
        ref_att = 15u;
        thr_hi = 28;
        thr_lo = 8;
        d_val = 40u;
    }

    for (uint8_t i = 0; i < 3u; i++) {
        uint8_t ch = s_tx_cal_chans[i];
        set_channel_rfpll_freq((int8_t)ch, phy_param.xtal_freq, 0);

        if (mode == 0u) {
            g_phyFuns->set_txcap_reg(phy_param.txcap_tbl, ch);
        }

        rfcal_pwrctrl(freq, tgt_tbl, 1u, d_val, &a[i], 224u,
                      (int8_t)phy_param.raw[0xd8], 0u);
        phy_param.raw[0xd8] = (uint8_t)(d_val + a[i]);
    }

    int8_t a0 = (int8_t)a[0];
    if (a0 < thr_lo || a0 > thr_hi) {
        int8_t sat = (int8_t)g_phyFuns->get_data_sat((int32_t)(a0 - (int8_t)ref_att), 40, -40);
        c[0] = (uint8_t)(tgt_tbl[0] + (uint8_t)sat);
        a[0] = (uint8_t)(a[0] - (uint8_t)sat);
        a[1] = (uint8_t)(a[1] - (uint8_t)sat);
        a[2] = (uint8_t)(a[2] - (uint8_t)sat);
    } else {
        c[0] = tgt_tbl[0];
    }
    if (b != NULL) {
        b[0] = c[0];
    }
}

void tx_pwctrl_init(void)
{
    if ((phy_param.phy_status_bits & 0x00100000u) != 0u) {
        if ((phy_param.raw[0x175] == 0u) && (phy_param.raw[0x172] != 0u)) {
            phy_param.raw[0x175] = phy_param.raw[0x172];
        }
        return;
    }

    txcal_debuge_mode();
    set_channel_rfpll_freq(1, phy_param.xtal_freq, 0);
    g_phyFuns->set_txcap_reg(phy_param.txcap_tbl, 1);
    pwdet_ref_code(80);
    phy_param.raw[0xd8] = 80u;

    if ((phy_param.tsens_en_flag & 0x0fu) != 1u) {
        tx_pwctrl_init_cal(0u, &phy_param.raw[0x16f],
                           &phy_param.raw[0x175], &phy_param.raw[0x172]);
    }

    txcal_work_mode();
    phy_param.phy_status_bits |= 0x00100000u;
    phy_param.cur_chan = 11u;
}

void bt_tx_pwctrl_init(void)
{
    if ((phy_param.phy_status_bits & 0x8000u) != 0u) {
        if ((phy_param.raw[0x17c] == 0u) && (phy_param.raw[0x176] != 0u)) {
            phy_param.raw[0x17c] = phy_param.raw[0x176];
        }
        return;
    }

    uint8_t r28 = g_phyFuns->i2c_readReg(103, 0, 28);
    uint8_t r29 = g_phyFuns->i2c_readReg(103, 0, 29);
    uint8_t r30 = g_phyFuns->i2c_readReg(103, 0, 30);

    g_phyFuns->i2c_writeReg(103, 0, 28, 2);
    g_phyFuns->i2c_writeReg(103, 0, 29, 2);
    g_phyFuns->i2c_writeReg(103, 0, 30, 2);
    g_phyFuns->i2c_writeReg(103, 0, 31, 2);

    txcal_debuge_mode();
    g_phyFuns->pbus_force_test(5, 1, 31);
    g_phyFuns->pbus_force_test(1, 2, 0);
    uint8_t bb = g_phyFuns->bt_index_to_bb(0);
    g_phyFuns->pbus_set_dco((const uint16_t *)&phy_param.raw[0x182 + bb * 8u]);
    g_phyFuns->pbus_force_test(4, 2, 24);

    uint16_t r1 = g_phyFuns->pbus_rd(1, 1);
    g_phyFuns->pbus_force_test(1, 1, (uint16_t)(r1 | 2u));

    if ((phy_param.tsens_en_flag & 0xf0u) != 16u) {
        tx_pwctrl_init_cal(1u, &phy_param.raw[0x179],
                           &phy_param.raw[0x17c], &phy_param.raw[0x176]);
    }

    phy_param.tx_cal_17e[0] = 0u;

    g_phyFuns->i2c_writeReg(103, 0, 28, r28);
    g_phyFuns->i2c_writeReg(103, 0, 29, r29);
    g_phyFuns->i2c_writeReg(103, 0, 30, r30);
    g_phyFuns->i2c_writeReg(103, 0, 31, r30);

    txcal_work_mode();
    phy_param.phy_status_bits |= 0x8000u;
}

void bt_txpwr_freq(const uint8_t *a)
{
    uint8_t base = (uint8_t)a[1];
    for (uint8_t i = 0; i < 85u; i++) {
        int8_t interp = bt_chan_pwr_interp(a, i);
        PHY_REG_CLR_SET_BITS(0x6000e0c4u, 0x000000ffu, (uint32_t)i * 3u);
        uint32_t diff = (uint32_t)(uint8_t)(base - (uint8_t)interp);
        uint32_t r = PHY_REG_READ(0x6000e0c0u) & 0xff00ffffu;
        PHY_REG_WRITE(0x6000e148u, r | (diff << 16));
        PHY_REG_SET_BITS(0x6000e0c4u, 0x00000200u);
        PHY_REG_CLR_BITS(0x6000e0c4u, 0x00000200u);
    }
}
