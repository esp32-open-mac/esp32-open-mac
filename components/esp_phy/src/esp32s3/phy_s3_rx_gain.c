/*
 * MIT License
 *
 * Copyright (c) 2026 "The esp32-open-mac project"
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

#include "esp_private/phy_s3_rom.h"
#include "esp_private/phy_s3_rx_gain.h"

static bool s_rx_gain_forced = false;
static uint8_t s_rx_gain_index = 0u;
static bool s_fft_scale_forced = false;
static uint8_t s_fft_scale_val = 0u;

IRAM_ATTR uint8_t phy_s3_get_max_rx_gain(void)
{
    uint32_t reg = PHY_REG_READ(PHY_S3_BB_RX_GAIN_CTRL_REG);
    uint8_t max_gain = (uint8_t)((reg & PHY_S3_RX_GAIN_MAX_MASK) >> PHY_S3_RX_GAIN_MAX_SHIFT);
    return (max_gain != 0u) ? max_gain : 80u;
}

IRAM_ATTR uint8_t phy_s3_get_rx_gain(void)
{
    if (s_rx_gain_forced) {
        return s_rx_gain_index;
    }
    return (uint8_t)(PHY_REG_READ(PHY_S3_BB_RX_GAIN_LIVE_REG) & 0xffu);
}

static IRAM_ATTR void apply_rx_gain_hw(bool enable, uint8_t gain_idx)
{
    uint32_t reg = PHY_REG_READ(PHY_S3_BB_RX_GAIN_CTRL_REG);
    /* Clear force_en first so updating force_gain while locked always re-latches. */
    reg &= ~(PHY_S3_RX_GAIN_FORCE_MASK | PHY_S3_RX_GAIN_FORCE_EN_BIT);
    reg |= ((uint32_t)gain_idx << PHY_S3_RX_GAIN_FORCE_SHIFT);
    PHY_REG_WRITE(PHY_S3_BB_RX_GAIN_CTRL_REG, reg);

    if (enable) {
        PHY_REG_WRITE(PHY_S3_BB_RX_GAIN_CTRL_REG, reg | PHY_S3_RX_GAIN_FORCE_EN_BIT);
    }
}

IRAM_ATTR void phy_s3_force_rx_gain(bool enable, int gain_idx)
{
    uint8_t max_gain = phy_s3_get_max_rx_gain();
    int clamped = gain_idx;
    if (clamped < 0) {
        clamped = 0;
    } else if (clamped > (int)max_gain) {
        clamped = (int)max_gain;
    }

    s_rx_gain_forced = enable;
    s_rx_gain_index = (uint8_t)clamped;
    apply_rx_gain_hw(enable, s_rx_gain_index);
}

IRAM_ATTR void phy_s3_force_fft_scale(bool enable, uint8_t scale)
{
    s_fft_scale_forced = enable;
    s_fft_scale_val = scale;

    uint32_t reg = PHY_REG_READ(PHY_S3_BB_FFT_SCALE_CTRL_REG);
    reg &= ~(PHY_S3_FFT_SCALE_VAL_MASK | PHY_S3_FFT_SCALE_FORCE_EN_BIT);
    reg |= ((uint32_t)scale << PHY_S3_FFT_SCALE_VAL_SHIFT);
    if (enable) {
        reg |= PHY_S3_FFT_SCALE_FORCE_EN_BIT;
    }
    PHY_REG_WRITE(PHY_S3_BB_FFT_SCALE_CTRL_REG, reg);
}

IRAM_ATTR void phy_s3_reapply_rx_gain(void)
{
    if (s_rx_gain_forced) {
        apply_rx_gain_hw(true, s_rx_gain_index);
    }
    if (s_fft_scale_forced) {
        phy_s3_force_fft_scale(true, s_fft_scale_val);
    }
}

bool phy_s3_is_rx_gain_forced(uint8_t *out_gain_idx)
{
    if (out_gain_idx != NULL) {
        *out_gain_idx = s_rx_gain_index;
    }
    return s_rx_gain_forced;
}
