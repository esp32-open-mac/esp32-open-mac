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

#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ESP32-S3 baseband RX AGC gain & FFT scale control registers */
#define PHY_S3_BB_RX_GAIN_CTRL_REG    0x6001c02cu
#define PHY_S3_BB_RX_GAIN_LIVE_REG    0x6001c06cu
#define PHY_S3_BB_FFT_SCALE_CTRL_REG  0x6001cc00u

#define PHY_S3_RX_GAIN_FORCE_EN_BIT   (1u << 23)
#define PHY_S3_RX_GAIN_FORCE_SHIFT    24u
#define PHY_S3_RX_GAIN_FORCE_MASK     0xff000000u
#define PHY_S3_RX_GAIN_MAX_SHIFT      8u
#define PHY_S3_RX_GAIN_MAX_MASK       0x00007f00u

#define PHY_S3_FFT_SCALE_FORCE_EN_BIT (1u << 19)
#define PHY_S3_FFT_SCALE_VAL_SHIFT    20u
#define PHY_S3_FFT_SCALE_VAL_MASK     0x0ff00000u

/**
 * Read the live 8-bit hardware RX AGC gain index from baseband register 0x6001c06c[7:0].
 * When fixed-gain lock is active, returns the locked gain index.
 */
uint8_t phy_s3_get_rx_gain(void);

/**
 * Read the maximum AGC gain index configured by PHY initialisation (0x6001c02c[14:8]).
 */
uint8_t phy_s3_get_max_rx_gain(void);

/**
 * Enable or disable fixed-gain RX lock via baseband register 0x6001c02c.
 *
 * When enable is true, gain_idx is clamped to [0, max_rx_gain] (or [0, 80] if
 * the hardware max register has not been initialised) and latched into
 * [31:24] with bit 23 strobed high. When enable is false, bit 23 is cleared to
 * restore normal automatic gain control.
 */
void phy_s3_force_rx_gain(bool enable, int gain_idx);

/**
 * Re-apply any active fixed-gain RX lock (and optional FFT scale lock) after
 * a channel switch or AGC re-enable sequence.
 */
void phy_s3_reapply_rx_gain(void);

/**
 * Query whether fixed-gain RX lock is currently enabled and optionally retrieve
 * the active gain index.
 */
bool phy_s3_is_rx_gain_forced(uint8_t *out_gain_idx);

/**
 * Enable or disable baseband FFT scale lock via register 0x6001cc00.
 */
void phy_s3_force_fft_scale(bool enable, uint8_t scale);

#ifdef __cplusplus
}
#endif
