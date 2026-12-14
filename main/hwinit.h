#pragma once

#include <stdint.h>

void hwinit(void);
void hal_mac_tsf_reset_openmac(uint8_t mode);

#if CONFIG_IDF_TARGET_ESP32
void hal_init_esp32(void);
void ic_enable_rx_esp32(void);
void hal_mac_tsf_reset_esp32(uint8_t mode);
#endif
