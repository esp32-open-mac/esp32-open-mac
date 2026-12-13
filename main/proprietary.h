#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"
#include "xtensa/config/core.h"

#define NUM_CORES 2

/* Interrupt-related functions */
extern void xt_unhandled_interrupt(void *arg);
extern uint32_t config_get_wifi_task_core_id(void);

/* Power calibration of TX (provided by libphy.a) */
extern void tx_pwctrl_background(int a, int b);

/* Channel switching and AGC control (target-specific symbols in libphy.a) */
#if CONFIG_IDF_TARGET_ESP32
extern bool pp_post(uint32_t requestnum, uint32_t argument);
extern void chip_v7_set_chan_nomac(uint8_t channel, uint8_t _unknown);
extern void disable_wifi_agc(void);
extern void enable_wifi_agc(void);
#elif CONFIG_IDF_TARGET_ESP32S3
extern void chip_v7_set_chan(uint8_t channel, uint8_t bw);
extern void ram_disable_wifi_agc(void);
extern void ram_enable_wifi_agc(void);
#endif

typedef struct xt_handler_table_entry {
    void *handler;
    void *arg;
} xt_handler_table_entry;

extern xt_handler_table_entry _xt_interrupt_table[XCHAL_NUM_INTERRUPTS * NUM_CORES];
