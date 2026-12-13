#pragma once

#include <stdint.h>
#include <stdbool.h>

void wifi_hardware_task(void *pvParameter);
bool openmac_hw_wait_ready(uint32_t timeout_ms);

void request_coex_start(void);
void request_coex_schm(void);
void request_coex_tbtt(void);
void request_coex_mesh_status(bool connected);

extern uint8_t iface_1_mac_addr[6];
extern uint8_t iface_2_mac_addr[6];

#define _MMIO_DWORD(mem_addr) (*(volatile uint32_t *)(mem_addr))
#define _MMIO_ADDR(mem_addr)  ((volatile uint32_t *)(mem_addr))
