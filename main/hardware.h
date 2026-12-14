#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "80211_mac_interface.h"

void wifi_hardware_task(void *pvParameter);
bool openmac_hw_wait_ready(uint32_t timeout_ms);

void request_channel_change(uint8_t channel);
void request_tx_pwctrl_background(void);
void request_coex_start(void);
void request_coex_schm(void);
void request_coex_tbtt(void);
void request_coex_mesh_status(bool connected);

/* Hardware MAC hooks overriding weak stubs in 80211_mac_interface.c */
bool transmit_80211_frame(rs_smart_frame_t *frame);
bool openmac_hw_transmit_ampdu_batch(const rs_tx_ampdu_batch_t *batch);
void openmac_hw_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw);
void openmac_hw_set_operating_mode(rs_operating_mode_t mode);
rs_operating_mode_t openmac_hw_get_operating_mode(void);

bool openmac_hw_crypto_set_key(uint8_t slot,
                               const uint8_t mac[6],
                               rs_key_cipher_t cipher,
                               const uint8_t key[16],
                               bool is_pairwise);
void openmac_hw_crypto_clear_key(uint8_t slot);
rs_rx_hw_crypto_status_t openmac_hw_dma_get_hw_crypto_status(const dma_list_item *item);

bool openmac_hw_ba_rx_setup(const uint8_t peer_mac[6], uint8_t tid, uint16_t ssn, uint8_t win_size);
void openmac_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid);

void filters_set_scanning_mode(uint8_t interface, const uint8_t *own_mac);
void filters_set_client_mode(uint8_t interface, const uint8_t *own_mac, const uint8_t *bssid);
void filters_set_ap_mode(uint8_t interface, const uint8_t *bssid);
void filters_set_mesh_mode(uint8_t interface, const uint8_t *own_mac);

extern uint8_t iface_1_mac_addr[6];
extern uint8_t iface_2_mac_addr[6];

#ifndef _MMIO_DWORD
#define _MMIO_DWORD(mem_addr) (*(volatile uint32_t *)(uintptr_t)(mem_addr))
#endif

#ifndef _MMIO_ADDR
#define _MMIO_ADDR(mem_addr) ((volatile uint32_t *)(uintptr_t)(mem_addr))
#endif
