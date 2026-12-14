/*
 * SPDX-FileCopyrightText: 2026 The esp32-open-mac project
 *
 * SPDX-License-Identifier: MIT
 */

#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_private/phy.h"

/* Include hardware.c directly so static helpers (change_channel_to_ex,
 * should_accept_rx_frame) can be exercised deterministically under ASan/UBSan. */
#include "../../main/hardware.c"

/* ESP32 hwinit symbols exposed by hwinit_esp32_host.c */
void hal_init_esp32(void);
void ic_enable_rx_esp32(void);
void hal_mac_tsf_reset_esp32(uint8_t mode);
void esp32_hwinit(void);

/* --------------------------------------------------------------------------
 * Host MMIO Register Bank (S3: 0x60033000..0x60035fff, ESP32: 0x3ff73000..0x3ff75fff)
 * -------------------------------------------------------------------------- */
#define MMIO_S3_BASE    0x60033000u
#define MMIO_S3_WORDS   (0x3000u / 4u)
#define MMIO_ESP32_BASE 0x3ff73000u
#define MMIO_ESP32_WORDS (0x3000u / 4u)

static volatile uint32_t s_mmio_s3[MMIO_S3_WORDS];
static volatile uint32_t s_mmio_esp32[MMIO_ESP32_WORDS];
static volatile uint32_t s_mmio_misc;

static void mmio_reset(void)
{
    memset((void *)s_mmio_s3, 0, sizeof(s_mmio_s3));
    memset((void *)s_mmio_esp32, 0, sizeof(s_mmio_esp32));
    s_mmio_misc = 0u;
    /* Pre-seed S3 MAC clock/reset handshake bit (0x60033d14 bit 0) */
    s_mmio_s3[(0x60033d14u - MMIO_S3_BASE) / 4u] = 0x1u;
}

volatile uint32_t *openmac_host_mmio_ptr(uintptr_t addr)
{
    if (addr >= MMIO_S3_BASE && addr < (MMIO_S3_BASE + MMIO_S3_WORDS * 4u)) {
        return &s_mmio_s3[(addr - MMIO_S3_BASE) / 4u];
    }
    if (addr >= MMIO_ESP32_BASE && addr < (MMIO_ESP32_BASE + MMIO_ESP32_WORDS * 4u)) {
        return &s_mmio_esp32[(addr - MMIO_ESP32_BASE) / 4u];
    }
    return &s_mmio_misc;
}

/* --------------------------------------------------------------------------
 * FreeRTOS, IDF, PHY, Coex, & Rust-FFI Stubs
 * -------------------------------------------------------------------------- */
typedef struct {
    uint8_t *items;
    UBaseType_t cap;
    UBaseType_t item_size;
    UBaseType_t head;
    UBaseType_t tail;
    UBaseType_t count;
} mock_queue_t;

static mock_queue_t s_mock_queue;
static int64_t s_mock_time_us = 100000;
static uint32_t s_coex_hal_init_calls = 0;
static uint32_t s_coex_chan_calls = 0;
static uint8_t s_coex_last_chan = 0;
static uint32_t s_phy_set_chan_calls = 0;
static uint8_t s_phy_last_chan = 0;
static uint8_t s_phy_last_bw = 0;
static uint32_t s_agc_disable_calls = 0;
static uint32_t s_agc_enable_calls = 0;

QueueHandle_t xQueueCreate(UBaseType_t length, UBaseType_t item_size)
{
    free(s_mock_queue.items);
    s_mock_queue.items = calloc(length, item_size);
    assert(s_mock_queue.items != NULL);
    s_mock_queue.cap = length;
    s_mock_queue.item_size = item_size;
    s_mock_queue.head = 0;
    s_mock_queue.tail = 0;
    s_mock_queue.count = 0;
    return &s_mock_queue;
}

BaseType_t xQueueSendToBack(QueueHandle_t queue, const void *item, TickType_t ticks_to_wait)
{
    (void)ticks_to_wait;
    mock_queue_t *q = (mock_queue_t *)queue;
    if (!q || q->count >= q->cap) {
        return pdFALSE;
    }
    memcpy(q->items + (q->tail * q->item_size), item, q->item_size);
    q->tail = (q->tail + 1u) % q->cap;
    q->count++;
    return pdTRUE;
}

BaseType_t xQueueSendFromISR(QueueHandle_t queue, const void *item, BaseType_t *higher_prio_woken)
{
    if (higher_prio_woken) {
        *higher_prio_woken = pdFALSE;
    }
    return xQueueSendToBack(queue, item, 0);
}

BaseType_t xQueueReceive(QueueHandle_t queue, void *buf, TickType_t ticks_to_wait)
{
    (void)ticks_to_wait;
    mock_queue_t *q = (mock_queue_t *)queue;
    if (!q || q->count == 0u) {
        return pdFALSE;
    }
    memcpy(buf, q->items + (q->head * q->item_size), q->item_size);
    q->head = (q->head + 1u) % q->cap;
    q->count--;
    return pdTRUE;
}

static uint32_t s_sem_dummy = 0;
SemaphoreHandle_t xSemaphoreCreateCounting(UBaseType_t max_count, UBaseType_t init_count)
{
    (void)max_count; (void)init_count;
    return &s_sem_dummy;
}
BaseType_t xSemaphoreTakeFromISR(SemaphoreHandle_t sem, BaseType_t *higher_prio_woken)
{
    (void)sem;
    if (higher_prio_woken) *higher_prio_woken = pdFALSE;
    return pdTRUE;
}
BaseType_t xSemaphoreGive(SemaphoreHandle_t sem) { (void)sem; return pdTRUE; }
BaseType_t xSemaphoreGiveFromISR(SemaphoreHandle_t sem, BaseType_t *higher_prio_woken)
{
    (void)sem;
    if (higher_prio_woken) *higher_prio_woken = pdFALSE;
    return pdTRUE;
}

void vTaskDelay(TickType_t ticks) { (void)ticks; }
BaseType_t xTaskCreatePinnedToCore(TaskFunction_t fn, const char *name, uint32_t stack_depth,
                                   void *params, UBaseType_t prio, TaskHandle_t *handle, BaseType_t core_id)
{
    (void)fn; (void)name; (void)stack_depth; (void)params; (void)prio; (void)handle; (void)core_id;
    return pdPASS;
}
void *heap_caps_malloc(size_t size, uint32_t caps) { (void)caps; return malloc(size); }
int64_t esp_timer_get_time(void) { return s_mock_time_us; }
void esp_rom_route_intr_matrix(int cpu_no, uint32_t model_num, uint32_t intr_num)
{
    (void)cpu_no; (void)model_num; (void)intr_num;
}
void xt_set_interrupt_handler(int n, xt_handler f, void *arg) { (void)n; (void)f; (void)arg; }
void xt_ints_on(uint32_t mask) { (void)mask; }
void periph_module_reset(periph_module_t periph) { (void)periph; }
esp_err_t adc2_wifi_acquire(void) { return ESP_OK; }
void esp_phy_enable(esp_phy_modem_t modem) { (void)modem; }
void esp_wifi_bt_power_domain_on(void) {}
void wifi_module_enable(void) {}
void phy_wifi_enable_set(uint8_t enable) { (void)enable; }

void chip_v7_set_chan(uint8_t channel, uint8_t bw)
{
    s_phy_set_chan_calls++;
    s_phy_last_chan = channel;
    s_phy_last_bw = bw;
}
void ram_disable_wifi_agc(void) { s_agc_disable_calls++; }
void ram_enable_wifi_agc(void) { s_agc_enable_calls++; }
void tx_pwctrl_background(int a, int b) { (void)a; (void)b; }

void openmac_coex_hal_init(void) { s_coex_hal_init_calls++; }
void openmac_coex_init(uint8_t initial_channel) { (void)initial_channel; }
void openmac_coex_on_channel_change(uint8_t channel)
{
    s_coex_chan_calls++;
    s_coex_last_chan = channel;
}
void openmac_coex_tx_prepare(uint32_t slot, const uint8_t *frame, size_t len, uint8_t *out_req_event)
{
    (void)slot; (void)frame; (void)len;
    if (out_req_event) *out_req_event = 0u;
}
void openmac_coex_tx_complete(uint8_t req_event) { (void)req_event; }
void openmac_coex_handle_start_event(void) {}
void openmac_coex_handle_schm_event(void) {}
void openmac_coex_handle_tbtt_event(void) {}
void openmac_coex_handle_status_event(bool connected) { (void)connected; }
void openmac_coex_watchdog_tick(int64_t now_us) { (void)now_us; }
void openmac_coex_get_stats(openmac_coex_stats_t *out) { if (out) memset(out, 0, sizeof(*out)); }

void c_recycle_tx_smart_frame(rs_smart_frame_t *frame) { (void)frame; }
void c_post_tx_status(const rs_tx_status_t *status) { (void)status; }
void c_hand_rx_to_mac_stack(dma_list_item *item) { (void)item; }
void c_mac_task(void) {}

/* --------------------------------------------------------------------------
 * Tests
 * -------------------------------------------------------------------------- */
static void test_channel_and_bw_bounds(void)
{
    mmio_reset();
    hardware_event_queue = xQueueCreate(32, sizeof(hardware_queue_entry_t));

    /* Invalid channels/BW combinations rejected before queueing */
    openmac_hw_change_channel_ex(0u, RS_BW_20);
    openmac_hw_change_channel_ex(14u, RS_BW_20);
    openmac_hw_change_channel_ex(10u, RS_BW_40_ABOVE);
    openmac_hw_change_channel_ex(13u, RS_BW_40_ABOVE);
    openmac_hw_change_channel_ex(1u, RS_BW_40_BELOW);
    openmac_hw_change_channel_ex(4u, RS_BW_40_BELOW);
    openmac_hw_change_channel_ex(6u, (rs_chan_bw_t)99);
    assert(s_mock_queue.count == 0u);

    /* Valid bounds: 20 MHz 1..13, 40_ABOVE 1..9, 40_BELOW 5..13 */
    openmac_hw_change_channel_ex(1u, RS_BW_20);
    openmac_hw_change_channel_ex(13u, RS_BW_20);
    openmac_hw_change_channel_ex(1u, RS_BW_40_ABOVE);
    openmac_hw_change_channel_ex(9u, RS_BW_40_ABOVE);
    openmac_hw_change_channel_ex(5u, RS_BW_40_BELOW);
    openmac_hw_change_channel_ex(13u, RS_BW_40_BELOW);
    assert(s_mock_queue.count == 6u);

    hardware_queue_entry_t msg;
    assert(xQueueReceive(hardware_event_queue, &msg, 0) == pdTRUE);
    assert(msg.type == CHANGE_CHANNEL_ENTRY && msg.content.change_channel.channel == 1u);
    while (xQueueReceive(hardware_event_queue, &msg, 0) == pdTRUE) {
    }

    /* Direct change_channel_to_ex mapping: RS_BW_40_BELOW -> 0xffU (-1) */
    s_phy_set_chan_calls = 0u;
    change_channel_to_ex(6u, RS_BW_20);
    assert(s_phy_set_chan_calls == 1u);
    assert(s_phy_last_chan == 6u && s_phy_last_bw == 0x00u);
    assert((WIFI_MAC_HT40_CTRL & (WIFI_MAC_HT_MODE_BIT | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT))
           == WIFI_MAC_HT_MODE_BIT);

    change_channel_to_ex(9u, RS_BW_40_ABOVE);
    assert(s_phy_last_chan == 9u && s_phy_last_bw == 0x01u);
    assert((WIFI_MAC_HT40_CTRL & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT))
           == WIFI_MAC_HT40_EN_BIT);

    change_channel_to_ex(5u, RS_BW_40_BELOW);
    assert(s_phy_last_chan == 5u && s_phy_last_bw == 0xffu);
    assert((WIFI_MAC_HT40_CTRL & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT))
           == (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT));
    assert(s_coex_last_chan == 5u);
    assert(s_agc_disable_calls >= 3u && s_agc_enable_calls >= 3u);

    change_channel_to_ex(13u, RS_BW_40_BELOW);
    assert(s_phy_last_chan == 13u && s_phy_last_bw == 0xffu);
}

static void test_crypto_slots_and_rx_status(void)
{
    mmio_reset();
    memset(s_hw_crypto_slots, 0, sizeof(s_hw_crypto_slots));
    s_hw_crypto_active_mask = 0u;

    const uint8_t peer[6] = { 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 };
    const uint8_t key[16] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
    };

    /* Out-of-bounds / invalid arguments return false */
    assert(!openmac_hw_crypto_set_key(16u, peer, RS_KEY_CIPHER_CCMP_128, key, true));
    assert(!openmac_hw_crypto_set_key(255u, peer, RS_KEY_CIPHER_CCMP_128, key, true));
    assert(!openmac_hw_crypto_set_key(0u, NULL, RS_KEY_CIPHER_CCMP_128, key, true));
    assert(!openmac_hw_crypto_set_key(0u, peer, RS_KEY_CIPHER_CCMP_128, NULL, true));
    assert(!openmac_hw_crypto_set_key(0u, peer, RS_KEY_CIPHER_TKIP, key, true));
    assert(!openmac_hw_crypto_set_key(0u, peer, RS_KEY_CIPHER_NONE, key, true));

    openmac_hw_set_operating_mode(RS_MODE_STA);
    assert(openmac_hw_get_operating_mode() == RS_MODE_STA);

    /* Valid slots 0..15 succeed and write MMIO table */
    assert(openmac_hw_crypto_set_key(0u, peer, RS_KEY_CIPHER_CCMP_128, key, true));
    assert(openmac_hw_crypto_set_key(15u, peer, RS_KEY_CIPHER_CCMP_128, key, false));
    assert(WIFI_CRYPTO_CTRL_REG == ((1u << 0) | (1u << 15)));
    assert(_MMIO_DWORD(WIFI_CRYPTO_KEY_TABLE_BASE + 0x00u) == 0x33221102u);
    assert((_MMIO_DWORD(WIFI_CRYPTO_KEY_TABLE_BASE + 0x04u) & 0x0113ffffu)
           == (0x44u | (0x55u << 8) | (3u << 16) | (1u << 20) | (1u << 24)));
    assert(_MMIO_DWORD(WIFI_CRYPTO_KEY_TABLE_BASE + 0x08u) == 0x03020100u);
    assert(_MMIO_DWORD(WIFI_CRYPTO_KEY_TABLE_BASE + 0x14u) == 0x0f0e0d0cu);

    /* Switching to MESH gates off HW RX crypto; switching back restores it */
    openmac_hw_set_operating_mode(RS_MODE_MESH);
    assert(WIFI_CRYPTO_CTRL_REG == 0u);
    openmac_hw_set_operating_mode(RS_MODE_STA);
    assert(WIFI_CRYPTO_CTRL_REG == ((1u << 0) | (1u << 15)));

    /* RX HW crypto status mapping */
    uint8_t pkt_buf[sizeof(wifi_promiscuous_pkt_openmac_t) + 48];
    memset(pkt_buf, 0, sizeof(pkt_buf));
    wifi_promiscuous_pkt_openmac_t *pkt = (wifi_promiscuous_pkt_openmac_t *)pkt_buf;
    dma_list_item item = {0};
    item.packet = pkt;
    pkt->rx_ctrl.sig_len = 36u;
    pkt->payload[0] = 0x08u; /* Data */
    pkt->payload[1] = 0x42u; /* Protected + FromDS */
    pkt->payload[4] = 0x02u; /* Unicast RA */
    memcpy(pkt->payload + 10, peer, 6);

    pkt->rx_ctrl.rx_state = 0u;
    assert(openmac_hw_dma_get_hw_crypto_status(&item) == RS_RX_CRYPTO_HW_OK);

    pkt->rx_ctrl.rx_state = 0x40u;
    assert(openmac_hw_dma_get_hw_crypto_status(&item) == RS_RX_CRYPTO_HW_KEY_MISS);
    pkt->rx_ctrl.rx_state = 0x05u;
    assert(openmac_hw_dma_get_hw_crypto_status(&item) == RS_RX_CRYPTO_HW_KEY_MISS);

    pkt->rx_ctrl.rx_state = 0x41u;
    assert(openmac_hw_dma_get_hw_crypto_status(&item) == RS_RX_CRYPTO_HW_MIC_ERR);

    /* Clear keys and verify bounds check on clear */
    openmac_hw_crypto_clear_key(16u);
    openmac_hw_crypto_clear_key(0u);
    assert(_MMIO_DWORD(WIFI_CRYPTO_KEY_TABLE_BASE + 0x08u) == 0u);
    assert(WIFI_CRYPTO_CTRL_REG == (1u << 15));
    openmac_hw_crypto_clear_key(15u);
    assert(WIFI_CRYPTO_CTRL_REG == 0u);
}

static void test_ba_rx_setup_and_teardown(void)
{
    mmio_reset();
    memset(s_ba_rx_sessions, 0, sizeof(s_ba_rx_sessions));
    s_ba_rx_active_count = 0u;

    const uint8_t peer[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01 };
    assert(!openmac_hw_ba_rx_setup(NULL, 0u, 10u, 8u));
    assert(!openmac_hw_ba_rx_setup(peer, 8u, 10u, 8u));
    assert(!openmac_hw_ba_rx_setup(peer, 0u, 10u, 0u));
    assert(!openmac_hw_ba_rx_setup(peer, 0u, 10u, 65u));

    assert(openmac_hw_ba_rx_setup(peer, 3u, 0x123u, 8u));
    assert(s_ba_rx_active_count == 1u);
    assert((WIFI_MAC_RX_AGG_CTRL & (1u << 27)) != 0u);
    assert(WIFI_MAC_BA_WIN_CFG == ((8u << 8) | 126u));
    assert(_MMIO_DWORD(WIFI_MAC_BA_TABLE_BASE + 0x18u) == 0u);
    assert(_MMIO_DWORD(WIFI_MAC_BA_TABLE_BASE + 0x34u) == 0u);
    assert(_MMIO_DWORD(WIFI_MAC_BA_TABLE_BASE + 0x50u) == 0u);

    /* Fill remaining 15 slots across peers/TIDs, then verify 17th fails */
    for (uint8_t i = 1u; i < HW_BA_RX_MAX_SESSIONS; i++) {
        uint8_t p[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, (uint8_t)(i + 1u) };
        assert(openmac_hw_ba_rx_setup(p, (uint8_t)(i & 7u), i, 16u));
    }
    assert(s_ba_rx_active_count == HW_BA_RX_MAX_SESSIONS);
    assert(WIFI_MAC_BA_WIN_CFG == ((16u << 8) | 126u));
    uint8_t extra[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xfe };
    assert(!openmac_hw_ba_rx_setup(extra, 0u, 1u, 8u));

    /* Updating an existing session succeeds even when full; win_size 64 clamps hw window to 63 */
    assert(openmac_hw_ba_rx_setup(peer, 3u, 0x456u, 64u));
    assert(s_ba_rx_active_count == HW_BA_RX_MAX_SESSIONS);
    assert(s_ba_rx_sessions[0].ssn == 0x456u && s_ba_rx_sessions[0].win_size == 64u);
    assert(WIFI_MAC_BA_WIN_CFG == ((63u << 8) | 126u));

    /* Teardown frees a slot and preserves WIFI_MAC_RX_AGG_CTRL / WIFI_MAC_BA_WIN_CFG */
    openmac_hw_ba_rx_teardown(peer, 3u);
    assert(s_ba_rx_active_count == (HW_BA_RX_MAX_SESSIONS - 1u));
    assert(openmac_hw_ba_rx_setup(extra, 0u, 1u, 8u));
    assert(s_ba_rx_active_count == HW_BA_RX_MAX_SESSIONS);

    openmac_hw_ba_rx_teardown(extra, 0u);
    for (uint8_t i = 1u; i < HW_BA_RX_MAX_SESSIONS; i++) {
        uint8_t p[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, (uint8_t)(i + 1u) };
        openmac_hw_ba_rx_teardown(p, (uint8_t)(i & 7u));
    }
    assert(s_ba_rx_active_count == 0u);
    assert((WIFI_MAC_RX_AGG_CTRL & (1u << 27)) != 0u);
    assert(WIFI_MAC_BA_WIN_CFG == ((63u << 8) | 126u));
}

static void test_operating_mode_and_rx_filter_accept(void)
{
    mmio_reset();
    const uint8_t mac1[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x01 };
    const uint8_t mac2[6] = { 0x02, 0x10, 0x20, 0x30, 0x40, 0x02 };
    const uint8_t other[6] = { 0x02, 0x99, 0x99, 0x99, 0x99, 0x99 };
    const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    memcpy(iface_1_mac_addr, mac1, 6);
    memcpy(iface_2_mac_addr, mac2, 6);

    uint8_t pkt_buf[sizeof(wifi_promiscuous_pkt_openmac_t) + 64];
    memset(pkt_buf, 0, sizeof(pkt_buf));
    wifi_promiscuous_pkt_openmac_t *pkt = (wifi_promiscuous_pkt_openmac_t *)pkt_buf;

    assert(!should_accept_rx_frame(NULL));
    pkt->rx_ctrl.sig_len = 20u;
    assert(!should_accept_rx_frame(pkt));

    /* Control BAR (ftype=1, stype=8 -> fc0=0x84) & BA (stype=9 -> fc0=0x94) pass through */
    openmac_hw_set_operating_mode(RS_MODE_STA);
    pkt->rx_ctrl.sig_len = 24u;
    pkt->payload[0] = 0x84u; /* BAR */
    memcpy(pkt->payload + 4, mac1, 6);
    assert(should_accept_rx_frame(pkt));

    pkt->payload[0] = 0x94u; /* BA */
    assert(should_accept_rx_frame(pkt));

    /* Other control frames (ACK 0xD4) or multicast BAR rejected */
    pkt->payload[0] = 0xd4u;
    assert(!should_accept_rx_frame(pkt));
    pkt->payload[0] = 0x84u;
    memcpy(pkt->payload + 4, bcast, 6);
    assert(!should_accept_rx_frame(pkt));

    /* APSTA accepts BAR/BA addressed to iface_2_mac_addr, STA rejects iface_2 */
    memcpy(pkt->payload + 4, mac2, 6);
    assert(!should_accept_rx_frame(pkt));
    openmac_hw_set_operating_mode(RS_MODE_APSTA);
    assert(should_accept_rx_frame(pkt));

    /* Mesh mode accepts 4-addr unicast data & 3/4-addr multicast, rejects 3-addr unicast */
    openmac_hw_set_operating_mode(RS_MODE_MESH);
    WIFI_RX_SNIFFER_CTRL |= (1u << 15) | 0xe0u;
    assert((WIFI_RX_SNIFFER_CTRL & (1u << 15)) != 0u);

    pkt->rx_ctrl.sig_len = 40u;
    pkt->payload[0] = 0x08u; /* Data */
    pkt->payload[1] = 0x03u; /* 4-addr ToDS=1, FromDS=1 */
    memcpy(pkt->payload + 4, mac1, 6);
    assert(should_accept_rx_frame(pkt));

    pkt->payload[1] = 0x02u; /* 3-addr FromDS=1 unicast */
    assert(!should_accept_rx_frame(pkt));

    memcpy(pkt->payload + 4, bcast, 6);
    assert(should_accept_rx_frame(pkt)); /* 3-addr multicast accepted in mesh */

    memcpy(pkt->payload + 4, other, 6);
    assert(!should_accept_rx_frame(pkt));

    /* Switching out of MESH clears sniffer bits and rejects 4-addr data */
    openmac_hw_set_operating_mode(RS_MODE_STA);
    assert((WIFI_RX_SNIFFER_CTRL & ((1u << 15) | 0xe0u)) == 0u);
    pkt->payload[1] = 0x03u;
    memcpy(pkt->payload + 4, mac1, 6);
    assert(!should_accept_rx_frame(pkt));
    pkt->payload[1] = 0x02u;
    assert(should_accept_rx_frame(pkt));

    /* Exercise safe static housekeeping paths so no dead-code warnings occur */
    setup_interrupt();
    recover_rx_chain();
    handle_rx_messages();
    process_tx_complete();
    reclaim_tx_errors_and_timeouts(false);
    (void)&setup_rx_chain;
    (void)&submit_tx_frames;
}

static void test_hwinit_s3_and_esp32(void)
{
    /* Test ESP32-S3 hal_init_s3 via hwinit() */
    mmio_reset();
    s_coex_hal_init_calls = 0u;
    s_mock_time_us = 0x12345678LL;
    hwinit();

    assert(s_coex_hal_init_calls == 1u);
    assert(_MMIO_DWORD(0x60033c34u) == 0x19a879e0u);
    assert(_MMIO_DWORD(0x60033120u) == 0x23006u);
    assert(_MMIO_DWORD(0x6003316cu) == 0xffu);
    assert(_MMIO_DWORD(0x60033800u) == 0u);
    assert(_MMIO_DWORD(0x60033840u) == 0u);
    assert((_MMIO_DWORD(0x60033c64u) & 0xfff00000u) == 0x3fc00000u);
    assert(_MMIO_DWORD(0x60035010u) == 0x12345678u);

    hal_mac_tsf_reset_openmac(1u);
    assert(_MMIO_DWORD(0x60035010u) == 0u);
    assert((_MMIO_DWORD(0x60035028u) & (1u << 31)) != 0u);

    /* Test legacy ESP32 hal_init_esp32(), ic_enable_rx_esp32(), and TSF reset */
    mmio_reset();
    _MMIO_DWORD(0x3ff73800u) = 0xdeadbeefu;
    _MMIO_DWORD(0x3ff73840u) = 0xffffffffu;
    esp32_hwinit();

    assert(_MMIO_DWORD(0x3ff73c44u) == 0x19a879e0u);
    assert(_MMIO_DWORD(0x3ff73120u) == 0x23006u);
    assert(_MMIO_DWORD(0x3ff7316cu) == 0xffu);
    assert(_MMIO_DWORD(0x3ff73800u) == 0u);
    assert(_MMIO_DWORD(0x3ff73840u) == 0u);
    assert((_MMIO_DWORD(0x3ff73084u) & 0x80000000u) != 0u);
    assert(_MMIO_DWORD(0x3ff75010u) == 0x12345678u);

    hal_mac_tsf_reset_esp32(1u);
    assert(_MMIO_DWORD(0x3ff75010u) == 0u);
    assert((_MMIO_DWORD(0x3ff75028u) & (1u << 31)) != 0u);
}

int main(void)
{
    test_channel_and_bw_bounds();
    test_crypto_slots_and_rx_status();
    test_ba_rx_setup_and_teardown();
    test_operating_mode_and_rx_filter_accept();
    test_hwinit_s3_and_esp32();
    free(s_mock_queue.items);
    s_mock_queue.items = NULL;
    printf("test_hardware_mmio: ALL PASSED\n");
    return 0;
}
