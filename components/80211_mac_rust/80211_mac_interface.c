#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "80211_mac_interface.h"

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

#define IEEE80211_MAX_FRAME_LEN   (2352)
#define IEEE80211_MAX_PAYLOAD_LEN (2304)

#define NUM_TX_SMART_FRAME_BUFFERS (8)
#define NUM_TX_STATUS_BUFFERS      (16)
#define NUM_RX_BUFFERS             (8)
#define MAC_EVENT_QUEUE_DEPTH      (64)
#define MAC_CMD_QUEUE_DEPTH        (16)

static const char* TAG = "80211_iface";

typedef struct {
    void* ptr;
    rs_event_type_t event_type;
    size_t len;
} rust_mac_event_queue_item_t;

typedef struct {
    rs_smart_frame_t* frame;
    bool in_use;
} smart_frame_tracker_t;

typedef struct {
    rs_tx_status_t status;
    bool in_use;
} tx_status_tracker_t;

typedef struct {
    uint8_t* buffer;
    bool in_use;
    size_t buffersize;
} mac_rx_frame_t;

static QueueHandle_t rust_mac_event_queue = NULL;
static QueueHandle_t s_mac_cmd_queue = NULL;
static smart_frame_tracker_t smart_frame_tracker_list[NUM_TX_SMART_FRAME_BUFFERS] = {{0}};
static tx_status_tracker_t s_tx_status_pool[NUM_TX_STATUS_BUFFERS] = {{{{0}}, false}};
static mac_rx_frame_t mac_rx_frame_list[NUM_RX_BUFFERS] = {{0}};
static portMUX_TYPE s_smart_frame_mux = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_tx_status_mux = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_rx_frame_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t s_rx_queue_drop_count = 0;
static volatile uint32_t s_netif_tx_oom_drops = 0;
static volatile rs_operating_mode_t s_operating_mode = RS_MODE_MESH;
static bool init_done = false;

static void assert_internal_dma_ptr(const void* ptr) {
    assert(ptr != NULL);
    assert((((uint32_t)ptr) & 0x3U) == 0U);
#if CONFIG_IDF_TARGET_ESP32S3
    assert((((uint32_t)ptr) & 0xfff00000U) == 0x3fc00000U);
#elif CONFIG_IDF_TARGET_ESP32
    assert((((uint32_t)ptr) & 0xfff00000U) == 0x3ff00000U);
#endif
}

static void reset_smart_frame_metadata(rs_smart_frame_t* frame) {
    frame->payload_length = 0;
    frame->rate = 0;
    frame->flags = RS_TX_FLAG_NONE;
    frame->crypto_key_slot = RS_CRYPTO_KEY_SLOT_NONE;
    frame->tid = 0;
    frame->tx_retries_limit = 7;
    frame->tx_ctx = NULL;
}

void interface_init(void) {
    if (init_done) {
        return;
    }

    rust_mac_event_queue = xQueueCreate(MAC_EVENT_QUEUE_DEPTH, sizeof(rust_mac_event_queue_item_t));
    assert(rust_mac_event_queue);

    s_mac_cmd_queue = xQueueCreate(MAC_CMD_QUEUE_DEPTH, sizeof(rs_mac_cmd_t));
    assert(s_mac_cmd_queue);

    ESP_LOGI(TAG, "interface_init: internal DMA heap free=%u largest=%u",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
    for (int i = 0; i < NUM_TX_SMART_FRAME_BUFFERS; i++) {
        uint8_t* payload = heap_caps_malloc(IEEE80211_MAX_FRAME_LEN, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        assert_internal_dma_ptr(payload);
        rs_smart_frame_t* smart_frame = heap_caps_malloc(sizeof(rs_smart_frame_t), MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        assert(smart_frame != NULL);
        smart_frame->payload = payload;
        smart_frame->payload_size = IEEE80211_MAX_FRAME_LEN;
        reset_smart_frame_metadata(smart_frame);
        smart_frame_tracker_list[i].frame = smart_frame;
        smart_frame_tracker_list[i].in_use = false;
    }

    for (int i = 0; i < NUM_TX_STATUS_BUFFERS; i++) {
        memset(&s_tx_status_pool[i], 0, sizeof(s_tx_status_pool[i]));
    }

    for (int i = 0; i < NUM_RX_BUFFERS; i++) {
        uint8_t* buffer = heap_caps_malloc(IEEE80211_MAX_PAYLOAD_LEN, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        assert_internal_dma_ptr(buffer);
        mac_rx_frame_t rx_frame = {.buffer = buffer, .buffersize = IEEE80211_MAX_PAYLOAD_LEN, .in_use = false};
        mac_rx_frame_list[i] = rx_frame;
    }
    ESP_LOGI(TAG, "interface_init done: internal DMA heap free=%u",
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL));
    init_done = true;
}

bool rs_get_next_mac_event_raw(uint32_t ms_to_wait, rs_event_type_t* event_type, void** ptr, size_t* len) {
    rust_mac_event_queue_item_t item;
    if (!rust_mac_event_queue || !event_type || !ptr || !len) {
        return false;
    }
    if (xQueueReceive(rust_mac_event_queue, &item, pdMS_TO_TICKS(ms_to_wait))) {
        *event_type = item.event_type;
        *ptr = item.ptr;
        *len = item.len;
        return true;
    }
    return false;
}

/* Number of events currently waiting for the Rust MAC task (0 = MAC loop is idle). */
uint32_t rs_mac_event_queue_depth(void) {
    if (!rust_mac_event_queue) {
        return 0;
    }
    return (uint32_t)uxQueueMessagesWaiting(rust_mac_event_queue);
}

int64_t rs_get_time_us(void) {
    return esp_timer_get_time();
}

void rs_task_yield_or_delay(uint32_t ms) {
    if (ms == 0U) {
        taskYIELD();
    } else {
        TickType_t ticks = pdMS_TO_TICKS(ms);
        vTaskDelay(ticks > 0 ? ticks : 1);
    }
}

void rs_task_delay_ms(uint32_t ms) {
    rs_task_yield_or_delay(ms);
}

/* Declaration from IP / netif layer */
void openmac_netif_receive(rs_mac_interface_type_t interface, void* buffer, size_t len);

/* Called from the MAC stack, to obtain a frame to receive MAC data in and pass it to ESP-NETIF */
uint8_t* rs_get_mac_rx_frame(size_t size_required) {
    uint8_t* found = NULL;
    portENTER_CRITICAL(&s_rx_frame_mux);
    for (int i = 0; i < NUM_RX_BUFFERS; i++) {
        if (!mac_rx_frame_list[i].in_use && mac_rx_frame_list[i].buffersize >= size_required) {
            mac_rx_frame_list[i].in_use = true;
            found = mac_rx_frame_list[i].buffer;
            break;
        }
    }
    portEXIT_CRITICAL(&s_rx_frame_mux);
    if (found) {
        ESP_LOGD(TAG, "handing out rx frame %p", found);
    }
    return found;
}

/* Called from the MAC stack, to pass a previously obtained data frame buffer to ESP-NETIF. Expects Ethernet format. */
void rs_rx_mac_frame(rs_mac_interface_type_t interface, uint8_t* frame, size_t len) {
    openmac_netif_receive(interface, frame, len);
}

/* Called from the ESP-NETIF stack to recycle a MAC RX frame after it was consumed. */
void c_recycle_mac_rx_frame(uint8_t* buffer) {
    bool recycled = false;
    portENTER_CRITICAL(&s_rx_frame_mux);
    for (int i = 0; i < NUM_RX_BUFFERS; i++) {
        if (mac_rx_frame_list[i].buffer == buffer) {
            mac_rx_frame_list[i].in_use = false;
            recycled = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_rx_frame_mux);
    if (!recycled) {
        ESP_LOGE(TAG, "attempted to recycle unknown rx buffer %p", buffer);
        abort();
    }
    ESP_LOGD(TAG, "recycled rx frame %p", buffer);
}

/* Called from the MAC stack, to obtain a smart frame from the hardware, which can then be filled in */
rs_smart_frame_t* rs_get_smart_frame(size_t size_required) {
    rs_smart_frame_t* found = NULL;
    portENTER_CRITICAL(&s_smart_frame_mux);
    for (int i = 0; i < NUM_TX_SMART_FRAME_BUFFERS; i++) {
        if (!smart_frame_tracker_list[i].in_use && smart_frame_tracker_list[i].frame->payload_size >= size_required) {
            smart_frame_tracker_list[i].in_use = true;
            reset_smart_frame_metadata(smart_frame_tracker_list[i].frame);
            found = smart_frame_tracker_list[i].frame;
            break;
        }
    }
    portEXIT_CRITICAL(&s_smart_frame_mux);
    return found;
}

/* Declaration from hardware layer */
bool transmit_80211_frame(rs_smart_frame_t* frame);

/* Called from the hardware stack to recycle a smart frame after it was sent */
void c_recycle_tx_smart_frame(rs_smart_frame_t* frame) {
    if (!frame) {
        return;
    }
    bool recycled = false;
    portENTER_CRITICAL(&s_smart_frame_mux);
    for (int i = 0; i < NUM_TX_SMART_FRAME_BUFFERS; i++) {
        if (smart_frame_tracker_list[i].frame == frame) {
            smart_frame_tracker_list[i].in_use = false;
            recycled = true;
            break;
        }
    }
    portEXIT_CRITICAL(&s_smart_frame_mux);
    if (!recycled) {
        ESP_LOGE(TAG, "attempted to recycle unknown smart frame %p", frame);
        abort();
    }
}

void rs_recycle_tx_smart_frame(rs_smart_frame_t* frame) {
    c_recycle_tx_smart_frame(frame);
}

bool rs_transmit_80211_frame(rs_smart_frame_t* frame) {
    return transmit_80211_frame(frame);
}

/* Called from the MAC stack, to TX a smart frame previously obtained via rs_get_smart_frame */
void rs_tx_smart_frame(rs_smart_frame_t* frame) {
    if (!transmit_80211_frame(frame)) {
        c_recycle_tx_smart_frame(frame);
    }
}

/* Weak hardware hooks overridden by main/hardware.c (M2) and components/esp_wifi (M5) */
__attribute__((weak)) bool openmac_hw_transmit_ampdu_batch(const rs_tx_ampdu_batch_t* batch) {
    if (!batch || batch->count == 0u || batch->count > RS_AMPDU_MAX_SUBFRAMES) {
        return false;
    }
    bool any_ok = false;
    for (uint8_t i = 0; i < batch->count; i++) {
        rs_smart_frame_t* f = batch->frames[i];
        if (!f) {
            continue;
        }
        if (transmit_80211_frame(f)) {
            any_ok = true;
        } else {
            c_recycle_tx_smart_frame(f);
        }
    }
    return any_ok;
}

bool rs_transmit_ampdu_batch(const rs_tx_ampdu_batch_t* batch) {
    return openmac_hw_transmit_ampdu_batch(batch);
}

void c_post_tx_status(const rs_tx_status_t* status) {
    if (!status || !rust_mac_event_queue) {
        return;
    }
    rs_tx_status_t* slot = NULL;
    portENTER_CRITICAL(&s_tx_status_mux);
    for (int i = 0; i < NUM_TX_STATUS_BUFFERS; i++) {
        if (!s_tx_status_pool[i].in_use) {
            s_tx_status_pool[i].in_use = true;
            s_tx_status_pool[i].status = *status;
            slot = &s_tx_status_pool[i].status;
            break;
        }
    }
    portEXIT_CRITICAL(&s_tx_status_mux);
    if (!slot) {
        return;
    }
    rust_mac_event_queue_item_t to_queue = {
        .ptr = slot,
        .event_type = EVENT_TYPE_PHY_TX_STATUS,
        .len = sizeof(*slot),
    };
    if (xQueueSendToBack(rust_mac_event_queue, &to_queue, 0) != pdTRUE) {
        rs_recycle_tx_status(slot);
    }
}

void rs_recycle_tx_status(rs_tx_status_t* status) {
    if (!status) {
        return;
    }
    portENTER_CRITICAL(&s_tx_status_mux);
    for (int i = 0; i < NUM_TX_STATUS_BUFFERS; i++) {
        if (&s_tx_status_pool[i].status == status) {
            s_tx_status_pool[i].in_use = false;
            break;
        }
    }
    portEXIT_CRITICAL(&s_tx_status_mux);
}

__attribute__((weak)) rs_rx_hw_crypto_status_t openmac_hw_dma_get_hw_crypto_status(const dma_list_item* item) {
    (void)item;
    return RS_RX_CRYPTO_NONE;
}

rs_rx_hw_crypto_status_t rs_dma_get_hw_crypto_status(const dma_list_item* item) {
    return openmac_hw_dma_get_hw_crypto_status(item);
}

/* Called from hardware to hand frames it received to the MAC stack */
void c_hand_rx_to_mac_stack(dma_list_item* item) {
    if (!item) {
        return;
    }
    if (!rust_mac_event_queue) {
        rs_recycle_dma_item(item);
        return;
    }
    rust_mac_event_queue_item_t to_queue = {
        .ptr = item,
        .event_type = EVENT_TYPE_PHY_RX_DATA,
        .len = 0,
    };
    if (xQueueSendToBack(rust_mac_event_queue, &to_queue, 0) != pdTRUE) {
        s_rx_queue_drop_count++;
        rs_recycle_dma_item(item);
        ESP_LOGW(TAG, "MAC RX queue full, dropped frame (drops=%lu)", (unsigned long)s_rx_queue_drop_count);
    }
}

void rs_mark_iface_up(rs_mac_interface_type_t interface) {
    openmac_netif_up(interface);
}

void rs_mark_iface_down(rs_mac_interface_type_t interface) {
    openmac_netif_down(interface);
}

void rs_recycle_mac_tx_data(uint8_t* data) {
    free(data);
}

void request_channel_change(uint8_t channel);

void rs_change_channel(uint8_t channel) {
    request_channel_change(channel);
}

__attribute__((weak)) void openmac_hw_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw) {
    (void)bw;
    request_channel_change(primary_channel);
}

void rs_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw) {
    openmac_hw_change_channel_ex(primary_channel, bw);
}

void filters_set_scanning_mode(uint8_t interface, const uint8_t* own_mac);
void filters_set_client_mode(uint8_t interface, const uint8_t* own_mac, const uint8_t* bssid);
void filters_set_ap_mode(uint8_t interface, const uint8_t* bssid);
void filters_set_mesh_mode(uint8_t interface, const uint8_t* own_mac);

void rs_filters_set_scanning(uint8_t interface, const uint8_t* own_mac) {
    filters_set_scanning_mode(interface, own_mac);
}

void rs_filters_set_client_with_bssid(uint8_t interface, const uint8_t* own_addr, const uint8_t* bssid) {
    filters_set_client_mode(interface, own_addr, bssid);
}

void rs_filters_set_ap_mode(uint8_t interface, const uint8_t* addr) {
    filters_set_ap_mode(interface, addr);
}

void rs_filters_set_mesh_mode(uint8_t interface, const uint8_t* own_addr) {
    filters_set_mesh_mode(interface, own_addr);
}

__attribute__((weak)) bool openmac_hw_crypto_set_key(uint8_t slot,
                                                     const uint8_t mac[6],
                                                     rs_key_cipher_t cipher,
                                                     const uint8_t key[16],
                                                     bool is_pairwise) {
    (void)slot;
    (void)mac;
    (void)cipher;
    (void)key;
    (void)is_pairwise;
    return false;
}

__attribute__((weak)) void openmac_hw_crypto_clear_key(uint8_t slot) {
    (void)slot;
}

bool rs_hw_crypto_set_key(uint8_t slot,
                          const uint8_t mac[6],
                          rs_key_cipher_t cipher,
                          const uint8_t key[16],
                          bool is_pairwise) {
    return openmac_hw_crypto_set_key(slot, mac, cipher, key, is_pairwise);
}

void rs_hw_crypto_clear_key(uint8_t slot) {
    openmac_hw_crypto_clear_key(slot);
}

__attribute__((weak)) bool openmac_hw_ba_rx_setup(const uint8_t peer_mac[6],
                                                  uint8_t tid,
                                                  uint16_t ssn,
                                                  uint8_t win_size) {
    (void)peer_mac;
    (void)tid;
    (void)ssn;
    (void)win_size;
    return false;
}

__attribute__((weak)) void openmac_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid) {
    (void)peer_mac;
    (void)tid;
}

bool rs_hw_ba_rx_setup(const uint8_t peer_mac[6], uint8_t tid, uint16_t ssn, uint8_t win_size) {
    return openmac_hw_ba_rx_setup(peer_mac, tid, ssn, win_size);
}

void rs_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid) {
    openmac_hw_ba_rx_teardown(peer_mac, tid);
}

__attribute__((weak)) void openmac_hw_set_operating_mode(rs_operating_mode_t mode) {
    (void)mode;
}

void rs_set_operating_mode(rs_operating_mode_t mode) {
    s_operating_mode = mode;
    openmac_hw_set_operating_mode(mode);
}

void rs_get_iface_mac(rs_mac_interface_type_t iface, uint8_t out_mac[6]) {
    if (!out_mac) {
        return;
    }
    switch (iface) {
        case STA_2_MAC_INTERFACE_TYPE:
        case AP_1_MAC_INTERFACE_TYPE:
        case AP_2_MAC_INTERFACE_TYPE:
            memcpy(out_mac, iface_2_mac_addr, 6);
            break;
        case STA_1_MAC_INTERFACE_TYPE:
        case MESH_1_MAC_INTERFACE_TYPE:
        default:
            memcpy(out_mac, iface_1_mac_addr, 6);
            break;
    }
}

__attribute__((weak)) bool openmac_wifi_get_runtime_cfg(rs_openmac_cfg_t* out_cfg) {
    (void)out_cfg;
    return false;
}

static void copy_cfg_str(uint8_t* dst, uint8_t* dst_len, size_t max_len, const char* src) {
    if (!src) {
        *dst_len = 0;
        return;
    }
    size_t len = strlen(src);
    if (len > max_len) {
        len = max_len;
    }
    memcpy(dst, src, len);
    *dst_len = (uint8_t)len;
}

void rs_get_runtime_cfg(rs_openmac_cfg_t* out_cfg) {
    if (!out_cfg) {
        return;
    }
    memset(out_cfg, 0, sizeof(*out_cfg));
    if (openmac_wifi_get_runtime_cfg(out_cfg)) {
        return;
    }

#if CONFIG_OPENMAC_MODE_MESH
    out_cfg->mode = RS_MODE_MESH;
#else
    out_cfg->mode = RS_MODE_STA;
#endif
#ifdef CONFIG_OPENMAC_MESH_CHANNEL
    out_cfg->channel = (uint8_t)CONFIG_OPENMAC_MESH_CHANNEL;
#else
    out_cfg->channel = 1;
#endif
    out_cfg->bandwidth = RS_BW_20;
    out_cfg->ht_enabled = true;
    out_cfg->ampdu_enabled = true;
    out_cfg->hw_crypto_enabled = true;

#ifdef CONFIG_OPENMAC_MESH_ID
    copy_cfg_str(out_cfg->mesh_id, &out_cfg->mesh_id_len, sizeof(out_cfg->mesh_id), CONFIG_OPENMAC_MESH_ID);
#else
    copy_cfg_str(out_cfg->mesh_id, &out_cfg->mesh_id_len, sizeof(out_cfg->mesh_id), "openmac-mesh");
#endif
#ifdef CONFIG_OPENMAC_MESH_PASSPHRASE
    copy_cfg_str(out_cfg->mesh_passphrase, &out_cfg->mesh_passphrase_len, sizeof(out_cfg->mesh_passphrase), CONFIG_OPENMAC_MESH_PASSPHRASE);
#endif
#ifdef CONFIG_OPENMAC_MESH_SAE_ENABLE
    out_cfg->mesh_sae_enable = CONFIG_OPENMAC_MESH_SAE_ENABLE ? true : false;
#else
    out_cfg->mesh_sae_enable = true;
#endif
#ifdef CONFIG_OPENMAC_MESH_H2E
    out_cfg->mesh_h2e_enable = CONFIG_OPENMAC_MESH_H2E ? true : false;
#else
    out_cfg->mesh_h2e_enable = true;
#endif
#ifdef CONFIG_OPENMAC_MESH_PMF_ENABLE
    out_cfg->mesh_pmf_enable = CONFIG_OPENMAC_MESH_PMF_ENABLE ? true : false;
#else
    out_cfg->mesh_pmf_enable = true;
#endif
#ifdef CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU
    out_cfg->mesh_beacon_interval_tu = (uint16_t)CONFIG_OPENMAC_MESH_BEACON_INTERVAL_TU;
#else
    out_cfg->mesh_beacon_interval_tu = 100;
#endif
    out_cfg->ap_beacon_interval_tu = 100;
    out_cfg->ap_max_connections = 8;
}

bool c_push_mac_command(const rs_mac_cmd_t* cmd) {
    if (!cmd || !s_mac_cmd_queue) {
        return false;
    }
    return xQueueSendToBack(s_mac_cmd_queue, cmd, pdMS_TO_TICKS(10)) == pdTRUE;
}

bool rs_poll_mac_command(rs_mac_cmd_t* out_cmd) {
    if (!out_cmd || !s_mac_cmd_queue) {
        return false;
    }
    return xQueueReceive(s_mac_cmd_queue, out_cmd, 0) == pdTRUE;
}

__attribute__((weak)) void openmac_wifi_post_event(int32_t event_id, const void* data, size_t len) {
    (void)event_id;
    (void)data;
    (void)len;
}

void rs_post_wifi_event(int32_t event_id, const void* data, size_t len) {
    openmac_wifi_post_event(event_id, data, len);
}

void rs_log(uint8_t level, const char* tag, const char* msg) {
    const char* safe_tag = tag ? tag : "rust_mac";
    const char* safe_msg = msg ? msg : "";
    switch (level) {
        case 0:
        case 1:
            ESP_LOGE(safe_tag, "%s", safe_msg);
            break;
        case 2:
            ESP_LOGW(safe_tag, "%s", safe_msg);
            break;
        case 3:
            ESP_LOGI(safe_tag, "%s", safe_msg);
            break;
        case 4:
            ESP_LOGD(safe_tag, "%s", safe_msg);
            break;
        default:
            ESP_LOGV(safe_tag, "%s", safe_msg);
            break;
    }
}

void request_tx_pwctrl_background(void);
void request_coex_tbtt(void);

void rs_request_tx_pwctrl_background(void) {
    request_tx_pwctrl_background();
}

void rs_notify_coex_tbtt(void) {
    request_coex_tbtt();
}

/* Called from the C ESP-NETIF stack to request the MAC stack to TX a frame.
 * This function does NOT take ownership of the frame, so the caller may reuse the buffer immediately after return. */
void c_transmit_data_frame(rs_mac_interface_type_t interface, uint8_t* frame, size_t len) {
    if (!rust_mac_event_queue) {
        ESP_LOGW(TAG, "netif-tx before MAC queue initialisation");
        return;
    }
    if (!frame || len == 0) {
        return;
    }

    if (uxQueueSpacesAvailable(rust_mac_event_queue) == 0U) {
        return;
    }

    uint8_t* queued_buffer = malloc(1 + len);
    if (!queued_buffer) {
        uint32_t drops = ++s_netif_tx_oom_drops;
        if (drops <= 5U || (drops % 1000U) == 0U) {
            ESP_LOGW(TAG, "netif-tx OOM (%u bytes, drops=%lu)",
                     (unsigned)(1 + len), (unsigned long)drops);
        } else {
            ESP_LOGD(TAG, "netif-tx OOM (%u bytes, drops=%lu)",
                     (unsigned)(1 + len), (unsigned long)drops);
        }
        return;
    }
    queued_buffer[0] = (uint8_t)interface;
    memcpy(queued_buffer + 1, frame, len);

    rust_mac_event_queue_item_t to_queue = {
        .ptr = queued_buffer,
        .event_type = EVENT_TYPE_MAC_TX_DATA_FRAME,
        .len = len + 1,
    };
    if (xQueueSendToBack(rust_mac_event_queue, &to_queue, 0) != pdTRUE) {
        rs_recycle_mac_tx_data(queued_buffer);
    }
}

void c_mac_task(void) {
    interface_init();
    rust_mac_task();
}
