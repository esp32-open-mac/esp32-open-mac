#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "sdkconfig.h"
#include "80211_mac_interface.h"

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"

#define IEEE80211_MAX_FRAME_LEN   (2352)
#define IEEE80211_MAX_PAYLOAD_LEN (2304)

#define NUM_TX_SMART_FRAME_BUFFERS (16)
#define NUM_RX_BUFFERS             (16)
#define MAC_EVENT_QUEUE_DEPTH      (64)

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
	uint8_t* buffer;
	bool in_use;
	size_t buffersize;
} mac_rx_frame_t;

static QueueHandle_t rust_mac_event_queue = NULL;
static smart_frame_tracker_t smart_frame_tracker_list[NUM_TX_SMART_FRAME_BUFFERS] = {{0}};
static mac_rx_frame_t mac_rx_frame_list[NUM_RX_BUFFERS] = {{0}};
static portMUX_TYPE s_smart_frame_mux = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_rx_frame_mux = portMUX_INITIALIZER_UNLOCKED;
static volatile uint32_t s_rx_queue_drop_count = 0;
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

void interface_init(void) {
	if (init_done) {
		return;
	}

	rust_mac_event_queue = xQueueCreate(MAC_EVENT_QUEUE_DEPTH, sizeof(rust_mac_event_queue_item_t));
	assert(rust_mac_event_queue);

	for (int i = 0; i < NUM_TX_SMART_FRAME_BUFFERS; i++) {
		uint8_t* payload = heap_caps_malloc(IEEE80211_MAX_FRAME_LEN, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
		assert_internal_dma_ptr(payload);
		rs_smart_frame_t* smart_frame = heap_caps_malloc(sizeof(rs_smart_frame_t), MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
		assert(smart_frame != NULL);
		smart_frame->payload = payload;
		smart_frame->payload_length = 0;
		smart_frame->payload_size = IEEE80211_MAX_FRAME_LEN;
		smart_frame->rate = 0;
		smart_frame_tracker_list[i].frame = smart_frame;
		smart_frame_tracker_list[i].in_use = false;
	}
	for (int i = 0; i < NUM_RX_BUFFERS; i++) {
		uint8_t* buffer = heap_caps_malloc(IEEE80211_MAX_PAYLOAD_LEN, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
		assert_internal_dma_ptr(buffer);
		mac_rx_frame_t rx_frame = {.buffer = buffer, .buffersize = IEEE80211_MAX_PAYLOAD_LEN, .in_use = false};
		mac_rx_frame_list[i] = rx_frame;
	}
	init_done = true;
}

bool rs_get_next_mac_event_raw(uint32_t ms_to_wait, rs_event_type_t* event_type, void** ptr, size_t* len) {
	rust_mac_event_queue_item_t item;
	if (!rust_mac_event_queue) {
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

int64_t rs_get_time_us(void) {
	return esp_timer_get_time();
}

// Declaration from IP / netif layer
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

/*
  Called from the ESP-NETIF stack to recycle a MAC RX frame after it was consumed.
*/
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
			smart_frame_tracker_list[i].frame->payload_length = 0;
			found = smart_frame_tracker_list[i].frame;
			break;
		}
	}
	portEXIT_CRITICAL(&s_smart_frame_mux);
	return found;
}

// Declaration from hardware layer
bool transmit_80211_frame(rs_smart_frame_t* frame);

/*
  Called from the hardware stack to recycle a smart frame after it was sent
*/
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

// Called from hardware to hand frames it received to the MAC stack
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

void request_tx_pwctrl_background(void);
void request_coex_tbtt(void);

void rs_request_tx_pwctrl_background(void) {
	request_tx_pwctrl_background();
}

void rs_notify_coex_tbtt(void) {
	request_coex_tbtt();
}

// Called from the C ESP-NETIF stack to request the MAC stack to TX a frame
// This function does NOT take ownership of the frame, so the caller may reuse the buffer immediately after return
void c_transmit_data_frame(rs_mac_interface_type_t interface, uint8_t* frame, size_t len) {
	if (!rust_mac_event_queue) {
		ESP_LOGW(TAG, "netif-tx before MAC queue initialisation");
		return;
	}
	if (!frame || len == 0) {
		return;
	}

	uint8_t* queued_buffer = malloc(1 + len);
	if (!queued_buffer) {
		ESP_LOGW(TAG, "netif-tx OOM (%u bytes)", (unsigned)(1 + len));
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

#if CONFIG_OPENMAC_MAC_BACKEND_C
/* Weak fallback until components/openmac_mesh provides the strong rust_mac_task() symbol */
__attribute__((weak)) void rust_mac_task(void) {
	ESP_LOGW(TAG, "openmac_mesh not linked yet; running idle MAC stub");
	while (true) {
		rs_event_type_t event_type = 0;
		void* ptr = NULL;
		size_t len = 0;
		if (rs_get_next_mac_event_raw(1000, &event_type, &ptr, &len)) {
			if (event_type == EVENT_TYPE_PHY_RX_DATA && ptr) {
				rs_recycle_dma_item((dma_list_item*)ptr);
			} else if (event_type == EVENT_TYPE_MAC_TX_DATA_FRAME && ptr) {
				rs_recycle_mac_tx_data((uint8_t*)ptr);
			}
		}
	}
}
#endif

void c_mac_task(void) {
	interface_init();
	rust_mac_task();
}
