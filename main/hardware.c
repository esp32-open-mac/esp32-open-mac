#include <string.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"

#include "esp_attr.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"

#include "soc/interrupts.h"
#include "soc/periph_defs.h"
#include "soc/soc.h"
#include "xtensa_api.h"

#if CONFIG_IDF_TARGET_ESP32
#include "esp32/rom/ets_sys.h"
#elif CONFIG_IDF_TARGET_ESP32S3
#include "esp32s3/rom/ets_sys.h"
#else
#error "Unsupported target for hardware.c"
#endif

#include "coex.h"
#include "proprietary.h"
#include "hardware.h"
#include "hwinit.h"
#include "80211_mac_interface.h"

#define RX_BUFFER_SIZE   1800
#define RX_BUFFER_AMOUNT 24
#define TX_SLOT_TIMEOUT_US (500000LL)

static const char *TAG = "hardware";

uint8_t iface_1_mac_addr[6] = {0};
uint8_t iface_2_mac_addr[6] = {0};

static inline void write_register(uint32_t address, uint32_t value) {
    *((volatile uint32_t *)address) = value;
}

static inline uint32_t read_register(uint32_t address) {
    return *((volatile uint32_t *)address);
}

/* Target-specific Wi-Fi MAC / WDEV register definitions */
#if CONFIG_IDF_TARGET_ESP32

#define TX_SLOT_CNT                   5
#define TX_SLOT_MASK                  0x1fU

#define MAC_TX_PLCP0_BASE             _MMIO_ADDR(0x3ff73d20)
#define MAC_TX_PLCP0_OS               (-2)

#define WIFI_TX_CONFIG_BASE           _MMIO_ADDR(0x3ff73d1c)
#define WIFI_TX_CONFIG_OS             (-2)

#define MAC_TX_PLCP1_BASE             _MMIO_ADDR(0x3ff74258)
#define MAC_TX_PLCP1_OS               (-0xf)

#define MAC_TX_PLCP2_BASE             _MMIO_ADDR(0x3ff7425c)
#define MAC_TX_PLCP2_OS               (-0xf)

#define MAC_TX_HT_SIG_BASE            _MMIO_ADDR(0x3ff74260)
#define MAC_TX_HT_SIG_OS              (-0xf)

#define MAC_TX_HT_UNKNOWN_BASE        _MMIO_ADDR(0x3ff74264)
#define MAC_TX_HT_UNKNOWN_OS          (-0xf)

#define MAC_TX_DURATION_BASE          _MMIO_ADDR(0x3ff74268)
#define MAC_TX_DURATION_OS            (-0xf)

#define WIFI_DMA_INT_STATUS           _MMIO_DWORD(0x3ff73c48)
#define WIFI_DMA_INT_CLR              _MMIO_DWORD(0x3ff73c4c)
#define WIFI_PWR_INT_STATUS           _MMIO_DWORD(0x3ff75118)
#define WIFI_PWR_INT_CLR              _MMIO_DWORD(0x3ff7511c)

#define WIFI_MAC_BITMASK_084          _MMIO_DWORD(0x3ff73084)
#define WIFI_BASE_RX_DSCR             _MMIO_DWORD(0x3ff73088)
#define WIFI_NEXT_RX_DSCR             _MMIO_DWORD(0x3ff7308c)
#define WIFI_LAST_RX_DSCR             _MMIO_DWORD(0x3ff73090)
#define WIFI_NEXT_RX_DSCR_IDLE        0x3ff00000U

#define WIFI_RX_POLICY_SLOT_0         0x3ff730d8U
#define WIFI_RX_SNIFFER_CTRL          _MMIO_DWORD(0x3ff730e4)

#define WIFI_TXQ_GET_STATE_ERROR      _MMIO_DWORD(0x3ff73cc0)
#define WIFI_TXQ_CLR_STATE_ERROR      _MMIO_DWORD(0x3ff73cbc)
#define WIFI_TXQ_GET_STATE_COMPLETE   _MMIO_DWORD(0x3ff73cc8)
#define WIFI_TXQ_CLR_STATE_COMPLETE   _MMIO_DWORD(0x3ff73cc4)

#define WIFI_MAC_ADDR_SLOT_0          0x3ff73040U
#define WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 0x3ff73064U
#define WIFI_BSSID_FILTER_ADDR_SLOT_0 _MMIO_ADDR(0x3ff73000)

#define MAC_CTRL_REG                  _MMIO_DWORD(0x3ff73cb8)
#define DMA_SRAM_ADDR_MASK            0xfff00000U
#define DMA_SRAM_ADDR_PREFIX          0x3ff00000U

#elif CONFIG_IDF_TARGET_ESP32S3

#define TX_SLOT_CNT                   4
#define TX_SLOT_MASK                  0x0fU

#define MAC_TX_PLCP0_BASE             _MMIO_ADDR(0x60033d08)
#define MAC_TX_PLCP0_OS               (-2)

#define WIFI_TX_CONFIG_BASE           _MMIO_ADDR(0x60033d04)
#define WIFI_TX_CONFIG_OS             (-2)

#define MAC_TX_PLCP1_BASE             _MMIO_ADDR(0x600342f8)
#define MAC_TX_PLCP1_OS               (-0x13)

#define MAC_TX_PLCP2_BASE             _MMIO_ADDR(0x600342fc)
#define MAC_TX_PLCP2_OS               (-0x13)

#define MAC_TX_HT_SIG_BASE            _MMIO_ADDR(0x60034300)
#define MAC_TX_HT_SIG_OS              (-0x13)

#define MAC_TX_HT_UNKNOWN_BASE        _MMIO_ADDR(0x60034310)
#define MAC_TX_HT_UNKNOWN_OS          (-0x13)

#define MAC_TX_PTI_BASE               _MMIO_ADDR(0x60034314)
#define MAC_TX_PTI_OS                 (-0x13)

#define MAC_TX_DURATION_BASE          _MMIO_ADDR(0x60034318)
#define MAC_TX_DURATION_OS            (-0x13)

#define WIFI_DMA_INT_STATUS           _MMIO_DWORD(0x60033c3c)
#define WIFI_DMA_INT_CLR              _MMIO_DWORD(0x60033c40)
#define WIFI_PWR_INT_STATUS           _MMIO_DWORD(0x60035118)
#define WIFI_PWR_INT_CLR              _MMIO_DWORD(0x6003511c)

#define WIFI_MAC_BITMASK_084          _MMIO_DWORD(0x60033084)
#define WIFI_BASE_RX_DSCR             _MMIO_DWORD(0x60033088)
#define WIFI_NEXT_RX_DSCR             _MMIO_DWORD(0x6003308c)
#define WIFI_LAST_RX_DSCR             _MMIO_DWORD(0x60033090)
#define WIFI_RX_DSCR_UPPER_BITS       _MMIO_DWORD(0x60033c64)
#define WIFI_NEXT_RX_DSCR_IDLE        0x0U

#define WIFI_RX_POLICY_SLOT_0         0x600330d8U
#define WIFI_RX_SNIFFER_CTRL          _MMIO_DWORD(0x600330e4)

#define WIFI_TXQ_GET_STATE_ERROR      _MMIO_DWORD(0x60033ca8)
#define WIFI_TXQ_CLR_STATE_ERROR      _MMIO_DWORD(0x60033ca4)
#define WIFI_TXQ_GET_STATE_COMPLETE   _MMIO_DWORD(0x60033cb0)
#define WIFI_TXQ_CLR_STATE_COMPLETE   _MMIO_DWORD(0x60033cac)

#define WIFI_MAC_ADDR_SLOT_0          0x60033040U
#define WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 0x60033064U
#define WIFI_BSSID_FILTER_ADDR_SLOT_0 _MMIO_ADDR(0x60033000)

#define MAC_CTRL_REG                  _MMIO_DWORD(0x60033ca0)
#define DMA_SRAM_ADDR_MASK            0xfff00000U
#define DMA_SRAM_ADDR_PREFIX          0x3fc00000U

#endif

typedef enum {
    RX_ENTRY,
    TX_ENTRY,
    CHANGE_CHANNEL_ENTRY,
    TX_PWCTRL_ENTRY,
    COEX_START_ENTRY,
    COEX_SCHM_ENTRY,
    COEX_TBTT_ENTRY,
    COEX_STATUS_ENTRY,
} hardware_queue_entry_type_t;

typedef struct {
    uint32_t interrupt_received;
} rx_queue_entry_t;

typedef struct {
    uint8_t *packet;
    uint32_t len;
} tx_queue_entry_t;

typedef struct {
    uint8_t channel;
} change_channel_queue_entry_t;

typedef struct {
    bool connected;
} coex_status_queue_entry_t;

typedef struct {
    hardware_queue_entry_type_t type;
    union {
        rx_queue_entry_t rx;
        tx_queue_entry_t tx;
        change_channel_queue_entry_t change_channel;
        coex_status_queue_entry_t coex_status;
    } content;
} hardware_queue_entry_t;

static SemaphoreHandle_t tx_queue_resources = NULL;
static SemaphoreHandle_t rx_queue_resources = NULL;
static QueueHandle_t hardware_event_queue = NULL;

static dma_list_item *rx_chain_begin = NULL;
static dma_list_item *rx_chain_last = NULL;
static portMUX_TYPE rx_chain_mux = portMUX_INITIALIZER_UNLOCKED;

static volatile uint32_t interrupt_count = 0;
static volatile uint32_t tx_submit_count = 0;
static volatile uint32_t tx_complete_count = 0;
static volatile uint32_t rx_frame_count = 0;
static volatile uint32_t tx_timeout_reclaim_count = 0;
static volatile bool s_hw_ready = false;

typedef struct {
    dma_list_item dma __attribute__((aligned(4)));
    rs_smart_frame_t *frame;
    int64_t tx_start_us;
    uint8_t coex_req_event;
    bool in_use;
} tx_hardware_slot_t;

static DRAM_ATTR tx_hardware_slot_t tx_slots[TX_SLOT_CNT] = {0};
static portMUX_TYPE tx_slots_mux = portMUX_INITIALIZER_UNLOCKED;

#if !CONFIG_OPENMAC_MAC_BACKEND_C
static uint32_t seqnum = 0;
#endif

static void assert_dma_internal_ptr(const void *ptr) {
    assert(ptr != NULL);
    assert((((uint32_t)ptr) & 0x3U) == 0U);
    assert((((uint32_t)ptr) & DMA_SRAM_ADDR_MASK) == DMA_SRAM_ADDR_PREFIX);
}

void request_channel_change(uint8_t channel) {
    if (!hardware_event_queue) {
        ESP_LOGW(TAG, "channel change requested before hardware queue init");
        return;
    }
    hardware_queue_entry_t msg = {
        .type = CHANGE_CHANNEL_ENTRY,
        .content.change_channel.channel = channel,
    };
    if (xQueueSendToBack(hardware_event_queue, &msg, pdMS_TO_TICKS(50)) != pdTRUE) {
        ESP_LOGE(TAG, "queueing channel change request (%u) failed", channel);
    }
}

void request_tx_pwctrl_background(void) {
    if (!hardware_event_queue) {
        return;
    }
    hardware_queue_entry_t msg = {
        .type = TX_PWCTRL_ENTRY,
    };
    (void)xQueueSendToBack(hardware_event_queue, &msg, 0);
}

static void post_coex_event(const hardware_queue_entry_t *msg) {
    if (!hardware_event_queue || !msg) {
        return;
    }
    if (xPortInIsrContext()) {
        BaseType_t hptw = pdFALSE;
        (void)xQueueSendFromISR(hardware_event_queue, msg, &hptw);
        portYIELD_FROM_ISR(hptw);
    } else {
        (void)xQueueSendToBack(hardware_event_queue, msg, 0);
    }
}

void request_coex_start(void) {
    hardware_queue_entry_t msg = {
        .type = COEX_START_ENTRY,
    };
    post_coex_event(&msg);
}

void request_coex_schm(void) {
    hardware_queue_entry_t msg = {
        .type = COEX_SCHM_ENTRY,
    };
    post_coex_event(&msg);
}

void request_coex_tbtt(void) {
    hardware_queue_entry_t msg = {
        .type = COEX_TBTT_ENTRY,
    };
    post_coex_event(&msg);
}

void request_coex_mesh_status(bool connected) {
    hardware_queue_entry_t msg = {
        .type = COEX_STATUS_ENTRY,
        .content.coex_status.connected = connected,
    };
    post_coex_event(&msg);
}

bool openmac_hw_wait_ready(uint32_t timeout_ms) {
    int64_t deadline_us = esp_timer_get_time() + ((int64_t)timeout_ms * 1000LL);
    while (!s_hw_ready) {
        if (esp_timer_get_time() >= deadline_us) {
            return false;
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return true;
}

bool transmit_80211_frame(rs_smart_frame_t *frame) {
    if (!frame || !frame->payload || frame->payload_length == 0 || frame->payload_length > frame->payload_size) {
        return false;
    }
    assert_dma_internal_ptr(frame->payload);

    uint32_t slot = TX_SLOT_CNT;
    portENTER_CRITICAL(&tx_slots_mux);
    for (uint32_t i = 0; i < TX_SLOT_CNT; i++) {
        if (!tx_slots[i].in_use) {
            slot = i;
            tx_slots[i].in_use = true;
            tx_slots[i].frame = frame;
            tx_slots[i].tx_start_us = esp_timer_get_time();
            tx_slots[i].coex_req_event = 0U;
            break;
        }
    }
    portEXIT_CRITICAL(&tx_slots_mux);

    if (slot == TX_SLOT_CNT) {
        ESP_LOGW(TAG, "all %d tx slots full", TX_SLOT_CNT);
        return false;
    }

    dma_list_item *tx_item = &tx_slots[slot].dma;
    assert_dma_internal_ptr(tx_item);

    uint32_t size_len = (uint32_t)frame->payload_length + 32U;

#if !CONFIG_OPENMAC_MAC_BACKEND_C
    if (frame->payload_length >= 24) {
        frame->payload[22] = (uint8_t)((seqnum & 0x0fU) << 4);
        frame->payload[23] = (uint8_t)((seqnum & 0xff0U) >> 4);
        seqnum = (seqnum + 1U) & 0xfffU;
    }
#endif

    ESP_LOGD(TAG, "tx slot=%lu len=%u rate=0x%lx", (unsigned long)slot, (unsigned)frame->payload_length, (unsigned long)frame->rate);

    memset(tx_item, 0, sizeof(*tx_item));
    tx_item->owner = 1;
    tx_item->has_data = 1;
    tx_item->length = (uint16_t)frame->payload_length;
    tx_item->size = (uint16_t)size_len;
    tx_item->packet = (wifi_promiscuous_pkt_openmac_t *)frame->payload;
    tx_item->next = NULL;

    uint32_t rate = frame->rate; /* wifi_phy_rate_t */
    uint32_t is_ht = (rate >= 0x10U) ? 1U : 0U;
    uint32_t is_short_gi = (rate >= 0x18U) ? 1U : 0U;
    uint32_t crypto_key_slot = 0U;

    WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot] |= 0xaU;

    MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] =
        (((uint32_t)tx_item) & 0xfffffU) | 0x00200000U | (!is_ht ? 0x00400000U : 0U);

#if CONFIG_IDF_TARGET_ESP32
    MAC_TX_PLCP1_BASE[MAC_TX_PLCP1_OS * slot] =
        0x10000000U |
        (frame->payload_length & 0xfffU) |
        ((rate & 0x1fU) << 12) |
        ((crypto_key_slot & 0x1fU) << 17) |
        ((is_ht & 0x1U) << 25);
#else
    MAC_TX_PLCP1_BASE[MAC_TX_PLCP1_OS * slot] =
        (frame->payload_length & 0xfffU) |
        ((rate & 0x1fU) << 12) |
        ((crypto_key_slot & 0x1fU) << 17) |
        ((is_ht & 0x1U) << 25);
#endif

#if CONFIG_IDF_TARGET_ESP32S3
    MAC_TX_PLCP2_BASE[MAC_TX_PLCP2_OS * slot] = 0U;
    uint32_t rate_class = 0U;
    if (rate <= 0x1fU) {
        if (rate >= 0x10U) {
            uint32_t mcs_idx = (rate & ~0x8U) - 0x10U;
            rate_class = (mcs_idx < 3U) ? 11U : 9U;
        } else {
            rate_class = (rate < 8U) ? rate : 11U;
        }
    }
    MAC_TX_PTI_BASE[MAC_TX_PTI_OS * slot] =
        (MAC_TX_PTI_BASE[MAC_TX_PTI_OS * slot] & 0xffffc020U) | ((rate_class & 0xffU) << 6) | 0x20U;
#else
    MAC_TX_PLCP2_BASE[MAC_TX_PLCP2_OS * slot] = 0x00000020U;
#endif

    MAC_TX_DURATION_BASE[MAC_TX_DURATION_OS * slot] = 0U;

    if (is_ht) {
        uint32_t ht_sig = 0U;
        ht_sig |= rate & 0x7U;                                 /* MCS */
        ht_sig |= (frame->payload_length & 0xffffU) << 8;      /* HT Length */
        ht_sig |= 1U << 24;                                    /* smoothing */
        ht_sig |= 1U << 25;                                    /* not sounding */
        ht_sig |= 1U << 26;                                    /* reserved */
        ht_sig |= is_short_gi << 31;                           /* short GI */
        MAC_TX_HT_SIG_BASE[MAC_TX_HT_SIG_OS * slot] = ht_sig;
        MAC_TX_HT_UNKNOWN_BASE[MAC_TX_HT_UNKNOWN_OS * slot] = (frame->payload_length & 0xffffU) | 0x50000U;
    }

    uint8_t coex_req_evt = 0U;
    openmac_coex_tx_prepare(slot, frame->payload, frame->payload_length, &coex_req_evt);
    if (coex_req_evt != 0U) {
        portENTER_CRITICAL(&tx_slots_mux);
        tx_slots[slot].coex_req_event = coex_req_evt;
        portEXIT_CRITICAL(&tx_slots_mux);
    }

    WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot] |= 0x02000000U;
    WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot] |= 0x00003000U;

    /* Trigger transmission */
    MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] |= 0xc0000000U;
    tx_submit_count++;
    return true;
}

static void deinit_mac(void) {
#if CONFIG_IDF_TARGET_ESP32
    MAC_CTRL_REG |= 0x17ffU;
    while ((MAC_CTRL_REG & 0x2000U) != 0U) {
    }
#elif CONFIG_IDF_TARGET_ESP32S3
    MAC_CTRL_REG |= 0x00ff1000U;
    while ((MAC_CTRL_REG & 0x6000U) != 0U) {
    }
#endif
}

static void init_mac(void) {
#if CONFIG_IDF_TARGET_ESP32
    MAC_CTRL_REG &= 0xffffe800U;
#elif CONFIG_IDF_TARGET_ESP32S3
    MAC_CTRL_REG &= ~0x00ff1000U;
#endif
}

static void change_channel_to(uint8_t channel) {
    if (channel < 1 || channel > 13) {
        ESP_LOGE(TAG, "ignoring invalid channel %u", channel);
        return;
    }
    ESP_LOGI(TAG, "switching Wi-Fi channel to %u", channel);
    deinit_mac();
#if CONFIG_IDF_TARGET_ESP32
    chip_v7_set_chan_nomac(channel, 0);
    disable_wifi_agc();
    init_mac();
    enable_wifi_agc();
#elif CONFIG_IDF_TARGET_ESP32S3
    chip_v7_set_chan(channel, 0);
    ram_disable_wifi_agc();
    init_mac();
    ram_enable_wifi_agc();
#endif
    openmac_coex_on_channel_change(channel);
}

static void process_tx_complete(void) {
    static uint8_t pwctrl_ctr = 0;
    uint32_t mask;

    while ((mask = (WIFI_TXQ_GET_STATE_COMPLETE & TX_SLOT_MASK)) != 0U) {
        uint32_t slot = (uint32_t)__builtin_ctz(mask);
        uint32_t clear_mask = 1U << slot;
        WIFI_TXQ_CLR_STATE_COMPLETE |= clear_mask;

        if (slot < TX_SLOT_CNT) {
            rs_smart_frame_t *done_frame = NULL;
            uint8_t coex_req_evt = 0U;
            portENTER_CRITICAL(&tx_slots_mux);
            if (tx_slots[slot].in_use) {
                done_frame = tx_slots[slot].frame;
                coex_req_evt = tx_slots[slot].coex_req_event;
                tx_slots[slot].in_use = false;
                tx_slots[slot].frame = NULL;
                tx_slots[slot].tx_start_us = 0;
                tx_slots[slot].coex_req_event = 0U;
            }
            portEXIT_CRITICAL(&tx_slots_mux);

            if (coex_req_evt != 0U) {
                openmac_coex_tx_complete(coex_req_evt);
            }
            if (done_frame) {
                tx_complete_count++;
                c_recycle_tx_smart_frame(done_frame);
            }
        }

        pwctrl_ctr++;
        if ((pwctrl_ctr & 0x3U) == 0U) {
            tx_pwctrl_background(1, 0);
        }
    }
}

static void reclaim_tx_errors_and_timeouts(bool force_err_check) {
    uint32_t err = WIFI_TXQ_GET_STATE_ERROR;
    if (err != 0U) {
        WIFI_TXQ_CLR_STATE_ERROR = err;
        if (force_err_check) {
            ESP_LOGD(TAG, "txq error state=0x%08lx", (unsigned long)err);
        }
    }

    int64_t now_us = esp_timer_get_time();
    for (uint32_t slot = 0; slot < TX_SLOT_CNT; slot++) {
        rs_smart_frame_t *stuck_frame = NULL;
        uint8_t coex_req_evt = 0U;
        bool timed_out = false;
        bool hw_err_idle = false;

        portENTER_CRITICAL(&tx_slots_mux);
        if (tx_slots[slot].in_use) {
            int64_t age_us = now_us - tx_slots[slot].tx_start_us;
            if (age_us > TX_SLOT_TIMEOUT_US) {
                timed_out = true;
            } else if (err != 0U && age_us > 50000LL &&
                       (MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] & 0xc0000000U) == 0U) {
                hw_err_idle = true;
            }
            if (timed_out || hw_err_idle) {
                MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] &= ~0xc0000000U;
                stuck_frame = tx_slots[slot].frame;
                coex_req_evt = tx_slots[slot].coex_req_event;
                tx_slots[slot].in_use = false;
                tx_slots[slot].frame = NULL;
                tx_slots[slot].tx_start_us = 0;
                tx_slots[slot].coex_req_event = 0U;
            }
        }
        portEXIT_CRITICAL(&tx_slots_mux);

        if (coex_req_evt != 0U) {
            openmac_coex_tx_complete(coex_req_evt);
        }

        if (stuck_frame) {
            tx_timeout_reclaim_count++;
            if (tx_timeout_reclaim_count <= 3 || (tx_timeout_reclaim_count % 50U) == 0U) {
                ESP_LOGW(TAG, "reclaimed stuck tx slot %lu (%s, total=%lu, intr=%lu, dma_st=0x%08lx, mask=0x%08lx, tx_ok=0x%08lx, tx_err=0x%08lx, 0x3c00=0x%08lx, 0x2600c=0x%08lx)",
                         (unsigned long)slot,
                         timed_out ? "timeout" : "hw_err",
                         (unsigned long)tx_timeout_reclaim_count,
                         (unsigned long)interrupt_count,
                         (unsigned long)WIFI_DMA_INT_STATUS,
#if CONFIG_IDF_TARGET_ESP32S3
                         (unsigned long)_MMIO_DWORD(0x60033c34),
#else
                         0UL,
#endif
                         (unsigned long)WIFI_TXQ_GET_STATE_COMPLETE,
                         (unsigned long)err,
#if CONFIG_IDF_TARGET_ESP32S3
                         (unsigned long)_MMIO_DWORD(0x60033c00),
                         (unsigned long)_MMIO_DWORD(0x6002600c)
#else
                         0UL, 0UL
#endif
                );
            }
            c_recycle_tx_smart_frame(stuck_frame);
        }
    }
}

void IRAM_ATTR wifi_interrupt_handler(void *args) {
    (void)args;
    interrupt_count++;

    uint32_t cause = WIFI_DMA_INT_STATUS;
    uint32_t pwr_cause = WIFI_PWR_INT_STATUS;
    if (pwr_cause != 0U) {
        WIFI_PWR_INT_CLR = pwr_cause;
    }
    if (cause == 0U) {
        return;
    }
    WIFI_DMA_INT_CLR = cause;

    if (xSemaphoreTakeFromISR(rx_queue_resources, NULL) == pdTRUE) {
        hardware_queue_entry_t queue_entry = {
            .type = RX_ENTRY,
            .content.rx.interrupt_received = cause,
        };
        BaseType_t higher_prio_task_woken = pdFALSE;
        if (xQueueSendFromISR(hardware_event_queue, &queue_entry, &higher_prio_task_woken) != pdTRUE) {
            xSemaphoreGiveFromISR(rx_queue_resources, &higher_prio_task_woken);
        }
        portYIELD_FROM_ISR(higher_prio_task_woken);
    }
}

static void setup_interrupt(void) {
#if CONFIG_IDF_TARGET_ESP32S3
    esp_rom_route_intr_matrix(0, ETS_WIFI_PWR_INTR_SOURCE, ETS_WMAC_INUM);
#endif
    esp_rom_route_intr_matrix(0, ETS_WIFI_MAC_INTR_SOURCE, ETS_WMAC_INUM);
    xt_set_interrupt_handler(ETS_WMAC_INUM, wifi_interrupt_handler, NULL);
    xt_ints_on(1U << ETS_WMAC_INUM);
}

static void set_rx_base_address(dma_list_item *item) {
    WIFI_BASE_RX_DSCR = (uint32_t)item;
}

static void update_rx_chain(void) {
    WIFI_MAC_BITMASK_084 |= 0x1U;
    while (WIFI_MAC_BITMASK_084 & 0x1U) {
    }
}

static void setup_rx_chain(void) {
    dma_list_item *prev = NULL;
    portENTER_CRITICAL(&rx_chain_mux);
    WIFI_MAC_BITMASK_084 &= 0x7fffffffU;
    rx_chain_begin = NULL;
    rx_chain_last = NULL;

    for (int i = 0; i < RX_BUFFER_AMOUNT; i++) {
        dma_list_item *item = heap_caps_malloc(sizeof(dma_list_item), MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        assert_dma_internal_ptr(item);

        uint8_t *packet = heap_caps_malloc(RX_BUFFER_SIZE, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        assert_dma_internal_ptr(packet);

        memset(item, 0, sizeof(*item));
        item->has_data = 0;
        item->owner = 1;
        item->size = RX_BUFFER_SIZE;
        item->length = RX_BUFFER_SIZE;
        item->packet = (wifi_promiscuous_pkt_openmac_t *)packet;
        item->next = prev;
        prev = item;
        if (!rx_chain_last) {
            rx_chain_last = item;
        }
    }
    rx_chain_begin = prev;
    set_rx_base_address(prev);
    update_rx_chain();
    portEXIT_CRITICAL(&rx_chain_mux);
}

static void recover_rx_chain(void) {
    portENTER_CRITICAL(&rx_chain_mux);
    WIFI_MAC_BITMASK_084 &= 0x7fffffffU;
    if (rx_chain_begin) {
        set_rx_base_address(rx_chain_begin);
        update_rx_chain();
        WIFI_MAC_BITMASK_084 |= 0x80000000U;
    }
    portEXIT_CRITICAL(&rx_chain_mux);
}

void rs_recycle_dma_item(dma_list_item *item) {
    if (!item) {
        return;
    }
    item->length = item->size;
    item->has_data = 0;
    item->owner = 1;
    item->next = NULL;

    portENTER_CRITICAL(&rx_chain_mux);
    if (rx_chain_begin) {
        rx_chain_last->next = item;
        update_rx_chain();
        if (WIFI_NEXT_RX_DSCR == WIFI_NEXT_RX_DSCR_IDLE) {
#if CONFIG_IDF_TARGET_ESP32S3
            uint32_t last_off = WIFI_LAST_RX_DSCR & 0xfffffU;
            dma_list_item *last_dscr = (last_off != 0U)
                ? (dma_list_item *)((WIFI_RX_DSCR_UPPER_BITS & 0xfff00000U) | last_off)
                : NULL;
#else
            dma_list_item *last_dscr = (dma_list_item *)WIFI_LAST_RX_DSCR;
#endif
            if (last_dscr == NULL) {
                set_rx_base_address(rx_chain_begin);
            } else if (item != last_dscr) {
                if (last_dscr->next != NULL) {
                    set_rx_base_address(last_dscr->next);
                } else {
                    set_rx_base_address(item);
                }
            }
        }
        rx_chain_last = item;
    } else {
        rx_chain_begin = item;
        rx_chain_last = item;
        set_rx_base_address(item);
        update_rx_chain();
        WIFI_MAC_BITMASK_084 |= 0x80000000U;
    }
    portEXIT_CRITICAL(&rx_chain_mux);
}

static void handle_rx_messages(void) {
    int received = 0;
    while (received < RX_BUFFER_AMOUNT) {
        dma_list_item *current = NULL;
        portENTER_CRITICAL(&rx_chain_mux);
        if (rx_chain_begin && rx_chain_begin->has_data) {
            current = rx_chain_begin;
            rx_chain_begin = current->next;
            if (!rx_chain_begin) {
                rx_chain_last = NULL;
            }
            current->next = NULL;
        }
        portEXIT_CRITICAL(&rx_chain_mux);

        if (!current) {
            break;
        }
        received++;
#if CONFIG_OPENMAC_MODE_MESH
        if (!current->packet || current->packet->rx_ctrl.sig_len < 28U) {
            rs_recycle_dma_item(current);
            continue;
        }
        {
            const uint8_t *pl = current->packet->payload;
            uint8_t fc0 = pl[0];
            uint8_t fc1 = pl[1];
            uint8_t ftype = (fc0 >> 2) & 0x03U;
            const uint8_t *ra = pl + 4;
            bool ra_ok = ((ra[0] & 0x01U) != 0U) || (memcmp(ra, iface_1_mac_addr, 6) == 0);
            bool keep = ra_ok && (ftype == 0U || (ftype == 2U && (fc1 & 0x03U) == 0x03U));
            if (!keep) {
                rs_recycle_dma_item(current);
                continue;
            }
        }
#endif
        rx_frame_count++;
        c_hand_rx_to_mac_stack(current);
    }
}

static void set_enable_mac_addr_filter(uint8_t slot, bool enable) {
    assert(slot <= 1);
    uint32_t addr = WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + 8U * slot;
    if (enable) {
        write_register(addr, read_register(addr) | 0x10000U);
    } else {
        write_register(addr, read_register(addr) & ~0x10000U);
    }
}

static void set_mac_addr_filter(uint8_t slot, const uint8_t *addr) {
    assert(slot <= 1);
    write_register(WIFI_MAC_ADDR_SLOT_0 + slot * 8U,
                   (uint32_t)addr[0] | ((uint32_t)addr[1] << 8) | ((uint32_t)addr[2] << 16) | ((uint32_t)addr[3] << 24));
    write_register(WIFI_MAC_ADDR_SLOT_0 + slot * 8U + 4U,
                   (uint32_t)addr[4] | ((uint32_t)addr[5] << 8));
    write_register(WIFI_MAC_ADDR_SLOT_0 + slot * 8U + 8U * 4U, ~0U);
    write_register(WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + slot * 8U,
                   read_register(WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 + slot * 8U) | 0xffffU);
}

static void set_enable_bssid_filter(uint8_t slot, bool enable) {
    assert(slot <= 1);
    if (enable) {
        *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 9) |= 0x10000U;
    } else {
        *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 9) &= ~0x10000U;
    }
}

void set_bssid_filter(uint8_t slot, const uint8_t *addr) {
    assert(slot <= 1);
    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 9) &= 0xfffeffffU;

    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2) =
        (uint32_t)addr[0] | ((uint32_t)addr[1] << 8) | ((uint32_t)addr[2] << 16) | ((uint32_t)addr[3] << 24);
    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 1) =
        (uint32_t)addr[4] | ((uint32_t)addr[5] << 8);
    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 8) = ~0U;
    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 9) = 0xffffU;

    *(WIFI_BSSID_FILTER_ADDR_SLOT_0 + slot * 2 + 9) |= 0x10000U;
}

void set_some_kind_of_rx_policy(uint8_t slot, bool enable) {
    assert(slot <= 1);
    volatile uint32_t *reg = (volatile uint32_t *)(WIFI_RX_POLICY_SLOT_0 + 4U * slot);
    if (enable) {
        *reg |= 0x110U;
    } else {
        *reg &= ~0x110U;
    }
}

void filters_set_scanning_mode(uint8_t interface, const uint8_t *own_mac) {
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, own_mac);

    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, true);
}

void filters_set_client_mode(uint8_t interface, const uint8_t *own_mac, const uint8_t *bssid) {
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, bssid);

    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, false);
}

void filters_set_ap_mode(uint8_t interface, const uint8_t *bssid) {
    set_mac_addr_filter(interface, bssid);
    set_bssid_filter(interface, bssid);

    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, false);

    hal_mac_tsf_reset_openmac(1);
    WIFI_MAC_BITMASK_084 |= 0x80000000U;
}

void filters_set_mesh_mode(uint8_t interface, const uint8_t *own_mac) {
    set_mac_addr_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    *(volatile uint32_t *)(WIFI_RX_POLICY_SLOT_0 + 4U * interface) &= ~0x02U;
    set_some_kind_of_rx_policy(interface, true);
    /* Enable sniffer RX path so 4-address (ToDS=1,FromDS=1) unicast and
     * broadcast/multicast 802.11s Mesh Data frames enter RX DMA while slot-0
     * MAC filtering continues hardware auto-ACK for unicast frames to own_mac. */
    WIFI_RX_SNIFFER_CTRL |= (1U << 15);
    WIFI_RX_SNIFFER_CTRL &= ~0x0fU;
    WIFI_RX_SNIFFER_CTRL |= 0xe0U;
    WIFI_MAC_BITMASK_084 |= 0x80000000U;
}

void wifi_hardware_task(void *pvArguments) {
    (void)pvArguments;

    hardware_event_queue = xQueueCreate(RX_BUFFER_AMOUNT + 16, sizeof(hardware_queue_entry_t));
    assert(hardware_event_queue);
    rx_queue_resources = xSemaphoreCreateCounting(RX_BUFFER_AMOUNT, RX_BUFFER_AMOUNT);
    assert(rx_queue_resources);
    tx_queue_resources = xSemaphoreCreateCounting(16, 16);
    assert(tx_queue_resources);

    hwinit();
    openmac_coex_init(CONFIG_OPENMAC_MESH_CHANNEL);
    setup_interrupt();
    setup_rx_chain();

    set_enable_mac_addr_filter(0, false);
    set_enable_bssid_filter(0, false);
    set_enable_mac_addr_filter(1, false);
    set_enable_bssid_filter(1, false);
    set_some_kind_of_rx_policy(0, false);
    set_some_kind_of_rx_policy(1, false);

    change_channel_to(CONFIG_OPENMAC_MESH_CHANNEL);
    WIFI_MAC_BITMASK_084 |= 0x80000000U;
    s_hw_ready = true;

    ESP_LOGI(TAG, "Wi-Fi hardware ready (MAC=" MACSTR ", channel=%d, rx_ctrl=%u B)",
             MAC2STR(iface_1_mac_addr), CONFIG_OPENMAC_MESH_CHANNEL,
             (unsigned)sizeof(wifi_pkt_rx_ctrl_openmac_t));

    /* Start the MAC task with 16 KiB stack for SAE/ECC/AES-SIV crypto */
    BaseType_t res = xTaskCreatePinnedToCore((TaskFunction_t)&c_mac_task, "rs_wifi", 16384, NULL, 22, NULL, 0);
    assert(res == pdPASS);

    int64_t last_stats_us = esp_timer_get_time();

    while (true) {
        hardware_queue_entry_t queue_entry;
        if (xQueueReceive(hardware_event_queue, &queue_entry, pdMS_TO_TICKS(50)) == pdTRUE) {
            if (queue_entry.type == RX_ENTRY) {
                uint32_t cause = queue_entry.content.rx.interrupt_received;
                if (cause & 0x800U) {
                    ESP_LOGD(TAG, "MAC watchdog interrupt (0x%08lx)", (unsigned long)cause);
                }
                if (cause & 0x600000U) {
                    ESP_LOGE(TAG, "fatal MAC DMA error (0x%08lx), recovering RX chain", (unsigned long)cause);
                    recover_rx_chain();
                }
                if (cause & 0x01004024U) {
                    handle_rx_messages();
                }
                if (cause & 0x80U) {
                    process_tx_complete();
                }
                if (cause & (0x80000U | 0x100U)) {
                    reclaim_tx_errors_and_timeouts(true);
                }
                xSemaphoreGive(rx_queue_resources);
            } else if (queue_entry.type == TX_ENTRY) {
                xSemaphoreGive(tx_queue_resources);
            } else if (queue_entry.type == CHANGE_CHANNEL_ENTRY) {
                change_channel_to(queue_entry.content.change_channel.channel);
            } else if (queue_entry.type == TX_PWCTRL_ENTRY) {
                tx_pwctrl_background(1, 0);
            } else if (queue_entry.type == COEX_START_ENTRY) {
                openmac_coex_handle_start_event();
            } else if (queue_entry.type == COEX_SCHM_ENTRY) {
                openmac_coex_handle_schm_event();
            } else if (queue_entry.type == COEX_TBTT_ENTRY) {
                openmac_coex_handle_tbtt_event();
            } else if (queue_entry.type == COEX_STATUS_ENTRY) {
                openmac_coex_handle_status_event(queue_entry.content.coex_status.connected);
            } else {
                ESP_LOGW(TAG, "unknown hardware queue event type %d", (int)queue_entry.type);
            }
        } else {
            /* Reclaim any completed slots missed by interrupt first */
            if ((WIFI_TXQ_GET_STATE_COMPLETE & TX_SLOT_MASK) != 0U) {
                process_tx_complete();
            }
            /* Periodic sweep to reclaim any TX slot whose completion interrupt was lost */
            reclaim_tx_errors_and_timeouts(false);
        }

        int64_t now_us = esp_timer_get_time();
        openmac_coex_watchdog_tick(now_us);
        if (now_us - last_stats_us >= 5000000LL) {
            last_stats_us = now_us;
#if CONFIG_SW_COEXIST_ENABLE
            openmac_coex_stats_t coex_st;
            openmac_coex_get_stats(&coex_st);
            ESP_LOGI(TAG, "hw stats: intr=%lu tx_sub=%lu tx_ok=%lu tx_to=%lu rx=%lu coex_en=%u coex_w=%lu coex_bt=%lu coex_txb=%lu",
                     (unsigned long)interrupt_count,
                     (unsigned long)tx_submit_count,
                     (unsigned long)tx_complete_count,
                     (unsigned long)tx_timeout_reclaim_count,
                     (unsigned long)rx_frame_count,
                     (unsigned)coex_st.active,
                     (unsigned long)coex_st.wifi_slices,
                     (unsigned long)coex_st.bt_slices,
                     (unsigned long)coex_st.tx_boosts);
#else
            ESP_LOGI(TAG, "hw stats: intr=%lu tx_sub=%lu tx_ok=%lu tx_to=%lu rx=%lu",
                     (unsigned long)interrupt_count,
                     (unsigned long)tx_submit_count,
                     (unsigned long)tx_complete_count,
                     (unsigned long)tx_timeout_reclaim_count,
                     (unsigned long)rx_frame_count);
#endif
        }
    }
}
