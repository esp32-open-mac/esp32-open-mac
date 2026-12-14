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
#ifndef OPENMAC_HW_HOST_MMIO
#include "csi.h"
#endif
#include "proprietary.h"
#include "hardware.h"
#include "hwinit.h"
#include "80211_mac_interface.h"
#if CONFIG_IDF_TARGET_ESP32S3 && !defined(OPENMAC_HW_HOST_MMIO)
#include "esp_private/phy_s3_rx_gain.h"
#endif

#ifdef OPENMAC_HW_HOST_MMIO
static inline void phy_s3_reapply_rx_gain(void) {}
static inline void openmac_csi_reapply_hw_config(void) {}
static inline void openmac_csi_isr_latch_rx_gain(void) {}
static inline void openmac_csi_note_tx_us(int64_t ts) { (void)ts; }
static inline void openmac_csi_process_rx_dma_item(dma_list_item *item,
                                                   uint8_t ch,
                                                   rs_chan_bw_t bw) {
    (void)item; (void)ch; (void)bw;
}
#endif

#if CONFIG_IDF_TARGET_ESP32S3
/* 48 B rx_ctrl + up to 640 B inline CSI + full 802.11 MPDU */
#define RX_BUFFER_SIZE          2304
#define RX_BUFFER_AMOUNT        20
#else
#define RX_BUFFER_SIZE          1800
#define RX_BUFFER_AMOUNT        24
#endif
#define TX_SLOT_TIMEOUT_US      (500000LL)
#define HW_CRYPTO_MAX_SLOTS     16U
#define HW_BA_RX_MAX_SESSIONS   16U
#define HW_DEFAULT_TX_RETRIES   7U
#define HW_MAX_TX_RETRIES       15U
#define AMPDU_STAGE_BUF_SIZE    1624U

static const char *TAG = "hardware";

uint8_t iface_1_mac_addr[6] = {0};
uint8_t iface_2_mac_addr[6] = {0};

static inline void write_register(uint32_t address, uint32_t value) {
    _MMIO_DWORD(address) = value;
}

static inline uint32_t read_register(uint32_t address) {
    return _MMIO_DWORD(address);
}

/* Target-specific Wi-Fi MAC / WDEV register definitions */
#if CONFIG_IDF_TARGET_ESP32

#define TX_SLOT_CNT                     5
#define TX_SLOT_MASK                    0x1fU

#define MAC_TX_PLCP0_BASE               _MMIO_ADDR(0x3ff73d20)
#define MAC_TX_PLCP0_OS                 (-2)

#define WIFI_TX_CONFIG_BASE             _MMIO_ADDR(0x3ff73d1c)
#define WIFI_TX_CONFIG_OS               (-2)

#define MAC_TX_PLCP1_BASE               _MMIO_ADDR(0x3ff74258)
#define MAC_TX_PLCP1_OS                 (-0xf)

#define MAC_TX_PLCP2_BASE               _MMIO_ADDR(0x3ff7425c)
#define MAC_TX_PLCP2_OS                 (-0xf)

#define MAC_TX_HT_SIG_BASE              _MMIO_ADDR(0x3ff74260)
#define MAC_TX_HT_SIG_OS                (-0xf)

#define MAC_TX_HT_UNKNOWN_BASE          _MMIO_ADDR(0x3ff74264)
#define MAC_TX_HT_UNKNOWN_OS            (-0xf)

#define MAC_TX_DURATION_BASE            _MMIO_ADDR(0x3ff74268)
#define MAC_TX_DURATION_OS              (-0xf)

#define MAC_TX_PMD_BASE                 _MMIO_ADDR(0x3ff74270)
#define MAC_TX_PMD_OS                   (-0xf)

#define WIFI_DMA_INT_STATUS             _MMIO_DWORD(0x3ff73c48)
#define WIFI_DMA_INT_CLR                _MMIO_DWORD(0x3ff73c4c)
#define WIFI_PWR_INT_STATUS             _MMIO_DWORD(0x3ff75118)
#define WIFI_PWR_INT_CLR                _MMIO_DWORD(0x3ff7511c)

#define WIFI_MAC_BITMASK_084            _MMIO_DWORD(0x3ff73084)
#define WIFI_BASE_RX_DSCR               _MMIO_DWORD(0x3ff73088)
#define WIFI_NEXT_RX_DSCR               _MMIO_DWORD(0x3ff7308c)
#define WIFI_LAST_RX_DSCR               _MMIO_DWORD(0x3ff73090)
#define WIFI_NEXT_RX_DSCR_IDLE          0x3ff00000U

#define WIFI_MAC_RX_AGG_CTRL            _MMIO_DWORD(0x3ff7309c)
#define WIFI_RX_POLICY_SLOT_0           0x3ff730d8U
#define WIFI_RX_SNIFFER_CTRL            _MMIO_DWORD(0x3ff730e4)
#define WIFI_MAC_BA_WIN_CFG             _MMIO_DWORD(0x3ff7311c)
#define WIFI_MAC_BA_TABLE_BASE          0x3ff73120U
#define WIFI_MAC_HT40_CTRL              _MMIO_DWORD(0x3ff732b8)

#define WIFI_CRYPTO_BASE_ADDR           0x3ff73800U
#define WIFI_CRYPTO_CTRL_REG            _MMIO_DWORD(0x3ff73840)
#define WIFI_CRYPTO_KEY_TABLE_BASE      0x3ff73880U
#define WIFI_CRYPTO_KEY_SLOT_STRIDE     0x20U

#define WIFI_TXQ_GET_STATE_ERROR        _MMIO_DWORD(0x3ff73cc0)
#define WIFI_TXQ_CLR_STATE_ERROR        _MMIO_DWORD(0x3ff73cbc)
#define WIFI_TXQ_GET_STATE_COMPLETE     _MMIO_DWORD(0x3ff73cc8)
#define WIFI_TXQ_CLR_STATE_COMPLETE     _MMIO_DWORD(0x3ff73cc4)

#define WIFI_MAC_ADDR_SLOT_0            0x3ff73040U
#define WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 0x3ff73064U
#define WIFI_BSSID_FILTER_ADDR_SLOT_0   _MMIO_ADDR(0x3ff73000)

#define MAC_CTRL_REG                    _MMIO_DWORD(0x3ff73cb8)
#define DMA_SRAM_ADDR_MASK              0xfff00000U
#define DMA_SRAM_ADDR_PREFIX            0x3ff00000U

#elif CONFIG_IDF_TARGET_ESP32S3

#define TX_SLOT_CNT                     4
#define TX_SLOT_MASK                    0x0fU

#define MAC_TX_PLCP0_BASE               _MMIO_ADDR(0x60033d08)
#define MAC_TX_PLCP0_OS                 (-2)

#define WIFI_TX_CONFIG_BASE             _MMIO_ADDR(0x60033d04)
#define WIFI_TX_CONFIG_OS               (-2)

#define MAC_TX_PLCP1_BASE               _MMIO_ADDR(0x600342f8)
#define MAC_TX_PLCP1_OS                 (-0x13)

#define MAC_TX_PLCP2_BASE               _MMIO_ADDR(0x600342fc)
#define MAC_TX_PLCP2_OS                 (-0x13)

#define MAC_TX_HT_SIG_BASE              _MMIO_ADDR(0x60034300)
#define MAC_TX_HT_SIG_OS                (-0x13)

#define MAC_TX_HT_UNKNOWN_BASE          _MMIO_ADDR(0x60034310)
#define MAC_TX_HT_UNKNOWN_OS            (-0x13)

#define MAC_TX_PTI_BASE                 _MMIO_ADDR(0x60034314)
#define MAC_TX_PTI_OS                   (-0x13)

#define MAC_TX_DURATION_BASE            _MMIO_ADDR(0x60034318)
#define MAC_TX_DURATION_OS              (-0x13)

#define MAC_TX_PMD_BASE                 _MMIO_ADDR(0x60034320)
#define MAC_TX_PMD_OS                   (-0x13)

#define WIFI_DMA_INT_STATUS             _MMIO_DWORD(0x60033c3c)
#define WIFI_DMA_INT_CLR                _MMIO_DWORD(0x60033c40)
#define WIFI_PWR_INT_STATUS             _MMIO_DWORD(0x60035118)
#define WIFI_PWR_INT_CLR                _MMIO_DWORD(0x6003511c)

#define WIFI_MAC_BITMASK_084            _MMIO_DWORD(0x60033084)
#define WIFI_BASE_RX_DSCR               _MMIO_DWORD(0x60033088)
#define WIFI_NEXT_RX_DSCR               _MMIO_DWORD(0x6003308c)
#define WIFI_LAST_RX_DSCR               _MMIO_DWORD(0x60033090)
#define WIFI_RX_DSCR_UPPER_BITS         _MMIO_DWORD(0x60033c64)
#define WIFI_NEXT_RX_DSCR_IDLE          0x0U

#define WIFI_MAC_RX_AGG_CTRL            _MMIO_DWORD(0x6003309c)
#define WIFI_RX_POLICY_SLOT_0           0x600330d8U
#define WIFI_RX_SNIFFER_CTRL            _MMIO_DWORD(0x600330e4)
#define WIFI_MAC_BA_WIN_CFG             _MMIO_DWORD(0x6003311c)
#define WIFI_MAC_BA_TABLE_BASE          0x60033120U
#define WIFI_MAC_HT40_CTRL              _MMIO_DWORD(0x600332b8)

#define WIFI_CRYPTO_BASE_ADDR           0x60033800U
#define WIFI_CRYPTO_CTRL_REG            _MMIO_DWORD(0x60033840)
#define WIFI_CRYPTO_KEY_TABLE_BASE      0x60033880U
#define WIFI_CRYPTO_KEY_SLOT_STRIDE     0x20U

#define WIFI_TXQ_GET_STATE_ERROR        _MMIO_DWORD(0x60033ca8)
#define WIFI_TXQ_CLR_STATE_ERROR        _MMIO_DWORD(0x60033ca4)
#define WIFI_TXQ_GET_STATE_COMPLETE     _MMIO_DWORD(0x60033cb0)
#define WIFI_TXQ_CLR_STATE_COMPLETE     _MMIO_DWORD(0x60033cac)

#define WIFI_MAC_ADDR_SLOT_0            0x60033040U
#define WIFI_MAC_ADDR_ACK_ENABLE_SLOT_0 0x60033064U
#define WIFI_BSSID_FILTER_ADDR_SLOT_0   _MMIO_ADDR(0x60033000)

#define MAC_CTRL_REG                    _MMIO_DWORD(0x60033ca0)
#define DMA_SRAM_ADDR_MASK              0xfff00000U
#define DMA_SRAM_ADDR_PREFIX            0x3fc00000U

#endif

#if CONFIG_IDF_TARGET_ESP32
#define WIFI_MAC_RX_BA_AGREEMENT_BASE   0x3ff73250U
#define WIFI_MAC_RX_BA_AGREEMENT_STRIDE 32U
#define MAC_TX_BA_BM1_BASE              _MMIO_ADDR(0x3ff74274)
#define MAC_TX_BA_BM0_BASE              _MMIO_ADDR(0x3ff74278)
#define MAC_TX_BA_HDR_BASE              _MMIO_ADDR(0x3ff74284)
#define MAC_TX_BA_OS                    (-0xf)
#elif CONFIG_IDF_TARGET_ESP32S3
#define WIFI_MAC_RX_BA_AGREEMENT_BASE   0x60033274U
#define WIFI_MAC_RX_BA_AGREEMENT_STRIDE 36U
#define MAC_TX_BA_BM1_BASE              _MMIO_ADDR(0x60034324)
#define MAC_TX_BA_BM0_BASE              _MMIO_ADDR(0x60034328)
#define MAC_TX_BA_HDR_BASE              _MMIO_ADDR(0x60034334)
#define MAC_TX_BA_OS                    (-0x13)
#endif
#define HW_BA_RX_HW_SLOTS               8U

/* MAC_TX_PLCP0 & MAC_TX_PMD bit definitions */
#define MAC_TX_PLCP0_ACK_WAIT_BIT       (1U << 24) /* 1 = expect normal 802.11 ACK */
#define MAC_TX_PLCP0_BA_WAIT_BIT        (1U << 25) /* 1 = expect 802.11n BlockAck for A-MPDU */
#define MAC_TX_PMD_STATUS(pmd)          (((pmd) >> 12) & 0x0fU) /* 0 = OK, 1 = RTS err, 2 = CTS to, 3 = ACK to, 4/5 = err */

/* WIFI_TX_CONFIG bit definitions (see hal_mac_tx_config_timeout / hal_mac_tx_config_edca):
 *   [11:0]  TX lifetime timeout (TU/ms)
 *   [21:12] Initial EDCA backoff slot count (0..1023)
 *   [27:24] EDCA AIFSN / TX slot enable (bit 25 required for RF TX)
 *   [31:28] Coex PTI level */
#define WIFI_TX_CONFIG_TIMEOUT_MASK     0x00000fffU
#define WIFI_TX_CONFIG_DEFAULT_TIMEOUT  0x000001f4U /* 500 ms lifetime matching TX_SLOT_TIMEOUT_US */
#define WIFI_TX_CONFIG_BACKOFF_SHIFT    12U
#define WIFI_TX_CONFIG_BACKOFF_MASK     (0x3ffU << WIFI_TX_CONFIG_BACKOFF_SHIFT)
#define WIFI_TX_CONFIG_TX_EN_BIT        (1U << 25) /* Required for RF TX on all frames */
#define WIFI_TXQ_SLOT_ERR_MASK(s)       ((1U << (s)) | (1U << (16U + (s))))

/* WIFI_MAC_HT40_CTRL (0x3ff732b8 / 0x600332b8) bits */
#define WIFI_MAC_HT40_EN_BIT            (1U << 0)
#define WIFI_MAC_HT_MODE_BIT            (1U << 1)
#define WIFI_MAC_HT40_SEC_BELOW_BIT     (1U << 2)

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
    rs_chan_bw_t bw;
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

static volatile rs_operating_mode_t s_operating_mode =
#if defined(CONFIG_OPENMAC_MODE_MESH) && CONFIG_OPENMAC_MODE_MESH
    RS_MODE_MESH;
#else
    RS_MODE_STA;
#endif

static uint8_t s_current_channel = 1U;
static rs_chan_bw_t s_current_bw = RS_BW_20;
static bool s_ht40_ctrl_saved = false;
static uint32_t s_ht40_ctrl_default = 0U;

typedef struct {
    dma_list_item dma[RS_AMPDU_MAX_SUBFRAMES * 2U] __attribute__((aligned(4)));
    uint32_t ampdu_hdr[RS_AMPDU_MAX_SUBFRAMES][2] __attribute__((aligned(4)));
    rs_smart_frame_t *frames[RS_AMPDU_MAX_SUBFRAMES];
    uint8_t frame_count;
    uint8_t peer_mac[6];
    uint32_t rate;
    uint8_t flags;
    uint8_t crypto_key_slot;
    uint8_t retries_limit;
    uint8_t retries_done;
    bool report_status;
    void *tx_ctx;
    int64_t tx_start_us;
    uint8_t coex_req_event;
    bool in_use;
    bool hw_armed;
} tx_hardware_slot_t;

static DRAM_ATTR tx_hardware_slot_t tx_slots[TX_SLOT_CNT] = {0};
static portMUX_TYPE tx_slots_mux = portMUX_INITIALIZER_UNLOCKED;
static uint8_t *s_ampdu_stage[TX_SLOT_CNT][RS_AMPDU_MAX_SUBFRAMES] = {{NULL}};
static volatile uint32_t s_tx_slots_full_count = 0U;
static volatile uint32_t s_tx_ba_retry_count = 0U;

typedef struct {
    uint8_t mac[6];
    rs_key_cipher_t cipher;
    bool is_pairwise;
    bool active;
} hw_crypto_slot_entry_t;

static hw_crypto_slot_entry_t s_hw_crypto_slots[HW_CRYPTO_MAX_SLOTS] = {0};
static uint32_t s_hw_crypto_active_mask = 0U;
static portMUX_TYPE s_hw_crypto_mux = portMUX_INITIALIZER_UNLOCKED;

typedef struct {
    uint8_t peer_mac[6];
    uint8_t tid;
    uint16_t ssn;
    uint8_t win_size;
    bool active;
} hw_ba_rx_session_t;

static hw_ba_rx_session_t s_ba_rx_sessions[HW_BA_RX_MAX_SESSIONS] = {0};
static uint8_t s_ba_rx_active_count = 0U;
static uint8_t s_rx_ba_if_idx = 0U;
static portMUX_TYPE s_ba_rx_mux = portMUX_INITIALIZER_UNLOCKED;

static void hw_ba_rx_program_slot(uint8_t slot,
                                  const uint8_t peer_mac[6],
                                  uint8_t tid,
                                  uint16_t ssn,
                                  uint8_t win_size,
                                  uint8_t if_idx) {
    if (slot >= HW_BA_RX_HW_SLOTS || !peer_mac) {
        return;
    }
    uint32_t base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (uint32_t)slot * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    uint32_t mac_lo = (uint32_t)peer_mac[0] |
                      ((uint32_t)peer_mac[1] << 8) |
                      ((uint32_t)peer_mac[2] << 16) |
                      ((uint32_t)peer_mac[3] << 24);
    uint32_t mac_hi = (uint32_t)peer_mac[4] |
                      ((uint32_t)peer_mac[5] << 8) |
                      (((uint32_t)if_idx & 0x03U) << 16);
    uint32_t ssn_win = ((uint32_t)ssn & 0x0fffU) |
                       (((uint32_t)win_size & 0x7fU) << 13);
    uint32_t ctrl = 0xc0000005U | (((uint32_t)tid & 0x0fU) << 12);

    /* Clear enable bit before reprogramming peer/SSN/bitmap (matches hal_agreement_add_rx_ba) */
    write_register(base + 0x00U, read_register(base + 0x00U) & 0x7fffffffU);
    write_register(base + 0x08U, mac_lo);
    write_register(base + 0x04U, mac_hi);
    write_register(base + 0x0cU, ssn_win);
    write_register(base + 0x10U, 0U);
    write_register(base + 0x14U, 0U);
    write_register(base + 0x00U, ctrl);
}

static void hw_ba_rx_clear_slot(uint8_t slot) {
    if (slot >= HW_BA_RX_HW_SLOTS) {
        return;
    }
    uint32_t base = WIFI_MAC_RX_BA_AGREEMENT_BASE - (uint32_t)slot * WIFI_MAC_RX_BA_AGREEMENT_STRIDE;
    write_register(base + 0x00U, read_register(base + 0x00U) & 0x7fffffffU);
    write_register(base + 0x10U, 0U);
    write_register(base + 0x14U, 0U);
    write_register(base + 0x00U, read_register(base + 0x00U) | 0x80000000U);
    write_register(base + 0x00U, 0U);
}

static void assert_dma_internal_ptr(const void *ptr) {
    assert(ptr != NULL);
    assert((((uint32_t)(uintptr_t)ptr) & 0x3U) == 0U);
    assert((((uint32_t)(uintptr_t)ptr) & DMA_SRAM_ADDR_MASK) == DMA_SRAM_ADDR_PREFIX);
}

static bool validate_channel_bw(uint8_t primary_channel, rs_chan_bw_t bw) {
    if (primary_channel < 1U || primary_channel > 13U) {
        return false;
    }
    switch (bw) {
        case RS_BW_20:
            return true;
        case RS_BW_40_ABOVE:
            return primary_channel <= 9U;
        case RS_BW_40_BELOW:
            return primary_channel >= 5U;
        default:
            return false;
    }
}

void openmac_hw_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw) {
    if (!validate_channel_bw(primary_channel, bw)) {
        ESP_LOGE(TAG, "ignoring invalid channel/bw combination (ch=%u, bw=%d)",
                 (unsigned)primary_channel, (int)bw);
        return;
    }
    if (!hardware_event_queue) {
        ESP_LOGW(TAG, "channel change requested before hardware queue init");
        return;
    }
    hardware_queue_entry_t msg = {
        .type = CHANGE_CHANNEL_ENTRY,
        .content.change_channel.channel = primary_channel,
        .content.change_channel.bw = bw,
    };
    if (xQueueSendToBack(hardware_event_queue, &msg, pdMS_TO_TICKS(50)) != pdTRUE) {
        ESP_LOGE(TAG, "queueing channel change request (ch=%u, bw=%d) failed",
                 (unsigned)primary_channel, (int)bw);
    }
}

void request_channel_change(uint8_t channel) {
    openmac_hw_change_channel_ex(channel, RS_BW_20);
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

static void refresh_hw_crypto_ctrl_locked(void) {
    /* Hardware RX crypto is only enabled for 3-address STA/AP modes.
     * In 802.11s Mesh mode, 4-address Data frames (ToDS=1,FromDS=1), PMF
     * Management frames, and broadcast MGTK frames use verified software
     * CCMP-128 unless 4-address HW AAD is explicitly active, preventing
     * key-miss or 4-addr MIC drops on silicon. */
    if (s_operating_mode == RS_MODE_MESH || s_hw_crypto_active_mask == 0U) {
        WIFI_CRYPTO_CTRL_REG = 0U;
    } else {
        WIFI_CRYPTO_CTRL_REG = s_hw_crypto_active_mask;
    }
}

void openmac_hw_set_operating_mode(rs_operating_mode_t mode) {
    s_operating_mode = mode;
    if (mode != RS_MODE_MESH) {
        /* Clear mesh promiscuous sniffer bits when switching to STA/AP/APSTA */
        WIFI_RX_SNIFFER_CTRL &= ~((1U << 15) | 0xe0U);
    }
    portENTER_CRITICAL(&s_hw_crypto_mux);
    refresh_hw_crypto_ctrl_locked();
    portEXIT_CRITICAL(&s_hw_crypto_mux);
}

rs_operating_mode_t openmac_hw_get_operating_mode(void) {
    return s_operating_mode;
}

bool openmac_hw_crypto_set_key(uint8_t slot,
                               const uint8_t mac[6],
                               rs_key_cipher_t cipher,
                               const uint8_t key[16],
                               bool is_pairwise) {
    if (slot >= HW_CRYPTO_MAX_SLOTS || !mac || !key) {
        return false;
    }
    if (cipher != RS_KEY_CIPHER_CCMP_128) {
        return false;
    }

    uint32_t mac_lo = (uint32_t)mac[0] | ((uint32_t)mac[1] << 8) |
                      ((uint32_t)mac[2] << 16) | ((uint32_t)mac[3] << 24);
    uint32_t mac_hi_ctrl = (uint32_t)mac[4] | ((uint32_t)mac[5] << 8) |
                           (3U << 16) | /* WIFI_WPA_ALG_CCMP */
                           (is_pairwise ? (1U << 20) : 0U) |
                           (1U << 24);  /* slot valid */

    uint32_t key_words[4];
    for (uint32_t i = 0; i < 4U; i++) {
        const uint8_t *k = key + (i * 4U);
        key_words[i] = (uint32_t)k[0] | ((uint32_t)k[1] << 8) |
                       ((uint32_t)k[2] << 16) | ((uint32_t)k[3] << 24);
    }

    uint32_t slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + ((uint32_t)slot * WIFI_CRYPTO_KEY_SLOT_STRIDE);

    portENTER_CRITICAL(&s_hw_crypto_mux);
    write_register(slot_base + 0x00U, mac_lo);
    write_register(slot_base + 0x04U, mac_hi_ctrl);
    write_register(slot_base + 0x08U, key_words[0]);
    write_register(slot_base + 0x0cU, key_words[1]);
    write_register(slot_base + 0x10U, key_words[2]);
    write_register(slot_base + 0x14U, key_words[3]);
    write_register(slot_base + 0x18U, 0U);
    write_register(slot_base + 0x1cU, 0U);

    memcpy(s_hw_crypto_slots[slot].mac, mac, 6);
    s_hw_crypto_slots[slot].cipher = cipher;
    s_hw_crypto_slots[slot].is_pairwise = is_pairwise;
    s_hw_crypto_slots[slot].active = true;
    s_hw_crypto_active_mask |= (1U << slot);
    refresh_hw_crypto_ctrl_locked();
    portEXIT_CRITICAL(&s_hw_crypto_mux);

    /* Zero stack key copy after writing MMIO */
    volatile uint32_t *kw_clr = (volatile uint32_t *)key_words;
    for (uint32_t i = 0; i < 4U; i++) {
        kw_clr[i] = 0U;
    }

    return true;
}

void openmac_hw_crypto_clear_key(uint8_t slot) {
    if (slot >= HW_CRYPTO_MAX_SLOTS) {
        return;
    }

    uint32_t slot_base = WIFI_CRYPTO_KEY_TABLE_BASE + ((uint32_t)slot * WIFI_CRYPTO_KEY_SLOT_STRIDE);

    portENTER_CRITICAL(&s_hw_crypto_mux);
    for (uint32_t off = 0U; off < WIFI_CRYPTO_KEY_SLOT_STRIDE; off += 4U) {
        write_register(slot_base + off, 0U);
    }
    memset(&s_hw_crypto_slots[slot], 0, sizeof(s_hw_crypto_slots[slot]));
    s_hw_crypto_active_mask &= ~(1U << slot);
    refresh_hw_crypto_ctrl_locked();
    portEXIT_CRITICAL(&s_hw_crypto_mux);
}

rs_rx_hw_crypto_status_t openmac_hw_dma_get_hw_crypto_status(const dma_list_item *item) {
    if (!item || !item->packet || item->packet->rx_ctrl.sig_len < 24U) {
        return RS_RX_CRYPTO_NONE;
    }

    const uint8_t *pl = item->packet->payload;
    uint8_t fc0 = pl[0];
    uint8_t fc1 = pl[1];
    bool protected_frame = (fc1 & 0x40U) != 0U;
    if (!protected_frame) {
        return RS_RX_CRYPTO_NONE;
    }

    uint8_t rx_state = (uint8_t)item->packet->rx_ctrl.rx_state;
    uint8_t ftype = (fc0 >> 2) & 0x03U;
    bool is_mc = (pl[4] & 0x01U) != 0U;
    bool is_4addr = (fc1 & 0x03U) == 0x03U;

    /* Hardware RX crypto status interpretation:
     * - rx_state == 0: either HW crypto did not run (SW fallback active) or HW
     *   CCMP-128 verified the MIC and decrypted the payload in-place.
     * - rx_state == 0x40/0x44/0x05/0x10: hardware key-table miss; raw
     *   ciphertext remains intact so Rust runs software CCMP-128.
     * - rx_state == 0x41..0x46/0x06/0x07/0x0a or other error: HW MIC/ICV
     *   verification failure -> caller drops the frame. */
    if (rx_state == 0U) {
        if (s_operating_mode == RS_MODE_MESH || is_4addr || ftype != 2U || is_mc) {
            return RS_RX_CRYPTO_NONE;
        }
        bool hw_key_matched = false;
        const uint8_t *ta = pl + 10;
        portENTER_CRITICAL(&s_hw_crypto_mux);
        if (s_hw_crypto_active_mask != 0U) {
            for (uint32_t i = 0; i < HW_CRYPTO_MAX_SLOTS; i++) {
                if (s_hw_crypto_slots[i].active &&
                    s_hw_crypto_slots[i].is_pairwise &&
                    memcmp(s_hw_crypto_slots[i].mac, ta, 6) == 0) {
                    hw_key_matched = true;
                    break;
                }
            }
        }
        portEXIT_CRITICAL(&s_hw_crypto_mux);
        return hw_key_matched ? RS_RX_CRYPTO_HW_OK : RS_RX_CRYPTO_NONE;
    }

    if (rx_state == 0x40U || rx_state == 0x44U || rx_state == 0x05U || rx_state == 0x10U) {
        return RS_RX_CRYPTO_HW_KEY_MISS;
    }

    return RS_RX_CRYPTO_HW_MIC_ERR;
}

bool openmac_hw_ba_rx_setup(const uint8_t peer_mac[6], uint8_t tid, uint16_t ssn, uint8_t win_size) {
    if (!peer_mac || tid >= 8U || win_size == 0U || win_size > 64U) {
        return false;
    }

    bool stored = false;
    int hw_slot = -1;
    portENTER_CRITICAL(&s_ba_rx_mux);
    int free_idx = -1;
    for (int i = 0; i < (int)HW_BA_RX_MAX_SESSIONS; i++) {
        if (s_ba_rx_sessions[i].active &&
            s_ba_rx_sessions[i].tid == tid &&
            memcmp(s_ba_rx_sessions[i].peer_mac, peer_mac, 6) == 0) {
            s_ba_rx_sessions[i].ssn = ssn & 0x0fffU;
            s_ba_rx_sessions[i].win_size = win_size;
            stored = true;
            hw_slot = i;
            break;
        }
        if (!s_ba_rx_sessions[i].active && free_idx < 0) {
            free_idx = i;
        }
    }
    if (!stored && free_idx >= 0) {
        memcpy(s_ba_rx_sessions[free_idx].peer_mac, peer_mac, 6);
        s_ba_rx_sessions[free_idx].tid = tid;
        s_ba_rx_sessions[free_idx].ssn = ssn & 0x0fffU;
        s_ba_rx_sessions[free_idx].win_size = win_size;
        s_ba_rx_sessions[free_idx].active = true;
        s_ba_rx_active_count++;
        stored = true;
        hw_slot = free_idx;
    }

    if (stored) {
        if (hw_slot >= 0 && hw_slot < (int)HW_BA_RX_HW_SLOTS) {
            hw_ba_rx_program_slot((uint8_t)hw_slot,
                                  peer_mac,
                                  tid,
                                  ssn & 0x0fffU,
                                  win_size,
                                  s_rx_ba_if_idx);
        }
        /* Enable RX aggregation capture while preserving mac_last_rxbuf_init
         * entries (0x120..0x16c slots 0..5) configured in hwinit.c; Rust
         * BaSessionTable handles RX Block Ack reordering in software. */
        WIFI_MAC_RX_AGG_CTRL |= (1U << 27);
        uint32_t win_cfg = WIFI_MAC_BA_WIN_CFG;
        uint32_t max_win = (win_size > 63U) ? 63U : (uint32_t)win_size;
        uint32_t cur_win = (win_cfg >> 8) & 0x3fU;
        if (max_win > cur_win) {
            win_cfg = (win_cfg & ~(0x3fU << 8)) | (max_win << 8);
        }
        WIFI_MAC_BA_WIN_CFG = win_cfg | 126U;
    }
    portEXIT_CRITICAL(&s_ba_rx_mux);

    return stored;
}

void openmac_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid) {
    if (!peer_mac || tid >= 8U) {
        return;
    }

    portENTER_CRITICAL(&s_ba_rx_mux);
    for (int i = 0; i < (int)HW_BA_RX_MAX_SESSIONS; i++) {
        if (s_ba_rx_sessions[i].active &&
            s_ba_rx_sessions[i].tid == tid &&
            memcmp(s_ba_rx_sessions[i].peer_mac, peer_mac, 6) == 0) {
            if (i < (int)HW_BA_RX_HW_SLOTS) {
                hw_ba_rx_clear_slot((uint8_t)i);
            }
            memset(&s_ba_rx_sessions[i], 0, sizeof(s_ba_rx_sessions[i]));
            if (s_ba_rx_active_count > 0U) {
                s_ba_rx_active_count--;
            }
            break;
        }
    }
    portEXIT_CRITICAL(&s_ba_rx_mux);
}

static void setup_tx_ampdu_stage(void) {
#if CONFIG_IDF_TARGET_ESP32S3
    for (uint32_t s = 0U; s < TX_SLOT_CNT; s++) {
        for (uint8_t i = 0U; i < RS_AMPDU_MAX_SUBFRAMES; i++) {
            if (!s_ampdu_stage[s][i]) {
                s_ampdu_stage[s][i] = (uint8_t *)heap_caps_malloc(
                    AMPDU_STAGE_BUF_SIZE, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
            }
        }
    }
#endif
}

static void program_tx_slot_hw(uint32_t slot, uint32_t backoff_slots) {
    tx_hardware_slot_t *sl = &tx_slots[slot];
    uint8_t count = sl->frame_count;
    uint32_t rate = sl->rate;
    uint8_t flags = sl->flags;
    uint8_t crypto_key_slot = sl->crypto_key_slot;

    bool is_ampdu = ((flags & RS_TX_FLAG_AMPDU) != 0U) || (count > 1U);
    if (count == 1U && sl->retries_done > 0U && (flags & RS_TX_FLAG_AMPDU) != 0U) {
        /* Degrade a single surviving un-ACKed A-MPDU subframe to normal HT MPDU */
        is_ampdu = false;
    }
    if (is_ampdu && rate < 0x10U) {
        /* A-MPDU requires an 802.11n HT MCS rate */
        rate = 0x10U;
    }

    uint32_t is_ht = (rate >= 0x10U && rate <= 0x1fU) ? 1U : 0U;
    uint32_t is_short_gi = (rate >= 0x18U && rate <= 0x1fU) ? 1U : 0U;
    uint32_t mcs = rate & 0x07U;
    uint32_t is_ht40 = (is_ht && ((flags & RS_TX_FLAG_HT40) != 0U)) ? 1U : 0U;
    uint32_t hw_key_slot = 0U;
    if ((flags & RS_TX_FLAG_HW_ENCRYPT) != 0U && crypto_key_slot < HW_CRYPTO_MAX_SLOTS) {
        hw_key_slot = (uint32_t)crypto_key_slot;
    }
    bool no_ack = (flags & RS_TX_FLAG_NO_ACK) != 0U;

    uint32_t total_len = 0U;
    for (uint8_t i = 0U; i < count; i++) {
        total_len += (uint32_t)sl->frames[i]->payload_length;
    }

#if CONFIG_IDF_TARGET_ESP32S3
    const uint16_t hdr_len = 8U;
#else
    const uint16_t hdr_len = 4U;
#endif

    if (is_ampdu && is_ht) {
        bool can_stage = true;
        for (uint8_t i = 0U; i < count; i++) {
            rs_smart_frame_t *f = sl->frames[i];
            if (!s_ampdu_stage[slot][i] || (uint32_t)f->payload_length + hdr_len > AMPDU_STAGE_BUF_SIZE) {
                can_stage = false;
                break;
            }
        }
        if (can_stage) {
            for (uint8_t i = 0U; i < count; i++) {
                rs_smart_frame_t *f = sl->frames[i];
                dma_list_item *tx_item = &sl->dma[i];
                uint8_t *buf = s_ampdu_stage[slot][i];
                assert_dma_internal_ptr(tx_item);
                assert_dma_internal_ptr(buf);

#if CONFIG_IDF_TARGET_ESP32S3
                uint32_t hdr0 = (uint32_t)f->payload_length & 0x3fffU;
#else
                uint32_t hdr0 = (uint32_t)f->payload_length & 0xfffU;
#endif
                memset(buf, 0, hdr_len);
                memcpy(buf, &hdr0, sizeof(hdr0));
                memcpy(buf + hdr_len, f->payload, f->payload_length);

                memset(tx_item, 0, sizeof(*tx_item));
                tx_item->owner = 1;
                tx_item->has_data = ((i + 1U) == count) ? 1U : 0U;
                tx_item->_unknown = 0x20U; /* bit 29: A-MPDU subframe metadata prefix present */
                tx_item->length = (uint16_t)(hdr_len + f->payload_length);
                tx_item->size = (uint16_t)(tx_item->length + 32U);
                tx_item->packet = (wifi_promiscuous_pkt_openmac_t *)buf;
                tx_item->next = ((i + 1U) < count) ? &sl->dma[i + 1U] : NULL;
            }
        } else {
            for (uint8_t i = 0U; i < count; i++) {
                rs_smart_frame_t *f = sl->frames[i];
                dma_list_item *hdr_item = &sl->dma[i * 2U];
                dma_list_item *pay_item = &sl->dma[i * 2U + 1U];
                assert_dma_internal_ptr(hdr_item);
                assert_dma_internal_ptr(pay_item);
                assert_dma_internal_ptr(sl->ampdu_hdr[i]);

#if CONFIG_IDF_TARGET_ESP32S3
                sl->ampdu_hdr[i][0] = (uint32_t)f->payload_length & 0x3fffU;
#else
                sl->ampdu_hdr[i][0] = (uint32_t)f->payload_length & 0xfffU;
#endif
                sl->ampdu_hdr[i][1] = 0U;

                memset(hdr_item, 0, sizeof(*hdr_item));
                hdr_item->owner = 1;
                hdr_item->has_data = 0;
                hdr_item->_unknown = 0x20U;
                hdr_item->length = hdr_len;
                hdr_item->size = (uint16_t)(hdr_len + 8U);
                hdr_item->packet = (wifi_promiscuous_pkt_openmac_t *)sl->ampdu_hdr[i];
                hdr_item->next = pay_item;

                memset(pay_item, 0, sizeof(*pay_item));
                pay_item->owner = 1;
                pay_item->has_data = ((i + 1U) == count) ? 1U : 0U;
                pay_item->length = (uint16_t)f->payload_length;
                pay_item->size = (uint16_t)(f->payload_length + 32U);
                pay_item->packet = (wifi_promiscuous_pkt_openmac_t *)f->payload;
                pay_item->next = ((i + 1U) < count) ? &sl->dma[(i + 1U) * 2U] : NULL;
            }
        }
    } else {
        for (uint8_t i = 0U; i < count; i++) {
            rs_smart_frame_t *f = sl->frames[i];
            dma_list_item *tx_item = &sl->dma[i];
            assert_dma_internal_ptr(tx_item);

            memset(tx_item, 0, sizeof(*tx_item));
            tx_item->owner = 1;
            tx_item->has_data = ((i + 1U) == count) ? 1U : 0U;
            tx_item->length = (uint16_t)f->payload_length;
            tx_item->size = (uint16_t)(f->payload_length + 32U);
            tx_item->packet = (wifi_promiscuous_pkt_openmac_t *)f->payload;
            tx_item->next = ((i + 1U) < count) ? &sl->dma[i + 1U] : NULL;
        }
    }

    dma_list_item *head_item = &sl->dma[0];

    /* For an A-MPDU, HT-SIG/PLCP length covers each subframe's 4-byte delimiter + MPDU
     * plus 4-byte alignment padding on every subframe except the final one. */
    uint32_t plcp_total_len = total_len;
    if (is_ampdu && is_ht) {
        uint32_t ampdu_len = 0U;
        for (uint8_t i = 0U; i < count; i++) {
            ampdu_len += 4U + (uint32_t)sl->frames[i]->payload_length;
            if ((i + 1U) < count) {
                ampdu_len = (ampdu_len + 3U) & ~3U;
            }
        }
        plcp_total_len = ampdu_len;
    }

    uint32_t ack_wait_bit = no_ack ? 0U : (is_ampdu ? MAC_TX_PLCP0_BA_WAIT_BIT : MAC_TX_PLCP0_ACK_WAIT_BIT);
    MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] =
        (((uint32_t)(uintptr_t)head_item) & 0xfffffU) |
        0x00200000U |
        (!is_ht ? 0x00400000U : 0U) |
        ack_wait_bit;

    uint32_t plcp1_len = plcp_total_len & 0xfffU;
#if CONFIG_IDF_TARGET_ESP32
    MAC_TX_PLCP1_BASE[MAC_TX_PLCP1_OS * slot] =
        0x10000000U |
        plcp1_len |
        ((rate & 0x1fU) << 12) |
        ((hw_key_slot & 0x1fU) << 17) |
        ((is_ht & 0x1U) << 25);
#else
    MAC_TX_PLCP1_BASE[MAC_TX_PLCP1_OS * slot] =
        plcp1_len |
        ((rate & 0x1fU) << 12) |
        ((hw_key_slot & 0x1fU) << 17) |
        ((is_ht & 0x1U) << 25);
#endif

#if CONFIG_IDF_TARGET_ESP32S3
    MAC_TX_PLCP2_BASE[MAC_TX_PLCP2_OS * slot] = (is_ampdu && is_ht) ? 1U : 0U;
    uint32_t rate_class = 0U;
    if (rate <= 0x1fU) {
        if (rate >= 0x10U) {
            rate_class = (mcs < 3U) ? 11U : 9U;
        } else {
            rate_class = (rate < 8U) ? rate : 11U;
        }
    }
    MAC_TX_PTI_BASE[MAC_TX_PTI_OS * slot] =
        (MAC_TX_PTI_BASE[MAC_TX_PTI_OS * slot] & 0xff3fc020U) |
        ((rate_class & 0xffU) << 6) |
        0x20U |
        (1U << 22);
#else
    MAC_TX_PLCP2_BASE[MAC_TX_PLCP2_OS * slot] = ((is_ampdu && is_ht) ? 0x10U : 0U) | 0x20U;
#endif

    MAC_TX_DURATION_BASE[MAC_TX_DURATION_OS * slot] = 0U;

#if CONFIG_IDF_TARGET_ESP32S3
    MAC_TX_HT_UNKNOWN_BASE[MAC_TX_HT_UNKNOWN_OS * slot] =
        (plcp_total_len & 0x7ffffU) |
        ((is_ampdu && count > 1U) ? (2U << 22) : (1U << 22)) |
        ((rate & 0x7U) << 28);
#endif

    if (is_ht) {
        uint32_t ht_len = (plcp_total_len > 0xffffU) ? 0xffffU : plcp_total_len;
        uint32_t ht_sig = 0U;
        ht_sig |= mcs;                                /* bits [6:0]: MCS 0..7 */
        ht_sig |= is_ht40 << 7;                       /* bit 7: CBW 20/40 */
        ht_sig |= (ht_len & 0xffffU) << 8;            /* bits [23:8]: HT length */
        ht_sig |= 1U << 24;                           /* bit 24: smoothing */
        ht_sig |= 1U << 25;                           /* bit 25: not sounding */
        ht_sig |= 1U << 26;                           /* bit 26: reserved */
        ht_sig |= (is_ampdu ? 1U : 0U) << 27;         /* bit 27: A-MPDU aggregation */
        ht_sig |= is_short_gi << 31;                  /* bit 31: short GI */
        MAC_TX_HT_SIG_BASE[MAC_TX_HT_SIG_OS * slot] = ht_sig;
#if CONFIG_IDF_TARGET_ESP32
        MAC_TX_HT_UNKNOWN_BASE[MAC_TX_HT_UNKNOWN_OS * slot] =
            (ht_len & 0xffffU) |
            ((is_ampdu && count > 1U) ? 0x00090000U : 0x00050000U);
#endif
    }

    /* Preserve [31:28] coex PTI set above; set EDCA initial backoff and 500 ms TX lifetime. */
    uint32_t tx_cfg = WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot];
    tx_cfg &= 0xf0000000U;
    tx_cfg |= WIFI_TX_CONFIG_TX_EN_BIT |
              ((backoff_slots & 0x3ffU) << WIFI_TX_CONFIG_BACKOFF_SHIFT) |
              WIFI_TX_CONFIG_DEFAULT_TIMEOUT;
    WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot] = tx_cfg;
}

static bool submit_tx_frames(rs_smart_frame_t *const *frames,
                             uint8_t count,
                             uint32_t rate,
                             uint8_t flags,
                             uint8_t crypto_key_slot,
                             uint8_t tid,
                             uint8_t raw_retries_limit,
                             void *tx_ctx) {
    (void)tid;
    if (!frames || count == 0U || count > RS_AMPDU_MAX_SUBFRAMES) {
        return false;
    }

    for (uint8_t i = 0U; i < count; i++) {
        rs_smart_frame_t *f = frames[i];
        if (!f || !f->payload || f->payload_length == 0U ||
            f->payload_length > f->payload_size || f->payload_length > 4063U) {
            return false;
        }
        assert_dma_internal_ptr(f->payload);
    }

    uint8_t retries_limit = (raw_retries_limit != 0U) ? raw_retries_limit : HW_DEFAULT_TX_RETRIES;
    if (retries_limit > HW_MAX_TX_RETRIES) {
        retries_limit = HW_MAX_TX_RETRIES;
    }

    uint8_t peer_mac[6] = {0};
    if (frames[0]->payload_length >= 10U) {
        memcpy(peer_mac, frames[0]->payload + 4, 6);
    }

    uint32_t slot = TX_SLOT_CNT;
    portENTER_CRITICAL(&tx_slots_mux);
    for (uint32_t i = 0U; i < TX_SLOT_CNT; i++) {
        if (!tx_slots[i].in_use) {
            slot = i;
            tx_slots[i].in_use = true;
            tx_slots[i].frame_count = count;
            for (uint8_t k = 0U; k < RS_AMPDU_MAX_SUBFRAMES; k++) {
                tx_slots[i].frames[k] = (k < count) ? frames[k] : NULL;
            }
            memcpy(tx_slots[i].peer_mac, peer_mac, 6);
            tx_slots[i].rate = rate;
            tx_slots[i].flags = flags;
            tx_slots[i].crypto_key_slot = crypto_key_slot;
            tx_slots[i].retries_limit = retries_limit;
            tx_slots[i].retries_done = 0U;
            tx_slots[i].report_status = (flags & RS_TX_FLAG_REPORT_STATUS) != 0U;
            tx_slots[i].tx_ctx = tx_ctx;
            tx_slots[i].tx_start_us = esp_timer_get_time();
            tx_slots[i].coex_req_event = 0U;
            tx_slots[i].hw_armed = false;
            break;
        }
    }
    portEXIT_CRITICAL(&tx_slots_mux);

    if (slot == TX_SLOT_CNT) {
        s_tx_slots_full_count++;
        ESP_LOGD(TAG, "all %d tx slots full", TX_SLOT_CNT);
        return false;
    }

    uint8_t coex_req_evt = 0U;
    openmac_coex_tx_prepare(slot, frames[0]->payload, frames[0]->payload_length, &coex_req_evt);
    if (coex_req_evt != 0U) {
        portENTER_CRITICAL(&tx_slots_mux);
        tx_slots[slot].coex_req_event = coex_req_evt;
        portEXIT_CRITICAL(&tx_slots_mux);
    }

    program_tx_slot_hw(slot, 3U);

    /* Trigger hardware transmission atomically with hw_armed flag */
    portENTER_CRITICAL(&tx_slots_mux);
    WIFI_TXQ_CLR_STATE_ERROR = WIFI_TXQ_SLOT_ERR_MASK(slot);
    WIFI_TXQ_CLR_STATE_COMPLETE = (1U << slot);
    tx_slots[slot].tx_start_us = esp_timer_get_time();
    tx_slots[slot].hw_armed = true;
    MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] |= 0xc0000000U;
    portEXIT_CRITICAL(&tx_slots_mux);
    openmac_csi_note_tx_us(tx_slots[slot].tx_start_us);
    tx_submit_count++;
    return true;
}

bool transmit_80211_frame(rs_smart_frame_t *frame) {
    if (!frame) {
        return false;
    }
    rs_smart_frame_t *single[1] = {frame};
    return submit_tx_frames(single,
                            1U,
                            frame->rate,
                            frame->flags,
                            frame->crypto_key_slot,
                            frame->tid,
                            frame->tx_retries_limit,
                            frame->tx_ctx);
}

bool openmac_hw_transmit_ampdu_batch(const rs_tx_ampdu_batch_t *batch) {
    if (!batch || batch->count == 0U || batch->count > RS_AMPDU_MAX_SUBFRAMES) {
        return false;
    }

    uint8_t flags = batch->flags | RS_TX_FLAG_AMPDU;
    uint8_t retries_limit = HW_DEFAULT_TX_RETRIES;
    if (batch->frames[0] && batch->frames[0]->tx_retries_limit != 0U) {
        retries_limit = batch->frames[0]->tx_retries_limit;
    }

    if (submit_tx_frames(batch->frames,
                         batch->count,
                         batch->rate,
                         flags,
                         batch->crypto_key_slot,
                         batch->tid,
                         retries_limit,
                         batch->tx_ctx)) {
        return true;
    }

    /* HardwareBackendIo::tx_ampdu_batch expects C to reclaim frames on false return */
    for (uint8_t i = 0U; i < batch->count; i++) {
        if (batch->frames[i]) {
            c_recycle_tx_smart_frame(batch->frames[i]);
        }
    }
    return false;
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

static void change_channel_to_ex(uint8_t primary_channel, rs_chan_bw_t bw) {
    if (!validate_channel_bw(primary_channel, bw)) {
        ESP_LOGE(TAG, "ignoring invalid channel/bw (ch=%u, bw=%d)",
                 (unsigned)primary_channel, (int)bw);
        return;
    }

    uint8_t phy_bw = 0U;
    if (bw == RS_BW_40_ABOVE) {
        phy_bw = 1U;
    } else if (bw == RS_BW_40_BELOW) {
        phy_bw = (uint8_t)(int8_t)-1; /* 0xffU -> bb_bss_cbw40(-1) */
    }

    ESP_LOGI(TAG, "switching Wi-Fi channel to %u (bw=%d, phy_bw=0x%02x)",
             (unsigned)primary_channel, (int)bw, (unsigned)phy_bw);

    deinit_mac();

    if (!s_ht40_ctrl_saved) {
        s_ht40_ctrl_default = WIFI_MAC_HT40_CTRL | WIFI_MAC_HT_MODE_BIT;
        s_ht40_ctrl_saved = true;
    }
    if (bw == RS_BW_20) {
        WIFI_MAC_HT40_CTRL = s_ht40_ctrl_default;
    } else if (bw == RS_BW_40_ABOVE) {
        WIFI_MAC_HT40_CTRL = (s_ht40_ctrl_default | WIFI_MAC_HT40_EN_BIT) & ~WIFI_MAC_HT40_SEC_BELOW_BIT;
    } else {
        WIFI_MAC_HT40_CTRL = s_ht40_ctrl_default | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT;
    }

#if CONFIG_IDF_TARGET_ESP32
    chip_v7_set_chan_nomac(primary_channel, phy_bw);
    disable_wifi_agc();
    init_mac();
    enable_wifi_agc();
#elif CONFIG_IDF_TARGET_ESP32S3
    chip_v7_set_chan(primary_channel, phy_bw);
    ram_disable_wifi_agc();
    init_mac();
    ram_enable_wifi_agc();
    phy_s3_reapply_rx_gain();
    openmac_csi_reapply_hw_config();
#endif

    s_current_channel = primary_channel;
    s_current_bw = bw;
    openmac_coex_on_channel_change(primary_channel);
}

static void release_and_report_tx_slot(const tx_hardware_slot_t *snap, bool acked, uint8_t retry_count) {
    if (!snap) {
        return;
    }
    if (snap->coex_req_event != 0U) {
        openmac_coex_tx_complete(snap->coex_req_event);
    }
    if (snap->report_status) {
        rs_tx_status_t st;
        memcpy(st.peer_mac, snap->peer_mac, 6);
        st.rate = snap->rate;
        st.flags = snap->flags;
        st.retry_count = retry_count;
        st.acked = acked;
        st.tx_ctx = snap->tx_ctx;
        c_post_tx_status(&st);
    }
    for (uint8_t i = 0U; i < snap->frame_count && i < RS_AMPDU_MAX_SUBFRAMES; i++) {
        if (snap->frames[i]) {
            c_recycle_tx_smart_frame(snap->frames[i]);
        }
    }
}

static void process_tx_complete(void) {
    static uint8_t pwctrl_ctr = 0U;
    uint32_t mask;

    while ((mask = (WIFI_TXQ_GET_STATE_COMPLETE & TX_SLOT_MASK)) != 0U) {
        uint32_t slot = (uint32_t)__builtin_ctz(mask);
        uint32_t clear_mask = 1U << slot;
        WIFI_TXQ_CLR_STATE_COMPLETE |= clear_mask;

        uint32_t err = WIFI_TXQ_GET_STATE_ERROR;
        uint32_t slot_err_mask = WIFI_TXQ_SLOT_ERR_MASK(slot);
        bool slot_had_err = (err & slot_err_mask) != 0U;
        if (slot_had_err) {
            WIFI_TXQ_CLR_STATE_ERROR = slot_err_mask;
        }

        if (slot < TX_SLOT_CNT) {
            uint32_t pmd = MAC_TX_PMD_BASE[MAC_TX_PMD_OS * slot];
            uint32_t pmd_status = MAC_TX_PMD_STATUS(pmd);
            tx_hardware_slot_t snap = {0};
            rs_smart_frame_t *done_frames[RS_AMPDU_MAX_SUBFRAMES] = {NULL};
            uint8_t done_count = 0U;
            bool had_frame = false;
            bool retrying = false;
            bool ack_failed = false;

            portENTER_CRITICAL(&tx_slots_mux);
            if (tx_slots[slot].in_use && tx_slots[slot].hw_armed) {
                bool no_ack = (tx_slots[slot].flags & RS_TX_FLAG_NO_ACK) != 0U;
                bool is_ampdu_slot = (tx_slots[slot].frame_count > 1U) ||
                                     ((tx_slots[slot].flags & RS_TX_FLAG_AMPDU) != 0U);
                bool tx_failed = slot_had_err || (!no_ack && pmd_status != 0U);

                /* When an A-MPDU receives a BlockAck (pmd_status == 0), inspect the BA bitmap
                 * so any un-ACKed subframes are selectively retried instead of stalling TCP. */
                bool ba_partial_retry = false;
                if (!tx_failed && !no_ack && is_ampdu_slot && tx_slots[slot].frame_count > 0U) {
                    uint32_t ba_hdr = MAC_TX_BA_HDR_BASE[MAC_TX_BA_OS * slot];
                    uint32_t ba_bm0 = MAC_TX_BA_BM0_BASE[MAC_TX_BA_OS * slot];
                    uint32_t ba_bm1 = MAC_TX_BA_BM1_BASE[MAC_TX_BA_OS * slot];
                    uint64_t ba_bm = ((uint64_t)ba_bm1 << 32) | (uint64_t)ba_bm0;
                    uint16_t ba_ssn = (uint16_t)(ba_hdr & 0x0fffU);

                    if (ba_bm != 0ULL) {
                        uint8_t keep_cnt = 0U;
                        rs_smart_frame_t *keep_frames[RS_AMPDU_MAX_SUBFRAMES] = {NULL};
                        for (uint8_t i = 0U; i < tx_slots[slot].frame_count && i < RS_AMPDU_MAX_SUBFRAMES; i++) {
                            rs_smart_frame_t *f = tx_slots[slot].frames[i];
                            bool sub_acked = true;
                            if (f && f->payload && f->payload_length >= 24U) {
                                uint16_t seq = (uint16_t)(((uint16_t)f->payload[22] |
                                                           ((uint16_t)f->payload[23] << 8)) >> 4);
                                uint16_t diff = (uint16_t)((seq - ba_ssn) & 0x0fffU);
                                if (diff < 64U) {
                                    sub_acked = (((ba_bm >> diff) & 1ULL) != 0ULL);
                                } else {
                                    uint16_t behind = (uint16_t)((ba_ssn - seq) & 0x0fffU);
                                    sub_acked = (behind > 0U && behind < 2048U);
                                }
                            }
                            if (sub_acked) {
                                done_frames[done_count++] = f;
                            } else {
                                keep_frames[keep_cnt++] = f;
                            }
                        }

                        if (keep_cnt > 0U) {
                            if (tx_slots[slot].retries_done < tx_slots[slot].retries_limit) {
                                ba_partial_retry = true;
                                tx_slots[slot].frame_count = keep_cnt;
                                for (uint8_t k = 0U; k < RS_AMPDU_MAX_SUBFRAMES; k++) {
                                    tx_slots[slot].frames[k] = (k < keep_cnt) ? keep_frames[k] : NULL;
                                }
                            } else {
                                /* Retries exhausted: leave remaining frames to be reported failed */
                                done_count = 0U;
                                tx_failed = true;
                            }
                        } else {
                            done_count = 0U;
                        }
                    }
                }

                if ((tx_failed && !slot_had_err && !no_ack &&
                     tx_slots[slot].retries_done < tx_slots[slot].retries_limit) ||
                    ba_partial_retry) {
                    tx_slots[slot].retries_done++;
                    uint32_t cw_exp = (uint32_t)tx_slots[slot].retries_done + 3U;
                    if (cw_exp > 8U) {
                        cw_exp = 8U;
                    }
                    uint32_t cw_mask = (1U << cw_exp) - 1U;
                    uint32_t backoff = ((uint32_t)esp_timer_get_time() ^ (slot * 37U) ^
                                        ((uint32_t)tx_slots[slot].retries_done * 13U)) & cw_mask;
                    if (ba_partial_retry) {
                        s_tx_ba_retry_count++;
                        program_tx_slot_hw(slot, backoff);
                    } else {
                        uint32_t cfg = WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot];
                        cfg = (cfg & ~WIFI_TX_CONFIG_BACKOFF_MASK) |
                              ((backoff & 0x3ffU) << WIFI_TX_CONFIG_BACKOFF_SHIFT);
                        WIFI_TX_CONFIG_BASE[WIFI_TX_CONFIG_OS * slot] = cfg;
                    }
                    tx_slots[slot].tx_start_us = esp_timer_get_time();
                    MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] |= 0xc0000000U;
                    retrying = true;
                } else {
                    ack_failed = tx_failed;
                    snap = tx_slots[slot];
                    had_frame = (snap.frame_count > 0U);
                    tx_slots[slot].in_use = false;
                    tx_slots[slot].hw_armed = false;
                    tx_slots[slot].frame_count = 0U;
                    memset(tx_slots[slot].frames, 0, sizeof(tx_slots[slot].frames));
                    tx_slots[slot].tx_start_us = 0;
                    tx_slots[slot].coex_req_event = 0U;
                    tx_slots[slot].report_status = false;
                    tx_slots[slot].tx_ctx = NULL;
                }
            }
            portEXIT_CRITICAL(&tx_slots_mux);

            for (uint8_t i = 0U; i < done_count; i++) {
                if (done_frames[i]) {
                    c_recycle_tx_smart_frame(done_frames[i]);
                }
            }

            if (retrying) {
                continue;
            }

            if (had_frame) {
                tx_complete_count++;
                bool no_ack = (snap.flags & RS_TX_FLAG_NO_ACK) != 0U;
                bool acked = !ack_failed && !no_ack;
                uint8_t retry_count = snap.retries_done;
                release_and_report_tx_slot(&snap, acked, retry_count);
            }
        }

        pwctrl_ctr++;
        if ((pwctrl_ctr & 0x3U) == 0U) {
            tx_pwctrl_background(1, 0);
        }
    }
}

static void reclaim_tx_errors_and_timeouts(bool force_err_check) {
    (void)force_err_check;
    uint32_t err = WIFI_TXQ_GET_STATE_ERROR;
    uint32_t complete_mask = WIFI_TXQ_GET_STATE_COMPLETE & TX_SLOT_MASK;
    int64_t now_us = esp_timer_get_time();

    for (uint32_t slot = 0U; slot < TX_SLOT_CNT; slot++) {
        uint32_t slot_bit = 1U << slot;
        uint32_t slot_err_mask = WIFI_TXQ_SLOT_ERR_MASK(slot);
        if ((complete_mask & slot_bit) != 0U) {
            /* Completed; process_tx_complete() will observe COMPLETE + ERROR together. */
            continue;
        }

        tx_hardware_slot_t snap = {0};
        bool timed_out = false;
        bool hw_err_idle = false;
        bool had_frame = false;

        portENTER_CRITICAL(&tx_slots_mux);
        if (tx_slots[slot].in_use && tx_slots[slot].hw_armed) {
            int64_t age_us = now_us - tx_slots[slot].tx_start_us;
            bool plcp_idle = (MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] & 0xc0000000U) == 0U;

            if (((err & slot_err_mask) != 0U && (plcp_idle || (err & (1U << (16U + slot))) != 0U)) ||
                (err != 0U && age_us > 10000LL && plcp_idle)) {
                hw_err_idle = true;
            } else if (age_us > TX_SLOT_TIMEOUT_US) {
                timed_out = true;
            }

            if (timed_out || hw_err_idle) {
                MAC_TX_PLCP0_BASE[MAC_TX_PLCP0_OS * slot] &= ~0xc0000000U;
                WIFI_TXQ_CLR_STATE_ERROR = slot_err_mask;
                snap = tx_slots[slot];
                had_frame = (snap.frame_count > 0U);
                tx_slots[slot].in_use = false;
                tx_slots[slot].hw_armed = false;
                tx_slots[slot].frame_count = 0U;
                memset(tx_slots[slot].frames, 0, sizeof(tx_slots[slot].frames));
                tx_slots[slot].tx_start_us = 0;
                tx_slots[slot].coex_req_event = 0U;
                tx_slots[slot].report_status = false;
                tx_slots[slot].tx_ctx = NULL;
            }
        } else if (!tx_slots[slot].in_use && (err & slot_err_mask) != 0U) {
            WIFI_TXQ_CLR_STATE_ERROR = slot_err_mask;
        }
        portEXIT_CRITICAL(&tx_slots_mux);

        if (had_frame) {
            tx_timeout_reclaim_count++;
            if (tx_timeout_reclaim_count <= 3U || (tx_timeout_reclaim_count % 50U) == 0U) {
                ESP_LOGW(TAG, "reclaimed stuck tx slot %lu (%s, total=%lu, intr=%lu, dma_st=0x%08lx, tx_ok=0x%08lx, tx_err=0x%08lx)",
                         (unsigned long)slot,
                         timed_out ? "timeout" : "hw_err",
                         (unsigned long)tx_timeout_reclaim_count,
                         (unsigned long)interrupt_count,
                         (unsigned long)WIFI_DMA_INT_STATUS,
                         (unsigned long)WIFI_TXQ_GET_STATE_COMPLETE,
                         (unsigned long)err);
            }
            release_and_report_tx_slot(&snap, false, snap.retries_limit);
        } else if (snap.coex_req_event != 0U) {
            openmac_coex_tx_complete(snap.coex_req_event);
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

#if CONFIG_IDF_TARGET_ESP32S3
    if ((cause & (1U << 3)) != 0U) {
        openmac_csi_isr_latch_rx_gain();
        cause &= ~(1U << 3);
        if (cause == 0U) {
            return;
        }
    }
#endif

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
    WIFI_BASE_RX_DSCR = (uint32_t)(uintptr_t)item;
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
                ? (dma_list_item *)(uintptr_t)((WIFI_RX_DSCR_UPPER_BITS & 0xfff00000U) | last_off)
                : NULL;
#else
            dma_list_item *last_dscr = (dma_list_item *)(uintptr_t)WIFI_LAST_RX_DSCR;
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

static bool should_accept_rx_frame(const wifi_promiscuous_pkt_openmac_t *pkt) {
    if (!pkt || pkt->rx_ctrl.sig_len < 24U) {
        return false;
    }

    const uint8_t *pl = pkt->payload;
    uint16_t sig_len = pkt->rx_ctrl.sig_len;
    uint8_t fc0 = pl[0];
    uint8_t fc1 = pl[1];
    uint8_t ftype = (fc0 >> 2) & 0x03U;
    uint8_t stype = (fc0 >> 4) & 0x0fU;
    uint8_t to_from_ds = fc1 & 0x03U;
    const uint8_t *ra = pl + 4;

    bool is_mc = (ra[0] & 0x01U) != 0U;
    bool ra_match_1 = memcmp(ra, iface_1_mac_addr, 6) == 0;
    bool ra_match_2 = memcmp(ra, iface_2_mac_addr, 6) == 0;
    rs_operating_mode_t mode = s_operating_mode;

    bool ra_ok = false;
    switch (mode) {
        case RS_MODE_MESH:
        case RS_MODE_STA:
            ra_ok = is_mc || ra_match_1;
            break;
        case RS_MODE_AP:
        case RS_MODE_APSTA:
        default:
            ra_ok = is_mc || ra_match_1 || ra_match_2;
            break;
    }

    if (!ra_ok) {
        return false;
    }

    /* Pass Control BAR (subtype 8) and BA (subtype 9) frames for A-MPDU / BA */
    if (ftype == 1U) {
        if (stype == 8U || stype == 9U) {
            return (sig_len >= 24U) && !is_mc;
        }
        return false;
    }

    if (sig_len < 28U) {
        return false;
    }

    if (ftype == 0U) {
        /* Management frames accepted in all modes */
        return true;
    }

    if (ftype == 2U) {
        if (mode == RS_MODE_MESH) {
            /* 802.11s mesh accepts unicast 4-addr data (ToDS=1,FromDS=1) and
             * multicast/broadcast 3-addr (FromDS=1,ToDS=0) or 4-addr data. */
            if (is_mc) {
                return (to_from_ds == 0x02U) || (to_from_ds == 0x03U);
            }
            return to_from_ds == 0x03U;
        }
        /* STA / AP / APSTA accept 3-address Data frames (non-4-addr) */
        return to_from_ds != 0x03U;
    }

    return false;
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

        openmac_csi_process_rx_dma_item(current, s_current_channel, s_current_bw);

        if (!should_accept_rx_frame(current->packet)) {
            rs_recycle_dma_item(current);
            continue;
        }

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
    assert(addr != NULL);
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
    assert(addr != NULL);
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
    volatile uint32_t *reg = _MMIO_ADDR(WIFI_RX_POLICY_SLOT_0 + 4U * slot);
    if (enable) {
        *reg |= 0x110U;
    } else {
        *reg &= ~0x110U;
    }
}

void filters_set_scanning_mode(uint8_t interface, const uint8_t *own_mac) {
    if (interface >= NUM_VIRTUAL_INTERFACES || !own_mac) {
        return;
    }
    if (s_operating_mode != RS_MODE_MESH) {
        WIFI_RX_SNIFFER_CTRL &= ~((1U << 15) | 0xe0U);
    }
    s_rx_ba_if_idx = interface & 0x03U;
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, own_mac);

    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, true);
}

void filters_set_client_mode(uint8_t interface, const uint8_t *own_mac, const uint8_t *bssid) {
    if (interface >= NUM_VIRTUAL_INTERFACES || !own_mac || !bssid) {
        return;
    }
    if (s_operating_mode != RS_MODE_MESH) {
        WIFI_RX_SNIFFER_CTRL &= ~((1U << 15) | 0xe0U);
    }
    s_rx_ba_if_idx = interface & 0x03U;
    s_rx_ba_if_idx = interface & 0x03U;
    set_mac_addr_filter(interface, own_mac);
    set_bssid_filter(interface, bssid);

    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, true);
    set_some_kind_of_rx_policy(interface, false);
}

void filters_set_ap_mode(uint8_t interface, const uint8_t *bssid) {
    if (interface >= NUM_VIRTUAL_INTERFACES || !bssid) {
        return;
    }
    if (s_operating_mode != RS_MODE_MESH) {
        WIFI_RX_SNIFFER_CTRL &= ~((1U << 15) | 0xe0U);
    }
    s_rx_ba_if_idx = interface & 0x03U;
    set_mac_addr_filter(interface, bssid);
    set_bssid_filter(interface, bssid);

    set_enable_mac_addr_filter(interface, true);
    /* Disable BSSID filtering in AP mode so wildcard-BSSID Probe Requests reach software */
    set_enable_bssid_filter(interface, false);
    set_some_kind_of_rx_policy(interface, false);

    hal_mac_tsf_reset_openmac(1);
    WIFI_MAC_BITMASK_084 |= 0x80000000U;
}

void filters_set_mesh_mode(uint8_t interface, const uint8_t *own_mac) {
    if (interface >= NUM_VIRTUAL_INTERFACES || !own_mac) {
        return;
    }
    s_rx_ba_if_idx = interface & 0x03U;
    set_mac_addr_filter(interface, own_mac);
    set_enable_mac_addr_filter(interface, true);
    set_enable_bssid_filter(interface, false);
    *_MMIO_ADDR(WIFI_RX_POLICY_SLOT_0 + 4U * interface) &= ~0x02U;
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

#ifdef CONFIG_OPENMAC_MESH_CHANNEL
    uint8_t init_channel = (uint8_t)CONFIG_OPENMAC_MESH_CHANNEL;
#else
    uint8_t init_channel = 1U;
#endif

    hardware_event_queue = xQueueCreate(RX_BUFFER_AMOUNT + 16, sizeof(hardware_queue_entry_t));
    assert(hardware_event_queue);
    rx_queue_resources = xSemaphoreCreateCounting(RX_BUFFER_AMOUNT, RX_BUFFER_AMOUNT);
    assert(rx_queue_resources);
    tx_queue_resources = xSemaphoreCreateCounting(16, 16);
    assert(tx_queue_resources);
    setup_tx_ampdu_stage();

    hwinit();
    openmac_coex_init(init_channel);
    setup_interrupt();
    setup_rx_chain();

    set_enable_mac_addr_filter(0, false);
    set_enable_bssid_filter(0, false);
    set_enable_mac_addr_filter(1, false);
    set_enable_bssid_filter(1, false);
    set_some_kind_of_rx_policy(0, false);
    set_some_kind_of_rx_policy(1, false);

    change_channel_to_ex(init_channel, RS_BW_20);
    WIFI_MAC_BITMASK_084 |= 0x80000000U;
    s_hw_ready = true;

    ESP_LOGI(TAG, "Wi-Fi hardware ready (MAC=" MACSTR ", channel=%u, rx_ctrl=%u B)",
             MAC2STR(iface_1_mac_addr), (unsigned)init_channel,
             (unsigned)sizeof(wifi_pkt_rx_ctrl_openmac_t));

    /* Start the MAC task (24 KiB on ESP32-S3; 16 KiB on ESP32 to preserve DRAM margin) */
#if CONFIG_IDF_TARGET_ESP32S3
    const uint32_t mac_task_stack = 24576U;
#else
    const uint32_t mac_task_stack = 16384U;
#endif
    BaseType_t res = xTaskCreatePinnedToCore((TaskFunction_t)&c_mac_task, "rs_wifi", mac_task_stack, NULL, 22, NULL, 0);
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
                if (cause & (0x80U | 0x80000U | 0x100U)) {
                    process_tx_complete();
                }
                if (cause & (0x80000U | 0x100U)) {
                    reclaim_tx_errors_and_timeouts(true);
                }
                xSemaphoreGive(rx_queue_resources);
            } else if (queue_entry.type == TX_ENTRY) {
                xSemaphoreGive(tx_queue_resources);
            } else if (queue_entry.type == CHANGE_CHANNEL_ENTRY) {
                change_channel_to_ex(queue_entry.content.change_channel.channel,
                                     queue_entry.content.change_channel.bw);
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
            ESP_LOGI(TAG, "hw stats: intr=%lu tx_sub=%lu tx_ok=%lu tx_to=%lu full=%lu ba_ret=%lu rx=%lu",
                     (unsigned long)interrupt_count,
                     (unsigned long)tx_submit_count,
                     (unsigned long)tx_complete_count,
                     (unsigned long)tx_timeout_reclaim_count,
                     (unsigned long)s_tx_slots_full_count,
                     (unsigned long)s_tx_ba_retry_count,
                     (unsigned long)rx_frame_count);
#endif
        }
    }
}
