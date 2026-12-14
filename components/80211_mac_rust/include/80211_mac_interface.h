#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __has_include
#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif
#endif

/* Number of virtual interfaces the hardware supports.
 * See https://esp32-open-mac.be/posts/0008-rx-filter/ */
#define NUM_VIRTUAL_INTERFACES (2)

#define RS_TX_FLAG_NONE          0x00u
#define RS_TX_FLAG_NO_ACK        0x01u /* Broadcast/multicast: clear ACK wait */
#define RS_TX_FLAG_HT40          0x02u /* Set HT-SIG CBW40 bit (bit 7) */
#define RS_TX_FLAG_AMPDU         0x04u
#define RS_TX_FLAG_HW_ENCRYPT    0x08u
#define RS_TX_FLAG_REPORT_STATUS 0x10u

#define RS_CRYPTO_KEY_SLOT_NONE  0xFFu
#define RS_AMPDU_MAX_SUBFRAMES   8u

/** @brief Received packet radio metadata header, this is the common header at the beginning of all promiscuous mode RX callback buffers */
typedef struct {
    signed rssi:8;                /**< Received Signal Strength Indicator(RSSI) of packet. unit: dBm */
    unsigned rate:5;              /**< PHY rate encoding of the packet. Only valid for non HT(11bg) packet */
    unsigned :1;                  /**< reserved */
    unsigned sig_mode:2;          /**< 0: non HT(11bg) packet; 1: HT(11n) packet; 3: VHT(11ac) packet */
    unsigned :8;                  /**< reserved */
    unsigned :4;
    unsigned filter_match:2;
    unsigned :2;
    unsigned mcs:7;               /**< Modulation Coding Scheme. If is HT(11n) packet, shows the modulation, range from 0 to 76(MSC0 ~ MCS76) */
    unsigned cwb:1;               /**< Channel Bandwidth of the packet. 0: 20MHz; 1: 40MHz */
    unsigned :16;                 /**< reserved */
    unsigned smoothing:1;         /**< reserved */
    unsigned not_sounding:1;      /**< reserved */
    unsigned :1;                  /**< reserved */
    unsigned aggregation:1;       /**< Aggregation. 0: MPDU packet; 1: AMPDU packet */
    unsigned stbc:2;              /**< Space Time Block Code(STBC). 0: non STBC packet; 1: STBC packet */
    unsigned fec_coding:1;        /**< Flag is set for 11n packets which are LDPC */
    unsigned sgi:1;               /**< Short Guide Interval(SGI). 0: Long GI; 1: Short GI */
#if CONFIG_IDF_TARGET_ESP32
    signed noise_floor:8;         /**< noise floor of Radio Frequency Module(RF). unit: dBm */
#elif CONFIG_IDF_TARGET_ESP32S2 || CONFIG_IDF_TARGET_ESP32S3 || CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32C2
    unsigned :8;                  /**< reserved */
#endif
    unsigned ampdu_cnt:8;         /**< ampdu cnt */
    unsigned channel:4;           /**< primary channel on which this packet is received */
    unsigned secondary_channel:4; /**< secondary channel on which this packet is received. 0: none; 1: above; 2: below */
    unsigned :8;                  /**< reserved */
    unsigned timestamp:32;        /**< timestamp. The local time when this packet is received. It is precise only if modem sleep or light sleep is not enabled. unit: microsecond */
    unsigned :32;                 /**< reserved */
#if CONFIG_IDF_TARGET_ESP32S2
    unsigned :32;                 /**< reserved */
#elif CONFIG_IDF_TARGET_ESP32S3 || CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32C2
    signed noise_floor:8;         /**< noise floor of Radio Frequency Module(RF). unit: dBm */
    unsigned :24;                 /**< reserved */
    unsigned :32;                 /**< reserved */
#endif
    unsigned :31;                 /**< reserved */
    unsigned ant:1;               /**< antenna number from which this packet is received. 0: WiFi antenna 0; 1: WiFi antenna 1 */
#if CONFIG_IDF_TARGET_ESP32S2
    signed noise_floor:8;         /**< noise floor of Radio Frequency Module(RF). unit: dBm */
    unsigned :24;                 /**< reserved */
#elif CONFIG_IDF_TARGET_ESP32S3 || CONFIG_IDF_TARGET_ESP32C3 || CONFIG_IDF_TARGET_ESP32C2
    unsigned :32;                 /**< reserved */
    unsigned :32;                 /**< reserved */
    unsigned :32;                 /**< reserved */
#endif
    unsigned sig_len:12;          /**< length of packet including Frame Check Sequence(FCS) */
    unsigned :12;                 /**< reserved */
    unsigned rx_state:8;          /**< state of the packet. 0: no error; others: error numbers which are not public */
} wifi_pkt_rx_ctrl_openmac_t;

/** @brief Payload passed to 'buf' parameter of promiscuous mode RX callback. */
typedef struct {
    wifi_pkt_rx_ctrl_openmac_t rx_ctrl; /**< metadata header */
    uint8_t payload[0];                 /**< Data or management payload. Length described by rx_ctrl.sig_len. */
} wifi_promiscuous_pkt_openmac_t;

typedef struct __attribute__((packed)) dma_list_item {
    uint16_t size : 12;
    uint16_t length : 12;
    uint8_t _unknown : 6;
    uint8_t has_data : 1;
    uint8_t owner : 1;
    wifi_promiscuous_pkt_openmac_t* packet;
    struct dma_list_item* next;
} dma_list_item;

typedef enum {
    STA_1_MAC_INTERFACE_TYPE = 0,
    STA_2_MAC_INTERFACE_TYPE = 1,
    AP_1_MAC_INTERFACE_TYPE = 2,
    AP_2_MAC_INTERFACE_TYPE = 3,
    MESH_1_MAC_INTERFACE_TYPE = 4,
} rs_mac_interface_type_t;

typedef enum {
    EVENT_TYPE_MAC_TX_DATA_FRAME = 0,
    EVENT_TYPE_MAC_FREE_RX_DATA = 1,
    EVENT_TYPE_PHY_RX_DATA = 2,
    EVENT_TYPE_PHY_TX_STATUS = 3,
} rs_event_type_t;

typedef struct {
    uint8_t* payload;
    size_t payload_length;    /* modifiable, contains the amount of valid data in payload */
    size_t payload_size;      /* not modifiable, actual capacity of payload buffer */
    uint32_t rate;            /* wifi_phy_rate_t (0x00..0x1f) */
    uint8_t flags;            /* RS_TX_FLAG_* */
    uint8_t crypto_key_slot;  /* HW key slot 0..15, or RS_CRYPTO_KEY_SLOT_NONE */
    uint8_t tid;              /* QoS TID 0..7 */
    uint8_t tx_retries_limit; /* Max HW retries (default 7) */
    void* tx_ctx;             /* Opaque tag returned in TX status event */
} rs_smart_frame_t;

typedef struct {
    rs_smart_frame_t* frames[RS_AMPDU_MAX_SUBFRAMES];
    uint8_t count;
    uint8_t tid;
    uint8_t flags;
    uint8_t crypto_key_slot;
    uint32_t rate;
    void* tx_ctx;
} rs_tx_ampdu_batch_t;

typedef enum {
    RS_RX_CRYPTO_NONE = 0,        /* Raw unencrypted or SW-encrypted frame */
    RS_RX_CRYPTO_HW_OK = 1,       /* HW verified MIC & decrypted payload in-place */
    RS_RX_CRYPTO_HW_KEY_MISS = 2, /* Key not in HW table; raw ciphertext intact */
    RS_RX_CRYPTO_HW_MIC_ERR = 3,  /* HW MIC verification failed -> drop */
} rs_rx_hw_crypto_status_t;

typedef struct {
    uint8_t peer_mac[6];
    uint32_t rate;
    uint8_t flags;
    uint8_t retry_count;
    bool acked;
    void* tx_ctx;
} rs_tx_status_t;

typedef enum {
    RS_BW_20 = 0,
    RS_BW_40_ABOVE = 1,
    RS_BW_40_BELOW = 2,
} rs_chan_bw_t;

typedef enum {
    RS_KEY_CIPHER_NONE = 0,
    RS_KEY_CIPHER_CCMP_128 = 1,
    RS_KEY_CIPHER_TKIP = 2,
    RS_KEY_CIPHER_BIP_CMAC_128 = 3,
} rs_key_cipher_t;

typedef enum {
    RS_MODE_MESH = 0,
    RS_MODE_STA = 1,
    RS_MODE_AP = 2,
    RS_MODE_APSTA = 3,
} rs_operating_mode_t;

typedef enum {
    RS_AUTH_OPEN = 0,
    RS_AUTH_WPA2_PSK = 1,
    RS_AUTH_WPA3_SAE = 2,
    RS_AUTH_WPA2_WPA3_PSK = 3,
} rs_auth_mode_t;

typedef struct {
    rs_operating_mode_t mode;
    uint8_t channel;
    rs_chan_bw_t bandwidth;
    bool ht_enabled;
    bool ampdu_enabled;
    bool hw_crypto_enabled;

    /* STA configuration */
    uint8_t sta_ssid[32];
    uint8_t sta_ssid_len;
    uint8_t sta_passphrase[64];
    uint8_t sta_passphrase_len;
    uint8_t sta_bssid[6];
    bool sta_bssid_set;
    rs_auth_mode_t sta_auth_mode;
    bool sta_pmf_capable;
    bool sta_pmf_required;
    bool sta_auto_connect;

    /* AP configuration */
    uint8_t ap_ssid[32];
    uint8_t ap_ssid_len;
    uint8_t ap_passphrase[64];
    uint8_t ap_passphrase_len;
    rs_auth_mode_t ap_auth_mode;
    uint16_t ap_beacon_interval_tu;
    uint8_t ap_max_connections;
    bool ap_ssid_hidden;

    /* 802.11s Mesh configuration */
    uint8_t mesh_id[32];
    uint8_t mesh_id_len;
    uint8_t mesh_passphrase[64];
    uint8_t mesh_passphrase_len;
    bool mesh_sae_enable;
    bool mesh_h2e_enable;
    bool mesh_pmf_enable;
    uint16_t mesh_beacon_interval_tu;
    bool mesh_is_root;
} rs_openmac_cfg_t;

typedef enum {
    RS_MAC_CMD_NONE = 0,
    RS_MAC_CMD_SET_MODE = 1,
    RS_MAC_CMD_START = 2,
    RS_MAC_CMD_STOP = 3,
    RS_MAC_CMD_STA_CONNECT = 4,
    RS_MAC_CMD_STA_DISCONNECT = 5,
    RS_MAC_CMD_SCAN_START = 6,
    RS_MAC_CMD_SCAN_STOP = 7,
    RS_MAC_CMD_SET_CHANNEL = 8,
    RS_MAC_CMD_DEAUTH_STA = 9,
    RS_MAC_CMD_UPDATE_CFG = 10,
} rs_mac_cmd_type_t;

typedef struct {
    rs_mac_cmd_type_t cmd;
    rs_operating_mode_t mode;
    uint8_t channel;
    rs_chan_bw_t bw;
    uint8_t mac[6];
    uint16_t reason_code;
    bool active_scan;
} rs_mac_cmd_t;

/**
 * This is essentially a handle, so don't generate copy trait
 * <div rustbindgen nocopy></div>
 */
typedef struct {
    uint8_t* payload;
    size_t payload_length;
    size_t payload_size;
    uint32_t rate;
    int32_t rssi;
} rs_rx_frame_t;

/* Hardware MAC addresses (populated from eFuse in mac.c before hardware/MAC init) */
extern uint8_t iface_1_mac_addr[6];
extern uint8_t iface_2_mac_addr[6];

/* Event loop & timing */
bool rs_get_next_mac_event_raw(uint32_t ms_to_wait, rs_event_type_t* event_type, void** ptr, size_t* len);
uint32_t rs_mac_event_queue_depth(void);
int64_t rs_get_time_us(void);
void rs_task_yield_or_delay(uint32_t ms);
void rs_task_delay_ms(uint32_t ms);

/* TX smart frame & A-MPDU batch API */
rs_smart_frame_t* rs_get_smart_frame(size_t size_hint);
void rs_tx_smart_frame(rs_smart_frame_t* frame);
bool rs_transmit_80211_frame(rs_smart_frame_t* frame);
bool rs_transmit_ampdu_batch(const rs_tx_ampdu_batch_t* batch);
void rs_recycle_tx_smart_frame(rs_smart_frame_t* frame);
void c_recycle_tx_smart_frame(rs_smart_frame_t* frame);
void rs_recycle_tx_status(rs_tx_status_t* status);
void c_post_tx_status(const rs_tx_status_t* status);

/* RX DMA & netif L2 bridging */
void rs_rx_mac_frame(rs_mac_interface_type_t interface, uint8_t* frame, size_t len);
void rs_recycle_dma_item(dma_list_item* item);
rs_rx_hw_crypto_status_t rs_dma_get_hw_crypto_status(const dma_list_item* item);
void rs_mark_iface_up(rs_mac_interface_type_t interface);
void rs_mark_iface_down(rs_mac_interface_type_t interface);
void c_hand_rx_to_mac_stack(dma_list_item* item);

void c_transmit_data_frame(rs_mac_interface_type_t interface, uint8_t* frame, size_t len);
void rs_recycle_mac_tx_data(uint8_t* frame);
uint8_t* rs_get_mac_rx_frame(size_t size_required);
void c_recycle_mac_rx_frame(uint8_t* buffer);

/* Channel, bandwidth, filters, HW crypto, & Block Ack offload */
void rs_change_channel(uint8_t channel);
void rs_change_channel_ex(uint8_t primary_channel, rs_chan_bw_t bw);
void rs_filters_set_scanning(uint8_t interface, const uint8_t* own_addr);
void rs_filters_set_client_with_bssid(uint8_t interface, const uint8_t* own_addr, const uint8_t* bssid);
void rs_filters_set_ap_mode(uint8_t interface, const uint8_t* bssid);
void rs_filters_set_mesh_mode(uint8_t interface, const uint8_t* own_addr);

bool rs_hw_crypto_set_key(uint8_t slot, const uint8_t mac[6], rs_key_cipher_t cipher, const uint8_t key[16], bool is_pairwise);
void rs_hw_crypto_clear_key(uint8_t slot);
bool rs_hw_ba_rx_setup(const uint8_t peer_mac[6], uint8_t tid, uint16_t ssn, uint8_t win_size);
void rs_hw_ba_rx_teardown(const uint8_t peer_mac[6], uint8_t tid);

/* Operating mode, runtime configuration, commands, events, & logging */
void rs_set_operating_mode(rs_operating_mode_t mode);
void rs_get_iface_mac(rs_mac_interface_type_t iface, uint8_t out_mac[6]);
void rs_get_runtime_cfg(rs_openmac_cfg_t* out_cfg);
bool rs_poll_mac_command(rs_mac_cmd_t* out_cmd);
bool c_push_mac_command(const rs_mac_cmd_t* cmd);
void rs_post_wifi_event(int32_t event_id, const void* data, size_t len);
void rs_log(uint8_t level, const char* tag, const char* msg);

/* MAC task entry points */
void rust_mac_task(void);
void c_mac_task(void);

/* Netif lifecycle callbacks implemented in main/mac.c */
void openmac_netif_up(rs_mac_interface_type_t interface);
void openmac_netif_down(rs_mac_interface_type_t interface);

/* Request periodic PHY TX power control calibration safely via the hardware task */
void rs_request_tx_pwctrl_background(void);

/* Notify hardware task of mesh TBTT for software coexistence TDM synchronisation */
void rs_notify_coex_tbtt(void);
