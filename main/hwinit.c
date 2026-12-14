#include <stdint.h>
#include <stdbool.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_phy_init.h"
#include "esp_timer.h"
#include "esp_private/periph_ctrl.h"
#include "esp_private/adc_share_hw_ctrl.h"
#include "esp_private/phy.h"
#include "soc/periph_defs.h"

#include "coex.h"
#include "hardware.h"
#include "hwinit.h"

static const char *TAG = "hwinit";

#if CONFIG_IDF_TARGET_ESP32
#define IC_MAC_INIT_REGISTER   _MMIO_DWORD(0x3ff73cb8)
#define HWINIT_MAC_BITMASK_084 _MMIO_DWORD(0x3ff73084)
#elif CONFIG_IDF_TARGET_ESP32S3
#define IC_MAC_INIT_REGISTER   _MMIO_DWORD(0x60033ca0)
#define HWINIT_MAC_BITMASK_084 _MMIO_DWORD(0x60033084)
#else
#error "Unsupported target for hwinit.c"
#endif

uint32_t g_wifi_mac_time_delta_openmac = 0;

void esp_wifi_internal_update_mac_time_openmac(uint32_t diff) {
    g_wifi_mac_time_delta_openmac += diff;
}

static void esp_phy_enable_openmac(void) {
    /* Enable PHY, load/run RF calibration, and enable Wi-Fi BB/RF path */
    esp_phy_enable(PHY_MODEM_WIFI);
    phy_wifi_enable_set(1);
}

static void ic_mac_init_openmac(void) {
#if CONFIG_IDF_TARGET_ESP32
    IC_MAC_INIT_REGISTER &= 0xffffe800U;
#elif CONFIG_IDF_TARGET_ESP32S3
    IC_MAC_INIT_REGISTER &= ~0x00ff1000U;
#endif
}

#if CONFIG_IDF_TARGET_ESP32
/* Open-source ESP32 MAC/WDEV initialisation (zero libpp.a blob) */
void hal_init_esp32(void) {
    /* Clear sleep/power-gating bits */
    _MMIO_DWORD(0x3ff73c00) &= ~0xf0U;

    /* Mask and clear all MAC DMA and TX queue interrupts during initialisation */
    _MMIO_DWORD(0x3ff73c44) = 0U;
    _MMIO_DWORD(0x3ff73c4c) = 0xffffffffU;
    _MMIO_DWORD(0x3ff73cbc) = 0xffffffffU;
    _MMIO_DWORD(0x3ff73cc4) = 0xffffffffU;

    /* Initialise RX policy slots 0..3 */
    for (int i = 0; i < 4; i++) {
        volatile uint32_t *pol = _MMIO_ADDR(0x3ff730d8 + (uint32_t)(4 * i));
        *pol = (*pol | 0x40U) & ~0x20U;
    }

    _MMIO_DWORD(0x3ff73100) &= 0xffffU;
    _MMIO_DWORD(0x3ff73104) &= 0xffffU;
    _MMIO_DWORD(0x3ff73108) &= 0xffffU;
    _MMIO_DWORD(0x3ff7310c) &= 0xffffU;
    _MMIO_DWORD(0x3ff73100) |= (1U << 24) | (1U << 26);
    _MMIO_DWORD(0x3ff73104) |= (1U << 24) | (1U << 26);

    _MMIO_DWORD(0x3ff73114) &= ~0xf0U;
    _MMIO_DWORD(0x3ff73118) = ((_MMIO_DWORD(0x3ff73118) | (1U << 31)) & 0xf00fffffU) | (27U << 20);

    _MMIO_DWORD(0x3ff73c10) = (_MMIO_DWORD(0x3ff73c10) & 0xfffff000U) | 0xf0U | (1U << 31) | (1U << 30);
    _MMIO_DWORD(0x3ff73c14) = (_MMIO_DWORD(0x3ff73c14) & 0xfffff000U) | 0xf0U;
    _MMIO_DWORD(0x3ff73c18) = (_MMIO_DWORD(0x3ff73c18) & 0xfffff000U) | 0xf0U;
    _MMIO_DWORD(0x3ff732b8) |= 0x2U;
    _MMIO_DWORD(0x3ff73084) &= 0x7fffffffU;

    /* Reset per-slot RX policy bits (slots 0..3) */
    for (int i = 0; i < 4; i++) {
        volatile uint32_t *pol = _MMIO_ADDR(0x3ff730d8 + (uint32_t)(4 * i));
        *pol = (*pol | 0x5U) & 0xfffff6ffU;
    }

    /* Reset RX DMA base descriptor before setup_rx_chain() configures descriptors */
    _MMIO_DWORD(0x3ff73080) &= 0xffffff00U;
    _MMIO_DWORD(0x3ff73088) = 0U;

    /* Configure Block Ack / RX window table (0x3ff73120..0x3ff7316c) */
    _MMIO_DWORD(0x3ff73120) = 0x23006U;
    _MMIO_DWORD(0x3ff7313c) = 0x608U;
    _MMIO_DWORD(0x3ff73158) = 0xffffU;
    _MMIO_DWORD(0x3ff73124) = 0x23006U;
    _MMIO_DWORD(0x3ff73140) = 0x808U;
    _MMIO_DWORD(0x3ff7315c) = 0xffffU;
    _MMIO_DWORD(0x3ff73128) = 0x23006U;
    _MMIO_DWORD(0x3ff73144) = 0x8e88U;
    _MMIO_DWORD(0x3ff73160) = 0xffffU;
    _MMIO_DWORD(0x3ff7312c) = 0x2301cU;
    _MMIO_DWORD(0x3ff73148) = 0x44004300U;
    _MMIO_DWORD(0x3ff73164) = 0xffffffffU;
    _MMIO_DWORD(0x3ff73130) = 0x2301cU;
    _MMIO_DWORD(0x3ff7314c) = 0x43004400U;
    _MMIO_DWORD(0x3ff73168) = 0xffffffffU;
    _MMIO_DWORD(0x3ff73134) = 0x23011U;
    _MMIO_DWORD(0x3ff73150) = 0x1U;
    _MMIO_DWORD(0x3ff7316c) = 0xffU;
    _MMIO_DWORD(0x3ff7311c) |= (63U << 8) | 126U;
    _MMIO_DWORD(0x3ff7309c) |= (1U << 27);

    /* Configure basic rate table & hardware auto-ACK rates */
    _MMIO_DWORD(0x3ff73418) = 0U;
    _MMIO_DWORD(0x3ff7340c) = 0x19191919U;
    _MMIO_DWORD(0x3ff73410) = 0x90a0bU;
    _MMIO_DWORD(0x3ff73414) = 0x50100U;
    _MMIO_DWORD(0x3ff73404) = 0x90a0bU;
    _MMIO_DWORD(0x3ff73408) = 0x50100U;

    /* Reset hardware crypto key table so unconfigured slots default to software CCMP */
    _MMIO_DWORD(0x3ff73800) = 0U;
    _MMIO_DWORD(0x3ff73804) = 0U;
    _MMIO_DWORD(0x3ff73808) = 0U;
    _MMIO_DWORD(0x3ff7380c) = 0U;
    _MMIO_DWORD(0x3ff73810) = 0U;
    _MMIO_DWORD(0x3ff73814) = 0U;
    _MMIO_DWORD(0x3ff73840) = 0U;

    _MMIO_DWORD(0x3ff732a8) = (_MMIO_DWORD(0x3ff732a8) & ~0x7U) | 0x20U;

    /* Enable MAC DMA RX/TX/error interrupts and configure MAC mode registers */
    _MMIO_DWORD(0x3ff73c44) = 0x19a879e0U;
    _MMIO_DWORD(0x3ff7309c) = (_MMIO_DWORD(0x3ff7309c) & 0xffffff00U) | 0x1U;
    _MMIO_DWORD(0x3ff7309c) = (_MMIO_DWORD(0x3ff7309c) & 0xffff00ffU) | 0x200U;
    _MMIO_DWORD(0x3ff7309c) |= (1U << 20);
}

void ic_enable_rx_esp32(void) {
    HWINIT_MAC_BITMASK_084 |= 0x80000000U;
}

void hal_mac_tsf_reset_esp32(uint8_t mode) {
    if (mode == 0) {
        _MMIO_DWORD(0x3ff75034) &= 0x3fffffffU;
        uint32_t now = (uint32_t)esp_timer_get_time();
        _MMIO_DWORD(0x3ff75010) = now;
        _MMIO_DWORD(0x3ff75014) = now;
        _MMIO_DWORD(0x3ff7500c) |= 0x20U;
        _MMIO_DWORD(0x3ff75034) |= 0xc0000000U;
    } else if (mode == 1) {
        _MMIO_DWORD(0x3ff75028) &= 0x7fffffffU;
        _MMIO_DWORD(0x3ff75010) = 0U;
        _MMIO_DWORD(0x3ff75014) = 0U;
        _MMIO_DWORD(0x3ff7500c) |= 0x10U;
        _MMIO_DWORD(0x3ff75028) |= (1U << 31);

        _MMIO_DWORD(0x3ff75034) &= 0x7fffffffU;
        _MMIO_DWORD(0x3ff75010) = 0U;
        _MMIO_DWORD(0x3ff75014) = 0U;
        _MMIO_DWORD(0x3ff7500c) |= 0x20U;
        _MMIO_DWORD(0x3ff75034) |= (1U << 31);
    }
}
#endif

#if CONFIG_IDF_TARGET_ESP32S3
/* Open-source ESP32-S3 MAC/WDEV initialisation (zero libpp.a blob) */
static void hal_init_s3(void) {
    /* Wait for MAC baseband clock/reset handshake */
    _MMIO_DWORD(0x60033d14) |= 0x2U;
    while ((_MMIO_DWORD(0x60033d14) & 0x1U) == 0U) {
    }

    /* Clear sleep/power-gating bits (hal_enable_mac: 0x60033c00 &= ~0xf0) */
    _MMIO_DWORD(0x60033c00) &= ~0xf0U;

    /* Mask and clear all MAC DMA and TX queue interrupts during initialisation */
    _MMIO_DWORD(0x60033c34) = 0U;
    _MMIO_DWORD(0x60033c40) = 0xffffffffU;
    _MMIO_DWORD(0x60033ca4) = 0xffffffffU;
    _MMIO_DWORD(0x60033cac) = 0xffffffffU;

    /* mac_txrx_init */
    _MMIO_DWORD(0x60033c6c) |= 0x8080a000U;
    _MMIO_DWORD(0x60033c6c) |= 0x100U;
    for (int i = 0; i < 4; i++) {
        volatile uint32_t *pol = _MMIO_ADDR(0x600330d8 + (uint32_t)(4 * i));
        *pol = (*pol | 0x40U) & ~0x20U;
    }
    _MMIO_DWORD(0x60033c74) |= 0x8U;

    _MMIO_DWORD(0x60033100) &= 0xffffU;
    _MMIO_DWORD(0x60033104) &= 0xffffU;
    _MMIO_DWORD(0x60033108) &= 0xffffU;
    _MMIO_DWORD(0x6003310c) &= 0xffffU;
    _MMIO_DWORD(0x60033100) |= (1U << 24) | (1U << 26);
    _MMIO_DWORD(0x60033104) |= (1U << 24) | (1U << 26);

    _MMIO_DWORD(0x60033c6c) |= 0x200U;
    _MMIO_DWORD(0x60033114) &= ~0xf0U;
    _MMIO_DWORD(0x60033118) = ((_MMIO_DWORD(0x60033118) | (1U << 31)) & 0xf00fffffU) | (27U << 20);
    _MMIO_DWORD(0x60033c78) |= 0x3U;

    _MMIO_DWORD(0x60033c10) = (_MMIO_DWORD(0x60033c10) & 0xfffff000U) | 0xf0U | (1U << 31) | (1U << 30);
    _MMIO_DWORD(0x60033c14) = (_MMIO_DWORD(0x60033c14) & 0xfffff000U) | 0xf0U;
    _MMIO_DWORD(0x60033c18) = (_MMIO_DWORD(0x60033c18) & 0xfffff000U) | 0xf0U;
    _MMIO_DWORD(0x60033c94) = (_MMIO_DWORD(0x60033c94) & ~0xf0U) | 0x40U;
    _MMIO_DWORD(0x60033c54) |= 0x7fff0000U | (1U << 31);
    _MMIO_DWORD(0x60033c88) &= 0xf0ffffffU;
    _MMIO_DWORD(0x600332b8) |= 0x2U;
    _MMIO_DWORD(0x60033084) &= 0x7fffffffU;

    /* Reset per-slot RX policy bits (slots 0..3) */
    for (int i = 0; i < 4; i++) {
        volatile uint32_t *pol = _MMIO_ADDR(0x600330d8 + (uint32_t)(4 * i));
        *pol = (*pol | 0x5U) & 0xfffff6ffU;
    }

    /* mac_rxbuf_init: set upper 12 bits of 0x60033c64 to 0x3fc00000 (internal SRAM) */
    _MMIO_DWORD(0x60033c5c) = (_MMIO_DWORD(0x60033c5c) & 0xfff00000U) | (31U << 15);
    _MMIO_DWORD(0x60033c60) = (_MMIO_DWORD(0x60033c60) & 0xfff00000U) | (33U << 14);
    _MMIO_DWORD(0x60033c64) = (_MMIO_DWORD(0x60033c64) & 0x000fffffU) | 0x3fc00000U;
    _MMIO_DWORD(0x60033080) &= 0xffffff00U;
    _MMIO_DWORD(0x60033088) = 0U;

    /* mac_last_rxbuf_init (BA / RX window table, HT20/HT40 ready) */
    _MMIO_DWORD(0x60033120) = 0x23006U;
    _MMIO_DWORD(0x6003313c) = 0x608U;
    _MMIO_DWORD(0x60033158) = 0xffffU;
    _MMIO_DWORD(0x60033124) = 0x23006U;
    _MMIO_DWORD(0x60033140) = 0x808U;
    _MMIO_DWORD(0x6003315c) = 0xffffU;
    _MMIO_DWORD(0x60033128) = 0x23006U;
    _MMIO_DWORD(0x60033144) = 0x8e88U;
    _MMIO_DWORD(0x60033160) = 0xffffU;
    _MMIO_DWORD(0x6003312c) = 0x2301cU;
    _MMIO_DWORD(0x60033148) = 0x44004300U;
    _MMIO_DWORD(0x60033164) = 0xffffffffU;
    _MMIO_DWORD(0x60033130) = 0x2301cU;
    _MMIO_DWORD(0x6003314c) = 0x43004400U;
    _MMIO_DWORD(0x60033168) = 0xffffffffU;
    _MMIO_DWORD(0x60033134) = 0x23011U;
    _MMIO_DWORD(0x60033150) = 0x1U;
    _MMIO_DWORD(0x6003316c) = 0xffU;
    _MMIO_DWORD(0x6003311c) |= (63U << 8) | 126U;
    _MMIO_DWORD(0x6003309c) |= (1U << 27);

    /* hal_mac_rate_autoack_init & hal_mac_disable_low_rate */
    _MMIO_DWORD(0x60033418) = 0U;
    _MMIO_DWORD(0x6003340c) = 0x19191919U;
    _MMIO_DWORD(0x60033410) = 0x90a0bU;
    _MMIO_DWORD(0x60033414) = 0x50100U;
    _MMIO_DWORD(0x60033404) = 0x90a0bU;
    _MMIO_DWORD(0x60033408) = 0x50100U;

    /* Reset hardware crypto key table control registers to disabled state;
     * M2 enables individual slots via rs_hw_crypto_set_key(). */
    _MMIO_DWORD(0x60033800) = 0U;
    _MMIO_DWORD(0x60033804) = 0U;
    _MMIO_DWORD(0x60033808) = 0U;
    _MMIO_DWORD(0x6003380c) = 0U;
    _MMIO_DWORD(0x60033810) = 0U;
    _MMIO_DWORD(0x60033814) = 0U;
    _MMIO_DWORD(0x60033840) = 0U;

    /* hal_attenna_init across all 8 TX slots */
    for (int slot = 0; slot < 8; slot++) {
        volatile uint32_t *pti = _MMIO_ADDR(0x60034314 - (uint32_t)(76 * slot));
        *pti = (*pti & ~0x1fU) | 0x20U;
    }
    _MMIO_DWORD(0x600332a8) = (_MMIO_DWORD(0x600332a8) & ~0x7U) | 0x20U;

    /* Enable MAC DMA RX/TX/error interrupts and configure MAC mode registers */
    _MMIO_DWORD(0x60033c34) = 0x19a879e0U;
    _MMIO_DWORD(0x60033c6c) |= (1U << 28);
    _MMIO_DWORD(0x6003309c) = (_MMIO_DWORD(0x6003309c) & 0xffffff00U) | 0x1U;
    _MMIO_DWORD(0x6003309c) = (_MMIO_DWORD(0x6003309c) & 0xffff00ffU) | 0x200U;
    _MMIO_DWORD(0x6003309c) |= (1U << 20);

    /* Configure hardware coexistence PTI arbitration and default RX/ACK/idle priorities */
    openmac_coex_hal_init();
}

static void hal_mac_tsf_reset_s3(uint8_t mode) {
    if (mode == 0) {
        _MMIO_DWORD(0x60035034) &= 0x3fffffffU;
        uint32_t now = (uint32_t)esp_timer_get_time();
        _MMIO_DWORD(0x60035010) = now;
        _MMIO_DWORD(0x60035014) = now;
        _MMIO_DWORD(0x6003500c) |= 0x20U;
        _MMIO_DWORD(0x60035034) |= 0xc0000000U;
    } else if (mode == 1) {
        _MMIO_DWORD(0x60035028) &= 0x7fffffffU;
        _MMIO_DWORD(0x60035010) = 0U;
        _MMIO_DWORD(0x60035014) = 0U;
        _MMIO_DWORD(0x6003500c) |= 0x10U;
        _MMIO_DWORD(0x60035028) |= (1U << 31);

        _MMIO_DWORD(0x60035034) &= 0x7fffffffU;
        _MMIO_DWORD(0x60035010) = 0U;
        _MMIO_DWORD(0x60035014) = 0U;
        _MMIO_DWORD(0x6003500c) |= 0x20U;
        _MMIO_DWORD(0x60035034) |= (1U << 31);
    }
}
#endif

void hal_mac_tsf_reset_openmac(uint8_t mode) {
#if CONFIG_IDF_TARGET_ESP32
    hal_mac_tsf_reset_esp32(mode);
#elif CONFIG_IDF_TARGET_ESP32S3
    hal_mac_tsf_reset_s3(mode);
#endif
}

static void wifi_hw_start_openmac(void) {
    esp_wifi_bt_power_domain_on();
    wifi_module_enable();

    esp_phy_enable_openmac();

    periph_module_reset(PERIPH_WIFI_MODULE);
    HWINIT_MAC_BITMASK_084 &= 0x7fffffffU;

    ic_mac_init_openmac();
#if CONFIG_IDF_TARGET_ESP32
    hal_init_esp32();
    ic_enable_rx_esp32();
#elif CONFIG_IDF_TARGET_ESP32S3
    /* RX is enabled in hardware.c after setup_rx_chain() configures WIFI_BASE_RX_DSCR */
    hal_init_s3();
#endif
}

void hwinit(void) {
    ESP_LOGI(TAG, "initialising Wi-Fi MAC and PHY hardware");
    ESP_ERROR_CHECK(adc2_wifi_acquire());
    wifi_hw_start_openmac();
    hal_mac_tsf_reset_openmac(0);
}
