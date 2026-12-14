/*
 * SPDX-FileCopyrightText: 2026 Belikh / esp32-open-mac contributors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "sdkconfig.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_private/wifi.h"
#include "esp_wifi.h"

ESP_EVENT_DEFINE_BASE(WIFI_EVENT);

wifi_osi_funcs_t g_wifi_osi_funcs = {
    .reserved = 0,
};

const wpa_crypto_funcs_t g_wifi_default_wpa_crypto_funcs = {
    .size    = sizeof(wpa_crypto_funcs_t),
    .version = ESP_WIFI_CRYPTO_VERSION,
};

int wifi_log(void) {
    return 0;
}

esp_err_t esp_wifi_internal_set_log_level(wifi_log_level_t level) {
    esp_log_level_t idf_level = ESP_LOG_INFO;
    switch (level) {
        case WIFI_LOG_NONE:
            idf_level = ESP_LOG_NONE;
            break;
        case WIFI_LOG_ERROR:
            idf_level = ESP_LOG_ERROR;
            break;
        case WIFI_LOG_WARNING:
            idf_level = ESP_LOG_WARN;
            break;
        case WIFI_LOG_INFO:
            idf_level = ESP_LOG_INFO;
            break;
        case WIFI_LOG_DEBUG:
            idf_level = ESP_LOG_DEBUG;
            break;
        case WIFI_LOG_VERBOSE:
            idf_level = ESP_LOG_VERBOSE;
            break;
        default:
            return ESP_ERR_INVALID_ARG;
    }
    esp_log_level_set("wifi", idf_level);
    esp_log_level_set("rust_mac", idf_level);
    return ESP_OK;
}

static void __attribute__((constructor)) s_set_default_wifi_log_level(void) {
    esp_log_level_set("wifi", CONFIG_LOG_DEFAULT_LEVEL);
}
