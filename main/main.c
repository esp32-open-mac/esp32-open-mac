#include <string.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_phy_init.h"
#include "esp_system.h"
#include "nvs_flash.h"

#include "hardware.h"
#include "mac.h"
#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST
#include "coex_ble_test.h"
#endif

#if !(defined(CONFIG_IDF_TARGET_ESP32) || defined(CONFIG_IDF_TARGET_ESP32S3))
#error "Unsupported target: only esp32 and esp32s3 are supported"
#endif

static const char *TAG = "main";

void app_main(void) {
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "erasing NVS flash partition (err=0x%x)", ret);
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    ESP_LOGI(TAG, "esp32-open-mac starting (PHY version: %s)", get_phy_version_str());

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    openmac_init_mac_addresses();
    ESP_ERROR_CHECK(openmac_netif_start());

    BaseType_t task_ok = xTaskCreatePinnedToCore(&wifi_hardware_task, "wifi_hardware", 6144, NULL, 23, NULL, 0);
    assert(task_ok == pdPASS);

#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST
    openmac_coex_ble_test_start();
#endif
}
