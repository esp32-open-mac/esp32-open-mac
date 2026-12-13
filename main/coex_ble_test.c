#include "coex_ble_test.h"

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_bt.h"
#include "esp_err.h"
#include "esp_log.h"

#include "hardware.h"

static const char *TAG = "ble_coex_test";

static SemaphoreHandle_t s_send_avail_sem = NULL;
static SemaphoreHandle_t s_cmd_done_sem = NULL;
static volatile uint32_t s_adv_rx_total = 0U;
static volatile uint32_t s_peer_adv_rx = 0U;

static void vhci_notify_send_available(void)
{
    if (!s_send_avail_sem) {
        return;
    }
    if (xPortInIsrContext()) {
        BaseType_t hptw = pdFALSE;
        xSemaphoreGiveFromISR(s_send_avail_sem, &hptw);
        portYIELD_FROM_ISR(hptw);
    } else {
        xSemaphoreGive(s_send_avail_sem);
    }
}

static bool payload_contains_tag(const uint8_t *data, uint16_t len, const char *tag, size_t tag_len)
{
    if (!data || len < tag_len) {
        return false;
    }
    for (uint16_t i = 0; i + tag_len <= len; i++) {
        if (memcmp(data + i, tag, tag_len) == 0) {
            return true;
        }
    }
    return false;
}

static int vhci_notify_recv(uint8_t *data, uint16_t len)
{
    if (!data || len < 3U) {
        return 0;
    }
    if (data[0] == 0x04U && data[1] == 0x0EU) {
        /* HCI Command Complete */
        if (s_cmd_done_sem) {
            if (xPortInIsrContext()) {
                BaseType_t hptw = pdFALSE;
                xSemaphoreGiveFromISR(s_cmd_done_sem, &hptw);
                portYIELD_FROM_ISR(hptw);
            } else {
                xSemaphoreGive(s_cmd_done_sem);
            }
        }
    } else if (data[0] == 0x04U && data[1] == 0x3EU && len >= 4U && data[3] == 0x02U) {
        /* HCI LE Advertising Report */
        s_adv_rx_total++;
        if (payload_contains_tag(data + 4, (uint16_t)(len - 4U), "OPENMAC-S3", 10U)) {
            s_peer_adv_rx++;
        }
    }
    return 0;
}

static const esp_vhci_host_callback_t s_vhci_cbs = {
    .notify_host_send_available = vhci_notify_send_available,
    .notify_host_recv = vhci_notify_recv,
};

static bool send_hci_cmd(const uint8_t *cmd, uint16_t len, const char *name)
{
    while (!esp_vhci_host_check_send_available()) {
        if (xSemaphoreTake(s_send_avail_sem, pdMS_TO_TICKS(1000)) != pdTRUE) {
            ESP_LOGE(TAG, "VHCI send timeout before %s", name);
            return false;
        }
    }

    (void)xSemaphoreTake(s_cmd_done_sem, 0);
    esp_vhci_host_send_packet((uint8_t *)cmd, len);

    if (xSemaphoreTake(s_cmd_done_sem, pdMS_TO_TICKS(1000)) != pdTRUE) {
        ESP_LOGW(TAG, "HCI command complete timeout for %s", name);
        return false;
    }
    return true;
}

static void ble_coex_test_task(void *arg)
{
    (void)arg;

    if (!openmac_hw_wait_ready(5000U)) {
        ESP_LOGW(TAG, "Wi-Fi hardware ready wait timed out; starting BLE anyway");
    }

    s_send_avail_sem = xSemaphoreCreateBinary();
    s_cmd_done_sem = xSemaphoreCreateBinary();
    assert(s_send_avail_sem && s_cmd_done_sem);

    esp_bt_controller_config_t bt_cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();
    esp_err_t ret = esp_bt_controller_init(&bt_cfg);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "esp_bt_controller_init failed: %s", esp_err_to_name(ret));
        vTaskDelete(NULL);
        return;
    }

    ret = esp_bt_controller_enable(ESP_BT_MODE_BLE);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "esp_bt_controller_enable failed: %s", esp_err_to_name(ret));
        vTaskDelete(NULL);
        return;
    }

    ESP_ERROR_CHECK(esp_vhci_host_register_callback(&s_vhci_cbs));

    static const uint8_t cmd_reset[] = {0x01, 0x03, 0x0C, 0x00};
    static const uint8_t cmd_set_evt_mask[] = {
        0x01, 0x01, 0x0C, 0x08,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F
    };
    static const uint8_t cmd_le_set_evt_mask[] = {
        0x01, 0x01, 0x20, 0x08,
        0x1F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t cmd_le_adv_params[] = {
        0x01, 0x06, 0x20, 0x0F,
        0x50, 0x00, /* min interval 50 ms (80 * 0.625 ms) */
        0x50, 0x00, /* max interval 50 ms */
        0x03,       /* ADV_NONCONN_IND */
        0x00,       /* own public addr */
        0x00,       /* peer addr type */
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07,       /* all 3 adv channels */
        0x00        /* filter policy */
    };
    static const uint8_t cmd_le_adv_data[] = {
        0x01, 0x08, 0x20, 0x20,
        0x0F, /* 15 bytes of AD data */
        0x02, 0x01, 0x06,
        0x0B, 0x09, 'O', 'P', 'E', 'N', 'M', 'A', 'C', '-', 'S', '3',
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    static const uint8_t cmd_le_adv_enable[] = {0x01, 0x0A, 0x20, 0x01, 0x01};
    static const uint8_t cmd_le_scan_params[] = {
        0x01, 0x0B, 0x20, 0x07,
        0x00,       /* passive scan */
        0x60, 0x00, /* interval 60 ms (96 * 0.625 ms) */
        0x30, 0x00, /* window 30 ms (48 * 0.625 ms, 50% duty cycle) */
        0x00,       /* own public addr */
        0x00        /* accept all */
    };
    static const uint8_t cmd_le_scan_enable[] = {0x01, 0x0C, 0x20, 0x02, 0x01, 0x00};

    bool ok = send_hci_cmd(cmd_reset, sizeof(cmd_reset), "HCI_Reset") &&
              send_hci_cmd(cmd_set_evt_mask, sizeof(cmd_set_evt_mask), "Set_Event_Mask") &&
              send_hci_cmd(cmd_le_set_evt_mask, sizeof(cmd_le_set_evt_mask), "LE_Set_Event_Mask") &&
              send_hci_cmd(cmd_le_adv_params, sizeof(cmd_le_adv_params), "LE_Set_Adv_Params") &&
              send_hci_cmd(cmd_le_adv_data, sizeof(cmd_le_adv_data), "LE_Set_Adv_Data") &&
              send_hci_cmd(cmd_le_adv_enable, sizeof(cmd_le_adv_enable), "LE_Set_Adv_Enable") &&
              send_hci_cmd(cmd_le_scan_params, sizeof(cmd_le_scan_params), "LE_Set_Scan_Params") &&
              send_hci_cmd(cmd_le_scan_enable, sizeof(cmd_le_scan_enable), "LE_Set_Scan_Enable");

    ESP_LOGI(TAG, "VHCI BLE advertiser+scanner %s (adv=50ms, scan=30/60ms)",
             ok ? "started" : "had HCI errors");

    while (true) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        ESP_LOGI(TAG, "ble coex stats: adv_rx_total=%lu peer_adv_rx=%lu",
                 (unsigned long)s_adv_rx_total,
                 (unsigned long)s_peer_adv_rx);
    }
}

void openmac_coex_ble_test_start(void)
{
    BaseType_t ok = xTaskCreatePinnedToCore(ble_coex_test_task, "ble_coex_test", 4096, NULL, 5, NULL, 1);
    assert(ok == pdPASS);
}
