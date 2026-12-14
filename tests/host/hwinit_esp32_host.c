/*
 * Host wrapper to compile main/hwinit.c for CONFIG_IDF_TARGET_ESP32 alongside
 * the ESP32-S3 hardware/hwinit translation units in test_hardware_mmio.
 */
#define hwinit                                    esp32_hwinit
#define hal_mac_tsf_reset_openmac                 esp32_hal_mac_tsf_reset_openmac
#define g_wifi_mac_time_delta_openmac             esp32_g_wifi_mac_time_delta_openmac
#define esp_wifi_internal_update_mac_time_openmac esp32_esp_wifi_internal_update_mac_time_openmac

#include "../../main/hwinit.c"
