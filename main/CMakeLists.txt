set(extra_reqs "")
if(CONFIG_OPENMAC_MAC_BACKEND_C AND EXISTS "${CMAKE_SOURCE_DIR}/components/openmac_mesh/CMakeLists.txt")
    list(APPEND extra_reqs openmac_mesh)
endif()

set(main_srcs "hardware.c" "main.c" "mac.c" "hwinit.c" "coex_pti.c" "coex.c")
if(CONFIG_OPENMAC_COEX_BLE_SELF_TEST)
    list(APPEND main_srcs "coex_ble_test.c")
endif()

set(extra_priv_reqs "")
if(CONFIG_BT_ENABLED)
    list(APPEND extra_priv_reqs bt)
endif()

idf_component_register(SRCS ${main_srcs}
                    INCLUDE_DIRS "."
                    REQUIRES esp_netif esp_phy esp_timer 80211_mac_rust ${extra_reqs}
                    PRIV_REQUIRES driver esp_driver_gpio esptool_py esp_pm nvs_flash hal lwip mbedtls esp_wifi esp_coex ${extra_priv_reqs})
