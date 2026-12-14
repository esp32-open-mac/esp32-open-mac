set(main_srcs "hardware.c" "main.c" "mac.c" "hwinit.c" "coex_pti.c" "coex.c" "csi.c" "aquila_stream.c" "ota_server.c")
if(CONFIG_OPENMAC_COEX_BLE_SELF_TEST)
    list(APPEND main_srcs "coex_ble_test.c")
endif()

set(extra_priv_reqs "")
if(CONFIG_BT_ENABLED)
    list(APPEND extra_priv_reqs bt)
endif()

idf_component_register(SRCS ${main_srcs}
                    INCLUDE_DIRS "."
                    REQUIRES esp_netif esp_phy esp_timer 80211_mac_rust esp_wifi
                    PRIV_REQUIRES app_update driver esp_driver_gpio esptool_py esp_pm nvs_flash hal lwip mbedtls esp_coex ${extra_priv_reqs})

# Pull openmac_crypto_ffi.c.obj from lib80211_mac_rust.a before librust_crate.a is scanned.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u rs_crypto_zeroize")
set_source_files_properties("main.c" "mac.c" "csi.c" "aquila_stream.c" "ota_server.c" PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Werror")
