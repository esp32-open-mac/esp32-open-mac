if(CONFIG_ESP_WIFI_ENABLED OR CONFIG_ESP32_WIFI_ENABLED)
    set(srcs
        "src/wifi_init.c"
    )
    set(ldfragments "linker.lf")
endif()

idf_component_register(SRCS "${srcs}"
                    INCLUDE_DIRS "include"
                    REQUIRES esp_phy
                    PRIV_REQUIRES esptool_py esp_pm esp_timer nvs_flash
                                hal esp_coex
                    LDFRAGMENTS "${ldfragments}")

if(CONFIG_ESP_WIFI_ENABLED OR CONFIG_ESP32_WIFI_ENABLED)
    target_compile_options(${COMPONENT_LIB} PRIVATE "-Wno-format")
endif()
