idf_build_get_property(idf_target IDF_TARGET)

if(${idf_target} STREQUAL "linux")
    return() # This component is not supported by the POSIX/Linux simulator
endif()

if(NOT (idf_target STREQUAL "esp32" OR idf_target STREQUAL "esp32s3"))
    message(FATAL_ERROR "Unsupported IDF_TARGET '${idf_target}': proprietary PHY blobs were removed; only esp32 and esp32s3 have open-source PHY support.")
endif()

if(CONFIG_ESP_PHY_ENABLED AND CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION)
    message(FATAL_ERROR "CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION is not supported by pure-Rust openmac-phy; disable it to use embedded phy_init_data.")
endif()

idf_component_register(
    INCLUDE_DIRS "include" "${idf_target}/include"
    REQUIRES 80211_mac_rust
)

if(CONFIG_ESP_PHY_ENABLED)
    # Anchor override symbols in openmac-phy (libopenmac_firmware.a)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-u include_esp_phy_override")
endif()
