idf_build_get_property(idf_target IDF_TARGET)

if(${idf_target} STREQUAL "linux")
    return() # This component is not supported by the POSIX/Linux simulator
endif()

if(NOT (idf_target STREQUAL "esp32" OR idf_target STREQUAL "esp32s3"))
    message(FATAL_ERROR "Unsupported IDF_TARGET '${idf_target}': proprietary PHY blobs were removed; only esp32 and esp32s3 have open-source PHY support.")
endif()

if(CONFIG_ESP_PHY_ENABLED)

    set(srcs
        "src/phy_override.c"
        "src/lib_printf.c"
        "src/phy_common.c"
        "src/phy_init.c"
        "${idf_target}/phy_init_data.c"
    )

    if(idf_target STREQUAL "esp32s3")
        list(APPEND srcs
            "src/esp32s3/phy_s3_reg_i2c.c"
            "src/esp32s3/phy_s3_rfpll_freq.c"
            "src/esp32s3/phy_s3_cal.c"
            "src/esp32s3/phy_s3_init.c"
            "src/esp32s3/phy_s3_rx_gain.c"
        )
    elseif(idf_target STREQUAL "esp32")
        list(APPEND srcs
            "src/esp32/phy_esp32_reg_i2c.c"
            "src/esp32/phy_esp32_rfpll.c"
            "src/esp32/phy_esp32_cal.c"
            "src/esp32/phy_esp32_init.c"
        )
    endif()

    if(CONFIG_BT_ENABLED OR CONFIG_IEEE802154_ENABLED)
        list(APPEND srcs "src/btbb_init.c")
    endif()

    set(ldfragments "linker.lf")
    idf_build_get_property(build_dir BUILD_DIR)
endif()

idf_component_register(SRCS "${srcs}"
                    INCLUDE_DIRS "include" "${idf_target}/include"
                    PRIV_REQUIRES nvs_flash esp_driver_gpio esp_driver_tsens efuse esp_timer
                    LDFRAGMENTS "${ldfragments}"
                    )

if(CONFIG_ESP_PHY_ENABLED)
    # Override functions in PHY lib with the functions in 'phy_override.c'
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-u include_esp_phy_override")

    if(CONFIG_ESP_PHY_INIT_DATA_IN_PARTITION)
        idf_component_get_property(esp_common_dir esp_common COMPONENT_DIR)
        idf_component_get_property(esp_rom_dir esp_rom COMPONENT_DIR)
        idf_component_get_property(newlib_dir newlib COMPONENT_DIR)
        idf_component_get_property(soc_dir soc COMPONENT_DIR)
        idf_component_get_property(log_dir log COMPONENT_DIR)
        partition_table_get_partition_info(phy_partition_offset
            "--partition-type data --partition-subtype phy" "offset")

        set(phy_init_data_bin "${build_dir}/phy_init_data.bin")

        idf_build_get_property(config_dir CONFIG_DIR)
        add_custom_command(
            OUTPUT ${phy_init_data_bin}
            DEPENDS ${CMAKE_CURRENT_LIST_DIR}/${idf_target}/phy_init_data.c
            COMMAND ${CMAKE_C_COMPILER} -c ${CMAKE_CURRENT_LIST_DIR}/${idf_target}/phy_init_data.c
            -I ${esp_common_dir}/include -I ${CMAKE_CURRENT_LIST_DIR}/include
            -I ${CMAKE_CURRENT_LIST_DIR}/${idf_target}/include -I ${esp_rom_dir}/include
            -I ${soc_dir}/${idf_target}/include -I ${newlib_dir}/platform_include
            -I ${log_dir}/include -I ${config_dir} -o phy_init_data.obj
            COMMAND ${CMAKE_OBJCOPY} -O binary phy_init_data.obj ${phy_init_data_bin}
        )
        add_custom_target(phy_init_data ALL DEPENDS ${phy_init_data_bin})
        add_dependencies(flash phy_init_data)

        idf_component_get_property(main_args esptool_py FLASH_ARGS)
        idf_component_get_property(sub_args esptool_py FLASH_SUB_ARGS)

        set(phy_name "phy")

        esptool_py_flash_target(${phy_name}-flash "${main_args}" "${sub_args}")
        esptool_py_flash_target_image(${phy_name}-flash ${phy_name} "${phy_partition_offset}" "${phy_init_data_bin}")
        esptool_py_flash_target_image(flash ${phy_name} "${phy_partition_offset}" "${phy_init_data_bin}")
    endif()

endif()
