cmake_minimum_required(VERSION 3.16)
project(openmac_host_tests C)

enable_testing()

if(NOT DEFINED IDF_PATH OR IDF_PATH STREQUAL "")
    if(DEFINED ENV{IDF_PATH} AND NOT "$ENV{IDF_PATH}" STREQUAL "")
        set(IDF_PATH "$ENV{IDF_PATH}")
    else()
        message(FATAL_ERROR "IDF_PATH is not set; export IDF_PATH or pass -DIDF_PATH=/path/to/esp-idf")
    endif()
endif()

option(OPENMAC_HOST_SANITIZERS "Enable ASan and UBSan on host tests" ON)

function(openmac_apply_host_flags target_name)
    target_compile_options(${target_name} PRIVATE -std=c11 -O2 -Wall -Wextra -Werror)
    if(OPENMAC_HOST_SANITIZERS)
        target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME ${target_name} COMMAND ${target_name})
    set_tests_properties(${target_name} PROPERTIES
        ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
endfunction()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_coex_pti.c" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/coex_pti.c")
    add_executable(test_coex_pti
        "${CMAKE_CURRENT_SOURCE_DIR}/test_coex_pti.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/coex_pti.c"
    )
    target_include_directories(test_coex_pti PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../main")
    openmac_apply_host_flags(test_coex_pti)
endif()

set(ESP_PHY_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../components/esp_phy")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_s3.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32s3/phy_s3_init.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32s3/phy_s3_reg_i2c.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32s3/phy_s3_rfpll_freq.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32s3/phy_s3_cal.c")
    add_executable(test_phy_s3
        "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_s3.c"
        "${ESP_PHY_DIR}/src/esp32s3/phy_s3_init.c"
        "${ESP_PHY_DIR}/src/esp32s3/phy_s3_reg_i2c.c"
        "${ESP_PHY_DIR}/src/esp32s3/phy_s3_rfpll_freq.c"
        "${ESP_PHY_DIR}/src/esp32s3/phy_s3_cal.c"
    )
    target_include_directories(test_phy_s3 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/stubs"
        "${ESP_PHY_DIR}/include"
    )
    target_compile_definitions(test_phy_s3 PRIVATE
        PHY_S3_HOST_TEST=1
        PHY_S3_HOST_MMIO=1
    )
    target_link_libraries(test_phy_s3 PRIVATE m)
    openmac_apply_host_flags(test_phy_s3)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_esp32.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32/phy_esp32_init.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32/phy_esp32_reg_i2c.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32/phy_esp32_rfpll.c"
   AND EXISTS "${ESP_PHY_DIR}/src/esp32/phy_esp32_cal.c")
    add_executable(test_phy_esp32
        "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_esp32.c"
        "${ESP_PHY_DIR}/src/esp32/phy_esp32_init.c"
        "${ESP_PHY_DIR}/src/esp32/phy_esp32_reg_i2c.c"
        "${ESP_PHY_DIR}/src/esp32/phy_esp32_rfpll.c"
        "${ESP_PHY_DIR}/src/esp32/phy_esp32_cal.c"
    )
    target_include_directories(test_phy_esp32 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/stubs"
        "${ESP_PHY_DIR}/include"
    )
    target_compile_definitions(test_phy_esp32 PRIVATE
        CONFIG_IDF_TARGET_ESP32=1
        PHY_ESP32_HOST_TEST=1
        PHY_ESP32_HOST_MMIO=1
    )
    openmac_apply_host_flags(test_phy_esp32)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_hardware_mmio.c"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/hardware.c"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/hwinit.c")
    add_executable(test_hardware_mmio
        "${CMAKE_CURRENT_SOURCE_DIR}/test_hardware_mmio.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/hwinit.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/hwinit_esp32_host.c"
    )
    target_include_directories(test_hardware_mmio PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/stubs"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../components/80211_mac_rust/include"
    )
    target_compile_definitions(test_hardware_mmio PRIVATE
        OPENMAC_HW_HOST_MMIO=1
    )
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/test_hardware_mmio.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/hwinit.c"
        PROPERTIES COMPILE_DEFINITIONS "CONFIG_IDF_TARGET_ESP32S3=1"
    )
    set_source_files_properties(
        "${CMAKE_CURRENT_SOURCE_DIR}/hwinit_esp32_host.c"
        PROPERTIES COMPILE_DEFINITIONS "CONFIG_IDF_TARGET_ESP32=1"
    )
    openmac_apply_host_flags(test_hardware_mmio)
endif()

set(ESP_WIFI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../components/esp_wifi")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_esp_wifi_shim.c"
   AND EXISTS "${ESP_WIFI_DIR}/src/wifi_api.c"
   AND EXISTS "${ESP_WIFI_DIR}/src/wifi_init.c")
    add_executable(test_esp_wifi_shim
        "${CMAKE_CURRENT_SOURCE_DIR}/test_esp_wifi_shim.c"
        "${ESP_WIFI_DIR}/src/wifi_api.c"
        "${ESP_WIFI_DIR}/src/wifi_init.c"
    )
    target_include_directories(test_esp_wifi_shim PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/stubs"
        "${ESP_WIFI_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../components/80211_mac_rust/include"
    )
    target_compile_definitions(test_esp_wifi_shim PRIVATE
        _POSIX_C_SOURCE=200809L
        CONFIG_IDF_TARGET_ESP32S3=1
    )
    openmac_apply_host_flags(test_esp_wifi_shim)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_csi_aqci.c"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/csi.c"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/aquila_stream.c")
    add_executable(test_csi_aqci
        "${CMAKE_CURRENT_SOURCE_DIR}/test_csi_aqci.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/csi.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/aquila_stream.c"
    )
    target_include_directories(test_csi_aqci PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main"
    )
    target_compile_definitions(test_csi_aqci PRIVATE
        OPENMAC_CSI_HOST_TEST=1
    )
    openmac_apply_host_flags(test_csi_aqci)
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_ota_server.c"
   AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/ota_server.c")
    add_executable(test_ota_server
        "${CMAKE_CURRENT_SOURCE_DIR}/test_ota_server.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/ota_server.c"
    )
    target_include_directories(test_ota_server PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main"
    )
    target_compile_definitions(test_ota_server PRIVATE
        OPENMAC_OTA_HOST_TEST=1
    )
    openmac_apply_host_flags(test_ota_server)
endif()
