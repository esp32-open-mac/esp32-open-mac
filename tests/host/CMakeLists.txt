cmake_minimum_required(VERSION 3.16)
project(openmac_mesh_host_tests C)

enable_testing()

if(NOT DEFINED IDF_PATH OR IDF_PATH STREQUAL "")
    if(DEFINED ENV{IDF_PATH} AND NOT "$ENV{IDF_PATH}" STREQUAL "")
        set(IDF_PATH "$ENV{IDF_PATH}")
    else()
        message(FATAL_ERROR "IDF_PATH is not set; export IDF_PATH or pass -DIDF_PATH=/path/to/esp-idf")
    endif()
endif()

set(MBEDTLS_DIR "${IDF_PATH}/components/mbedtls/mbedtls")
if(NOT EXISTS "${MBEDTLS_DIR}/include/mbedtls/aes.h")
    message(FATAL_ERROR "MbedTLS sources not found at ${MBEDTLS_DIR}. Pass -DIDF_PATH=/path/to/esp-idf")
endif()

option(OPENMAC_HOST_SANITIZERS "Enable ASan and UBSan on host tests" ON)

set(MESH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../components/openmac_mesh")

set(MBEDTLS_HOST_SOURCES
    "${MBEDTLS_DIR}/library/aes.c"
    "${MBEDTLS_DIR}/library/bignum.c"
    "${MBEDTLS_DIR}/library/bignum_core.c"
    "${MBEDTLS_DIR}/library/bignum_mod.c"
    "${MBEDTLS_DIR}/library/bignum_mod_raw.c"
    "${MBEDTLS_DIR}/library/block_cipher.c"
    "${MBEDTLS_DIR}/library/ccm.c"
    "${MBEDTLS_DIR}/library/cipher.c"
    "${MBEDTLS_DIR}/library/cipher_wrap.c"
    "${MBEDTLS_DIR}/library/cmac.c"
    "${MBEDTLS_DIR}/library/constant_time.c"
    "${MBEDTLS_DIR}/library/ecp.c"
    "${MBEDTLS_DIR}/library/ecp_curves.c"
    "${MBEDTLS_DIR}/library/ecp_curves_new.c"
    "${MBEDTLS_DIR}/library/error.c"
    "${MBEDTLS_DIR}/library/hkdf.c"
    "${MBEDTLS_DIR}/library/hmac_drbg.c"
    "${MBEDTLS_DIR}/library/md.c"
    "${MBEDTLS_DIR}/library/platform.c"
    "${MBEDTLS_DIR}/library/platform_util.c"
    "${MBEDTLS_DIR}/library/sha256.c"
)

add_library(mbedtls_host STATIC ${MBEDTLS_HOST_SOURCES})
target_include_directories(mbedtls_host PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${MBEDTLS_DIR}/include"
)
target_include_directories(mbedtls_host PRIVATE
    "${MBEDTLS_DIR}/library"
)
target_compile_definitions(mbedtls_host PUBLIC
    MBEDTLS_CONFIG_FILE="mbedtls_host_config.h"
)
target_compile_options(mbedtls_host PRIVATE -std=c11 -O2 -Wall -Wextra)

set(OPENMAC_MESH_SOURCES
    "${MESH_DIR}/src/mesh_frame.c"
    "${MESH_DIR}/src/mesh_crypto.c"
)

# Optional M3 protocol engine sources (added when M3 lands)
foreach(m3_src IN ITEMS mesh_peering.c mesh_hwmp.c mesh_fwd.c openmac_mesh.c)
    if(EXISTS "${MESH_DIR}/src/${m3_src}")
        list(APPEND OPENMAC_MESH_SOURCES "${MESH_DIR}/src/${m3_src}")
    endif()
endforeach()

add_library(openmac_mesh_host STATIC ${OPENMAC_MESH_SOURCES})
target_include_directories(openmac_mesh_host PUBLIC
    "${MESH_DIR}/include"
)
target_link_libraries(openmac_mesh_host PUBLIC mbedtls_host)
target_compile_options(openmac_mesh_host PRIVATE -std=c11 -O2 -Wall -Wextra -Werror)

if(OPENMAC_HOST_SANITIZERS)
    target_compile_options(mbedtls_host PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
    target_compile_options(openmac_mesh_host PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
endif()

function(add_openmac_host_test name src)
    add_executable(${name} "${src}")
    target_link_libraries(${name} PRIVATE openmac_mesh_host mbedtls_host)
    target_compile_options(${name} PRIVATE -std=c11 -O2 -Wall -Wextra -Werror)
    if(OPENMAC_HOST_SANITIZERS)
        target_compile_options(${name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(${name} PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME ${name} COMMAND ${name})
endfunction()

add_openmac_host_test(test_mesh_frame "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_frame.c")
add_openmac_host_test(test_sae_crypto "${CMAKE_CURRENT_SOURCE_DIR}/test_sae_crypto.c")

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_peering.c" AND EXISTS "${MESH_DIR}/include/mesh_peering.h")
    add_openmac_host_test(test_mesh_peering "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_peering.c")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_hwmp.c" AND EXISTS "${MESH_DIR}/include/mesh_hwmp.h")
    add_openmac_host_test(test_mesh_hwmp "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_hwmp.c")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_fwd.c" AND EXISTS "${MESH_DIR}/include/mesh_fwd.h")
    add_openmac_host_test(test_mesh_fwd "${CMAKE_CURRENT_SOURCE_DIR}/test_mesh_fwd.c")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_challenger_regression.c" AND EXISTS "${MESH_DIR}/include/openmac_mesh.h")
    add_openmac_host_test(test_challenger_regression "${CMAKE_CURRENT_SOURCE_DIR}/test_challenger_regression.c")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_coex_pti.c" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../../main/coex_pti.c")
    add_executable(test_coex_pti
        "${CMAKE_CURRENT_SOURCE_DIR}/test_coex_pti.c"
        "${CMAKE_CURRENT_SOURCE_DIR}/../../main/coex_pti.c"
    )
    target_include_directories(test_coex_pti PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/../../main")
    target_compile_options(test_coex_pti PRIVATE -std=c11 -O2 -Wall -Wextra -Werror)
    if(OPENMAC_HOST_SANITIZERS)
        target_compile_options(test_coex_pti PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(test_coex_pti PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME test_coex_pti COMMAND test_coex_pti)
endif()

set(ESP_PHY_S3_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../components/esp_phy")
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_s3.c"
   AND EXISTS "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_init.c"
   AND EXISTS "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_reg_i2c.c"
   AND EXISTS "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_rfpll_freq.c"
   AND EXISTS "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_cal.c")
    add_executable(test_phy_s3
        "${CMAKE_CURRENT_SOURCE_DIR}/test_phy_s3.c"
        "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_init.c"
        "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_reg_i2c.c"
        "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_rfpll_freq.c"
        "${ESP_PHY_S3_DIR}/src/esp32s3/phy_s3_cal.c"
    )
    target_include_directories(test_phy_s3 PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/stubs"
        "${ESP_PHY_S3_DIR}/include"
    )
    target_compile_definitions(test_phy_s3 PRIVATE
        PHY_S3_HOST_TEST=1
        PHY_S3_HOST_MMIO=1
    )
    target_compile_options(test_phy_s3 PRIVATE -std=c11 -O2 -Wall -Wextra -Werror)
    target_link_libraries(test_phy_s3 PRIVATE m)
    if(OPENMAC_HOST_SANITIZERS)
        target_compile_options(test_phy_s3 PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(test_phy_s3 PRIVATE -fsanitize=address,undefined)
    endif()
    add_test(NAME test_phy_s3 COMMAND test_phy_s3)
    set_tests_properties(test_phy_s3 PROPERTIES ENVIRONMENT "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1")
endif()
