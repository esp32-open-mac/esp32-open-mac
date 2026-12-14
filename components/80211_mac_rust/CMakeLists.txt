idf_component_register(
    INCLUDE_DIRS "include" "."
    REQUIRES esp_timer esp_hw_support mbedtls freertos log heap
)

# Define the Rust target for the Xtensa and RISC-V architecture
if(CONFIG_IDF_TARGET_ARCH_XTENSA)
    set(RUST_CARGO_TOOLCHAIN "+esp")
    set(RUST_CARGO_TARGET "xtensa-${IDF_TARGET}-none-elf")
elseif(CONFIG_IDF_TARGET_ARCH_RISCV)
    set(RUST_CARGO_TOOLCHAIN "+nightly")
    set(RUST_CARGO_TARGET "riscv32imac-unknown-none-elf")
else()
    message(FATAL_ERROR "Architecture currently not supported")
endif()

# Obtain sdkconfig.h directory for bindgen ABI layout accuracy
idf_build_get_property(OPENMAC_CONFIG_DIR CONFIG_DIR)
if(NOT OPENMAC_CONFIG_DIR)
    set(OPENMAC_CONFIG_DIR "${CMAKE_BINARY_DIR}/config")
endif()

set(OPENMAC_IDF_PATH "$ENV{IDF_PATH}")
if(NOT OPENMAC_IDF_PATH)
    idf_build_get_property(OPENMAC_IDF_PATH IDF_PATH)
endif()

set(OPENMAC_LIBCLANG_ENV "")
if(DEFINED ENV{LIBCLANG_PATH} AND NOT "$ENV{LIBCLANG_PATH}" STREQUAL "")
    set(OPENMAC_LIBCLANG_ENV "LIBCLANG_PATH=$ENV{LIBCLANG_PATH}")
endif()

# Collect ESP-IDF include directories for openmac-idf-sys and openmac-crypto bindgen
set(OPENMAC_IDF_INCLUDE_FILE "${CMAKE_CURRENT_BINARY_DIR}/idf_include_dirs.txt")
set(_openmac_idf_inc_dirs
    "${CMAKE_CURRENT_LIST_DIR}/include"
    "${CMAKE_CURRENT_LIST_DIR}/../esp_wifi/include"
    "${CMAKE_CURRENT_LIST_DIR}/../esp_phy/include"
    "${CMAKE_CURRENT_LIST_DIR}/../esp_phy/${IDF_TARGET}/include"
)
foreach(_comp
    freertos esp_common esp_hw_support esp_system esp_rom esp_timer
    esp_netif esp_event lwip mbedtls nvs_flash app_update esp_app_format
    esp_driver_gpio esp_driver_tsens efuse hal soc esp_pm esp_coex
    log newlib xtensa heap esp_phy esp_wifi 80211_mac_rust
)
    if(TARGET idf::${_comp})
        list(APPEND _openmac_idf_inc_dirs "$<TARGET_PROPERTY:idf::${_comp},INTERFACE_INCLUDE_DIRECTORIES>")
    endif()
endforeach()
foreach(_sys_inc ${CMAKE_C_IMPLICIT_INCLUDE_DIRECTORIES})
    list(APPEND _openmac_idf_inc_dirs "${_sys_inc}")
endforeach()
string(JOIN "\n" _openmac_idf_inc_content ${_openmac_idf_inc_dirs})
file(GENERATE OUTPUT "${OPENMAC_IDF_INCLUDE_FILE}" CONTENT "${_openmac_idf_inc_content}\n")

set(CARGO_BUILD_FLAGS "-Zbuild-std=core")
set(OPENMAC_EXTRA_REQUIRES "")
if(OPENMAC_ENABLE_APP)
    list(APPEND CARGO_BUILD_FLAGS "--features" "app")
    list(APPEND OPENMAC_EXTRA_REQUIRES app_update esp_app_format)
endif()
if(TARGET idf::esp_coex)
    list(APPEND OPENMAC_EXTRA_REQUIRES esp_coex)
endif()
if(NOT DEFINED OPENMAC_WORKSPACE_DIR OR "${OPENMAC_WORKSPACE_DIR}" STREQUAL "")
    get_filename_component(_openmac_comp_real "${CMAKE_CURRENT_LIST_DIR}" REALPATH)
    get_filename_component(OPENMAC_WORKSPACE_DIR "${_openmac_comp_real}/../.." REALPATH)
endif()
set(RUST_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}")
set(RUST_TARGET_DIR "${RUST_BUILD_DIR}/target")
set(RUST_STATIC_LIBRARY "${RUST_TARGET_DIR}/${RUST_CARGO_TARGET}/release/libopenmac_firmware.a")

ExternalProject_Add(
    rust_crate_target
    PREFIX "${RUST_BUILD_DIR}/ep"
    DOWNLOAD_COMMAND ""
    CONFIGURE_COMMAND ""
    BUILD_COMMAND ${CMAKE_COMMAND} -E env
        CARGO_BUILD_TARGET=${RUST_CARGO_TARGET}
        CARGO_BUILD_TARGET_DIR=${RUST_TARGET_DIR}
        OPENMAC_CONFIG_DIR=${OPENMAC_CONFIG_DIR}
        OPENMAC_IDF_TARGET=${IDF_TARGET}
        OPENMAC_IDF_INCLUDE_FILE=${OPENMAC_IDF_INCLUDE_FILE}
        IDF_PATH=${OPENMAC_IDF_PATH}
        ${OPENMAC_LIBCLANG_ENV}
        cargo ${RUST_CARGO_TOOLCHAIN} build
            --manifest-path "${OPENMAC_WORKSPACE_DIR}/Cargo.toml"
            -p openmac-firmware
            --release ${CARGO_BUILD_FLAGS}
    BUILD_ALWAYS TRUE
    INSTALL_COMMAND ""
    TMP_DIR "${RUST_BUILD_DIR}/tmp"
    STAMP_DIR "${RUST_BUILD_DIR}/stamp"
    DOWNLOAD_DIR "${RUST_BUILD_DIR}"
    SOURCE_DIR "${OPENMAC_WORKSPACE_DIR}"
    BINARY_DIR "${OPENMAC_WORKSPACE_DIR}"
    INSTALL_DIR "${RUST_BUILD_DIR}"
    BUILD_BYPRODUCTS "${RUST_STATIC_LIBRARY}"
)

add_prebuilt_library(rust_crate_lib "${RUST_STATIC_LIBRARY}"
    REQUIRES freertos esp_timer esp_hw_support esp_system esp_rom mbedtls log heap newlib xtensa lwip esp_netif esp_event nvs_flash esp_driver_gpio esp_driver_tsens efuse esp_pm ${OPENMAC_EXTRA_REQUIRES})

add_dependencies(rust_crate_lib rust_crate_target)
add_dependencies(${COMPONENT_LIB} rust_crate_target)
target_link_libraries(${COMPONENT_LIB} INTERFACE rust_crate_lib)
