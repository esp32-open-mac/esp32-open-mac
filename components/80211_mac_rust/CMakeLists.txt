idf_component_register(
    SRCS "80211_mac_interface.c" "openmac_crypto_ffi.c"
    INCLUDE_DIRS "include" "."
    PRIV_REQUIRES esp_timer esp_hw_support mbedtls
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

set(CARGO_BUILD_FLAGS "-Zbuild-std=core")
set(RUST_PROJECT_DIR "${CMAKE_CURRENT_LIST_DIR}/rust_crate")
set(RUST_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}")
set(RUST_TARGET_DIR "${RUST_BUILD_DIR}/target")
set(RUST_STATIC_LIBRARY "${RUST_TARGET_DIR}/${RUST_CARGO_TARGET}/release/librust_crate.a")

ExternalProject_Add(
    rust_crate_target
    PREFIX "${RUST_PROJECT_DIR}"
    DOWNLOAD_COMMAND ""
    CONFIGURE_COMMAND ""
    BUILD_COMMAND ${CMAKE_COMMAND} -E env
        CARGO_BUILD_TARGET=${RUST_CARGO_TARGET}
        CARGO_BUILD_TARGET_DIR=${RUST_TARGET_DIR}
        OPENMAC_CONFIG_DIR=${OPENMAC_CONFIG_DIR}
        OPENMAC_IDF_TARGET=${IDF_TARGET}
        IDF_PATH=${OPENMAC_IDF_PATH}
        ${OPENMAC_LIBCLANG_ENV}
        cargo ${RUST_CARGO_TOOLCHAIN} build --release ${CARGO_BUILD_FLAGS}
    BUILD_ALWAYS TRUE
    INSTALL_COMMAND ""
    TMP_DIR "${RUST_BUILD_DIR}/tmp"
    STAMP_DIR "${RUST_BUILD_DIR}/stamp"
    DOWNLOAD_DIR "${RUST_BUILD_DIR}"
    SOURCE_DIR "${RUST_PROJECT_DIR}"
    BINARY_DIR "${RUST_PROJECT_DIR}"
    INSTALL_DIR "${RUST_BUILD_DIR}"
    BUILD_BYPRODUCTS "${RUST_STATIC_LIBRARY}"
)

add_prebuilt_library(rust_crate_lib "${RUST_STATIC_LIBRARY}" REQUIRES ${COMPONENT_NAME})

add_dependencies(${COMPONENT_LIB} rust_crate_target)
target_link_libraries(${COMPONENT_LIB} PUBLIC rust_crate_lib)
