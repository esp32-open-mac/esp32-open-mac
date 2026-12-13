idf_component_register(
    SRCS
        "src/mesh_frame.c"
        "src/mesh_crypto.c"
        "src/mesh_peering.c"
        "src/mesh_hwmp.c"
        "src/mesh_fwd.c"
        "src/openmac_mesh.c"
    INCLUDE_DIRS
        "include"
    REQUIRES
        mbedtls
        80211_mac_rust
        esp_timer
        lwip
    WHOLE_ARCHIVE
)

target_compile_options(${COMPONENT_LIB} PRIVATE -std=c11 -Wall -Wextra -Werror)
