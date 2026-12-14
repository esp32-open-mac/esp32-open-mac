set(extra_reqs "")
if(CONFIG_BT_ENABLED)
    list(APPEND extra_reqs bt)
endif()

idf_component_register(
    INCLUDE_DIRS "."
    REQUIRES esp_netif esp_phy esp_timer 80211_mac_rust esp_wifi app_update esp_app_format ${extra_reqs}
)

target_link_libraries(${COMPONENT_LIB} INTERFACE "-u app_main" "-u rs_crypto_zeroize")
