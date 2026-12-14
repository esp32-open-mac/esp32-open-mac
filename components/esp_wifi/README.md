# OpenMAC Clean-Room `esp_wifi` Component

Clean-room, zero-blob ESP-IDF Wi-Fi API compatibility layer backed by the
open-source Rust 802.11 MAC (`80211_mac_rust`) and open-source PHY (`esp_phy`).

Provides standard `esp_wifi.h`, `esp_wifi_types.h`, `esp_wifi_default.h`,
`esp_wifi_netif.h`, and `esp_private/wifi.h` interfaces for ESP-IDF and
ESPHome applications without proprietary `libnet80211.a`, `libpp.a`, or
`libcore.a` blobs.
