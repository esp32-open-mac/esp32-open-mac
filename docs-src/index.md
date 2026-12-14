---
title: esp32-open-mac
summary: Blob-free open-source Rust 802.11 MAC, clean-room Wi-Fi compatibility layer, and open PHY for ESP32-S3 and ESP32.
icon: wifi
audience: developers
status: stable
---

`esp32-open-mac` builds Wi-Fi firmware for ESP32-S3 and ESP32 with `CONFIG_APP_NO_BLOBS=y` and zero proprietary binary archives. It pairs an all-Rust IEEE 802.11 MAC layer with clean-room `esp_wifi` APIs, hardware coexistence drivers, and open C PHY code patched onto silicon mask ROM.

::graphic rule/end

## Capabilities

The Rust MAC crate (`components/80211_mac_rust/rust_crate/`) implements STA (Open, WPA2-PSK, WPA3-SAE), SoftAP (Open, WPA2-PSK), AP+STA concurrency, and encrypted IEEE 802.11s mesh. Mesh peering uses SAE Group 19 (H2E and Hunting-and-Pecking), AMPE AES-SIV, PMF BIP-CMAC-128, HWMP with proactive RANN, PERR path recovery, proxy updates, and channel switch handling.

High-throughput features run across STA, AP, and mesh modes:

- 802.11n HT20 and HT40 capabilities and operation elements
- Dynamic MCS0 to MCS7 and legacy rate control driven by hardware TX status feedback
- TX A-MPDU batch aggregation and RX Block Ack session reordering
- Hardware CCMP-128 key slot offload for STA and SoftAP data, with software fallback (mesh data uses software CCMP)
- Blob-free ESP32-S3 [[term:CSI]] capture with fixed-gain RX lock, hardware [[term:CFO]] readout, 80 MHz stepped-band sweeps, and [[term:AQCI]] v1.1 UDP streaming

ESP32-S3 is verified on hardware against an OpenWrt `mac80211` peer and in host tests. Legacy ESP32 is verified by blob-free compilation, linker-map checks, and host MMIO unit tests because no physical ESP32 board is on the test bench.

:::see-also
- [[start/install|Install and build]]
- [[guides/modes|Operating modes and CLI]]
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[guides/esphome|ESPHome integration]]
- [[reference/configuration|Configuration reference]]
:::
