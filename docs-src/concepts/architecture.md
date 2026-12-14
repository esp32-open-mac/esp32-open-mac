---
title: Architecture
summary: How the all-Rust 802.11 MAC layer, C hardware driver, clean-room esp_wifi, and open PHY fit together.
order: 10
icon: topology
audience: developers
status: stable
---

## Layer split

`esp32-open-mac` keeps hardware-specific register access and ESP-IDF integration in C while placing the entire IEEE 802.11 MAC state machine in Rust (`components/80211_mac_rust/rust_crate/`).

| Layer | Location | Responsibilities |
| --- | --- | --- |
| Rust 802.11 MAC | `components/80211_mac_rust/rust_crate/src/` | Frame codecs, SAE/AMPE/RSNA crypto, rate control, A-MPDU/BA, 802.11s mesh, STA, AP, and `rust_mac_task()`. |
| C–Rust and MbedTLS FFI | `components/80211_mac_rust/` | DMA buffer pools, command/event queues, `bindgen` ABI checks, and FreeRTOS-free MbedTLS wrappers. |
| Hardware MAC HAL | `main/hardware.c`, `main/hwinit.c`, `main/coex*.c`, `main/csi.c`, `main/aquila_stream.c`, `main/ota_server.c` | TX/RX DMA rings, interrupts, HT40 channel programming, HW CCMP-128 slots, PTI coex, inline CSI extraction, `AQCI` v1.1 streaming, and HTTP A/B OTA. |
| Open PHY | `components/esp_phy/src/{esp32,esp32s3}/` | Open I2C, RFPLL tuning, calibration, ESP32-S3 RX AGC gain lock (`phy_s3_rx_gain.c`), and mask ROM symbol patching. |
| Clean-room Wi-Fi API | `components/esp_wifi/` | Standard `esp_wifi_*`, `esp_netif`, and `WIFI_EVENT` APIs for standalone apps and ESPHome. |

## Rust crate modules

The crate compiles `#![cfg_attr(not(test), no_std)]` with zero heap `alloc` on Xtensa targets (`-Zbuild-std=core`) and runs full `cargo test` simulations on Linux hosts via the `MacBackendIo` trait in `types.rs`:

- `frame.rs`, `crypto.rs`, `rsna.rs`: 802.11/802.11s/HT/CSA/BA/PXU codecs, key zeroisation on drop, constant-time comparisons, SAE Group 19, AMPE AES-SIV, CCMP-128, BIP-CMAC-128, and WPA2/WPA3 4-way handshake.
- `rate.rs`, `ampdu.rs`: dynamic MCS0 to MCS7 (LGI/SGI, HT20/HT40) and legacy rate controller, ADDBA/DELBA/BAR/BA state machine, TX A-MPDU batching, and RX BA reordering scoreboard.
- `mesh_peering.rs`, `mesh_hwmp.rs`, `mesh_fwd.rs`, `mesh_node.rs`: SAE/AMPE peering, HWMP reactive and RANN proactive routing, PERR recovery, PXU/PXUC proxy updates, and channel switching.
- `sta.rs`, `ap.rs`, `lib.rs`: STA, SoftAP, AP+STA concurrency, and the top-level `rust_mac_task()` loop.

## Zero-blob compliance

Every build sets `CONFIG_APP_NO_BLOBS=y`, `CONFIG_BT_ENABLED=n`, and `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`. No `.a` or `.bin` files reside under `components/`, and linker maps are checked in CI for both `esp32s3` and `esp32`. See `license/BLOB_AUDIT.md` for the full archive inventory.

:::see-also
- [[start/install|Build and flash]]
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[develop/build-and-test|Host tests and CI]]
:::
