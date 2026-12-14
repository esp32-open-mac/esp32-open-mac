---
title: Configuration reference
summary: Kconfig options, ESPHome openmac_wifi options, serial CLI commands, and protocol glossary.
order: 10
icon: sliders
audience: developers
status: stable
---

## Kconfig options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `CONFIG_OPENMAC_DEFAULT_MODE` | choice | `OPENMAC_MODE_MESH` | Boot mode: Mesh, STA, AP, or AP+STA. |
| `CONFIG_OPENMAC_MESH_CHANNEL` | int | `1` | Startup 2.4 GHz primary channel (1 to 13). |
| `CONFIG_OPENMAC_HT_ENABLE` | bool | `y` | Enable 802.11n HT capabilities and MCS0 to MCS7 rates. |
| `CONFIG_OPENMAC_HT40_ENABLE` | bool | `n` | Enable 40 MHz HT40 channel bandwidth. |
| `CONFIG_OPENMAC_AMPDU_ENABLE` | bool | `y` | Enable TX A-MPDU aggregation and RX Block Ack. |
| `CONFIG_OPENMAC_HW_CRYPTO_ENABLE` | bool | `y` | Enable hardware CCMP-128 key slots for STA and SoftAP data with software fallback. Mesh data always uses software CCMP. |
| `CONFIG_OPENMAC_MESH_ID` | string | `openmac-mesh` | 802.11s Mesh ID (up to 32 bytes). |
| `CONFIG_OPENMAC_MESH_SAE_ENABLE` | bool | `y` | Enable SAE Group 19 authentication and CCMP-128 encryption. |
| `CONFIG_OPENMAC_MESH_PASSPHRASE` | string | `openmac-test-mesh` | Pre-shared passphrase for SAE mesh peering. |
| `CONFIG_OPENMAC_MESH_H2E` | bool | `y` | Prefer SAE Hash-to-Element while accepting Hunting-and-Pecking. |
| `CONFIG_OPENMAC_MESH_PMF_ENABLE` | bool | `y` | Enable Management Frame Protection (CCMP-128 and BIP-CMAC-128). |
| `CONFIG_OPENMAC_MESH_ROOT_MODE` | bool | `n` | Advertise proactive HWMP Root Announcements (RANN). |
| `CONFIG_OPENMAC_MESH_DHCP` | choice | `y` (`sdkconfig.defaults`) | Switch mesh netif between DHCP client and static IPv4. |
| `CONFIG_OPENMAC_COEX_PTI_ENABLE` | bool | `y` on S3, `n` on ESP32 | Enable hardware Packet Traffic Arbitration registers. |
| `CONFIG_OPENMAC_BENCH_CLI` | bool | `y` | Enable the serial bench command parser. |
| `CONFIG_OPENMAC_OTA_ENABLE` | bool | `y` | Enable the HTTP A/B OTA and remote CLI server. |
| `CONFIG_OPENMAC_OTA_PORT` | int | `8080` | TCP port for the built-in OTA and remote control server. |
| `CONFIG_OPENMAC_OTA_TOKEN` | string | empty | Optional `X-OTA-Token` secret checked with constant-time compare. |
| `CONFIG_OPENMAC_OTA_CONFIRM_DELAY_S` | int | `8` | Seconds after IP up before cancelling automatic OTA rollback. |

## ESPHome openmac_wifi options

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | string | unset | Optional local path to an `esp32-open-mac` checkout. |
| `repo` | string | `https://github.com/belikh/esp32-open-mac.git` | Git repository cloned when `path` is omitted. |
| `ref` | string | `main` | Git branch or tag to check out. |
| `mode` | enum | `STA` | Initial mode (`STA`, `AP`, `APSTA`, `MESH`). |
| `channel` | int | `1` | Initial primary channel (1 to 13). |
| `ht` | bool | `true` | Enable 802.11n HT20 support. |
| `ht40` | bool | `false` | Enable 40 MHz HT40 bandwidth. |
| `ampdu` | bool | `true` | Enable TX A-MPDU and RX Block Ack. |
| `hw_crypto` | bool | `true` | Enable hardware CCMP-128 key slots. |
| `coex_pti` | bool | `true` (S3) / `false` (ESP32) | Enable hardware PTI coexistence registers. |

## Serial CLI commands

| Command | Arguments | Effect |
| --- | --- | --- |
| `status` | none | Print current mode, channel, bandwidth, and netif status. |
| `mac` | none | Print STA/mesh and AP MAC addresses. |
| `mode` | `mesh\|sta\|ap\|apsta` | Switch operating mode at runtime. |
| `sta` | `<ssid> [pass\|-] [open\|wpa2\|wpa3\|auto]` | Configure STA credentials and auth threshold. |
| `connect` / `disconnect` | none | Connect or disconnect STA interface. |
| `ap` | `<ssid> [pass]` | Configure Open or WPA2-PSK SoftAP. |
| `scan` | `[ch]` | Run blocking active scan and print results. |
| `chan` | `<1..13> [20\|40+\|40-]` | Change primary channel and bandwidth. |
| `mesh` | `<id> [pass\|-] [root\|nonroot]` | Update mesh ID, SAE passphrase, and root role. |
| `ping` | `<ip> [count]` | Start ICMP echo test against target IPv4 address. |
| `csi` | `on\|off\|status\|dump\|gain\|sweep\|loop\|probe` | Control ESP32-S3 CSI capture, RX gain lock, stepped-band sweeps, and `AQCI` v1.1 streaming. |
| `ota` | `status\|confirm` | Print running OTA partition state or confirm a pending-verify image. |
| `reboot` | none | Restart the device. |

## Glossary

::glossary

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[guides/esphome|ESPHome integration]]
:::
