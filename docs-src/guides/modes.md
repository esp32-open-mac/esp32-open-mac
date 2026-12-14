---
title: Operating modes and CLI
summary: Switch between 802.11s mesh, Station, SoftAP, and AP+STA modes at boot or over the serial bench CLI.
order: 10
icon: router
audience: users
status: stable
---

## Modes and IP networking

The firmware runs `esp_netif` interfaces for STA (`WIFI_STA_DEF`), SoftAP (`WIFI_AP_DEF` with DHCP server), and 802.11s mesh (`OPENMAC_MESH`). Select the boot mode in `menuconfig` or via `sdkconfig` defaults, then switch modes at runtime through `esp_wifi_set_mode()` or the serial bench CLI (`CONFIG_OPENMAC_BENCH_CLI=y`).

- **Mesh (`RS_MODE_MESH`):** Joins an encrypted 802.11s mesh using [[term:SAE]] Group 19, [[term:AMPE]], [[term:PMF]], and [[term:HWMP]].
- **Station (`RS_MODE_STA`):** Scans channels and connects to Open, WPA2-PSK, or WPA3-SAE access points.
- **SoftAP (`RS_MODE_AP`):** Beacons and accepts up to eight Open or WPA2-PSK stations with intra-BSS bridging and a real TIM bitmap.
- **AP+STA (`RS_MODE_APSTA`):** Runs the station and SoftAP virtual interfaces together.

## Serial bench CLI

Type `help` on the serial monitor to list interactive commands.

```text title="Switch to STA and connect"
mode sta
sta MyNetwork MyPassphrase wpa3
connect
status
```

```text title="Start a SoftAP"
mode ap
ap OpenMacAP MyPassphrase
status
```

```text title="Switch channel bandwidth to HT40"
chan 6 40+
```

```text title="Run an ICMP ping check"
ping 192.168.10.1 10
```

```text title="Stream gain-locked ESP32-S3 CSI over UDP"
csi on 192.168.10.1 9100
csi gain lock 40
csi status
```

:::see-also
- [[guides/csi-sensing|CSI sensing and Aquila streaming]]
- [[reference/configuration|Configuration reference]]
- [[guides/esphome|ESPHome integration]]
:::
