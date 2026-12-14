---
title: ESPHome integration
summary: Build ESPHome ESP-IDF firmware using the openmac_wifi external component without proprietary blobs.
order: 20
icon: esphome
audience: users
status: stable
---

## External component architecture

The `openmac_wifi` external component is hosted in [belikh/esphome-components](https://github.com/belikh/esphome-components) rather than duplicated inside `esp32-open-mac`. It maps `components/esp_wifi`, `components/esp_phy`, `components/80211_mac_rust`, and the HAL/PTI sources into ESPHome's ESP-IDF build tree with `CONFIG_APP_NO_BLOBS=y`.

The root `esp32-wifi.yaml` file in `esp32-open-mac` is an `svdtools` register patch for `esp32.svd`. ESPHome device configurations sit under `esphome/`.

## Compile the device configs

1. Create `esphome/secrets.yaml` with `wifi_ssid` and `wifi_password` (never commit `secrets.yaml`).
2. Source ESP-IDF v5.5.2 and your `+esp` Rust toolchain.
3. Validate and compile `esphome/esp32s3-openmac.yaml` or `esphome/esp32-openmac.yaml`.

```sh title="Validate and compile with ESPHome"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"
esphome config esphome/esp32s3-openmac.yaml
esphome compile esphome/esp32s3-openmac.yaml
```

```yaml title="Minimal ESPHome configuration"
external_components:
  - source: github://belikh/esphome-components
    components: [openmac_wifi]

openmac_wifi:
  ht: true
  ampdu: true
  hw_crypto: true

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
```

:::see-also
- [[reference/configuration|Configuration reference]]
- [[start/install|Build and flash]]
:::
