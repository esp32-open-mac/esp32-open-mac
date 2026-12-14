---
title: Build and flash
summary: Install ESP-IDF v5.5.2 and the Xtensa Rust toolchain, then build zero-blob firmware for ESP32-S3 or ESP32.
order: 10
icon: play
audience: developers
status: stable
---

## Prerequisites

You need ESP-IDF v5.5.2 and the `+esp` Xtensa Rust toolchain installed via `rustup` and `espup`. The build invokes `bindgen` against `sdkconfig.h`, so `xtensa-esp-elf-clang` and `LIBCLANG_PATH` must be exported in your shell.

```sh title="Source toolchains"
source "$IDF_PATH/export.sh"
source "$HOME/export-esp.sh"
```

## Build ESP32-S3 firmware

Build and flash an ESP32-S3 board over USB-Serial/JTAG:

```sh title="Build and flash ESP32-S3"
idf.py -B build_s3 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build
idf.py -B build_s3 -p /dev/ttyACM0 flash monitor
```

On boot the serial console prints the open PHY string and starts the default mode:

```text title="Boot log"
I (312) main: esp32-open-mac starting (PHY version: 711,open-s3)
```

## Build legacy ESP32 firmware

Build the zero-blob image for legacy ESP32 (`CONFIG_APP_NO_BLOBS=y`):

```sh title="Build ESP32"
idf.py -B build_esp32 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build
```

## Verify zero proprietary blobs

Check both linker maps and the `components/` tree:

```sh title="Zero-blob audit commands"
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_s3/esp32-open-mac.map
grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_esp32/esp32-open-mac.map
find components -type f \( -name '*.a' -o -name '*.bin' \)
```

All three commands return empty output on a clean build.

:::warning
Change `CONFIG_OPENMAC_MESH_PASSPHRASE` from `openmac-test-mesh` before deploying hardware outside a test bench.
:::

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[reference/configuration|Configuration reference]]
- [[develop/build-and-test|Host tests and CI]]
:::
