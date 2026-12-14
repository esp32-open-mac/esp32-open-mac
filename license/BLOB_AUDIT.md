# Proprietary Binary & Licence Audit (`esp32-open-mac`)

This document records the inventory of proprietary binary archives, binary calibration tables, disabled ESP-IDF external blobs, retained Apache-2.0 wrapper/header files, and target configuration dispositions for `esp32-open-mac`.

---

## 1. Summary

- **Supported targets:** `esp32s3` (ESP32-S3) and `esp32` (legacy ESP32).
- **Proprietary blob elimination:** All vendored `.a` static archives and `.bin` tables under `components/esp_phy/` and `components/esp_wifi/` have been replaced by clean-room open-source implementations or deleted as unused/non-target artefacts:
  - Open-source ESP32-S3 PHY (`components/esp_phy/src/esp32s3/`, `components/esp_phy/include/esp_private/phy_s3_rom.h`).
  - Open-source ESP32 PHY (`components/esp_phy/src/esp32/`, `components/esp_phy/include/esp_private/phy_esp32_rom.h`).
  - Clean-room `esp_wifi` IDF compatibility layer (`components/esp_wifi/`).
  - Pure open-source Rust IEEE 802.11 MAC layer (`components/80211_mac_rust/rust_crate/`) with C–Rust and MbedTLS FFI (`components/80211_mac_rust/`).
- **Zero-blob verification:** `find components -type f \( -name '*.a' -o -name '*.bin' \)` returns empty, and both `build_s3/esp32-open-mac.map` and `build_esp32/esp32-open-mac.map` (`CONFIG_APP_NO_BLOBS=y`) contain zero matches for `lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a`.
- **Hardware mask ROM:**
  - **ESP32-S3:** Silicon mask ROM (`chip728_phyrom` at `0x40005c58..0x4000642c`, exposed via `esp32s3.rom.ld`) provides fixed ROM PHY primitives (`phy_get_romfuncs()`, `rom_phy_param_addr()`), patched at boot with open-source RAM implementations in `phy_get_romfunc_addr()`.
  - **ESP32:** Silicon mask ROM (`esp32.rom.ld` `phy_get_romfuncs()` at `0x40004100`, `g_phyFuns_instance` at `0x3ffae0c4`, `rom_phyFuns` at `0x3ffae0c0`) provides fixed ROM PHY primitives, paired with clean-room open C wrappers in `components/esp_phy/src/esp32/` and open MAC/WDEV initialisation in `main/hwinit.c`.

---

## 2. Vendored Proprietary Blobs Replaced or Removed (`components/`)

### 2.1 `esp32s3` Target Archives & Binary Tables

| Path | Size (B) | Disposition | Open-Source Replacement |
|---|---:|---|---|
| `components/esp_phy/lib/esp32s3/libphy.a` | 255,594 | **Replaced & Deleted** | `components/esp_phy/include/esp_private/phy_s3_rom.h` + `components/esp_phy/src/esp32s3/phy_s3_{reg_i2c,rfpll_freq,cal,init}.c` |
| `components/esp_phy/lib/esp32s3/libbtbb.a` | 22,244 | **Eliminated & Deleted** | Transitive dependency removed by open-source `get_phy_version_str()` in `phy_s3_reg_i2c.c`; `btbb_init.c` gated out when `CONFIG_BT_ENABLED=n` |
| `components/esp_phy/lib/esp32s3/libbttestmode.a` | 229,768 | **Deleted** | Certification-test blob removed; Kconfig option disabled (`CONFIG_ESP_PHY_ENABLE_CERT_TEST=n`) |
| `components/esp_phy/lib/esp32s3/librfate.a` | 23,238 | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32s3/librftest.a` | 259,304 | **Deleted** | Certification-test blob removed |
| `components/esp_phy/esp32s3/phy_multiple_init_data.bin` | 1,072 | **Deleted** | Default `components/esp_phy/esp32s3/phy_init_data.c` (Apache-2.0 C source) retained; multiple-bin option disabled |

### 2.2 Legacy `esp32` & Non-Target SoC Archives & Tables

| Path | Size (B) | Target | Disposition | Open-Source Replacement / Notes |
|---|---:|---|---|---|
| `components/esp_phy/lib/esp32/libphy.a` | 864,848 | `esp32` | **Replaced & Deleted** | `components/esp_phy/include/esp_private/phy_esp32_rom.h` + `components/esp_phy/src/esp32/phy_esp32_{reg_i2c,rfpll,cal,init}.c` |
| `components/esp_phy/lib/esp32/librtc.a` | 297,160 | `esp32` | **Replaced & Deleted** | Clean-room PM/RTC/RF calibration helpers in `components/esp_phy/src/esp32/` |
| `components/esp_wifi/lib/esp32/libpp.a` | 546,614 | `esp32` | **Replaced & Deleted** | Open `hal_init_esp32()`, `ic_enable_rx_esp32()`, `hal_mac_tsf_reset_esp32()` in `main/hwinit.c` + `main/hardware.c` |
| `components/esp_phy/lib/esp32/libbttestmode.a` | 1,403,670 | `esp32` | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32/librftest.a` | 1,148,634 | `esp32` | **Deleted** | Certification-test blob removed |
| `components/esp_phy/lib/esp32c2/{libphy,libbtbb}.a` | 72,984 | `esp32c2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32c3/{libphy,libbtbb}.a` | 189,784 | `esp32c3` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32h2/rev{1,2}/{libphy,libbtbb}.a` | 320,938 | `esp32h2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/lib/esp32s2/libphy.a` | 160,240 | `esp32s2` | **Deleted** | Unsupported target (CMake fails with `FATAL_ERROR`) |
| `components/esp_phy/{esp32,esp32c2,esp32c3,esp32s2}/phy_multiple_init_data.bin` | 4,288 | Non-S3 | **Deleted** | C source `phy_init_data.c` retained for `esp32` and `esp32s3` |
| `components/esp_phy/lib/{.gitlab-ci.yml,fix_printf.sh,README.rst,LICENSE}` | 15,533 | Vendor metadata | **Deleted** | Removed with `components/esp_phy/lib/` (`components/esp_phy/LICENSE` retained) |
| `components/esp_wifi/lib/LICENSE` | 11,358 | Vendor metadata | **Deleted** | Removed with `components/esp_wifi/lib/` (`components/esp_wifi/LICENSE` retained) |

---

## 3. ESP-IDF External Binary Archives (Disabled / Unlinked)

The following external proprietary archives exist inside the upstream ESP-IDF SDK (`$IDF_PATH/components/`) and are **not linked** into `esp32-open-mac` builds (`CONFIG_APP_NO_BLOBS=y`):

| ESP-IDF Archive | Linked in `build_s3` / `build_esp32`? | Condition to Link | Disposition |
|---|---|---|---|
| `esp_coex/lib/*/libcoexist.a` | **No** | `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y` or `EXTERNAL_COEX=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`). Hardware PTI coexistence is implemented natively in open-source C (`main/coex.c`, `main/coex_pti.c`). |
| `bt/controller/*/libbtdm_app.a` | **No** | `CONFIG_BT_ENABLED=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, incompatible with `CONFIG_APP_NO_BLOBS=y`). `main/coex_ble_test.{h,c}` remains gated behind `#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST`. |
| `esp_wifi/lib/*/libnet80211.a` (+ `libcore.a`, `libmesh.a`, `libsmartconfig.a`, `libespnow.a`) | **No** | Linked only when IDF's binary Wi-Fi stack is used | **Bypassed** by the local `components/esp_wifi/` override component and open-source Rust 802.11 MAC (`components/80211_mac_rust/`). |

---

## 4. Open-Source & Apache-2.0 Source File Licences

### 4.1 Original `esp32-open-mac` Code (MIT Licence — `license/LICENSE.md`)

- Application, hardware bring-up, netif glue, and coexistence:
  - `main/main.c`, `main/hwinit.{h,c}`, `main/hardware.{h,c}`, `main/mac.{h,c}`, `main/coex.{h,c}`, `main/coex_pti.{h,c}`, `main/coex_ble_test.{h,c}`, `main/proprietary.h`
- Complete IEEE 802.11 MAC layer in Rust + C–Rust / MbedTLS FFI:
  - `components/80211_mac_rust/include/80211_mac_interface.h`, `components/80211_mac_rust/80211_mac_interface.c`, `components/80211_mac_rust/openmac_crypto_ffi.{h,c}`
  - `components/80211_mac_rust/rust_crate/src/{lib.rs,ffi.rs,types.rs,frame.rs,crypto.rs,rsna.rs,rate.rs,ampdu.rs,mesh_peering.rs,mesh_hwmp.rs,mesh_fwd.rs,mesh_node.rs,sta.rs,ap.rs}`
- Open-source ESP32-S3 PHY implementation:
  - `components/esp_phy/include/esp_private/phy_s3_rom.h`
  - `components/esp_phy/src/esp32s3/phy_s3_{reg_i2c,rfpll_freq,cal,init}.c`
- Open-source legacy ESP32 PHY implementation:
  - `components/esp_phy/include/esp_private/phy_esp32_rom.h`
  - `components/esp_phy/src/esp32/phy_esp32_{reg_i2c,rfpll,cal,init}.c`
- Host unit tests & stubs:
  - `tests/host/*`, `components/80211_mac_rust/rust_crate/tests/*`

### 4.2 Clean-Room `esp_wifi` & Retained Espressif Open-Source Files (`Apache-2.0`)

These files carry `SPDX-License-Identifier: Apache-2.0` headers and component `LICENSE` files (`components/esp_phy/LICENSE`, `components/esp_wifi/LICENSE`, `license/LICENSE.esp32-wifi-lib.txt`) to preserve the standard ESP-IDF component ABI:

- `components/esp_wifi/src/{wifi_init.c,wifi_api.c,wifi_netif.c,wifi_default.c}`
- `components/esp_wifi/include/{esp_wifi.h,esp_wifi_types.h,esp_wifi_types_generic.h,esp_wifi_crypto_types.h,esp_wifi_default.h,esp_wifi_netif.h,esp_wifi_ap_get_sta_list.h,esp_private/wifi.h}`
- `components/esp_phy/src/{phy_init.c,phy_common.c,phy_override.c,lib_printf.c,phy_init_esp32hxx.c}`
- `components/esp_phy/src/btbb_init.c` (gated out when `CONFIG_BT_ENABLED=n`)
- `components/esp_phy/src/phy_callback.c` (gated out when `CONFIG_ESP_PHY_ENABLE_CERT_TEST=n`)
- `components/esp_phy/include/*.h`, `components/esp_phy/include/esp_private/*.h` (except `phy_s3_rom.h` and `phy_esp32_rom.h`, which are MIT)
- `components/esp_phy/{esp32,esp32s3}/phy_init_data.c`, `components/esp_phy/{esp32,esp32s3}/include/phy_init_data.h`

---

## 5. Target Verification Scope (`esp32s3` & `esp32`)

- **`esp32s3`:** Verified by blob-free `idf.py` compilation (`CONFIG_APP_NO_BLOBS=y`), linker-map zero-blob checks, ESPHome compilation (`openmac_wifi`), C host MMIO/PTI/Wi-Fi shim tests, Rust host unit/simulation tests, and live RF bench testing on ESP32-S3 hardware.
- **`esp32`:** Verified by blob-free `idf.py` compilation (`sdkconfig.defaults;sdkconfig.defaults.esp32`, `CONFIG_APP_NO_BLOBS=y`), linker-map zero-blob checks, ESPHome compilation, and host MMIO unit tests (`test_phy_esp32`, `test_hardware_mmio`). Live RF hardware testing on physical legacy `esp32` silicon has not been run because only `esp32s3` boards are present on the test bench.
- **Unsupported targets:** `components/esp_phy/CMakeLists.txt` rejects any `IDF_TARGET` other than `esp32` or `esp32s3` with `FATAL_ERROR` rather than linking proprietary archives.
