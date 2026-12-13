# Proprietary Binary & Licence Audit (`esp32-open-mac`)

This document records the complete inventory of proprietary binary archives, binary calibration tables, disabled ESP-IDF external blobs, retained Apache-2.0 wrapper/header files, and target configuration dispositions for `esp32-open-mac`.

---

## 1. Summary

- **Production target:** `esp32s3` (ESP32-S3).
- **Proprietary blob elimination:** All vendored `.a` static archives and `.bin` tables under `components/esp_phy/` and `components/esp_wifi/` have been replaced by clean-room open-source C implementations for ESP32-S3 (`components/esp_phy/src/esp32s3/`) or deleted as unused/non-target artefacts.
- **Zero-blob verification:** Both `find components -type f \( -name '*.a' -o -name '*.bin' \)` (empty) and the ESP32-S3 linker map (`build_s3/esp32-open-mac.map`, `esp32-open-mac.bin` = `0x74ea0` B) confirm zero proprietary archives are present or linked (42 open-source/toolchain/IDF `.a` archives only).
- **Hardware mask ROM:** ESP32-S3 silicon mask ROM (`chip728_phyrom` at `0x40005c58..0x4000642c`, exposed via `esp32s3.rom.ld`) provides the fixed ROM PHY primitives (`phy_get_romfuncs()`, `rom_phy_param_addr()`), patched at boot with 30 open-source RAM implementations in `phy_get_romfunc_addr()`.

---

## 2. Vendored Proprietary Blobs Replaced or Removed (`components/`)

### 2.1 `esp32s3` Target Archives & Binary Tables

| Path | Size (B) | Linked in Baseline `build_s3`? | Disposition | Open-Source Replacement |
|---|---:|---|---|---|
| `components/esp_phy/lib/esp32s3/libphy.a` | 255,594 | Yes (78,648 B across 18 `.o` files, 143 functions) | **Replaced & Deleted** | `components/esp_phy/include/esp_private/phy_s3_rom.h` + `components/esp_phy/src/esp32s3/phy_s3_{reg_i2c,rfpll_freq,cal,init}.c` |
| `components/esp_phy/lib/esp32s3/libbtbb.a` | 22,244 | Yes (6,785 B: `bt_bb_v2.o` via `phy_debug.o:coex_pti_print`) | **Eliminated & Deleted** | Transitive dependency removed by open-source `get_phy_version_str()` in `phy_s3_reg_i2c.c`; `btbb_init.c` gated out when `BT_ENABLED=n` |
| `components/esp_phy/lib/esp32s3/libbttestmode.a` | 229,768 | No (`ESP_PHY_ENABLE_CERT_TEST=n`) | **Deleted** | Certification-test blob removed; Kconfig option removed/disabled |
| `components/esp_phy/lib/esp32s3/librfate.a` | 23,238 | No (`ESP_PHY_ENABLE_CERT_TEST=n`) | **Deleted** | Certification-test blob removed; Kconfig option removed/disabled |
| `components/esp_phy/lib/esp32s3/librftest.a` | 259,304 | No (`ESP_PHY_ENABLE_CERT_TEST=n`) | **Deleted** | Certification-test blob removed; Kconfig option removed/disabled |
| `components/esp_phy/esp32s3/phy_multiple_init_data.bin` | 1,072 | No (`ESP_PHY_MULTIPLE_INIT_DATA_BIN=n`) | **Deleted** | Default `components/esp_phy/esp32s3/phy_init_data.c` (Apache-2.0 C source) retained; multiple-bin Kconfig option disabled |

### 2.2 Non-Target & Legacy SoC Archives & Tables

| Path | Size (B) | Target | Linked in `build_s3`? | Disposition |
|---|---:|---|---|---|
| `components/esp_phy/lib/esp32/libphy.a` | 864,848 | `esp32` | No | **Excluded & Deleted** (legacy ESP32 target out-of-scope; see §5) |
| `components/esp_phy/lib/esp32/librtc.a` | 297,160 | `esp32` | No | **Excluded & Deleted** (legacy ESP32 target out-of-scope; see §5) |
| `components/esp_phy/lib/esp32/libbttestmode.a` | 1,403,670 | `esp32` | No | **Deleted** |
| `components/esp_phy/lib/esp32/librftest.a` | 1,148,634 | `esp32` | No | **Deleted** |
| `components/esp_wifi/lib/esp32/libpp.a` | 546,614 | `esp32` | No | **Excluded & Deleted** (ESP32-S3 MAC/PHY already uses open `hal_init_s3()` in `main/hwinit.c`) |
| `components/esp_phy/lib/esp32c2/libphy.a` | 68,604 | `esp32c2` | No | **Deleted** |
| `components/esp_phy/lib/esp32c2/libbtbb.a` | 4,380 | `esp32c2` | No | **Deleted** |
| `components/esp_phy/lib/esp32c3/libphy.a` | 181,194 | `esp32c3` | No | **Deleted** |
| `components/esp_phy/lib/esp32c3/libbtbb.a` | 8,590 | `esp32c3` | No | **Deleted** |
| `components/esp_phy/lib/esp32h2/rev1/libphy.a` | 149,494 | `esp32h2` | No | **Deleted** |
| `components/esp_phy/lib/esp32h2/rev1/libbtbb.a` | 10,052 | `esp32h2` | No | **Deleted** |
| `components/esp_phy/lib/esp32h2/rev2/libphy.a` | 148,104 | `esp32h2` | No | **Deleted** |
| `components/esp_phy/lib/esp32h2/rev2/libbtbb.a` | 13,288 | `esp32h2` | No | **Deleted** |
| `components/esp_phy/lib/esp32s2/libphy.a` | 160,240 | `esp32s2` | No | **Deleted** |
| `components/esp_phy/{esp32,esp32c2,esp32c3,esp32s2}/phy_multiple_init_data.bin` | 4,288 (4 × 1,072) | Non-S3 | No | **Deleted** |
| `components/esp_phy/lib/{.gitlab-ci.yml,fix_printf.sh,README.rst,LICENSE}` | 15,533 | Vendor metadata | No | **Deleted** with `components/esp_phy/lib/` (`components/esp_phy/LICENSE` retained) |
| `components/esp_wifi/lib/LICENSE` | 11,358 | Vendor metadata | No | **Deleted** with `components/esp_wifi/lib/` (`components/esp_wifi/LICENSE` retained) |

---

## 3. ESP-IDF External Binary Archives (Disabled / Unlinked)

The following external proprietary archives exist inside the upstream ESP-IDF SDK (`$IDF_PATH/components/`) and are **not linked** into `esp32-open-mac` builds:

| ESP-IDF Archive | Size | Linked in `build_s3`? | Condition to Link | Disposition |
|---|---:|---|---|---|
| `esp_coex/lib/esp32s3/libcoexist.a` | 107 KiB | **No** | `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=y` or `EXTERNAL_COEX=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, `CONFIG_ESP_COEX_SW_COEXIST_ENABLE=n`). Hardware PTI coexistence is implemented natively in open-source C (`main/coex.c`, `main/coex_pti.c`). |
| `bt/controller/lib_esp32c3_family/esp32s3/libbtdm_app.a` (+ `_flash.a`) | 1.5 MiB + 1.7 MiB | **No** | `CONFIG_BT_ENABLED=y` | **Disabled** (`CONFIG_BT_ENABLED=n`, incompatible with `CONFIG_APP_NO_BLOBS=y`). The 1.5 MiB BLE 5.0 link-layer controller is out-of-scope; `main/coex_ble_test.{h,c}` remains preserved behind `#if CONFIG_OPENMAC_COEX_BLE_SELF_TEST`. |
| `esp_wifi/lib/esp32s3/libnet80211.a` | — | **No** | Linked only when IDF's binary Wi-Fi stack is enabled | **Bypassed** by the project's local `components/esp_wifi/` override component and open-source Rust/C 802.11s MAC (`components/80211_mac_rust/`, `components/openmac_mesh/`). |

---

## 4. Open-Source & Apache-2.0 Source File Licences

### 4.1 Original `esp32-open-mac` Code (MIT Licence — `license/LICENSE.md`)

- Application, hardware bring-up, MAC, and coexistence:
  - `main/main.c`, `main/hwinit.{h,c}`, `main/hardware.{h,c}`, `main/mac.{h,c}`, `main/coex.{h,c}`, `main/coex_pti.{h,c}`, `main/coex_ble_test.{h,c}`, `main/proprietary.h`
- 802.11 MAC & encrypted 802.11s mesh:
  - `components/80211_mac_rust/*`
  - `components/openmac_mesh/*`
- ESP32-S3 open-source PHY implementation:
  - `components/esp_phy/include/esp_private/phy_s3_rom.h`
  - `components/esp_phy/src/esp32s3/phy_s3_reg_i2c.c`
  - `components/esp_phy/src/esp32s3/phy_s3_rfpll_freq.c`
  - `components/esp_phy/src/esp32s3/phy_s3_cal.c`
  - `components/esp_phy/src/esp32s3/phy_s3_init.c`
- Host unit tests & stubs:
  - `tests/host/*`

### 4.2 Retained Espressif Open-Source Wrappers & Headers (`Apache-2.0`)

These files are retained with their original `SPDX-License-Identifier: Apache-2.0` headers and component `LICENSE` files (`components/esp_phy/LICENSE`, `components/esp_wifi/LICENSE`, `license/LICENSE.esp32-wifi-lib.txt`) to preserve the standard ESP-IDF component interface:

- `components/esp_phy/src/phy_init.c`
- `components/esp_phy/src/phy_common.c`
- `components/esp_phy/src/phy_override.c`
- `components/esp_phy/src/lib_printf.c`
- `components/esp_phy/src/btbb_init.c` (gated out on `esp32s3` when `CONFIG_BT_ENABLED=n`)
- `components/esp_phy/src/phy_callback.c` (gated out when `CONFIG_ESP_PHY_ENABLE_CERT_TEST=n`)
- `components/esp_phy/src/phy_init_esp32hxx.c`
- `components/esp_phy/include/*.h`, `components/esp_phy/include/esp_private/*.h` (except `phy_s3_rom.h`, which is MIT)
- `components/esp_phy/*/phy_init_data.c`, `components/esp_phy/*/include/phy_init_data.h`
- `components/esp_wifi/src/wifi_init.c` (minimal 3-line open stub: `int wifi_log() { return 0; }`)
- `components/esp_wifi/include/*`

---

## 5. Disposition of `sdkconfig.defaults.esp32` & Legacy `esp32` Target

- `sdkconfig.defaults.esp32` previously configured legacy `IDF_TARGET="esp32"` defaults (`4 MB` flash, UART console).
- Building for `IDF_TARGET=esp32` required 587,475 B of linked proprietary code across `esp32/libphy.a` (344,555 B), `esp32/librtc.a` (97,511 B), and `esp32/libpp.a` (145,409 B) — 994 functions without physical ESP32 verification hardware available.
- Following the architecture decision in `SPEC.md` §5, **ESP32-S3 (`esp32s3`) is the sole supported production target**:
  - `sdkconfig.defaults.esp32s3` enables `CONFIG_APP_NO_BLOBS=y` and root `sdkconfig` is generated for `esp32s3`.
  - `components/esp_phy/CMakeLists.txt` compiles `src/esp32s3/*.c` on `esp32s3` and emits `FATAL_ERROR` for unsupported targets (including legacy `esp32`) rather than silently linking proprietary archives.
  - `sdkconfig.defaults.esp32` is retained solely as a historical configuration record for the deprecated `esp32` target and cannot produce a blob-free build without an open-source `esp32` PHY/RTC/PP port.
