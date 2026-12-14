---
title: Host tests and CI
summary: Run Rust MAC unit tests, ASan/UBSan C host tests, and documentation checks locally and in CI.
order: 10
icon: check
audience: developers
status: stable
---

## Rust MAC unit and simulation tests

`rust_crate` compiles its pure-C MbedTLS FFI (`openmac_crypto_ffi.c`) against `$IDF_PATH/components/mbedtls/mbedtls/library/*.c` and runs deterministic multi-node MAC simulations on the host:

```sh title="Run cargo test"
IDF_PATH=/path/to/esp-idf cargo test --manifest-path components/80211_mac_rust/rust_crate/Cargo.toml
```

## C host tests under ASan and UBSan

The C host suite verifies coexistence PTI logic, ESP32-S3 and ESP32 PHY MMIO behaviour, hardware MAC initialisation, and the `esp_wifi` shim:

```sh title="Build and run C host tests"
cmake -S tests/host -B build_host -DIDF_PATH="$IDF_PATH"
cmake --build build_host -j
ctest --test-dir build_host --output-on-failure
```

All seven binaries (`test_coex_pti`, `test_phy_s3`, `test_phy_esp32`, `test_hardware_mmio`, `test_esp_wifi_shim`, `test_csi_aqci`, `test_ota_server`) run with AddressSanitizer and UndefinedBehaviorSanitizer enabled.

## Documentation and README checks

Validate prose, reStructuredText syntax, and generated `docs/*.md` files before committing:

```sh title="Run docs checks"
jupiter-docs voice --strict README.rst
rst2html5 --strict README.rst >/dev/null
jupiter-docs check
jupiter-docs build --check
```

:::see-also
- [[start/install|Build and flash]]
- [[concepts/architecture|Architecture]]
:::
