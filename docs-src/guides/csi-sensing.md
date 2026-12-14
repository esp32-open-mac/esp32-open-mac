---
title: CSI sensing and Aquila streaming
summary: Capture unsmoothed ESP32-S3 CSI without blobs, lock RX AGC gain, read hardware CFO, run 80 MHz stepped-band sweeps, and stream AQCI v1.1 datagrams.
order: 15
icon: pulse
audience: developers
status: stable
---

`esp32-open-mac` captures raw [[term:CSI]], per-frame [[term:AGC]] gain, and hardware [[term:CFO]] directly from ESP32-S3 baseband and MAC registers with `CONFIG_APP_NO_BLOBS=y`. It streams Aquila [[term:AQCI]] v1.1 UDP datagrams over the active Wi-Fi or 802.11s mesh interface and supports serial hex dumps.

## Silicon capabilities and scope

Blob-free CSI capture, fixed-gain RX lock, and hardware CFO readout are verified on live ESP32-S3 silicon. Legacy ESP32 returns `ESP_ERR_NOT_SUPPORTED` for ESP32-S3 gain lock and CSI register capture.

`main/csi.c` and `main/hardware.c` configure the ESP32-S3 radio registers without proprietary libraries:

- **CSI capture enable:** sets MAC register `0x6003309c` bit 23 and baseband register `0x6001cd0c` (`lltf_en`, `htltf_en`, `stbc`, `manu_scale`, `shift`).
- **Unsmoothed subcarriers:** sets bit 28 on `0x6001cd04` and `0x6001cd08` to bypass channel smoothing, and clears LTF merge via `0x6001c074` bit 13.
- **Inline RX DMA compaction:** extracts CSI bytes inserted at offset `44` of each `RX_BUFFER_SIZE=2304` DMA buffer, then compacts `rx_ctrl` Word 11 and the 802.11 MPDU for the Rust MAC.
- **Timing and CFO:** reads the 1 us hardware timestamp from `rx_ctrl` Word 3 and signed 10-bit hardware CFO from `rx_ctrl` Word 4 bits `[19:10]` (`16/13 kHz` per LSB).
- **RX AGC latch and lock:** latches live RX gain from `0x6001c06c[7:0]` in the RX-start ISR, and locks baseband RX gain via `0x6001c02c` bits `[31:24]` with force bit 23.

## Serial CLI workflow

Run CSI capture and streaming from the serial bench console (`CONFIG_OPENMAC_BENCH_CLI=y`):

| Command | Arguments | Effect |
| --- | --- | --- |
| `csi on` | `[ip] [port]` | Enable CSI capture and stream `AQCI` v1.1 to UDP `ip:port` (default port `9100`, serial-only if omitted). |
| `csi off` | none | Disable CSI capture and stop the streaming task. |
| `csi status` | none | Print RX count, ring drops, UDP sent count, sweep mode, gain state, and free internal DMA heap. |
| `csi dump` | `[n]` | Hex-dump the next `n` encoded `AQCI` v1.1 frames to serial (default `5`). |
| `csi gain` | `lock <idx>\|auto` | Lock ESP32-S3 RX AGC to `idx` (`0..80`) or restore automatic gain control. |
| `csi sweep` | `ht20\|ht40\|off` | Run a 5-hop HT20 or 3-hop HT40 stepped-band RFPLL sweep (`40 ms` dwell per hop). |
| `csi loop` | `on\|off` | Set or clear the `loop_ccw` (`0x02`) header flag for bidirectional closure sweeps. |
| `csi rate` | `<peer_ms> [global_ms]` | Set minimum UDP send interval per TX peer and globally (default `40 ms` / `15 ms`) to prevent mesh feedback storms. |
| `csi filter` | `probe\|ht\|all` | Restrict CSI capture to Data-Null HT sounding probes (`probe`), all HT frames (`ht`), or all OFDM/HT frames (`all`, default). |
| `csi beacon` | `<ms>` | Emit autonomous periodic HT20 MCS0 Data-Null sounding frames every `<ms>` (`0` disables; minimum `10 ms`). |
| `csi probe` | `[ht20\|ht40] [count]` | Transmit broadcast HT20 or HT40 MCS0 sounding frames (default `4`, max `32`). |

```text title="Start gain-locked 25 Hz probe-only AQCI v1.1 streaming over mesh"
csi filter probe
csi rate 30 5
csi on 192.168.10.1 9100
csi gain lock 40
csi beacon 40
csi status
```

## Stepped-band sweeps and AQCI v1.1 wire format

`main/aquila_stream.c` buffers packets in a 4-slot static ring (`~2.9 KB`) to keep internal DMA heap headroom above 40 KB. For HT20 frames it selects the 64-bin HT-LTF slice (`subcarrier_offset=-32`); for HT40 frames it selects the 128-bin HT-LTF slice (`subcarrier_offset=-64`).

Two built-in stepped-band plans cover 80 MHz of the 2.4 GHz ISM band at `40 ms` dwell per hop:

- **HT20 5-hop sweep (`csi sweep ht20`):** channels `1, 4, 7, 10, 13` (20 MHz per hop).
- **HT40 3-hop sweep (`csi sweep ht40`):** channels `5-, 9-, 13-` (40 MHz per hop).

Each UDP datagram uses the `AQCI` v1.1 layout (`wire_major=1`, `wire_minor=1`, default UDP port `9100`), which stays forward-compatible with v1.0 decoders:

- **Header (16 bytes):** magic `AQCI`, version `(1, 1)`, message type, `int8` I/Q format, receiver `node_id`, payload length, band, channel, bandwidth, and flags (`0x02` for `loop_ccw`).
- **Body:** fixed metadata (`boot_epoch`, `sequence`, `device_time_us`, `rssi_dbm`, `noise_floor_dbm`, `subcarrier_offset`, `phy_flags`) followed by signed `int8` imaginary-first I/Q pairs.
- **Directed trailer (16 bytes, little-endian):** `tx_node_id` (`u16`), `rx_gain_db_q4` (`i16`), `cfo_hz` (`i32`), `relay_turnaround_us` (`u32`), and `sweep_id` (`u32`).

## C API

Applications can use either the standard `esp_wifi` CSI hooks or the extended open-MAC and PHY helpers:

- `esp_wifi_set_csi_config()`, `esp_wifi_set_csi()`, and `esp_wifi_set_csi_rx_cb()` in `components/esp_wifi/src/wifi_api.c`.
- `openmac_csi_register_ext_cb()` in `main/csi.h` for enriched `openmac_csi_packet_t` metadata (`rx_gain_db_q4`, `cfo_hz`, `hw_timestamp_us`, `relay_turnaround_us`).
- `phy_s3_get_rx_gain()`, `phy_s3_force_rx_gain()`, `phy_s3_reapply_rx_gain()`, and `phy_s3_force_fft_scale()` in `components/esp_phy/include/esp_private/phy_s3_rx_gain.h`.

:::see-also
- [[guides/modes|Operating modes and CLI]]
- [[concepts/architecture|Architecture]]
- [[develop/build-and-test|Host tests and CI]]
:::
