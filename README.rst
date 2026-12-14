.. raw:: html

   <p align="right">
     <picture>
       <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-dark.svg">
       <img alt="jupiter.au" src="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-light.svg" width="260">
     </picture>
   </p>

   <h1>esp32-open-mac</h1>

.. meta::
   :description: Blob-free open-source Rust 802.11 MAC, open PHY and Wi-Fi stack for ESP32-S3 and ESP32.

Open-source Wi-Fi MAC and PHY firmware for ESP32-S3 and ESP32 with zero proprietary binary blobs (``CONFIG_APP_NO_BLOBS=y``). It forks `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`_ and replaces the vendored ``esp_phy`` and ``esp_wifi`` static archives with a complete IEEE 802.11 MAC layer in Rust, clean-room ``esp_wifi`` IDF APIs, and open C PHY code patched onto silicon mask ROM.

The Rust MAC implements STA (Open, WPA2-PSK, WPA3-SAE), SoftAP (Open, WPA2-PSK), and AP+STA concurrency. It also handles encrypted IEEE 802.11s mesh with SAE Group 19, AMPE AES-SIV, PMF BIP-CMAC-128, HWMP with RANN, PERR recovery, proxy updates, and channel switching. Plus it supports 802.11n HT20/HT40, dynamic MCS0 to MCS7 rate control, A-MPDU / Block Ack, and hardware CCMP-128 offload for STA and SoftAP data frames (mesh data frames use software CCMP).

ESP32-S3 is verified on hardware against an OpenWrt ``mac80211`` router and in host tests. On ESP32-S3, it also captures unsmoothed CSI with fixed-gain RX lock, hardware CFO readout, 80 MHz stepped-band sweeps, and Aquila ``AQCI`` v1.1 UDP streaming. Legacy ESP32 is verified by blob-free compilation, linker-map checks, and host MMIO unit tests because no physical ESP32 board is on the test bench.

`Build and flash`_ · `CSI sensing`_ · `ESPHome`_ · `Configuration`_ · `Test`_ · `Layout`_ · `Licence`_

.. raw:: html

   <table>
     <tr align="left"><th>Warning</th></tr>
     <tr><td>

Change ``CONFIG_OPENMAC_MESH_PASSPHRASE`` from ``openmac-test-mesh`` before you deploy hardware outside a test bench.

.. raw:: html

   </td></tr>
   </table>

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Build and flash
---------------

You need ESP-IDF v5.5.2 and the ``+esp`` Xtensa Rust toolchain from ``espup`` (with ``xtensa-esp-elf-clang`` and ``LIBCLANG_PATH``). Build either ``esp32s3`` or ``esp32`` with zero blobs:

.. code-block:: sh

   source "$IDF_PATH/export.sh"
   source "$HOME/export-esp.sh"

   # ESP32-S3
   idf.py -B build_s3 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3" build
   idf.py -B build_s3 -p /dev/ttyACM0 flash monitor

   # Legacy ESP32
   idf.py -B build_esp32 -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32" build

After one USB flash installs the dual-slot ``partitions.csv`` table, push future updates and remote CLI commands over Wi-Fi or 802.11s mesh (with automatic rollback on failed boot):

.. code-block:: sh

   python3 tools/ota_flash.py 192.168.10.100 build_s3/esp32-open-mac.bin
   python3 tools/ota_flash.py 192.168.10.100 --cmd "csi status"

Check the linker map and ``components/`` tree to confirm zero proprietary Espressif archives are present or linked:

.. code-block:: sh

   grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_s3/esp32-open-mac.map
   grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build_esp32/esp32-open-mac.map
   find components -type f \( -name '*.a' -o -name '*.bin' \)

All three commands produce no output on a clean tree.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

CSI sensing
-----------

.. |signal-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-light.svg#gh-light-mode-only
   :width: 20
.. |signal-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-dark.svg#gh-dark-mode-only
   :width: 20
.. |wifi-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/wifi-light.svg#gh-light-mode-only
   :width: 20
.. |wifi-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/wifi-dark.svg#gh-dark-mode-only
   :width: 20
.. |pulse-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/pulse-light.svg#gh-light-mode-only
   :width: 20
.. |pulse-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/pulse-dark.svg#gh-dark-mode-only
   :width: 20
.. |sliders-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/sliders-light.svg#gh-light-mode-only
   :width: 20
.. |sliders-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/sliders-dark.svg#gh-dark-mode-only
   :width: 20
.. |topology-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-light.svg#gh-light-mode-only
   :width: 20
.. |topology-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-dark.svg#gh-dark-mode-only
   :width: 20

On ESP32-S3, ``main/csi.c`` and ``main/aquila_stream.c`` extract raw LLTF and HT-LTF subcarriers inline from RX DMA buffers with zero blobs. They latch per-frame RX AGC gain, read hardware CFO and 1 us timestamps, lock baseband RX gain, and stream ``AQCI`` v1.1 UDP datagrams to Aquila (see `docs/guides/csi-sensing.md <docs/guides/csi-sensing.md>`_).

.. code-block:: text

   csi on 192.168.10.1 9100
   csi gain lock 40
   csi sweep ht20
   csi status

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Command
     - Purpose
   * - |wifi-l| |wifi-d| ``csi on [ip] [port]`` / ``csi off``
     - Enable or stop CSI capture and ``AQCI`` v1.1 UDP streaming (default port ``9100``, serial-only if omitted).
   * - |sliders-l| |sliders-d| ``csi gain lock <idx>`` / ``auto``
     - Lock ESP32-S3 RX AGC gain via ``0x6001c02c`` or restore automatic gain control.
   * - |signal-l| |signal-d| ``csi sweep ht20`` / ``ht40`` / ``off``
     - Step RFPLL across 80 MHz (5-hop HT20 ``1,4,7,10,13`` or 3-hop HT40 ``5-,9-,13-`` at ``40 ms`` dwell).
   * - |topology-l| |topology-d| ``csi loop on`` / ``off``
     - Toggle the ``AQCI`` v1.1 ``loop_ccw`` flag (``0x02``) for bidirectional closure sweeps.
   * - |sliders-l| |sliders-d| ``csi rate <peer_ms> [global_ms]`` / ``filter probe|ht|all``
     - Throttle UDP CSI per TX peer and globally (default ``40 ms`` / ``15 ms``) and filter to sounding probes or HT frames.
   * - |pulse-l| |pulse-d| ``csi beacon <ms>`` / ``probe [ht20|ht40] [n]`` / ``dump [n]``
     - Emit autonomous HT20 sounding beacons, burst-send HT20/HT40 MCS0 probes, or hex-dump ``AQCI`` v1.1 frames to serial.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

ESPHome
-------

The ``openmac_wifi`` external component lives in `belikh/esphome-components <https://github.com/belikh/esphome-components>`_ and wires ``esp_wifi``, ``esp_phy``, ``80211_mac_rust``, and the HAL into ESPHome ``esp-idf`` builds with ``CONFIG_APP_NO_BLOBS=y``. Ready-to-compile device configurations sit in `esphome/esp32s3-openmac.yaml <esphome/esp32s3-openmac.yaml>`_ and `esphome/esp32-openmac.yaml <esphome/esp32-openmac.yaml>`_.

.. code-block:: yaml

   external_components:
     - source: github://belikh/esphome-components
       components: [openmac_wifi]

   openmac_wifi:
     ht: true
     ampdu: true
     hw_crypto: true

Run ``esphome compile esphome/esp32s3-openmac.yaml`` with ESP-IDF v5.5.2 and the ``+esp`` Rust toolchain sourced. Root `esp32-wifi.yaml <esp32-wifi.yaml>`_ is the ``svdtools`` SVD register patch for ``esp32.svd`` and stays separate from ESPHome.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Configuration
-------------

.. |tag-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/tag-light.svg#gh-light-mode-only
   :width: 20
.. |tag-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/tag-dark.svg#gh-dark-mode-only
   :width: 20
.. |lock-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/lock-light.svg#gh-light-mode-only
   :width: 20
.. |lock-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/lock-dark.svg#gh-dark-mode-only
   :width: 20
.. |key-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/key-light.svg#gh-light-mode-only
   :width: 20
.. |key-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/key-dark.svg#gh-dark-mode-only
   :width: 20
.. |shield-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/shield-light.svg#gh-light-mode-only
   :width: 20
.. |shield-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/shield-dark.svg#gh-dark-mode-only
   :width: 20
.. |rust-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/rust-light.svg#gh-light-mode-only
   :width: 20
.. |rust-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/rust-dark.svg#gh-dark-mode-only
   :width: 20
.. |esp-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/esphome-light.svg#gh-light-mode-only
   :width: 20
.. |esp-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/esphome-dark.svg#gh-dark-mode-only
   :width: 20

Set startup defaults with ``idf.py menuconfig`` under *OpenMAC Network & Mesh Configuration*, or switch modes at runtime over the serial console CLI (``mode``, ``sta``, ``connect``, ``ap``, ``scan``, ``chan``, ``mesh``, ``ping``, ``csi``) and ``esp_wifi`` APIs.

.. list-table::
   :header-rows: 1
   :widths: 34 10 18 38

   * - Option
     - Type
     - Default
     - Purpose
   * - |wifi-l| |wifi-d| ``CONFIG_OPENMAC_DEFAULT_MODE``
     - choice
     - Mesh
     - Selects boot mode: Mesh, STA, AP, or AP+STA.
   * - |signal-l| |signal-d| ``CONFIG_OPENMAC_MESH_CHANNEL``
     - int
     - ``1``
     - Startup 2.4 GHz primary channel (1 to 13).
   * - |pulse-l| |pulse-d| ``CONFIG_OPENMAC_HT_ENABLE``
     - bool
     - ``y``
     - Enables 802.11n HT20, MCS0 to MCS7 rate control, and HT IEs.
   * - |pulse-l| |pulse-d| ``CONFIG_OPENMAC_HT40_ENABLE``
     - bool
     - ``n``
     - Enables 40 MHz HT40 channel width when supported by the peer.
   * - |sliders-l| |sliders-d| ``CONFIG_OPENMAC_AMPDU_ENABLE``
     - bool
     - ``y``
     - Enables TX A-MPDU aggregation and RX Block Ack reordering.
   * - |lock-l| |lock-d| ``CONFIG_OPENMAC_HW_CRYPTO_ENABLE``
     - bool
     - ``y``
     - Enables hardware CCMP-128 key slots for pairwise unicast STA and SoftAP data with software fallback. Mesh data frames always use software CCMP.
   * - |tag-l| |tag-d| ``CONFIG_OPENMAC_MESH_ID``
     - string
     - ``openmac-mesh``
     - 802.11s Mesh ID advertised in beacons and matched on peering.
   * - |key-l| |key-d| ``CONFIG_OPENMAC_MESH_PASSPHRASE``
     - string
     - ``openmac-test-mesh``
     - Pre-shared SAE passphrase for encrypted 802.11s peering.
   * - |shield-l| |shield-d| ``CONFIG_OPENMAC_MESH_PMF_ENABLE``
     - bool
     - ``y``
     - Negotiates Management Frame Protection with CCMP-128 and BIP-CMAC-128.
   * - |sliders-l| |sliders-d| ``CONFIG_OPENMAC_COEX_PTI_ENABLE``
     - bool
     - ``y`` (S3)
     - Programs hardware Packet Traffic Arbitration registers on ESP32-S3.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Test
----

Run both the Rust MAC simulation suite and the C host suite (ASan and UBSan enabled):

.. code-block:: sh

   # Rust MAC unit and simulation tests
   IDF_PATH=/path/to/esp-idf cargo test --manifest-path components/80211_mac_rust/rust_crate/Cargo.toml

   # C host unit tests (test_coex_pti, test_phy_s3, test_phy_esp32, test_hardware_mmio, test_esp_wifi_shim, test_csi_aqci, test_ota_server)
   cmake -S tests/host -B build_host -DIDF_PATH="$IDF_PATH"
   cmake --build build_host -j
   ctest --test-dir build_host --output-on-failure

.. raw:: html

   <details><summary><b>OpenWrt 802.11s peer configuration</b></summary>

Configure a 2.4 GHz ``mac80211`` mesh interface on OpenWrt (``wpad-mesh-mbedtls`` or ``wpad-mesh-openssl``):

.. code-block:: sh

   uci set wireless.radio1.channel='1'
   uci set wireless.radio1.htmode='HT20'

   uci set wireless.mesh2g='wifi-iface'
   uci set wireless.mesh2g.device='radio1'
   uci set wireless.mesh2g.ifname='mesh2g'
   uci set wireless.mesh2g.network='openmac'
   uci set wireless.mesh2g.mode='mesh'
   uci set wireless.mesh2g.mesh_id='openmac-mesh'
   uci set wireless.mesh2g.encryption='sae'
   uci set wireless.mesh2g.key='replace-with-your-passphrase'
   uci set wireless.mesh2g.ieee80211w='1'
   uci set wireless.mesh2g.mesh_fwding='1'

   uci set network.openmac='interface'
   uci set network.openmac.proto='static'
   uci set network.openmac.ipaddr='192.168.10.1'
   uci set network.openmac.netmask='255.255.255.0'

   uci set dhcp.openmac='dhcp'
   uci set dhcp.openmac.interface='openmac'
   uci set dhcp.openmac.start='100'
   uci set dhcp.openmac.limit='100'
   uci set dhcp.openmac.leasetime='12h'
   uci set dhcp.openmac.dhcpv4='server'

   uci commit wireless
   uci commit network
   uci commit dhcp
   wifi reload

Check established peers and DHCP leases on the router:

.. code-block:: sh

   iw dev mesh2g station dump | grep -E '^Station|mesh plink|authorized|MFP'
   cat /tmp/dhcp.leases

.. raw:: html

   </details>

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Layout
------

.. |router-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/router-light.svg#gh-light-mode-only
   :width: 20
.. |router-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/router-dark.svg#gh-dark-mode-only
   :width: 20
.. |check-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/check-light.svg#gh-light-mode-only
   :width: 20
.. |check-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/check-dark.svg#gh-dark-mode-only
   :width: 20
.. |file-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/file-light.svg#gh-light-mode-only
   :width: 20
.. |file-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/file-dark.svg#gh-dark-mode-only
   :width: 20

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Path
     - Contents
   * - |rust-l| |rust-d| ``components/80211_mac_rust/``
     - Complete Rust 802.11 MAC (STA, AP, AP+STA, 802.11s mesh, SAE/AMPE/RSNA, rate control, A-MPDU/BA), C–Rust FFI, and MbedTLS crypto FFI.
   * - |signal-l| |signal-d| ``components/esp_phy/``
     - Open-source PHY implementations for ``esp32s3`` (including ``phy_s3_rx_gain.c``) and ``esp32`` with mask ROM bindings.
   * - |wifi-l| |wifi-d| ``components/esp_wifi/``
     - Clean-room ``esp_wifi`` and ``esp_netif`` compatibility layer for standalone apps and ESPHome.
   * - |router-l| |router-d| ``main/``
     - MAC/WDEV bring-up (``hwinit.c``), DMA/TX/RX/crypto driver (``hardware.c``), PTI coex (``coex*.c``), CSI capture (``csi.c``), ``AQCI`` v1.1 streamer (``aquila_stream.c``), A/B HTTP OTA (``ota_server.c``), netif glue, and serial CLI.
   * - |sliders-l| |sliders-d| ``tools/ota_flash.py``
     - Host CLI for SHA-256 verified A/B OTA updates, status queries, and remote commands (direct or via SSH jump host).
   * - |esp-l| |esp-d| ``esphome/``
     - ESPHome ``esp-idf`` configs referencing ``openmac_wifi`` in ``belikh/esphome-components``.
   * - |check-l| |check-d| ``tests/host/``
     - Host CMake test suite running PHY, coex, hardware MMIO, and ``esp_wifi`` shim tests under ASan and UBSan.
   * - |topology-l| |topology-d| ``docs-src/``, ``docs/``
     - Project documentation built with ``jupiter-docs`` and published to ``docs.jupiter.au``.
   * - |file-l| |file-d| ``license/BLOB_AUDIT.md``
     - Inventory of removed proprietary archives, mask ROM bindings, and open-source replacements.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Licence
-------

Original project code is under the MIT licence; see `license/LICENSE.md <license/LICENSE.md>`_. Clean-room ``esp_wifi`` wrappers and retained Espressif component headers keep their Apache-2.0 notices in `license/LICENSE.esp32-wifi-lib.txt <license/LICENSE.esp32-wifi-lib.txt>`_, and `license/BLOB_AUDIT.md <license/BLOB_AUDIT.md>`_ records every removed binary archive.

Full guides and reference pages live in `docs/index.md <docs/index.md>`_ and on `docs.jupiter.au <https://docs.jupiter.au/esp32-open-mac/>`_. Upstream hardware documentation comes from `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`__ and the `open-source ESP32 Wi-Fi MAC write-up <https://zeus.ugent.be/blog/23-24/open-source-esp32-wifi-mac/>`_.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

.. raw:: html

   <p align="right"><sub>jupiter.au</sub></p>
