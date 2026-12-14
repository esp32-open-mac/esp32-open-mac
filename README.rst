.. raw:: html

   <p align="right">
     <picture>
       <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-dark.svg">
       <img alt="jupiter.au" src="https://raw.githubusercontent.com/belikh/design/latest/packages/graphics/logo/jupiter-logo-light.svg" width="260">
     </picture>
   </p>

   <h1>esp32-open-mac</h1>

.. meta::
   :description: Blob-free open-source Wi-Fi MAC and encrypted IEEE 802.11s SAE mesh firmware for the ESP32-S3.

Open-source Wi-Fi MAC and encrypted IEEE 802.11s mesh firmware for the ESP32-S3 with zero proprietary binary blobs. It forks `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`_ and replaces the vendored ``esp_phy`` and ``esp_wifi`` static archives with open C code patched onto the ESP32-S3 mask ROM.

Two ESP32-S3 boards run SAE peering, AMPE AES-SIV key exchange, CCMP-128 data frames, PMF, HWMP routing and DHCP against an OpenWrt ``mac80211`` and ``wpa_supplicant`` mesh router. Unicast data currently transmits at a fixed 6 Mbps legacy OFDM rate, without rate control or A-MPDU aggregation.

`Build and flash`_ · `Configuration`_ · `Test`_ · `Layout`_ · `Licence`_

.. raw:: html

   <table>
     <tr align="left"><th>Warning</th></tr>
     <tr><td>

Only the ``esp32s3`` target builds blob-free (``CONFIG_APP_NO_BLOBS=y``). Configuring for plain ``esp32`` stops with a CMake error because its vendored ``libphy.a``, ``librtc.a`` and ``libpp.a`` archives were removed. Change ``CONFIG_OPENMAC_MESH_PASSPHRASE`` from ``openmac-test-mesh`` before you deploy hardware outside a test bench.

.. raw:: html

   </td></tr>
   </table>

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Build and flash
---------------

You need ESP-IDF v5.5.2 and an ESP32-S3 board connected over USB-Serial/JTAG. No Rust toolchain is required because ``sdkconfig.defaults`` selects the C MAC backend (``CONFIG_OPENMAC_MAC_BACKEND_C=y``).

.. code-block:: sh

   source "$IDF_PATH/export.sh"
   idf.py set-target esp32s3
   idf.py build
   idf.py -p /dev/ttyACM0 flash monitor

On boot the console prints the open PHY version and peer state:

.. code-block:: text

   I (312) main: esp32-open-mac starting (PHY version: 711,open-s3)
   I (485) openmac_mesh: 802.11s mesh MAC started (id='openmac-mesh', ch=1, sae=1, h2e=1, pmf=1, ...)
   I (1920) openmac_mesh: Mesh peer ... ESTAB (peers=1)

Check the linker map to confirm no proprietary Espressif archives linked into the image:

.. code-block:: sh

   grep -E 'lib(phy|rtc|pp|net80211|core|coexist|mesh|smartconfig|espnow|btbb|btdm_app)\.a' build/esp32-open-mac.map

The command produces no output on a clean build.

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
.. |signal-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-light.svg#gh-light-mode-only
   :width: 20
.. |signal-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/signal-dark.svg#gh-dark-mode-only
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

Set options with ``idf.py menuconfig`` under *OpenMAC Network & Mesh Configuration* and *OpenMAC 802.11s Mesh Configuration*, or pass a defaults overlay with ``-D SDKCONFIG_DEFAULTS``.

.. list-table::
   :header-rows: 1
   :widths: 34 10 18 38

   * - Option
     - Type
     - Default
     - Purpose
   * - |tag-l| |tag-d| ``CONFIG_OPENMAC_MESH_ID``
     - string
     - ``openmac-mesh``
     - 802.11s Mesh ID advertised in beacons and matched on peer discovery.
   * - |signal-l| |signal-d| ``CONFIG_OPENMAC_MESH_CHANNEL``
     - int
     - ``1``
     - 2.4 GHz channel (1 to 13) configured at startup.
   * - |lock-l| |lock-d| ``CONFIG_OPENMAC_MESH_SAE_ENABLE``
     - bool
     - ``y``
     - Enables SAE Group 19 authentication, AMPE AES-SIV and CCMP-128.
   * - |key-l| |key-d| ``CONFIG_OPENMAC_MESH_PASSPHRASE``
     - string
     - ``openmac-test-mesh``
     - Pre-shared SAE passphrase for mesh peering.
   * - |shield-l| |shield-d| ``CONFIG_OPENMAC_MESH_PMF_ENABLE``
     - bool
     - ``y``
     - Negotiates Management Frame Protection with CCMP-128 and MGTK/IGTK.
   * - |wifi-l| |wifi-d| ``CONFIG_OPENMAC_MESH_DHCP``
     - choice
     - static IP
     - Switches ``openmac_mesh`` from static ``192.168.10.2/24`` to a DHCP client.
   * - |pulse-l| |pulse-d| ``CONFIG_OPENMAC_MESH_PING_TARGET``
     - string
     - empty
     - Optional IPv4 address pinged automatically after the node gets an IP.
   * - |sliders-l| |sliders-d| ``CONFIG_OPENMAC_COEX_PTI_ENABLE``
     - bool
     - ``y``
     - Enables ESP32-S3 hardware Packet Traffic Arbitration (PTI) registers.

To build one shared DHCP image for multiple boards, pass a defaults overlay:

.. code-block:: sh

   cat > sdkconfig.mesh_dhcp <<'EOF'
   CONFIG_OPENMAC_MESH_DHCP=y
   CONFIG_OPENMAC_MESH_PING_TARGET="192.168.10.1"
   EOF

   idf.py -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32s3;sdkconfig.mesh_dhcp" build

Each node registers a hostname derived from the last two octets of its MAC address (``esp32-openmac-<4hex>``).

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Test
----

Run the host test suite with AddressSanitizer and UndefinedBehaviorSanitizer enabled. The suite compiles the mesh protocol engine, coexistence PTI logic and ESP32-S3 PHY helpers against the MbedTLS sources inside ``$IDF_PATH``:

.. code-block:: sh

   cmake -S tests/host -B build_host -DIDF_PATH="$IDF_PATH"
   cmake --build build_host
   ctest --test-dir build_host --output-on-failure

All eight suites print ``100% tests passed out of 8``: ``test_mesh_frame``, ``test_sae_crypto``, ``test_mesh_peering``, ``test_mesh_hwmp``, ``test_mesh_fwd``, ``test_challenger_regression``, ``test_coex_pti`` and ``test_phy_s3``.

.. raw:: html

   <details><summary><b>OpenWrt 802.11s peer configuration</b></summary>

Configure a 2.4 GHz ``mac80211`` mesh interface on OpenWrt (tested on an MT7622 router running OpenWrt 25.12-SNAPSHOT with ``wpad-mesh-mbedtls`` or ``wpad-mesh-openssl``):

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

.. |topology-l| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-light.svg#gh-light-mode-only
   :width: 20
.. |topology-d| image:: https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/icon/topology-dark.svg#gh-dark-mode-only
   :width: 20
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
   :widths: 32 68

   * - Path
     - Contents
   * - |topology-l| |topology-d| ``components/openmac_mesh/``
     - IEEE 802.11s engine: framing, SAE Group 19 (H2E and Hunting-and-Pecking), AMPE AES-SIV, CCMP-128, PMF, HWMP and 3/4-address forwarding.
   * - |signal-l| |signal-d| ``components/esp_phy/src/esp32s3/``
     - Open-source ESP32-S3 PHY implementation: I2C register access, RFPLL channel tuning, calibration and mask ROM patch registration.
   * - |wifi-l| |wifi-d| ``main/hwinit.c``, ``main/hardware.c``
     - ESP32-S3 Wi-Fi MAC bring-up, TX/RX DMA rings, hardware MAC filters and channel switching.
   * - |sliders-l| |sliders-d| ``main/coex.c``, ``main/coex_pti.c``
     - Hardware PTI coexistence driver for RX, auto-ACK and per-frame TX arbitration.
   * - |router-l| |router-d| ``main/mac.c``, ``main/main.c``
     - Custom ``esp_netif`` driver, static and DHCP IPv4 setup, IP event handling and optional ICMP self-test.
   * - |check-l| |check-d| ``tests/host/``
     - Host CMake test suite and ESP-IDF stubs running eight test binaries under ASan and UBSan.
   * - |file-l| |file-d| ``license/BLOB_AUDIT.md``
     - Full inventory of deleted proprietary archives, mask ROM symbols and retained Apache-2.0 files.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

Licence
-------

Original project code is under the MIT licence; see `license/LICENSE.md <license/LICENSE.md>`_. Retained Espressif component headers and minimal wrappers keep their Apache-2.0 licence notices in `license/LICENSE.esp32-wifi-lib.txt <license/LICENSE.esp32-wifi-lib.txt>`_, and `license/BLOB_AUDIT.md <license/BLOB_AUDIT.md>`_ records every removed binary archive.

Upstream hardware documentation and the initial ESP32 driver come from `esp32-open-mac/esp32-open-mac <https://github.com/esp32-open-mac/esp32-open-mac>`_ and the `open-source ESP32 Wi-Fi MAC write-up <https://zeus.ugent.be/blog/23-24/open-source-esp32-wifi-mac/>`_.

|

.. raw:: html

   <p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-dark.svg"><img alt="" src="https://raw.githubusercontent.com/belikh/design/latest/packages/github/graphics/rule/end-light.svg" width="50%"></picture></p>

|

.. raw:: html

   <p align="right"><sub>jupiter.au</sub></p>
