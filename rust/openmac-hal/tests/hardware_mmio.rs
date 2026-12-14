//! Host MMIO tests migrated verbatim from `tests/host/test_hardware_mmio.c`.

use std::ptr;
use std::sync::Mutex;

use openmac_hal::hardware::host_test;
use openmac_hal::hardware::platform::{host_reset_mock, HOST_MOCK};
use openmac_hal::hardware::*;
use openmac_hal::hwinit::*;
use openmac_hal::regs::*;
use openmac_idf_sys::{mmio, rtos};
use rust_crate::ffi::{
    dma_list_item, rs_chan_bw_t, rs_key_cipher_t, rs_operating_mode_t, rs_rx_hw_crypto_status_t,
    wifi_promiscuous_pkt_openmac_t,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn mmio_reset() {
    mmio::mock_reset();
    // Pre-seed S3 MAC clock/reset handshake bit (0x60033d14 bit 0)
    mmio::mock_set_reg(0x6003_3d14, 0x1);
}

#[test]
fn test_channel_and_bw_bounds() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    host_reset_mock(32, 100_000);
    host_test::reset_ht40_saved();

    unsafe {
        host_test::init_event_queue(32);

        // Invalid channels/BW combinations rejected before queueing
        openmac_hw_change_channel_ex(0, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(14, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(10, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(4, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(6, 99);
        assert_eq!(HOST_MOCK.lock().unwrap().queue.len(), 0);

        // Valid bounds: 20 MHz 1..13, 40_ABOVE 1..9, 40_BELOW 5..13
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_20 as u32);
        openmac_hw_change_channel_ex(1, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(9, rs_chan_bw_t::RS_BW_40_ABOVE as u32);
        openmac_hw_change_channel_ex(5, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        openmac_hw_change_channel_ex(13, rs_chan_bw_t::RS_BW_40_BELOW as u32);
        assert_eq!(HOST_MOCK.lock().unwrap().queue.len(), 6);

        let first = host_test::pop_event_queue().expect("first queued entry");
        assert_eq!(first.entry_type, HardwareQueueEntryType::ChangeChannel);
        assert_eq!(first.content.change_channel.channel, 1);
        while host_test::pop_event_queue().is_some() {}

        // Direct change_channel_to_ex mapping: RS_BW_40_BELOW -> 0xff (-1)
        change_channel_to_ex(6, rs_chan_bw_t::RS_BW_20);
        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.phy_set_chan_calls, 1);
            assert_eq!(st.phy_last_chan, 6);
            assert_eq!(st.phy_last_bw, 0x00);
        }
        assert_eq!(
            mmio::read32(WIFI_MAC_HT40_CTRL)
                & (WIFI_MAC_HT_MODE_BIT | WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
            WIFI_MAC_HT_MODE_BIT
        );

        change_channel_to_ex(9, rs_chan_bw_t::RS_BW_40_ABOVE);
        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.phy_last_chan, 9);
            assert_eq!(st.phy_last_bw, 0x01);
        }
        assert_eq!(
            mmio::read32(WIFI_MAC_HT40_CTRL) & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
            WIFI_MAC_HT40_EN_BIT
        );

        change_channel_to_ex(5, rs_chan_bw_t::RS_BW_40_BELOW);
        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.phy_last_chan, 5);
            assert_eq!(st.phy_last_bw, 0xff);
            assert_eq!(st.coex_last_chan, 5);
            assert!(st.agc_disable_calls >= 3 && st.agc_enable_calls >= 3);
        }
        assert_eq!(
            mmio::read32(WIFI_MAC_HT40_CTRL) & (WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT),
            WIFI_MAC_HT40_EN_BIT | WIFI_MAC_HT40_SEC_BELOW_BIT
        );

        change_channel_to_ex(13, rs_chan_bw_t::RS_BW_40_BELOW);
        {
            let st = HOST_MOCK.lock().unwrap();
            assert_eq!(st.phy_last_chan, 13);
            assert_eq!(st.phy_last_bw, 0xff);
        }
    }
}

#[test]
fn test_crypto_slots_and_rx_status() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        host_test::reset_crypto_state();

        let peer: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];

        assert!(!openmac_hw_crypto_set_key(
            16,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            255,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            ptr::null(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            ptr::null(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_TKIP,
            key.as_ptr(),
            true
        ));
        assert!(!openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_NONE,
            key.as_ptr(),
            true
        ));

        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        assert_eq!(
            openmac_hw_get_operating_mode(),
            rs_operating_mode_t::RS_MODE_STA
        );

        assert!(openmac_hw_crypto_set_key(
            0,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            true
        ));
        assert!(openmac_hw_crypto_set_key(
            15,
            peer.as_ptr(),
            rs_key_cipher_t::RS_KEY_CIPHER_CCMP_128,
            key.as_ptr(),
            false
        ));
        assert_eq!(mmio::read32(WIFI_CRYPTO_CTRL_REG), (1 << 0) | (1 << 15));
        assert_eq!(mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE), 0x3322_1102);
        assert_eq!(
            mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 0x04) & 0x0113_ffff,
            0x44 | (0x55 << 8) | (3 << 16) | (1 << 20) | (1 << 24)
        );
        assert_eq!(mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 0x08), 0x0302_0100);
        assert_eq!(mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 0x14), 0x0f0e_0d0c);

        // Switching to MESH gates off HW RX crypto; switching back restores it
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH);
        assert_eq!(mmio::read32(WIFI_CRYPTO_CTRL_REG), 0);
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        assert_eq!(mmio::read32(WIFI_CRYPTO_CTRL_REG), (1 << 0) | (1 << 15));

        // RX HW crypto status mapping
        let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 48];
        let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
        let mut item: dma_list_item = std::mem::zeroed();
        item.packet = pkt;
        (*pkt).rx_ctrl.set_sig_len(36);
        let pl = (*pkt).payload.as_mut_ptr();
        *pl.add(0) = 0x08;
        *pl.add(1) = 0x42;
        *pl.add(4) = 0x02;
        ptr::copy_nonoverlapping(peer.as_ptr(), pl.add(10), 6);

        (*pkt).rx_ctrl.set_rx_state(0);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_OK
        );

        (*pkt).rx_ctrl.set_rx_state(0x40);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS
        );
        (*pkt).rx_ctrl.set_rx_state(0x05);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_KEY_MISS
        );

        (*pkt).rx_ctrl.set_rx_state(0x41);
        assert_eq!(
            openmac_hw_dma_get_hw_crypto_status(&item),
            rs_rx_hw_crypto_status_t::RS_RX_CRYPTO_HW_MIC_ERR
        );

        // Clear keys and verify bounds check on clear
        openmac_hw_crypto_clear_key(16);
        openmac_hw_crypto_clear_key(0);
        assert_eq!(mmio::read32(WIFI_CRYPTO_KEY_TABLE_BASE + 0x08), 0);
        assert_eq!(mmio::read32(WIFI_CRYPTO_CTRL_REG), 1 << 15);
        openmac_hw_crypto_clear_key(15);
        assert_eq!(mmio::read32(WIFI_CRYPTO_CTRL_REG), 0);
    }
}

#[test]
fn test_ba_rx_setup_and_teardown() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        host_test::reset_ba_state();

        let peer: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        assert!(!openmac_hw_ba_rx_setup(ptr::null(), 0, 10, 8));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 8, 10, 8));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 0, 10, 0));
        assert!(!openmac_hw_ba_rx_setup(peer.as_ptr(), 0, 10, 65));

        assert!(openmac_hw_ba_rx_setup(peer.as_ptr(), 3, 0x123, 8));
        assert_eq!(host_test::ba_rx_active_count(), 1);
        assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (8 << 8) | 126);
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x18), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x34), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_TABLE_BASE + 0x50), 0);

        for i in 1..(HW_BA_RX_MAX_SESSIONS as u8) {
            let p = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, i + 1];
            assert!(openmac_hw_ba_rx_setup(p.as_ptr(), i & 7, i as u16, 16));
        }
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (16 << 8) | 126);
        let extra = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xfe];
        assert!(!openmac_hw_ba_rx_setup(extra.as_ptr(), 0, 1, 8));

        // Updating an existing session succeeds even when full; win_size 64 clamps hw window to 63
        assert!(openmac_hw_ba_rx_setup(peer.as_ptr(), 3, 0x456, 64));
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);
        let s0 = host_test::ba_rx_session(0);
        assert_eq!(s0.ssn, 0x456);
        assert_eq!(s0.win_size, 64);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);

        openmac_hw_ba_rx_teardown(peer.as_ptr(), 3);
        assert_eq!(
            host_test::ba_rx_active_count(),
            (HW_BA_RX_MAX_SESSIONS - 1) as u8
        );
        assert!(openmac_hw_ba_rx_setup(extra.as_ptr(), 0, 1, 8));
        assert_eq!(host_test::ba_rx_active_count(), HW_BA_RX_MAX_SESSIONS as u8);

        openmac_hw_ba_rx_teardown(extra.as_ptr(), 0);
        for i in 1..(HW_BA_RX_MAX_SESSIONS as u8) {
            let p = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, i + 1];
            openmac_hw_ba_rx_teardown(p.as_ptr(), i & 7);
        }
        assert_eq!(host_test::ba_rx_active_count(), 0);
        assert_ne!(mmio::read32(WIFI_MAC_RX_AGG_CTRL) & (1 << 27), 0);
        assert_eq!(mmio::read32(WIFI_MAC_BA_WIN_CFG), (63 << 8) | 126);
    }
}

#[test]
fn test_operating_mode_and_rx_filter_accept() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    unsafe {
        let mac1: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x01];
        let mac2: [u8; 6] = [0x02, 0x10, 0x20, 0x30, 0x40, 0x02];
        let other: [u8; 6] = [0x02, 0x99, 0x99, 0x99, 0x99, 0x99];
        let bcast: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        iface_1_mac_addr = mac1;
        iface_2_mac_addr = mac2;

        let mut pkt_buf = [0u8; std::mem::size_of::<wifi_promiscuous_pkt_openmac_t>() + 64];
        let pkt = pkt_buf.as_mut_ptr() as *mut wifi_promiscuous_pkt_openmac_t;
        let pl = (*pkt).payload.as_mut_ptr();

        assert!(!should_accept_rx_frame(ptr::null()));
        (*pkt).rx_ctrl.set_sig_len(20);
        assert!(!should_accept_rx_frame(pkt));

        // Control BAR (0x84) & BA (0x94) pass through
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        (*pkt).rx_ctrl.set_sig_len(24);
        *pl.add(0) = 0x84;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        *pl.add(0) = 0x94;
        assert!(should_accept_rx_frame(pkt));

        // Other control frames (ACK 0xD4) or multicast BAR rejected
        *pl.add(0) = 0xd4;
        assert!(!should_accept_rx_frame(pkt));
        *pl.add(0) = 0x84;
        ptr::copy_nonoverlapping(bcast.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));

        // APSTA accepts BAR/BA addressed to iface_2_mac_addr, STA rejects iface_2
        ptr::copy_nonoverlapping(mac2.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_APSTA);
        assert!(should_accept_rx_frame(pkt));

        // Mesh mode accepts 4-addr unicast data & 3/4-addr multicast, rejects 3-addr unicast
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_MESH);
        mmio::set_bits32(WIFI_RX_SNIFFER_CTRL, (1 << 15) | 0xe0);
        assert_ne!(mmio::read32(WIFI_RX_SNIFFER_CTRL) & (1 << 15), 0);

        (*pkt).rx_ctrl.set_sig_len(40);
        *pl.add(0) = 0x08;
        *pl.add(1) = 0x03;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        *pl.add(1) = 0x02;
        assert!(!should_accept_rx_frame(pkt));

        ptr::copy_nonoverlapping(bcast.as_ptr(), pl.add(4), 6);
        assert!(should_accept_rx_frame(pkt));

        ptr::copy_nonoverlapping(other.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));

        // Switching out of MESH clears sniffer bits and rejects 4-addr data
        openmac_hw_set_operating_mode(rs_operating_mode_t::RS_MODE_STA);
        assert_eq!(mmio::read32(WIFI_RX_SNIFFER_CTRL) & ((1 << 15) | 0xe0), 0);
        *pl.add(1) = 0x03;
        ptr::copy_nonoverlapping(mac1.as_ptr(), pl.add(4), 6);
        assert!(!should_accept_rx_frame(pkt));
        *pl.add(1) = 0x02;
        assert!(should_accept_rx_frame(pkt));

        // Exercise housekeeping paths safely
        setup_interrupt();
        recover_rx_chain();
        handle_rx_messages();
        process_tx_complete();
        reclaim_tx_errors_and_timeouts(false);
    }
}

#[test]
fn test_hwinit_s3_and_esp32() {
    let _guard = TEST_LOCK.lock().unwrap();
    mmio_reset();
    rtos::mock_set_time_us(0x1234_5678);
    unsafe {
        hwinit();

        assert_eq!(mmio::read32(0x6003_3c34), 0x19a8_79e0);
        assert_eq!(mmio::read32(0x6003_3120), 0x23006);
        assert_eq!(mmio::read32(0x6003_316c), 0xff);
        assert_eq!(mmio::read32(0x6003_3800), 0);
        assert_eq!(mmio::read32(0x6003_3840), 0);
        assert_eq!(mmio::read32(0x6003_3c64) & 0xfff0_0000, 0x3fc0_0000);
        assert_eq!(mmio::read32(0x6003_5010), 0x1234_5678);

        hal_mac_tsf_reset_openmac(1);
        assert_eq!(mmio::read32(0x6003_5010), 0);
        assert_ne!(mmio::read32(0x6003_5028) & (1 << 31), 0);

        // Legacy ESP32 hal_init_esp32(), ic_enable_rx_esp32(), and TSF reset
        mmio_reset();
        mmio::write32(0x3ff7_3800, 0xdead_beef);
        mmio::write32(0x3ff7_3840, 0xffff_ffff);
        hal_init_esp32();
        ic_enable_rx_esp32();
        hal_mac_tsf_reset_esp32(0);

        assert_eq!(mmio::read32(0x3ff7_3c44), 0x19a8_79e0);
        assert_eq!(mmio::read32(0x3ff7_3120), 0x23006);
        assert_eq!(mmio::read32(0x3ff7_316c), 0xff);
        assert_eq!(mmio::read32(0x3ff7_3800), 0);
        assert_eq!(mmio::read32(0x3ff7_3840), 0);
        assert_ne!(mmio::read32(0x3ff7_3084) & 0x8000_0000, 0);
        assert_eq!(mmio::read32(0x3ff7_5010), 0x1234_5678);

        hal_mac_tsf_reset_esp32(1);
        assert_eq!(mmio::read32(0x3ff7_5010), 0);
        assert_ne!(mmio::read32(0x3ff7_5028) & (1 << 31), 0);
    }
}
