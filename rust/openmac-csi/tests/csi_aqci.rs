//! Host unit tests migrated verbatim from `tests/host/test_csi_aqci.c`.

use openmac_csi::*;

fn put_le16(p: &mut [u8], v: u16) {
    p[..2].copy_from_slice(&v.to_le_bytes());
}
fn put_le32(p: &mut [u8], v: u32) {
    p[..4].copy_from_slice(&v.to_le_bytes());
}
fn get_le16(p: &[u8]) -> u16 {
    u16::from_le_bytes([p[0], p[1]])
}
fn get_le32(p: &[u8]) -> u32 {
    u32::from_le_bytes([p[0], p[1], p[2], p[3]])
}
fn get_le64(p: &[u8]) -> u64 {
    u64::from_le_bytes([p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]])
}

#[test]
fn csi_len_align_and_errata() {
    assert_eq!(openmac_csi_len_align(0), 0);
    assert_eq!(openmac_csi_len_align(1), 4);
    assert_eq!(openmac_csi_len_align(3), 4);
    assert_eq!(openmac_csi_len_align(4), 4);
    assert_eq!(openmac_csi_len_align(128), 128);
    assert_eq!(openmac_csi_len_align(130), 132);
    assert_eq!(openmac_csi_len_align(256), 256);
    assert_eq!(openmac_csi_len_align(384), 384);
    assert_eq!(openmac_csi_len_align(640), 640);

    let words = [0u32; OPENMAC_CSI_RX_CTRL_WORDS];
    assert!(!openmac_csi_check_first_word_invalid(words.as_ptr()));
}

#[test]
fn csi_cfo_extraction() {
    let mut words = [0u32; OPENMAC_CSI_RX_CTRL_WORDS];
    unsafe {
        words[0] = 1 << 14;
        words[4] = 13 << 10;
        assert_eq!(openmac_csi_extract_cfo_hz(words.as_ptr()), 16000);

        words[0] = 11 << 8;
        words[4] = 0x3f3 << 10;
        assert_eq!(openmac_csi_extract_cfo_hz(words.as_ptr()), -16000);

        words[0] = 1 << 8;
        words[4] = 48;
        assert_eq!(openmac_csi_extract_cfo_hz(words.as_ptr()), 1000);

        words[4] = (-48i16) as u16 as u32;
        assert_eq!(openmac_csi_extract_cfo_hz(words.as_ptr()), -1000);
    }
}

#[test]
fn csi_dma_extract_and_compact() {
    let mut dma = [0u8; 44 + 132 + 4 + 32];
    put_le32(&mut dma[0..], ((-47i8) as u8 as u32) | (1 << 14));
    put_le32(&mut dma[4..], 7 | (1 << 7) | (1 << 31));
    put_le32(&mut dma[8..], (7 << 16) | (1 << 20));
    put_le32(&mut dma[12..], 0x1234_5678);
    put_le32(&mut dma[16..], 26 << 10);
    put_le32(&mut dma[20..], (-95i8) as u8 as u32);
    put_le32(&mut dma[28..], 130 << 8);

    for i in 0..130usize {
        dma[44 + i] = ((i as i32 - 64) as i8) as u8;
    }
    put_le32(&mut dma[176..], 32);

    let rx_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let tx_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    dma[180] = 0x08;
    dma[184..190].copy_from_slice(&rx_mac);
    dma[190..196].copy_from_slice(&tx_mac);
    put_le16(&mut dma[202..], 0x1230);
    dma[211] = 0x5a;

    let mut pkt = openmac_csi_packet_t::zeroed();
    let mut new_len = 0u16;
    let ok = unsafe {
        openmac_csi_extract_from_dma_buf(dma.as_mut_ptr(), dma.len() as u16, &mut new_len, &mut pkt)
    };
    assert!(ok);
    assert_eq!(new_len, 48 + 32);
    assert_eq!(pkt.csi_len, 130);
    assert_eq!(pkt.rssi, -47);
    assert_eq!(pkt.noise_floor, -95);
    assert_eq!(pkt.sig_mode, 1);
    assert_eq!(pkt.mcs, 7);
    assert!(pkt.cwb);
    assert_eq!(pkt.bandwidth_mhz, 40);
    assert_eq!(pkt.channel, 7);
    assert_eq!(pkt.secondary_channel, 1);
    assert_eq!(pkt.hw_timestamp_us, 0x1234_5678);
    assert_eq!(pkt.cfo_hz, 32000);
    assert!(!pkt.first_word_invalid);
    assert_eq!(pkt.frame_ctrl0, 0x08);
    assert_eq!(pkt.rx_seq, 0x1230);
    assert_eq!(pkt.rx_mac, rx_mac);
    assert_eq!(pkt.tx_mac, tx_mac);
    assert_eq!(
        pkt.phy_flags,
        OPENMAC_PHY_FLAG_HT
            | OPENMAC_PHY_FLAG_SECONDARY_PRESENT
            | OPENMAC_PHY_FLAG_SHORT_GI
            | OPENMAC_PHY_FLAG_SOUNDING_NDP
    );
    for i in 0..130usize {
        assert_eq!(pkt.csi_buf[i], (i as i32 - 64) as i8);
    }

    assert_eq!(get_le32(&dma[44..]), 32);
    assert_eq!(dma[48], 0x08);
    assert_eq!(&dma[52..58], &rx_mac);
    assert_eq!(&dma[58..64], &tx_mac);
    assert_eq!(dma[48 + 31], 0x5a);

    let mut trunc = [0u8; 64];
    put_le32(&mut trunc[28..], 256 << 8);
    let mut trunc_len = trunc.len() as u16;
    assert!(!unsafe {
        openmac_csi_extract_from_dma_buf(
            trunc.as_mut_ptr(),
            trunc.len() as u16,
            &mut trunc_len,
            &mut pkt,
        )
    });
    assert_eq!(trunc_len, 64);
}

#[test]
fn aquila_slice_selection() {
    let mut pkt = openmac_csi_packet_t::zeroed();
    for i in 0..384usize {
        pkt.csi_buf[i] = (i & 0x7f) as i8;
    }

    let mut iq: *const i8 = core::ptr::null();
    let mut n_sc = 0u16;
    let mut sc_off = 0i16;
    let mut bw = 0u8;

    unsafe {
        pkt.sig_mode = 1;
        pkt.cwb = true;
        pkt.csi_len = 384;
        aquila_select_csi_slice(&pkt, &mut iq, &mut n_sc, &mut sc_off, &mut bw);
        assert_eq!(iq, pkt.csi_buf.as_ptr().add(128));
        assert_eq!((n_sc, sc_off, bw), (128, -64, 40));

        pkt.cwb = false;
        pkt.csi_len = 256;
        aquila_select_csi_slice(&pkt, &mut iq, &mut n_sc, &mut sc_off, &mut bw);
        assert_eq!(iq, pkt.csi_buf.as_ptr().add(128));
        assert_eq!((n_sc, sc_off, bw), (64, -32, 20));

        pkt.sig_mode = 0;
        pkt.csi_len = 128;
        aquila_select_csi_slice(&pkt, &mut iq, &mut n_sc, &mut sc_off, &mut bw);
        assert_eq!(iq, pkt.csi_buf.as_ptr());
        assert_eq!((n_sc, sc_off, bw), (64, -32, 20));
    }
}

#[test]
fn aqci_v11_wire_layout() {
    let mut iq_data = [0i8; 256];
    for i in 0..256usize {
        iq_data[i] = if i % 2 == 0 {
            (i as i32 / 2 - 64) as i8
        } else {
            (63 - i as i32 / 2) as i8
        };
    }

    let mut frame = aquila_aqci_v11_frame_t {
        node_id: 0x1234,
        boot_epoch: 3,
        sequence: 0x0102_0304_0506_0708,
        device_time_us: 0x1122_3344_5566_7788,
        band: AQCI_BAND_2G4,
        channel: 7,
        bandwidth_mhz: 40,
        subcarrier_offset: -64,
        n_subcarriers: 128,
        rssi_dbm: -42,
        noise_floor_dbm: -95,
        phy_flags: OPENMAC_PHY_FLAG_HT | OPENMAC_PHY_FLAG_SECONDARY_PRESENT,
        first_word_invalid: false,
        loop_ccw: true,
        i_q: iq_data.as_ptr(),
        tx_node_id: 0xabcd,
        rx_gain_db_q4: 640,
        cfo_hz: -12308,
        relay_turnaround_us: 412,
        sweep_id: 9,
    };

    let mut wire = [0u8; AQCI_PREFIX_LEN + 256 + AQCI_DIRECTED_TRAILER_LEN];
    let len = unsafe { aquila_encode_aqci_v11(&frame, wire.as_mut_ptr(), wire.len()) };
    assert_eq!(len, 44 + 256 + 16);
    assert_eq!(&wire[0..4], b"AQCI");
    assert_eq!((wire[4], wire[5], wire[6], wire[7]), (1, 1, 1, 1));
    assert_eq!(get_le16(&wire[8..]), 0x1234);
    assert_eq!(get_le16(&wire[10..]), 28 + 256);
    assert_eq!((wire[12], wire[13], wire[14], wire[15]), (0, 7, 40, 0x02));
    assert_eq!(get_le64(&wire[16..]), 0x0102_0304_0506_0708);
    assert_eq!(get_le64(&wire[24..]), 0x1122_3344_5566_7788);
    assert_eq!(get_le16(&wire[32..]), 3);
    assert_eq!(get_le16(&wire[34..]) as i16, -64);
    assert_eq!(get_le16(&wire[36..]), 128);
    assert_eq!(wire[38] as i8, -42);
    assert_eq!(wire[39] as i8, -95);
    assert_eq!(
        get_le16(&wire[40..]),
        OPENMAC_PHY_FLAG_HT | OPENMAC_PHY_FLAG_SECONDARY_PRESENT
    );
    assert_eq!(get_le16(&wire[42..]), 0);
    for i in 0..256usize {
        assert_eq!(wire[44 + i] as i8, iq_data[i]);
    }
    let tr = &wire[44 + 256..];
    assert_eq!(get_le16(&tr[0..]), 0xabcd);
    assert_eq!(get_le16(&tr[2..]) as i16, 640);
    assert_eq!(get_le32(&tr[4..]) as i32, -12308);
    assert_eq!(get_le32(&tr[8..]), 412);
    assert_eq!(get_le32(&tr[12..]), 9);

    assert_eq!(unsafe { aquila_encode_aqci_v11(&frame, wire.as_mut_ptr(), len - 1) }, 0);
    frame.n_subcarriers = 0;
    assert_eq!(unsafe { aquila_encode_aqci_v11(&frame, wire.as_mut_ptr(), wire.len()) }, 0);
}

#[test]
fn aquila_rate_limiter() {
    let mut rl = aquila_rate_limiter_t::default();
    unsafe {
        aquila_rl_init(&mut rl, 40_000, 15_000);
        assert!(aquila_rl_allow(&mut rl, 0x1111, 100_000));
        assert!(!aquila_rl_allow(&mut rl, 0x2222, 110_000));
        assert!(aquila_rl_allow(&mut rl, 0x2222, 115_000));
        assert!(!aquila_rl_allow(&mut rl, 0x1111, 135_000));
        assert!(aquila_rl_allow(&mut rl, 0x1111, 140_000));
        for i in 0..12u16 {
            assert!(aquila_rl_allow(&mut rl, 0x3000 + i, 200_000 + (i as i64) * 20_000));
        }
    }
}
