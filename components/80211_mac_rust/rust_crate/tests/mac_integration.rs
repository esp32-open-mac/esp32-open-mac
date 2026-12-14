use std::boxed::Box;
use std::mem::ManuallyDrop;
use std::vec::Vec;

use rust_crate::ampdu::TxBaState;
use rust_crate::crypto::{
    bip_cmac_128_sign, bip_cmac_128_verify, ccmp_decrypt_frame, ccmp_encrypt_frame, CryptoError,
    Key16, Key32, ReplayCounter, SaeContext, SecretBytes,
};
use rust_crate::ffi::sys;
use rust_crate::frame::{
    ccmp_parse_hdr, AssocReqFrame, AssocRespFrame, AuthFrame, BeaconFrame, BufWriter,
    ControlFrame, DeauthFrame, HtCapIe, HtOpIe, LlcSnap, MacHeader, MeshActionFrame, MeshControl,
    RsnIe, RsnxIe, SaeCommitFrame, SaeConfirmFrame, SecondaryChanOffset, SsidIe, SuppRatesIe,
    AKM_SAE, CAP_ESS, CAP_PRIVACY, ETHERTYPE_PAE, FC_TYPE_MGMT, MESH_CTRL_AE_NONE,
    QOS_MESH_CTRL_PRESENT, STATUS_ANTI_CLOGGING_TOKEN_REQ, STATUS_SUCCESS,
};
use rust_crate::mesh_hwmp::MeshRootMode;
use rust_crate::mesh_node::{MeshConfig, MeshNode};
use rust_crate::rate::{DEFAULT_LINK_FAIL_THRESHOLD, PHY_RATE_MCS0_LGI, PHY_RATE_MCS7_SGI};
use rust_crate::rsna::{ApRsna, ApRsnaOutput, GtkKey, IgtkKey, RsnaAkm, RsnaError, StaRsna};
use rust_crate::sta::{StaConfig, StaNode, StaState, WIFI_EVENT_SCAN_DONE};
use rust_crate::types::{
    AuthMode, ChannelBandwidth, KeyCipher, MacAddr, MacBackendIo, MacCommand, MacCommandKind,
    OpenMacConfig, OperatingMode, PeerKeyInfo, RxCryptoStatus, RxFrameMeta, TxFrameRequest,
    TxOutcome, BROADCAST_MAC, ZERO_MAC,
};
use rust_crate::MacRuntime;

#[derive(Clone)]
struct AirFrame {
    payload: Vec<u8>,
    flags: u8,
    crypto_key_slot: u8,
}

struct TestIo {
    sta_mac: MacAddr,
    ap_mac: MacAddr,
    mesh_mac: MacAddr,
    tx_queue: Vec<AirFrame>,
    rx_eth: Vec<(sys::rs_mac_interface_type_t, Vec<u8>)>,
    events: Vec<(i32, Vec<u8>)>,
    hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
    ba_rx: Vec<(MacAddr, u8)>,
    mode: OperatingMode,
    channel: u8,
    bw: ChannelBandwidth,
    channels_visited: Vec<u8>,
    iface_up: [bool; 5],
    allow_hw_crypto: bool,
    ampdu_batches: u32,
    seed: u64,
}

impl TestIo {
    fn new(sta_mac: MacAddr, ap_mac: MacAddr, mesh_mac: MacAddr, seed: u64) -> Self {
        Self {
            sta_mac,
            ap_mac,
            mesh_mac,
            tx_queue: Vec::new(),
            rx_eth: Vec::new(),
            events: Vec::new(),
            hw_keys: [None; 16],
            ba_rx: Vec::new(),
            mode: OperatingMode::Mesh,
            channel: 1,
            bw: ChannelBandwidth::Bw20,
            channels_visited: Vec::new(),
            iface_up: [false; 5],
            allow_hw_crypto: true,
            ampdu_batches: 0,
            seed,
        }
    }

    fn single(mac: MacAddr, seed: u64) -> Self {
        Self::new(mac, mac, mac, seed)
    }

    fn rx_eth_for(&self, iface: sys::rs_mac_interface_type_t) -> Vec<Vec<u8>> {
        self.rx_eth
            .iter()
            .filter(|(i, _)| *i == iface)
            .map(|(_, d)| d.clone())
            .collect()
    }
}

impl MacBackendIo for TestIo {
    fn now_us(&self) -> i64 {
        0
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), ()> {
        for b in out.iter_mut() {
            self.seed = self
                .seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.seed >> 33) as u8;
        }
        Ok(())
    }

    fn tx_80211(&mut self, req: TxFrameRequest<'_>) -> Result<(), ()> {
        self.tx_queue.push(AirFrame {
            payload: req.payload.to_vec(),
            flags: req.flags,
            crypto_key_slot: req.crypto_key_slot,
        });
        Ok(())
    }

    fn tx_ampdu_batch(
        &mut self,
        requests: &[TxFrameRequest<'_>],
        _tid: u8,
        flags: u8,
        crypto_key_slot: u8,
        _rate: u32,
        _tx_ctx: usize,
    ) -> Result<(), ()> {
        self.ampdu_batches += 1;
        for req in requests {
            self.tx_queue.push(AirFrame {
                payload: req.payload.to_vec(),
                flags,
                crypto_key_slot,
            });
        }
        Ok(())
    }

    fn rx_to_netif(
        &mut self,
        iface: sys::rs_mac_interface_type_t,
        eth_frame: &[u8],
    ) -> Result<(), ()> {
        self.rx_eth.push((iface, eth_frame.to_vec()));
        Ok(())
    }

    fn mark_iface_up(&mut self, iface: sys::rs_mac_interface_type_t) {
        self.iface_up[iface as usize] = true;
    }

    fn mark_iface_down(&mut self, iface: sys::rs_mac_interface_type_t) {
        self.iface_up[iface as usize] = false;
    }

    fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
        self.channel = ch;
        self.bw = bw;
        self.channels_visited.push(ch);
    }

    fn set_operating_mode(&mut self, mode: OperatingMode) {
        self.mode = mode;
    }

    fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
    fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
    fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
    fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}

    fn hw_crypto_set_key(
        &mut self,
        slot: u8,
        mac: &MacAddr,
        _: KeyCipher,
        key: &[u8; 16],
        _: bool,
    ) -> bool {
        if !self.allow_hw_crypto || (slot as usize) >= self.hw_keys.len() {
            return false;
        }
        self.hw_keys[slot as usize] = Some((*mac, *key));
        true
    }

    fn hw_crypto_clear_key(&mut self, slot: u8) {
        if (slot as usize) < self.hw_keys.len() {
            self.hw_keys[slot as usize] = None;
        }
    }

    fn hw_ba_rx_setup(&mut self, peer_mac: &MacAddr, tid: u8, _: u16, _: u8) -> bool {
        self.ba_rx.push((*peer_mac, tid));
        true
    }

    fn hw_ba_rx_teardown(&mut self, peer_mac: &MacAddr, tid: u8) {
        self.ba_rx.retain(|&(m, t)| m != *peer_mac || t != tid);
    }

    fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr {
        match iface {
            sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
            | sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE
            | sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE => self.ap_mac,
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE => self.mesh_mac,
            sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE => self.sta_mac,
        }
    }

    fn post_wifi_event(&mut self, event_id: i32, data: &[u8]) {
        self.events.push((event_id, data.to_vec()));
    }

    fn notify_coex_tbtt(&mut self) {}
    fn log(&self, _: u8, _: &str, _: &str) {}
}

fn rx_meta(ch: u8, ht40: bool) -> RxFrameMeta {
    RxFrameMeta {
        rssi: -45,
        rate: PHY_RATE_MCS0_LGI as u8,
        mcs: 4,
        sig_mode: 1,
        cwb: ht40,
        sgi: true,
        channel: ch,
        secondary_channel: if ht40 { 1 } else { 0 },
        filter_match: 0,
        timestamp_us: 0,
        hw_crypto: RxCryptoStatus::None,
    }
}

fn sim_tx_on_air(tx: &AirFrame, src_io: &TestIo) -> (Vec<u8>, RxCryptoStatus) {
    if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) == 0 {
        return (tx.payload.clone(), RxCryptoStatus::None);
    }
    let (_, key) = src_io.hw_keys[tx.crypto_key_slot as usize].expect("missing HW TX key");
    let (_, hlen) = MacHeader::parse(&tx.payload).unwrap();
    let mut chdr = [0u8; 8];
    chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
    let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
    let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
    let mut enc = [0u8; 1700];
    let elen =
        ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc)
            .unwrap();
    (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
}

fn make_eth(dst: MacAddr, src: MacAddr, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(14 + payload.len());
    v.extend_from_slice(&dst);
    v.extend_from_slice(&src);
    v.extend_from_slice(&0x0800u16.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn step_runtimes(
    rts: &mut [Box<MacRuntime<TestIo>>],
    ios: &mut [TestIo],
    links: &[(usize, usize)],
    now_us: i64,
    ht40: bool,
) {
    let mut outboxes: Vec<Vec<(Vec<u8>, RxCryptoStatus, u8)>> = ios
        .iter_mut()
        .enumerate()
        .map(|(idx, io)| {
            let frames: Vec<AirFrame> = io.tx_queue.drain(..).collect();
            let ch = io.channel;
            frames
                .into_iter()
                .map(|af| {
                    let (bytes, st) = sim_tx_on_air(&af, io);
                    let _ = idx;
                    (bytes, st, ch)
                })
                .collect()
        })
        .collect();

    for (src_idx, frames) in outboxes.iter_mut().enumerate() {
        for (payload, st, ch) in frames.drain(..) {
            let meta = rx_meta(ch, ht40);
            for &(a, b) in links {
                let dst_idx = if a == src_idx {
                    b
                } else if b == src_idx {
                    a
                } else {
                    continue;
                };
                rts[dst_idx].on_rx_frame(&payload, &meta, st, now_us, &mut ios[dst_idx]);
            }
        }
    }
}

fn make_mesh_runtime_cfg(is_root: bool) -> OpenMacConfig {
    let mut cfg = OpenMacConfig::default();
    cfg.mode = OperatingMode::Mesh;
    cfg.channel = 1;
    cfg.bandwidth = ChannelBandwidth::Bw40Above;
    cfg.ht_enabled = true;
    cfg.ampdu_enabled = true;
    cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
    cfg.mesh_id_len = 12;
    cfg.mesh_passphrase[..16].copy_from_slice(b"mesh-secret-key1");
    cfg.mesh_passphrase_len = 16;
    cfg.mesh_sae_enable = true;
    cfg.mesh_h2e_enable = true;
    cfg.mesh_pmf_enable = true;
    cfg.mesh_is_root = is_root;
    cfg
}

fn make_mesh_node_cfg(sae: bool, root_mode: MeshRootMode) -> MeshConfig {
    let mut cfg = MeshConfig::default();
    cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
    cfg.mesh_id_len = 12;
    cfg.passphrase[..16].copy_from_slice(b"mesh-secret-key1");
    cfg.passphrase_len = 16;
    cfg.sae_enabled = sae;
    cfg.h2e_enabled = true;
    cfg.pmf_enabled = true;
    cfg.ht_enabled = true;
    cfg.ampdu_enabled = true;
    cfg.bandwidth = ChannelBandwidth::Bw40Above;
    cfg.root_mode = root_mode;
    cfg
}

#[test]
fn mesh_2node_3node_sae_h2e_forwarding_and_perr_recovery() {
    let mac0 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let mac1 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x01];
    let mac2 = [0x02, 0x00, 0x00, 0x00, 0x01, 0x02];

    let mut rts = [
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
    ];
    let mut ios = [
        TestIo::single(mac0, 101),
        TestIo::single(mac1, 202),
        TestIo::single(mac2, 303),
    ];
    for i in 0..3 {
        rts[i].init(make_mesh_runtime_cfg(false), 1_000, &mut ios[i]);
        rts[i].start(1_000, &mut ios[i]);
    }

    // Line topology: 0 <-> 1 <-> 2 (Node0 and Node2 have no direct radio link)
    let links = [(0, 1), (1, 2)];
    let mut t = 100_000i64;
    for _ in 0..14 {
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &links, t + 1_000, true);
        t += 120_000;
    }

    assert_eq!(rts[0].mesh().unwrap().stats().estab_peers, 1);
    assert_eq!(rts[1].mesh().unwrap().stats().estab_peers, 2);
    assert_eq!(rts[2].mesh().unwrap().stats().estab_peers, 1);
    assert!(rts[0].mesh().unwrap().peering.find_peer(&mac1).unwrap().pmf_active);
    assert!(rts[0].mesh().unwrap().peering.find_peer(&mac1).unwrap().has_peer_mgtk);
    assert!(rts[0].mesh().unwrap().peering.find_peer(&mac1).unwrap().has_peer_igtk);

    // Multi-hop forwarding: Node0 -> Node1 -> Node2
    let eth_0_to_2 = make_eth(mac2, mac0, b"mesh-multihop-payload");
    assert!(rts[0].on_tx_netif(
        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
        &eth_0_to_2,
        t,
        &mut ios[0],
    ));
    for _ in 0..8 {
        t += 5_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &links, t + 500, true);
    }
    let rx2 = ios[2].rx_eth_for(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
    assert_eq!(rx2, vec![eth_0_to_2]);
    assert_eq!(rts[1].mesh().unwrap().stats().fwd.fwd_tx, 1);

    // fwd_no_path PERR: Node0 sends a 4-addr encrypted frame to Node1 for unknown mac_unknown
    let mac_unknown = [0x02, 0x00, 0x00, 0x00, 0x01, 0xfe];
    let next_seq = rts[1].mesh().unwrap().ba.rx_win_start(&mac0, 0).unwrap_or(0);
    let mut hdr = MacHeader::data_4addr(
        Some(QOS_MESH_CTRL_PRESENT),
        mac1,
        mac0,
        mac_unknown,
        mac0,
        next_seq,
    );
    hdr.protected_frame = true;
    let mut hdr_buf = [0u8; 32];
    let hlen = {
        let mut w = BufWriter::new(&mut hdr_buf);
        hdr.write(&mut w).unwrap();
        w.len()
    };
    let mut body_buf = [0u8; 64];
    let blen = {
        let mut w = BufWriter::new(&mut body_buf);
        MeshControl {
            flags: MESH_CTRL_AE_NONE,
            ae_mode: MESH_CTRL_AE_NONE,
            ttl: 8,
            seqno: 4242,
            addr5: ZERO_MAC,
            addr6: ZERO_MAC,
        }
        .write(&mut w)
        .unwrap();
        LlcSnap { ethertype: 0x0800 }.write(&mut w).unwrap();
        w.write_bytes(b"nopath").unwrap();
        w.len()
    };
    let mtk01 = rts[0].mesh().unwrap().peering.find_peer(&mac1).unwrap().mtk.clone();
    rts[0].mesh_mut().unwrap().peering.find_peer_mut(&mac1).unwrap().tx_pn += 1;
    let pn = rts[0].mesh().unwrap().peering.find_peer(&mac1).unwrap().tx_pn;
    let mut enc_frame = [0u8; 160];
    let elen =
        ccmp_encrypt_frame(&mtk01, pn, 0, &hdr_buf[..hlen], &body_buf[..blen], &mut enc_frame)
            .unwrap();

    let prev_perr1 = rts[1].mesh().unwrap().stats().hwmp.perr_tx;
    rts[1].on_rx_frame(
        &enc_frame[..elen],
        &rx_meta(1, true),
        RxCryptoStatus::None,
        t,
        &mut ios[1],
    );
    assert_eq!(rts[1].mesh().unwrap().stats().fwd.fwd_no_path, 1);
    assert_eq!(rts[1].mesh().unwrap().stats().hwmp.perr_tx, prev_perr1 + 1);

    // TX-failure link break PERR + recovery PREQ on Node0
    let prev_perr0 = rts[0].mesh().unwrap().stats().hwmp.perr_tx;
    let prev_preq0 = rts[0].mesh().unwrap().stats().hwmp.preq_tx;
    for f in 0..DEFAULT_LINK_FAIL_THRESHOLD {
        rts[0].on_tx_status(
            &TxOutcome {
                peer_mac: mac1,
                rate: PHY_RATE_MCS0_LGI,
                flags: 0,
                retry_count: 4,
                acked: false,
                tx_ctx: 0,
            },
            t + 200 * (f as i64 + 1),
            &mut ios[0],
        );
    }
    assert!(rts[0].mesh().unwrap().rates.is_link_failed(&mac1));
    assert_eq!(rts[0].mesh().unwrap().stats().hwmp.perr_tx, prev_perr0 + 1);
    assert_eq!(rts[0].mesh().unwrap().stats().hwmp.preq_tx, prev_preq0 + 1);
}

#[test]
fn mesh_rann_and_proactive_preq_trees() {
    let mac0 = [0x02, 0x00, 0x00, 0x00, 0x02, 0x00];
    let mac1 = [0x02, 0x00, 0x00, 0x00, 0x02, 0x01];
    let mac2 = [0x02, 0x00, 0x00, 0x00, 0x02, 0x02];

    // 1. RANN Root via MacRuntime (mesh_is_root = true)
    let mut rts = [
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
    ];
    let mut ios = [
        TestIo::single(mac0, 11),
        TestIo::single(mac1, 22),
        TestIo::single(mac2, 33),
    ];
    rts[0].init(make_mesh_runtime_cfg(true), 1_000, &mut ios[0]);
    rts[1].init(make_mesh_runtime_cfg(false), 1_000, &mut ios[1]);
    rts[2].init(make_mesh_runtime_cfg(false), 1_000, &mut ios[2]);
    for i in 0..3 {
        rts[i].start(1_000, &mut ios[i]);
    }

    let links = [(0, 1), (1, 2)];
    let mut t = 100_000i64;
    for _ in 0..14 {
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &links, t + 500, true);
        t += 120_000;
    }

    t = 5_300_000;
    for _ in 0..6 {
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &links, t + 500, true);
        t += 10_000;
    }
    assert!(rts[0].mesh().unwrap().stats().hwmp.rann_tx >= 1);
    assert!(rts[1].mesh().unwrap().stats().hwmp.rann_rx >= 1);
    assert!(rts[2].mesh().unwrap().stats().hwmp.rann_rx >= 1);
    assert!(rts[2].mesh().unwrap().hwmp.lookup(&rts[2].mesh().unwrap().peering, &mac0, t).is_some());
    assert!(rts[0].mesh().unwrap().hwmp.lookup(&rts[0].mesh().unwrap().peering, &mac2, t).is_some());

    // 2. Proactive PREQ Root via MeshNode
    let mut p0 = Box::new(MeshNode::new(
        make_mesh_node_cfg(false, MeshRootMode::ProactivePreqRoot),
        mac0,
    ));
    let mut p1 = Box::new(MeshNode::new(
        make_mesh_node_cfg(false, MeshRootMode::NonRoot),
        mac1,
    ));
    let mut pio0 = TestIo::single(mac0, 44);
    let mut pio1 = TestIo::single(mac1, 55);

    let mut pt = 100_000i64;
    for _ in 0..6 {
        p0.tick(pt, &mut pio0);
        p1.tick(pt, &mut pio1);
        for tx in pio0.tx_queue.drain(..).collect::<Vec<_>>() {
            p1.on_rx_frame(&tx.payload, &rx_meta(1, true), RxCryptoStatus::None, pt + 500, &mut pio1);
        }
        for tx in pio1.tx_queue.drain(..).collect::<Vec<_>>() {
            p0.on_rx_frame(&tx.payload, &rx_meta(1, true), RxCryptoStatus::None, pt + 500, &mut pio0);
        }
        pt += 100_000;
    }
    pt = 5_300_000;
    for _ in 0..4 {
        p0.tick(pt, &mut pio0);
        p1.tick(pt, &mut pio1);
        for tx in pio0.tx_queue.drain(..).collect::<Vec<_>>() {
            p1.on_rx_frame(&tx.payload, &rx_meta(1, true), RxCryptoStatus::None, pt + 500, &mut pio1);
        }
        for tx in pio1.tx_queue.drain(..).collect::<Vec<_>>() {
            p0.on_rx_frame(&tx.payload, &rx_meta(1, true), RxCryptoStatus::None, pt + 500, &mut pio0);
        }
        pt += 10_000;
    }
    assert!(p0.hwmp.lookup(&p0.peering, &mac1, pt).is_some());
    assert!(p1.hwmp.lookup(&p1.peering, &mac0, pt).is_some());
    assert!(p1.stats().hwmp.prep_tx >= 1);
}

#[test]
fn mesh_pxu_pxuc_peer_loss_purge_csa_mcs_ramp_ampdu_ba() {
    let mac0 = [0x02, 0x00, 0x00, 0x00, 0x03, 0x00];
    let mac1 = [0x02, 0x00, 0x00, 0x00, 0x03, 0x01];
    let ext0 = [0x02, 0xee, 0x00, 0x00, 0x00, 0x99];

    let mut rts = [Box::new(MacRuntime::empty()), Box::new(MacRuntime::empty())];
    let mut ios = [TestIo::single(mac0, 77), TestIo::single(mac1, 88)];
    for i in 0..2 {
        rts[i].init(make_mesh_runtime_cfg(false), 1_000, &mut ios[i]);
        rts[i].start(1_000, &mut ios[i]);
    }

    let mut t = 100_000i64;
    for _ in 0..12 {
        rts[0].tick(t, &mut ios[0]);
        rts[1].tick(t, &mut ios[1]);
        step_runtimes(&mut rts, &mut ios, &[(0, 1)], t + 500, true);
        t += 120_000;
    }
    assert_eq!(rts[0].mesh().unwrap().stats().estab_peers, 1);
    assert_eq!(rts[1].mesh().unwrap().stats().estab_peers, 1);
    assert_eq!(rts[0].mesh().unwrap().ba.tx_state(&mac1, 0), TxBaState::Established);

    // Dynamic MCS ramp to MCS7 SGI (HT40)
    for _ in 0..120 {
        let dec = rts[0].mesh_mut().unwrap().rates.select_rate(&mac1, t);
        rts[0].on_tx_status(
            &TxOutcome {
                peer_mac: mac1,
                rate: dec.phy_rate,
                flags: 0,
                retry_count: 0,
                acked: true,
                tx_ctx: 0,
            },
            t + 200,
            &mut ios[0],
        );
        t += 1_000;
    }
    let ramped = rts[0].mesh().unwrap().rates.get_peer(&mac1).unwrap().current_rate();
    assert_eq!(ramped.phy_rate, PHY_RATE_MCS7_SGI);
    assert!(ramped.ht40);

    // Resolve HWMP path first, then transmit 8 proxied frames (PXU + A-MPDU batch)
    {
        let mesh0 = rts[0].mesh_mut().unwrap();
        assert!(mesh0.hwmp.trigger_preq(&mut mesh0.peering, &mac1, t, &mut ios[0]));
    }
    for _ in 0..4 {
        t += 1_000;
        step_runtimes(&mut rts, &mut ios, &[(0, 1)], t, true);
    }

    for seq_i in 0..8u8 {
        let eth = make_eth(mac1, ext0, &[seq_i; 24]);
        assert!(rts[0].on_tx_netif(
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
            &eth,
            t + seq_i as i64 * 10,
            &mut ios[0],
        ));
    }
    assert_eq!(ios[0].ampdu_batches, 1);
    assert_eq!(rts[0].mesh().unwrap().stats().fwd.pxu_tx, 1);

    let mut mgmt_frames = Vec::new();
    let mut data_frames = Vec::new();
    for af in ios[0].tx_queue.drain(..) {
        let fc = u16::from_le_bytes([af.payload[0], af.payload[1]]);
        if ((fc >> 2) & 0x03) == FC_TYPE_MGMT as u16 {
            mgmt_frames.push(af);
        } else {
            assert_ne!(af.flags & (sys::RS_TX_FLAG_HT40 as u8), 0);
            data_frames.push(af);
        }
    }
    for mf in mgmt_frames {
        rts[1].on_rx_frame(&mf.payload, &rx_meta(1, true), RxCryptoStatus::None, t, &mut ios[1]);
    }
    assert_eq!(rts[1].mesh().unwrap().fwd.proxy_lookup(&ext0, t), Some(mac0));
    assert_eq!(rts[1].mesh().unwrap().stats().fwd.pxuc_tx, 1);
    // Deliver PXUC back to Node0
    step_runtimes(&mut rts, &mut ios, &[(0, 1)], t + 200, true);
    assert!(rts[0].mesh().unwrap().stats().fwd.pxuc_rx >= 1);

    // Out-of-order RX BA delivery: subframes 1..7 then 0
    assert_eq!(data_frames.len(), 8);
    ios[1].rx_eth.clear();
    for df in data_frames[1..].iter() {
        rts[1].on_rx_frame(&df.payload, &rx_meta(1, true), RxCryptoStatus::HwKeyMiss, t, &mut ios[1]);
    }
    assert_eq!(ios[1].rx_eth.len(), 0);
    rts[1].on_rx_frame(&data_frames[0].payload, &rx_meta(1, true), RxCryptoStatus::HwKeyMiss, t, &mut ios[1]);
    assert_eq!(ios[1].rx_eth.len(), 8);
    for (idx, (_, eth)) in ios[1].rx_eth.iter().enumerate() {
        assert_eq!(eth[14], idx as u8);
        assert_eq!(&eth[6..12], &ext0);
    }

    // MCSA / CSA channel switch propagation -> mute window -> TBTT switch
    assert!(rts[0]
        .mesh_mut()
        .unwrap()
        .request_channel_switch(11, ChannelBandwidth::Bw40Below, 2, t, &mut ios[0]));
    step_runtimes(&mut rts, &mut ios, &[(0, 1)], t + 100, true);
    assert!(rts[1].mesh().unwrap().peering.csa.active);

    let tbtt = 100 * 1024;
    rts[0].tick(t + tbtt, &mut ios[0]);
    rts[1].tick(t + tbtt, &mut ios[1]);
    assert!(rts[0].mesh().unwrap().peering.is_data_tx_muted());
    assert!(!rts[0].on_tx_netif(
        sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
        &make_eth(mac1, mac0, b"muted"),
        t + tbtt,
        &mut ios[0],
    ));

    rts[0].tick(t + tbtt * 2 + 200, &mut ios[0]);
    rts[1].tick(t + tbtt * 2 + 200, &mut ios[1]);
    assert_eq!(ios[0].channel, 11);
    assert_eq!(ios[1].channel, 11);
    assert_eq!(ios[0].bw, ChannelBandwidth::Bw40Below);
    assert_eq!(ios[1].bw, ChannelBandwidth::Bw40Below);

    // Peer loss purges proxy entry learned via mac0 on Node1
    assert_eq!(rts[1].mesh().unwrap().fwd.proxy_lookup(&ext0, t + tbtt * 3), Some(mac0));
    rts[1].tick(t + tbtt * 3 + 70_000_000, &mut ios[1]);
    assert_eq!(rts[1].mesh().unwrap().stats().estab_peers, 0);
    assert_eq!(rts[1].mesh().unwrap().fwd.proxy_lookup(&ext0, t + tbtt * 3 + 70_000_000), None);
}

#[test]
fn sta_ap_open_intra_bss_and_multi_sta_aids() {
    let ap_mac = [0x02, 0x11, 0x00, 0x00, 0x00, 0x01];
    let sta1_mac = [0x02, 0x22, 0x00, 0x00, 0x00, 0x01];
    let sta2_mac = [0x02, 0x22, 0x00, 0x00, 0x00, 0x02];
    let ssid = b"openmac-open";

    let mut ap_cfg = OpenMacConfig::default();
    ap_cfg.mode = OperatingMode::Ap;
    ap_cfg.channel = 1;
    ap_cfg.ap_ssid[..ssid.len()].copy_from_slice(ssid);
    ap_cfg.ap_ssid_len = ssid.len();
    ap_cfg.ap_auth_mode = AuthMode::Open;

    let mut sta_cfg = OpenMacConfig::default();
    sta_cfg.mode = OperatingMode::Sta;
    sta_cfg.channel = 1;
    sta_cfg.sta_ssid[..ssid.len()].copy_from_slice(ssid);
    sta_cfg.sta_ssid_len = ssid.len();
    sta_cfg.sta_auth_mode = AuthMode::Open;

    let mut rts = [
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
    ];
    let mut ios = [
        TestIo::new(ap_mac, ap_mac, ap_mac, 1),
        TestIo::new(sta1_mac, sta1_mac, sta1_mac, 2),
        TestIo::new(sta2_mac, sta2_mac, sta2_mac, 3),
    ];
    rts[0].init(ap_cfg, 1_000, &mut ios[0]);
    rts[1].init(sta_cfg.clone(), 1_000, &mut ios[1]);
    rts[2].init(sta_cfg, 1_000, &mut ios[2]);
    for i in 0..3 {
        rts[i].start(1_000, &mut ios[i]);
    }

    // Beacon -> scan -> connect both STAs
    let mut t = 2_000i64;
    rts[0].tick(t, &mut ios[0]);
    step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 100, false);

    let conn_cmd = MacCommand {
        kind: MacCommandKind::StaConnect,
        mode: OperatingMode::Sta,
        channel: 0,
        bw: ChannelBandwidth::Bw20,
        mac: ZERO_MAC,
        reason_code: 0,
        active_scan: true,
    };
    rts[1].handle_command(&conn_cmd, None, t + 500, &mut ios[1]);
    rts[2].handle_command(&conn_cmd, None, t + 500, &mut ios[2]);

    for _ in 0..10 {
        t += 3_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, false);
    }

    assert_eq!(rts[1].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[2].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[0].ap().unwrap().authorized_count(), 2);
    assert_eq!(rts[1].sta().unwrap().aid, 1);
    assert_eq!(rts[2].sta().unwrap().aid, 2);

    // Intra-BSS unicast STA1 -> AP -> STA2
    let intra = make_eth(sta2_mac, sta1_mac, b"open-intra-unicast");
    assert!(rts[1].on_tx_netif(
        sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
        &intra,
        t + 100,
        &mut ios[1],
    ));
    for _ in 0..4 {
        t += 3_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, false);
    }
    assert_eq!(rts[0].ap().unwrap().stats.intra_bss_fwd, 1);
    assert_eq!(
        ios[2].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![intra]
    );

    // Intra-BSS broadcast STA1 -> AP -> (AP netif + STA2, not reflected to STA1)
    ios[0].rx_eth.clear();
    ios[1].rx_eth.clear();
    ios[2].rx_eth.clear();
    let bcast = make_eth(BROADCAST_MAC, sta1_mac, b"open-bcast");
    assert!(rts[1].on_tx_netif(
        sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
        &bcast,
        t + 100,
        &mut ios[1],
    ));
    for _ in 0..4 {
        t += 3_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, false);
    }
    assert_eq!(
        ios[0].rx_eth_for(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE),
        vec![bcast.clone()]
    );
    assert_eq!(
        ios[2].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![bcast]
    );
    assert!(ios[1]
        .rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE)
        .is_empty());
}

#[test]
fn sta_ap_wpa2_psk_4way_gtk_and_intra_bss() {
    let ap_mac = [0x02, 0x33, 0x00, 0x00, 0x00, 0x01];
    let sta1_mac = [0x02, 0x44, 0x00, 0x00, 0x00, 0x01];
    let sta2_mac = [0x02, 0x44, 0x00, 0x00, 0x00, 0x02];
    let ssid = b"openmac-wpa2-int";
    let pass = b"wpa2-integration-secret";

    let mut ap_cfg = OpenMacConfig::default();
    ap_cfg.mode = OperatingMode::Ap;
    ap_cfg.channel = 6;
    ap_cfg.bandwidth = ChannelBandwidth::Bw40Above;
    ap_cfg.ap_ssid[..ssid.len()].copy_from_slice(ssid);
    ap_cfg.ap_ssid_len = ssid.len();
    ap_cfg.ap_passphrase[..pass.len()].copy_from_slice(pass);
    ap_cfg.ap_passphrase_len = pass.len();
    ap_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

    let mut sta_cfg = OpenMacConfig::default();
    sta_cfg.mode = OperatingMode::Sta;
    sta_cfg.channel = 6;
    sta_cfg.bandwidth = ChannelBandwidth::Bw40Above;
    sta_cfg.sta_ssid[..ssid.len()].copy_from_slice(ssid);
    sta_cfg.sta_ssid_len = ssid.len();
    sta_cfg.sta_passphrase[..pass.len()].copy_from_slice(pass);
    sta_cfg.sta_passphrase_len = pass.len();
    sta_cfg.sta_auth_mode = AuthMode::Wpa2Psk;

    let mut rts = [
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
    ];
    let mut ios = [
        TestIo::new(ap_mac, ap_mac, ap_mac, 10),
        TestIo::new(sta1_mac, sta1_mac, sta1_mac, 20),
        TestIo::new(sta2_mac, sta2_mac, sta2_mac, 30),
    ];
    rts[0].init(ap_cfg, 1_000, &mut ios[0]);
    rts[1].init(sta_cfg.clone(), 1_000, &mut ios[1]);
    rts[2].init(sta_cfg, 1_000, &mut ios[2]);
    for i in 0..3 {
        rts[i].start(1_000, &mut ios[i]);
    }

    let mut t = 2_000i64;
    rts[0].tick(t, &mut ios[0]);
    step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 100, true);

    let conn_cmd = MacCommand {
        kind: MacCommandKind::StaConnect,
        mode: OperatingMode::Sta,
        channel: 0,
        bw: ChannelBandwidth::Bw20,
        mac: ZERO_MAC,
        reason_code: 0,
        active_scan: true,
    };
    rts[1].handle_command(&conn_cmd, None, t + 500, &mut ios[1]);
    rts[2].handle_command(&conn_cmd, None, t + 500, &mut ios[2]);

    for _ in 0..12 {
        t += 3_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, true);
    }

    assert_eq!(rts[1].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[2].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[0].ap().unwrap().authorized_count(), 2);
    assert!(ios[1].hw_keys[0].is_some());
    assert!(ios[2].hw_keys[0].is_some());

    // GTK encrypted broadcast AP -> STA1 & STA2
    ios[1].rx_eth.clear();
    ios[2].rx_eth.clear();
    let gtk_bcast = make_eth(BROADCAST_MAC, ap_mac, b"wpa2-gtk-bcast");
    assert!(rts[0].on_tx_netif(
        sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
        &gtk_bcast,
        t + 100,
        &mut ios[0],
    ));
    for _ in 0..3 {
        t += 3_000;
        rts[0].tick(t, &mut ios[0]);
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, true);
    }
    assert_eq!(
        ios[1].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![gtk_bcast.clone()]
    );
    assert_eq!(
        ios[2].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![gtk_bcast]
    );

    // Intra-BSS encrypted unicast STA1 -> AP -> STA2
    ios[2].rx_eth.clear();
    let intra_wpa2 = make_eth(sta2_mac, sta1_mac, b"wpa2-intra-bss");
    assert!(rts[1].on_tx_netif(
        sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
        &intra_wpa2,
        t + 100,
        &mut ios[1],
    ));
    for _ in 0..4 {
        t += 3_000;
        for i in 0..3 {
            rts[i].tick(t, &mut ios[i]);
        }
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (0, 2)], t + 500, true);
    }
    assert_eq!(rts[0].ap().unwrap().stats.intra_bss_fwd, 1);
    assert_eq!(
        ios[2].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![intra_wpa2]
    );
}

#[test]
fn sta_wpa3_sae_h2e_pmf_and_downgrade_rejection() {
    let sta_mac = [0x02, 0x55, 0x00, 0x00, 0x00, 0x01];
    let ap_mac = [0x02, 0x66, 0x00, 0x00, 0x00, 0x01];
    let rogue_ap = [0x02, 0x66, 0x00, 0x00, 0x00, 0x99];
    let ssid = b"openmac-wpa3";
    let pass = b"wpa3-sae-secret-phrase";

    let mut cfg = StaConfig::default();
    cfg.own_mac = sta_mac;
    cfg.ssid[..ssid.len()].copy_from_slice(ssid);
    cfg.ssid_len = ssid.len();
    cfg.passphrase[..pass.len()].copy_from_slice(pass);
    cfg.passphrase_len = pass.len();
    cfg.auth_mode = AuthMode::Wpa3Sae;
    cfg.pmf_capable = true;
    cfg.pmf_required = true;

    let mut sta = Box::new(StaNode::new(cfg));
    let mut io = TestIo::single(sta_mac, 54321);
    let mut t = 10_000i64;
    sta.start(t, &mut io);

    // 1. Reject WPA2-PSK downgrade AP (no SAE / no PMF)
    let mut supp = SuppRatesIe::default();
    supp.len = 4;
    supp.rates[..4].copy_from_slice(&[0x82, 0x84, 0x8B, 0x96]);
    let rogue_bcn = BeaconFrame {
        timestamp: 100,
        beacon_interval: 100,
        capability: CAP_ESS | CAP_PRIVACY,
        ssid: Some(SsidIe::from_bytes(ssid).unwrap()),
        supp_rates: Some(supp.clone()),
        channel: Some(1),
        rsn: Some(RsnIe::wpa2_psk(false, false)),
        ..Default::default()
    };
    let mut buf = [0u8; 256];
    let rlen = {
        let mut w = BufWriter::new(&mut buf);
        rogue_bcn.build(&mut w, false, BROADCAST_MAC, rogue_ap, rogue_ap, 1).unwrap();
        w.len()
    };
    sta.on_rx_frame(&buf[..rlen], &rx_meta(1, false), RxCryptoStatus::None, t, &mut io);
    assert!(!sta.connect(t + 100, &mut io));
    assert_eq!(sta.core.stats.downgrade_rejects, 1);
    assert_eq!(sta.state(), StaState::Idle);

    // 2. Scan and discover legitimate WPA3-SAE H2E PMF AP on channel 6
    assert!(sta.start_scan(true, None, t + 500, &mut io));
    let wpa3_bcn = BeaconFrame {
        timestamp: 1000,
        beacon_interval: 100,
        capability: CAP_ESS | CAP_PRIVACY,
        ssid: Some(SsidIe::from_bytes(ssid).unwrap()),
        supp_rates: Some(supp),
        channel: Some(6),
        rsn: Some(RsnIe::wpa3_sae(None)),
        rsnx: Some(RsnxIe::with_h2e()),
        ht_cap: Some(HtCapIe::esp32_ht20()),
        ht_op: Some(HtOpIe::new(6, SecondaryChanOffset::None, false)),
        ..Default::default()
    };
    let wlen = {
        let mut w = BufWriter::new(&mut buf);
        wpa3_bcn.build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 2).unwrap();
        w.len()
    };
    for _ in 0..15 {
        t += 135_000;
        if io.channel == 6 {
            sta.on_rx_frame(&buf[..wlen], &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
        }
        sta.tick(t, &mut io);
    }
    assert!(!sta.is_scanning());
    assert!(io.events.iter().any(|(id, _)| *id == WIFI_EVENT_SCAN_DONE));

    // 3. SAE Group 19 H2E Commit (with Anti-Clogging Token) -> Confirm -> Assoc -> 4-way
    io.tx_queue.clear();
    assert!(sta.connect(t, &mut io));
    let cmt1 = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
        AuthFrame::SaeCommit(c) => c,
        _ => panic!("expected SAE Commit"),
    };
    assert!(cmt1.is_h2e);

    let mut tok_wire = [0u8; 128];
    let tlen = {
        let mut w = BufWriter::new(&mut tok_wire);
        let mut c = SaeCommitFrame {
            status_code: STATUS_ANTI_CLOGGING_TOKEN_REQ,
            group: 19,
            is_h2e: true,
            token_len: 8,
            ..Default::default()
        };
        c.token[..8].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        AuthFrame::SaeCommit(c).build(&mut w, sta_mac, ap_mac, ap_mac, 10).unwrap();
        w.len()
    };
    sta.on_rx_frame(&tok_wire[..tlen], &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
    let cmt2 = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
        AuthFrame::SaeCommit(c) => c,
        _ => panic!("expected SAE Commit with token"),
    };
    assert_eq!(cmt2.token_len, 8);

    let mut ap_sae = SaeContext::new();
    let mut ap_seed = 0x11223344u64;
    let mut ap_rng = |out: &mut [u8]| -> Result<(), CryptoError> {
        for b in out.iter_mut() {
            ap_seed = ap_seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (ap_seed >> 33) as u8;
        }
        Ok(())
    };
    let ap_cmt = ap_sae.prepare_commit(&ap_mac, &sta_mac, pass, ssid, true, &mut ap_rng).unwrap();
    let (st, res) = ap_sae.process_commit(&rust_crate::crypto::SaeCommitData {
        status_code: cmt2.status_code,
        group: cmt2.group,
        is_h2e: cmt2.is_h2e,
        token_len: cmt2.token_len,
        token: cmt2.token,
        has_scalar_elem: cmt2.has_scalar_elem,
        scalar: cmt2.scalar,
        element: cmt2.element,
    });
    assert_eq!(st, STATUS_SUCCESS);
    res.unwrap();

    let mut ap_cmt_wire = [0u8; 256];
    let clen = {
        let mut w = BufWriter::new(&mut ap_cmt_wire);
        AuthFrame::SaeCommit(SaeCommitFrame {
            status_code: ap_cmt.status_code,
            group: ap_cmt.group,
            is_h2e: ap_cmt.is_h2e,
            has_scalar_elem: true,
            scalar: ap_cmt.scalar,
            element: ap_cmt.element,
            ..Default::default()
        })
        .build(&mut w, sta_mac, ap_mac, ap_mac, 11)
        .unwrap();
        w.len()
    };
    sta.on_rx_frame(&ap_cmt_wire[..clen], &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);

    let sta_cfm = match AuthFrame::parse_body(&io.tx_queue.pop().unwrap().payload[24..]).unwrap() {
        AuthFrame::SaeConfirm(c) => c,
        _ => panic!("expected SAE Confirm"),
    };
    ap_sae
        .verify_confirm(&rust_crate::crypto::SaeConfirmData {
            status_code: sta_cfm.status_code,
            send_confirm: sta_cfm.send_confirm,
            confirm: sta_cfm.confirm,
        })
        .unwrap();
    let ap_cfm = ap_sae.build_confirm(false).unwrap();
    let mut ap_cfm_wire = [0u8; 128];
    let cflen = {
        let mut w = BufWriter::new(&mut ap_cfm_wire);
        AuthFrame::SaeConfirm(SaeConfirmFrame {
            status_code: ap_cfm.status_code,
            send_confirm: ap_cfm.send_confirm,
            confirm: ap_cfm.confirm,
        })
        .build(&mut w, sta_mac, ap_mac, ap_mac, 12)
        .unwrap();
        w.len()
    };
    sta.on_rx_frame(&ap_cfm_wire[..cflen], &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
    assert_eq!(sta.state(), StaState::Associating);

    let assoc_tx = io.tx_queue.pop().unwrap();
    let assoc_req = AssocReqFrame::parse_body(&assoc_tx.payload[24..], false).unwrap();
    assert!(assoc_req.rsn.as_ref().unwrap().contains_akm(AKM_SAE));
    assert!(assoc_req.rsn.as_ref().unwrap().mfpc() && assoc_req.rsn.as_ref().unwrap().mfpr());
    assert!(assoc_req.rsnx.as_ref().unwrap().sae_h2e());

    let mut resp_wire = [0u8; 128];
    let rsplen = {
        let mut w = BufWriter::new(&mut resp_wire);
        AssocRespFrame {
            aid: 1,
            ht_cap: Some(HtCapIe::esp32_ht20()),
            ht_op: Some(HtOpIe::new(6, SecondaryChanOffset::None, false)),
            ..Default::default()
        }
        .build(&mut w, sta_mac, ap_mac, ap_mac, 13)
        .unwrap();
        w.len()
    };
    sta.on_rx_frame(&resp_wire[..rsplen], &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
    assert_eq!(sta.state(), StaState::FourWayHandshake);

    let mut rsn_buf = [0u8; 64];
    let rsn_len = {
        let mut w = BufWriter::new(&mut rsn_buf);
        RsnIe::wpa3_sae(None).write(&mut w).unwrap();
        w.len()
    };
    let gtk = GtkKey {
        key_id: 1,
        tx: false,
        key: Key16::new([0x21; 16]),
    };
    let igtk = IgtkKey {
        key_id: 4,
        ipn: [1, 0, 0, 0, 0, 0],
        key: Key16::new([0x31; 16]),
    };
    let mut ap_rsna = ApRsna::new(
        RsnaAkm::Wpa3Sae,
        ap_mac,
        sta_mac,
        ap_sae.pmk.clone(),
        &rsn_buf[..rsn_len],
        gtk,
        Some(igtk.clone()),
    )
    .unwrap();

    let wrap_eapol = |eapol: &[u8], seq: u16| -> Vec<u8> {
        let mut out = [0u8; 512];
        let mut w = BufWriter::new(&mut out);
        MacHeader::data_3addr(None, false, true, sta_mac, ap_mac, ap_mac, seq).write(&mut w).unwrap();
        LlcSnap { ethertype: ETHERTYPE_PAE }.write(&mut w).unwrap();
        w.write_bytes(eapol).unwrap();
        w.written().to_vec()
    };

    let m1 = ap_rsna.start_4way(&mut ap_rng).unwrap();
    sta.on_rx_frame(&wrap_eapol(m1.as_slice(), 14), &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
    let m2_pkt = io.tx_queue.pop().unwrap();
    let (_, h2) = MacHeader::parse(&m2_pkt.payload).unwrap();
    let m3 = match ap_rsna.on_rx_eapol(&m2_pkt.payload[h2 + 8..]).unwrap() {
        ApRsnaOutput::SendM3 { frame } => frame,
        _ => panic!("expected M3"),
    };
    sta.on_rx_frame(&wrap_eapol(m3.as_slice(), 15), &rx_meta(6, false), RxCryptoStatus::None, t, &mut io);
    let m4_pkt = io.tx_queue.remove(0);
    let (_, h4) = MacHeader::parse(&m4_pkt.payload).unwrap();
    assert!(matches!(
        ap_rsna.on_rx_eapol(&m4_pkt.payload[h4 + 8..]).unwrap(),
        ApRsnaOutput::Established { .. }
    ));
    assert_eq!(sta.state(), StaState::Connected);
    assert!(sta.core.pmf_active);

    // Unprotected unicast Deauth rejected (PMF enforced)
    let mut unprot = [0u8; 32];
    let ulen = {
        let mut w = BufWriter::new(&mut unprot);
        DeauthFrame::build(&mut w, false, sta_mac, ap_mac, ap_mac, 20, 3).unwrap();
        w.len()
    };
    sta.on_rx_frame(&unprot[..ulen], &rx_meta(6, false), RxCryptoStatus::None, t + 100, &mut io);
    assert_eq!(sta.state(), StaState::Connected);
    assert_eq!(sta.core.stats.pmf_errors, 1);

    // Valid BIP-CMAC-128 broadcast Deauth accepted
    let mut bcast_deauth = [0u8; 64];
    let blen = {
        let mut w = BufWriter::new(&mut bcast_deauth);
        DeauthFrame::build(&mut w, false, BROADCAST_MAC, ap_mac, ap_mac, 21, 3).unwrap();
        w.len()
    };
    bip_cmac_128_sign(&igtk.key, igtk.key_id, 5, &mut bcast_deauth[..blen + 18], blen).unwrap();
    sta.on_rx_frame(
        &bcast_deauth[..blen + 18],
        &rx_meta(6, false),
        RxCryptoStatus::None,
        t + 200,
        &mut io,
    );
    assert_eq!(sta.state(), StaState::Idle);
}

#[test]
fn apsta_concurrency_and_mode_switching() {
    let uplink_mac = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x01];
    let dut_sta_mac = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x01];
    let dut_ap_mac = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
    let client_mac = [0x02, 0xcc, 0x00, 0x00, 0x00, 0x01];

    let mut up_cfg = OpenMacConfig::default();
    up_cfg.mode = OperatingMode::Ap;
    up_cfg.channel = 6;
    up_cfg.ap_ssid[..6].copy_from_slice(b"uplink");
    up_cfg.ap_ssid_len = 6;
    up_cfg.ap_passphrase[..10].copy_from_slice(b"uplinkpass");
    up_cfg.ap_passphrase_len = 10;
    up_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

    let mut dut_cfg = OpenMacConfig::default();
    dut_cfg.mode = OperatingMode::ApSta;
    dut_cfg.channel = 1;
    dut_cfg.sta_ssid[..6].copy_from_slice(b"uplink");
    dut_cfg.sta_ssid_len = 6;
    dut_cfg.sta_passphrase[..10].copy_from_slice(b"uplinkpass");
    dut_cfg.sta_passphrase_len = 10;
    dut_cfg.sta_auth_mode = AuthMode::Wpa2Psk;
    dut_cfg.ap_ssid[..8].copy_from_slice(b"repeater");
    dut_cfg.ap_ssid_len = 8;
    dut_cfg.ap_passphrase[..12].copy_from_slice(b"repeaterpass");
    dut_cfg.ap_passphrase_len = 12;
    dut_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

    let mut cli_cfg = OpenMacConfig::default();
    cli_cfg.mode = OperatingMode::Sta;
    cli_cfg.sta_ssid[..8].copy_from_slice(b"repeater");
    cli_cfg.sta_ssid_len = 8;
    cli_cfg.sta_passphrase[..12].copy_from_slice(b"repeaterpass");
    cli_cfg.sta_passphrase_len = 12;
    cli_cfg.sta_auth_mode = AuthMode::Wpa2Psk;

    let mut rts = [
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
        Box::new(MacRuntime::empty()),
    ];
    let mut ios = [
        TestIo::new(uplink_mac, uplink_mac, uplink_mac, 1),
        TestIo::new(dut_sta_mac, dut_ap_mac, dut_sta_mac, 2),
        TestIo::new(client_mac, client_mac, client_mac, 3),
    ];
    rts[0].init(up_cfg, 1_000, &mut ios[0]);
    rts[1].init(dut_cfg, 1_000, &mut ios[1]);
    rts[2].init(cli_cfg, 1_000, &mut ios[2]);
    for i in 0..3 {
        rts[i].start(1_000, &mut ios[i]);
    }

    let mut t = 2_000i64;
    rts[0].tick(t, &mut ios[0]);
    step_runtimes(&mut rts, &mut ios, &[(0, 1)], t + 100, false);

    let conn_cmd = MacCommand {
        kind: MacCommandKind::StaConnect,
        mode: OperatingMode::ApSta,
        channel: 0,
        bw: ChannelBandwidth::Bw20,
        mac: ZERO_MAC,
        reason_code: 0,
        active_scan: true,
    };
    rts[1].handle_command(&conn_cmd, None, t + 500, &mut ios[1]);
    for _ in 0..10 {
        t += 3_000;
        rts[0].tick(t, &mut ios[0]);
        rts[1].tick(t, &mut ios[1]);
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (1, 2)], t + 500, false);
    }
    assert_eq!(rts[1].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[1].ap().unwrap().cfg.channel, 6);

    // Emit a beacon on channel 6 so downstream client discovers "repeater" before connecting
    t += 110_000;
    rts[1].tick(t, &mut ios[1]);
    step_runtimes(&mut rts, &mut ios, &[(1, 2)], t + 500, false);

    // Downstream client connects to DUT AP on synced channel 6
    rts[2].handle_command(&conn_cmd, None, t + 500, &mut ios[2]);
    for _ in 0..10 {
        t += 3_000;
        rts[1].tick(t, &mut ios[1]);
        rts[2].tick(t, &mut ios[2]);
        step_runtimes(&mut rts, &mut ios, &[(1, 2)], t + 500, false);
    }
    assert_eq!(rts[2].sta().unwrap().state, StaState::Connected);
    assert_eq!(rts[1].ap().unwrap().authorized_count(), 1);

    let eth_up = make_eth(uplink_mac, dut_sta_mac, b"apsta-up");
    let eth_dn = make_eth(client_mac, dut_ap_mac, b"apsta-dn");
    assert!(rts[1].on_tx_netif(
        sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
        &eth_up,
        t + 100,
        &mut ios[1],
    ));
    assert!(rts[1].on_tx_netif(
        sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
        &eth_dn,
        t + 200,
        &mut ios[1],
    ));
    for _ in 0..3 {
        t += 3_000;
        rts[1].tick(t, &mut ios[1]);
        step_runtimes(&mut rts, &mut ios, &[(0, 1), (1, 2)], t + 500, false);
    }
    assert_eq!(
        ios[0].rx_eth_for(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE),
        vec![eth_up]
    );
    assert_eq!(
        ios[2].rx_eth_for(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE),
        vec![eth_dn]
    );

    // Dynamic SetMode back to Mesh cleanly tears down Infra and brings up Mesh
    rts[1].handle_command(
        &MacCommand {
            kind: MacCommandKind::SetMode,
            mode: OperatingMode::Mesh,
            channel: 1,
            bw: ChannelBandwidth::Bw20,
            mac: ZERO_MAC,
            reason_code: 0,
            active_scan: false,
        },
        None,
        t + 5_000,
        &mut ios[1],
    );
    assert_eq!(ios[1].mode, OperatingMode::Mesh);
    assert!(rts[1].mesh().is_some());
}

#[test]
fn malformed_and_truncated_frame_fuzzing() {
    let mut seed = 0x9e3779b97f4a7c15u64;
    let mut next_u8 = || -> u8 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    };

    // 1. Direct codec fuzzing across lengths 0..=160
    for len in 0..=160usize {
        let mut buf = [0u8; 160];
        for b in &mut buf[..len] {
            *b = next_u8();
        }
        let s = &buf[..len];
        let _ = MacHeader::parse(s);
        let _ = ControlFrame::parse(s);
        let _ = BeaconFrame::parse_body(s);
        let _ = AuthFrame::parse_body(s);
        let _ = AssocReqFrame::parse_body(s, false);
        let _ = AssocReqFrame::parse_body(s, true);
        let _ = AssocRespFrame::parse_body(s, false);
        let _ = AssocRespFrame::parse_body(s, true);
        let _ = MeshActionFrame::parse_body(s);
    }

    // 2. Runtime fuzzing in Mesh, Sta, Ap, and ApSta modes
    let modes = [
        OperatingMode::Mesh,
        OperatingMode::Sta,
        OperatingMode::Ap,
        OperatingMode::ApSta,
    ];
    let mac = [0x02, 0xfe, 0xed, 0xba, 0xbe, 0x01];
    for &mode in &modes {
        let mut cfg = make_mesh_runtime_cfg(false);
        cfg.mode = mode;
        cfg.sta_ssid[..4].copy_from_slice(b"test");
        cfg.sta_ssid_len = 4;
        cfg.ap_ssid[..4].copy_from_slice(b"test");
        cfg.ap_ssid_len = 4;

        let mut rt = Box::new(MacRuntime::empty());
        let mut io = TestIo::single(mac, 777);
        rt.init(cfg, 1_000, &mut io);
        rt.start(1_000, &mut io);

        for len in 0..=96usize {
            let mut pkt = [0u8; 96];
            for b in &mut pkt[..len] {
                *b = next_u8();
            }
            for &st in &[
                RxCryptoStatus::None,
                RxCryptoStatus::HwOk,
                RxCryptoStatus::HwKeyMiss,
                RxCryptoStatus::HwMicErr,
            ] {
                rt.on_rx_frame(&pkt[..len], &rx_meta(1, false), st, 2_000 + len as i64, &mut io);
            }
        }
        rt.stop(5_000, &mut io);
    }
}

#[test]
fn replay_counter_rejection_and_key_zeroisation() {
    // 1. CCMP-128 & ReplayCounter rejection
    let key = Key16::new([0x7au8; 16]);
    let hdr = MacHeader::data_3addr(
        None,
        false,
        true,
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        1,
    );
    let mut hdr_bytes = [0u8; 24];
    {
        let mut w = BufWriter::new(&mut hdr_bytes);
        hdr.write(&mut w).unwrap();
    }
    let mut enc = [0u8; 96];
    let elen = ccmp_encrypt_frame(&key, 10, 0, &hdr_bytes, b"secret-ccmp-data", &mut enc).unwrap();

    let mut rc = ReplayCounter::new();
    let mut dec = [0u8; 64];
    let info = ccmp_decrypt_frame(&key, Some(&mut rc), &enc[..elen], &mut dec).unwrap();
    assert_eq!(&dec[..info.plain_len], b"secret-ccmp-data");
    // Replayed PN <= 10 must fail with Replay
    assert_eq!(
        ccmp_decrypt_frame(&key, Some(&mut rc), &enc[..elen], &mut dec),
        Err(CryptoError::Replay)
    );
    let mut enc_old = [0u8; 96];
    let elen_old = ccmp_encrypt_frame(&key, 9, 0, &hdr_bytes, b"old-pn", &mut enc_old).unwrap();
    assert_eq!(
        ccmp_decrypt_frame(&key, Some(&mut rc), &enc_old[..elen_old], &mut dec),
        Err(CryptoError::Replay)
    );

    // 2. BIP-CMAC-128 IPN replay rejection
    let igtk = Key16::new([0x33u8; 16]);
    let mut mgmt = [0u8; 64];
    let base_len = {
        let mut w = BufWriter::new(&mut mgmt);
        DeauthFrame::build(
            &mut w,
            false,
            BROADCAST_MAC,
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 2],
            1,
            3,
        )
        .unwrap();
        w.len()
    };
    bip_cmac_128_sign(&igtk, 4, 20, &mut mgmt[..base_len + 18], base_len).unwrap();
    let mut mgmt_rc = ReplayCounter::new();
    assert!(bip_cmac_128_verify(&igtk, 4, Some(&mut mgmt_rc), &mgmt[..base_len + 18], base_len).is_ok());
    assert_eq!(
        bip_cmac_128_verify(&igtk, 4, Some(&mut mgmt_rc), &mgmt[..base_len + 18], base_len),
        Err(CryptoError::Replay)
    );

    // 3. EAPOL-Key replay counter rejection
    let ap_mac = [0x02, 0xaa, 0x00, 0x00, 0x00, 0x10];
    let sta_mac = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x10];
    let pmk = Key32::new([0x44u8; 32]);
    let mut rsn_buf = [0u8; 64];
    let rsn_len = {
        let mut w = BufWriter::new(&mut rsn_buf);
        RsnIe::wpa2_psk(true, false).write(&mut w).unwrap();
        w.len()
    };
    let mut ap_rsna = ApRsna::new(
        RsnaAkm::Wpa2Psk,
        ap_mac,
        sta_mac,
        pmk.clone(),
        &rsn_buf[..rsn_len],
        GtkKey {
            key_id: 1,
            tx: false,
            key: Key16::new([0x11; 16]),
        },
        None,
    )
    .unwrap();
    let mut sta_rsna = StaRsna::new(
        RsnaAkm::Wpa2Psk,
        sta_mac,
        ap_mac,
        pmk,
        None,
        &rsn_buf[..rsn_len],
        true,
    )
    .unwrap();
    let mut rng = |out: &mut [u8]| -> Result<(), CryptoError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x55);
        }
        Ok(())
    };
    let m1 = ap_rsna.start_4way(&mut rng).unwrap();
    assert!(sta_rsna.on_rx_eapol(m1.as_slice(), &mut rng).is_ok());
    // Replaying M1 with same replay counter must be rejected
    assert_eq!(
        sta_rsna.on_rx_eapol(m1.as_slice(), &mut rng).err(),
        Some(RsnaError::ReplayDetected)
    );

    // 4. Key zeroisation on Drop / clear across key containers & configs
    let mut slot_secret = ManuallyDrop::new(SecretBytes([0xA5u8; 32]));
    let ptr_secret = slot_secret.0.as_ptr();
    unsafe {
        ManuallyDrop::drop(&mut slot_secret);
        for i in 0..32 {
            assert_eq!(core::ptr::read_volatile(ptr_secret.add(i)), 0u8);
        }
    }

    let mut slot_key16 = ManuallyDrop::new(Key16::new([0x5Au8; 16]));
    let ptr_k16 = slot_key16.as_bytes().as_ptr();
    unsafe {
        ManuallyDrop::drop(&mut slot_key16);
        for i in 0..16 {
            assert_eq!(core::ptr::read_volatile(ptr_k16.add(i)), 0u8);
        }
    }

    let mut peer_key = ManuallyDrop::new(PeerKeyInfo {
        slot: 0,
        cipher: KeyCipher::Ccmp128,
        key: [0x7Eu8; 16],
        pn: 99,
        is_pairwise: true,
    });
    let ptr_pk = peer_key.key.as_ptr();
    unsafe {
        ManuallyDrop::drop(&mut peer_key);
        for i in 0..16 {
            assert_eq!(core::ptr::read_volatile(ptr_pk.add(i)), 0u8);
        }
    }

    let mut cfg = OpenMacConfig::default();
    cfg.sta_passphrase = [0x33u8; 64];
    cfg.ap_passphrase = [0x44u8; 64];
    cfg.mesh_passphrase = [0x55u8; 64];
    let mut md_cfg = ManuallyDrop::new(cfg);
    let p_sta = md_cfg.sta_passphrase.as_ptr();
    let p_ap = md_cfg.ap_passphrase.as_ptr();
    let p_mesh = md_cfg.mesh_passphrase.as_ptr();
    unsafe {
        ManuallyDrop::drop(&mut md_cfg);
        for i in 0..64 {
            assert_eq!(core::ptr::read_volatile(p_sta.add(i)), 0u8);
            assert_eq!(core::ptr::read_volatile(p_ap.add(i)), 0u8);
            assert_eq!(core::ptr::read_volatile(p_mesh.add(i)), 0u8);
        }
    }

    let mut sae = SaeContext::new();
    sae.pmk = Key32::new([0x99u8; 32]);
    sae.kck = Key32::new([0x88u8; 32]);
    sae.clear();
    assert_eq!(sae.pmk, Key32::zeroed());
    assert_eq!(sae.kck, Key32::zeroed());
}
