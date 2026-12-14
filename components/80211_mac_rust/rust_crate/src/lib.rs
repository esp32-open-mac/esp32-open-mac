#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]

extern crate openmac_crypto;
extern crate openmac_idf_sys;

pub mod ampdu;
pub mod ap;
pub mod crypto;
pub mod ffi;
pub mod frame;
pub mod interface;
pub mod mesh_fwd;
pub mod mesh_hwmp;
pub mod mesh_node;
pub mod mesh_peering;
pub mod rate;
pub mod rsna;
pub mod sta;
pub mod types;

use core::cell::UnsafeCell;
use core::mem::{ManuallyDrop, MaybeUninit};
use core::sync::atomic::{AtomicU32, Ordering};

use ampdu::{BaSessionTable, TxAmpduCollector, DEFAULT_ADDBA_TIMEOUT_US, DEFAULT_REORDER_TIMEOUT_US, MAX_AMPDU_FRAME_LEN};
use ap::{ApConfig, ApCore, MAX_AP_CLIENTS};
use ffi::sys;
use frame::{
    MacHeader, FC_STYPE_ASSOC_REQ, FC_STYPE_ASSOC_RESP, FC_STYPE_BEACON, FC_STYPE_PROBE_REQ,
    FC_STYPE_PROBE_RESP, FC_STYPE_REASSOC_REQ, FC_STYPE_REASSOC_RESP, FC_TYPE_CTRL, FC_TYPE_DATA,
    FC_TYPE_MGMT,
};
use mesh_node::{MeshConfig, MeshNode};
use mesh_peering::MESH_MAX_PEERS;
use rate::PeerRateTable;
use sta::{auth_mode_to_idf, BaRxScratch, StaConfig, StaCore, StaState, STA_MAX_SCAN_RESULTS};
use types::{
    ChannelBandwidth, HardwareBackendIo, MacAddr, MacBackendIo, MacCommand, MacCommandKind,
    OpenMacConfig, OperatingMode, RxCryptoStatus, RxFrameMeta, TxOutcome, BROADCAST_MAC, ZERO_MAC,
};

const PWCTRL_INTERVAL_US: i64 = 1_000_000;
const STATS_LOG_INTERVAL_US: i64 = 10_000_000;
const AMPDU_FLUSH_AGE_US: i64 = 2_000;

#[cfg(all(feature = "standalone-panic", not(test), any(target_arch = "xtensa", target_os = "none")))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    ffi::log_msg(1, "rust_mac", "fatal panic in 802.11 Rust MAC");
    loop {}
}

/// C-ABI scan/AP info record exposed to `components/esp_wifi` (`M5`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct rs_wifi_scan_record_t {
    pub bssid: [u8; 6],
    pub ssid: [u8; 33],
    pub channel: u8,
    pub second_chan: u8,
    pub rssi: i8,
    pub authmode: u32,
    pub ht_capable: u8,
    pub ht40_capable: u8,
}

impl rs_wifi_scan_record_t {
    pub const fn empty() -> Self {
        Self {
            bssid: ZERO_MAC,
            ssid: [0; 33],
            channel: 0,
            second_chan: 0,
            rssi: -127,
            authmode: 0,
            ht_capable: 0,
            ht40_capable: 0,
        }
    }

    const fn zeroed() -> Self {
        Self {
            bssid: ZERO_MAC,
            ssid: [0; 33],
            channel: 0,
            second_chan: 0,
            rssi: 0,
            authmode: 0,
            ht_capable: 0,
            ht40_capable: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MacQuerySnapshot {
    channel: u8,
    bw: u8,
    sta_connected: u8,
    sta_rssi: i8,
    sta_ap: rs_wifi_scan_record_t,
    scan_count: u16,
    scan_records: [rs_wifi_scan_record_t; STA_MAX_SCAN_RESULTS],
    ap_sta_count: u8,
    ap_sta_macs: [[u8; 6]; MAX_AP_CLIENTS],
    ap_sta_rssis: [i8; MAX_AP_CLIENTS],
}

impl MacQuerySnapshot {
    const fn zeroed() -> Self {
        const ZERO_REC: rs_wifi_scan_record_t = rs_wifi_scan_record_t::zeroed();
        Self {
            channel: 0,
            bw: 0,
            sta_connected: 0,
            sta_rssi: 0,
            sta_ap: ZERO_REC,
            scan_count: 0,
            scan_records: [ZERO_REC; STA_MAX_SCAN_RESULTS],
            ap_sta_count: 0,
            ap_sta_macs: [ZERO_MAC; MAX_AP_CLIENTS],
            ap_sta_rssis: [0; MAX_AP_CLIENTS],
        }
    }
}

struct SnapshotCell {
    seq: AtomicU32,
    data: UnsafeCell<MacQuerySnapshot>,
}

unsafe impl Sync for SnapshotCell {}

// All-zero initial value places QUERY_SNAPSHOT in `.bss` (zero flash overhead).
static QUERY_SNAPSHOT: SnapshotCell = SnapshotCell {
    seq: AtomicU32::new(0),
    data: UnsafeCell::new(MacQuerySnapshot::zeroed()),
};

// Uninitialised static places `STATIC_MAC_RUNTIME` in `.dram0.bss` (zero flash overhead).
#[cfg_attr(not(test), allow(dead_code))]
static mut STATIC_MAC_RUNTIME: MaybeUninit<MacRuntime<HardwareBackendIo>> = MaybeUninit::uninit();

fn scan_result_to_record(r: &sta::ScanResult) -> rs_wifi_scan_record_t {
    let mut rec = rs_wifi_scan_record_t::empty();
    rec.bssid = r.bssid;
    let slen = (r.ssid_len as usize).min(32);
    rec.ssid[..slen].copy_from_slice(&r.ssid[..slen]);
    rec.ssid[slen] = 0;
    rec.channel = r.channel;
    rec.second_chan = match r.secondary_channel {
        frame::SecondaryChanOffset::Above => 1,
        frame::SecondaryChanOffset::Below => 2,
        frame::SecondaryChanOffset::None => 0,
    };
    rec.rssi = r.rssi;
    rec.authmode = auth_mode_to_idf(r.authmode);
    rec.ht_capable = u8::from(r.ht_capable);
    rec.ht40_capable = u8::from(r.ht40_capable);
    rec
}

#[inline(never)]
fn publish_snapshot<IO: MacBackendIo>(rt: &MacRuntime<IO>) {
    let s1 = QUERY_SNAPSHOT.seq.load(Ordering::Relaxed);
    QUERY_SNAPSHOT
        .seq
        .store(s1.wrapping_add(1) | 1, Ordering::Release);

    unsafe {
        let snap = &mut *QUERY_SNAPSHOT.data.get();
        snap.channel = match rt.cfg.mode {
            OperatingMode::Mesh => rt
                .mesh()
                .map_or(rt.cfg.channel, |m| m.peering.cfg.channel),
            OperatingMode::Sta | OperatingMode::ApSta => {
                if let Some(sta) = rt.sta() {
                    if sta.state == StaState::Connected || sta.is_scanning() {
                        sta.active_channel
                    } else {
                        rt.cfg.channel
                    }
                } else {
                    rt.cfg.channel
                }
            }
            OperatingMode::Ap => rt.ap().map_or(rt.cfg.channel, |a| a.cfg.channel),
        };
        let bw = match rt.cfg.mode {
            OperatingMode::Mesh => rt
                .mesh()
                .map_or(rt.cfg.bandwidth, |m| m.peering.cfg.bandwidth),
            OperatingMode::Sta | OperatingMode::ApSta => {
                rt.sta().map_or(rt.cfg.bandwidth, |s| s.active_bw)
            }
            OperatingMode::Ap => rt.ap().map_or(rt.cfg.bandwidth, |a| a.cfg.bandwidth),
        };
        snap.bw = match bw {
            ChannelBandwidth::Bw20 => 0,
            ChannelBandwidth::Bw40Above => 1,
            ChannelBandwidth::Bw40Below => 2,
        };

        if let Some(sta) = rt.sta() {
            if let Some(ap_info) = sta.ap_info() {
                snap.sta_connected = 1;
                snap.sta_rssi = sta.rssi();
                snap.sta_ap = scan_result_to_record(ap_info);
            } else {
                snap.sta_connected = 0;
                snap.sta_rssi = -127;
                snap.sta_ap = rs_wifi_scan_record_t::empty();
            }

            let results = sta.scan_results();
            let cnt = results.len().min(STA_MAX_SCAN_RESULTS);
            snap.scan_count = cnt as u16;
            for (i, r) in results.iter().take(cnt).enumerate() {
                snap.scan_records[i] = scan_result_to_record(r);
            }
        } else {
            snap.sta_connected = 0;
            snap.sta_rssi = -127;
            snap.sta_ap = rs_wifi_scan_record_t::empty();
            snap.scan_count = 0;
        }

        let mut ap_cnt = 0usize;
        if let Some(ap) = rt.ap() {
            for c in &ap.clients {
                if c.in_use && c.state == ap::ApClientState::Authorized && ap_cnt < MAX_AP_CLIENTS {
                    snap.ap_sta_macs[ap_cnt] = c.mac;
                    snap.ap_sta_rssis[ap_cnt] = c.last_rssi;
                    ap_cnt += 1;
                }
            }
        }
        snap.ap_sta_count = ap_cnt as u8;
    }

    QUERY_SNAPSHOT
        .seq
        .store(s1.wrapping_add(2) & !1, Ordering::Release);
}

#[inline]
fn read_snapshot_with<R>(mut f: impl FnMut(&MacQuerySnapshot) -> R) -> R {
    loop {
        let s1 = QUERY_SNAPSHOT.seq.load(Ordering::Acquire);
        if (s1 & 1) != 0 {
            core::hint::spin_loop();
            continue;
        }
        let res = f(unsafe { &*QUERY_SNAPSHOT.data.get() });
        let s2 = QUERY_SNAPSHOT.seq.load(Ordering::Acquire);
        if s1 == s2 {
            return res;
        }
    }
}

#[no_mangle]
pub extern "C" fn rs_mac_get_scan_ap_num() -> u16 {
    read_snapshot_with(|s| unsafe { core::ptr::read(core::ptr::addr_of!(s.scan_count)) })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_get_scan_records(
    out_records: *mut rs_wifi_scan_record_t,
    max_count: u16,
) -> u16 {
    if out_records.is_null() || max_count == 0 {
        return 0;
    }
    read_snapshot_with(|s| {
        let cnt = core::ptr::read(core::ptr::addr_of!(s.scan_count));
        let n = (cnt as usize).min(max_count as usize);
        for i in 0..n {
            let rec = core::ptr::read(core::ptr::addr_of!(s.scan_records[i]));
            core::ptr::write(out_records.add(i), rec);
        }
        n as u16
    })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_sta_get_ap_info(out_record: *mut rs_wifi_scan_record_t) -> bool {
    if out_record.is_null() {
        return false;
    }
    read_snapshot_with(|s| {
        if core::ptr::read(core::ptr::addr_of!(s.sta_connected)) == 0 {
            return false;
        }
        let rec = core::ptr::read(core::ptr::addr_of!(s.sta_ap));
        core::ptr::write(out_record, rec);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_sta_get_rssi(out_rssi: *mut i8) -> bool {
    if out_rssi.is_null() {
        return false;
    }
    let (conn, rssi) = read_snapshot_with(|s| {
        (
            core::ptr::read(core::ptr::addr_of!(s.sta_connected)),
            core::ptr::read(core::ptr::addr_of!(s.sta_rssi)),
        )
    });
    if conn == 0 {
        return false;
    }
    *out_rssi = rssi;
    true
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_get_channel(
    out_primary: *mut u8,
    out_bw: *mut sys::rs_chan_bw_t,
) -> bool {
    let (ch, bw) = read_snapshot_with(|s| {
        (
            core::ptr::read(core::ptr::addr_of!(s.channel)),
            core::ptr::read(core::ptr::addr_of!(s.bw)),
        )
    });
    if !out_primary.is_null() {
        *out_primary = ch;
    }
    if !out_bw.is_null() {
        *out_bw = match bw {
            1 => sys::rs_chan_bw_t::RS_BW_40_ABOVE,
            2 => sys::rs_chan_bw_t::RS_BW_40_BELOW,
            _ => sys::rs_chan_bw_t::RS_BW_20,
        };
    }
    true
}

#[no_mangle]
pub extern "C" fn rs_mac_ap_get_sta_count() -> u8 {
    read_snapshot_with(|s| unsafe { core::ptr::read(core::ptr::addr_of!(s.ap_sta_count)) })
}

#[no_mangle]
pub unsafe extern "C" fn rs_mac_ap_get_sta_mac(
    idx: u8,
    out_mac: *mut u8,
    out_rssi: *mut i8,
) -> bool {
    if out_mac.is_null() {
        return false;
    }
    let (cnt, mac, rssi) = read_snapshot_with(|s| {
        let cnt = core::ptr::read(core::ptr::addr_of!(s.ap_sta_count));
        if idx >= cnt {
            (cnt, ZERO_MAC, 0i8)
        } else {
            (
                cnt,
                core::ptr::read(core::ptr::addr_of!(s.ap_sta_macs[idx as usize])),
                core::ptr::read(core::ptr::addr_of!(s.ap_sta_rssis[idx as usize])),
            )
        }
    });
    if idx >= cnt {
        return false;
    }
    core::ptr::copy_nonoverlapping(mac.as_ptr(), out_mac, 6);
    if !out_rssi.is_null() {
        *out_rssi = rssi;
    }
    true
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveKind {
    Uninit = 0,
    Mesh = 1,
    Infra = 2,
}

#[repr(C)]
pub struct InfraStack<IO: MacBackendIo> {
    pub sta: StaCore<IO>,
    pub ap: ApCore<IO>,
    pub rates: PeerRateTable,
    pub ba: BaSessionTable,
    pub ampdu_tx: TxAmpduCollector,
    pub ba_scratch: BaRxScratch,
}

#[repr(C)]
union StackStorage<IO: MacBackendIo> {
    uninit: (),
    mesh: ManuallyDrop<MeshNode<IO>>,
    infra: ManuallyDrop<InfraStack<IO>>,
}

/// Top-level multi-mode 802.11 MAC runtime supporting Mesh, STA, AP, and AP+STA concurrency.
/// `MeshNode` and `InfraStack` share mutually exclusive union storage so `esp32` DRAM is minimised.
pub struct MacRuntime<IO: MacBackendIo> {
    pub cfg: OpenMacConfig,
    pub started: bool,
    pub sta_mac: MacAddr,
    pub ap_mac: MacAddr,
    pub mesh_mac: MacAddr,
    last_ap_synced_ch: u8,
    kind: ActiveKind,
    storage: StackStorage<IO>,
}

impl<IO: MacBackendIo> MacRuntime<IO> {
    pub const fn empty() -> Self {
        Self {
            cfg: OpenMacConfig {
                mode: OperatingMode::Mesh,
                channel: 1,
                bandwidth: ChannelBandwidth::Bw20,
                ht_enabled: true,
                ampdu_enabled: true,
                hw_crypto_enabled: true,
                sta_ssid: [0; 32],
                sta_ssid_len: 0,
                sta_passphrase: [0; 64],
                sta_passphrase_len: 0,
                sta_bssid: ZERO_MAC,
                sta_bssid_set: false,
                sta_auth_mode: types::AuthMode::Open,
                sta_pmf_capable: true,
                sta_pmf_required: false,
                sta_auto_connect: false,
                ap_ssid: [0; 32],
                ap_ssid_len: 0,
                ap_passphrase: [0; 64],
                ap_passphrase_len: 0,
                ap_auth_mode: types::AuthMode::Open,
                ap_beacon_interval_tu: 100,
                ap_max_connections: 8,
                ap_ssid_hidden: false,
                mesh_id: [0; 32],
                mesh_id_len: 0,
                mesh_passphrase: [0; 64],
                mesh_passphrase_len: 0,
                mesh_sae_enable: true,
                mesh_h2e_enable: true,
                mesh_pmf_enable: true,
                mesh_beacon_interval_tu: 100,
                mesh_is_root: false,
            },
            started: false,
            sta_mac: ZERO_MAC,
            ap_mac: ZERO_MAC,
            mesh_mac: ZERO_MAC,
            last_ap_synced_ch: 1,
            kind: ActiveKind::Uninit,
            storage: StackStorage { uninit: () },
        }
    }

    /// Returns `true` when A-MPDU TX subframes are queued awaiting their aggregation
    /// deadline, so the MAC task must wake sooner than its idle poll interval.
    pub fn flush_tx_aggregation(&mut self, io: &mut IO) {
        match self.kind {
            ActiveKind::Mesh => {
                if let Some(m) = self.mesh_mut() {
                    let _ = m.ampdu_tx.flush_all(io);
                }
            }
            ActiveKind::Infra => {
                if let Some(i) = self.infra_mut() {
                    let _ = i.ampdu_tx.flush_all(io);
                }
            }
            _ => {}
        }
    }

    #[inline]
    pub fn tx_pending(&self) -> bool {
        match self.kind {
            ActiveKind::Mesh => self.mesh().is_some_and(|m| m.ampdu_tx.total_queued() > 0),
            ActiveKind::Infra => self.infra().is_some_and(|i| i.ampdu_tx.total_queued() > 0),
            _ => false,
        }
    }

    #[inline]
    pub fn mesh(&self) -> Option<&MeshNode<IO>> {
        if self.kind == ActiveKind::Mesh {
            Some(unsafe { &*self.storage.mesh })
        } else {
            None
        }
    }

    #[inline]
    pub fn mesh_mut(&mut self) -> Option<&mut MeshNode<IO>> {
        if self.kind == ActiveKind::Mesh {
            Some(unsafe { &mut *self.storage.mesh })
        } else {
            None
        }
    }

    #[inline]
    pub fn infra(&self) -> Option<&InfraStack<IO>> {
        if self.kind == ActiveKind::Infra {
            Some(unsafe { &*self.storage.infra })
        } else {
            None
        }
    }

    #[inline]
    pub fn infra_mut(&mut self) -> Option<&mut InfraStack<IO>> {
        if self.kind == ActiveKind::Infra {
            Some(unsafe { &mut *self.storage.infra })
        } else {
            None
        }
    }

    #[inline]
    pub fn sta(&self) -> Option<&StaCore<IO>> {
        self.infra().map(|i| &i.sta)
    }

    #[inline]
    pub fn ap(&self) -> Option<&ApCore<IO>> {
        self.infra().map(|i| &i.ap)
    }

    #[inline(never)]
    pub fn init(&mut self, cfg: OpenMacConfig, now_us: i64, io: &mut IO) {
        self.cfg = cfg;
        self.started = false;
        self.sta_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE);
        self.ap_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE);
        self.mesh_mac = io.get_iface_mac(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        self.last_ap_synced_ch = self.cfg.channel.clamp(1, 13);

        io.set_operating_mode(self.cfg.mode);
        self.init_active_mode(now_us, io);
    }

    fn zero_storage_as_mesh(&mut self) -> &mut MeshNode<IO> {
        unsafe {
            core::ptr::write_bytes(&mut self.storage as *mut StackStorage<IO>, 0, 1);
            self.kind = ActiveKind::Mesh;
            &mut *self.storage.mesh
        }
    }

    fn zero_storage_as_infra(&mut self) -> &mut InfraStack<IO> {
        unsafe {
            core::ptr::write_bytes(&mut self.storage as *mut StackStorage<IO>, 0, 1);
            self.kind = ActiveKind::Infra;
            let infra = &mut *self.storage.infra;
            infra.ba.set_reorder_timeout_us(DEFAULT_REORDER_TIMEOUT_US);
            infra.ba.set_addba_timeout_us(DEFAULT_ADDBA_TIMEOUT_US);
            infra
        }
    }

    fn clear_mesh_ba_sessions(&mut self, io: &mut IO) {
        if let Some(mesh) = self.mesh_mut() {
            for i in 0..MESH_MAX_PEERS {
                if mesh.peering.peers[i].in_use {
                    let mac = mesh.peering.peers[i].mac;
                    mesh.ba.remove_peer(&mac);
                    mesh.rates.remove_peer(&mac);
                    mesh.ampdu_tx.remove_peer(&mac);
                    io.hw_ba_rx_teardown(&mac, 0);
                }
            }
        }
        io.mark_iface_down(sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
    }

    fn init_active_mode(&mut self, now_us: i64, io: &mut IO) {
        let mode = self.cfg.mode;
        let mesh_mac = self.mesh_mac;
        let sta_mac = self.sta_mac;
        let ap_mac = self.ap_mac;

        match mode {
            OperatingMode::Mesh => {
                let mcfg = MeshConfig::from(&self.cfg);
                let mesh = self.zero_storage_as_mesh();
                let _ = mesh.init(mcfg, mesh_mac, now_us, io);
            }
            OperatingMode::Sta | OperatingMode::Ap | OperatingMode::ApSta => {
                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, mode == OperatingMode::ApSta);
                let infra = self.zero_storage_as_infra();
                infra.rates.clear();
                match mode {
                    OperatingMode::Sta => infra.sta.init(scfg, now_us, &mut infra.rates),
                    OperatingMode::Ap => infra.ap.init(acfg, now_us, &mut infra.rates),
                    OperatingMode::ApSta => {
                        infra.sta.init(scfg, now_us, &mut infra.rates);
                        infra.ap.init(acfg, now_us, &mut infra.rates);
                    }
                    OperatingMode::Mesh => {}
                }
            }
        }
    }

    #[inline(never)]
    pub fn start(&mut self, now_us: i64, io: &mut IO) {
        self.started = true;
        let mode = self.cfg.mode;
        io.set_operating_mode(mode);

        match mode {
            OperatingMode::Mesh => {
                let mcfg = MeshConfig::from(&self.cfg);
                let mesh_mac = self.mesh_mac;
                let mesh = if self.kind == ActiveKind::Mesh {
                    unsafe { &mut *self.storage.mesh }
                } else {
                    self.zero_storage_as_mesh()
                };
                let _ = mesh.init(mcfg, mesh_mac, now_us, io);
            }
            OperatingMode::Sta => {
                let ch = self.cfg.channel;
                let bw = self.cfg.bandwidth;
                let auto_conn = self.cfg.sta_auto_connect && self.cfg.sta_ssid_len > 0;
                io.change_channel_ex(ch, bw);
                if let Some(infra) = self.infra_mut() {
                    infra.sta.start(now_us, io);
                    if auto_conn {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    let _ = infra.ap.start(now_us, io, true);
                }
            }
            OperatingMode::ApSta => {
                let ch = self.cfg.channel;
                let bw = self.cfg.bandwidth;
                let auto_conn = self.cfg.sta_auto_connect && self.cfg.sta_ssid_len > 0;
                io.change_channel_ex(ch, bw);
                if let Some(infra) = self.infra_mut() {
                    infra.sta.start(now_us, io);
                    let _ = infra.ap.start(now_us, io, false);
                    if auto_conn {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
        }
    }

    #[inline(never)]
    pub fn stop(&mut self, now_us: i64, io: &mut IO) {
        if !self.started {
            return;
        }
        self.started = false;
        match self.cfg.mode {
            OperatingMode::Mesh => {
                self.clear_mesh_ba_sessions(io);
            }
            OperatingMode::Sta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    infra.ap.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
            OperatingMode::ApSta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                    infra.ap.stop(
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                    );
                }
            }
        }
    }

    #[inline(never)]
    pub fn handle_command(
        &mut self,
        cmd: &MacCommand,
        new_cfg: Option<&OpenMacConfig>,
        now_us: i64,
        io: &mut IO,
    ) {
        match cmd.kind {
            MacCommandKind::None => {}
            MacCommandKind::SetMode => {
                let was_started = self.started;
                if was_started {
                    self.stop(now_us, io);
                }
                self.cfg.mode = cmd.mode;
                io.set_operating_mode(self.cfg.mode);
                self.init_active_mode(now_us, io);
                if was_started {
                    self.start(now_us, io);
                }
            }
            MacCommandKind::Start => {
                self.start(now_us, io);
            }
            MacCommandKind::Stop => {
                self.stop(now_us, io);
            }
            MacCommandKind::StaConnect => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.sta.connect(
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::StaDisconnect => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    let reason = if cmd.reason_code == 0 {
                        sta::WIFI_REASON_DEAUTH_LEAVING
                    } else {
                        cmd.reason_code
                    };
                    if let Some(infra) = self.infra_mut() {
                        infra.sta.disconnect(
                            reason,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::ScanStart => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    let ch = if cmd.channel >= 1 && cmd.channel <= 13 {
                        Some(cmd.channel)
                    } else {
                        None
                    };
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.sta.start_scan(cmd.active_scan, ch, now_us, io);
                    }
                }
            }
            MacCommandKind::ScanStop => {
                if matches!(self.cfg.mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    if let Some(infra) = self.infra_mut() {
                        infra.sta.stop_scan(io);
                    }
                }
            }
            MacCommandKind::SetChannel => {
                let ch = cmd.channel.clamp(1, 13);
                self.cfg.channel = ch;
                self.cfg.bandwidth = cmd.bw;
                match self.cfg.mode {
                    OperatingMode::Mesh => {
                        if let Some(mesh) = self.mesh_mut() {
                            let _ = mesh.request_channel_switch(ch, cmd.bw, 5, now_us, io);
                        }
                    }
                    OperatingMode::Sta => {
                        if let Some(infra) = self.infra_mut() {
                            infra.sta.active_channel = ch;
                            infra.sta.active_bw = cmd.bw;
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                    OperatingMode::Ap => {
                        if let Some(infra) = self.infra_mut() {
                            infra.ap.on_channel_changed(ch, cmd.bw, now_us);
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                    OperatingMode::ApSta => {
                        if let Some(infra) = self.infra_mut() {
                            infra.sta.active_channel = ch;
                            infra.sta.active_bw = cmd.bw;
                            infra.ap.on_channel_changed(ch, cmd.bw, now_us);
                        }
                        io.change_channel_ex(ch, cmd.bw);
                    }
                }
            }
            MacCommandKind::DeauthSta => {
                if matches!(self.cfg.mode, OperatingMode::Ap | OperatingMode::ApSta) {
                    let reason = if cmd.reason_code == 0 { 1 } else { cmd.reason_code };
                    if let Some(infra) = self.infra_mut() {
                        let _ = infra.ap.deauth_sta(
                            &cmd.mac,
                            reason,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            MacCommandKind::UpdateCfg => {
                if let Some(nc) = new_cfg {
                    let prev_mode = self.cfg.mode;
                    self.cfg = nc.clone();
                    if nc.mode != prev_mode {
                        let was_started = self.started;
                        if was_started {
                            self.stop(now_us, io);
                        }
                        io.set_operating_mode(nc.mode);
                        self.init_active_mode(now_us, io);
                        if was_started {
                            self.start(now_us, io);
                        }
                    } else {
                        let mode = self.cfg.mode;
                        let sta_mac = self.sta_mac;
                        let ap_mac = self.ap_mac;
                        let mesh_mac = self.mesh_mac;
                        match mode {
                            OperatingMode::Sta => {
                                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                                if let Some(infra) = self.infra_mut() {
                                    infra.sta.update_config(scfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::Ap => {
                                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, false);
                                if let Some(infra) = self.infra_mut() {
                                    infra.ap.update_config(acfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::ApSta => {
                                let scfg = StaConfig::from_runtime(&self.cfg, sta_mac);
                                let acfg = ApConfig::from_runtime(&self.cfg, ap_mac, true);
                                if let Some(infra) = self.infra_mut() {
                                    infra.sta.update_config(scfg, &mut infra.rates);
                                    infra.ap.update_config(acfg, &mut infra.rates);
                                }
                            }
                            OperatingMode::Mesh => {
                                let mcfg = MeshConfig::from(&self.cfg);
                                if let Some(mesh) = self.mesh_mut() {
                                    let _ = mesh.init(mcfg, mesh_mac, now_us, io);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    fn sync_ap_channel_to_sta(&mut self) {
        if self.cfg.mode == OperatingMode::ApSta {
            if let Some(infra) = self.infra_mut() {
                if infra.ap.active
                    && !infra.sta.is_scanning()
                    && infra.sta.state == StaState::Connected
                    && infra.sta.active_channel != infra.ap.cfg.channel
                {
                    infra.ap.cfg.channel = infra.sta.active_channel;
                    infra.ap.cfg.bandwidth = infra.sta.active_bw;
                    self.last_ap_synced_ch = infra.sta.active_channel;
                }
            }
        }
    }

    #[inline(never)]
    pub fn on_rx_frame(
        &mut self,
        frame: &[u8],
        rx_ctrl: &RxFrameMeta,
        hw_crypto_status: RxCryptoStatus,
        now_us: i64,
        io: &mut IO,
    ) {
        if frame.len() < 16 {
            return;
        }
        let mode = self.cfg.mode;
        let sta_mac = self.sta_mac;
        let ap_mac = self.ap_mac;

        match mode {
            OperatingMode::Mesh => {
                if let Some(mesh) = self.mesh_mut() {
                    mesh.on_rx_frame(frame, rx_ctrl, hw_crypto_status, now_us, io);
                }
            }
            OperatingMode::Sta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.on_rx_frame_tagged(
                        frame,
                        rx_ctrl,
                        hw_crypto_status,
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                        &mut infra.ba_scratch,
                        1,
                    );
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    infra.ap.on_rx_frame_tagged(
                        frame,
                        rx_ctrl,
                        hw_crypto_status,
                        now_us,
                        io,
                        &mut infra.rates,
                        &mut infra.ba,
                        &mut infra.ampdu_tx,
                        &mut infra.ba_scratch,
                        2,
                    );
                }
            }
            OperatingMode::ApSta => {
                let fc = u16::from_le_bytes([frame[0], frame[1]]);
                let ftype = ((fc >> 2) & 0x03) as u8;
                if ftype == FC_TYPE_CTRL {
                    let ra: MacAddr = [
                        frame[4], frame[5], frame[6], frame[7], frame[8], frame[9],
                    ];
                    if let Some(infra) = self.infra_mut() {
                        if ra == sta_mac {
                            infra.sta.on_rx_frame_tagged(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                io,
                                &mut infra.rates,
                                &mut infra.ba,
                                &mut infra.ampdu_tx,
                                &mut infra.ba_scratch,
                                1,
                            );
                        } else if ra == ap_mac {
                            infra.ap.on_rx_frame_tagged(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                io,
                                &mut infra.rates,
                                &mut infra.ba,
                                &mut infra.ampdu_tx,
                                &mut infra.ba_scratch,
                                2,
                            );
                        }
                    }
                    return;
                }
                if frame.len() < 24 {
                    return;
                }
                let Ok((hdr, _)) = MacHeader::parse(frame) else {
                    return;
                };
                if ftype == FC_TYPE_DATA {
                    if let Some(infra) = self.infra_mut() {
                        if !hdr.to_ds && hdr.from_ds {
                            infra.sta.on_rx_frame_tagged(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                io,
                                &mut infra.rates,
                                &mut infra.ba,
                                &mut infra.ampdu_tx,
                                &mut infra.ba_scratch,
                                1,
                            );
                        } else if hdr.to_ds && !hdr.from_ds {
                            infra.ap.on_rx_frame_tagged(
                                frame,
                                rx_ctrl,
                                hw_crypto_status,
                                now_us,
                                io,
                                &mut infra.rates,
                                &mut infra.ba,
                                &mut infra.ampdu_tx,
                                &mut infra.ba_scratch,
                                2,
                            );
                        }
                    }
                    return;
                }
                if ftype == FC_TYPE_MGMT {
                    if let Some(infra) = self.infra_mut() {
                        match hdr.subtype {
                            FC_STYPE_BEACON
                            | FC_STYPE_PROBE_RESP
                            | FC_STYPE_ASSOC_RESP
                            | FC_STYPE_REASSOC_RESP => {
                                infra.sta.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    io,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    1,
                                );
                            }
                            FC_STYPE_PROBE_REQ | FC_STYPE_ASSOC_REQ | FC_STYPE_REASSOC_REQ => {
                                infra.ap.on_rx_frame_tagged(
                                    frame,
                                    rx_ctrl,
                                    hw_crypto_status,
                                    now_us,
                                    io,
                                    &mut infra.rates,
                                    &mut infra.ba,
                                    &mut infra.ampdu_tx,
                                    &mut infra.ba_scratch,
                                    2,
                                );
                            }
                            _ => {
                                if hdr.addr1 == sta_mac || hdr.addr1 == BROADCAST_MAC {
                                    infra.sta.on_rx_frame_tagged(
                                        frame,
                                        rx_ctrl,
                                        hw_crypto_status,
                                        now_us,
                                        io,
                                        &mut infra.rates,
                                        &mut infra.ba,
                                        &mut infra.ampdu_tx,
                                        &mut infra.ba_scratch,
                                        1,
                                    );
                                }
                                if hdr.addr1 == ap_mac {
                                    infra.ap.on_rx_frame_tagged(
                                        frame,
                                        rx_ctrl,
                                        hw_crypto_status,
                                        now_us,
                                        io,
                                        &mut infra.rates,
                                        &mut infra.ba,
                                        &mut infra.ampdu_tx,
                                        &mut infra.ba_scratch,
                                        2,
                                    );
                                }
                            }
                        }
                    }
                    self.sync_ap_channel_to_sta();
                }
            }
        }
    }

    #[inline(never)]
    pub fn on_tx_netif(
        &mut self,
        iface: sys::rs_mac_interface_type_t,
        eth_frame: &[u8],
        now_us: i64,
        io: &mut IO,
    ) -> bool {
        let mode = self.cfg.mode;
        match iface {
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE => {
                if mode == OperatingMode::Mesh {
                    self.mesh_mut()
                        .is_some_and(|m| m.on_tx_ethernet(eth_frame, now_us, io))
                } else {
                    false
                }
            }
            sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE
            | sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE => {
                if matches!(mode, OperatingMode::Sta | OperatingMode::ApSta) {
                    self.infra_mut().is_some_and(|infra| {
                        infra.sta.on_tx_ethernet(
                            eth_frame,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        )
                    })
                } else {
                    false
                }
            }
            sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
            | sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE => {
                if matches!(mode, OperatingMode::Ap | OperatingMode::ApSta) {
                    self.infra_mut().is_some_and(|infra| {
                        infra.ap.on_tx_ethernet(
                            eth_frame,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        )
                    })
                } else {
                    false
                }
            }
        }
    }

    #[inline(never)]
    pub fn on_tx_status(&mut self, status: &TxOutcome, now_us: i64, io: &mut IO) {
        let mode = self.cfg.mode;
        match mode {
            OperatingMode::Mesh => {
                if let Some(mesh) = self.mesh_mut() {
                    mesh.on_tx_status(status, now_us, io);
                }
            }
            OperatingMode::Sta => {
                if let Some(infra) = self.infra_mut() {
                    infra.sta.on_tx_status(status, now_us, &mut infra.rates);
                }
            }
            OperatingMode::Ap => {
                if let Some(infra) = self.infra_mut() {
                    infra.ap.on_tx_status(status, now_us, &mut infra.rates);
                }
            }
            OperatingMode::ApSta => {
                if let Some(infra) = self.infra_mut() {
                    if infra.sta.has_target_ap && status.peer_mac == infra.sta.target_ap.bssid {
                        infra.sta.on_tx_status(status, now_us, &mut infra.rates);
                    } else {
                        infra.ap.on_tx_status(status, now_us, &mut infra.rates);
                    }
                }
            }
        }
    }

    #[inline(never)]
    pub fn tick(&mut self, now_us: i64, io: &mut IO) {
        let mode = self.cfg.mode;
        if mode == OperatingMode::Mesh {
            if let Some(mesh) = self.mesh_mut() {
                mesh.tick(now_us, io);
            }
            return;
        }

        if let Some(infra) = self.infra_mut() {
            let _ = infra.ampdu_tx.flush_expired(now_us, AMPDU_FLUSH_AGE_US, io);

            let mut out_cnt = 0usize;
            let mut expired = [(ZERO_MAC, 0u8); 8];
            let mut exp_cnt = 0usize;

            let scratch = &mut infra.ba_scratch;
            infra.ba.ampdu_tick(
                now_us,
                |_peer, _tid, _seq, mpdu| {
                    if out_cnt < scratch.mpdus.len()
                        && mpdu.len() <= MAX_AMPDU_FRAME_LEN
                        && !mpdu.is_empty()
                    {
                        scratch.mpdus[out_cnt].0[..mpdu.len()].copy_from_slice(mpdu);
                        scratch.mpdus[out_cnt].1 = mpdu.len() as u16;
                        out_cnt += 1;
                    }
                },
                |ev| {
                    if let ampdu::AmpduTickEvent::RxSessionExpired { peer_mac, tid } = ev {
                        if exp_cnt < expired.len() {
                            expired[exp_cnt] = (peer_mac, tid);
                            exp_cnt += 1;
                        }
                    }
                },
            );

            for idx in 0..out_cnt {
                let mlen = infra.ba_scratch.mpdus[idx].1 as usize;
                if mlen > 1 {
                    let hdr_byte = infra.ba_scratch.mpdus[idx].0[0];
                    let tag = hdr_byte >> 4;
                    let st = match hdr_byte & 0x03 {
                        1 => RxCryptoStatus::HwOk,
                        2 => RxCryptoStatus::HwKeyMiss,
                        _ => RxCryptoStatus::None,
                    };
                    if tag == 1 {
                        infra.sta.deliver_data_mpdu(
                            &infra.ba_scratch.mpdus[idx].0[1..mlen],
                            st,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    } else if tag == 2 {
                        infra.ap.deliver_data_mpdu(
                            &infra.ba_scratch.mpdus[idx].0[1..mlen],
                            st,
                            now_us,
                            io,
                            &mut infra.rates,
                            &mut infra.ba,
                            &mut infra.ampdu_tx,
                        );
                    }
                }
            }
            for &(peer_mac, tid) in expired.iter().take(exp_cnt) {
                io.hw_ba_rx_teardown(&peer_mac, tid);
            }

            if matches!(mode, OperatingMode::Sta | OperatingMode::ApSta) {
                infra.sta.tick(
                    now_us,
                    io,
                    &mut infra.rates,
                    &mut infra.ba,
                    &mut infra.ampdu_tx,
                );
            }
            if matches!(mode, OperatingMode::Ap | OperatingMode::ApSta) {
                infra.ap.tick(
                    now_us,
                    io,
                    &mut infra.rates,
                    &mut infra.ba,
                    &mut infra.ampdu_tx,
                );
            }
        }
        self.sync_ap_channel_to_sta();
    }
}

fn rx_meta_from_hw(
    rx_ctrl: &sys::wifi_pkt_rx_ctrl_openmac_t,
    hw_crypto: RxCryptoStatus,
) -> RxFrameMeta {
    RxFrameMeta {
        rssi: rx_ctrl.rssi() as i8,
        rate: rx_ctrl.rate() as u8,
        mcs: rx_ctrl.mcs() as u8,
        sig_mode: rx_ctrl.sig_mode() as u8,
        cwb: rx_ctrl.cwb() != 0,
        sgi: rx_ctrl.sgi() != 0,
        channel: rx_ctrl.channel() as u8,
        secondary_channel: rx_ctrl.secondary_channel() as u8,
        filter_match: rx_ctrl.filter_match() as u8,
        timestamp_us: rx_ctrl.timestamp(),
        hw_crypto,
    }
}

fn write_u32_dec(buf: &mut [u8], pos: &mut usize, mut val: u32) {
    let mut tmp = [0u8; 10];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    for i in (0..n).rev() {
        if *pos < buf.len() {
            buf[*pos] = tmp[i];
            *pos += 1;
        }
    }
}

fn write_str(buf: &mut [u8], pos: &mut usize, s: &str) {
    for &b in s.as_bytes() {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn write_hex_u8(buf: &mut [u8], pos: &mut usize, val: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    write_str(buf, pos, "0x");
    if *pos < buf.len() {
        buf[*pos] = HEX[(val >> 4) as usize];
        *pos += 1;
    }
    if *pos < buf.len() {
        buf[*pos] = HEX[(val & 0x0F) as usize];
        *pos += 1;
    }
}

#[inline(never)]
fn log_bad_rx_state(count: u32, rx_state: u8, sig_len: usize, fc0: u8, fc1: u8) {
    let mut line = [0u8; 128];
    let mut p = 0usize;
    write_str(&mut line, &mut p, "rx_drop #");
    write_u32_dec(&mut line, &mut p, count);
    write_str(&mut line, &mut p, " rx_state=");
    write_hex_u8(&mut line, &mut p, rx_state);
    write_str(&mut line, &mut p, " sig_len=");
    write_u32_dec(&mut line, &mut p, sig_len as u32);
    write_str(&mut line, &mut p, " fc=");
    write_hex_u8(&mut line, &mut p, fc0);
    write_str(&mut line, &mut p, ",");
    write_hex_u8(&mut line, &mut p, fc1);
    if let Ok(msg) = core::str::from_utf8(&line[..p]) {
        ffi::log_msg(2, "rust_mac", msg);
    }
}

#[inline(never)]
fn log_periodic_stats<IO: MacBackendIo>(rt: &MacRuntime<IO>) {
    let mut line = [0u8; 256];
    let mut p = 0usize;
    match rt.cfg.mode {
        OperatingMode::Mesh => {
            if let Some(mesh) = rt.mesh() {
                let st = mesh.stats();
                write_str(&mut line, &mut p, "mode=mesh peers=");
                write_u32_dec(&mut line, &mut p, st.estab_peers as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, st.channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, st.fwd.tx_unicast + st.fwd.tx_multicast);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_delivered);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, st.fwd.rx_decrypt_errors);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, st.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, st.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, st.addba_rx);
                let mut n = 0usize;
                while let Some((mac, rd, rssi, fails)) = mesh.rates.active_peer_info(n) {
                    write_str(&mut line, &mut p, " | peer=");
                    write_hex_u8(&mut line, &mut p, mac[4]);
                    write_hex_u8(&mut line, &mut p, mac[5]);
                    write_str(&mut line, &mut p, " rate=0x");
                    write_hex_u8(&mut line, &mut p, rd.phy_rate as u8);
                    write_str(&mut line, &mut p, " ht40=");
                    write_u32_dec(&mut line, &mut p, rd.ht40 as u32);
                    write_str(&mut line, &mut p, " rssi=-");
                    write_u32_dec(&mut line, &mut p, (rssi as i32).unsigned_abs());
                    write_str(&mut line, &mut p, " fail=");
                    write_u32_dec(&mut line, &mut p, fails as u32);
                    n += 1;
                    if n >= 3 {
                        break;
                    }
                }
            }
        }
        OperatingMode::Sta => {
            if let Some(sta) = rt.sta() {
                write_str(&mut line, &mut p, "mode=sta state=");
                write_u32_dec(&mut line, &mut p, sta.state as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, sta.active_channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.tx_data);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.rx_data);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, sta.stats.rx_decrypt_errors);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_rx);
            }
        }
        OperatingMode::Ap => {
            if let Some(ap) = rt.ap() {
                write_str(&mut line, &mut p, "mode=ap stas=");
                write_u32_dec(&mut line, &mut p, ap.authorized_count() as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, ap.cfg.channel as u32);
                write_str(&mut line, &mut p, " tx=");
                write_u32_dec(&mut line, &mut p, ap.stats.tx_data);
                write_str(&mut line, &mut p, " rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.rx_data);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(&mut line, &mut p, ap.stats.rx_decrypt_errors);
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.ba_rx_reordered);
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, ap.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, ap.stats.addba_rx);
            }
        }
        OperatingMode::ApSta => {
            if let (Some(sta), Some(ap)) = (rt.sta(), rt.ap()) {
                write_str(&mut line, &mut p, "mode=apsta sta_st=");
                write_u32_dec(&mut line, &mut p, sta.state as u32);
                write_str(&mut line, &mut p, " ap_stas=");
                write_u32_dec(&mut line, &mut p, ap.authorized_count() as u32);
                write_str(&mut line, &mut p, " ch=");
                write_u32_dec(&mut line, &mut p, sta.active_channel as u32);
                write_str(&mut line, &mut p, " dec_err=");
                write_u32_dec(
                    &mut line,
                    &mut p,
                    sta.stats.rx_decrypt_errors + ap.stats.rx_decrypt_errors,
                );
                write_str(&mut line, &mut p, " ba_rx=");
                write_u32_dec(
                    &mut line,
                    &mut p,
                    sta.stats.ba_rx_reordered + ap.stats.ba_rx_reordered,
                );
                write_str(&mut line, &mut p, " addba_tx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_tx + ap.stats.addba_tx);
                write_str(&mut line, &mut p, " addba_rx=");
                write_u32_dec(&mut line, &mut p, sta.stats.addba_rx + ap.stats.addba_rx);
            }
        }
    }
    if let Ok(msg) = core::str::from_utf8(&line[..p]) {
        ffi::log_msg(3, "rust_mac", msg);
    }
}

#[inline(never)]
fn init_runtime_from_c(rt: &mut MacRuntime<HardwareBackendIo>, io: &mut HardwareBackendIo) -> i64 {
    let mut raw_cfg = unsafe { core::mem::zeroed::<ffi::sys::rs_openmac_cfg_t>() };
    unsafe { ffi::sys::rs_get_runtime_cfg(&mut raw_cfg) };
    let initial_cfg = OpenMacConfig::from(&raw_cfg);
    let now_us = io.now_us();
    rt.init(initial_cfg, now_us, io);
    if rt.cfg.mode == OperatingMode::Mesh || rt.cfg.sta_auto_connect {
        rt.start(now_us, io);
    }
    publish_snapshot(rt);
    now_us
}

#[inline(never)]
fn poll_commands_from_c(rt: &mut MacRuntime<HardwareBackendIo>, io: &mut HardwareBackendIo) -> bool {
    let mut raw_cmd = unsafe { core::mem::zeroed::<ffi::sys::rs_mac_cmd_t>() };
    let mut raw_cfg = unsafe { core::mem::zeroed::<ffi::sys::rs_openmac_cfg_t>() };
    let mut handled = false;
    while unsafe { ffi::sys::rs_poll_mac_command(&mut raw_cmd) } {
        handled = true;
        let cmd = MacCommand::from(&raw_cmd);
        let now_us = io.now_us();
        let reloaded = if cmd.kind == MacCommandKind::UpdateCfg {
            unsafe { ffi::sys::rs_get_runtime_cfg(&mut raw_cfg) };
            Some(OpenMacConfig::from(&raw_cfg))
        } else {
            None
        };
        rt.handle_command(&cmd, reloaded.as_ref(), now_us, io);
    }
    handled
}

/// Top-level Rust 802.11 MAC event loop task invoked by `c_mac_task()`.
#[no_mangle]
pub extern "C" fn rust_mac_task() {
    use core::ffi::c_void;
    use ffi::sys::{
        dma_list_item, rs_dma_get_hw_crypto_status, rs_event_type_t, rs_get_next_mac_event_raw,
        rs_recycle_dma_item, rs_recycle_mac_tx_data, rs_recycle_tx_status,
        rs_request_tx_pwctrl_background, rs_tx_status_t,
    };

    ffi::log_msg(3, "rust_mac", "Rust 802.11 MAC task started");

    let mut io = HardwareBackendIo;
    // Zero-initialise static `.dram0.bss` runtime directly in place (zero stack temporary).
    let rt_ptr = core::ptr::addr_of_mut!(STATIC_MAC_RUNTIME) as *mut MacRuntime<HardwareBackendIo>;
    unsafe { core::ptr::write_bytes(rt_ptr, 0, 1) };
    let rt = unsafe { &mut *rt_ptr };
    let mut now_us = init_runtime_from_c(rt, &mut io);

    let mut last_pwctrl_us = now_us;
    let mut last_stats_us = now_us;
    let mut last_snap_us = now_us;
    let mut last_yield_us = now_us;
    let mut consecutive_events: u32 = 0;
    let mut rx_err_count: u32 = 0;

    loop {
        let had_cmd = poll_commands_from_c(rt, &mut io);

        let mut event_type = rs_event_type_t::EVENT_TYPE_MAC_FREE_RX_DATA;
        let mut ptr: *mut c_void = core::ptr::null_mut();
        let mut len: usize = 0;

        let wait_ms: u32 = 20;
        if unsafe { rs_get_next_mac_event_raw(wait_ms, &mut event_type, &mut ptr, &mut len) } {
            consecutive_events = consecutive_events.saturating_add(1);
            now_us = io.now_us();
            match event_type {
                rs_event_type_t::EVENT_TYPE_PHY_RX_DATA if !ptr.is_null() => unsafe {
                    let item = ptr as *mut dma_list_item;
                    let pkt = (*item).packet;
                    if !pkt.is_null() {
                        let rx_ctrl = &(*pkt).rx_ctrl;
                        let sig_len = rx_ctrl.sig_len() as usize;
                        let rx_state = rx_ctrl.rx_state() as u8;
                        let rx_state_ok = rx_state == 0
                            || rx_state == 0x40
                            || rx_state == 0x44
                            || rx_state == 0x05
                            || rx_state == 0x10;
                        if rx_state_ok && sig_len >= 20 && sig_len <= 1796 {
                            let frame_len = sig_len - 4;
                            let frame =
                                core::slice::from_raw_parts((*pkt).payload.as_ptr(), frame_len);
                            let hw_st = RxCryptoStatus::from(rs_dma_get_hw_crypto_status(item));
                            let meta = rx_meta_from_hw(rx_ctrl, hw_st);
                            rt.on_rx_frame(frame, &meta, hw_st, now_us, &mut io);
                        } else if !rx_state_ok {
                            rx_err_count = rx_err_count.wrapping_add(1);
                            if rx_err_count <= 10 || (rx_err_count % 500) == 0 {
                                let (fc0, fc1) = if sig_len >= 2 {
                                    let pl = (*pkt).payload.as_ptr();
                                    (*pl, *pl.add(1))
                                } else {
                                    (0, 0)
                                };
                                log_bad_rx_state(rx_err_count, rx_state, sig_len, fc0, fc1);
                            }
                        }
                    }
                    rs_recycle_dma_item(item);
                },
                rs_event_type_t::EVENT_TYPE_MAC_TX_DATA_FRAME if !ptr.is_null() => unsafe {
                    if len >= 15 {
                        let raw = core::slice::from_raw_parts(ptr as *const u8, len);
                        let iface = match raw[0] {
                            0 => sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
                            1 => sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE,
                            2 => sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE,
                            3 => sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
                            _ => sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
                        };
                        let _ = rt.on_tx_netif(iface, &raw[1..], now_us, &mut io);
                    }
                    rs_recycle_mac_tx_data(ptr as *mut u8);
                },
                rs_event_type_t::EVENT_TYPE_PHY_TX_STATUS if !ptr.is_null() => unsafe {
                    let status_ptr = ptr as *mut rs_tx_status_t;
                    let outcome = TxOutcome::from(&*status_ptr);
                    rt.on_tx_status(&outcome, now_us, &mut io);
                    rs_recycle_tx_status(status_ptr);
                },
                _ => {}
            }
        } else {
            now_us = io.now_us();
            consecutive_events = 0;
            last_yield_us = now_us;
        }

        rt.tick(now_us, &mut io);

        // When no further events are queued, flush lone A-MPDU subframes now rather than
        // waiting up to the 20 ms idle poll interval (RTT +20 ms, ~0.4 Mbps TCP). Under
        // load the queue is non-empty, so aggregation still batches up to 8 subframes.
        if rt.tx_pending() && unsafe { ffi::sys::rs_mac_event_queue_depth() } == 0 {
            rt.flush_tx_aggregation(&mut io);
        }

        if now_us.saturating_sub(last_pwctrl_us) >= PWCTRL_INTERVAL_US {
            last_pwctrl_us = now_us;
            unsafe { rs_request_tx_pwctrl_background() };
        }
        if now_us.saturating_sub(last_stats_us) >= STATS_LOG_INTERVAL_US {
            last_stats_us = now_us;
            log_periodic_stats(rt);
        }

        if had_cmd
            || consecutive_events == 0
            || now_us.saturating_sub(last_snap_us) >= 20_000
        {
            last_snap_us = now_us;
            publish_snapshot(rt);
        }

        // Prevent `rs_wifi` (priority 22, Core 0) from starving `IDLE0` and triggering
        // `task_wdt` when `rust_mac_event_queue` stays continuously non-empty under
        // UDP/TCP saturation.
        if (consecutive_events >= 32 && now_us.saturating_sub(last_yield_us) >= 100_000)
            || consecutive_events >= 512
        {
            ffi::task_yield_or_delay(1);
            consecutive_events = 0;
            now_us = io.now_us();
            last_yield_us = now_us;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ffi::{ct_eq, sys, zeroize_bytes};
    use super::*;
    use crate::crypto::{ccmp_encrypt_frame, Key16};
    use crate::frame::ccmp_parse_hdr;
    use crate::rate::PHY_RATE_MCS0_LGI;
    use crate::types::{AuthMode, KeyCipher, TxFrameRequest};

    #[derive(Clone)]
    #[allow(dead_code)]
    struct SimTx {
        payload: std::vec::Vec<u8>,
        rate: u32,
        flags: u8,
        crypto_key_slot: u8,
    }

    struct SimIo {
        sta_mac: MacAddr,
        ap_mac: MacAddr,
        mesh_mac: MacAddr,
        tx_queue: std::vec::Vec<SimTx>,
        rx_eth: std::vec::Vec<(sys::rs_mac_interface_type_t, std::vec::Vec<u8>)>,
        hw_keys: [Option<(MacAddr, [u8; 16])>; 16],
        mode: OperatingMode,
        channel: u8,
        bw: ChannelBandwidth,
        seed: u64,
    }

    impl SimIo {
        fn new(sta_mac: MacAddr, ap_mac: MacAddr, seed: u64) -> Self {
            Self {
                sta_mac,
                ap_mac,
                mesh_mac: sta_mac,
                tx_queue: std::vec::Vec::new(),
                rx_eth: std::vec::Vec::new(),
                hw_keys: [None; 16],
                mode: OperatingMode::Mesh,
                channel: 1,
                bw: ChannelBandwidth::Bw20,
                seed,
            }
        }
    }

    impl MacBackendIo for SimIo {
        fn now_us(&self) -> i64 { 0 }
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
            self.tx_queue.push(SimTx {
                payload: req.payload.to_vec(),
                rate: req.rate,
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
            rate: u32,
            _tx_ctx: usize,
        ) -> Result<(), ()> {
            for req in requests {
                self.tx_queue.push(SimTx {
                    payload: req.payload.to_vec(),
                    rate,
                    flags,
                    crypto_key_slot,
                });
            }
            Ok(())
        }
        fn rx_to_netif(&mut self, iface: sys::rs_mac_interface_type_t, eth: &[u8]) -> Result<(), ()> {
            self.rx_eth.push((iface, eth.to_vec()));
            Ok(())
        }
        fn mark_iface_up(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn mark_iface_down(&mut self, _: sys::rs_mac_interface_type_t) {}
        fn change_channel_ex(&mut self, ch: u8, bw: ChannelBandwidth) {
            self.channel = ch;
            self.bw = bw;
        }
        fn set_operating_mode(&mut self, m: OperatingMode) {
            self.mode = m;
        }
        fn filters_set_scanning(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_client(&mut self, _: u8, _: &MacAddr, _: &MacAddr) {}
        fn filters_set_ap(&mut self, _: u8, _: &MacAddr) {}
        fn filters_set_mesh(&mut self, _: u8, _: &MacAddr) {}
        fn hw_crypto_set_key(&mut self, slot: u8, mac: &MacAddr, _: KeyCipher, key: &[u8; 16], _: bool) -> bool {
            self.hw_keys[slot as usize] = Some((*mac, *key));
            true
        }
        fn hw_crypto_clear_key(&mut self, slot: u8) {
            self.hw_keys[slot as usize] = None;
        }
        fn hw_ba_rx_setup(&mut self, _: &MacAddr, _: u8, _: u16, _: u8) -> bool { true }
        fn hw_ba_rx_teardown(&mut self, _: &MacAddr, _: u8) {}
        fn get_iface_mac(&self, iface: sys::rs_mac_interface_type_t) -> MacAddr {
            match iface {
                sys::rs_mac_interface_type_t::AP_1_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE
                | sys::rs_mac_interface_type_t::STA_2_MAC_INTERFACE_TYPE => self.ap_mac,
                sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE => self.mesh_mac,
                sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE => self.sta_mac,
            }
        }
        fn post_wifi_event(&mut self, _: i32, _: &[u8]) {}
        fn notify_coex_tbtt(&mut self) {}
        fn log(&self, _: u8, _: &str, _: &str) {}
    }

    fn rx_meta(ch: u8) -> RxFrameMeta {
        RxFrameMeta {
            rssi: -44,
            rate: PHY_RATE_MCS0_LGI as u8,
            mcs: 4,
            sig_mode: 1,
            cwb: false,
            sgi: true,
            channel: ch,
            secondary_channel: 0,
            filter_match: 0,
            timestamp_us: 0,
            hw_crypto: RxCryptoStatus::None,
        }
    }

    fn encode_tx(tx: &SimTx, io: &SimIo) -> (std::vec::Vec<u8>, RxCryptoStatus) {
        if (tx.flags & (sys::RS_TX_FLAG_HW_ENCRYPT as u8)) == 0 {
            return (tx.payload.clone(), RxCryptoStatus::None);
        }
        let (_, key) = io.hw_keys[tx.crypto_key_slot as usize].unwrap();
        let (_, hlen) = MacHeader::parse(&tx.payload).unwrap();
        let mut chdr = [0u8; 8];
        chdr.copy_from_slice(&tx.payload[hlen..hlen + 8]);
        let (pn, kid) = ccmp_parse_hdr(&chdr).unwrap();
        let plain = &tx.payload[hlen + 8..tx.payload.len() - 8];
        let mut enc = [0u8; 1700];
        let elen = ccmp_encrypt_frame(&Key16::new(key), pn, kid, &tx.payload[..hlen], plain, &mut enc).unwrap();
        (enc[..elen].to_vec(), RxCryptoStatus::HwKeyMiss)
    }

    #[test]
    fn rx_ctrl_abi_size_matches_esp32s3() {
        assert_eq!(core::mem::size_of::<sys::wifi_pkt_rx_ctrl_openmac_t>(), 48);
    }

    #[test]
    fn crypto_ffi_sha256_and_hmac_vectors() {
        let msg = b"abc";
        let addrs = [msg.as_ptr()];
        let lens = [msg.len()];
        let mut digest = [0u8; 32];
        let rc = unsafe { sys::rs_crypto_sha256_vec(1, addrs.as_ptr(), lens.as_ptr(), digest.as_mut_ptr()) };
        assert_eq!(rc, 0);
        assert_eq!(
            digest,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );

        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let d_addrs = [data.as_ptr()];
        let d_lens = [data.len()];
        let mut mac = [0u8; 32];
        let rc = unsafe {
            sys::rs_crypto_hmac_sha256_vec(
                key.as_ptr(),
                key.len(),
                1,
                d_addrs.as_ptr(),
                d_lens.as_ptr(),
                mac.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            mac,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
                0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
                0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
                0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    #[test]
    fn crypto_ffi_pbkdf2_cmac_and_ccm() {
        let mut dk = [0u8; 20];
        let rc = unsafe {
            sys::rs_crypto_pbkdf2_hmac_sha1(
                b"password".as_ptr(),
                8,
                b"salt".as_ptr(),
                4,
                1,
                dk.as_mut_ptr(),
                dk.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            dk,
            [
                0x0c, 0x60, 0xc8, 0x0f, 0x96, 0x1f, 0x0e, 0x71, 0xf3, 0xa9,
                0xb5, 0x24, 0xaf, 0x60, 0x12, 0x06, 0x2f, 0xe0, 0x37, 0xa6,
            ]
        );

        let cmac_key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let mut cmac = [0u8; 16];
        let rc = unsafe {
            sys::rs_crypto_aes_cmac_128_vec(
                cmac_key.as_ptr(),
                0,
                core::ptr::null(),
                core::ptr::null(),
                cmac.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            cmac,
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46,
            ]
        );

        let nonce = [0x11u8; 13];
        let aad = b"ccmp-aad-header";
        let plain = b"hello openmac ccmp-128";
        let mut cipher = [0u8; 22];
        let mut tag = [0u8; 8];
        let mut dec = [0u8; 22];

        let rc = unsafe {
            sys::rs_crypto_aes_ccm_encrypt(
                cmac_key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                plain.as_ptr(),
                plain.len(),
                cipher.as_mut_ptr(),
                tag.as_mut_ptr(),
                tag.len(),
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(&cipher[..], &plain[..]);

        let rc = unsafe {
            sys::rs_crypto_aes_ccm_decrypt(
                cmac_key.as_ptr(),
                nonce.as_ptr(),
                nonce.len(),
                aad.as_ptr(),
                aad.len(),
                cipher.as_ptr(),
                cipher.len(),
                tag.as_ptr(),
                tag.len(),
                dec.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        assert!(ct_eq(&dec, plain));
    }

    #[test]
    fn crypto_ffi_p256_and_rng() {
        let mut rng_buf = [0u8; 32];
        assert_eq!(unsafe { sys::rs_crypto_fill_random(rng_buf.as_mut_ptr(), rng_buf.len()) }, 0);
        assert_ne!(rng_buf, [0u8; 32]);

        let mut scalar_two = [0u8; 32];
        scalar_two[31] = 2;
        let mut g2 = [0u8; 64];
        assert_eq!(
            unsafe { sys::rs_crypto_p256_scalar_mul(scalar_two.as_ptr(), core::ptr::null(), g2.as_mut_ptr()) },
            0
        );
        assert!(unsafe { sys::rs_crypto_p256_point_is_on_curve(g2.as_ptr()) });
        zeroize_bytes(&mut rng_buf);
        assert_eq!(rng_buf, [0u8; 32]);
    }

    #[test]
    fn mac_runtime_apsta_concurrency_and_snapshot_queries() {
        let uplink_ap_mac = [0x02, 0xAA, 0x00, 0x00, 0x00, 0x01];
        let dut_sta_mac = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x01];
        let dut_ap_mac = [0x02, 0xBB, 0x00, 0x00, 0x00, 0x02];
        let client_sta_mac = [0x02, 0xCC, 0x00, 0x00, 0x00, 0x01];

        let mut uplink_cfg = OpenMacConfig::default();
        uplink_cfg.mode = OperatingMode::Ap;
        uplink_cfg.channel = 6;
        uplink_cfg.ap_ssid[..6].copy_from_slice(b"uplink");
        uplink_cfg.ap_ssid_len = 6;
        uplink_cfg.ap_passphrase[..10].copy_from_slice(b"uplinkpass");
        uplink_cfg.ap_passphrase_len = 10;
        uplink_cfg.ap_auth_mode = AuthMode::Wpa2Psk;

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

        let mut client_cfg = OpenMacConfig::default();
        client_cfg.mode = OperatingMode::Sta;
        client_cfg.sta_ssid[..8].copy_from_slice(b"repeater");
        client_cfg.sta_ssid_len = 8;
        client_cfg.sta_passphrase[..12].copy_from_slice(b"repeaterpass");
        client_cfg.sta_passphrase_len = 12;
        client_cfg.sta_auth_mode = AuthMode::Wpa2Psk;

        let mut rt_uplink = std::boxed::Box::new(MacRuntime::empty());
        let mut io_uplink = SimIo::new(uplink_ap_mac, uplink_ap_mac, 1);
        rt_uplink.init(uplink_cfg, 1_000, &mut io_uplink);
        rt_uplink.start(1_000, &mut io_uplink);

        let mut rt_dut = std::boxed::Box::new(MacRuntime::empty());
        let mut io_dut = SimIo::new(dut_sta_mac, dut_ap_mac, 2);
        rt_dut.init(dut_cfg, 1_000, &mut io_dut);
        rt_dut.start(1_000, &mut io_dut);

        let mut rt_client = std::boxed::Box::new(MacRuntime::empty());
        let mut io_client = SimIo::new(client_sta_mac, client_sta_mac, 3);
        rt_client.init(client_cfg, 1_000, &mut io_client);
        rt_client.start(1_000, &mut io_client);

        let mut t = 2_000i64;
        rt_uplink.tick(t, &mut io_uplink);
        for tx in io_uplink.tx_queue.drain(..) {
            rt_dut.on_rx_frame(&tx.payload, &rx_meta(6), RxCryptoStatus::None, t, &mut io_dut);
        }
        rt_dut.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::ApSta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_dut,
        );

        for _ in 0..10 {
            t += 3_000;
            rt_uplink.tick(t, &mut io_uplink);
            rt_dut.tick(t, &mut io_dut);
            rt_client.tick(t, &mut io_client);

            for tx in io_uplink.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_uplink);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_uplink.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_uplink);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
            for tx in io_client.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_client);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
        }
        assert_eq!(rt_dut.sta().unwrap().state, StaState::Connected);
        assert_eq!(rt_dut.ap().unwrap().cfg.channel, 6);

        rt_client.handle_command(
            &MacCommand {
                kind: MacCommandKind::StaConnect,
                mode: OperatingMode::Sta,
                channel: 0,
                bw: ChannelBandwidth::Bw20,
                mac: ZERO_MAC,
                reason_code: 0,
                active_scan: true,
            },
            None,
            t + 500,
            &mut io_client,
        );
        for _ in 0..10 {
            t += 3_000;
            rt_dut.tick(t, &mut io_dut);
            rt_client.tick(t, &mut io_client);
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
            for tx in io_client.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_client);
                rt_dut.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_dut);
            }
        }
        assert_eq!(rt_client.sta().unwrap().state, StaState::Connected);
        assert_eq!(rt_dut.ap().unwrap().authorized_count(), 1);
        assert!(io_dut.hw_keys[0].is_some());
        assert!(io_dut.hw_keys[1].is_some());

        let eth_up = [
            uplink_ap_mac[0], uplink_ap_mac[1], uplink_ap_mac[2], uplink_ap_mac[3], uplink_ap_mac[4], uplink_ap_mac[5],
            dut_sta_mac[0], dut_sta_mac[1], dut_sta_mac[2], dut_sta_mac[3], dut_sta_mac[4], dut_sta_mac[5],
            0x08, 0x00, 1, 2, 3, 4,
        ];
        let eth_down = [
            client_sta_mac[0], client_sta_mac[1], client_sta_mac[2], client_sta_mac[3], client_sta_mac[4], client_sta_mac[5],
            dut_ap_mac[0], dut_ap_mac[1], dut_ap_mac[2], dut_ap_mac[3], dut_ap_mac[4], dut_ap_mac[5],
            0x08, 0x00, 5, 6, 7, 8,
        ];
        assert!(rt_dut.on_tx_netif(
            sys::rs_mac_interface_type_t::STA_1_MAC_INTERFACE_TYPE,
            &eth_up,
            t + 100,
            &mut io_dut
        ));
        assert!(rt_dut.on_tx_netif(
            sys::rs_mac_interface_type_t::AP_2_MAC_INTERFACE_TYPE,
            &eth_down,
            t + 200,
            &mut io_dut
        ));
        for _ in 0..3 {
            t += 3_000;
            rt_dut.tick(t, &mut io_dut);
            for tx in io_dut.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io_dut);
                rt_uplink.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_uplink);
                rt_client.on_rx_frame(&f, &rx_meta(6), st, t, &mut io_client);
            }
        }
        assert_eq!(io_uplink.rx_eth.len(), 1);
        assert_eq!(io_uplink.rx_eth[0].1, eth_up);
        assert_eq!(io_client.rx_eth.len(), 1);
        assert_eq!(io_client.rx_eth[0].1, eth_down);

        publish_snapshot(&rt_dut);
        assert!(rs_mac_get_scan_ap_num() >= 1);
        let mut ap_rec = rs_wifi_scan_record_t::empty();
        assert!(unsafe { rs_mac_sta_get_ap_info(&mut ap_rec) });
        assert_eq!(ap_rec.channel, 6);
        assert_eq!(rs_mac_ap_get_sta_count(), 1);
        let mut mac_out = ZERO_MAC;
        let mut rssi_out = 0i8;
        assert!(unsafe { rs_mac_ap_get_sta_mac(0, mac_out.as_mut_ptr(), &mut rssi_out) });
        assert_eq!(mac_out, client_sta_mac);
        let mut ch_out = 0u8;
        let mut bw_out = sys::rs_chan_bw_t::RS_BW_20;
        assert!(unsafe { rs_mac_get_channel(&mut ch_out, &mut bw_out) });
        assert_eq!(ch_out, 6);

        rt_dut.handle_command(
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
            &mut io_dut,
        );
        assert_eq!(io_dut.mode, OperatingMode::Mesh);
        assert_eq!(rt_dut.cfg.mode, OperatingMode::Mesh);
        assert!(rt_dut.mesh().is_some());
    }

    #[test]
    fn mac_runtime_mesh_mode_peering_and_netif_data() {
        let mac1 = [0x02, 0x00, 0x00, 0x00, 0xAA, 0x01];
        let mac2 = [0x02, 0x00, 0x00, 0x00, 0xAA, 0x02];

        let mut cfg = OpenMacConfig::default();
        cfg.mode = OperatingMode::Mesh;
        cfg.mesh_id[..12].copy_from_slice(b"openmac-mesh");
        cfg.mesh_id_len = 12;
        cfg.mesh_passphrase[..14].copy_from_slice(b"mesh-pass-test");
        cfg.mesh_passphrase_len = 14;
        cfg.mesh_sae_enable = true;
        cfg.mesh_h2e_enable = true;

        let mut rt1 = std::boxed::Box::new(MacRuntime::empty());
        let mut rt2 = std::boxed::Box::new(MacRuntime::empty());
        let mut io1 = SimIo::new(mac1, mac1, 10);
        let mut io2 = SimIo::new(mac2, mac2, 20);
        rt1.init(cfg.clone(), 1_000, &mut io1);
        rt2.init(cfg, 1_000, &mut io2);
        rt1.start(1_000, &mut io1);
        rt2.start(1_000, &mut io2);

        let mut t = 50_000i64;
        for _ in 0..12 {
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1);
                rt2.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io1);
            }
            t += 120_000;
        }
        assert_eq!(rt1.mesh().unwrap().stats().estab_peers, 1);
        assert_eq!(rt2.mesh().unwrap().stats().estab_peers, 1);

        let eth = [
            mac2[0], mac2[1], mac2[2], mac2[3], mac2[4], mac2[5],
            mac1[0], mac1[1], mac1[2], mac1[3], mac1[4], mac1[5],
            0x08, 0x00, 0xca, 0xfe, 0xba, 0xbe,
        ];
        assert!(rt1.on_tx_netif(
            sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE,
            &eth,
            t,
            &mut io1
        ));
        for _ in 0..6 {
            t += 5_000;
            rt1.tick(t, &mut io1);
            rt2.tick(t, &mut io2);
            for tx in io1.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io1);
                rt2.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io2);
            }
            for tx in io2.tx_queue.drain(..).collect::<std::vec::Vec<_>>() {
                let (f, st) = encode_tx(&tx, &io2);
                rt1.on_rx_frame(&f, &rx_meta(1), st, t + 500, &mut io1);
            }
        }
        assert_eq!(io2.rx_eth.len(), 1);
        assert_eq!(io2.rx_eth[0].0, sys::rs_mac_interface_type_t::MESH_1_MAC_INTERFACE_TYPE);
        assert_eq!(io2.rx_eth[0].1, eth);
    }
}
