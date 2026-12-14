//! Pure-Rust replacement for `main/csi.c` (ESP32-S3 CSI DMA compaction & register control).

use core::ffi::c_void;
use core::ptr;

pub const OPENMAC_CSI_MAX_BYTES: usize = 640;
pub const OPENMAC_CSI_RX_CTRL_WORDS: usize = 12;
pub const OPENMAC_CSI_RX_CTRL_PREFIX_B: usize = 44;
pub const OPENMAC_CSI_RX_CTRL_BYTES: usize = 48;

pub const OPENMAC_PHY_FLAG_HT: u16 = 1 << 0;
pub const OPENMAC_PHY_FLAG_SECONDARY_PRESENT: u16 = 1 << 1;
pub const OPENMAC_PHY_FLAG_STBC: u16 = 1 << 2;
pub const OPENMAC_PHY_FLAG_LDPC: u16 = 1 << 3;
pub const OPENMAC_PHY_FLAG_SHORT_GI: u16 = 1 << 4;
pub const OPENMAC_PHY_FLAG_SOUNDING_NDP: u16 = 1 << 5;
pub const OPENMAC_PHY_FLAG_VHT: u16 = 1 << 7;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct openmac_csi_packet_t {
    pub csi_buf: [i8; OPENMAC_CSI_MAX_BYTES],
    pub csi_len: u16,
    pub tx_mac: [u8; 6],
    pub rx_mac: [u8; 6],
    pub frame_ctrl0: u8,
    pub rx_seq: u16,
    pub rx_gain_db_q4: i16,
    pub cfo_hz: i32,
    pub device_time_us: u64,
    pub hw_timestamp_us: u32,
    pub relay_turnaround_us: u32,
    pub channel: u8,
    pub secondary_channel: u8,
    pub bandwidth_mhz: u8,
    pub rssi: i8,
    pub noise_floor: i8,
    pub phy_flags: u16,
    pub sig_mode: u8,
    pub mcs: u8,
    pub rate: u8,
    pub cwb: bool,
    pub first_word_invalid: bool,
}

impl openmac_csi_packet_t {
    pub const fn zeroed() -> Self {
        Self {
            csi_buf: [0; OPENMAC_CSI_MAX_BYTES],
            csi_len: 0,
            tx_mac: [0; 6],
            rx_mac: [0; 6],
            frame_ctrl0: 0,
            rx_seq: 0,
            rx_gain_db_q4: 0,
            cfo_hz: 0,
            device_time_us: 0,
            hw_timestamp_us: 0,
            relay_turnaround_us: 0,
            channel: 0,
            secondary_channel: 0,
            bandwidth_mhz: 0,
            rssi: 0,
            noise_floor: 0,
            phy_flags: 0,
            sig_mode: 0,
            mcs: 0,
            rate: 0,
            cwb: false,
            first_word_invalid: false,
        }
    }
}

pub type openmac_csi_ext_cb_t = Option<unsafe extern "C" fn(*mut c_void, *const openmac_csi_packet_t)>;

#[inline(always)]
unsafe fn read_le32_unaligned(p: *const u8) -> u32 {
    u32::from_le_bytes([*p, *p.add(1), *p.add(2), *p.add(3)])
}

#[no_mangle]
pub extern "C" fn openmac_csi_len_align(raw_len: u16) -> u16 {
    if raw_len != 0 {
        (raw_len + 3) & !3
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn openmac_csi_check_first_word_invalid(_rx_ctrl_words: *const u32) -> bool {
    false
}

#[no_mangle]
pub unsafe extern "C" fn openmac_csi_extract_cfo_hz(rx_ctrl_words: *const u32) -> i32 {
    if rx_ctrl_words.is_null() {
        return 0;
    }
    let w0 = *rx_ctrl_words;
    let w4 = *rx_ctrl_words.add(4);
    let rate = (w0 >> 8) & 0x1f;
    let sig_mode = (w0 >> 14) & 0x03;

    if sig_mode != 0 || rate >= 8 {
        let mut raw = ((w4 >> 10) & 0x3ff) as i32;
        if raw > 511 {
            raw -= 1024;
        }
        (raw * 16000) / 13
    } else {
        let raw = (w4 & 0xffff) as u16 as i16 as i32;
        (raw * 1000) / 48
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_csi_compute_phy_flags(rx_ctrl_words: *const u32) -> u16 {
    if rx_ctrl_words.is_null() {
        return 0;
    }
    let w0 = *rx_ctrl_words;
    let w1 = *rx_ctrl_words.add(1);
    let w2 = *rx_ctrl_words.add(2);

    let sig_mode = (w0 >> 14) & 0x03;
    let cwb = (w1 >> 7) & 0x01;
    let not_sounding = (w1 >> 25) & 0x01;
    let stbc = (w1 >> 28) & 0x03;
    let fec_coding = (w1 >> 30) & 0x01;
    let sgi = (w1 >> 31) & 0x01;
    let secondary_chan = (w2 >> 20) & 0x0f;

    let mut flags = 0u16;
    if sig_mode == 1 {
        flags |= OPENMAC_PHY_FLAG_HT;
        if not_sounding == 0 {
            flags |= OPENMAC_PHY_FLAG_SOUNDING_NDP;
        }
    } else if sig_mode == 3 {
        flags |= OPENMAC_PHY_FLAG_VHT;
    }
    if cwb != 0 || secondary_chan != 0 {
        flags |= OPENMAC_PHY_FLAG_SECONDARY_PRESENT;
    }
    if stbc != 0 {
        flags |= OPENMAC_PHY_FLAG_STBC;
    }
    if fec_coding != 0 {
        flags |= OPENMAC_PHY_FLAG_LDPC;
    }
    if sgi != 0 {
        flags |= OPENMAC_PHY_FLAG_SHORT_GI;
    }
    flags
}

#[no_mangle]
pub unsafe extern "C" fn openmac_csi_extract_from_dma_buf(
    dma_buf: *mut u8,
    dma_len: u16,
    out_new_dma_len: *mut u16,
    out_pkt: *mut openmac_csi_packet_t,
) -> bool {
    if !out_new_dma_len.is_null() {
        *out_new_dma_len = dma_len;
    }
    if dma_buf.is_null() || (dma_len as usize) < OPENMAC_CSI_RX_CTRL_BYTES {
        return false;
    }

    let mut words = [0u32; OPENMAC_CSI_RX_CTRL_WORDS];
    for i in 0..11 {
        words[i] = read_le32_unaligned(dma_buf.add(i * 4));
    }

    let csi_len_raw = ((words[7] >> 8) & 0x3ff) as u16;
    if csi_len_raw == 0 {
        return false;
    }

    let csi_len_aligned = openmac_csi_len_align(csi_len_raw) as usize;
    if OPENMAC_CSI_RX_CTRL_BYTES + csi_len_aligned > dma_len as usize {
        return false;
    }

    let tail_offset = OPENMAC_CSI_RX_CTRL_PREFIX_B + csi_len_aligned;
    let tail_len = (dma_len as usize) - tail_offset;
    words[11] = read_le32_unaligned(dma_buf.add(tail_offset));

    let mut extracted = false;
    if !out_pkt.is_null() && (csi_len_raw as usize) <= OPENMAC_CSI_MAX_BYTES {
        *out_pkt = openmac_csi_packet_t::zeroed();
        let pkt = &mut *out_pkt;
        ptr::copy_nonoverlapping(
            dma_buf.add(OPENMAC_CSI_RX_CTRL_PREFIX_B) as *const i8,
            pkt.csi_buf.as_mut_ptr(),
            csi_len_raw as usize,
        );
        pkt.csi_len = csi_len_raw;

        pkt.rssi = (words[0] & 0xff) as u8 as i8;
        pkt.rate = ((words[0] >> 8) & 0x1f) as u8;
        pkt.sig_mode = ((words[0] >> 14) & 0x03) as u8;
        pkt.mcs = (words[1] & 0x7f) as u8;
        pkt.cwb = ((words[1] >> 7) & 0x01) != 0;
        pkt.channel = ((words[2] >> 16) & 0x0f) as u8;
        pkt.secondary_channel = ((words[2] >> 20) & 0x0f) as u8;
        pkt.bandwidth_mhz = if pkt.cwb { 40 } else { 20 };
        pkt.hw_timestamp_us = words[3];
        pkt.cfo_hz = openmac_csi_extract_cfo_hz(words.as_ptr());
        pkt.noise_floor = (words[5] & 0xff) as u8 as i8;
        pkt.phy_flags = openmac_csi_compute_phy_flags(words.as_ptr());
        pkt.first_word_invalid = openmac_csi_check_first_word_invalid(words.as_ptr());

        let sig_len = (words[11] & 0xfff) as usize;
        let mpdu = dma_buf.add(tail_offset + 4);
        let mpdu_avail = tail_len.saturating_sub(4);
        let mpdu_len = sig_len.min(mpdu_avail);
        if mpdu_len >= 1 {
            pkt.frame_ctrl0 = *mpdu;
        }
        if mpdu_len >= 10 {
            ptr::copy_nonoverlapping(mpdu.add(4), pkt.rx_mac.as_mut_ptr(), 6);
        }
        if mpdu_len >= 16 {
            ptr::copy_nonoverlapping(mpdu.add(10), pkt.tx_mac.as_mut_ptr(), 6);
        }
        if mpdu_len >= 24 {
            pkt.rx_seq = u16::from_le_bytes([*mpdu.add(22), *mpdu.add(23)]);
        }
        extracted = true;
    }

    ptr::copy(
        dma_buf.add(tail_offset),
        dma_buf.add(OPENMAC_CSI_RX_CTRL_PREFIX_B),
        tail_len,
    );
    if !out_new_dma_len.is_null() {
        *out_new_dma_len = (OPENMAC_CSI_RX_CTRL_PREFIX_B + tail_len) as u16;
    }

    extracted
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub mod device {
    use super::*;
    use core::cell::UnsafeCell;
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use openmac_idf_sys::mmio;
    use openmac_idf_sys::raw as idf;
    use openmac_idf_sys::rtos::Spinlock;
    use rust_crate::ffi::sys::{dma_list_item, rs_chan_bw_t, wifi_pkt_rx_ctrl_openmac_t};

    #[repr(C)]
    struct WifiCsiInfo {
        rx_ctrl: wifi_pkt_rx_ctrl_openmac_t,
        mac: [u8; 6],
        dmac: [u8; 6],
        first_word_invalid: bool,
        buf: *mut i8,
        len: u16,
        hdr: *mut u8,
        payload: *mut u8,
        payload_len: u16,
        rx_seq: u16,
    }

    const S3_MAC_CSI_EN_REG: u32 = 0x6003_309c;
    const S3_MAC_CSI_EN_BIT: u32 = 1 << 23;
    const S3_MAC_ACK_CSI_REG0: u32 = 0x6003_3100;
    const S3_MAC_ACK_CSI_REG1: u32 = 0x6003_3104;
    const S3_MAC_ACK_CSI_BIT: u32 = 1 << 29;
    const S3_MAC_DMA_INT_ENA_REG: u32 = 0x6003_3c34;
    const S3_MAC_DMA_INT_RX_START: u32 = 1 << 3;
    const S3_BB_CSI_CFG_REG: u32 = 0x6001_cd0c;
    const S3_BB_CSI_HTLTF_BIT: u32 = 1 << 0;
    const S3_BB_CSI_LLTF_BIT: u32 = 1 << 1;
    const S3_BB_CSI_STBC_BIT: u32 = 1 << 2;
    const S3_BB_CSI_MANU_SCALE_BIT: u32 = 1 << 3;
    const S3_BB_CSI_SHIFT_MASK: u32 = 0x0f << 4;
    const S3_BB_CHAN_FILT_REG0: u32 = 0x6001_cd04;
    const S3_BB_CHAN_FILT_REG1: u32 = 0x6001_cd08;
    const S3_BB_CHAN_FILT_DIS_BIT: u32 = 1 << 28;
    const S3_BB_CHAN_FILT_LOW_MASK: u32 = 0x0000_0007;
    const S3_BB_LTF_MERGE_REG: u32 = 0x6001_c074;
    const S3_BB_LTF_MERGE_DIS_BIT: u32 = 1 << 13;
    const PHY_S3_BB_RX_GAIN_LIVE_REG: u32 = 0x6001_c06c;

    struct SyncCell<T>(UnsafeCell<T>);
    unsafe impl<T> Sync for SyncCell<T> {}
    impl<T> SyncCell<T> {
        const fn new(v: T) -> Self {
            Self(UnsafeCell::new(v))
        }
        #[inline(always)]
        fn get(&self) -> *mut T {
            self.0.get()
        }
    }

    #[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
    static CSI_MUX: Spinlock = Spinlock::new();
    #[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
    static CSI_ENABLED: AtomicBool = AtomicBool::new(false);
    #[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
    static ISR_LATCHED_RX_GAIN: AtomicU8 = AtomicU8::new(0);
    #[cfg_attr(target_arch = "xtensa", link_section = ".dram1.openmac")]
    static ISR_RX_GAIN_VALID: AtomicBool = AtomicBool::new(false);
    static LAST_TX_TIME_US: SyncCell<i64> = SyncCell::new(0);

    static CSI_CFG: SyncCell<idf::wifi_csi_config_t> = SyncCell::new(idf::wifi_csi_config_t {
        lltf_en: true,
        htltf_en: true,
        stbc_htltf2_en: false,
        ltf_merge_en: false,
        channel_filter_en: false,
        manu_scale: false,
        shift: 0,
        dump_ack_en: false,
    });
    static IDF_CB: SyncCell<(idf::wifi_csi_cb_t, *mut c_void)> = SyncCell::new((None, ptr::null_mut()));
    static EXT_CB: SyncCell<(openmac_csi_ext_cb_t, *mut c_void)> = SyncCell::new((None, ptr::null_mut()));
    static CSI_SCRATCH: SyncCell<openmac_csi_packet_t> = SyncCell::new(openmac_csi_packet_t::zeroed());

    extern "C" {
        fn phy_s3_is_rx_gain_forced(out_gain_idx: *mut u8) -> bool;
        fn phy_s3_get_rx_gain() -> u8;
    }

    unsafe fn apply_csi_hw_registers_locked() {
        if !openmac_idf_sys::IS_ESP32S3 {
            return;
        }
        let cfg = &*CSI_CFG.get();
        let mut cfg_val = mmio::read32(S3_BB_CSI_CFG_REG);
        cfg_val &= !(S3_BB_CSI_HTLTF_BIT
            | S3_BB_CSI_LLTF_BIT
            | S3_BB_CSI_STBC_BIT
            | S3_BB_CSI_MANU_SCALE_BIT
            | S3_BB_CSI_SHIFT_MASK);
        if cfg.htltf_en {
            cfg_val |= S3_BB_CSI_HTLTF_BIT;
        }
        if cfg.lltf_en {
            cfg_val |= S3_BB_CSI_LLTF_BIT;
        }
        if cfg.stbc_htltf2_en {
            cfg_val |= S3_BB_CSI_STBC_BIT;
        }
        if cfg.manu_scale {
            cfg_val |= S3_BB_CSI_MANU_SCALE_BIT;
        }
        cfg_val |= ((cfg.shift & 0x0f) as u32) << 4;
        mmio::write32(S3_BB_CSI_CFG_REG, cfg_val);

        if cfg.channel_filter_en {
            mmio::clear_bits32(S3_BB_CHAN_FILT_REG0, S3_BB_CHAN_FILT_DIS_BIT);
            mmio::clear_bits32(S3_BB_CHAN_FILT_REG1, S3_BB_CHAN_FILT_DIS_BIT);
        } else {
            mmio::rmw32(S3_BB_CHAN_FILT_REG0, S3_BB_CHAN_FILT_LOW_MASK, S3_BB_CHAN_FILT_DIS_BIT);
            mmio::rmw32(S3_BB_CHAN_FILT_REG1, S3_BB_CHAN_FILT_LOW_MASK, S3_BB_CHAN_FILT_DIS_BIT);
        }

        if cfg.ltf_merge_en {
            mmio::clear_bits32(S3_BB_LTF_MERGE_REG, S3_BB_LTF_MERGE_DIS_BIT);
        } else {
            mmio::set_bits32(S3_BB_LTF_MERGE_REG, S3_BB_LTF_MERGE_DIS_BIT);
        }

        if cfg.dump_ack_en {
            mmio::set_bits32(S3_MAC_ACK_CSI_REG0, S3_MAC_ACK_CSI_BIT);
            mmio::set_bits32(S3_MAC_ACK_CSI_REG1, S3_MAC_ACK_CSI_BIT);
        } else {
            mmio::clear_bits32(S3_MAC_ACK_CSI_REG0, S3_MAC_ACK_CSI_BIT);
            mmio::clear_bits32(S3_MAC_ACK_CSI_REG1, S3_MAC_ACK_CSI_BIT);
        }

        if CSI_ENABLED.load(Ordering::Relaxed) {
            mmio::set_bits32(S3_MAC_CSI_EN_REG, S3_MAC_CSI_EN_BIT);
            mmio::set_bits32(S3_MAC_DMA_INT_ENA_REG, S3_MAC_DMA_INT_RX_START);
        } else {
            mmio::clear_bits32(S3_MAC_CSI_EN_REG, S3_MAC_CSI_EN_BIT);
            mmio::clear_bits32(S3_MAC_DMA_INT_ENA_REG, S3_MAC_DMA_INT_RX_START);
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_set_config(config: *const idf::wifi_csi_config_t) -> idf::esp_err_t {
        if !openmac_idf_sys::IS_ESP32S3 {
            return idf::ESP_ERR_NOT_SUPPORTED as idf::esp_err_t;
        }
        if config.is_null() || (*config).shift > 15 {
            return idf::ESP_ERR_INVALID_ARG as idf::esp_err_t;
        }
        CSI_MUX.enter();
        *CSI_CFG.get() = *config;
        if CSI_ENABLED.load(Ordering::Relaxed) {
            apply_csi_hw_registers_locked();
        }
        CSI_MUX.exit();
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_set_enable(enable: bool) -> idf::esp_err_t {
        if !openmac_idf_sys::IS_ESP32S3 {
            return idf::ESP_ERR_NOT_SUPPORTED as idf::esp_err_t;
        }
        CSI_MUX.enter();
        CSI_ENABLED.store(enable, Ordering::Release);
        apply_csi_hw_registers_locked();
        CSI_MUX.exit();
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_register_cb(
        cb: idf::wifi_csi_cb_t,
        ctx: *mut c_void,
    ) -> idf::esp_err_t {
        if !openmac_idf_sys::IS_ESP32S3 {
            return idf::ESP_ERR_NOT_SUPPORTED as idf::esp_err_t;
        }
        CSI_MUX.enter();
        *IDF_CB.get() = (cb, ctx);
        CSI_MUX.exit();
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_register_ext_cb(
        cb: openmac_csi_ext_cb_t,
        ctx: *mut c_void,
    ) -> idf::esp_err_t {
        if !openmac_idf_sys::IS_ESP32S3 {
            return idf::ESP_ERR_NOT_SUPPORTED as idf::esp_err_t;
        }
        CSI_MUX.enter();
        *EXT_CB.get() = (cb, ctx);
        CSI_MUX.exit();
        idf::ESP_OK as idf::esp_err_t
    }

    #[no_mangle]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub extern "C" fn openmac_csi_is_enabled() -> bool {
        if !openmac_idf_sys::IS_ESP32S3 {
            return false;
        }
        CSI_ENABLED.load(Ordering::Relaxed)
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_reapply_hw_config() {
        if !openmac_idf_sys::IS_ESP32S3 {
            return;
        }
        CSI_MUX.enter();
        if CSI_ENABLED.load(Ordering::Relaxed) {
            apply_csi_hw_registers_locked();
        }
        CSI_MUX.exit();
    }

    #[no_mangle]
    #[cfg_attr(target_arch = "xtensa", link_section = ".iram1.openmac")]
    pub unsafe extern "C" fn openmac_csi_isr_latch_rx_gain() {
        if !openmac_idf_sys::IS_ESP32S3 {
            return;
        }
        let g = (mmio::read32(PHY_S3_BB_RX_GAIN_LIVE_REG) & 0xff) as u8;
        ISR_LATCHED_RX_GAIN.store(g, Ordering::Relaxed);
        ISR_RX_GAIN_VALID.store(true, Ordering::Release);
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_note_tx_us(tx_time_us: i64) {
        CSI_MUX.enter();
        *LAST_TX_TIME_US.get() = tx_time_us;
        CSI_MUX.exit();
    }

    #[no_mangle]
    pub unsafe extern "C" fn openmac_csi_process_rx_dma_item(
        item: *mut dma_list_item,
        current_channel: u8,
        current_bw: rs_chan_bw_t,
    ) {
        if !openmac_idf_sys::IS_ESP32S3 {
            return;
        }
        if item.is_null() || (*item).packet.is_null() || ((*item).length() as usize) < OPENMAC_CSI_RX_CTRL_BYTES {
            return;
        }

        let cur_len = (*item).length() as u16;
        let mut new_len = cur_len;
        let scratch = &mut *CSI_SCRATCH.get();
        let got_csi = openmac_csi_extract_from_dma_buf(
            (*item).packet as *mut u8,
            cur_len,
            &mut new_len,
            scratch,
        );
        (*item).set_length(new_len);

        if !got_csi {
            return;
        }

        let now_us = idf::esp_timer_get_time();
        scratch.device_time_us = if now_us > 0 { now_us as u64 } else { 0 };

        if scratch.channel == 0 {
            scratch.channel = current_channel;
        }
        if scratch.secondary_channel == 0 && current_bw != rs_chan_bw_t::RS_BW_20 {
            scratch.secondary_channel = if current_bw == rs_chan_bw_t::RS_BW_40_ABOVE { 1 } else { 2 };
        }

        let mut gain_idx = 0u8;
        if phy_s3_is_rx_gain_forced(&mut gain_idx) {
            scratch.rx_gain_db_q4 = (gain_idx as i16) * 16;
        } else if ISR_RX_GAIN_VALID.load(Ordering::Acquire) {
            scratch.rx_gain_db_q4 = (ISR_LATCHED_RX_GAIN.load(Ordering::Relaxed) as i16) * 16;
        } else {
            scratch.rx_gain_db_q4 = (phy_s3_get_rx_gain() as i16) * 16;
        }

        CSI_MUX.enter();
        let last_tx = *LAST_TX_TIME_US.get();
        let (idf_cb, idf_ctx) = *IDF_CB.get();
        let (ext_cb, ext_ctx) = *EXT_CB.get();
        CSI_MUX.exit();

        if last_tx > 0 && now_us >= last_tx && (now_us - last_tx) <= 1_000_000 {
            scratch.relay_turnaround_us = (now_us - last_tx) as u32;
        } else {
            scratch.relay_turnaround_us = 0;
        }

        if let Some(cb) = ext_cb {
            cb(ext_ctx, scratch as *const openmac_csi_packet_t);
        }

        if let Some(cb) = idf_cb {
            let mut info: WifiCsiInfo = core::mem::zeroed();
            let pkt = (*item).packet;
            info.rx_ctrl = (*pkt).rx_ctrl;
            info.mac = scratch.tx_mac;
            info.dmac = scratch.rx_mac;
            info.first_word_invalid = scratch.first_word_invalid;
            info.buf = scratch.csi_buf.as_mut_ptr();
            info.len = scratch.csi_len;
            let payload_ptr = (*pkt).payload.as_mut_ptr();
            info.hdr = payload_ptr;
            info.payload = payload_ptr;
            info.payload_len = (*pkt).rx_ctrl.sig_len() as u16;
            info.rx_seq = scratch.rx_seq;
            cb(idf_ctx, &mut info as *mut WifiCsiInfo as *mut idf::wifi_csi_info_t);
        }
    }
}

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
pub use device::*;
