//! Pure-Rust replacement for `main/coex_pti.c`.

pub const OPENMAC_COEX_EVT_WIFI_NORMAL: u8 = 1;
pub const OPENMAC_COEX_EVT_WIFI_BEACON_RX: u8 = 2;
pub const OPENMAC_COEX_EVT_WIFI_RX_ACK: u8 = 3;
pub const OPENMAC_COEX_EVT_WIFI_BEACON_TX: u8 = 4;
pub const OPENMAC_COEX_EVT_WIFI_DEFAULT: u8 = 15;
pub const OPENMAC_COEX_EVT_WIFI_CONNLESS: u8 = 38;
pub const OPENMAC_COEX_EVT_WIFI_PROBE_REQ: u8 = 39;
pub const OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT: u8 = 40;

pub const OPENMAC_COEX_PTI_FALLBACK_DEFAULT: u8 = 1;
pub const OPENMAC_COEX_PTI_FALLBACK_CONNLESS: u8 = 8;
pub const OPENMAC_COEX_PTI_FALLBACK_NORMAL: u8 = 10;
pub const OPENMAC_COEX_PTI_FALLBACK_BEACON_RX: u8 = 12;
pub const OPENMAC_COEX_PTI_FALLBACK_RX_ACK: u8 = 12;
pub const OPENMAC_COEX_PTI_FALLBACK_BEACON_TX: u8 = 14;
pub const OPENMAC_COEX_PTI_FALLBACK_PROBE_REQ: u8 = 14;
pub const OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT: u8 = 14;

pub const OPENMAC_COEX_TX_MGMT_DUR_US: u16 = 4000;
pub const OPENMAC_COEX_TX_REQ_CAP_US: u32 = 20000;

pub const OPENMAC_COEX_WIFI_STAT_CONNECTING: u32 = 0x0001;
pub const OPENMAC_COEX_WIFI_STAT_SCANNING: u32 = 0x0002;
pub const OPENMAC_COEX_WIFI_STAT_CONN: u32 = 0x0004;
pub const OPENMAC_COEX_WIFI_STAT_CONNLESS: u32 = 0x0040;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum openmac_coex_tx_class_t {
    OPENMAC_COEX_TX_DATA = 0,
    OPENMAC_COEX_TX_BEACON = 1,
    OPENMAC_COEX_TX_PROBE_REQ = 2,
    OPENMAC_COEX_TX_CRITICAL_MGMT = 3,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct openmac_coex_tx_policy_t {
    pub tx_class: openmac_coex_tx_class_t,
    pub pti_event: u8,
    pub req_event: u8,
    pub fallback_pti: u8,
    pub tx_dur_us: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct openmac_coex_tx_pti_regs_t {
    pub pti_a: u8,
    pub pti_b: u8,
    pub pti_c: u8,
    pub pti_d: u8,
    pub pti_e: u8,
    pub dur_us: u16,
}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_classify_tx_frame(
    frame: *const u8,
    len: usize,
    out: *mut openmac_coex_tx_policy_t,
) {
    if out.is_null() {
        return;
    }

    let out = &mut *out;
    out.tx_class = openmac_coex_tx_class_t::OPENMAC_COEX_TX_DATA;
    out.pti_event = OPENMAC_COEX_EVT_WIFI_NORMAL;
    out.req_event = 0;
    out.fallback_pti = OPENMAC_COEX_PTI_FALLBACK_NORMAL;
    out.tx_dur_us = 0;

    if frame.is_null() || len < 2 {
        return;
    }

    let fc0 = *frame;
    let ftype = (fc0 >> 2) & 0x03;
    let subtype = (fc0 >> 4) & 0x0f;

    if ftype == 0 {
        match subtype {
            8 => {
                out.tx_class = openmac_coex_tx_class_t::OPENMAC_COEX_TX_BEACON;
                out.pti_event = OPENMAC_COEX_EVT_WIFI_BEACON_TX;
                out.req_event = 0;
                out.fallback_pti = OPENMAC_COEX_PTI_FALLBACK_BEACON_TX;
                out.tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
            }
            4 => {
                out.tx_class = openmac_coex_tx_class_t::OPENMAC_COEX_TX_PROBE_REQ;
                out.pti_event = OPENMAC_COEX_EVT_WIFI_PROBE_REQ;
                out.req_event = OPENMAC_COEX_EVT_WIFI_PROBE_REQ;
                out.fallback_pti = OPENMAC_COEX_PTI_FALLBACK_PROBE_REQ;
                out.tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
            }
            0 | 1 | 2 | 3 | 5 | 10 | 11 | 12 | 13 => {
                out.tx_class = openmac_coex_tx_class_t::OPENMAC_COEX_TX_CRITICAL_MGMT;
                out.pti_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
                out.req_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
                out.fallback_pti = OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT;
                out.tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
            }
            _ => {
                out.tx_class = openmac_coex_tx_class_t::OPENMAC_COEX_TX_CRITICAL_MGMT;
                out.pti_event = OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT;
                out.req_event = 0;
                out.fallback_pti = OPENMAC_COEX_PTI_FALLBACK_CRITICAL_MGMT;
                out.tx_dur_us = OPENMAC_COEX_TX_MGMT_DUR_US;
            }
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn openmac_coex_compute_tx_pti(
    base_pti: u8,
    frame_pti: u8,
    dur_us: u16,
    out: *mut openmac_coex_tx_pti_regs_t,
) {
    if out.is_null() {
        return;
    }
    let b = base_pti & 0x0f;
    let f = frame_pti & 0x0f;
    let out = &mut *out;
    out.pti_a = if b < f { b } else { f };
    out.pti_b = f;
    out.pti_c = f;
    out.pti_d = f;
    out.pti_e = f;
    out.dur_us = dur_us.min(0x0fff);
}

#[no_mangle]
pub extern "C" fn openmac_coex_pack_tx_config_pti(orig_tx_cfg: u32, pti_a: u8) -> u32 {
    (orig_tx_cfg & 0x0fff_ffff) | (((pti_a & 0x0f) as u32) << 28)
}

#[no_mangle]
pub extern "C" fn openmac_coex_pack_tx_plcp2_pti(
    orig_plcp2: u32,
    pti_b: u8,
    pti_c: u8,
    pti_d: u8,
    pti_e: u8,
    dur_us: u16,
) -> u32 {
    let mut val = orig_plcp2 & 0x0000_000f;
    val |= ((pti_d & 0x0f) as u32) << 4;
    val |= ((pti_c & 0x0f) as u32) << 8;
    val |= ((pti_b & 0x0f) as u32) << 12;
    val |= ((pti_e & 0x0f) as u32) << 16;
    val |= ((dur_us & 0x0fff) as u32) << 20;
    val
}

#[no_mangle]
pub extern "C" fn openmac_coex_pack_rx_pti(
    orig_reg: u32,
    rx_active_pti: u8,
    rx_ack_pti: u8,
) -> u32 {
    (orig_reg & 0xffff_ff00) | ((rx_active_pti & 0x0f) as u32) | (((rx_ack_pti & 0x0f) as u32) << 4)
}

#[no_mangle]
pub extern "C" fn openmac_coex_pack_default_pti(orig_reg: u32, default_pti: u8) -> u32 {
    (orig_reg & 0xffff_f0ff) | (((default_pti & 0x0f) as u32) << 8)
}

#[no_mangle]
pub extern "C" fn openmac_coex_pack_rx_beacon_pti(orig_reg: u32, beacon_pti: u8) -> u32 {
    (orig_reg & 0xffff_0fff) | (((beacon_pti & 0x0f) as u32) << 12)
}

#[no_mangle]
pub extern "C" fn openmac_coex_calc_schm_slice_us(
    duration: u8,
    period: u8,
    interval_us: u32,
) -> u32 {
    let us = (duration as u64) * (period as u64) * (interval_us as u64);
    if us > 0x00ff_ffff {
        0x00ff_ffff
    } else {
        us as u32
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;

    #[test]
    fn classify_frames() {
        let mut pol = MaybeUninit::<openmac_coex_tx_policy_t>::uninit();
        let mut frame = [0u8; 24];

        unsafe {
            openmac_coex_classify_tx_frame(core::ptr::null(), 0, pol.as_mut_ptr());
            let p = pol.assume_init();
            assert_eq!(p.tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_DATA);
            assert_eq!(p.pti_event, OPENMAC_COEX_EVT_WIFI_NORMAL);
            assert_eq!(p.req_event, 0);
            assert_eq!(p.fallback_pti, OPENMAC_COEX_PTI_FALLBACK_NORMAL);
            assert_eq!(p.tx_dur_us, 0);

            frame[0] = 0x80;
            openmac_coex_classify_tx_frame(frame.as_ptr(), 1, pol.as_mut_ptr());
            assert_eq!(pol.assume_init().tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_DATA);

            openmac_coex_classify_tx_frame(frame.as_ptr(), frame.len(), pol.as_mut_ptr());
            let p = pol.assume_init();
            assert_eq!(p.tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_BEACON);
            assert_eq!(p.pti_event, OPENMAC_COEX_EVT_WIFI_BEACON_TX);
            assert_eq!(p.req_event, 0);
            assert_eq!(p.fallback_pti, 14);
            assert_eq!(p.tx_dur_us, 4000);

            frame[0] = 0x40;
            openmac_coex_classify_tx_frame(frame.as_ptr(), frame.len(), pol.as_mut_ptr());
            let p = pol.assume_init();
            assert_eq!(p.tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_PROBE_REQ);
            assert_eq!(p.req_event, OPENMAC_COEX_EVT_WIFI_PROBE_REQ);

            for &fc0 in &[0xB0u8, 0xD0, 0x00, 0x10, 0x20, 0x30, 0x50, 0xA0, 0xC0] {
                frame[0] = fc0;
                openmac_coex_classify_tx_frame(frame.as_ptr(), frame.len(), pol.as_mut_ptr());
                let p = pol.assume_init();
                assert_eq!(p.tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_CRITICAL_MGMT);
                assert_eq!(p.req_event, OPENMAC_COEX_EVT_WIFI_CRITICAL_MGMT);
                assert_eq!(p.tx_dur_us, 4000);
            }

            for &fc0 in &[0x08u8, 0x88, 0xD4] {
                frame[0] = fc0;
                openmac_coex_classify_tx_frame(frame.as_ptr(), frame.len(), pol.as_mut_ptr());
                let p = pol.assume_init();
                assert_eq!(p.tx_class, openmac_coex_tx_class_t::OPENMAC_COEX_TX_DATA);
                assert_eq!(p.req_event, 0);
            }
        }
    }

    #[test]
    fn compute_tx_pti_and_pack_registers() {
        let mut regs = MaybeUninit::<openmac_coex_tx_pti_regs_t>::uninit();
        unsafe {
            openmac_coex_compute_tx_pti(10, 14, 4000, regs.as_mut_ptr());
            let r = regs.assume_init();
            assert_eq!((r.pti_a, r.pti_b, r.pti_c, r.pti_d, r.pti_e, r.dur_us), (10, 14, 14, 14, 14, 4000));

            openmac_coex_compute_tx_pti(10, 6, 0, regs.as_mut_ptr());
            let r = regs.assume_init();
            assert_eq!((r.pti_a, r.pti_b, r.dur_us), (6, 6, 0));

            openmac_coex_compute_tx_pti(0xFA, 0xFE, 0xFFFF, regs.as_mut_ptr());
            let r = regs.assume_init();
            assert_eq!((r.pti_a, r.pti_b, r.dur_us), (0x0A, 0x0E, 0x0FFF));
        }

        assert_eq!(openmac_coex_pack_tx_config_pti(0xF234_567A, 0x0A), 0xA234_567A);
        assert_eq!(
            openmac_coex_pack_tx_plcp2_pti(0xFFFF_FFF5, 0xB, 0xC, 0xD, 0xE, 0xFA0),
            0xFA0E_BCD5
        );
        assert_eq!(openmac_coex_pack_rx_pti(0x1234_56FF, 0x0, 0xC), 0x1234_56C0);
        let def_reg = openmac_coex_pack_default_pti(0xABCD_FF99, 0x1);
        assert_eq!(def_reg, 0xABCD_F199);
        assert_eq!(openmac_coex_pack_rx_beacon_pti(def_reg, 0xC), 0xABCD_C199);
        assert_eq!(openmac_coex_calc_schm_slice_us(50, 1, 1024), 51200);
        assert_eq!(openmac_coex_calc_schm_slice_us(50, 1, 1000), 50000);
        assert_eq!(openmac_coex_calc_schm_slice_us(255, 255, 100_000), 0x00FF_FFFF);
    }
}
