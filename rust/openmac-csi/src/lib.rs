#![cfg_attr(all(not(test), any(target_arch = "xtensa", target_os = "none")), no_std)]
#![allow(non_camel_case_types)]

#[cfg(any(target_arch = "xtensa", target_os = "none"))]
extern crate rust_crate;

pub mod csi;
pub mod stream;

pub use csi::{
    openmac_csi_check_first_word_invalid, openmac_csi_compute_phy_flags,
    openmac_csi_ext_cb_t, openmac_csi_extract_cfo_hz, openmac_csi_extract_from_dma_buf,
    openmac_csi_len_align, openmac_csi_packet_t, OPENMAC_CSI_MAX_BYTES,
    OPENMAC_CSI_RX_CTRL_BYTES, OPENMAC_CSI_RX_CTRL_PREFIX_B, OPENMAC_CSI_RX_CTRL_WORDS,
    OPENMAC_PHY_FLAG_HT, OPENMAC_PHY_FLAG_LDPC, OPENMAC_PHY_FLAG_SECONDARY_PRESENT,
    OPENMAC_PHY_FLAG_SHORT_GI, OPENMAC_PHY_FLAG_SOUNDING_NDP, OPENMAC_PHY_FLAG_STBC,
    OPENMAC_PHY_FLAG_VHT,
};
pub use stream::{
    aquila_aqci_v11_frame_t, aquila_encode_aqci_v11, aquila_filter_mode_t,
    aquila_node_id_from_mac, aquila_rate_limiter_t, aquila_rl_allow, aquila_rl_entry_t,
    aquila_rl_init, aquila_select_csi_slice, aquila_sweep_mode_t, AQCI_BAND_2G4,
    AQCI_BODY_FIXED_LEN, AQCI_DEFAULT_UDP_PORT, AQCI_DIRECTED_TRAILER_LEN,
    AQCI_FLAG_FIRST_WORD_INV, AQCI_FLAG_LOOP_CCW, AQCI_HEADER_LEN, AQCI_MAX_DATAGRAM_LEN,
    AQCI_MAX_DIRECTED_SC, AQCI_MSG_TYPE_CSI, AQCI_PREFIX_LEN, AQCI_SC_FORMAT_INT8_IQ,
    AQCI_WIRE_MAJOR, AQCI_WIRE_MINOR_DIRECTED, AQUILA_DEFAULT_GLOBAL_MIN_US,
    AQUILA_DEFAULT_PEER_MIN_US, AQUILA_RL_MAX_PEERS,
};
