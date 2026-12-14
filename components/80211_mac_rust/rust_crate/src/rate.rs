//! Dynamic MCS0–MCS7 / HT20 / HT40 / legacy rate controller (Milestone M3b).
//!
//! Implements a fixed-capacity, `#![no_std]` Minstrel-style EWMA rate controller
//! over ESP32 / ESP32-S3 `wifi_phy_rate_t` encodings, with RSSI seeding, 10%
//! adjacent-rate probing, immediate step-down on consecutive failures, and
//! link-failure detection for IEEE 802.11s HWMP PERR path recovery.

use crate::types::{MacAddr, RateDecision, TxOutcome, BROADCAST_MAC, ZERO_MAC};

/// Maximum number of tracked peers (matches `MESH_MAX_PEERS` / AP client limit).
pub const MAX_RATE_PEERS: usize = 16;

/// Default consecutive TX failure threshold that raises a link-failure signal.
pub const DEFAULT_LINK_FAIL_THRESHOLD: u8 = 5;

/// Basis-point scale for EWMA success probability (`10_000` == 100.00%).
pub const EWMA_SCALE: u16 = 10_000;

/// ESP32 / ESP32-S3 `wifi_phy_rate_t` encodings (`0x00..=0x1f`).
pub const PHY_RATE_1M_L: u32 = 0x00;
pub const PHY_RATE_2M_L: u32 = 0x01;
pub const PHY_RATE_5M_L: u32 = 0x02;
pub const PHY_RATE_11M_L: u32 = 0x03;
pub const PHY_RATE_2M_S: u32 = 0x05;
pub const PHY_RATE_5M_S: u32 = 0x06;
pub const PHY_RATE_11M_S: u32 = 0x07;
pub const PHY_RATE_48M: u32 = 0x08;
pub const PHY_RATE_24M: u32 = 0x09;
pub const PHY_RATE_12M: u32 = 0x0A;
pub const PHY_RATE_6M: u32 = 0x0B;
pub const PHY_RATE_54M: u32 = 0x0C;
pub const PHY_RATE_36M: u32 = 0x0D;
pub const PHY_RATE_18M: u32 = 0x0E;
pub const PHY_RATE_9M: u32 = 0x0F;

pub const PHY_RATE_MCS0_LGI: u32 = 0x10;
pub const PHY_RATE_MCS1_LGI: u32 = 0x11;
pub const PHY_RATE_MCS2_LGI: u32 = 0x12;
pub const PHY_RATE_MCS3_LGI: u32 = 0x13;
pub const PHY_RATE_MCS4_LGI: u32 = 0x14;
pub const PHY_RATE_MCS5_LGI: u32 = 0x15;
pub const PHY_RATE_MCS6_LGI: u32 = 0x16;
pub const PHY_RATE_MCS7_LGI: u32 = 0x17;

pub const PHY_RATE_MCS0_SGI: u32 = 0x18;
pub const PHY_RATE_MCS1_SGI: u32 = 0x19;
pub const PHY_RATE_MCS2_SGI: u32 = 0x1A;
pub const PHY_RATE_MCS3_SGI: u32 = 0x1B;
pub const PHY_RATE_MCS4_SGI: u32 = 0x1C;
pub const PHY_RATE_MCS5_SGI: u32 = 0x1D;
pub const PHY_RATE_MCS6_SGI: u32 = 0x1E;
pub const PHY_RATE_MCS7_SGI: u32 = 0x1F;

/// Number of slots in the canonical per-peer PHY rate statistics table:
/// 9 legacy rates (`1M, 2M, 5.5M, 6M, 11M, 12M, 24M, 48M, 54M`),
/// 8 HT LGI rates (`MCS0..MCS7`), and 8 HT SGI rates (`MCS0..MCS7`).
const NUM_RATE_SLOTS: usize = 25;

/// Canonical PHY rate slot table (`0..NUM_RATE_SLOTS`).
const RATE_SLOT_CODES: [u32; NUM_RATE_SLOTS] = [
    PHY_RATE_1M_L,
    PHY_RATE_2M_L,
    PHY_RATE_5M_L,
    PHY_RATE_6M,
    PHY_RATE_11M_L,
    PHY_RATE_12M,
    PHY_RATE_24M,
    PHY_RATE_48M,
    PHY_RATE_54M,
    PHY_RATE_MCS0_LGI,
    PHY_RATE_MCS1_LGI,
    PHY_RATE_MCS2_LGI,
    PHY_RATE_MCS3_LGI,
    PHY_RATE_MCS4_LGI,
    PHY_RATE_MCS5_LGI,
    PHY_RATE_MCS6_LGI,
    PHY_RATE_MCS7_LGI,
    PHY_RATE_MCS0_SGI,
    PHY_RATE_MCS1_SGI,
    PHY_RATE_MCS2_SGI,
    PHY_RATE_MCS3_SGI,
    PHY_RATE_MCS4_SGI,
    PHY_RATE_MCS5_SGI,
    PHY_RATE_MCS6_SGI,
    PHY_RATE_MCS7_SGI,
];

/// Ordered legacy rate ladder (slots `0..9`, ascending bitrate).
const LEGACY_LADDER: [u8; 9] = [0, 1, 2, 3, 4, 5, 6, 7, 8];

/// Ordered HT LGI ladder with legacy fallback (`1M, 6M, MCS0..MCS7 LGI`).
const HT_LGI_LADDER: [u8; 10] = [0, 3, 9, 10, 11, 12, 13, 14, 15, 16];

/// Ordered HT SGI ladder with robust MCS0 LGI & legacy fallback (`1M, 6M, MCS0 LGI, MCS1..MCS7 SGI`).
const HT_SGI_LADDER: [u8; 10] = [0, 3, 9, 18, 19, 20, 21, 22, 23, 24];

/// Returns `true` when `phy_rate` is an 802.11n HT rate (`MCS0..MCS7`, LGI or SGI).
#[inline]
pub const fn is_ht_rate(phy_rate: u32) -> bool {
    phy_rate >= PHY_RATE_MCS0_LGI && phy_rate <= PHY_RATE_MCS7_SGI
}

/// Returns `true` when `phy_rate` uses Short Guard Interval (`MCS0_SGI..MCS7_SGI`).
#[inline]
pub const fn is_sgi_rate(phy_rate: u32) -> bool {
    phy_rate >= PHY_RATE_MCS0_SGI && phy_rate <= PHY_RATE_MCS7_SGI
}

/// Extracts the MCS index (`0..=7`) for HT rates, or `None` for legacy rates.
#[inline]
pub const fn mcs_of_rate(phy_rate: u32) -> Option<u8> {
    if phy_rate >= PHY_RATE_MCS0_LGI && phy_rate <= PHY_RATE_MCS7_LGI {
        Some((phy_rate - PHY_RATE_MCS0_LGI) as u8)
    } else if phy_rate >= PHY_RATE_MCS0_SGI && phy_rate <= PHY_RATE_MCS7_SGI {
        Some((phy_rate - PHY_RATE_MCS0_SGI) as u8)
    } else {
        None
    }
}

/// Nominal physical bitrate in kbps for a given `wifi_phy_rate_t` and bandwidth.
pub const fn bitrate_kbps(phy_rate: u32, ht40: bool) -> u32 {
    match phy_rate {
        PHY_RATE_1M_L => 1_000,
        PHY_RATE_2M_L | PHY_RATE_2M_S => 2_000,
        PHY_RATE_5M_L | PHY_RATE_5M_S => 5_500,
        PHY_RATE_6M => 6_000,
        PHY_RATE_9M => 9_000,
        PHY_RATE_11M_L | PHY_RATE_11M_S => 11_000,
        PHY_RATE_12M => 12_000,
        PHY_RATE_18M => 18_000,
        PHY_RATE_24M => 24_000,
        PHY_RATE_36M => 36_000,
        PHY_RATE_48M => 48_000,
        PHY_RATE_54M => 54_000,
        PHY_RATE_MCS0_LGI => if ht40 { 13_500 } else { 6_500 },
        PHY_RATE_MCS1_LGI => if ht40 { 27_000 } else { 13_000 },
        PHY_RATE_MCS2_LGI => if ht40 { 40_500 } else { 19_500 },
        PHY_RATE_MCS3_LGI => if ht40 { 54_000 } else { 26_000 },
        PHY_RATE_MCS4_LGI => if ht40 { 81_000 } else { 39_000 },
        PHY_RATE_MCS5_LGI => if ht40 { 108_000 } else { 52_000 },
        PHY_RATE_MCS6_LGI => if ht40 { 121_500 } else { 58_500 },
        PHY_RATE_MCS7_LGI => if ht40 { 135_000 } else { 65_000 },
        PHY_RATE_MCS0_SGI => if ht40 { 15_000 } else { 7_200 },
        PHY_RATE_MCS1_SGI => if ht40 { 30_000 } else { 14_400 },
        PHY_RATE_MCS2_SGI => if ht40 { 45_000 } else { 21_700 },
        PHY_RATE_MCS3_SGI => if ht40 { 60_000 } else { 28_900 },
        PHY_RATE_MCS4_SGI => if ht40 { 90_000 } else { 43_300 },
        PHY_RATE_MCS5_SGI => if ht40 { 120_000 } else { 57_800 },
        PHY_RATE_MCS6_SGI => if ht40 { 135_000 } else { 65_000 },
        PHY_RATE_MCS7_SGI => if ht40 { 150_000 } else { 72_200 },
        _ => 1_000,
    }
}

/// Returns the fixed rate decision for management frames (6 Mbps OFDM baseline).
#[inline]
pub const fn mgmt_rate() -> RateDecision {
    RateDecision {
        phy_rate: PHY_RATE_6M,
        ht40: false,
        sgi: false,
        mcs: None,
    }
}

/// Returns the fixed rate decision for broadcast/multicast frames (1 Mbps DSSS/CCK).
#[inline]
pub const fn bcast_rate() -> RateDecision {
    RateDecision {
        phy_rate: PHY_RATE_1M_L,
        ht40: false,
        sgi: false,
        mcs: None,
    }
}

/// Returns a 6 Mbps OFDM broadcast rate decision when CCK is disallowed.
#[inline]
pub const fn bcast_rate_ofdm() -> RateDecision {
    RateDecision {
        phy_rate: PHY_RATE_6M,
        ht40: false,
        sgi: false,
        mcs: None,
    }
}

/// Converts a `wifi_phy_rate_t` code and HT40 capability into a `RateDecision`.
#[inline]
pub const fn rate_decision_from_code(phy_rate: u32, allow_ht40: bool) -> RateDecision {
    let ht = is_ht_rate(phy_rate);
    RateDecision {
        phy_rate,
        ht40: ht && allow_ht40,
        sgi: is_sgi_rate(phy_rate),
        mcs: mcs_of_rate(phy_rate),
    }
}

fn slot_index_for_rate(phy_rate: u32) -> Option<usize> {
    // Map short-preamble CCK variants onto their canonical CCK slot indices.
    let canonical = match phy_rate {
        PHY_RATE_2M_S => PHY_RATE_2M_L,
        PHY_RATE_5M_S => PHY_RATE_5M_L,
        PHY_RATE_11M_S => PHY_RATE_11M_L,
        other => other,
    };
    let mut i = 0;
    while i < NUM_RATE_SLOTS {
        if RATE_SLOT_CODES[i] == canonical {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[inline]
fn is_multicast_mac(mac: &MacAddr) -> bool {
    (mac[0] & 0x01) != 0
}

/// Negotiated peer PHY capabilities affecting rate selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerRateCaps {
    pub ht_capable: bool,
    pub ht40_capable: bool,
    pub sgi_20: bool,
    pub sgi_40: bool,
}

/// Per-rate Minstrel EWMA statistics for a single peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RateStats {
    /// Exponentially weighted moving average success probability (`0..=10_000`).
    pub ewma_prob: u16,
    /// Cumulative transmission attempts (including hardware retries).
    pub attempts: u32,
    /// Cumulative acknowledged transmissions.
    pub successes: u32,
    /// Cumulative hardware retry count across all transmissions at this rate.
    pub total_retries: u32,
    /// Consecutive failures recorded at this specific rate.
    pub consec_failures: u8,
    /// Smoothed retry penalty (`0..=255`) used to bias away from high-retry rates.
    pub retry_penalty: u8,
}

impl RateStats {
    const fn zero() -> Self {
        Self {
            ewma_prob: 0,
            attempts: 0,
            successes: 0,
            total_retries: 0,
            consec_failures: 0,
            retry_penalty: 0,
        }
    }

    /// Expected effective throughput in kbps factoring EWMA probability and retry penalty.
    pub fn expected_throughput_kbps(&self, phy_rate: u32, ht40: bool) -> u32 {
        let base = bitrate_kbps(phy_rate, ht40);
        let prob_scaled = (base as u64 * self.ewma_prob as u64) / EWMA_SCALE as u64;
        let denom = 16u64 + self.retry_penalty as u64;
        ((prob_scaled * 16u64) / denom) as u32
    }
}

/// Outcome returned by `record_tx_status()` / `record_tx_outcome()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRateFeedback {
    pub peer_found: bool,
    pub link_failed: bool,
    pub newly_failed: bool,
    pub consec_failures: u8,
    pub current_rate: RateDecision,
}

/// Fixed-size rate control state for a single peer.
#[derive(Debug, Clone, Copy)]
pub struct PeerRateState {
    active: bool,
    mac: MacAddr,
    caps: PeerRateCaps,
    ht40_active: bool,
    last_rssi: i8,
    last_seen_us: i64,
    tx_counter: u32,
    probe_counter: u32,
    current_ladder_idx: u8,
    consec_failures: u8,
    link_failed: bool,
    stats: [RateStats; NUM_RATE_SLOTS],
}

impl PeerRateState {
    const fn empty() -> Self {
        Self {
            active: false,
            mac: ZERO_MAC,
            caps: PeerRateCaps {
                ht_capable: false,
                ht40_capable: false,
                sgi_20: false,
                sgi_40: false,
            },
            ht40_active: false,
            last_rssi: -90,
            last_seen_us: 0,
            tx_counter: 0,
            probe_counter: 0,
            current_ladder_idx: 0,
            consec_failures: 0,
            link_failed: false,
            stats: [RateStats::zero(); NUM_RATE_SLOTS],
        }
    }

    /// Creates and seeds rate state for a peer from its capabilities and observed RSSI.
    pub fn new(
        mac: MacAddr,
        caps: PeerRateCaps,
        rssi: i8,
        local_ht40: bool,
        now_us: i64,
    ) -> Self {
        let mut state = Self::empty();
        state.active = true;
        state.mac = mac;
        state.caps = caps;
        state.ht40_active = caps.ht_capable && caps.ht40_capable && local_ht40;
        state.last_rssi = rssi;
        state.last_seen_us = now_us;
        state.seed_from_rssi(rssi);
        state
    }

    #[inline]
    fn sgi_active(&self) -> bool {
        if !self.caps.ht_capable {
            return false;
        }
        if self.ht40_active {
            self.caps.sgi_40
        } else {
            self.caps.sgi_20
        }
    }

    fn ladder(&self) -> &'static [u8] {
        if !self.caps.ht_capable {
            &LEGACY_LADDER
        } else if self.sgi_active() {
            &HT_SGI_LADDER
        } else {
            &HT_LGI_LADDER
        }
    }

    /// Seeds the starting rate and conservative lower-rate priors from RSSI.
    pub fn seed_from_rssi(&mut self, rssi: i8) {
        self.last_rssi = rssi;
        self.stats = [RateStats::zero(); NUM_RATE_SLOTS];
        self.consec_failures = 0;
        self.link_failed = false;
        self.tx_counter = 0;
        self.probe_counter = 0;

        let ladder = self.ladder();
        let initial_idx = if self.caps.ht_capable {
            // Ladder indices: 0=1M, 1=6M, 2=MCS0, 3=MCS1, ..., 9=MCS7
            if rssi >= -55 {
                7 // MCS5
            } else if rssi >= -64 {
                6 // MCS4
            } else if rssi >= -72 {
                5 // MCS3
            } else if rssi >= -78 {
                4 // MCS2
            } else if rssi >= -84 {
                3 // MCS1
            } else {
                2 // MCS0
            }
        } else {
            // Legacy ladder: 0=1M, 1=2M, 2=5.5M, 3=6M, 4=11M, 5=12M, 6=24M, 7=48M, 8=54M
            if rssi >= -60 {
                6 // 24M
            } else if rssi >= -75 {
                3 // 6M
            } else if rssi >= -83 {
                1 // 2M
            } else {
                0 // 1M
            }
        };

        let clamped = initial_idx.min(ladder.len() - 1);
        self.current_ladder_idx = clamped as u8;

        // Assign conservative priors to rates at or below the seed so immediate
        // step-down finds healthy lower rates while higher rates require probing.
        let mut i = 0;
        while i < clamped {
            let slot = ladder[i] as usize;
            self.stats[slot].ewma_prob = 5_000;
            i += 1;
        }
        let seed_slot = ladder[clamped] as usize;
        self.stats[seed_slot].ewma_prob = 8_000;
    }

    /// Updates capabilities (re-seeding only when HT/SGI/HT40 capability changes).
    pub fn update_caps(&mut self, caps: PeerRateCaps, local_ht40: bool, rssi: i8, now_us: i64) {
        let new_ht40 = caps.ht_capable && caps.ht40_capable && local_ht40;
        let mode_changed = self.caps.ht_capable != caps.ht_capable
            || self.ht40_active != new_ht40
            || self.caps.sgi_20 != caps.sgi_20
            || self.caps.sgi_40 != caps.sgi_40;
        self.caps = caps;
        self.ht40_active = new_ht40;
        self.last_seen_us = now_us;
        if mode_changed {
            self.seed_from_rssi(rssi);
        } else {
            self.last_rssi = rssi;
        }
    }

    /// Updates the peer's latest observed RSSI without resetting learned EWMA state.
    pub fn update_rssi(&mut self, rssi: i8, now_us: i64) {
        self.last_rssi = rssi;
        self.last_seen_us = now_us;
    }

    #[inline]
    pub fn mac(&self) -> MacAddr {
        self.mac
    }

    #[inline]
    pub fn caps(&self) -> PeerRateCaps {
        self.caps
    }

    #[inline]
    pub fn last_rssi(&self) -> i8 {
        self.last_rssi
    }

    #[inline]
    pub fn last_seen_us(&self) -> i64 {
        self.last_seen_us
    }

    #[inline]
    pub fn consec_failures(&self) -> u8 {
        self.consec_failures
    }

    #[inline]
    pub fn is_link_failed(&self) -> bool {
        self.link_failed
    }

    /// Returns statistics for a specific `wifi_phy_rate_t` code, if tracked.
    pub fn stats_for_rate(&self, phy_rate: u32) -> Option<&RateStats> {
        slot_index_for_rate(phy_rate).map(|idx| &self.stats[idx])
    }

    /// Returns the current best non-probe rate decision for this peer.
    pub fn current_rate(&self) -> RateDecision {
        let ladder = self.ladder();
        let idx = (self.current_ladder_idx as usize).min(ladder.len() - 1);
        let slot = ladder[idx] as usize;
        rate_decision_from_code(RATE_SLOT_CODES[slot], self.ht40_active)
    }

    fn recompute_best_idx(&mut self) {
        let ladder = self.ladder();
        let ht40 = self.ht40_active;
        let cur_idx = (self.current_ladder_idx as usize).min(ladder.len() - 1);
        let max_idx = if self.consec_failures > 0 {
            cur_idx
        } else {
            ladder.len() - 1
        };

        let mut best_idx = cur_idx;
        let best_slot = ladder[best_idx] as usize;
        let mut best_tp = self.stats[best_slot]
            .expected_throughput_kbps(RATE_SLOT_CODES[best_slot], ht40);

        let mut i = 0;
        while i <= max_idx {
            let slot = ladder[i] as usize;
            let tp = self.stats[slot].expected_throughput_kbps(RATE_SLOT_CODES[slot], ht40);
            if tp > best_tp {
                best_tp = tp;
                best_idx = i;
            }
            i += 1;
        }
        self.current_ladder_idx = best_idx as u8;
    }

    /// Selects the TX rate for the next unicast data frame, scheduling a 10% probe
    /// of adjacent higher or lower rates when the link is not currently failing.
    pub fn select_rate(&mut self, now_us: i64) -> RateDecision {
        self.last_seen_us = now_us;
        self.recompute_best_idx();

        let ladder = self.ladder();
        let cur_idx = (self.current_ladder_idx as usize).min(ladder.len() - 1);
        let tx_num = self.tx_counter;
        self.tx_counter = self.tx_counter.wrapping_add(1);

        // 10% probing (every 10th frame), suppressed during active consecutive losses.
        let chosen_idx = if tx_num % 10 == 9 && self.consec_failures == 0 && ladder.len() > 1 {
            let p = self.probe_counter;
            self.probe_counter = self.probe_counter.wrapping_add(1);

            let min_probe_down_idx = if self.caps.ht_capable { 2 } else { 0 };
            let can_probe_up = cur_idx + 1 < ladder.len();
            let can_probe_down = cur_idx > min_probe_down_idx;

            if can_probe_up && (!can_probe_down || (p % 5) != 4) {
                cur_idx + 1
            } else if can_probe_down {
                cur_idx - 1
            } else if cur_idx > 0 {
                cur_idx - 1
            } else {
                cur_idx
            }
        } else {
            cur_idx
        };

        let slot = ladder[chosen_idx] as usize;
        rate_decision_from_code(RATE_SLOT_CODES[slot], self.ht40_active)
    }

    /// Updates Minstrel EWMA statistics and performs step-down / link-failure detection.
    pub fn record_tx_status(
        &mut self,
        phy_rate: u32,
        acked: bool,
        retry_count: u8,
        link_fail_threshold: u8,
        now_us: i64,
    ) -> TxRateFeedback {
        self.last_seen_us = now_us;
        let threshold = link_fail_threshold.max(1);
        let was_failed = self.link_failed;

        let ladder = self.ladder();
        let cur_idx = (self.current_ladder_idx as usize).min(ladder.len() - 1);
        let cur_slot = ladder[cur_idx] as usize;

        if acked {
            self.consec_failures = 0;
            self.link_failed = false;
        } else {
            self.consec_failures = self.consec_failures.saturating_add(1);
            if self.consec_failures >= threshold {
                self.link_failed = true;
            }
        }

        if let Some(slot) = slot_index_for_rate(phy_rate) {
            let tx_attempts = if acked {
                (retry_count as u32).saturating_add(1)
            } else {
                (retry_count as u32).max(1)
            };
            let sample_prob: u32 = if acked {
                (EWMA_SCALE as u32) / tx_attempts
            } else {
                0
            };

            let st = &mut self.stats[slot];
            let prior_attempts = st.attempts;
            st.attempts = st.attempts.saturating_add(tx_attempts);
            if acked {
                st.successes = st.successes.saturating_add(1);
                st.consec_failures = 0;
            } else {
                st.consec_failures = st.consec_failures.saturating_add(1);
            }
            st.total_retries = st.total_retries.saturating_add(retry_count as u32);

            // Smooth retry penalty (alpha = 0.25, scaled * 4 per retry).
            let sample_penalty = (retry_count as u32).saturating_mul(4).min(255);
            st.retry_penalty = ((st.retry_penalty as u32 * 3 + sample_penalty) / 4) as u8;

            // Minstrel EWMA (alpha = 0.25), initialised directly on the first
            // sample for unseeded rates so probing responds promptly.
            if prior_attempts == 0 && st.ewma_prob == 0 {
                st.ewma_prob = sample_prob as u16;
            } else {
                st.ewma_prob = (((st.ewma_prob as u32) * 3 + sample_prob) / 4) as u16;
            }

            // Immediate step-down when the active rate suffers consecutive losses
            // or exhausts multiple hardware retries without an ACK.
            if !acked && (slot == cur_slot || self.consec_failures >= 2) {
                let is_cur_loss = slot == cur_slot
                    && (st.consec_failures >= 2 || retry_count >= 2);
                let multi_loss = self.consec_failures >= 2;

                if is_cur_loss || multi_loss {
                    // Cap the failed slot below 5% so any healthy lower step
                    // (including 6M -> 1M) wins immediately on throughput score.
                    st.ewma_prob = st.ewma_prob.min(500);
                    if cur_idx > 0 {
                        let step = if self.consec_failures >= 4 { 2 } else { 1 };
                        let next_idx = cur_idx.saturating_sub(step);
                        self.current_ladder_idx = next_idx as u8;
                        let next_slot = ladder[next_idx] as usize;
                        if self.stats[next_slot].attempts == 0
                            && self.stats[next_slot].ewma_prob < 5_000
                        {
                            self.stats[next_slot].ewma_prob = 5_000;
                        }
                    }
                }
            }
        }

        self.recompute_best_idx();

        TxRateFeedback {
            peer_found: true,
            link_failed: self.link_failed,
            newly_failed: !was_failed && self.link_failed,
            consec_failures: self.consec_failures,
            current_rate: self.current_rate(),
        }
    }
}

/// Fixed-capacity table of per-peer rate controllers (up to `MAX_RATE_PEERS`).
pub struct PeerRateTable {
    peers: [PeerRateState; MAX_RATE_PEERS],
    link_fail_threshold: u8,
}

impl Default for PeerRateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerRateTable {
    /// Creates an empty fixed-capacity rate control table.
    pub const fn new() -> Self {
        Self {
            peers: [PeerRateState::empty(); MAX_RATE_PEERS],
            link_fail_threshold: DEFAULT_LINK_FAIL_THRESHOLD,
        }
    }

    /// Sets the consecutive failure threshold required to signal a link failure.
    pub fn set_link_fail_threshold(&mut self, threshold: u8) {
        self.link_fail_threshold = threshold.max(1);
    }

    /// Returns the configured consecutive failure threshold.
    #[inline]
    pub const fn link_fail_threshold(&self) -> u8 {
        self.link_fail_threshold
    }

    /// Returns `(mac, rate decision, last RSSI, consecutive failures)` for the `n`-th
    /// active peer (diagnostic logging only).
    pub fn active_peer_info(&self, n: usize) -> Option<(MacAddr, RateDecision, i8, u8)> {
        self.peers
            .iter()
            .filter(|p| p.active)
            .nth(n)
            .map(|p| (p.mac(), p.current_rate(), p.last_rssi(), p.consec_failures()))
    }

    /// Returns the number of currently tracked peers.
    pub fn peer_count(&self) -> usize {
        let mut count = 0;
        for p in &self.peers {
            if p.active {
                count += 1;
            }
        }
        count
    }

    /// Clears all peer entries.
    pub fn clear(&mut self) {
        for p in &mut self.peers {
            *p = PeerRateState::empty();
        }
    }

    fn find_idx(&self, mac: &MacAddr) -> Option<usize> {
        let mut i = 0;
        while i < MAX_RATE_PEERS {
            if self.peers[i].active && self.peers[i].mac == *mac {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Inserts a new peer or updates an existing peer's capabilities and RSSI.
    /// If the table is full, evicts the stalest inactive-longest peer slot.
    pub fn upsert_peer(
        &mut self,
        mac: &MacAddr,
        caps: PeerRateCaps,
        rssi: i8,
        local_ht40: bool,
        now_us: i64,
    ) -> bool {
        if *mac == ZERO_MAC || is_multicast_mac(mac) {
            return false;
        }

        if let Some(idx) = self.find_idx(mac) {
            self.peers[idx].update_caps(caps, local_ht40, rssi, now_us);
            return true;
        }

        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = i64::MAX;

        let mut i = 0;
        while i < MAX_RATE_PEERS {
            if !self.peers[i].active {
                free_idx = Some(i);
                break;
            }
            if self.peers[i].last_seen_us < oldest_ts {
                oldest_ts = self.peers[i].last_seen_us;
                oldest_idx = i;
            }
            i += 1;
        }

        let target = free_idx.unwrap_or(oldest_idx);
        self.peers[target] = PeerRateState::new(*mac, caps, rssi, local_ht40, now_us);
        true
    }

    /// Removes a peer from the rate control table.
    pub fn remove_peer(&mut self, mac: &MacAddr) -> bool {
        if let Some(idx) = self.find_idx(mac) {
            self.peers[idx] = PeerRateState::empty();
            true
        } else {
            false
        }
    }

    /// Returns an immutable reference to a peer's rate state.
    pub fn get_peer(&self, mac: &MacAddr) -> Option<&PeerRateState> {
        self.find_idx(mac).map(|idx| &self.peers[idx])
    }

    /// Returns a mutable reference to a peer's rate state.
    pub fn get_peer_mut(&mut self, mac: &MacAddr) -> Option<&mut PeerRateState> {
        self.find_idx(mac).map(|idx| &mut self.peers[idx])
    }

    /// Updates observed RSSI for an existing peer.
    pub fn update_rx_rssi(&mut self, peer_mac: &MacAddr, rssi: i8, now_us: i64) {
        if let Some(idx) = self.find_idx(peer_mac) {
            self.peers[idx].update_rssi(rssi, now_us);
        }
    }

    /// Selects a TX rate for `peer_mac` (broadcast/multicast uses `bcast_rate()`,
    /// unknown unicast peers fall back to `mgmt_rate()`).
    pub fn select_rate(&mut self, peer_mac: &MacAddr, now_us: i64) -> RateDecision {
        if is_multicast_mac(peer_mac) || *peer_mac == BROADCAST_MAC {
            return bcast_rate();
        }
        if let Some(idx) = self.find_idx(peer_mac) {
            self.peers[idx].select_rate(now_us)
        } else {
            mgmt_rate()
        }
    }

    /// Records a TX completion/failure event for `peer_mac`.
    pub fn record_tx_status(
        &mut self,
        peer_mac: &MacAddr,
        rate: u32,
        acked: bool,
        retry_count: u8,
        now_us: i64,
    ) -> TxRateFeedback {
        let threshold = self.link_fail_threshold;
        if let Some(idx) = self.find_idx(peer_mac) {
            self.peers[idx].record_tx_status(rate, acked, retry_count, threshold, now_us)
        } else {
            TxRateFeedback {
                peer_found: false,
                link_failed: false,
                newly_failed: false,
                consec_failures: 0,
                current_rate: mgmt_rate(),
            }
        }
    }

    /// Convenience wrapper accepting `types::TxOutcome`.
    pub fn record_tx_outcome(&mut self, outcome: &TxOutcome, now_us: i64) -> TxRateFeedback {
        self.record_tx_status(
            &outcome.peer_mac,
            outcome.rate,
            outcome.acked,
            outcome.retry_count,
            now_us,
        )
    }

    /// Returns `true` if `peer_mac` is currently flagged as link-failed.
    pub fn is_link_failed(&self, peer_mac: &MacAddr) -> bool {
        self.find_idx(peer_mac)
            .is_some_and(|idx| self.peers[idx].is_link_failed())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER_A: MacAddr = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    const PEER_B: MacAddr = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE];

    fn ht_caps(ht40: bool, sgi: bool) -> PeerRateCaps {
        PeerRateCaps {
            ht_capable: true,
            ht40_capable: ht40,
            sgi_20: sgi,
            sgi_40: sgi,
        }
    }

    fn legacy_caps() -> PeerRateCaps {
        PeerRateCaps::default()
    }

    #[test]
    fn mgmt_and_bcast_helpers_return_safe_baselines() {
        let m = mgmt_rate();
        assert_eq!(m.phy_rate, PHY_RATE_6M);
        assert!(!m.ht40);
        assert!(!m.sgi);
        assert_eq!(m.mcs, None);

        let b = bcast_rate();
        assert_eq!(b.phy_rate, PHY_RATE_1M_L);
        assert!(!b.ht40);
        assert!(!b.sgi);
        assert_eq!(b.mcs, None);

        let mut table = PeerRateTable::new();
        assert_eq!(table.select_rate(&BROADCAST_MAC, 1_000), bcast_rate());
        let mcast = [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01];
        assert_eq!(table.select_rate(&mcast, 1_000), bcast_rate());
        // Unknown unicast peer falls back to 6M.
        assert_eq!(table.select_rate(&PEER_A, 1_000), mgmt_rate());
    }

    #[test]
    fn rssi_seeding_selects_conservative_mcs_and_ht40_sgi_flags() {
        let mut table = PeerRateTable::new();

        // Strong RSSI HT40+SGI peer seeds conservatively in MCS3..MCS5 range.
        assert!(table.upsert_peer(&PEER_A, ht_caps(true, true), -52, true, 1_000));
        let strong = table.select_rate(&PEER_A, 2_000);
        assert!(strong.ht40);
        assert!(strong.sgi);
        assert!(matches!(strong.mcs, Some(3..=5)));

        // Weak RSSI HT peer seeds in MCS0..MCS2 range.
        assert!(table.upsert_peer(&PEER_B, ht_caps(false, false), -86, false, 1_000));
        let weak = table.select_rate(&PEER_B, 2_000);
        assert!(!weak.ht40);
        assert!(!weak.sgi);
        assert!(matches!(weak.mcs, Some(0..=2)));
        assert_eq!(weak.phy_rate, PHY_RATE_MCS0_LGI);
    }

    #[test]
    fn ewma_ramps_up_from_mcs0_toward_mcs7_via_probing() {
        let mut table = PeerRateTable::new();
        assert!(table.upsert_peer(&PEER_A, ht_caps(true, true), -88, true, 0));

        let initial = table.select_rate(&PEER_A, 1_000);
        assert_eq!(initial.mcs, Some(0));

        let mut saw_probe = false;
        let mut now = 2_000i64;
        for _ in 0..120 {
            let dec = table.select_rate(&PEER_A, now);
            let cur = table.get_peer(&PEER_A).unwrap().current_rate();
            if dec.phy_rate != cur.phy_rate {
                saw_probe = true;
            }
            let fb = table.record_tx_status(&PEER_A, dec.phy_rate, true, 0, now + 500);
            assert!(fb.peer_found);
            assert!(!fb.link_failed);
            now += 1_000;
        }

        assert!(saw_probe, "expected 10% rate probing to exercise adjacent rates");
        let final_rate = table.get_peer(&PEER_A).unwrap().current_rate();
        assert_eq!(final_rate.mcs, Some(7));
        assert_eq!(final_rate.phy_rate, PHY_RATE_MCS7_SGI);
        assert!(final_rate.ht40);
        assert!(final_rate.sgi);
    }

    #[test]
    fn ewma_ramps_up_from_6m_for_non_ht_peer() {
        let mut table = PeerRateTable::new();
        assert!(table.upsert_peer(&PEER_A, legacy_caps(), -70, true, 0));

        let initial = table.select_rate(&PEER_A, 1_000);
        assert_eq!(initial.phy_rate, PHY_RATE_6M);
        assert!(!initial.ht40);
        assert_eq!(initial.mcs, None);

        let mut now = 2_000i64;
        for _ in 0..100 {
            let dec = table.select_rate(&PEER_A, now);
            assert_eq!(dec.mcs, None);
            assert!(!dec.ht40);
            table.record_tx_status(&PEER_A, dec.phy_rate, true, 0, now + 500);
            now += 1_000;
        }

        let final_rate = table.get_peer(&PEER_A).unwrap().current_rate();
        assert_eq!(final_rate.phy_rate, PHY_RATE_54M);
    }

    #[test]
    fn consecutive_failures_step_down_and_trigger_link_failure_at_threshold() {
        let mut table = PeerRateTable::new();
        assert!(table.upsert_peer(&PEER_A, ht_caps(false, false), -55, false, 0));

        let seeded = table.get_peer(&PEER_A).unwrap().current_rate();
        assert_eq!(seeded.mcs, Some(5));

        // 2 consecutive failures at MCS5 cause immediate step-down without link-break yet.
        let fb1 = table.record_tx_status(&PEER_A, seeded.phy_rate, false, 3, 1_000);
        assert!(!fb1.link_failed);
        assert!(!fb1.newly_failed);
        assert_eq!(fb1.consec_failures, 1);

        let fb2 = table.record_tx_status(&PEER_A, fb1.current_rate.phy_rate, false, 3, 2_000);
        assert!(!fb2.link_failed);
        assert_eq!(fb2.consec_failures, 2);
        assert!(fb2.current_rate.mcs.unwrap() < seeded.mcs.unwrap());

        // Continue failing until DEFAULT_LINK_FAIL_THRESHOLD (5) is reached.
        let fb3 = table.record_tx_status(&PEER_A, fb2.current_rate.phy_rate, false, 3, 3_000);
        assert!(!fb3.link_failed);
        let fb4 = table.record_tx_status(&PEER_A, fb3.current_rate.phy_rate, false, 3, 4_000);
        assert!(!fb4.link_failed);
        let fb5 = table.record_tx_status(&PEER_A, fb4.current_rate.phy_rate, false, 3, 5_000);
        assert!(fb5.link_failed);
        assert!(fb5.newly_failed);
        assert_eq!(fb5.consec_failures, 5);
        assert!(table.is_link_failed(&PEER_A));

        // Subsequent failure keeps link_failed true while newly_failed becomes false.
        let fb6 = table.record_tx_status(&PEER_A, fb5.current_rate.phy_rate, false, 3, 6_000);
        assert!(fb6.link_failed);
        assert!(!fb6.newly_failed);

        // An ACK clears consecutive failures and recovers the link-failed flag.
        let rec = table.record_tx_status(&PEER_A, fb6.current_rate.phy_rate, true, 0, 7_000);
        assert!(!rec.link_failed);
        assert_eq!(rec.consec_failures, 0);
        assert!(!table.is_link_failed(&PEER_A));
    }

    #[test]
    fn retry_penalty_prefers_reliable_lower_rate_over_heavy_retry_rate() {
        let mut table = PeerRateTable::new();
        assert!(table.upsert_peer(&PEER_A, ht_caps(false, false), -64, false, 0));

        // MCS3 (26 Mbps) with 0 retries -> ~26 Mbps effective.
        for i in 0..8 {
            table.record_tx_status(&PEER_A, PHY_RATE_MCS3_LGI, true, 0, i * 1_000);
        }
        // MCS4 (39 Mbps) requires 5 retries every time -> low EWMA + retry penalty.
        for i in 8..16 {
            table.record_tx_status(&PEER_A, PHY_RATE_MCS4_LGI, true, 5, i * 1_000);
        }

        let best = table.get_peer(&PEER_A).unwrap().current_rate();
        assert_eq!(best.phy_rate, PHY_RATE_MCS3_LGI);
    }

    #[test]
    fn table_capacity_evicts_stalest_peer_when_full() {
        let mut table = PeerRateTable::new();
        for i in 0..MAX_RATE_PEERS {
            let mac = [0x02, 0x00, 0x00, 0x00, 0x00, (i + 1) as u8];
            assert!(table.upsert_peer(&mac, ht_caps(false, false), -60, false, (i as i64 + 1) * 100));
        }
        assert_eq!(table.peer_count(), MAX_RATE_PEERS);

        // Peer 1 had timestamp 100 (stalest), so adding peer 17 evicts peer 1.
        let mac17 = [0x02, 0x00, 0x00, 0x00, 0x00, 17];
        assert!(table.upsert_peer(&mac17, ht_caps(false, false), -60, false, 5_000));
        assert_eq!(table.peer_count(), MAX_RATE_PEERS);
        assert!(table.get_peer(&[0x02, 0x00, 0x00, 0x00, 0x00, 1]).is_none());
        assert!(table.get_peer(&mac17).is_some());
    }

    #[test]
    fn ht_peer_falls_back_to_legacy_when_mcs0_fails_and_handles_zero_retry_stepdown() {
        let mut table = PeerRateTable::new();
        assert!(table.upsert_peer(&PEER_A, ht_caps(false, false), -88, false, 0));
        assert_eq!(table.select_rate(&PEER_A, 100).phy_rate, PHY_RATE_MCS0_LGI);

        // With retry_count = 0, 1st failure keeps MCS0; 2nd consecutive failure steps down to 6M.
        let fb1 = table.record_tx_status(&PEER_A, PHY_RATE_MCS0_LGI, false, 0, 200);
        assert_eq!(fb1.current_rate.phy_rate, PHY_RATE_MCS0_LGI);
        let fb2 = table.record_tx_status(&PEER_A, PHY_RATE_MCS0_LGI, false, 0, 300);
        assert_eq!(fb2.current_rate.phy_rate, PHY_RATE_6M);
        assert!(!fb2.current_rate.ht40);
        assert_eq!(fb2.current_rate.mcs, None);

        // Further consecutive failures at 6M step down to 1M fallback.
        let fb3 = table.record_tx_status(&PEER_A, PHY_RATE_6M, false, 0, 400);
        let fb4 = table.record_tx_status(&PEER_A, fb3.current_rate.phy_rate, false, 0, 500);
        assert_eq!(fb4.current_rate.phy_rate, PHY_RATE_1M_L);
    }

    #[test]
    fn upsert_rejects_invalid_macs_and_updates_capabilities() {
        let mut table = PeerRateTable::new();
        assert!(!table.upsert_peer(&ZERO_MAC, ht_caps(true, true), -50, true, 0));
        assert!(!table.upsert_peer(&BROADCAST_MAC, ht_caps(true, true), -50, true, 0));
        assert_eq!(table.peer_count(), 0);

        assert!(table.upsert_peer(&PEER_A, ht_caps(true, true), -55, true, 100));
        assert!(table.select_rate(&PEER_A, 200).ht40);

        // Downgrading peer capability to non-HT re-seeds into legacy rates.
        assert!(table.upsert_peer(&PEER_A, legacy_caps(), -70, true, 300));
        let dec = table.select_rate(&PEER_A, 400);
        assert!(!dec.ht40);
        assert_eq!(dec.mcs, None);
        assert_eq!(dec.phy_rate, PHY_RATE_6M);
    }
}
