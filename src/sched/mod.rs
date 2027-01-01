// SPDX-License-Identifier: BSD-3-Clause

//! Packet scheduling, pacing, and active queue management primitives.
//!
//! All core types in this module are `#![no_std]` and `#![deny(unsafe_code)]`,
//! taking explicit [`Instant`] values for deterministic timekeeping.
//! Heap-backed queueing disciplines are gated on `feature = "alloc"`.

use core::ops::{Add, AddAssign};

use crate::time::Instant;

pub mod codel;
#[cfg(feature = "alloc")]
pub mod device;
pub mod ecn;
#[cfg(feature = "alloc")]
pub mod fifo;
#[cfg(feature = "alloc")]
pub mod fq_codel;
pub mod hash;
#[cfg(feature = "alloc")]
pub mod paced;
pub mod pacer;
#[cfg(feature = "alloc")]
pub mod prio;

#[cfg(feature = "alloc")]
pub use self::codel::CoDelQdisc;
pub use self::codel::{CoDelConfig, CoDelState};
#[cfg(feature = "alloc")]
pub use self::device::{QdiscDevice, QdiscTxToken};
pub use self::ecn::{is_ecn_capable, try_mark_ecn_ce};
#[cfg(feature = "alloc")]
pub use self::fifo::FifoQdisc;
#[cfg(feature = "alloc")]
pub use self::fq_codel::{FqCodelConfig, FqCodelQdisc};
pub use self::hash::FlowHasher;
#[cfg(feature = "alloc")]
pub use self::paced::PacedQdisc;
pub use self::pacer::{MinGap, Pacer, TokenBucket};
#[cfg(feature = "alloc")]
pub use self::prio::{PrioBudgetConfig, PrioQdisc};

/// Abstraction over an owned packet buffer stored in a [`Qdisc`].
pub trait PacketBuf {
    /// Length of the packet buffer in bytes.
    fn len(&self) -> usize;

    /// Returns `true` if the packet buffer has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the packet bytes as an immutable slice.
    fn as_bytes(&self) -> &[u8];

    /// Returns the packet bytes as a mutable slice (used for in-place ECN marking).
    fn as_bytes_mut(&mut self) -> &mut [u8];
}

#[cfg(feature = "alloc")]
impl PacketBuf for alloc::vec::Vec<u8> {
    #[inline]
    fn len(&self) -> usize {
        self.len()
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        self.as_slice()
    }

    #[inline]
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

#[cfg(feature = "alloc")]
impl PacketBuf for alloc::boxed::Box<[u8]> {
    #[inline]
    fn len(&self) -> usize {
        (**self).len()
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        self
    }

    #[inline]
    fn as_bytes_mut(&mut self) -> &mut [u8] {
        self
    }
}

/// Scheduling priority band.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Band {
    /// Highest-priority control traffic (must be admitted by caller policy).
    Control = 0,
    /// Interactive / low-latency traffic.
    Interactive = 1,
    /// Default best-effort traffic.
    #[default]
    BestEffort = 2,
    /// Scavenger / background traffic.
    Background = 3,
}

/// Pre-computed 64-bit flow hash (opaque to the scheduler).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowHash(pub u64);

/// Per-packet metadata supplied by the caller at enqueue time.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EgressMeta {
    pub band: Band,
    /// Optional caller-supplied flow hash; if `None`, flow-aware qdiscs
    /// compute a seeded L3/L4 5-tuple hash from the packet bytes (expected
    /// to start at the IPv4/IPv6 header; L2 callers should pre-compute this).
    pub flow_hash: Option<FlowHash>,
}

/// Result of attempting to enqueue a packet into a [`Qdisc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Packet accepted into the queue without evictions.
    Enqueued,
    /// Packet accepted, and one or more existing packets (e.g. fat-flow head) were evicted.
    EnqueuedWithEviction {
        evicted_pkts: usize,
        evicted_bytes: usize,
    },
    /// Incoming packet was dropped (queue full, oversized, or zero limit).
    Dropped,
}

/// Result of attempting to dequeue a packet from a [`Qdisc`] at `now`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DequeueOutcome<P> {
    /// A packet is ready to transmit now.
    Packet(P),
    /// Queue is non-empty, but pacing/shaping delays transmission until `Instant`.
    WaitUntil(Instant),
    /// Queue is empty.
    Empty,
}

/// Cumulative, strictly monotonic counters for a [`Qdisc`].
/// Readers must never destructively reset these counters; compute deltas externally.
///
/// Conservation invariant (for both packets and bytes):
/// `enqueued == dequeued + dropped_overflow + dropped_aqm + current`, where
/// `enqueued` counts all packets submitted to [`Qdisc::enqueue`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct QdiscStats {
    pub enqueued_pkts: u64,
    pub enqueued_bytes: u64,
    pub dequeued_pkts: u64,
    pub dequeued_bytes: u64,
    pub dropped_overflow_pkts: u64,
    pub dropped_overflow_bytes: u64,
    pub dropped_aqm_pkts: u64,
    pub dropped_aqm_bytes: u64,
    pub ecn_marked_pkts: u64,
    pub current_pkts: usize,
    pub current_bytes: usize,
}

impl Add for QdiscStats {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            enqueued_pkts: self.enqueued_pkts.saturating_add(rhs.enqueued_pkts),
            enqueued_bytes: self.enqueued_bytes.saturating_add(rhs.enqueued_bytes),
            dequeued_pkts: self.dequeued_pkts.saturating_add(rhs.dequeued_pkts),
            dequeued_bytes: self.dequeued_bytes.saturating_add(rhs.dequeued_bytes),
            dropped_overflow_pkts: self
                .dropped_overflow_pkts
                .saturating_add(rhs.dropped_overflow_pkts),
            dropped_overflow_bytes: self
                .dropped_overflow_bytes
                .saturating_add(rhs.dropped_overflow_bytes),
            dropped_aqm_pkts: self.dropped_aqm_pkts.saturating_add(rhs.dropped_aqm_pkts),
            dropped_aqm_bytes: self.dropped_aqm_bytes.saturating_add(rhs.dropped_aqm_bytes),
            ecn_marked_pkts: self.ecn_marked_pkts.saturating_add(rhs.ecn_marked_pkts),
            current_pkts: self.current_pkts.saturating_add(rhs.current_pkts),
            current_bytes: self.current_bytes.saturating_add(rhs.current_bytes),
        }
    }
}

impl AddAssign for QdiscStats {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

/// Packet queueing discipline with synchronous, caller-injected time.
pub trait Qdisc<P: PacketBuf> {
    fn enqueue(&mut self, pkt: P, meta: EgressMeta, now: Instant) -> EnqueueOutcome;
    fn dequeue(&mut self, now: Instant) -> DequeueOutcome<P>;
    /// Length in bytes of the next packet eligible for dequeue, or `None` if empty.
    /// Used by pacing decorators to evaluate pacing deadlines without prematurely
    /// popping or staging packets out of inner queues.
    fn peek_next_len(&self) -> Option<usize>;
    /// Earliest [`Instant`] at which `dequeue` may yield a packet, or `None` if empty.
    fn peek_deadline(&self, now: Instant) -> Option<Instant>;
    fn stats(&self) -> QdiscStats;
    fn is_empty(&self) -> bool {
        self.stats().current_pkts == 0
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    mod prop {
        use super::super::*;
        use crate::time::Duration;
        use alloc::vec;
        use alloc::vec::Vec;
        use rand::{Rng, SeedableRng};
        use rand_chacha::ChaCha20Rng;

        fn assert_conservation(s: QdiscStats, max_pkts: usize, max_bytes: usize) {
            assert_eq!(
                s.enqueued_pkts,
                s.dequeued_pkts
                    + s.dropped_overflow_pkts
                    + s.dropped_aqm_pkts
                    + s.current_pkts as u64,
                "packet conservation violated: {s:?}"
            );
            assert_eq!(
                s.enqueued_bytes,
                s.dequeued_bytes
                    + s.dropped_overflow_bytes
                    + s.dropped_aqm_bytes
                    + s.current_bytes as u64,
                "byte conservation violated: {s:?}"
            );
            assert!(s.current_pkts <= max_pkts, "current_pkts > max_pkts: {s:?}");
            assert!(s.current_bytes <= max_bytes, "current_bytes > max_bytes: {s:?}");
        }

        fn assert_monotonic(prev: QdiscStats, cur: QdiscStats) {
            assert!(cur.enqueued_pkts >= prev.enqueued_pkts);
            assert!(cur.enqueued_bytes >= prev.enqueued_bytes);
            assert!(cur.dequeued_pkts >= prev.dequeued_pkts);
            assert!(cur.dequeued_bytes >= prev.dequeued_bytes);
            assert!(cur.dropped_overflow_pkts >= prev.dropped_overflow_pkts);
            assert!(cur.dropped_overflow_bytes >= prev.dropped_overflow_bytes);
            assert!(cur.dropped_aqm_pkts >= prev.dropped_aqm_pkts);
            assert!(cur.dropped_aqm_bytes >= prev.dropped_aqm_bytes);
            assert!(cur.ecn_marked_pkts >= prev.ecn_marked_pkts);
        }

        fn exercise_qdisc<Q: Qdisc<Vec<u8>>>(
            q: &mut Q,
            max_pkts: usize,
            max_bytes: usize,
            seed: u64,
        ) {
            let mut rng = ChaCha20Rng::seed_from_u64(seed);
            let mut now = Instant::from_millis(0);
            let mut prev = q.stats();

            for _ in 0..3000 {
                let dt_us: u64 = rng.gen_range(0..15_000);
                now += Duration::from_micros(dt_us);

                if rng.gen_bool(0.55) {
                    let len = match rng.gen_range(0..10) {
                        0 => 0,
                        1 => rng.gen_range(1..16), // malformed/short
                        2 => max_bytes + 128,      // oversized
                        _ => rng.gen_range(40..1500),
                    };
                    let mut pkt = vec![0u8; len];
                    if len >= 24 {
                        pkt[0] = 0x45;
                        pkt[9] = 6;
                        pkt[12..16].copy_from_slice(&[10, 0, 0, rng.gen_range(1..12)]);
                        pkt[16..20].copy_from_slice(&[10, 0, 1, rng.gen_range(1..12)]);
                        let sport: u16 = rng.gen_range(1000..1016);
                        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
                        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
                    }
                    let band = if rng.gen_bool(0.15) {
                        Band::Control
                    } else {
                        Band::BestEffort
                    };
                    let _ = q.enqueue(pkt, EgressMeta { band, flow_hash: None }, now);
                } else {
                    let _ = q.dequeue(now);
                }

                let cur = q.stats();
                assert_conservation(cur, max_pkts, max_bytes);
                assert_monotonic(prev, cur);
                assert_eq!(q.is_empty(), cur.current_pkts == 0);
                prev = cur;
            }
        }

        // Intent: Randomized ops across FifoQdisc, CoDelQdisc, PrioQdisc, PacedQdisc, and FqCodelQdisc
        // preserve exact packet/byte conservation, capacity bounds, and monotonic stats.
        #[test]
        fn prop_all_qdiscs_conserve_stats_and_bounds() {
            let mut fifo = FifoQdisc::new(32, 16 * 1024);
            exercise_qdisc(&mut fifo, 32, 16 * 1024, 101);

            let mut codel = CoDelQdisc::new(32, 16 * 1024, CoDelConfig::default());
            exercise_qdisc(&mut codel, 32, 16 * 1024, 102);

            let mut prio = PrioQdisc::new(
                FifoQdisc::new(16, 8 * 1024),
                FifoQdisc::new(32, 16 * 1024),
                PrioBudgetConfig::default(),
            );
            exercise_qdisc(&mut prio, 48, 24 * 1024, 103);

            let mut paced = PacedQdisc::new(
                FifoQdisc::new(32, 16 * 1024),
                TokenBucket::new(500_000, 4096),
            );
            exercise_qdisc(&mut paced, 32, 16 * 1024, 104);

            let mut fq = FqCodelQdisc::new(FqCodelConfig {
                flows: 64,
                quantum: 1514,
                packet_limit: 32,
                memory_limit: 16 * 1024,
                codel: CoDelConfig::default(),
                hash_key: (0x1234, 0x5678),
            });
            exercise_qdisc(&mut fq, 32, 16 * 1024, 105);
        }
    }
}
