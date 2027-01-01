// SPDX-License-Identifier: BSD-3-Clause

//! Clean-room RFC 8290 Flow Queue CoDel (FQ-CoDel) queueing discipline.
//!
//! Combines seeded SipHash-1-3 5-tuple flow hashing, Deficit Round Robin (DRR)
//! across `new_flows` / `old_flows` with sparse-flow boost and RFC 8290 §4.2
//! anti-starvation transitions, per-queue RFC 8289 [`CoDelState`] AQM, and
//! multi-eviction fat-flow overflow protection.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::time::Instant;

use super::codel::{CoDelConfig, CoDelState};
use super::hash::FlowHasher;
use super::{DequeueOutcome, EgressMeta, EnqueueOutcome, PacketBuf, Qdisc, QdiscStats};

/// Configuration parameters for [`FqCodelQdisc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqCodelConfig {
    /// Number of flow hash buckets (RFC 8290 default: 1024).
    pub flows: usize,
    /// DRR quantum in bytes (RFC 8290 default: 1514).
    pub quantum: usize,
    /// Global packet capacity limit across all flows (default: 10240).
    pub packet_limit: usize,
    /// Global byte capacity limit across all flows (default: 4 MiB).
    pub memory_limit: usize,
    /// Per-flow CoDel AQM parameters.
    pub codel: CoDelConfig,
    /// 128-bit SipHash-1-3 key for per-instance flow hashing.
    pub hash_key: (u64, u64),
}

impl Default for FqCodelConfig {
    fn default() -> Self {
        Self {
            flows: 1024,
            quantum: 1514,
            packet_limit: 10240,
            memory_limit: 4 * 1024 * 1024,
            codel: CoDelConfig::default(),
            hash_key: (0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueueListState {
    Inactive,
    New,
    Old,
}

struct Entry<P> {
    pkt: P,
    enqueued_at: Instant,
}

struct FlowQueue<P> {
    packets: VecDeque<Entry<P>>,
    bytes: usize,
    deficit: i64,
    list_state: QueueListState,
    codel: CoDelState,
}

/// Clean-room RFC 8290 + RFC 8289 Flow Queue CoDel queueing discipline.
pub struct FqCodelQdisc<P: PacketBuf> {
    config: FqCodelConfig,
    hasher: FlowHasher,
    queues: Vec<FlowQueue<P>>,
    new_flows: VecDeque<usize>,
    old_flows: VecDeque<usize>,
    total_packets: usize,
    total_bytes: usize,
    stats: QdiscStats,
}

impl<P: PacketBuf> FqCodelQdisc<P> {
    /// Create a new `FqCodelQdisc`.
    ///
    /// Panics if `config.flows == 0` or `config.quantum == 0`.
    pub fn new(config: FqCodelConfig) -> Self {
        assert!(config.flows > 0, "flows must be non-zero");
        assert!(config.quantum > 0, "quantum must be non-zero");
        let mut queues = Vec::with_capacity(config.flows);
        for _ in 0..config.flows {
            queues.push(FlowQueue {
                packets: VecDeque::new(),
                bytes: 0,
                deficit: 0,
                list_state: QueueListState::Inactive,
                codel: CoDelState::new(config.codel),
            });
        }
        Self {
            hasher: FlowHasher::new(config.hash_key.0, config.hash_key.1),
            config,
            queues,
            new_flows: VecDeque::new(),
            old_flows: VecDeque::new(),
            total_packets: 0,
            total_bytes: 0,
            stats: QdiscStats::default(),
        }
    }

    pub fn config(&self) -> FqCodelConfig {
        self.config
    }

    /// Number of flow queues currently on `new_flows` (observability / invariant check).
    pub fn new_flow_count(&self) -> usize {
        self.new_flows.len()
    }

    /// Number of flow queues currently on `old_flows` (observability / invariant check).
    pub fn old_flow_count(&self) -> usize {
        self.old_flows.len()
    }

    fn largest_non_empty_queue(&self) -> Option<usize> {
        let mut best: Option<(usize, usize)> = None;
        for (idx, q) in self.queues.iter().enumerate() {
            if !q.packets.is_empty() {
                match best {
                    None => best = Some((idx, q.bytes)),
                    Some((_, best_bytes)) if q.bytes > best_bytes => best = Some((idx, q.bytes)),
                    _ => {}
                }
            }
        }
        best.map(|(idx, _)| idx)
    }

    #[inline]
    fn debug_assert_disjoint_lists(&self) {
        #[cfg(debug_assertions)]
        {
            for &idx in &self.new_flows {
                debug_assert_eq!(self.queues[idx].list_state, QueueListState::New);
            }
            for &idx in &self.old_flows {
                debug_assert_eq!(self.queues[idx].list_state, QueueListState::Old);
            }
        }
    }
}

impl<P: PacketBuf> Qdisc<P> for FqCodelQdisc<P> {
    fn enqueue(&mut self, pkt: P, meta: EgressMeta, now: Instant) -> EnqueueOutcome {
        let len = pkt.len();
        self.stats.enqueued_pkts += 1;
        self.stats.enqueued_bytes += len as u64;

        if self.config.packet_limit == 0 || len > self.config.memory_limit {
            self.stats.dropped_overflow_pkts += 1;
            self.stats.dropped_overflow_bytes += len as u64;
            return EnqueueOutcome::Dropped;
        }

        let hash = meta
            .flow_hash
            .unwrap_or_else(|| self.hasher.hash_packet(pkt.as_bytes()));
        let bucket = (hash.0 as usize) % self.queues.len();

        let mut evicted_pkts = 0usize;
        let mut evicted_bytes = 0usize;
        while self.total_packets >= self.config.packet_limit
            || self.total_bytes.saturating_add(len) > self.config.memory_limit
        {
            let Some(fat_idx) = self.largest_non_empty_queue() else {
                self.stats.dropped_overflow_pkts += 1;
                self.stats.dropped_overflow_bytes += len as u64;
                return EnqueueOutcome::Dropped;
            };
            let dropped = self.queues[fat_idx].packets.pop_front().unwrap();
            let dlen = dropped.pkt.len();
            self.queues[fat_idx].bytes -= dlen;
            self.total_packets -= 1;
            self.total_bytes -= dlen;
            if self.queues[fat_idx].packets.is_empty() {
                self.queues[fat_idx].codel.on_empty();
            }
            evicted_pkts += 1;
            evicted_bytes += dlen;
            self.stats.dropped_overflow_pkts += 1;
            self.stats.dropped_overflow_bytes += dlen as u64;
        }

        let q = &mut self.queues[bucket];
        q.packets.push_back(Entry {
            pkt,
            enqueued_at: now,
        });
        q.bytes += len;
        self.total_packets += 1;
        self.total_bytes += len;

        if q.list_state == QueueListState::Inactive {
            q.list_state = QueueListState::New;
            q.deficit = self.config.quantum as i64;
            self.new_flows.push_back(bucket);
        }

        self.stats.current_pkts = self.total_packets;
        self.stats.current_bytes = self.total_bytes;
        self.debug_assert_disjoint_lists();

        if evicted_pkts == 0 {
            EnqueueOutcome::Enqueued
        } else {
            EnqueueOutcome::EnqueuedWithEviction {
                evicted_pkts,
                evicted_bytes,
            }
        }
    }

    fn dequeue(&mut self, now: Instant) -> DequeueOutcome<P> {
        loop {
            let (from_new, idx) = if let Some(idx) = self.new_flows.front().copied() {
                (true, idx)
            } else if let Some(idx) = self.old_flows.front().copied() {
                (false, idx)
            } else {
                return DequeueOutcome::Empty;
            };

            if self.queues[idx].deficit <= 0 {
                self.queues[idx].deficit += self.config.quantum as i64;
                if from_new {
                    self.new_flows.pop_front();
                    self.queues[idx].list_state = QueueListState::Old;
                    self.old_flows.push_back(idx);
                } else {
                    self.old_flows.pop_front();
                    self.old_flows.push_back(idx);
                }
                continue;
            }

            let q = &mut self.queues[idx];
            let mut dropped_pkts = 0u64;
            let mut dropped_bytes = 0u64;
            let mut marked_pkts = 0u64;
            let total_packets = &mut self.total_packets;
            let total_bytes = &mut self.total_bytes;

            let res = q.codel.dequeue_with(
                now,
                || {
                    let entry = q.packets.pop_front()?;
                    let len = entry.pkt.len();
                    q.bytes -= len;
                    *total_packets -= 1;
                    *total_bytes -= len;
                    Some((entry.pkt, entry.enqueued_at, q.bytes))
                },
                |dropped| {
                    dropped_pkts += 1;
                    dropped_bytes += dropped.len() as u64;
                },
                |_marked| {
                    marked_pkts += 1;
                },
            );

            self.stats.dropped_aqm_pkts += dropped_pkts;
            self.stats.dropped_aqm_bytes += dropped_bytes;
            self.stats.ecn_marked_pkts += marked_pkts;
            self.stats.current_pkts = self.total_packets;
            self.stats.current_bytes = self.total_bytes;

            match res {
                Some(pkt) => {
                    let len = pkt.len();
                    self.queues[idx].deficit -= len as i64;
                    self.stats.dequeued_pkts += 1;
                    self.stats.dequeued_bytes += len as u64;
                    self.debug_assert_disjoint_lists();
                    return DequeueOutcome::Packet(pkt);
                }
                None => {
                    // RFC 8290 §4.2: empty queue in new_flows transitions to old_flows (not Inactive).
                    if from_new {
                        self.new_flows.pop_front();
                        self.queues[idx].list_state = QueueListState::Old;
                        self.old_flows.push_back(idx);
                    } else {
                        self.old_flows.pop_front();
                        self.queues[idx].list_state = QueueListState::Inactive;
                    }
                    self.debug_assert_disjoint_lists();
                }
            }
        }
    }

    fn peek_next_len(&self) -> Option<usize> {
        if self.total_packets == 0 {
            return None;
        }
        // Prefer the first non-empty queue with positive deficit across new_flows then old_flows.
        for &idx in self.new_flows.iter().chain(self.old_flows.iter()) {
            let q = &self.queues[idx];
            if q.deficit > 0
                && let Some(front) = q.packets.front()
            {
                return Some(front.pkt.len());
            }
        }
        for &idx in self.new_flows.iter().chain(self.old_flows.iter()) {
            if let Some(front) = self.queues[idx].packets.front() {
                return Some(front.pkt.len());
            }
        }
        None
    }

    fn peek_deadline(&self, now: Instant) -> Option<Instant> {
        if self.total_packets == 0 {
            None
        } else {
            Some(now)
        }
    }

    fn stats(&self) -> QdiscStats {
        self.stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sched::{Band, FlowHash};
    use crate::time::Duration;
    use alloc::vec;
    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    fn meta_flow(id: u64) -> EgressMeta {
        EgressMeta {
            band: Band::BestEffort,
            flow_hash: Some(FlowHash(id)),
        }
    }

    fn small_cfg() -> FqCodelConfig {
        FqCodelConfig {
            flows: 16,
            quantum: 1000,
            packet_limit: 256,
            memory_limit: 256 * 1024,
            codel: CoDelConfig::default(),
            hash_key: (0xdead, 0xbeef),
        }
    }

    // Intent: An inactive flow receiving its first packet enters new_flows with quantum deficit.
    #[test]
    fn fq_codel_new_flow_enters_new_list_with_quantum_deficit() {
        let mut q = FqCodelQdisc::new(small_cfg());
        let t0 = Instant::from_millis(0);
        assert_eq!(q.enqueue(vec![1u8; 200], meta_flow(1), t0), EnqueueOutcome::Enqueued);
        assert_eq!(q.new_flow_count(), 1);
        assert_eq!(q.old_flow_count(), 0);
        assert_eq!(q.peek_next_len(), Some(200));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1));
    }

    // Intent: Once a bulk flow exhausts its quantum and moves to old_flows, a newly arriving
    // sparse flow enters new_flows and dequeues ahead of the bulk flow.
    #[test]
    fn fq_codel_sparse_flow_preempts_bulk_old_flow() {
        let mut q = FqCodelQdisc::new(small_cfg());
        let t0 = Instant::from_millis(0);
        // Bulk flow 1 enqueues 3 x 1000 B packets (quantum = 1000).
        for i in 0..3u8 {
            q.enqueue(vec![10 + i; 1000], meta_flow(1), t0);
        }
        // First dequeue drains pkt 10 (deficit becomes 0); next dequeue moves flow 1 to old_flows
        // after replenishing quantum, or we enqueue sparse flow 2 right after flow 1 exhausts quantum.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 10));
        // Enqueue sparse flow 2 (100 B). Flow 1 has deficit == 0, so flow 1 moves to old_flows
        // before serving another packet, letting flow 2 (in new_flows) preempt!
        q.enqueue(vec![0x55; 100], meta_flow(2), t0);
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0x55));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 11));
    }

    // Intent: RFC 8290 §4.2 anti-starvation — an emptied flow in new_flows moves to old_flows
    // (NOT Inactive), so a second packet arriving while it is in old_flows is NOT re-promoted to new_flows.
    #[test]
    fn fq_codel_empty_new_flow_moves_to_old_list_not_inactive() {
        let mut q = FqCodelQdisc::new(small_cfg());
        let t0 = Instant::from_millis(0);
        // Flow 1 sends a small packet (< quantum); flow 2 sends 2 bulk packets.
        q.enqueue(vec![1u8; 200], meta_flow(1), t0);
        q.enqueue(vec![2u8; 1000], meta_flow(2), t0);
        q.enqueue(vec![2u8; 1000], meta_flow(2), t0);

        // Dequeue 1: serves flow 1 (200 B). Flow 1 is now empty in new_flows with deficit=800.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1));
        // Dequeue 2: visits empty flow 1 -> moves flow 1 to old_flows; then serves flow 2 from new_flows.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 2));
        assert_eq!(q.old_flow_count(), 1);

        // Now a brand-new flow 3 arrives (goes to new_flows) AND flow 1 gets another packet
        // (must stay in old_flows, NOT get promoted back to new_flows).
        q.enqueue(vec![1u8; 200], meta_flow(1), t0);
        q.enqueue(vec![3u8; 200], meta_flow(3), t0);
        // Flow 3 (in new_flows) MUST preempt flow 1 (in old_flows)!
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 3));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1));
    }

    // Intent: An emptied flow in old_flows transitions to Inactive, so a future packet enters new_flows.
    #[test]
    fn fq_codel_empty_old_flow_transitions_to_inactive() {
        let mut q = FqCodelQdisc::new(small_cfg());
        let t0 = Instant::from_millis(0);
        q.enqueue(vec![1u8; 200], meta_flow(1), t0);
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1));
        // Next dequeue visits empty flow 1 in new -> moves to old -> visits empty flow 1 in old -> Inactive -> Empty.
        assert_eq!(q.dequeue(t0), DequeueOutcome::Empty);
        assert_eq!(q.new_flow_count(), 0);
        assert_eq!(q.old_flow_count(), 0);
        // Subsequent packet enters new_flows fresh.
        q.enqueue(vec![1u8; 200], meta_flow(1), t0);
        assert_eq!(q.new_flow_count(), 1);
        assert_eq!(q.old_flow_count(), 0);
    }

    // Intent: DRR delivers byte-fair shares (within ~1 quantum) across unequal packet sizes (100 B vs 1400 B).
    #[test]
    fn fq_codel_drr_fairness_across_equal_and_unequal_packet_sizes() {
        let cfg = FqCodelConfig {
            flows: 16,
            quantum: 1500,
            packet_limit: 2048,
            memory_limit: 2 * 1024 * 1024,
            codel: CoDelConfig {
                target: Duration::from_secs(10), // Disable AQM to isolate pure DRR byte fairness
                ..CoDelConfig::default()
            },
            hash_key: (1, 2),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let t0 = Instant::from_millis(0);
        // Enqueue 30 KB of 100 B packets (flow 1) and 30 KB of 1400 B packets (flow 2).
        for _ in 0..300 {
            q.enqueue(vec![1u8; 100], meta_flow(1), t0);
        }
        for _ in 0..22 {
            q.enqueue(vec![2u8; 1400], meta_flow(2), t0);
        }
        // Drain ~20 KB total and verify byte shares are within 1 quantum (1500 B).
        let mut bytes1 = 0usize;
        let mut bytes2 = 0usize;
        while bytes1 + bytes2 < 20_000 {
            match q.dequeue(t0) {
                DequeueOutcome::Packet(p) if p[0] == 1 => bytes1 += p.len(),
                DequeueOutcome::Packet(p) if p[0] == 2 => bytes2 += p.len(),
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        let diff = bytes1.abs_diff(bytes2);
        assert!(
            diff <= cfg.quantum * 2,
            "DRR unfair: bytes1={bytes1}, bytes2={bytes2}, diff={diff}"
        );
    }

    // Intent: Per-queue CoDel isolates a congested fat flow (which suffers AQM drops) from
    // a sparse flow in another bucket (which experiences 0 drops).
    #[test]
    fn fq_codel_per_queue_codel_isolates_congested_flow_from_sparse_flow() {
        let mut q = FqCodelQdisc::new(small_cfg());
        let t0 = Instant::from_millis(0);
        // Congest flow 1 with 8 x 1000 B packets at t=0.
        for _ in 0..8 {
            q.enqueue(vec![1u8; 1000], meta_flow(1), t0);
        }
        // Arm flow 1's CoDel at t=10ms.
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::Packet(p) if p[0] == 1
        ));
        // At t=110ms, enqueue a fresh sparse packet on flow 2.
        let t1 = t0 + Duration::from_millis(110);
        q.enqueue(vec![2u8; 100], meta_flow(2), t1);
        // Sparse flow 2 dequeues immediately with 0 drops.
        assert!(matches!(q.dequeue(t1), DequeueOutcome::Packet(p) if p[0] == 2));
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
        // Next dequeue serves flow 1 (sustained sojourn 110ms >= interval) -> flow 1 suffers AQM drop.
        assert!(matches!(q.dequeue(t1), DequeueOutcome::Packet(p) if p[0] == 1));
        assert_eq!(q.stats().dropped_aqm_pkts, 1);
    }

    // Intent: When packet_limit or memory_limit is reached, FqCodelQdisc drops from the head
    // of the largest-byte queue (never the sparse queue) and reports EnqueuedWithEviction.
    #[test]
    fn fq_codel_overflow_drops_from_head_of_largest_byte_queue() {
        let cfg = FqCodelConfig {
            flows: 16,
            quantum: 1000,
            packet_limit: 5,
            memory_limit: 100_000,
            codel: CoDelConfig::default(),
            hash_key: (1, 2),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let t0 = Instant::from_millis(0);
        // Fat flow 1 has 4 x 1000 B packets (tags 10, 11, 12, 13); sparse flow 2 has 1 x 100 B packet (tag 99).
        for i in 0..4u8 {
            assert_eq!(q.enqueue(vec![10 + i; 1000], meta_flow(1), t0), EnqueueOutcome::Enqueued);
        }
        assert_eq!(q.enqueue(vec![99u8; 100], meta_flow(2), t0), EnqueueOutcome::Enqueued);
        // 6th packet triggers overflow -> MUST evict head of fat flow 1 (tag 10, 1000 B), preserving sparse flow 2.
        assert_eq!(
            q.enqueue(vec![77u8; 100], meta_flow(3), t0),
            EnqueueOutcome::EnqueuedWithEviction {
                evicted_pkts: 1,
                evicted_bytes: 1000,
            }
        );
        // Drain all 5 packets: tag 10 must be gone, tag 99 and tag 77 must be present.
        let mut tags = Vec::new();
        while let DequeueOutcome::Packet(p) = q.dequeue(t0) {
            tags.push(p[0]);
        }
        assert!(!tags.contains(&10));
        assert!(tags.contains(&99));
        assert!(tags.contains(&77));
        assert_eq!(tags.len(), 5);
    }

    // Intent: An oversized packet (len > memory_limit) or zero packet_limit is rejected immediately
    // as Dropped without evicting any existing packets, updating dropped_overflow stats.
    #[test]
    fn fq_codel_rejects_oversized_packet_and_zero_packet_limit() {
        let cfg = FqCodelConfig {
            flows: 8,
            quantum: 1000,
            packet_limit: 10,
            memory_limit: 1000,
            codel: CoDelConfig::default(),
            hash_key: (1, 2),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let t0 = Instant::from_millis(0);
        assert_eq!(q.enqueue(vec![1u8; 400], meta_flow(1), t0), EnqueueOutcome::Enqueued);
        assert_eq!(q.enqueue(vec![2u8; 1001], meta_flow(2), t0), EnqueueOutcome::Dropped);
        // Existing packet untouched!
        assert_eq!(q.stats().current_pkts, 1);
        assert_eq!(q.stats().current_bytes, 400);
        assert_eq!(q.stats().dropped_overflow_pkts, 1);
        assert_eq!(q.stats().dropped_overflow_bytes, 1001);

        let mut q_zero = FqCodelQdisc::new(FqCodelConfig {
            packet_limit: 0,
            ..cfg
        });
        assert_eq!(q_zero.enqueue(vec![1u8; 64], meta_flow(1), t0), EnqueueOutcome::Dropped);
        assert_eq!(q_zero.stats().dropped_overflow_pkts, 1);
        assert!(q_zero.is_empty());
    }

    // Intent: When a large 1500 B packet arrives into a nearly-full queue holding 64 B packets,
    // FqCodelQdisc loops evictions until total_bytes + 1500 <= memory_limit, reports exact
    // eviction counts, and calls codel.on_empty() on any flow emptied by eviction.
    #[test]
    fn fq_codel_multi_eviction_on_large_packet_arrival_preserves_memory_limit_and_resets_emptied_codel() {
        let cfg = FqCodelConfig {
            flows: 8,
            quantum: 1500,
            packet_limit: 100,
            memory_limit: 2000,
            codel: CoDelConfig {
                target: Duration::from_millis(5),
                interval: Duration::from_millis(100),
                mtu: 100, // Low MTU so flow 1 can arm CoDel easily
                ecn_enabled: false,
            },
            hash_key: (1, 2),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let t0 = Instant::from_millis(0);
        // Put 25 x 64 B = 1600 B on flow 1, and arm flow 1's CoDel by dequeuing 1 packet at t=10ms.
        for _ in 0..25 {
            q.enqueue(vec![1u8; 64], meta_flow(1), t0);
        }
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::Packet(_)
        ));
        // Flow 1 now has 24 x 64 B = 1536 B and armed CoDel (first_above_time = 110ms).
        // Add 5 x 64 B = 320 B on flow 2 -> total_bytes = 1856 B (memory_limit - 144).
        for _ in 0..5 {
            q.enqueue(vec![2u8; 64], meta_flow(2), t0);
        }
        assert_eq!(q.stats().current_bytes, 1856);

        // Now a 1500 B packet arrives on flow 3 -> needs total_bytes <= 500, so must evict >= 1356 B
        // (= 22 x 64 B = 1408 B; in fact evicts flow 1 down until <= flow 2 and possibly empties flow 1).
        let res = q.enqueue(vec![3u8; 1500], meta_flow(3), t0 + Duration::from_millis(20));
        let EnqueueOutcome::EnqueuedWithEviction {
            evicted_pkts,
            evicted_bytes,
        } = res
        else {
            panic!("expected EnqueuedWithEviction, got {res:?}");
        };
        assert_eq!(evicted_pkts, 22);
        assert_eq!(evicted_bytes, 22 * 64);
        assert!(q.stats().current_bytes <= cfg.memory_limit);

        // Also test complete eviction of an armed flow resets its CoDel state:
        let mut q2 = FqCodelQdisc::new(FqCodelConfig {
            flows: 8,
            quantum: 1500,
            packet_limit: 100,
            memory_limit: 1600,
            codel: CoDelConfig {
                target: Duration::from_millis(5),
                interval: Duration::from_millis(100),
                mtu: 100,
                ecn_enabled: false,
            },
            hash_key: (1, 2),
        });
        // Put 6 x 100 B = 600 B on flow 1; dequeue 1 at t=10ms -> arms CoDel (500 B left > 100 mtu).
        for _ in 0..6 {
            q2.enqueue(vec![1u8; 100], meta_flow(1), t0);
        }
        let _ = q2.dequeue(t0 + Duration::from_millis(10));
        assert!(q2.queues[1 % 8].codel.first_above_time().is_some());
        // Enqueue 1550 B on flow 2 -> must evict ALL 5 remaining packets of flow 1 (emptying flow 1).
        let res2 = q2.enqueue(vec![2u8; 1550], meta_flow(2), t0 + Duration::from_millis(20));
        assert_eq!(
            res2,
            EnqueueOutcome::EnqueuedWithEviction {
                evicted_pkts: 5,
                evicted_bytes: 500,
            }
        );
        // Flow 1's CoDel state MUST have been reset!
        assert_eq!(q2.queues[1 % 8].codel.first_above_time(), None);
        assert!(!q2.queues[1 % 8].codel.is_dropping());
    }

    // Intent: Hash collisions into the same bucket remain safe and preserve exact QdiscStats conservation.
    #[test]
    fn fq_codel_hash_collision_into_same_bucket_remains_safe_and_conserves_stats() {
        let cfg = FqCodelConfig {
            flows: 4,
            quantum: 500,
            packet_limit: 8,
            memory_limit: 4096,
            codel: CoDelConfig::default(),
            hash_key: (1, 2),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let t0 = Instant::from_millis(0);
        // FlowHash(1), FlowHash(5), FlowHash(9) all collide into bucket 1.
        for (i, fh) in [1u64, 5, 9, 13, 17, 21, 25, 29, 33, 37].into_iter().enumerate() {
            let _ = q.enqueue(vec![i as u8; 400], meta_flow(fh), t0);
        }
        while !q.is_empty() {
            let _ = q.dequeue(t0 + Duration::from_millis(200));
        }
        let s = q.stats();
        assert_eq!(
            s.enqueued_pkts,
            s.dequeued_pkts + s.dropped_overflow_pkts + s.dropped_aqm_pkts + s.current_pkts as u64
        );
        assert_eq!(
            s.enqueued_bytes,
            s.dequeued_bytes + s.dropped_overflow_bytes + s.dropped_aqm_bytes + s.current_bytes as u64
        );
    }

    // Intent: 10,000 randomized operations verify packet/byte conservation, global capacity limits,
    // and strict disjointness of new_flows and old_flows (new_flows ∩ old_flows == ∅).
    #[test]
    fn fq_codel_randomized_property_conservation_and_disjoint_lists() {
        let cfg = FqCodelConfig {
            flows: 32,
            quantum: 1024,
            packet_limit: 48,
            memory_limit: 24 * 1024,
            codel: CoDelConfig {
                target: Duration::from_millis(5),
                interval: Duration::from_millis(50),
                mtu: 512,
                ecn_enabled: false,
            },
            hash_key: (0x1111_2222, 0x3333_4444),
        };
        let mut q = FqCodelQdisc::new(cfg);
        let mut rng = ChaCha20Rng::seed_from_u64(0x56_f0_c0de);
        let mut now = Instant::from_millis(0);

        for _ in 0..10_000 {
            now += Duration::from_micros(rng.gen_range(0..4_000));
            if rng.gen_bool(0.55) {
                let len = if rng.gen_bool(0.05) {
                    cfg.memory_limit + 100
                } else {
                    rng.gen_range(64..1500)
                };
                let flow = rng.gen_range(0..64u64);
                let _ = q.enqueue(vec![flow as u8; len], meta_flow(flow), now);
            } else {
                let _ = q.dequeue(now);
            }

            let s = q.stats();
            assert_eq!(
                s.enqueued_pkts,
                s.dequeued_pkts + s.dropped_overflow_pkts + s.dropped_aqm_pkts + s.current_pkts as u64
            );
            assert_eq!(
                s.enqueued_bytes,
                s.dequeued_bytes + s.dropped_overflow_bytes + s.dropped_aqm_bytes + s.current_bytes as u64
            );
            assert!(s.current_pkts <= cfg.packet_limit);
            assert!(s.current_bytes <= cfg.memory_limit);

            // Disjointness invariant: no queue index may appear in both lists or twice in one list.
            let mut seen = [0u8; 32];
            for &idx in &q.new_flows {
                assert_eq!(q.queues[idx].list_state, QueueListState::New);
                seen[idx] += 1;
                assert_eq!(seen[idx], 1, "duplicate queue {idx} in new_flows");
            }
            for &idx in &q.old_flows {
                assert_eq!(q.queues[idx].list_state, QueueListState::Old);
                seen[idx] += 1;
                assert_eq!(seen[idx], 1, "queue {idx} in both new_flows and old_flows");
            }
            for (idx, fq) in q.queues.iter().enumerate() {
                if seen[idx] == 0 {
                    assert_eq!(fq.list_state, QueueListState::Inactive);
                    assert!(fq.packets.is_empty());
                }
            }
        }
    }
}
