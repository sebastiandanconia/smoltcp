// SPDX-License-Identifier: BSD-3-Clause

//! Clean-room RFC 8289 Controlled Delay (CoDel) Active Queue Management.
//!
//! [`CoDelConfig`] and [`CoDelState`] compile in pure `#![no_std]` without `alloc`
//! and use exact integer square-root arithmetic (`u128::isqrt`, `< 1 us` error, zero `f64`).
//! [`CoDelQdisc`] provides a bounded single-queue `Qdisc` gated on `feature = "alloc"`.

use crate::time::{Duration, Instant};

use super::PacketBuf;
use super::ecn::{is_ecn_capable, try_mark_ecn_ce};

#[cfg(feature = "alloc")]
use alloc::collections::VecDeque;

#[cfg(feature = "alloc")]
use super::{DequeueOutcome, EgressMeta, EnqueueOutcome, Qdisc, QdiscStats};

/// Configuration parameters for RFC 8289 CoDel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoDelConfig {
    /// Acceptable standing sojourn delay (RFC 8289 default: 5 ms).
    pub target: Duration,
    /// Sliding minimum observation window (RFC 8289 default: 100 ms).
    pub interval: Duration,
    /// Minimum queue byte floor below which CoDel will not drop (default: 1500 B).
    pub mtu: usize,
    /// If `true`, mark ECN-capable packets with CE instead of dropping them.
    pub ecn_enabled: bool,
}

impl Default for CoDelConfig {
    fn default() -> Self {
        Self {
            target: Duration::from_millis(5),
            interval: Duration::from_millis(100),
            mtu: 1500,
            ecn_enabled: false,
        }
    }
}

/// Pure `#![no_std]` RFC 8289 CoDel state machine shared by [`CoDelQdisc`] and `FqCodelQdisc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoDelState {
    config: CoDelConfig,
    first_above_time: Option<Instant>,
    drop_next: Instant,
    count: u32,
    last_count: u32,
    dropping: bool,
}

impl CoDelState {
    pub const fn new(config: CoDelConfig) -> Self {
        Self {
            config,
            first_above_time: None,
            drop_next: Instant::ZERO,
            count: 0,
            last_count: 0,
            dropping: false,
        }
    }

    pub const fn config(&self) -> CoDelConfig {
        self.config
    }

    pub const fn is_dropping(&self) -> bool {
        self.dropping
    }

    pub const fn count(&self) -> u32 {
        self.count
    }

    pub const fn drop_next(&self) -> Instant {
        self.drop_next
    }

    pub const fn first_above_time(&self) -> Option<Instant> {
        self.first_above_time
    }

    /// Reset transient above-target/dropping state when the underlying queue becomes empty.
    pub fn on_empty(&mut self) {
        self.first_above_time = None;
        self.dropping = false;
    }

    /// Compute the next drop timestamp `t + interval / sqrt(count)` with exact integer math.
    pub fn control_law(t: Instant, interval: Duration, count: u32) -> Instant {
        let interval_us = interval.total_micros() as u128;
        let c = count.max(1) as u128;
        let delta_us = (interval_us.saturating_mul(interval_us) / c).isqrt() as u64;
        t + Duration::from_micros(delta_us)
    }

    fn ok_to_drop(
        &mut self,
        enqueued_at: Instant,
        now: Instant,
        remaining_queue_bytes: usize,
    ) -> bool {
        // Explicit comparison avoids Instant::sub's unsigned_abs() inverting negative deltas.
        let sojourn = if now >= enqueued_at {
            now - enqueued_at
        } else {
            Duration::ZERO
        };

        if sojourn < self.config.target || remaining_queue_bytes <= self.config.mtu {
            self.first_above_time = None;
            false
        } else if let Some(first_above) = self.first_above_time {
            now >= first_above
        } else {
            self.first_above_time = Some(now + self.config.interval);
            false
        }
    }

    /// Execute the RFC 8289 §5.2 dequeue loop over a caller-supplied queue seam.
    ///
    /// `pop_next` pops the head entry and returns `(packet, enqueued_at, remaining_queue_bytes_after_pop)`.
    pub fn dequeue_with<P, FPop, FDrop, FMark>(
        &mut self,
        now: Instant,
        mut pop_next: FPop,
        mut on_drop: FDrop,
        mut on_mark: FMark,
    ) -> Option<P>
    where
        P: PacketBuf,
        FPop: FnMut() -> Option<(P, Instant, usize)>,
        FDrop: FnMut(P),
        FMark: FnMut(&P),
    {
        let Some((mut pkt, enqueued_at, remaining_bytes)) = pop_next() else {
            self.on_empty();
            return None;
        };

        let mut ok = self.ok_to_drop(enqueued_at, now, remaining_bytes);

        if self.dropping {
            if !ok {
                self.dropping = false;
                return Some(pkt);
            }
            while self.dropping && now >= self.drop_next {
                if self.config.ecn_enabled
                    && is_ecn_capable(pkt.as_bytes())
                    && try_mark_ecn_ce(pkt.as_bytes_mut())
                {
                    on_mark(&pkt);
                    self.count = self.count.saturating_add(1);
                    self.drop_next =
                        Self::control_law(self.drop_next, self.config.interval, self.count);
                    return Some(pkt);
                }

                on_drop(pkt);
                self.count = self.count.saturating_add(1);

                match pop_next() {
                    None => {
                        self.on_empty();
                        return None;
                    }
                    Some((next_pkt, next_enq, next_rem)) => {
                        pkt = next_pkt;
                        ok = self.ok_to_drop(next_enq, now, next_rem);
                        if !ok {
                            self.dropping = false;
                        } else {
                            self.drop_next = Self::control_law(
                                self.drop_next,
                                self.config.interval,
                                self.count,
                            );
                        }
                    }
                }
            }
            Some(pkt)
        } else if ok {
            self.dropping = true;
            let delta = self.count.saturating_sub(self.last_count);
            if delta > 1
                && now >= self.drop_next
                && (now - self.drop_next) < self.config.interval * 16
            {
                self.count = delta;
            } else {
                self.count = 1;
            }
            self.last_count = self.count;
            self.drop_next = Self::control_law(now, self.config.interval, self.count);

            if self.config.ecn_enabled
                && is_ecn_capable(pkt.as_bytes())
                && try_mark_ecn_ce(pkt.as_bytes_mut())
            {
                on_mark(&pkt);
                return Some(pkt);
            }

            on_drop(pkt);
            match pop_next() {
                None => {
                    self.on_empty();
                    None
                }
                Some((next_pkt, next_enq, next_rem)) => {
                    let _ = self.ok_to_drop(next_enq, now, next_rem);
                    Some(next_pkt)
                }
            }
        } else {
            Some(pkt)
        }
    }
}

#[cfg(feature = "alloc")]
struct Entry<P> {
    pkt: P,
    enqueued_at: Instant,
}

/// Bounded single-queue FIFO paired with RFC 8289 [`CoDelState`] AQM on dequeue.
#[cfg(feature = "alloc")]
pub struct CoDelQdisc<P: PacketBuf> {
    queue: VecDeque<Entry<P>>,
    max_pkts: usize,
    max_bytes: usize,
    codel: CoDelState,
    stats: QdiscStats,
}

#[cfg(feature = "alloc")]
impl<P: PacketBuf> CoDelQdisc<P> {
    pub fn new(max_pkts: usize, max_bytes: usize, config: CoDelConfig) -> Self {
        Self {
            queue: VecDeque::new(),
            max_pkts,
            max_bytes,
            codel: CoDelState::new(config),
            stats: QdiscStats::default(),
        }
    }

    pub fn codel_state(&self) -> &CoDelState {
        &self.codel
    }
}

#[cfg(feature = "alloc")]
impl<P: PacketBuf> Qdisc<P> for CoDelQdisc<P> {
    fn enqueue(&mut self, pkt: P, _meta: EgressMeta, now: Instant) -> EnqueueOutcome {
        let len = pkt.len();
        self.stats.enqueued_pkts += 1;
        self.stats.enqueued_bytes += len as u64;

        if self.max_pkts == 0
            || len > self.max_bytes
            || self.stats.current_pkts >= self.max_pkts
            || self.stats.current_bytes.saturating_add(len) > self.max_bytes
        {
            self.stats.dropped_overflow_pkts += 1;
            self.stats.dropped_overflow_bytes += len as u64;
            return EnqueueOutcome::Dropped;
        }

        self.queue.push_back(Entry {
            pkt,
            enqueued_at: now,
        });
        self.stats.current_pkts += 1;
        self.stats.current_bytes += len;
        EnqueueOutcome::Enqueued
    }

    fn dequeue(&mut self, now: Instant) -> DequeueOutcome<P> {
        let queue = &mut self.queue;
        let stats = &mut self.stats;
        let mut dropped_pkts = 0u64;
        let mut dropped_bytes = 0u64;
        let mut marked_pkts = 0u64;

        let res = self.codel.dequeue_with(
            now,
            || {
                let entry = queue.pop_front()?;
                let len = entry.pkt.len();
                stats.current_pkts -= 1;
                stats.current_bytes -= len;
                Some((entry.pkt, entry.enqueued_at, stats.current_bytes))
            },
            |dropped| {
                dropped_pkts += 1;
                dropped_bytes += dropped.len() as u64;
            },
            |_marked| {
                marked_pkts += 1;
            },
        );

        stats.dropped_aqm_pkts += dropped_pkts;
        stats.dropped_aqm_bytes += dropped_bytes;
        stats.ecn_marked_pkts += marked_pkts;

        match res {
            Some(pkt) => {
                stats.dequeued_pkts += 1;
                stats.dequeued_bytes += pkt.len() as u64;
                DequeueOutcome::Packet(pkt)
            }
            None => DequeueOutcome::Empty,
        }
    }

    fn peek_next_len(&self) -> Option<usize> {
        self.queue.front().map(|e| e.pkt.len())
    }

    fn peek_deadline(&self, now: Instant) -> Option<Instant> {
        if self.queue.is_empty() {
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
    use alloc::vec;
    use alloc::vec::Vec;

    fn make_pkt(len: usize, tag: u8) -> Vec<u8> {
        vec![tag; len]
    }

    #[cfg(feature = "proto-ipv4")]
    fn make_ipv4_pkt(len: usize, ecn: u8) -> Vec<u8> {
        use crate::wire::Ipv4Packet;
        let len = len.max(20);
        let mut buf = vec![0u8; len];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        pkt.set_version(4);
        pkt.set_header_len(20);
        pkt.set_dscp(0);
        pkt.set_ecn(ecn);
        pkt.set_total_len(len as u16);
        pkt.set_hop_limit(64);
        pkt.set_next_header(crate::wire::IpProtocol::Tcp);
        pkt.set_src_addr(crate::wire::Ipv4Address::new(10, 0, 0, 1));
        pkt.set_dst_addr(crate::wire::Ipv4Address::new(10, 0, 0, 2));
        pkt.fill_checksum();
        buf
    }

    fn default_cfg() -> CoDelConfig {
        CoDelConfig {
            target: Duration::from_millis(5),
            interval: Duration::from_millis(100),
            mtu: 1500,
            ecn_enabled: false,
        }
    }

    // Intent: When sojourn stays strictly below target, CoDel never drops and clears first_above_time.
    #[test]
    fn codel_below_target_never_drops_and_clears_first_above_time() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(100);
        // Enqueue 4 packets so remaining bytes > mtu.
        for i in 0..4u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t0);
        }
        // Dequeue at t0 + 4ms (< 5ms target): must not drop, first_above_time remains None.
        let out = q.dequeue(t0 + Duration::from_millis(4));
        assert!(matches!(out, DequeueOutcome::Packet(p) if p[0] == 0));
        assert_eq!(q.codel_state().first_above_time(), None);
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
    }

    // Intent: When remaining queue bytes after popping is <= mtu, CoDel never drops even if sojourn >= target.
    #[test]
    fn codel_queue_at_or_below_mtu_never_drops_even_if_sojourn_exceeds_target() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(0);
        // Two 1000 B packets: popping packet 0 leaves 1000 B <= 1500 mtu.
        q.enqueue(make_pkt(1000, 1), EgressMeta::default(), t0);
        q.enqueue(make_pkt(1000, 2), EgressMeta::default(), t0);
        let out1 = q.dequeue(t0 + Duration::from_millis(200));
        assert!(matches!(out1, DequeueOutcome::Packet(p) if p[0] == 1));
        assert_eq!(q.codel_state().first_above_time(), None);
        let out2 = q.dequeue(t0 + Duration::from_millis(400));
        assert!(matches!(out2, DequeueOutcome::Packet(p) if p[0] == 2));
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
    }

    // Intent: A transient sojourn spike shorter than interval does not trigger a drop;
    // once sojourn returns below target, first_above_time resets to None.
    #[test]
    fn codel_transient_spike_shorter_than_interval_does_not_drop() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(0);
        for i in 0..6u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t0);
        }
        // First sojourn >= 5ms at t=10ms -> arms first_above_time = 110ms.
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::Packet(_)
        ));
        assert_eq!(
            q.codel_state().first_above_time(),
            Some(t0 + Duration::from_millis(110))
        );
        // At t=109ms (interval - 1ms), still below first_above_time -> no drop.
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(109)),
            DequeueOutcome::Packet(_)
        ));
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
        // Fresh packet with < 5ms sojourn clears first_above_time.
        let t_fresh = t0 + Duration::from_millis(108);
        let mut q2 = CoDelQdisc::new(64, 65536, default_cfg());
        q2.enqueue(make_pkt(1000, 10), EgressMeta::default(), t0);
        q2.enqueue(make_pkt(1000, 11), EgressMeta::default(), t_fresh);
        q2.enqueue(make_pkt(1000, 12), EgressMeta::default(), t_fresh);
        q2.enqueue(make_pkt(1000, 13), EgressMeta::default(), t_fresh);
        assert!(matches!(
            q2.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::Packet(_)
        ));
        assert!(q2.codel_state().first_above_time().is_some());
        assert!(matches!(
            q2.dequeue(t_fresh + Duration::from_millis(2)),
            DequeueOutcome::Packet(_)
        ));
        assert_eq!(q2.codel_state().first_above_time(), None);
        assert_eq!(q2.stats().dropped_aqm_pkts, 0);
    }

    // Intent: Sustained sojourn >= target for a full interval enters dropping state at count=1
    // and drops the entering packet while forwarding the next packet.
    #[test]
    fn codel_sustained_sojourn_for_full_interval_enters_dropping_state_at_count_1() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(0);
        for i in 0..5u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t0);
        }
        // Arm first_above_time at t=10ms -> 110ms.
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::Packet(p) if p[0] == 0
        ));
        // At t=110ms, enters dropping state: packet 1 dropped, packet 2 returned.
        let out = q.dequeue(t0 + Duration::from_millis(110));
        assert!(matches!(out, DequeueOutcome::Packet(p) if p[0] == 2));
        assert!(q.codel_state().is_dropping());
        assert_eq!(q.codel_state().count(), 1);
        assert_eq!(q.stats().dropped_aqm_pkts, 1);
        assert_eq!(q.stats().dropped_aqm_bytes, 1000);
    }

    // Intent: RFC 8289 §4.2 control_law follows exact integer interval / sqrt(count) (< 1 us error).
    #[test]
    fn codel_control_law_follows_exact_rfc8289_interval_div_sqrt_count() {
        let t0 = Instant::from_micros(1_000_000);
        let interval = Duration::from_millis(100);
        let expected = [
            (1u32, 100_000u64),
            (2, 70_710),
            (3, 57_735),
            (4, 50_000),
            (9, 33_333),
            (16, 25_000),
        ];
        for (count, delta_us) in expected {
            assert_eq!(
                CoDelState::control_law(t0, interval, count),
                t0 + Duration::from_micros(delta_us),
                "control_law mismatch at count={count}"
            );
        }
    }

    // Intent: While in dropping state, if sojourn falls below target, CoDel immediately exits
    // dropping state and forwards the packet without dropping.
    #[test]
    fn codel_exits_dropping_state_immediately_when_sojourn_falls_below_target() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(0);
        for i in 0..4u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t0);
        }
        // Enqueue a fresh packet at t=115ms (sojourn will be 2ms at t=117ms).
        let t_fresh = Instant::from_millis(115);
        q.enqueue(make_pkt(1000, 99), EgressMeta::default(), t_fresh);
        q.enqueue(make_pkt(1000, 100), EgressMeta::default(), t_fresh);
        q.enqueue(make_pkt(1000, 101), EgressMeta::default(), t_fresh);

        // Arm at t=10ms, enter dropping at t=110ms (drops pkt 1, returns pkt 2).
        let _ = q.dequeue(Instant::from_millis(10));
        let _ = q.dequeue(Instant::from_millis(110));
        assert!(q.codel_state().is_dropping());
        // Drain pkt 3 at t=112ms (before drop_next=210ms).
        let _ = q.dequeue(Instant::from_millis(112));
        assert!(q.codel_state().is_dropping());
        // Next is pkt 99 enqueued at 115ms; dequeue at 117ms (sojourn 2ms < 5ms) -> exits dropping.
        let out = q.dequeue(Instant::from_millis(117));
        assert!(matches!(out, DequeueOutcome::Packet(p) if p[0] == 99));
        assert!(!q.codel_state().is_dropping());
        assert_eq!(q.stats().dropped_aqm_pkts, 1);
    }

    // Intent: Inside the dropping-state loop, count increments on every dropped packet BEFORE
    // popping the next packet — even if that next packet exits the dropping state.
    #[test]
    fn codel_drop_loop_increments_count_on_every_drop_even_when_next_packet_exits_dropping() {
        let mut state = CoDelState::new(default_cfg());
        let t0 = Instant::from_millis(0);
        // Step 1: Arm first_above_time at t=10ms -> 110ms.
        let mut items = VecDeque::from(vec![
            (make_pkt(1000, 0), t0, 5000usize),
            (make_pkt(1000, 1), t0, 4000),
            (make_pkt(1000, 2), t0, 3000),
            // Next drop at t=210ms drops pkt 3, then pops pkt 4 whose remaining_bytes <= mtu -> exits dropping!
            (make_pkt(1000, 3), t0, 2000),
            (make_pkt(1000, 4), t0, 1000),
        ]);
        let mut drops = 0usize;
        let _ = state.dequeue_with(
            Instant::from_millis(10),
            || items.pop_front(),
            |_| drops += 1,
            |_| {},
        );
        // Enter dropping at t=110ms -> drops pkt 1 (count=1, drop_next=210ms), returns pkt 2.
        let p = state.dequeue_with(
            Instant::from_millis(110),
            || items.pop_front(),
            |_| drops += 1,
            |_| {},
        );
        assert_eq!(p.unwrap()[0], 2);
        assert_eq!(state.count(), 1);
        assert_eq!(drops, 1);
        // At t=210ms (>= drop_next): drops pkt 3 -> count MUST increment to 2 BEFORE popping pkt 4!
        let p2 = state.dequeue_with(
            Instant::from_millis(210),
            || items.pop_front(),
            |_| drops += 1,
            |_| {},
        );
        assert_eq!(p2.unwrap()[0], 4);
        assert_eq!(drops, 2);
        assert!(!state.is_dropping());
        assert_eq!(state.count(), 2);
    }

    // Intent: When the queue empties mid-drop-loop, first_above_time and dropping are reset
    // so a packet arriving after an idle gap is not spuriously dropped.
    #[test]
    fn codel_empty_queue_mid_drop_loop_resets_first_above_time_and_dropping() {
        let mut state = CoDelState::new(default_cfg());
        let t0 = Instant::from_millis(0);
        let mut items = VecDeque::from(vec![
            (make_pkt(1000, 0), t0, 5000usize),
            (make_pkt(1000, 1), t0, 4000),
            (make_pkt(1000, 2), t0, 3000),
            // At t=210ms, pkt 3 is dropped and then queue is empty (None).
            (make_pkt(1000, 3), t0, 2000),
        ]);
        let mut drops = 0usize;
        let _ = state.dequeue_with(Instant::from_millis(10), || items.pop_front(), |_| drops += 1, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(110), || items.pop_front(), |_| drops += 1, |_| {});
        let res = state.dequeue_with(Instant::from_millis(210), || items.pop_front(), |_| drops += 1, |_| {});
        assert!(res.is_none());
        assert_eq!(drops, 2);
        assert!(!state.is_dropping());
        assert_eq!(state.first_above_time(), None);

        // After an idle gap, a new packet with high sojourn should only ARM first_above_time, not immediately drop.
        let t_later = Instant::from_millis(500);
        let mut later_items = VecDeque::from(vec![(make_pkt(1000, 9), t_later, 3000usize)]);
        let p = state.dequeue_with(
            t_later + Duration::from_millis(20),
            || later_items.pop_front(),
            |_| drops += 1,
            |_| {},
        );
        assert_eq!(p.unwrap()[0], 9);
        assert_eq!(drops, 2);
        assert!(!state.is_dropping());
        assert_eq!(
            state.first_above_time(),
            Some(t_later + Duration::from_millis(120))
        );
    }

    // Intent: Re-entering dropping state within 16*interval with delta = count - last_count > 1
    // resumes at count = delta per RFC 8289 §5.2.
    #[test]
    fn codel_reentry_within_16_intervals_uses_delta_when_gt_1() {
        let mut state = CoDelState::new(default_cfg());
        let t0 = Instant::from_millis(0);
        // Arm at t=10ms, enter dropping at t=110ms (count=1, last_count=1, drop_next=210ms).
        // Drive 3 more drops (count reaches 4 -> delta = 4 - 1 = 3 > 1), then exit dropping.
        let mut items = VecDeque::from(vec![
            (make_pkt(1000, 0), t0, 9000usize),
            (make_pkt(1000, 1), t0, 8000),
            (make_pkt(1000, 2), t0, 7000),
            // At t=350ms (past 210, 280.71, 338.445ms; before 388.445ms), drops 3 packets -> count=4.
            (make_pkt(1000, 3), t0, 6000),
            (make_pkt(1000, 4), t0, 5000),
            (make_pkt(1000, 5), t0, 4000),
            (make_pkt(1000, 6), t0, 3000),
            // Exit dropping with low-sojourn packet at t=351ms.
            (make_pkt(1000, 7), Instant::from_millis(350), 3000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(10), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(110), || items.pop_front(), |_| {}, |_| {});
        let p = state.dequeue_with(Instant::from_millis(350), || items.pop_front(), |_| {}, |_| {});
        assert_eq!(p.unwrap()[0], 6);
        assert_eq!(state.count(), 4);
        // Exit dropping.
        let p_exit = state.dequeue_with(Instant::from_millis(351), || items.pop_front(), |_| {}, |_| {});
        assert_eq!(p_exit.unwrap()[0], 7);
        assert!(!state.is_dropping());

        // Re-arm at t=450ms (first_above_time=550ms) and re-enter dropping at t=550ms (< drop_next + 1600ms).
        let mut reentry = VecDeque::from(vec![
            (make_pkt(1000, 10), Instant::from_millis(440), 5000usize),
            (make_pkt(1000, 11), Instant::from_millis(440), 4000),
            (make_pkt(1000, 12), Instant::from_millis(440), 3000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(450), || reentry.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(550), || reentry.pop_front(), |_| {}, |_| {});
        assert!(state.is_dropping());
        // delta = 4 - 1 = 3 > 1 -> resumes at count = 3.
        assert_eq!(state.count(), 3);
    }

    // Intent: Re-entering dropping state after >= 16*interval resets count to 1.
    #[test]
    fn codel_reentry_after_16_intervals_resets_count_to_1() {
        let mut state = CoDelState::new(default_cfg());
        let t0 = Instant::from_millis(0);
        let mut items = VecDeque::from(vec![
            (make_pkt(1000, 0), t0, 9000usize),
            (make_pkt(1000, 1), t0, 8000),
            (make_pkt(1000, 2), t0, 7000),
            (make_pkt(1000, 3), t0, 6000),
            (make_pkt(1000, 4), t0, 5000),
            (make_pkt(1000, 5), t0, 4000),
            (make_pkt(1000, 6), t0, 3000),
            (make_pkt(1000, 7), Instant::from_millis(350), 3000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(10), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(110), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(350), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(351), || items.pop_front(), |_| {}, |_| {});
        assert_eq!(state.count(), 4);

        // Wait well past 16 * 100ms = 1600ms (e.g. t=3000ms).
        let mut reentry = VecDeque::from(vec![
            (make_pkt(1000, 10), Instant::from_millis(2890), 5000usize),
            (make_pkt(1000, 11), Instant::from_millis(2890), 4000),
            (make_pkt(1000, 12), Instant::from_millis(2890), 3000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(2900), || reentry.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(3000), || reentry.pop_front(), |_| {}, |_| {});
        assert!(state.is_dropping());
        assert_eq!(state.count(), 1);
    }

    // Intent: Re-entering dropping state within 16*interval when delta <= 1 clamps count to 1.
    #[test]
    fn codel_reentry_when_delta_le_1_clamps_count_to_1() {
        let mut state = CoDelState::new(default_cfg());
        let t0 = Instant::from_millis(0);
        // Enter dropping at count=1, last_count=1, then exit immediately (delta = 0 <= 1).
        let mut items = VecDeque::from(vec![
            (make_pkt(1000, 0), t0, 6000usize),
            (make_pkt(1000, 1), t0, 5000),
            (make_pkt(1000, 2), t0, 4000),
            (make_pkt(1000, 3), Instant::from_millis(112), 4000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(10), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(110), || items.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(114), || items.pop_front(), |_| {}, |_| {});
        assert!(!state.is_dropping());

        let mut reentry = VecDeque::from(vec![
            (make_pkt(1000, 10), Instant::from_millis(120), 5000usize),
            (make_pkt(1000, 11), Instant::from_millis(120), 4000),
            (make_pkt(1000, 12), Instant::from_millis(120), 3000),
        ]);
        let _ = state.dequeue_with(Instant::from_millis(130), || reentry.pop_front(), |_| {}, |_| {});
        let _ = state.dequeue_with(Instant::from_millis(230), || reentry.pop_front(), |_| {}, |_| {});
        assert!(state.is_dropping());
        assert_eq!(state.count(), 1);
    }

    // Intent: With ecn_enabled=true, ECT packets are CE-marked and forwarded instead of dropped
    // while advancing count and drop_next identically to a drop.
    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn codel_ecn_enabled_marks_ect_packet_and_forwards_while_advancing_schedule() {
        use crate::wire::Ipv4Packet;
        let cfg = CoDelConfig {
            ecn_enabled: true,
            ..default_cfg()
        };
        let mut q = CoDelQdisc::new(64, 65536, cfg);
        let t0 = Instant::from_millis(0);
        for _ in 0..6 {
            q.enqueue(make_ipv4_pkt(1000, 0b10), EgressMeta::default(), t0);
        }
        // Arm at t=10ms.
        assert!(matches!(
            q.dequeue(Instant::from_millis(10)),
            DequeueOutcome::Packet(_)
        ));
        // Enter dropping at t=110ms -> marks packet CE and forwards it (0 drops, 1 mark).
        let out = q.dequeue(Instant::from_millis(110));
        let DequeueOutcome::Packet(marked_pkt) = out else {
            panic!("expected Packet");
        };
        let ip = Ipv4Packet::new_checked(&marked_pkt).unwrap();
        assert_eq!(ip.ecn(), 0b11);
        assert!(ip.verify_checksum());
        assert_eq!(q.stats().ecn_marked_pkts, 1);
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
        assert_eq!(q.codel_state().count(), 1);
        assert_eq!(q.codel_state().drop_next(), Instant::from_millis(210));

        // Second mark at t=210ms advances count to 2 and drop_next by 70_710 us.
        let out2 = q.dequeue(Instant::from_millis(210));
        let DequeueOutcome::Packet(marked_pkt2) = out2 else {
            panic!("expected Packet");
        };
        assert_eq!(Ipv4Packet::new_checked(&marked_pkt2).unwrap().ecn(), 0b11);
        assert_eq!(q.stats().ecn_marked_pkts, 2);
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
        assert_eq!(q.codel_state().count(), 2);
        assert_eq!(
            q.codel_state().drop_next(),
            Instant::from_millis(210) + Duration::from_micros(70_710)
        );
    }

    // Intent: With ecn_enabled=true, Not-ECT or non-IP unmarkable packets fall back to drop.
    #[test]
    fn codel_ecn_enabled_falls_back_to_drop_for_not_ect_or_unmarkable_packet() {
        let cfg = CoDelConfig {
            ecn_enabled: true,
            ..default_cfg()
        };
        let mut q = CoDelQdisc::new(64, 65536, cfg);
        let t0 = Instant::from_millis(0);
        for i in 0..5u8 {
            // Non-IP bytes (0x30 version) cannot be ECN-marked -> must fall back to drop.
            q.enqueue(make_pkt(1000, 0x30 | i), EgressMeta::default(), t0);
        }
        let _ = q.dequeue(Instant::from_millis(10));
        let out = q.dequeue(Instant::from_millis(110));
        assert!(matches!(out, DequeueOutcome::Packet(_)));
        assert_eq!(q.stats().dropped_aqm_pkts, 1);
        assert_eq!(q.stats().ecn_marked_pkts, 0);
    }

    // Intent: Non-monotonic now < enqueued_at is safely treated as zero sojourn (no unsigned_abs inversion).
    #[test]
    fn codel_non_monotonic_now_before_enqueued_at_treated_as_zero_sojourn_no_panic() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t_enq = Instant::from_millis(500);
        for i in 0..4u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t_enq);
        }
        // Dequeue at t=100ms (< t_enq): if bare `now - enqueued_at` were used, unsigned_abs would yield 400ms!
        let out = q.dequeue(Instant::from_millis(100));
        assert!(matches!(out, DequeueOutcome::Packet(_)));
        assert_eq!(q.codel_state().first_above_time(), None);
        assert_eq!(q.stats().dropped_aqm_pkts, 0);
    }

    // Intent: When now is far past drop_next in dropping state, CoDelQdisc drops multiple
    // consecutive packets until now < drop_next, sojourn recovers, or remaining bytes <= mtu.
    #[test]
    fn codel_qdisc_multiple_consecutive_drops_when_now_far_past_drop_next() {
        let mut q = CoDelQdisc::new(64, 65536, default_cfg());
        let t0 = Instant::from_millis(0);
        for i in 0..10u8 {
            q.enqueue(make_pkt(1000, i), EgressMeta::default(), t0);
        }
        // Arm at t=10ms (returns pkt 0), enter dropping at t=110ms (drops pkt 1, returns pkt 2, drop_next=210ms).
        let _ = q.dequeue(Instant::from_millis(10));
        let _ = q.dequeue(Instant::from_millis(110));
        // Jump to t=400ms: drop schedule 210ms (count=2), 280.71ms (count=3), 338.445ms (count=4), 388.445ms (count=5)
        // -> drops pkts 3, 4, 5, 6 and returns pkt 7 (next drop_next = 388.445 + 44.721 = 433.166ms > 400ms).
        let out = q.dequeue(Instant::from_millis(400));
        assert!(matches!(out, DequeueOutcome::Packet(p) if p[0] == 7));
        assert_eq!(q.stats().dropped_aqm_pkts, 5);
        assert_eq!(q.codel_state().count(), 5);
        // Check exact conservation law.
        let s = q.stats();
        assert_eq!(
            s.enqueued_pkts,
            s.dequeued_pkts + s.dropped_overflow_pkts + s.dropped_aqm_pkts + s.current_pkts as u64
        );
        assert_eq!(
            s.enqueued_bytes,
            s.dequeued_bytes
                + s.dropped_overflow_bytes
                + s.dropped_aqm_bytes
                + s.current_bytes as u64
        );
    }
}
