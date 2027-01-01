// SPDX-License-Identifier: BSD-3-Clause

//! Two-band strict-priority queueing discipline with 64-bit byte/time budget
//! and guaranteed lower-band service floor.

use core::marker::PhantomData;

use crate::time::{Duration, Instant};

use super::{Band, DequeueOutcome, EgressMeta, EnqueueOutcome, PacketBuf, Qdisc, QdiscStats};

/// Budget and starvation-prevention parameters for [`PrioQdisc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrioBudgetConfig {
    /// Sliding budget reset window duration (default: 100 ms).
    pub window: Duration,
    /// Maximum high-priority bytes served per window while the lower band is non-empty (default: 64 KiB).
    pub hi_byte_budget: u64,
    /// Guaranteed lower-band share of drained bytes (`0..=100`, default: 60%).
    pub lo_service_floor_pct: u8,
}

impl Default for PrioBudgetConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_millis(100),
            hi_byte_budget: 64 * 1024,
            lo_service_floor_pct: 60,
        }
    }
}

/// Two-band priority scheduler routing `meta.band <= hi_threshold` to `hi` and all else to `lo`.
pub struct PrioQdisc<Hi, Lo, P> {
    hi: Hi,
    lo: Lo,
    config: PrioBudgetConfig,
    hi_threshold: Band,
    window_start: Option<Instant>,
    hi_bytes_window: u64,
    lo_bytes_window: u64,
    _marker: PhantomData<P>,
}

impl<Hi, Lo, P> PrioQdisc<Hi, Lo, P>
where
    Hi: Qdisc<P>,
    Lo: Qdisc<P>,
    P: PacketBuf,
{
    /// Construct a priority qdisc routing [`Band::Control`] to `hi` and all other bands to `lo`.
    ///
    /// Panics if `config.lo_service_floor_pct > 100`.
    pub fn new(hi: Hi, lo: Lo, config: PrioBudgetConfig) -> Self {
        assert!(
            config.lo_service_floor_pct <= 100,
            "lo_service_floor_pct must be in 0..=100"
        );
        Self {
            hi,
            lo,
            config,
            hi_threshold: Band::Control,
            window_start: None,
            hi_bytes_window: 0,
            lo_bytes_window: 0,
            _marker: PhantomData,
        }
    }

    pub fn with_hi_threshold(mut self, hi_threshold: Band) -> Self {
        self.hi_threshold = hi_threshold;
        self
    }

    pub fn hi(&self) -> &Hi {
        &self.hi
    }

    pub fn lo(&self) -> &Lo {
        &self.lo
    }

    fn evaluate_both_non_empty(&self, hi_bytes: u64, lo_bytes: u64) -> (bool, bool) {
        let total = hi_bytes.saturating_add(lo_bytes);
        let next_hi_len = self.hi.peek_next_len().unwrap_or(0) as u64;
        let hi_over_budget = (hi_bytes > 0 || self.config.hi_byte_budget == 0)
            && hi_bytes.saturating_add(next_hi_len) > self.config.hi_byte_budget;
        let lo_starved = hi_over_budget
            || (total > 0
                && lo_bytes.saturating_mul(100)
                    < total
                        .saturating_add(next_hi_len)
                        .saturating_mul(self.config.lo_service_floor_pct as u64));
        (hi_over_budget, lo_starved)
    }

    fn dequeue_hi(&mut self, now: Instant) -> DequeueOutcome<P> {
        let res = self.hi.dequeue(now);
        if let DequeueOutcome::Packet(ref p) = res {
            self.hi_bytes_window = self.hi_bytes_window.saturating_add(p.len() as u64);
        }
        res
    }

    fn dequeue_lo(&mut self, now: Instant) -> DequeueOutcome<P> {
        let res = self.lo.dequeue(now);
        if let DequeueOutcome::Packet(ref p) = res {
            self.lo_bytes_window = self.lo_bytes_window.saturating_add(p.len() as u64);
        }
        res
    }
}

impl<Hi, Lo, P> Qdisc<P> for PrioQdisc<Hi, Lo, P>
where
    Hi: Qdisc<P>,
    Lo: Qdisc<P>,
    P: PacketBuf,
{
    fn enqueue(&mut self, pkt: P, meta: EgressMeta, now: Instant) -> EnqueueOutcome {
        if meta.band <= self.hi_threshold {
            self.hi.enqueue(pkt, meta, now)
        } else {
            self.lo.enqueue(pkt, meta, now)
        }
    }

    fn dequeue(&mut self, now: Instant) -> DequeueOutcome<P> {
        if self
            .window_start
            .is_none_or(|start| now >= start + self.config.window)
        {
            self.window_start = Some(now);
            self.hi_bytes_window = 0;
            self.lo_bytes_window = 0;
        }

        if self.hi.is_empty() {
            return self.dequeue_lo(now);
        }
        if self.lo.is_empty() {
            return self.dequeue_hi(now);
        }

        let (hi_over_budget, lo_starved) =
            self.evaluate_both_non_empty(self.hi_bytes_window, self.lo_bytes_window);

        if lo_starved {
            match self.dequeue_lo(now) {
                DequeueOutcome::Packet(p) => DequeueOutcome::Packet(p),
                DequeueOutcome::WaitUntil(d_lo) => {
                    if hi_over_budget {
                        DequeueOutcome::WaitUntil(d_lo)
                    } else {
                        match self.dequeue_hi(now) {
                            DequeueOutcome::Packet(p) => DequeueOutcome::Packet(p),
                            DequeueOutcome::WaitUntil(d_hi) => {
                                DequeueOutcome::WaitUntil(d_lo.min(d_hi))
                            }
                            DequeueOutcome::Empty => DequeueOutcome::WaitUntil(d_lo),
                        }
                    }
                }
                DequeueOutcome::Empty => self.dequeue_hi(now),
            }
        } else {
            match self.dequeue_hi(now) {
                DequeueOutcome::Packet(p) => DequeueOutcome::Packet(p),
                DequeueOutcome::WaitUntil(d_hi) => match self.dequeue_lo(now) {
                    DequeueOutcome::Packet(p) => DequeueOutcome::Packet(p),
                    DequeueOutcome::WaitUntil(d_lo) => DequeueOutcome::WaitUntil(d_hi.min(d_lo)),
                    DequeueOutcome::Empty => DequeueOutcome::WaitUntil(d_hi),
                },
                DequeueOutcome::Empty => self.dequeue_lo(now),
            }
        }
    }

    fn peek_next_len(&self) -> Option<usize> {
        if self.hi.is_empty() {
            return self.lo.peek_next_len();
        }
        if self.lo.is_empty() {
            return self.hi.peek_next_len();
        }
        let (_hi_over_budget, lo_starved) =
            self.evaluate_both_non_empty(self.hi_bytes_window, self.lo_bytes_window);
        if lo_starved {
            self.lo.peek_next_len().or_else(|| self.hi.peek_next_len())
        } else {
            self.hi.peek_next_len().or_else(|| self.lo.peek_next_len())
        }
    }

    fn peek_deadline(&self, now: Instant) -> Option<Instant> {
        let (hi_bytes, lo_bytes, reset_at) = match self.window_start {
            Some(start) if now < start + self.config.window => (
                self.hi_bytes_window,
                self.lo_bytes_window,
                Some(start + self.config.window),
            ),
            _ => (0, 0, None),
        };
        let hi_dl = self.hi.peek_deadline(now);
        let lo_dl = self.lo.peek_deadline(now);
        match (hi_dl, lo_dl) {
            (None, None) => None,
            (Some(d), None) | (None, Some(d)) => Some(d),
            (Some(d_hi), Some(d_lo)) => {
                let (hi_over_budget, _lo_starved) = self.evaluate_both_non_empty(hi_bytes, lo_bytes);
                if hi_over_budget {
                    if let Some(reset) = reset_at {
                        Some(d_lo.min(d_hi.max(reset)))
                    } else {
                        Some(d_lo)
                    }
                } else {
                    Some(d_hi.min(d_lo))
                }
            }
        }
    }

    fn stats(&self) -> QdiscStats {
        self.hi.stats() + self.lo.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sched::{FifoQdisc, MinGap, PacedQdisc};
    use alloc::vec;

    fn ctrl_meta() -> EgressMeta {
        EgressMeta {
            band: Band::Control,
            flow_hash: None,
        }
    }

    fn be_meta() -> EgressMeta {
        EgressMeta {
            band: Band::BestEffort,
            flow_hash: None,
        }
    }

    // Intent: In a fresh window with both Control and BestEffort queued, Control preempts immediately.
    #[test]
    fn prio_control_preempts_best_effort_immediately_in_fresh_window() {
        let mut q = PrioQdisc::new(
            FifoQdisc::new(32, 65536),
            FifoQdisc::new(32, 65536),
            PrioBudgetConfig::default(),
        );
        let t0 = Instant::from_millis(0);
        q.enqueue(vec![0xbe; 1000], be_meta(), t0);
        q.enqueue(vec![0xc0; 100], ctrl_meta(), t0);

        assert_eq!(q.peek_next_len(), Some(100));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xc0));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xbe));
    }

    // Intent: PrioQdisc is work-conserving: when either band is empty, the non-empty band drains freely
    // even beyond hi_byte_budget or floor limits.
    #[test]
    fn prio_work_conserving_when_either_band_empty() {
        let cfg = PrioBudgetConfig {
            window: Duration::from_millis(100),
            hi_byte_budget: 200,
            lo_service_floor_pct: 60,
        };
        let mut q = PrioQdisc::new(FifoQdisc::new(16, 16384), FifoQdisc::new(16, 16384), cfg);
        let t0 = Instant::from_millis(0);
        for i in 0..5u8 {
            q.enqueue(vec![i; 100], ctrl_meta(), t0);
        }
        // Lo is empty -> all 500 B of Control drain immediately despite 200 B budget.
        for i in 0..5u8 {
            assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == i));
        }
        // Hi is empty -> BestEffort drains freely.
        q.enqueue(vec![0xaa; 500], be_meta(), t0);
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xaa));
    }

    // Intent: Under continuous Control flood with saturated BestEffort across 10 windows,
    // look-ahead floor accounting guarantees BestEffort receives >= 60% of drained bytes in every window.
    #[test]
    fn prio_enforces_be_service_floor_60pct_under_continuous_control_flood() {
        let cfg = PrioBudgetConfig {
            window: Duration::from_millis(100),
            hi_byte_budget: 64 * 1024,
            lo_service_floor_pct: 60,
        };
        let mut q = PrioQdisc::new(
            FifoQdisc::new(256, 512 * 1024),
            FifoQdisc::new(256, 512 * 1024),
            cfg,
        );

        for win in 0..10u64 {
            let t = Instant::from_millis((win * 100) as i64);
            // Keep both bands saturated with 1000 B packets.
            for _ in 0..50 {
                let _ = q.enqueue(vec![0xc0; 1000], ctrl_meta(), t);
                let _ = q.enqueue(vec![0xbe; 1000], be_meta(), t);
            }
            let mut hi_bytes = 0u64;
            let mut lo_bytes = 0u64;
            for _ in 0..40 {
                match q.dequeue(t) {
                    DequeueOutcome::Packet(p) if p[0] == 0xc0 => hi_bytes += p.len() as u64,
                    DequeueOutcome::Packet(p) if p[0] == 0xbe => lo_bytes += p.len() as u64,
                    other => panic!("unexpected dequeue outcome: {other:?}"),
                }
            }
            let total = hi_bytes + lo_bytes;
            // Allow at most 1-packet (1000 B) fresh-window boundary tolerance.
            assert!(
                (lo_bytes + 1000) * 100 >= total * 60 && lo_bytes * 100 >= (total - 1000) * 60,
                "window {win}: lo_bytes={lo_bytes}, hi_bytes={hi_bytes}, total={total}"
            );
            assert!(
                lo_bytes * 100 >= total * 60,
                "window {win}: BE share fell below 60%: lo={lo_bytes}, total={total}"
            );
        }
    }

    // Intent: Control is capped at hi_byte_budget per window while BE is non-empty, resets cleanly
    // at window boundary, and stats() equals hi.stats() + lo.stats().
    #[test]
    fn prio_enforces_hi_byte_budget_per_window_and_resets_at_window_boundary() {
        let cfg = PrioBudgetConfig {
            window: Duration::from_millis(100),
            hi_byte_budget: 2000,
            lo_service_floor_pct: 0, // Isolate hi_byte_budget alone
        };
        let mut q = PrioQdisc::new(FifoQdisc::new(32, 65536), FifoQdisc::new(32, 65536), cfg);
        let t0 = Instant::from_millis(0);
        for _ in 0..4 {
            q.enqueue(vec![0xc0; 1000], ctrl_meta(), t0);
            q.enqueue(vec![0xbe; 1000], be_meta(), t0);
        }
        // First 2000 B come from Control.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xc0));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xc0));
        // Control budget exhausted (2000 + 1000 > 2000) -> next MUST come from BE.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xbe));
        // At t0 + 100ms, window resets -> Control preempts again.
        let t1 = t0 + Duration::from_millis(100);
        assert!(matches!(q.dequeue(t1), DequeueOutcome::Packet(p) if p[0] == 0xc0));
        assert_eq!(q.stats(), q.hi().stats() + q.lo().stats());
    }

    // Intent: When both bands are paced and return WaitUntil, PrioQdisc returns WaitUntil(min(d_hi, d_lo));
    // when one band is paced and the other is ready within budget, PrioQdisc forwards the ready band.
    #[test]
    fn prio_wait_until_fallback_returns_min_deadline_when_both_paced() {
        let hi = PacedQdisc::new(FifoQdisc::new(16, 16384), MinGap::new(Duration::from_millis(100)));
        let lo = PacedQdisc::new(FifoQdisc::new(16, 16384), MinGap::new(Duration::from_millis(40)));
        let cfg = PrioBudgetConfig {
            window: Duration::from_millis(1000),
            hi_byte_budget: 64 * 1024,
            lo_service_floor_pct: 50,
        };
        let mut q = PrioQdisc::new(hi, lo, cfg);
        let t0 = Instant::from_millis(0);
        q.enqueue(vec![0xc0; 100], ctrl_meta(), t0);
        q.enqueue(vec![0xc0; 100], ctrl_meta(), t0);
        q.enqueue(vec![0xbe; 100], be_meta(), t0);
        q.enqueue(vec![0xbe; 100], be_meta(), t0);

        // First dequeue serves Control (hi now paced until t0+100ms).
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xc0));
        // Next dequeue serves BestEffort (lo now paced until t0+40ms).
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xbe));
        // Now both bands are paced: hi until 100ms, lo until 40ms -> WaitUntil(min = 40ms).
        assert_eq!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::WaitUntil(t0 + Duration::from_millis(40))
        );
        // At 40ms, lo is ready while hi is still paced until 100ms -> forwards lo.
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(40)),
            DequeueOutcome::Packet(p) if p[0] == 0xbe
        ));
    }
}
