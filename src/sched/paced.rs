// SPDX-License-Identifier: BSD-3-Clause

//! Zero-staging pacer decorator over any [`Qdisc`].
//!
//! Uses [`Qdisc::peek_next_len`] to consult the [`Pacer`] before popping from the
//! inner queue, preserving exact `QdiscStats` conservation, `is_empty()`,
//! `peek_deadline()`, and inner-queue preemption during cooldown windows.

use core::marker::PhantomData;

use crate::time::Instant;

use super::{DequeueOutcome, EgressMeta, EnqueueOutcome, Pacer, PacketBuf, Qdisc, QdiscStats};

/// Composes an inner [`Qdisc`] with a [`Pacer`] without staging packets outside `inner`.
pub struct PacedQdisc<Q, Pc, P> {
    inner: Q,
    pacer: Pc,
    _marker: PhantomData<P>,
}

impl<Q, Pc, P> PacedQdisc<Q, Pc, P>
where
    Q: Qdisc<P>,
    Pc: Pacer,
    P: PacketBuf,
{
    pub fn new(inner: Q, pacer: Pc) -> Self {
        Self {
            inner,
            pacer,
            _marker: PhantomData,
        }
    }

    pub fn inner(&self) -> &Q {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut Q {
        &mut self.inner
    }

    pub fn pacer(&self) -> &Pc {
        &self.pacer
    }

    pub fn pacer_mut(&mut self) -> &mut Pc {
        &mut self.pacer
    }
}

impl<Q, Pc, P> Qdisc<P> for PacedQdisc<Q, Pc, P>
where
    Q: Qdisc<P>,
    Pc: Pacer,
    P: PacketBuf,
{
    fn enqueue(&mut self, pkt: P, meta: EgressMeta, now: Instant) -> EnqueueOutcome {
        self.inner.enqueue(pkt, meta, now)
    }

    fn dequeue(&mut self, now: Instant) -> DequeueOutcome<P> {
        let Some(next_len) = self.inner.peek_next_len() else {
            return DequeueOutcome::Empty;
        };
        let ready_at = self.pacer.next_tx_time(next_len, now);
        if ready_at > now {
            return DequeueOutcome::WaitUntil(ready_at);
        }
        match self.inner.dequeue(now) {
            DequeueOutcome::Packet(pkt) => {
                self.pacer.on_transmit(pkt.len(), now);
                DequeueOutcome::Packet(pkt)
            }
            other => other,
        }
    }

    fn peek_next_len(&self) -> Option<usize> {
        self.inner.peek_next_len()
    }

    fn peek_deadline(&self, now: Instant) -> Option<Instant> {
        let next_len = self.inner.peek_next_len()?;
        let inner_deadline = self.inner.peek_deadline(now)?;
        Some(inner_deadline.max(self.pacer.next_tx_time(next_len, now)))
    }

    fn stats(&self) -> QdiscStats {
        self.inner.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sched::{Band, FifoQdisc, MinGap, PrioBudgetConfig, PrioQdisc};
    use crate::time::Duration;
    use alloc::vec;

    // Intent: When dequeue returns WaitUntil, the packet remains inside inner (zero staging),
    // is_empty() stays false, and QdiscStats conservation holds identically.
    #[test]
    fn paced_qdisc_zero_staging_preserves_stats_conservation_and_is_empty() {
        let mut q = PacedQdisc::new(FifoQdisc::new(16, 16384), MinGap::new(Duration::from_millis(50)));
        let t0 = Instant::from_millis(0);
        q.enqueue(vec![1u8; 200], EgressMeta::default(), t0);
        q.enqueue(vec![2u8; 300], EgressMeta::default(), t0);

        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1));
        assert_eq!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::WaitUntil(t0 + Duration::from_millis(50))
        );
        assert!(!q.is_empty());
        assert!(!q.inner().is_empty());
        assert_eq!(q.peek_next_len(), Some(300));
        let s = q.stats();
        assert_eq!(s.current_pkts, 1);
        assert_eq!(s.current_bytes, 300);
        assert_eq!(
            s.enqueued_pkts,
            s.dequeued_pkts + s.dropped_overflow_pkts + s.dropped_aqm_pkts + s.current_pkts as u64
        );
        assert_eq!(
            s.enqueued_bytes,
            s.dequeued_bytes + s.dropped_overflow_bytes + s.dropped_aqm_bytes + s.current_bytes as u64
        );
    }

    // Intent: peek_deadline(now) matches WaitUntil both immediately after a transmit and after calling dequeue.
    #[test]
    fn paced_qdisc_peek_deadline_matches_wait_until_before_and_after_transmit() {
        let mut q = PacedQdisc::new(FifoQdisc::new(16, 16384), MinGap::new(Duration::from_millis(50)));
        let t0 = Instant::from_millis(100);
        q.enqueue(vec![1u8; 100], EgressMeta::default(), t0);
        q.enqueue(vec![2u8; 100], EgressMeta::default(), t0);

        assert_eq!(q.peek_deadline(t0), Some(t0));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(_)));
        let expected = t0 + Duration::from_millis(50);
        assert_eq!(q.peek_deadline(t0), Some(expected));
        assert_eq!(q.dequeue(t0), DequeueOutcome::WaitUntil(expected));
        assert_eq!(q.peek_deadline(t0 + Duration::from_millis(20)), Some(expected));
    }

    // Intent: Because PacedQdisc never stages packets outside inner, a Control packet arriving
    // while paced preempts a waiting BestEffort packet as soon as now >= ready_at.
    #[test]
    fn paced_qdisc_allows_inner_preemption_while_paced() {
        let prio = PrioQdisc::new(
            FifoQdisc::new(16, 16384),
            FifoQdisc::new(16, 16384),
            PrioBudgetConfig::default(),
        );
        let mut q = PacedQdisc::new(prio, MinGap::new(Duration::from_millis(50)));
        let t0 = Instant::from_millis(0);
        let be = EgressMeta {
            band: Band::BestEffort,
            flow_hash: None,
        };
        let ctrl = EgressMeta {
            band: Band::Control,
            flow_hash: None,
        };

        q.enqueue(vec![0xb1; 100], be, t0);
        q.enqueue(vec![0xb2; 100], be, t0);
        // Drain first BE packet -> pacer enters 50ms cooldown.
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 0xb1));
        assert_eq!(
            q.dequeue(t0 + Duration::from_millis(10)),
            DequeueOutcome::WaitUntil(t0 + Duration::from_millis(50))
        );
        // Control packet arrives mid-cooldown; at t0+50ms it MUST preempt 0xb2!
        q.enqueue(vec![0xc0; 64], ctrl, t0 + Duration::from_millis(20));
        assert!(matches!(
            q.dequeue(t0 + Duration::from_millis(50)),
            DequeueOutcome::Packet(p) if p[0] == 0xc0
        ));
    }
}
