// SPDX-License-Identifier: BSD-3-Clause

//! Packet- and byte-bounded FIFO queueing discipline.

use alloc::collections::VecDeque;

use crate::time::Instant;

use super::{DequeueOutcome, EgressMeta, EnqueueOutcome, PacketBuf, Qdisc, QdiscStats};

/// Bounded first-in, first-out drop-tail queueing discipline.
pub struct FifoQdisc<P: PacketBuf> {
    queue: VecDeque<P>,
    max_pkts: usize,
    max_bytes: usize,
    stats: QdiscStats,
}

impl<P: PacketBuf> FifoQdisc<P> {
    pub fn new(max_pkts: usize, max_bytes: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            max_pkts,
            max_bytes,
            stats: QdiscStats::default(),
        }
    }
}

impl<P: PacketBuf> Qdisc<P> for FifoQdisc<P> {
    fn enqueue(&mut self, pkt: P, _meta: EgressMeta, _now: Instant) -> EnqueueOutcome {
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

        self.queue.push_back(pkt);
        self.stats.current_pkts += 1;
        self.stats.current_bytes += len;
        EnqueueOutcome::Enqueued
    }

    fn dequeue(&mut self, _now: Instant) -> DequeueOutcome<P> {
        match self.queue.pop_front() {
            Some(pkt) => {
                let len = pkt.len();
                self.stats.current_pkts -= 1;
                self.stats.current_bytes -= len;
                self.stats.dequeued_pkts += 1;
                self.stats.dequeued_bytes += len as u64;
                DequeueOutcome::Packet(pkt)
            }
            None => DequeueOutcome::Empty,
        }
    }

    fn peek_next_len(&self) -> Option<usize> {
        self.queue.front().map(|p| p.len())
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

    // Intent: FifoQdisc preserves strict FIFO ordering, enforces both packet and byte limits,
    // returns Dropped on overflow, and satisfies QdiscStats conservation.
    #[test]
    fn fifo_preserves_order_and_enforces_pkt_and_byte_caps() {
        let mut q = FifoQdisc::new(3, 250);
        let t0 = Instant::from_millis(0);

        assert_eq!(q.enqueue(vec![1u8; 100], EgressMeta::default(), t0), EnqueueOutcome::Enqueued);
        assert_eq!(q.enqueue(vec![2u8; 100], EgressMeta::default(), t0), EnqueueOutcome::Enqueued);
        // Exceeds byte cap (200 + 100 > 250).
        assert_eq!(q.enqueue(vec![3u8; 100], EgressMeta::default(), t0), EnqueueOutcome::Dropped);
        // Fits within byte cap (200 + 50 == 250) and packet cap (3).
        assert_eq!(q.enqueue(vec![4u8; 50], EgressMeta::default(), t0), EnqueueOutcome::Enqueued);
        // Exceeds packet cap (3 + 1 > 3).
        assert_eq!(q.enqueue(vec![5u8; 1], EgressMeta::default(), t0), EnqueueOutcome::Dropped);

        assert_eq!(q.peek_next_len(), Some(100));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 1 && p.len() == 100));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 2 && p.len() == 100));
        assert!(matches!(q.dequeue(t0), DequeueOutcome::Packet(p) if p[0] == 4 && p.len() == 50));
        assert_eq!(q.dequeue(t0), DequeueOutcome::Empty);
        assert!(q.is_empty());

        let s = q.stats();
        assert_eq!(s.enqueued_pkts, 5);
        assert_eq!(s.dequeued_pkts, 3);
        assert_eq!(s.dropped_overflow_pkts, 2);
        assert_eq!(s.current_pkts, 0);
        assert_eq!(
            s.enqueued_bytes,
            s.dequeued_bytes + s.dropped_overflow_bytes + s.dropped_aqm_bytes + s.current_bytes as u64
        );
    }

    // Intent: Even when empty, FifoQdisc rejects an oversized packet exceeding max_bytes
    // without enqueueing it, leaving current_pkts=0 and dropped_overflow_pkts=1.
    #[test]
    fn fifo_empty_queue_rejects_oversized_packet_exceeding_max_bytes() {
        let mut q = FifoQdisc::new(10, 500);
        let t0 = Instant::from_millis(0);
        assert_eq!(q.enqueue(vec![9u8; 501], EgressMeta::default(), t0), EnqueueOutcome::Dropped);
        assert!(q.is_empty());
        assert_eq!(q.peek_next_len(), None);
        let s = q.stats();
        assert_eq!(s.current_pkts, 0);
        assert_eq!(s.current_bytes, 0);
        assert_eq!(s.dropped_overflow_pkts, 1);
        assert_eq!(s.dropped_overflow_bytes, 501);
        assert_eq!(s.enqueued_pkts, 1);
    }
}
