// SPDX-License-Identifier: BSD-3-Clause

//! [`Device`] middleware adapter that schedules egress packets through a [`Qdisc`].
//!
//! [`QdiscDevice::transmit`] always returns `Some(QdiscTxToken)` so `Interface::poll`
//! never breaks early on `Exhausted` and starves higher-index sockets. Similarly,
//! [`QdiscDevice::receive`] drops the inner device's paired `TxToken` and returns a
//! [`QdiscTxToken`] so ingress-triggered replies (ICMP echo reply, TCP SYN-ACK/ACK/RST)
//! also traverse the qdisc. Actual transmission and pacing occur on [`QdiscDevice::flush`].

use alloc::vec;
use alloc::vec::Vec;

use crate::phy::{Device, DeviceCapabilities, TxToken};
use crate::time::Instant;

use super::{DequeueOutcome, EgressMeta, Qdisc, QdiscStats};

fn default_classify(_pkt: &[u8]) -> EgressMeta {
    EgressMeta::default()
}

/// [`Device`] decorator wrapping an inner device `D` with an egress [`Qdisc`] `Q`.
pub struct QdiscDevice<D: Device, Q: Qdisc<Vec<u8>>> {
    inner: D,
    qdisc: Q,
    classify: fn(&[u8]) -> EgressMeta,
    pending_tx: Option<Vec<u8>>,
}

impl<D: Device, Q: Qdisc<Vec<u8>>> QdiscDevice<D, Q> {
    pub fn new(inner: D, qdisc: Q) -> Self {
        Self::with_classifier(inner, qdisc, default_classify)
    }

    pub fn with_classifier(inner: D, qdisc: Q, classify: fn(&[u8]) -> EgressMeta) -> Self {
        Self {
            inner,
            qdisc,
            classify,
            pending_tx: None,
        }
    }

    pub fn inner(&self) -> &D {
        &self.inner
    }

    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    pub fn qdisc(&self) -> &Q {
        &self.qdisc
    }

    pub fn qdisc_mut(&mut self) -> &mut Q {
        &mut self.qdisc
    }

    pub fn stats(&self) -> QdiscStats {
        self.qdisc.stats()
    }

    /// Drain stashed `pending_tx` and ready packets from `qdisc` into `inner`.
    ///
    /// Returns the next [`Instant`] at which `flush` should be called again
    /// (`Some(timestamp)` if `inner` is TX-exhausted, `Some(deadline)` if paced,
    /// or `None` if both `pending_tx` and `qdisc` are empty).
    pub fn flush(&mut self, timestamp: Instant) -> Option<Instant> {
        if self.pending_tx.is_some() {
            let Some(tx) = self.inner.transmit(timestamp) else {
                return Some(timestamp);
            };
            let pkt = self.pending_tx.take().unwrap();
            tx.consume(pkt.len(), |buf| buf.copy_from_slice(&pkt));
        }

        loop {
            match self.qdisc.dequeue(timestamp) {
                DequeueOutcome::Packet(pkt) => match self.inner.transmit(timestamp) {
                    Some(tx) => {
                        tx.consume(pkt.len(), |buf| buf.copy_from_slice(&pkt));
                    }
                    None => {
                        self.pending_tx = Some(pkt);
                        return Some(timestamp);
                    }
                },
                DequeueOutcome::WaitUntil(next) => return Some(next),
                DequeueOutcome::Empty => return None,
            }
        }
    }

    /// Earliest [`Instant`] at which [`Self::flush`] can transmit a packet, or `None` if idle.
    pub fn next_flush_at(&self, now: Instant) -> Option<Instant> {
        if self.pending_tx.is_some() {
            Some(now)
        } else {
            self.qdisc.peek_deadline(now)
        }
    }
}

/// Transmit token produced by [`QdiscDevice`] that enqueues frames into its [`Qdisc`].
pub struct QdiscTxToken<'a, Q: Qdisc<Vec<u8>>> {
    qdisc: &'a mut Q,
    classify: fn(&[u8]) -> EgressMeta,
    timestamp: Instant,
}

impl<Q: Qdisc<Vec<u8>>> TxToken for QdiscTxToken<'_, Q> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        let meta = (self.classify)(&buf);
        let _ = self.qdisc.enqueue(buf, meta, self.timestamp);
        res
    }
}

impl<D: Device, Q: Qdisc<Vec<u8>>> Device for QdiscDevice<D, Q> {
    type RxToken<'a>
        = D::RxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = QdiscTxToken<'a, Q>
    where
        Self: 'a;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let inner = &mut self.inner;
        let qdisc = &mut self.qdisc;
        let classify = self.classify;
        let (rx, _inner_tx) = inner.receive(timestamp)?;
        Some((
            rx,
            QdiscTxToken {
                qdisc,
                classify,
                timestamp,
            },
        ))
    }

    fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(QdiscTxToken {
            qdisc: &mut self.qdisc,
            classify: self.classify,
            timestamp,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.inner.capabilities()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::{Medium, RxToken};
    use crate::sched::{FifoQdisc, MinGap, PacedQdisc};
    use crate::time::Duration;
    use alloc::collections::VecDeque;
    use alloc::vec;

    struct MockDevice {
        rx_queue: VecDeque<Vec<u8>>,
        tx_sent: Vec<Vec<u8>>,
        tx_budget: usize,
        medium: Medium,
    }

    impl MockDevice {
        fn new(medium: Medium, tx_budget: usize) -> Self {
            Self {
                rx_queue: VecDeque::new(),
                tx_sent: Vec::new(),
                tx_budget,
                medium,
            }
        }
    }

    struct MockRxToken(Vec<u8>);
    impl RxToken for MockRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct MockTxToken<'a>(&'a mut Vec<Vec<u8>>);
    impl TxToken for MockTxToken<'_> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let r = f(&mut buf);
            self.0.push(buf);
            r
        }
    }

    impl Device for MockDevice {
        type RxToken<'a>
            = MockRxToken
        where
            Self: 'a;
        type TxToken<'a>
            = MockTxToken<'a>
        where
            Self: 'a;

        fn receive(
            &mut self,
            _timestamp: Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx_queue.pop_front()?;
            Some((MockRxToken(pkt), MockTxToken(&mut self.tx_sent)))
        }

        fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
            if self.tx_budget == 0 {
                return None;
            }
            self.tx_budget -= 1;
            Some(MockTxToken(&mut self.tx_sent))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = self.medium;
            caps.max_transmission_unit = 1500;
            caps
        }
    }

    // Intent: Because QdiscDevice::transmit always returns Some, all 4 sockets in a SocketSet
    // enqueue their packets during a single Interface::poll even when inner is TX-exhausted or paced.
    #[cfg(all(feature = "medium-ip", feature = "proto-ipv4", feature = "socket-udp"))]
    #[test]
    fn qdisc_device_transmit_always_returns_some_preventing_socket_egress_starvation() {
        use crate::iface::{Config, Interface, SocketSet};
        use crate::socket::udp::{self, PacketBuffer, PacketMetadata};
        use crate::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};

        let inner = MockDevice::new(Medium::Ip, 0); // Inner NIC ring currently full!
        let paced = PacedQdisc::new(
            FifoQdisc::new(32, 65536),
            MinGap::new(Duration::from_millis(50)),
        );
        let mut dev = QdiscDevice::new(inner, paced);

        let t0 = Instant::from_millis(0);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut dev, t0);
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(IpAddress::v4(10, 0, 0, 1), 24)).unwrap();
        });

        let mut sockets = SocketSet::new(vec![]);
        for port in 4000u16..4004u16 {
            let mut sock = udp::Socket::new(
                PacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 256]),
                PacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 256]),
            );
            sock.bind(port).unwrap();
            sock.send_slice(&[port as u8; 16], (Ipv4Address::new(10, 0, 0, 2), port))
                .unwrap();
            sockets.add(sock);
        }

        // Single poll MUST enqueue all 4 sockets without breaking on Exhausted.
        iface.poll(t0, &mut dev, &mut sockets);
        assert_eq!(dev.stats().enqueued_pkts, 4);
        assert_eq!(dev.stats().current_pkts, 4);
        assert_eq!(dev.inner().tx_sent.len(), 0);
    }

    // Intent: flush() respects pacer deadlines, transmits only ready packets, and returns next deadline.
    #[test]
    fn qdisc_device_flush_respects_pacing_and_returns_next_deadline() {
        let inner = MockDevice::new(Medium::Ip, 100);
        let paced = PacedQdisc::new(
            FifoQdisc::new(16, 16384),
            MinGap::new(Duration::from_millis(25)),
        );
        let mut dev = QdiscDevice::new(inner, paced);
        let t0 = Instant::from_millis(10);

        for tag in [1u8, 2, 3] {
            dev.transmit(t0)
                .unwrap()
                .consume(64, |buf| buf.fill(tag));
        }

        assert_eq!(dev.flush(t0), Some(t0 + Duration::from_millis(25)));
        assert_eq!(dev.inner().tx_sent.len(), 1);
        assert_eq!(dev.inner().tx_sent[0][0], 1);
        assert_eq!(dev.next_flush_at(t0), Some(t0 + Duration::from_millis(25)));

        assert_eq!(
            dev.flush(t0 + Duration::from_millis(25)),
            Some(t0 + Duration::from_millis(50))
        );
        assert_eq!(dev.inner().tx_sent.len(), 2);
        assert_eq!(dev.inner().tx_sent[1][0], 2);

        assert_eq!(dev.flush(t0 + Duration::from_millis(50)), None);
        assert_eq!(dev.inner().tx_sent.len(), 3);
        assert_eq!(dev.inner().tx_sent[2][0], 3);
        assert_eq!(dev.next_flush_at(t0 + Duration::from_millis(50)), None);
    }

    // Intent: When inner.transmit returns None mid-flush, the dequeued packet is stashed in
    // pending_tx and drained first on the next flush with zero packet loss or reordering.
    #[test]
    fn qdisc_device_flush_stashes_packet_in_pending_tx_when_inner_exhausted_and_drains_first_no_loss()
    {
        let inner = MockDevice::new(Medium::Ip, 1); // Only 1 TX slot available initially
        let mut dev = QdiscDevice::new(inner, FifoQdisc::new(16, 16384));
        let t0 = Instant::from_millis(0);

        for tag in [10u8, 20, 30] {
            dev.transmit(t0)
                .unwrap()
                .consume(32, |buf| buf.fill(tag));
        }

        // First flush sends tag 10, pops tag 20, finds inner exhausted -> stashes tag 20.
        assert_eq!(dev.flush(t0), Some(t0));
        assert_eq!(dev.inner().tx_sent.len(), 1);
        assert_eq!(dev.inner().tx_sent[0][0], 10);
        assert_eq!(dev.next_flush_at(t0), Some(t0));

        // Still exhausted: flush returns Some(t0) without popping tag 30!
        assert_eq!(dev.flush(t0), Some(t0));
        assert_eq!(dev.stats().current_pkts, 1); // tag 30 still untouched in qdisc

        // Replenish inner TX budget -> drains pending_tx (tag 20) first, then tag 30.
        dev.inner_mut().tx_budget = 10;
        assert_eq!(dev.flush(t0), None);
        let sent_tags: Vec<u8> = dev.inner().tx_sent.iter().map(|p| p[0]).collect();
        assert_eq!(sent_tags, vec![10, 20, 30]);
    }

    // Intent: Consuming the paired TxToken returned by Device::receive enqueues into qdisc
    // (never bypassing directly to inner) and drains only on flush(now).
    #[test]
    fn qdisc_device_receive_routes_paired_tx_through_qdisc() {
        let mut inner = MockDevice::new(Medium::Ip, 10);
        inner.rx_queue.push_back(vec![0xaa; 40]);
        let mut dev = QdiscDevice::new(inner, FifoQdisc::new(16, 16384));
        let t0 = Instant::from_millis(0);

        let (rx, tx) = dev.receive(t0).expect("expected rx/tx pair");
        rx.consume(|buf| assert_eq!(buf, &[0xaa; 40]));
        tx.consume(48, |buf| buf.fill(0xbb));

        // Must be buffered in qdisc, NOT directly transmitted to inner.
        assert_eq!(dev.inner().tx_sent.len(), 0);
        assert_eq!(dev.stats().enqueued_pkts, 1);
        assert_eq!(dev.stats().current_pkts, 1);

        assert_eq!(dev.flush(t0), None);
        assert_eq!(dev.inner().tx_sent.len(), 1);
        assert_eq!(dev.inner().tx_sent[0], vec![0xbb; 48]);
    }
}
