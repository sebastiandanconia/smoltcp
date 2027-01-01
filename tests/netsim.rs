use std::cell::RefCell;
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::rc::Rc;
use std::sync::Mutex;

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::Tracer;
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};

const BYTES: usize = 10 * 1024 * 1024;

static CLOCK: Mutex<(Instant, char)> = Mutex::new((Instant::ZERO, ' '));

#[test]
fn netsim() {
    setup_logging();

    let rtt = Duration::from_millis(100);
    let buffers = [128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768];
    let losses = [0.0, 0.001, 0.01, 0.02, 0.05, 0.10, 0.20, 0.30];

    let mut s = String::new();

    write!(&mut s, "buf\\loss").unwrap();
    for loss in losses {
        write!(&mut s, "{loss:9.3} ").unwrap();
    }

    writeln!(&mut s).unwrap();

    for buffer in buffers {
        write!(&mut s, "{buffer:7}").unwrap();

        for loss in losses {
            let result = run_test(TestSpec {
                flows: vec![FlowSpec {
                    rtt: Box::new(move |_| rtt),
                    loss,
                    bytes: BYTES,
                    seed_a_to_b: 0,
                    seed_b_to_a: 1,
                }],
                buffer,
                bandwidth: u64::MAX,
                capacity: usize::MAX,
                cc: tcp::CongestionControl::None,
            });

            write!(&mut s, " {:9.2}", result.throughput).unwrap();
        }
        writeln!(&mut s).unwrap();
    }

    insta::assert_snapshot!(s);
}

#[test]
fn netsim_multiflow() {
    setup_logging();

    let flow_counts = [1, 2, 4, 16, 32, 64];

    // link
    let bandwidth: u64 = 200_000_000 / 8;
    let rtt = Duration::from_millis(100);
    let queue = 64 * 1024;
    let wire_loss = 0.0;

    // flow
    let buffer = 256 * 1024;
    let bytes_per_flow = 2 * 1024 * 1024;

    let mss = 1460;
    let bdp = (bandwidth * rtt.total_micros() / 1_000_000) as usize;
    let max_flows = *flow_counts.iter().max().unwrap();
    let cwnd_peak = ((bdp + queue) / max_flows).min(buffer);

    debug_assert!(
        cwnd_peak >= 16 * mss,
        "cwnd_peak at N={max_flows} is {} MSS",
        cwnd_peak / mss
    );

    let mut results = Vec::with_capacity(flow_counts.len());
    for flow_count in flow_counts {
        let mut flow_specs = Vec::with_capacity(flow_count);
        for i in 0..flow_count {
            let flow_spec = FlowSpec {
                rtt: Box::new(move |rng| {
                    Duration::from_millis(
                        (rtt.total_millis() as f64 * rng.gen_range(0.5..=1.5)) as u64,
                    )
                }),
                loss: wire_loss,
                bytes: bytes_per_flow,
                seed_a_to_b: (i * 2) as u64,
                seed_b_to_a: (i * 2 + 1) as u64,
            };

            flow_specs.push(flow_spec);
        }

        let test_spec = TestSpec {
            flows: flow_specs,
            buffer,
            bandwidth,
            capacity: queue,
            cc: tcp::CongestionControl::None,
        };

        let result = run_test(test_spec);
        results.push(result);
    }

    let mut s = String::new();

    writeln!(
        &mut s,
        "{:>5} {:>11} {:>11} {:>11} {:>9} {:>9}",
        "flows", "agg_thru", "min_thru", "max_thru", "fairness", "drops",
    )
    .unwrap();

    for (flow_count, result) in flow_counts.iter().zip(results) {
        writeln!(
            &mut s,
            "{flow_count:>5} {:>11.2} {:>11.2} {:>11.2} {:>9.4} {:>9.4}",
            result.throughput,
            result.min_throughput,
            result.max_throughput,
            result.fairness,
            result.tail_drop_rate,
        )
        .unwrap();
    }

    insta::assert_snapshot!(s);
}

/// Per-flow workload spec. One per flow.
struct FlowSpec {
    /// Called once per side when constructing the flow, with each side's seeded RNG.
    /// Return the desired wire latency for each side(e.g. `DESIRED_RTT / 2`).
    rtt: Box<dyn Fn(&mut ChaCha20Rng) -> Duration>,
    /// Random loss applied on the wire (after the shared bottleneck)
    loss: f64,
    /// Target receive byte count. Loop runs until every flow has hit its target.
    bytes: usize,
    /// Seed for the A->B wire's loss RNG.
    seed_a_to_b: u64,
    /// Seed for the B->A wire's loss RNG.
    seed_b_to_a: u64,
}

/// Test parameters.
/// A combination of per-flow specifications and a shared bottle neck to run flows through.
struct TestSpec {
    flows: Vec<FlowSpec>,
    /// Socket rx/tx buffer size.
    buffer: usize,
    /// Shared link bandwidth in bytes/sec. Use `u64::MAX` for effectively unlimited.
    bandwidth: u64,
    /// Shared drop-tail bottleneck buffer in bytes. Use `usize::MAX` for effectively unlimited.
    capacity: usize,
    /// Explicit TCP congestion control algorithm for both peers.
    cc: tcp::CongestionControl,
}

struct Side {
    iface: Interface,
    device: Tracer<QueueDevice>,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    ip: IpAddress,
    port: u16,
}

impl Side {
    fn next_event(&mut self, time: Instant) -> Option<Instant> {
        let rx_arrival = self.device.get_ref().rx_wire.borrow().peek_arrival();
        let poll = self.iface.poll_at(time, &self.sockets);
        [rx_arrival, poll].into_iter().flatten().min()
    }
}

struct Flow {
    a: Side,
    b: Side,
    did_listen: bool,
    did_connect: bool,
    received: usize,
    target: usize,
}

fn run_test(case: TestSpec) -> TestResult {
    assert!(case.flows.len() < 256, "too many flows");

    let mut time = Instant::ZERO;

    let bottleneck_a_to_b = Rc::new(RefCell::new(Bottleneck::new(case.bandwidth, case.capacity)));
    let bottleneck_b_to_a = Rc::new(RefCell::new(Bottleneck::new(case.bandwidth, case.capacity)));

    let mut flows: Vec<Flow> = Vec::with_capacity(case.flows.len());
    for (i, spec) in case.flows.into_iter().enumerate() {
        let mac_a = HardwareAddress::Ethernet(EthernetAddress([0x02, 0, 0, 0, i as u8, 0x01]));
        let mac_b = HardwareAddress::Ethernet(EthernetAddress([0x02, 0, 0, 0, i as u8, 0x02]));

        let ip_a = IpAddress::v4(10, 0, 0, i as u8);
        let ip_b = IpAddress::v4(10, 0, 0, i as u8);
        let port_a = 1;
        let port_b = 2;

        let mut rng_a_to_b = ChaCha20Rng::seed_from_u64(spec.seed_a_to_b);
        let mut rng_b_to_a = ChaCha20Rng::seed_from_u64(spec.seed_b_to_a);

        let rtt_a_to_b = (spec.rtt)(&mut rng_a_to_b);
        let rtt_b_to_a = (spec.rtt)(&mut rng_b_to_a);

        let wire_a_to_b = Rc::new(RefCell::new(Wire::new(
            rtt_a_to_b / 2,
            spec.loss,
            rng_a_to_b,
        )));
        let wire_b_to_a = Rc::new(RefCell::new(Wire::new(
            rtt_b_to_a / 2,
            spec.loss,
            rng_b_to_a,
        )));

        let device_a = QueueDevice::new(
            Rc::clone(&bottleneck_a_to_b),
            Rc::clone(&wire_a_to_b),
            Rc::clone(&wire_b_to_a),
            Medium::Ethernet,
        );
        let device_b = QueueDevice::new(
            Rc::clone(&bottleneck_b_to_a),
            Rc::clone(&wire_b_to_a),
            Rc::clone(&wire_a_to_b),
            Medium::Ethernet,
        );

        let mut device_a =
            Tracer::new(device_a, |_timestamp, _printer| log::trace!("{}", _printer));
        let mut device_b =
            Tracer::new(device_b, |_timestamp, _printer| log::trace!("{}", _printer));

        let mut iface_a = Interface::new(Config::new(mac_a), &mut device_a, time);
        iface_a.update_ip_addrs(|a| a.push(IpCidr::new(ip_a, 24)).unwrap());
        let mut iface_b = Interface::new(Config::new(mac_b), &mut device_b, time);
        iface_b.update_ip_addrs(|a| a.push(IpCidr::new(ip_b, 24)).unwrap());

        let mut sockets_a = SocketSet::new(Vec::new());
        let mut sockets_b = SocketSet::new(Vec::new());

        let mut socket_a = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; case.buffer]),
            tcp::SocketBuffer::new(vec![0; case.buffer]),
        );
        socket_a.set_congestion_control(case.cc);
        let mut socket_b = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; case.buffer]),
            tcp::SocketBuffer::new(vec![0; case.buffer]),
        );
        socket_b.set_congestion_control(case.cc);
        let handle_a = sockets_a.add(socket_a);
        let handle_b = sockets_b.add(socket_b);

        flows.push(Flow {
            a: Side {
                iface: iface_a,
                device: device_a,
                sockets: sockets_a,
                handle: handle_a,
                ip: ip_a,
                port: port_a,
            },
            b: Side {
                iface: iface_b,
                device: device_b,
                sockets: sockets_b,
                handle: handle_b,
                ip: ip_b,
                port: port_b,
            },
            did_listen: false,
            did_connect: false,
            received: 0,
            target: spec.bytes,
        });
    }

    while flows.iter().any(|f| f.received < f.target) {
        *CLOCK.lock().unwrap() = (time, ' ');
        log::info!("loop");

        for flow in &mut flows {
            // poll A
            *CLOCK.lock().unwrap() = (time, 'A');
            flow.a
                .iface
                .poll(time, &mut flow.a.device, &mut flow.a.sockets);

            let socket = flow.a.sockets.get_mut::<tcp::Socket>(flow.a.handle);

            if !socket.is_active() && !socket.is_listening() && !flow.did_listen {
                socket.listen(flow.a.port).unwrap();
                flow.did_listen = true;
            }

            while socket.can_recv() {
                let recv = socket.recv(|buffer| (buffer.len(), buffer.len())).unwrap();
                flow.received += recv;
            }

            // poll B
            *CLOCK.lock().unwrap() = (time, 'B');
            flow.b
                .iface
                .poll(time, &mut flow.b.device, &mut flow.b.sockets);

            let socket = flow.b.sockets.get_mut::<tcp::Socket>(flow.b.handle);
            if !socket.is_open() && !flow.did_connect {
                let cx = flow.b.iface.context();
                socket
                    .connect(cx, (flow.a.ip, flow.a.port), flow.b.port)
                    .unwrap();
                flow.did_connect = true;
            }

            while socket.can_send() {
                socket.send(|buffer| (buffer.len(), ())).unwrap();
            }
        }

        *CLOCK.lock().unwrap() = (time, ' ');

        let next_time = flows
            .iter_mut()
            .flat_map(|flow| [flow.a.next_event(time), flow.b.next_event(time)])
            .flatten()
            .min()
            .expect("no pending event");

        time = time.max(next_time);
    }

    let duration_secs = duration_to_secs(time - Instant::ZERO);
    let xs: Vec<f64> = flows.iter().map(|f| f.received as f64).collect();
    let sum: f64 = xs.iter().sum();

    // throughput
    let throughput = sum / duration_secs;
    let min_throughput = xs.iter().copied().fold(f64::INFINITY, f64::min) / duration_secs;
    let max_throughput = xs.iter().copied().fold(0.0_f64, f64::max) / duration_secs;

    // fairness
    let sum_sq: f64 = xs.iter().map(|x| x * x).sum();
    let fairness = if sum_sq > 0.0 {
        (sum * sum) / (xs.len() as f64 * sum_sq)
    } else {
        1.0
    };

    // drop rate
    let a = bottleneck_a_to_b.borrow();
    let b = bottleneck_b_to_a.borrow();
    let pushes = a.pushes + b.pushes;
    let tail_drops = a.tail_drops + b.tail_drops;
    let tail_drop_rate = if pushes > 0 {
        tail_drops as f64 / pushes as f64
    } else {
        0.0
    };

    TestResult {
        throughput,
        min_throughput,
        max_throughput,
        fairness,
        tail_drop_rate,
    }
}

fn duration_to_secs(d: Duration) -> f64 {
    d.total_micros() as f64 / 1e6
}

struct TestResult {
    /// Aggregate throughput across all flows, bytes/sec.
    throughput: f64,
    /// Slowest flow's throughput, bytes/sec.
    min_throughput: f64,
    /// Fastest flow's throughput, bytes/sec.
    max_throughput: f64,
    /// Jain's fairness index across per-flow received bytes.
    fairness: f64,
    /// Fraction of pushed packets that were dropped by the drop-tail bottleneck buffer.
    tail_drop_rate: f64,
}

struct Packet {
    timestamp: Instant,
    id: u64,
    data: Vec<u8>,
}

impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        (other.timestamp, other.id) == (self.timestamp, self.id)
    }
}

impl Eq for Packet {}

impl PartialOrd for Packet {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Packet {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (other.timestamp, other.id).cmp(&(self.timestamp, self.id))
    }
}

/// Shared bottleneck to run flows through.
/// Models a router's egress link: bandwidth + drop-tail buffer.
struct Bottleneck {
    bandwidth: u64,
    capacity: usize,
    next_tx_available: Instant,

    pushes: u64,
    tail_drops: u64,
}

impl Bottleneck {
    fn new(bandwidth: u64, capacity: usize) -> Self {
        Self {
            bandwidth,
            capacity,
            next_tx_available: Instant::ZERO,
            pushes: 0,
            tail_drops: 0,
        }
    }

    /// Try to transmit a packet through the bottleneck.
    // Returns `None` if dropped by drop-tail. `Some(tx_done)` if admitted.
    fn transmit(&mut self, len: usize, timestamp: Instant) -> Option<Instant> {
        self.pushes += 1;

        let queued_micros =
            (self.next_tx_available.total_micros() - timestamp.total_micros()).max(0) as u64;

        let queued_bytes = (queued_micros * self.bandwidth) / 1_000_000;

        if (queued_bytes as usize).saturating_add(len) > self.capacity {
            log::info!("PACKET DROPPED (drop-tail, queue full)");
            self.tail_drops += 1;
            return None;
        }

        let tx_start = self.next_tx_available.max(timestamp);
        let tx_micros = (len as u64 * 1_000_000) / self.bandwidth;
        let tx_done = tx_start + Duration::from_micros(tx_micros);
        self.next_tx_available = tx_done;
        Some(tx_done)
    }
}

struct Wire {
    queue: BinaryHeap<Packet>,
    latency: Duration,
    loss: f64,
    rng: ChaCha20Rng,
    next_id: u64,
}

impl Wire {
    fn new(latency: Duration, loss: f64, rng: ChaCha20Rng) -> Self {
        Self {
            queue: BinaryHeap::new(),
            latency,
            loss,
            rng,
            next_id: 0,
        }
    }

    fn push(&mut self, data: Vec<u8>, tx_done: Instant) {
        if self.rng.r#gen::<f64>() < self.loss {
            log::info!("PACKET LOST (wire)");
            return;
        }
        self.queue.push(Packet {
            data,
            id: self.next_id,
            timestamp: tx_done + self.latency,
        });
        self.next_id += 1;
    }

    fn peek_arrival(&self) -> Option<Instant> {
        self.queue.peek().map(|p| p.timestamp)
    }

    fn pop(&mut self) -> Vec<u8> {
        self.queue.pop().unwrap().data
    }
}

struct QueueDevice {
    bottleneck: Rc<RefCell<Bottleneck>>,
    tx_wire: Rc<RefCell<Wire>>,
    rx_wire: Rc<RefCell<Wire>>,
    medium: Medium,
}

impl QueueDevice {
    fn new(
        bottleneck: Rc<RefCell<Bottleneck>>,
        tx_wire: Rc<RefCell<Wire>>,
        rx_wire: Rc<RefCell<Wire>>,
        medium: Medium,
    ) -> Self {
        Self {
            bottleneck,
            tx_wire,
            rx_wire,
            medium,
        }
    }
}

impl Device for QueueDevice {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = 1514;
        caps.medium = self.medium;
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let mut rx = self.rx_wire.borrow_mut();
        let arrival = rx.peek_arrival()?;
        if arrival > timestamp {
            return None;
        }
        let buffer = rx.pop();
        drop(rx);
        Some((
            RxToken { buffer },
            TxToken {
                bottleneck: &self.bottleneck,
                wire: &self.tx_wire,
                timestamp,
            },
        ))
    }

    fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxToken {
            bottleneck: &self.bottleneck,
            wire: &self.tx_wire,
            timestamp,
        })
    }
}

struct RxToken {
    buffer: Vec<u8>,
}

impl phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

struct TxToken<'a> {
    bottleneck: &'a Rc<RefCell<Bottleneck>>,
    wire: &'a Rc<RefCell<Wire>>,
    timestamp: Instant,
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0; len];
        let result = f(&mut buffer);

        if let Some(tx_done) = self
            .bottleneck
            .borrow_mut()
            .transmit(buffer.len(), self.timestamp)
        {
            self.wire.borrow_mut().push(buffer, tx_done);
        }

        result
    }
}

fn setup_logging() {
    env_logger::Builder::new()
        .format(move |buf, record| {
            let (elapsed, side) = *CLOCK.lock().unwrap();

            let timestamp = format!("[{elapsed} {side}]");
            if record.target().starts_with("smoltcp::") {
                writeln!(
                    buf,
                    "{} ({}): {}",
                    timestamp,
                    record.target().replace("smoltcp::", ""),
                    record.args()
                )
            } else if record.level() == log::Level::Trace {
                let message = format!("{}", record.args());
                writeln!(
                    buf,
                    "{} {}",
                    timestamp,
                    message.replace('\n', "\n             ")
                )
            } else {
                writeln!(
                    buf,
                    "{} ({}): {}",
                    timestamp,
                    record.target(),
                    record.args()
                )
            }
        })
        .parse_env("RUST_LOG")
        .try_init()
        .ok();
}

// SPDX-License-Identifier: BSD-3-Clause
// Congestion-control x Qdisc automated evaluation matrix on Medium::Ip.
#[cfg(all(
    feature = "sched",
    feature = "socket-tcp-reno",
    feature = "socket-tcp-cubic"
))]
mod cc_qdisc_matrix {
    use super::{CLOCK, Wire, duration_to_secs, setup_logging};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
    use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
    use smoltcp::sched::{
        CoDelConfig, CoDelQdisc, DequeueOutcome, EgressMeta, FifoQdisc, FqCodelConfig,
        FqCodelQdisc, PacedQdisc, PacketBuf, Qdisc, QdiscStats, TokenBucket,
    };
    use smoltcp::socket::{tcp, udp};
    use smoltcp::time::{Duration, Instant};
    use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Packet wrapper carrying enqueue timestamp and destination wire so `QdiscBottleneck`
    /// measures exact per-packet sojourn times while running real `Qdisc` implementations.
    struct StampedPkt {
        data: Vec<u8>,
        enqueued_at: Instant,
        dest_wire: Rc<RefCell<Wire>>,
    }

    impl PacketBuf for StampedPkt {
        fn len(&self) -> usize {
            self.data.len()
        }

        fn as_bytes(&self) -> &[u8] {
            &self.data
        }

        fn as_bytes_mut(&mut self) -> &mut [u8] {
            &mut self.data
        }
    }

    /// Net-new packet-storing bottleneck backed by a real `Qdisc<StampedPkt>` (unlike `Bottleneck`
    /// above, which stores no packets and uses an analytic serialization model).
    struct QdiscBottleneck {
        qdisc: Box<dyn Qdisc<StampedPkt>>,
        bandwidth: u64,
        next_link_free: Instant,
        sojourns_us: Vec<u64>,
        wire_bytes_sent: u64,
    }

    impl QdiscBottleneck {
        fn new(qdisc: Box<dyn Qdisc<StampedPkt>>, bandwidth: u64) -> Self {
            Self {
                qdisc,
                bandwidth,
                next_link_free: Instant::ZERO,
                sojourns_us: Vec::new(),
                wire_bytes_sent: 0,
            }
        }

        fn enqueue(&mut self, data: Vec<u8>, dest_wire: Rc<RefCell<Wire>>, now: Instant) {
            let pkt = StampedPkt {
                data,
                enqueued_at: now,
                dest_wire,
            };
            let _ = self.qdisc.enqueue(pkt, EgressMeta::default(), now);
        }

        fn drain(&mut self, now: Instant) {
            while self.next_link_free <= now {
                match self.qdisc.dequeue(now) {
                    DequeueOutcome::Packet(pkt) => {
                        let sojourn_us = if now >= pkt.enqueued_at {
                            (now - pkt.enqueued_at).total_micros()
                        } else {
                            0
                        };
                        self.sojourns_us.push(sojourn_us);
                        let len = pkt.data.len();
                        self.wire_bytes_sent += len as u64;
                        let tx_us = if self.bandwidth == u64::MAX {
                            0
                        } else {
                            (len as u64 * 1_000_000) / self.bandwidth
                        };
                        let tx_done = now + Duration::from_micros(tx_us);
                        self.next_link_free = tx_done;
                        pkt.dest_wire.borrow_mut().push(pkt.data, tx_done);
                    }
                    DequeueOutcome::WaitUntil(_) | DequeueOutcome::Empty => break,
                }
            }
        }

        fn next_event(&self, now: Instant) -> Option<Instant> {
            if self.qdisc.is_empty() {
                return None;
            }
            let q_dl = self.qdisc.peek_deadline(now).unwrap_or(now);
            Some(q_dl.max(self.next_link_free))
        }

        fn stats(&self) -> QdiscStats {
            self.qdisc.stats()
        }
    }

    struct IpQdiscDevice {
        bottleneck: Rc<RefCell<QdiscBottleneck>>,
        tx_wire: Rc<RefCell<Wire>>,
        rx_wire: Rc<RefCell<Wire>>,
    }

    struct IpRxToken(Vec<u8>);
    impl phy::RxToken for IpRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    struct IpTxToken<'a> {
        bottleneck: &'a Rc<RefCell<QdiscBottleneck>>,
        wire: &'a Rc<RefCell<Wire>>,
        timestamp: Instant,
    }

    impl phy::TxToken for IpTxToken<'_> {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buffer = vec![0u8; len];
            let result = f(&mut buffer);
            self.bottleneck
                .borrow_mut()
                .enqueue(buffer, Rc::clone(self.wire), self.timestamp);
            result
        }
    }

    impl Device for IpQdiscDevice {
        type RxToken<'a> = IpRxToken where Self: 'a;
        type TxToken<'a> = IpTxToken<'a> where Self: 'a;

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.max_transmission_unit = 1500;
            caps.medium = Medium::Ip;
            caps.checksum = ChecksumCapabilities::ignored();
            caps
        }

        fn receive(
            &mut self,
            timestamp: Instant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let mut rx = self.rx_wire.borrow_mut();
            let arrival = rx.peek_arrival()?;
            if arrival > timestamp {
                return None;
            }
            let buffer = rx.pop();
            drop(rx);
            Some((
                IpRxToken(buffer),
                IpTxToken {
                    bottleneck: &self.bottleneck,
                    wire: &self.tx_wire,
                    timestamp,
                },
            ))
        }

        fn transmit(&mut self, timestamp: Instant) -> Option<Self::TxToken<'_>> {
            Some(IpTxToken {
                bottleneck: &self.bottleneck,
                wire: &self.tx_wire,
                timestamp,
            })
        }
    }

    #[derive(Clone, Copy)]
    enum QdiscKind {
        DropTail,
        CoDel,
        FqCodel,
        Paced,
    }

    impl QdiscKind {
        fn name(self) -> &'static str {
            match self {
                Self::DropTail => "DropTail",
                Self::CoDel => "CoDel",
                Self::FqCodel => "FqCodel",
                Self::Paced => "Paced",
            }
        }

        fn build(self, capacity: usize, bandwidth: u64) -> Box<dyn Qdisc<StampedPkt>> {
            match self {
                Self::DropTail => Box::new(FifoQdisc::new(usize::MAX, capacity)),
                Self::CoDel => {
                    Box::new(CoDelQdisc::new(usize::MAX, capacity, CoDelConfig::default()))
                }
                Self::FqCodel => Box::new(FqCodelQdisc::new(FqCodelConfig {
                    flows: 256,
                    quantum: 1514,
                    packet_limit: 10240,
                    memory_limit: capacity,
                    codel: CoDelConfig::default(),
                    hash_key: (0x0102_0304_0506_0708, 0x090a_0b0c_0d0e_0f10),
                })),
                Self::Paced => Box::new(PacedQdisc::new(
                    FifoQdisc::new(usize::MAX, capacity),
                    TokenBucket::new(bandwidth, 4 * 1500),
                )),
            }
        }
    }

    fn cc_name(cc: tcp::CongestionControl) -> &'static str {
        match cc {
            tcp::CongestionControl::None => "None",
            tcp::CongestionControl::Reno => "Reno",
            tcp::CongestionControl::Cubic => "Cubic",
        }
    }

    struct IpSide {
        iface: Interface,
        device: IpQdiscDevice,
        sockets: SocketSet<'static>,
        handle: SocketHandle,
        ip: IpAddress,
        port: u16,
    }

    impl IpSide {
        fn next_event(&mut self, time: Instant) -> Option<Instant> {
            let rx_arrival = self.device.rx_wire.borrow().peek_arrival();
            let poll = self.iface.poll_at(time, &self.sockets);
            [rx_arrival, poll].into_iter().flatten().min()
        }
    }

    struct IpFlow {
        a: IpSide,
        b: IpSide,
        did_listen: bool,
        did_connect: bool,
        received: usize,
        target: usize,
    }

    struct MatrixMetrics {
        agg_goodput: f64,
        min_goodput: f64,
        max_goodput: f64,
        fairness: f64,
        sojourn_p50_ms: f64,
        sojourn_p99_ms: f64,
        overflow_drop_rate: f64,
        aqm_drop_rate: f64,
        overhead_ratio: f64,
        probe_p50_ms: f64,
        probe_p99_ms: f64,
        probe_sent: usize,
        probe_recv: usize,
    }

    fn percentile_ms(samples_us: &mut [u64], pct: f64) -> f64 {
        if samples_us.is_empty() {
            return 0.0;
        }
        samples_us.sort_unstable();
        let idx = (((samples_us.len() - 1) as f64) * pct).round() as usize;
        samples_us[idx] as f64 / 1000.0
    }

    fn run_ip_matrix_case(
        cc: tcp::CongestionControl,
        qkind: QdiscKind,
        flow_rtts_ms: &[u64],
        wire_loss: f64,
        bandwidth: u64,
        capacity: usize,
        socket_buf: usize,
        bytes_per_flow: usize,
        with_udp_probe: bool,
    ) -> MatrixMetrics {
        let mut time = Instant::ZERO;
        let bn_a_to_b = Rc::new(RefCell::new(QdiscBottleneck::new(
            qkind.build(capacity, bandwidth),
            bandwidth,
        )));
        let bn_b_to_a = Rc::new(RefCell::new(QdiscBottleneck::new(
            qkind.build(capacity, bandwidth),
            bandwidth,
        )));

        let mut flows = Vec::with_capacity(flow_rtts_ms.len());
        for (i, &rtt_ms) in flow_rtts_ms.iter().enumerate() {
            let ip_a = IpAddress::v4(10, 0, 1, (i + 1) as u8);
            let ip_b = IpAddress::v4(10, 0, 2, (i + 1) as u8);
            let port_a = 5000 + i as u16;
            let port_b = 6000 + i as u16;

            let one_way = Duration::from_millis(rtt_ms / 2);
            let wire_a_to_b = Rc::new(RefCell::new(Wire::new(
                one_way,
                wire_loss,
                ChaCha20Rng::seed_from_u64((i * 2 + 10) as u64),
            )));
            let wire_b_to_a = Rc::new(RefCell::new(Wire::new(
                one_way,
                wire_loss,
                ChaCha20Rng::seed_from_u64((i * 2 + 11) as u64),
            )));

            let mut dev_a = IpQdiscDevice {
                bottleneck: Rc::clone(&bn_a_to_b),
                tx_wire: Rc::clone(&wire_a_to_b),
                rx_wire: Rc::clone(&wire_b_to_a),
            };
            let mut dev_b = IpQdiscDevice {
                bottleneck: Rc::clone(&bn_b_to_a),
                tx_wire: Rc::clone(&wire_b_to_a),
                rx_wire: Rc::clone(&wire_a_to_b),
            };

            let mut iface_a = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_a, time);
            iface_a.update_ip_addrs(|a| a.push(IpCidr::new(ip_a, 16)).unwrap());
            let mut iface_b = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_b, time);
            iface_b.update_ip_addrs(|a| a.push(IpCidr::new(ip_b, 16)).unwrap());

            let mut sockets_a = SocketSet::new(Vec::new());
            let mut sockets_b = SocketSet::new(Vec::new());
            let mut sock_a = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; socket_buf]),
                tcp::SocketBuffer::new(vec![0; socket_buf]),
            );
            sock_a.set_congestion_control(cc);
            let mut sock_b = tcp::Socket::new(
                tcp::SocketBuffer::new(vec![0; socket_buf]),
                tcp::SocketBuffer::new(vec![0; socket_buf]),
            );
            sock_b.set_congestion_control(cc);

            let handle_a = sockets_a.add(sock_a);
            let handle_b = sockets_b.add(sock_b);

            flows.push(IpFlow {
                a: IpSide {
                    iface: iface_a,
                    device: dev_a,
                    sockets: sockets_a,
                    handle: handle_a,
                    ip: ip_a,
                    port: port_a,
                },
                b: IpSide {
                    iface: iface_b,
                    device: dev_b,
                    sockets: sockets_b,
                    handle: handle_b,
                    ip: ip_b,
                    port: port_b,
                },
                did_listen: false,
                did_connect: false,
                received: 0,
                target: bytes_per_flow,
            });
        }

        // Optional interactive UDP probe flow sharing the same bottlenecks (Scenario S3).
        let mut probe_pair = if with_udp_probe {
            let ip_a = IpAddress::v4(10, 0, 1, 200);
            let ip_b = IpAddress::v4(10, 0, 2, 200);
            let one_way = Duration::from_millis(40);
            let wire_a_to_b = Rc::new(RefCell::new(Wire::new(
                one_way,
                0.0,
                ChaCha20Rng::seed_from_u64(900),
            )));
            let wire_b_to_a = Rc::new(RefCell::new(Wire::new(
                one_way,
                0.0,
                ChaCha20Rng::seed_from_u64(901),
            )));
            let mut dev_a = IpQdiscDevice {
                bottleneck: Rc::clone(&bn_a_to_b),
                tx_wire: Rc::clone(&wire_a_to_b),
                rx_wire: Rc::clone(&wire_b_to_a),
            };
            let mut dev_b = IpQdiscDevice {
                bottleneck: Rc::clone(&bn_b_to_a),
                tx_wire: Rc::clone(&wire_b_to_a),
                rx_wire: Rc::clone(&wire_a_to_b),
            };
            let mut iface_a = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_a, time);
            iface_a.update_ip_addrs(|a| a.push(IpCidr::new(ip_a, 16)).unwrap());
            let mut iface_b = Interface::new(Config::new(HardwareAddress::Ip), &mut dev_b, time);
            iface_b.update_ip_addrs(|a| a.push(IpCidr::new(ip_b, 16)).unwrap());

            let mut sockets_a = SocketSet::new(Vec::new());
            let mut sockets_b = SocketSet::new(Vec::new());
            let mut sock_a = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
            );
            sock_a.bind(7001).unwrap();
            let mut sock_b = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
            );
            sock_b.bind(7002).unwrap();
            let handle_a = sockets_a.add(sock_a);
            let handle_b = sockets_b.add(sock_b);
            Some((
                IpSide {
                    iface: iface_a,
                    device: dev_a,
                    sockets: sockets_a,
                    handle: handle_a,
                    ip: ip_a,
                    port: 7001,
                },
                IpSide {
                    iface: iface_b,
                    device: dev_b,
                    sockets: sockets_b,
                    handle: handle_b,
                    ip: ip_b,
                    port: 7002,
                },
            ))
        } else {
            None
        };

        let mut next_probe_at = Instant::from_millis(50);
        let mut probe_sent = 0usize;
        let mut probe_rtts_us: Vec<u64> = Vec::new();
        let max_sim_time = Instant::from_secs(30);

        while flows.iter().any(|f| f.received < f.target) && time < max_sim_time {
            *CLOCK.lock().unwrap() = (time, ' ');
            bn_a_to_b.borrow_mut().drain(time);
            bn_b_to_a.borrow_mut().drain(time);

            for flow in &mut flows {
                flow.a
                    .iface
                    .poll(time, &mut flow.a.device, &mut flow.a.sockets);
                let sock_a = flow.a.sockets.get_mut::<tcp::Socket>(flow.a.handle);
                if !sock_a.is_active() && !sock_a.is_listening() && !flow.did_listen {
                    sock_a.listen(flow.a.port).unwrap();
                    flow.did_listen = true;
                }
                while sock_a.can_recv() {
                    let recv = sock_a.recv(|buf| (buf.len(), buf.len())).unwrap();
                    flow.received += recv;
                }

                flow.b
                    .iface
                    .poll(time, &mut flow.b.device, &mut flow.b.sockets);
                let sock_b = flow.b.sockets.get_mut::<tcp::Socket>(flow.b.handle);
                if !sock_b.is_open() && !flow.did_connect {
                    let cx = flow.b.iface.context();
                    sock_b
                        .connect(cx, (flow.a.ip, flow.a.port), flow.b.port)
                        .unwrap();
                    flow.did_connect = true;
                }
                while sock_b.can_send() {
                    sock_b.send(|buf| (buf.len(), ())).unwrap();
                }
            }

            if let Some((ref mut pa, ref mut pb)) = probe_pair {
                // Send 64-byte probe from B -> A every 50 ms carrying send timestamp in first 8 bytes.
                if time >= next_probe_at {
                    let sb = pb.sockets.get_mut::<udp::Socket>(pb.handle);
                    if sb.can_send() {
                        let mut payload = [0u8; 64];
                        payload[0..8].copy_from_slice(&time.total_micros().to_be_bytes());
                        let _ = sb.send_slice(&payload, (pa.ip, pa.port));
                        probe_sent += 1;
                    }
                    next_probe_at = time + Duration::from_millis(50);
                }

                pb.iface.poll(time, &mut pb.device, &mut pb.sockets);
                pa.iface.poll(time, &mut pa.device, &mut pa.sockets);

                // Side A echoes probes back to Side B.
                let sa = pa.sockets.get_mut::<udp::Socket>(pa.handle);
                let mut echoes = Vec::new();
                while let Ok((data, meta)) = sa.recv() {
                    echoes.push((data.to_vec(), meta.endpoint));
                }
                for (data, ep) in echoes {
                    let _ = sa.send_slice(&data, ep);
                }
                pa.iface.poll(time, &mut pa.device, &mut pa.sockets);

                // Side B receives echoed probes and records RTT.
                let sb = pb.sockets.get_mut::<udp::Socket>(pb.handle);
                while let Ok((data, _meta)) = sb.recv() {
                    if data.len() >= 8 {
                        let sent_us = i64::from_be_bytes(data[0..8].try_into().unwrap());
                        let rtt_us = (time.total_micros() - sent_us).max(0) as u64;
                        probe_rtts_us.push(rtt_us);
                    }
                }
            }

            bn_a_to_b.borrow_mut().drain(time);
            bn_b_to_a.borrow_mut().drain(time);

            let mut next_time = flows
                .iter_mut()
                .flat_map(|f| [f.a.next_event(time), f.b.next_event(time)])
                .flatten()
                .min();

            for extra in [
                bn_a_to_b.borrow().next_event(time),
                bn_b_to_a.borrow().next_event(time),
            ]
            .into_iter()
            .flatten()
            {
                next_time = Some(next_time.map_or(extra, |cur| cur.min(extra)));
            }

            if let Some((ref mut pa, ref mut pb)) = probe_pair {
                for extra in [
                    pa.next_event(time),
                    pb.next_event(time),
                    Some(next_probe_at),
                ]
                .into_iter()
                .flatten()
                {
                    next_time = Some(next_time.map_or(extra, |cur| cur.min(extra)));
                }
            }

            let next_time = next_time.expect("no pending event in IP matrix sim");
            if next_time <= time {
                time += Duration::from_micros(1);
            } else {
                time = next_time;
            }
        }

        assert!(
            flows.iter().all(|f| f.received > 0),
            "flow transferred zero bytes ({} / {}): time={time}, received={:?}, bn_ab={:?}, bn_ba={:?}",
            cc_name(cc),
            qkind.name(),
            flows.iter().map(|f| f.received).collect::<Vec<_>>(),
            bn_a_to_b.borrow().stats(),
            bn_b_to_a.borrow().stats(),
        );

        let duration_secs = duration_to_secs(time - Instant::ZERO).max(1e-6);
        let xs: Vec<f64> = flows.iter().map(|f| f.received as f64).collect();
        let sum: f64 = xs.iter().sum();
        let sum_sq: f64 = xs.iter().map(|x| x * x).sum();
        let fairness = if sum_sq > 0.0 {
            (sum * sum) / (xs.len() as f64 * sum_sq)
        } else {
            1.0
        };

        let mut ba = bn_a_to_b.borrow_mut();
        let mut bb = bn_b_to_a.borrow_mut();
        let stats = ba.stats() + bb.stats();
        let mut all_sojourns = Vec::with_capacity(ba.sojourns_us.len() + bb.sojourns_us.len());
        all_sojourns.extend_from_slice(&ba.sojourns_us);
        all_sojourns.extend_from_slice(&bb.sojourns_us);
        let wire_bytes = ba.wire_bytes_sent + bb.wire_bytes_sent;
        ba.sojourns_us.clear();
        bb.sojourns_us.clear();

        let enq = stats.enqueued_pkts.max(1) as f64;
        let probe_recv = probe_rtts_us.len();

        MatrixMetrics {
            agg_goodput: sum / duration_secs,
            min_goodput: xs.iter().copied().fold(f64::INFINITY, f64::min) / duration_secs,
            max_goodput: xs.iter().copied().fold(0.0_f64, f64::max) / duration_secs,
            fairness,
            sojourn_p50_ms: percentile_ms(&mut all_sojourns, 0.50),
            sojourn_p99_ms: percentile_ms(&mut all_sojourns, 0.99),
            overflow_drop_rate: stats.dropped_overflow_pkts as f64 / enq,
            aqm_drop_rate: stats.dropped_aqm_pkts as f64 / enq,
            overhead_ratio: wire_bytes as f64 / sum.max(1.0),
            probe_p50_ms: percentile_ms(&mut probe_rtts_us, 0.50),
            probe_p99_ms: percentile_ms(&mut probe_rtts_us, 0.99),
            probe_sent,
            probe_recv,
        }
    }

    #[test]
    fn netsim_cc_qdisc_matrix() {
        setup_logging();

        let ccs = [
            tcp::CongestionControl::None,
            tcp::CongestionControl::Reno,
            tcp::CongestionControl::Cubic,
        ];
        let qdiscs = [
            QdiscKind::DropTail,
            QdiscKind::CoDel,
            QdiscKind::FqCodel,
            QdiscKind::Paced,
        ];
        let bw_20m: u64 = 20_000_000 / 8; // 2.5 MB/s

        println!("\n=== Tier 1 netsim CC x Qdisc Matrix (Medium::Ip) ===");

        // Scenario S1: Single-flow cellular-like (20 Mbps, 80ms RTT, 256 KiB sock buf, 2 MiB transfer).
        println!(
            "\n[S1 Single-Flow: 20 Mbps, 80ms RTT, 2 MiB]\n{:>6} {:>8} {:>6} {:>5} | {:>10} {:>8} {:>8} {:>8} {:>8} {:>8}",
            "CC", "Qdisc", "Queue", "Loss", "Goodput", "SojP50", "SojP99", "OvfDrop", "AqmDrop", "Overhead"
        );
        for &queue in &[64 * 1024usize, 256 * 1024] {
            for &loss in &[0.0f64, 0.01, 0.02] {
                for &cc in &ccs {
                    for &qkind in &qdiscs {
                        let m = run_ip_matrix_case(
                            cc,
                            qkind,
                            &[80],
                            loss,
                            bw_20m,
                            queue,
                            256 * 1024,
                            2 * 1024 * 1024,
                            false,
                        );
                        println!(
                            "{:>6} {:>8} {:>5}K {:>5.2} | {:>10.0} {:>7.2}ms {:>7.2}ms {:>8.4} {:>8.4} {:>8.3}",
                            cc_name(cc),
                            qkind.name(),
                            queue / 1024,
                            loss,
                            m.agg_goodput,
                            m.sojourn_p50_ms,
                            m.sojourn_p99_ms,
                            m.overflow_drop_rate,
                            m.aqm_drop_rate,
                            m.overhead_ratio
                        );
                    }
                }
            }
        }

        // Scenario S2: Multi-flow fairness (4 and 16 flows, heterogeneous RTTs 40..120ms, 20 Mbps, 64 KiB queue, 1 MiB/flow).
        println!(
            "\n[S2 Multi-Flow Fairness: 20 Mbps, 64 KiB queue, 1 MiB/flow]\n{:>5} {:>5} {:>6} {:>8} | {:>10} {:>10} {:>10} {:>8} {:>8} {:>8}",
            "Flows", "Loss", "CC", "Qdisc", "AggBps", "MinBps", "MaxBps", "Jain", "SojP99", "Overhead"
        );
        for &nflows in &[4usize, 16] {
            let rtts: Vec<u64> = (0..nflows)
                .map(|i| 40 + (80 * i as u64) / (nflows.saturating_sub(1).max(1) as u64))
                .collect();
            for &loss in &[0.0f64, 0.01] {
                for &cc in &ccs {
                    let mut dt_fairness = 0.0;
                    let mut fq_fairness = 0.0;
                    for &qkind in &qdiscs {
                        let m = run_ip_matrix_case(
                            cc,
                            qkind,
                            &rtts,
                            loss,
                            bw_20m,
                            64 * 1024,
                            256 * 1024,
                            1024 * 1024,
                            false,
                        );
                        println!(
                            "{:>5} {:>5.2} {:>6} {:>8} | {:>10.0} {:>10.0} {:>10.0} {:>8.4} {:>7.2}ms {:>8.3}",
                            nflows,
                            loss,
                            cc_name(cc),
                            qkind.name(),
                            m.agg_goodput,
                            m.min_goodput,
                            m.max_goodput,
                            m.fairness,
                            m.sojourn_p99_ms,
                            m.overhead_ratio
                        );
                        if matches!(qkind, QdiscKind::DropTail) {
                            dt_fairness = m.fairness;
                        }
                        if matches!(qkind, QdiscKind::FqCodel) {
                            fq_fairness = m.fairness;
                        }
                    }
                    if !matches!(cc, tcp::CongestionControl::None) {
                        if loss == 0.0 {
                            assert!(
                                fq_fairness >= 0.90 || fq_fairness >= dt_fairness,
                                "FqCodel fairness regressed under congestion (nflows={nflows}, loss={loss}, cc={}): fq={fq_fairness:.4} vs dt={dt_fairness:.4}",
                                cc_name(cc)
                            );
                        } else {
                            assert!(
                                fq_fairness + 0.05 >= dt_fairness,
                                "FqCodel fairness diverged under wire loss (nflows={nflows}, loss={loss}, cc={}): fq={fq_fairness:.4} vs dt={dt_fairness:.4}",
                                cc_name(cc)
                            );
                        }
                    }
                }
            }
        }

        // Scenario S3: Bulk (2 flows, 1 MiB each) + interactive 64B probe every 50ms over 20 Mbps, 80ms RTT, 128 KiB queue.
        println!(
            "\n[S3 Bulk + Interactive Probe: 20 Mbps, 80ms RTT, 128 KiB queue]\n{:>6} {:>8} | {:>10} {:>8} {:>8} {:>9} {:>9} {:>9}",
            "CC", "Qdisc", "BulkBps", "SojP50", "SojP99", "ProbeP50", "ProbeP99", "ProbeRx/Tx"
        );
        for &cc in &ccs {
            let mut dt_probe_p99 = 0.0;
            let mut fq_probe_p99 = 0.0;
            for &qkind in &qdiscs {
                let m = run_ip_matrix_case(
                    cc,
                    qkind,
                    &[80, 80],
                    0.0,
                    bw_20m,
                    128 * 1024,
                    256 * 1024,
                    1024 * 1024,
                    true,
                );
                println!(
                    "{:>6} {:>8} | {:>10.0} {:>7.2}ms {:>7.2}ms {:>8.2}ms {:>8.2}ms {:>4}/{:<4}",
                    cc_name(cc),
                    qkind.name(),
                    m.agg_goodput,
                    m.sojourn_p50_ms,
                    m.sojourn_p99_ms,
                    m.probe_p50_ms,
                    m.probe_p99_ms,
                    m.probe_recv,
                    m.probe_sent
                );
                if matches!(qkind, QdiscKind::DropTail) {
                    dt_probe_p99 = m.probe_p99_ms;
                }
                if matches!(qkind, QdiscKind::FqCodel) {
                    fq_probe_p99 = m.probe_p99_ms;
                }
            }
            assert!(
                fq_probe_p99 < dt_probe_p99,
                "Expected FqCodel to reduce interactive probe p99 RTT vs DropTail for cc={}: fq={fq_probe_p99:.2}ms vs dt={dt_probe_p99:.2}ms",
                cc_name(cc)
            );
        }
    }
}
