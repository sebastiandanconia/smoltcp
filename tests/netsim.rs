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
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, HardwareAddress, IpAddress, IpCidr,
    IpProtocol, Ipv4Packet, TcpPacket,
};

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
                max_events: None,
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
            max_events: None,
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

#[test]
fn netsim_lossy_duplicate_ratio() {
    setup_logging();

    // Red baseline ratios measured on the unmodified v0.14.0 base in Step 2b
    // (see .pi/evidence/smoltcp-retransmit/netsim-red-baseline.txt), rounded up.
    const RED_BASELINE_RATIO: [f64; 3] = [0.2154, 0.2991, 0.2184];
    let seeds = [(0u64, 1u64), (2, 3), (4, 5)];
    let mut worst = 0.0f64;
    for (idx, &(seed_a_to_b, seed_b_to_a)) in seeds.iter().enumerate() {
        let result = run_test(TestSpec {
            flows: vec![FlowSpec {
                rtt: Box::new(|_| Duration::from_millis(100)),
                loss: 0.05,
                bytes: 1 << 20,
                seed_a_to_b,
                seed_b_to_a,
            }],
            buffer: 64 * 1024,
            bandwidth: u64::MAX,
            capacity: usize::MAX,
            cc: tcp::CongestionControl::None,
            max_events: None,
        });
        let data = result.b_to_a;
        let ratio = data.duplicate_octets as f64 / data.tx_payload_octets.max(1) as f64;
        println!(
            "netsim_lossy_duplicate_ratio seed_a_to_b={seed_a_to_b} seed_b_to_a={seed_b_to_a} \
             b_to_a_tx={} b_to_a_unique={} b_to_a_dup={} ratio={ratio:.6} \
             a_to_b_tx={} a_to_b_unique={} a_to_b_dup={}",
            data.tx_payload_octets,
            data.unique_payload_octets,
            data.duplicate_octets,
            result.a_to_b.tx_payload_octets,
            result.a_to_b.unique_payload_octets,
            result.a_to_b.duplicate_octets,
        );
        assert!(
            ratio <= 0.10,
            "duplicate payload ratio {ratio:.4} exceeds 10% for seed ({seed_a_to_b}, {seed_b_to_a})"
        );
        assert!(
            ratio < RED_BASELINE_RATIO[idx],
            "duplicate payload ratio {ratio:.6} is not below the red baseline {} for seed ({seed_a_to_b}, {seed_b_to_a})",
            RED_BASELINE_RATIO[idx]
        );
        worst = worst.max(ratio);
    }
    println!("netsim_lossy_duplicate_ratio worst={worst:.6}");
    assert!(worst <= 0.10);
}

#[test]
fn netsim_clean_link_no_duplicates() {
    setup_logging();

    let result = run_test(TestSpec {
        flows: vec![FlowSpec {
            rtt: Box::new(|_| Duration::from_millis(100)),
            loss: 0.0,
            bytes: 1 << 20,
            seed_a_to_b: 0,
            seed_b_to_a: 1,
        }],
        buffer: 64 * 1024,
        bandwidth: u64::MAX,
        capacity: usize::MAX,
        cc: tcp::CongestionControl::None,
        max_events: None,
    });
    println!(
        "netsim_clean_link_no_duplicates throughput={:.2} b_to_a_tx={} b_to_a_unique={} b_to_a_dup={} \
         a_to_b_tx={} a_to_b_unique={} a_to_b_dup={}",
        result.throughput,
        result.b_to_a.tx_payload_octets,
        result.b_to_a.unique_payload_octets,
        result.b_to_a.duplicate_octets,
        result.a_to_b.tx_payload_octets,
        result.a_to_b.unique_payload_octets,
        result.a_to_b.duplicate_octets,
    );
    assert_eq!(result.b_to_a.duplicate_octets, 0);
    assert_eq!(result.a_to_b.duplicate_octets, 0);
    assert_eq!(
        result.b_to_a.unique_payload_octets,
        result.b_to_a.tx_payload_octets
    );
    // Clean-link base throughput measured on the unmodified v0.14.0 base in
    // Step 2b (see netsim-red-baseline.txt).
    const CLEAN_LINK_THROUGHPUT_BASE: f64 = 595917.84;
    assert!(
        (result.throughput - CLEAN_LINK_THROUGHPUT_BASE).abs() <= 0.20 * CLEAN_LINK_THROUGHPUT_BASE,
        "clean-link throughput {:.2} is more than 20% away from base {:.2}",
        result.throughput,
        CLEAN_LINK_THROUGHPUT_BASE
    );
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
    /// Stop the event loop after this many iterations (bounded red-run guard).
    max_events: Option<u64>,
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

    let max_events = case.max_events;
    let mut events: u64 = 0;
    let mut time = Instant::ZERO;

    let bottleneck_a_to_b = Rc::new(RefCell::new(Bottleneck::new(case.bandwidth, case.capacity)));
    let bottleneck_b_to_a = Rc::new(RefCell::new(Bottleneck::new(case.bandwidth, case.capacity)));

    let num_flows = case.flows.len();
    let mut wires_a_to_b: Vec<Rc<RefCell<Wire>>> = Vec::with_capacity(num_flows);
    let mut wires_b_to_a: Vec<Rc<RefCell<Wire>>> = Vec::with_capacity(num_flows);
    let mut flows: Vec<Flow> = Vec::with_capacity(num_flows);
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
        wires_a_to_b.push(Rc::clone(&wire_a_to_b));
        wires_b_to_a.push(Rc::clone(&wire_b_to_a));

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
        if let Some(max) = max_events
            && events >= max
        {
            break;
        }
        events += 1;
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

    let mut a_to_b = DirectionStats::default();
    for wire in &wires_a_to_b {
        let stats = wire.borrow().stats();
        a_to_b.tx_payload_octets += stats.tx_payload_octets;
        a_to_b.duplicate_octets += stats.duplicate_octets;
        a_to_b.unique_payload_octets += stats.unique_payload_octets;
    }
    let mut b_to_a = DirectionStats::default();
    for wire in &wires_b_to_a {
        let stats = wire.borrow().stats();
        b_to_a.tx_payload_octets += stats.tx_payload_octets;
        b_to_a.duplicate_octets += stats.duplicate_octets;
        b_to_a.unique_payload_octets += stats.unique_payload_octets;
    }

    TestResult {
        throughput,
        min_throughput,
        max_throughput,
        fairness,
        tail_drop_rate,
        a_to_b,
        b_to_a,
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
    /// Payload statistics for the A->B direction (A is the listener).
    a_to_b: DirectionStats,
    /// Payload statistics for the B->A direction (B sends the data).
    b_to_a: DirectionStats,
}

/// TCP payload statistics for one direction of the simulated link.
#[derive(Debug, Clone, Copy, Default)]
struct DirectionStats {
    /// Total TCP payload octets emitted.
    tx_payload_octets: u64,
    /// Re-emitted payload octets overlapping previously emitted sequence ranges.
    duplicate_octets: u64,
    /// Payload octets emitted for the first time: `tx_payload_octets - duplicate_octets`.
    unique_payload_octets: u64,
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
    /// First payload sequence number seen in this direction, for range math.
    stats_base_seq: Option<u32>,
    /// Total TCP payload octets emitted in this direction.
    payload_octets: u64,
    /// Re-emitted payload octets overlapping previously emitted ranges.
    duplicate_octets: u64,
    /// Coalesced emitted payload sequence ranges relative to `stats_base_seq`.
    emitted_ranges: Vec<(i64, i64)>,
}

impl Wire {
    fn new(latency: Duration, loss: f64, rng: ChaCha20Rng) -> Self {
        Self {
            queue: BinaryHeap::new(),
            latency,
            loss,
            rng,
            next_id: 0,
            stats_base_seq: None,
            payload_octets: 0,
            duplicate_octets: 0,
            emitted_ranges: Vec::new(),
        }
    }

    fn record_payload(&mut self, seq: u32, len: usize) {
        if len == 0 {
            return;
        }
        let base = *self.stats_base_seq.get_or_insert(seq);
        let start = seq.wrapping_sub(base) as i32 as i64;
        let end = start + len as i64;
        self.payload_octets += len as u64;

        let mut overlap = 0i64;
        for &(rs, re) in &self.emitted_ranges {
            let lo = start.max(rs);
            let hi = end.min(re);
            if lo < hi {
                overlap += hi - lo;
            }
        }
        self.duplicate_octets += overlap as u64;

        self.emitted_ranges.push((start, end));
        self.emitted_ranges.sort_unstable();
        let mut merged: Vec<(i64, i64)> = Vec::with_capacity(self.emitted_ranges.len());
        for &(s, e) in &self.emitted_ranges {
            if let Some(last) = merged.last_mut()
                && s <= last.1
            {
                last.1 = last.1.max(e);
                continue;
            }
            merged.push((s, e));
        }
        self.emitted_ranges = merged;
    }

    fn stats(&self) -> DirectionStats {
        DirectionStats {
            tx_payload_octets: self.payload_octets,
            duplicate_octets: self.duplicate_octets,
            unique_payload_octets: self.payload_octets.saturating_sub(self.duplicate_octets),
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

        if let Some((seq, payload_len)) = tcp_payload_range(&buffer) {
            self.wire.borrow_mut().record_payload(seq, payload_len);
        }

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

/// Return `(seq, payload_len)` for an IPv4/TCP frame carrying payload.
fn tcp_payload_range(frame: &[u8]) -> Option<(u32, usize)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    let payload_len = tcp.payload().len();
    if payload_len == 0 {
        return None;
    }
    Some((tcp.seq_number().0 as u32, payload_len))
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
            record_ipv4_tcp_payload(&mut self.wire.borrow_mut(), &buffer);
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

    struct EvalMetrics {
        ramp_bps: f64,
        steady_bps: f64,
        dup_pct: f64,
        fairness: f64,
        soj_p99_ms: f64,
        delta_probe_p99_ms: f64,
        fct_p50_ms: f64,
        fct_p99_ms: f64,
        fct_done: usize,
        ovf_pct: f64,
        aqm_pct: f64,
    }

    fn record_ipv4_tcp_payload(wire: &mut Wire, pkt: &[u8]) {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != 6 {
            return;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        let ip_end = total_len.min(pkt.len());
        let tcp = &pkt[ihl..ip_end];
        if tcp.len() < 20 {
            return;
        }
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        if data_off < 20 || tcp.len() < data_off {
            return;
        }
        let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
        wire.record_payload(seq, tcp.len() - data_off);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_eval_case(
        cc: tcp::CongestionControl,
        qkind: QdiscKind,
        n_elephants: usize,
        loss: f64,
        bandwidth: u64,
        queue_bytes: usize,
        socket_buf: usize,
        sim_secs: u64,
        with_probe_and_fct: bool,
    ) -> EvalMetrics {
        run_eval_case_rtt(
            cc,
            qkind,
            n_elephants,
            loss,
            bandwidth,
            queue_bytes,
            socket_buf,
            sim_secs,
            80,
            with_probe_and_fct,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_eval_case_rtt(
        cc: tcp::CongestionControl,
        qkind: QdiscKind,
        n_elephants: usize,
        loss: f64,
        bandwidth: u64,
        queue_bytes: usize,
        socket_buf: usize,
        sim_secs: u64,
        rtt_ms: u64,
        with_probe_and_fct: bool,
    ) -> EvalMetrics {
        let mut time = Instant::ZERO;
        let ramp_cutoff = Instant::from_secs(1);
        let sim_end = Instant::from_secs(sim_secs as i64);
        let one_way = Duration::from_micros((rtt_ms * 1000) / 2);

        let bn_a_to_b = Rc::new(RefCell::new(QdiscBottleneck::new(
            qkind.build(queue_bytes, bandwidth),
            bandwidth,
        )));
        let bn_b_to_a = Rc::new(RefCell::new(QdiscBottleneck::new(
            qkind.build(queue_bytes, bandwidth),
            bandwidth,
        )));

        let mut flows: Vec<IpFlow> = Vec::with_capacity(n_elephants);
        let mut flow_rx_at_ramp = vec![0usize; n_elephants];
        let mut ramp_snapshotted = false;

        for idx in 0..n_elephants {
            let ip_a = IpAddress::v4(10, 0, 1, (idx + 1) as u8);
            let ip_b = IpAddress::v4(10, 0, 2, (idx + 1) as u8);
            let wire_a_to_b = Rc::new(RefCell::new(Wire::new(
                one_way,
                loss,
                ChaCha20Rng::seed_from_u64((idx as u64) * 2 + 10),
            )));
            let wire_b_to_a = Rc::new(RefCell::new(Wire::new(
                one_way,
                loss,
                ChaCha20Rng::seed_from_u64((idx as u64) * 2 + 11),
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
                    port: 6000 + idx as u16,
                },
                b: IpSide {
                    iface: iface_b,
                    device: dev_b,
                    sockets: sockets_b,
                    handle: handle_b,
                    ip: ip_b,
                    port: 7000 + idx as u16,
                },
                did_listen: false,
                did_connect: false,
                received: 0,
                target: usize::MAX,
            });
        }

        // Optional 10 Hz sparse UDP probe + periodic 32 KiB short TCP flow FCT tester.
        let mut probe_pair = if with_probe_and_fct {
            let ip_a = IpAddress::v4(10, 0, 1, 200);
            let ip_b = IpAddress::v4(10, 0, 2, 200);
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
            sock_a.bind(8001).unwrap();
            let mut sock_b = udp::Socket::new(
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
                udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 32], vec![0; 4096]),
            );
            sock_b.bind(8002).unwrap();
            let handle_a = sockets_a.add(sock_a);
            let handle_b = sockets_b.add(sock_b);
            Some((
                IpSide {
                    iface: iface_a,
                    device: dev_a,
                    sockets: sockets_a,
                    handle: handle_a,
                    ip: ip_a,
                    port: 8001,
                },
                IpSide {
                    iface: iface_b,
                    device: dev_b,
                    sockets: sockets_b,
                    handle: handle_b,
                    ip: ip_b,
                    port: 8002,
                },
            ))
        } else {
            None
        };

        struct ShortFlow {
            flow: IpFlow,
            started_at: Instant,
            sent: usize,
            done: bool,
        }
        const SHORT_TARGET: usize = 32 * 1024;
        let mut short_flow: Option<ShortFlow> = None;
        let mut short_seq: u16 = 0;
        let mut next_short_at = Instant::from_secs(2); // launch after ramp-up
        let mut fct_us: Vec<u64> = Vec::new();

        let mut next_probe_at = Instant::from_millis(500);
        let mut probe_seq: u32 = 0;
        let mut probe_rtts_us: Vec<u64> = Vec::new();

        loop {
            if !ramp_snapshotted && time >= ramp_cutoff {
                for (i, f) in flows.iter().enumerate() {
                    flow_rx_at_ramp[i] = f.received;
                }
                ramp_snapshotted = true;
            }
            if time >= sim_end {
                break;
            }

            // Record TCP payload bytes on bottleneck dequeue into dest_wire for exact dup ratio.
            for bn in [&bn_a_to_b, &bn_b_to_a] {
                let mut b = bn.borrow_mut();
                while b.next_link_free <= time {
                    match b.qdisc.dequeue(time) {
                        DequeueOutcome::Packet(pkt) => {
                            let len = pkt.data.len();
                            b.wire_bytes_sent += len as u64;
                            let soj = time
                                .total_micros()
                                .saturating_sub(pkt.enqueued_at.total_micros())
                                as u64;
                            b.sojourns_us.push(soj);
                            let tx_dur = Duration::from_micros(
                                ((len as u128 * 1_000_000) / (b.bandwidth.max(1) as u128)).max(1)
                                    as u64,
                            );
                            let tx_done = time + tx_dur;
                            b.next_link_free = tx_done;
                            pkt.dest_wire.borrow_mut().push(pkt.data, tx_done);
                        }
                        DequeueOutcome::WaitUntil(_) | DequeueOutcome::Empty => break,
                    }
                }
            }

            // Step elephant flows
            for flow in &mut flows {
                for side in [&mut flow.a, &mut flow.b] {
                    side.iface.poll(time, &mut side.device, &mut side.sockets);
                }
                let sock_a = flow.a.sockets.get_mut::<tcp::Socket>(flow.a.handle);
                if !flow.did_listen {
                    sock_a.listen((flow.a.ip, flow.a.port)).unwrap();
                    flow.did_listen = true;
                }
                if sock_a.can_recv() {
                    let _ = sock_a.recv(|d| {
                        flow.received += d.len();
                        (d.len(), ())
                    });
                }
                let sock_b = flow.b.sockets.get_mut::<tcp::Socket>(flow.b.handle);
                if !flow.did_connect {
                    sock_b
                        .connect(flow.b.iface.context(), (flow.a.ip, flow.a.port), flow.b.port)
                        .unwrap();
                    flow.did_connect = true;
                }
                if sock_b.can_send() {
                    let _ = sock_b.send(|d| {
                        d.fill(0x5a);
                        (d.len(), ())
                    });
                }
                for side in [&mut flow.a, &mut flow.b] {
                    side.iface.poll(time, &mut side.device, &mut side.sockets);
                }
            }

            // Step sparse UDP probe (10 Hz)
            if let Some((ref mut pa, ref mut pb)) = probe_pair {
                pa.iface.poll(time, &mut pa.device, &mut pa.sockets);
                pb.iface.poll(time, &mut pb.device, &mut pb.sockets);
                if time >= next_probe_at {
                    let mut buf = [0u8; 64];
                    buf[0..4].copy_from_slice(&probe_seq.to_be_bytes());
                    buf[4..12].copy_from_slice(&time.total_micros().to_be_bytes());
                    let sa = pa.sockets.get_mut::<udp::Socket>(pa.handle);
                    if sa.can_send() {
                        let _ = sa.send_slice(&buf, (pb.ip, pb.port));
                        probe_seq += 1;
                    }
                    next_probe_at = time + Duration::from_millis(100);
                }
                let sb = pb.sockets.get_mut::<udp::Socket>(pb.handle);
                while sb.can_recv() {
                    if let Ok((data, meta)) = sb.recv() {
                        let echo = data.to_vec();
                        let _ = sb.send_slice(&echo, meta.endpoint);
                    }
                }
                let sa = pa.sockets.get_mut::<udp::Socket>(pa.handle);
                while sa.can_recv() {
                    if let Ok((data, _)) = sa.recv() {
                        if data.len() >= 12 {
                            let sent_us = i64::from_be_bytes(data[4..12].try_into().unwrap());
                            let rtt = time.total_micros().saturating_sub(sent_us) as u64;
                            probe_rtts_us.push(rtt);
                        }
                    }
                }
                pa.iface.poll(time, &mut pa.device, &mut pa.sockets);
                pb.iface.poll(time, &mut pb.device, &mut pb.sockets);
            }

            // Periodic 32 KiB short TCP flow FCT measurement under elephant load
            if with_probe_and_fct && short_flow.is_none() && time >= next_short_at {
                short_seq += 1;
                let ip_a = IpAddress::v4(10, 0, 1, 210);
                let ip_b = IpAddress::v4(10, 0, 2, 210);
                let wire_a_to_b = Rc::new(RefCell::new(Wire::new(
                    one_way,
                    loss,
                    ChaCha20Rng::seed_from_u64(5000 + short_seq as u64 * 2),
                )));
                let wire_b_to_a = Rc::new(RefCell::new(Wire::new(
                    one_way,
                    loss,
                    ChaCha20Rng::seed_from_u64(5001 + short_seq as u64 * 2),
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
                    tcp::SocketBuffer::new(vec![0; 64 * 1024]),
                    tcp::SocketBuffer::new(vec![0; 64 * 1024]),
                );
                sock_a.set_congestion_control(cc);
                let mut sock_b = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 64 * 1024]),
                    tcp::SocketBuffer::new(vec![0; 64 * 1024]),
                );
                sock_b.set_congestion_control(cc);
                let handle_a = sockets_a.add(sock_a);
                let handle_b = sockets_b.add(sock_b);
                short_flow = Some(ShortFlow {
                    flow: IpFlow {
                        a: IpSide {
                            iface: iface_a,
                            device: dev_a,
                            sockets: sockets_a,
                            handle: handle_a,
                            ip: ip_a,
                            port: 9000 + short_seq,
                        },
                        b: IpSide {
                            iface: iface_b,
                            device: dev_b,
                            sockets: sockets_b,
                            handle: handle_b,
                            ip: ip_b,
                            port: 10000 + short_seq,
                        },
                        did_listen: false,
                        did_connect: false,
                        received: 0,
                        target: SHORT_TARGET,
                    },
                    started_at: time,
                    sent: 0,
                    done: false,
                });
            }
            if let Some(ref mut sf) = short_flow {
                for side in [&mut sf.flow.a, &mut sf.flow.b] {
                    side.iface.poll(time, &mut side.device, &mut side.sockets);
                }
                let sock_a = sf.flow.a.sockets.get_mut::<tcp::Socket>(sf.flow.a.handle);
                if !sf.flow.did_listen {
                    sock_a.listen((sf.flow.a.ip, sf.flow.a.port)).unwrap();
                    sf.flow.did_listen = true;
                }
                if sock_a.can_recv() {
                    let _ = sock_a.recv(|d| {
                        sf.flow.received += d.len();
                        (d.len(), ())
                    });
                }
                let sock_b = sf.flow.b.sockets.get_mut::<tcp::Socket>(sf.flow.b.handle);
                if !sf.flow.did_connect {
                    sock_b
                        .connect(sf.flow.b.iface.context(), (sf.flow.a.ip, sf.flow.a.port), sf.flow.b.port)
                        .unwrap();
                    sf.flow.did_connect = true;
                }
                if sock_b.can_send() && sf.sent < SHORT_TARGET {
                    let rem = SHORT_TARGET - sf.sent;
                    let _ = sock_b.send(|d| {
                        let n = d.len().min(rem);
                        d[..n].fill(0x3c);
                        sf.sent += n;
                        (n, ())
                    });
                }
                for side in [&mut sf.flow.a, &mut sf.flow.b] {
                    side.iface.poll(time, &mut side.device, &mut side.sockets);
                }
                if sf.flow.received >= SHORT_TARGET {
                    let dur_us = time.total_micros().saturating_sub(sf.started_at.total_micros()) as u64;
                    fct_us.push(dur_us);
                    sf.done = true;
                }
            }
            if short_flow.as_ref().is_some_and(|sf| sf.done) {
                short_flow = None;
                next_short_at = time + Duration::from_millis(250);
            }

            // Advance virtual clock to earliest next event.
            let mut next_time: Option<Instant> = None;
            for flow in &mut flows {
                for side in [&mut flow.a, &mut flow.b] {
                    if let Some(t) = side.next_event(time) {
                        next_time = Some(next_time.map_or(t, |cur| cur.min(t)));
                    }
                }
            }
            if let Some((ref mut pa, ref mut pb)) = probe_pair {
                for side in [pa, pb] {
                    if let Some(t) = side.next_event(time) {
                        next_time = Some(next_time.map_or(t, |cur| cur.min(t)));
                    }
                }
                next_time = Some(next_time.map_or(next_probe_at, |cur| cur.min(next_probe_at)));
            }
            if let Some(ref mut sf) = short_flow {
                for side in [&mut sf.flow.a, &mut sf.flow.b] {
                    if let Some(t) = side.next_event(time) {
                        next_time = Some(next_time.map_or(t, |cur| cur.min(t)));
                    }
                }
            } else if with_probe_and_fct {
                next_time = Some(next_time.map_or(next_short_at, |cur| cur.min(next_short_at)));
            }
            for bn in [&bn_a_to_b, &bn_b_to_a] {
                if let Some(t) = bn.borrow().next_event(time) {
                    next_time = Some(next_time.map_or(t, |cur| cur.min(t)));
                }
            }
            if !ramp_snapshotted {
                next_time = Some(next_time.map_or(ramp_cutoff, |cur| cur.min(ramp_cutoff)));
            }
            let Some(nt) = next_time else { break };
            time = nt.min(sim_end);
        }

        let ramp_secs = duration_to_secs(ramp_cutoff - Instant::ZERO).max(1e-6);
        let ramp_bytes: usize = flow_rx_at_ramp.iter().sum();
        let total_bytes: usize = flows.iter().map(|f| f.received).sum();
        let steady_bytes = total_bytes.saturating_sub(ramp_bytes);
        let steady_secs = ((sim_secs as f64) - ramp_secs).max(0.5);

        let xs: Vec<f64> = flows.iter().map(|f| f.received as f64).collect();
        let sum: f64 = xs.iter().sum();
        let sum_sq: f64 = xs.iter().map(|x| x * x).sum();
        let fairness = if sum_sq > 0.0 {
            (sum * sum) / (xs.len() as f64 * sum_sq)
        } else {
            0.0
        };

        let mut tx_payload = 0u64;
        let mut dup_payload = 0u64;
        for f in &flows {
            let st = f.b.device.tx_wire.borrow().stats();
            tx_payload += st.tx_payload_octets;
            dup_payload += st.duplicate_octets;
        }
        let dup_pct = 100.0 * (dup_payload as f64) / (tx_payload.max(1) as f64);

        let ba = bn_a_to_b.borrow();
        let bb = bn_b_to_a.borrow();
        let stats = ba.stats() + bb.stats();
        let mut all_soj = Vec::with_capacity(ba.sojourns_us.len() + bb.sojourns_us.len());
        all_soj.extend_from_slice(&ba.sojourns_us);
        all_soj.extend_from_slice(&bb.sojourns_us);
        let enq = stats.enqueued_pkts.max(1) as f64;
        let probe_p99 = percentile_ms(&mut probe_rtts_us, 0.99);

        EvalMetrics {
            ramp_bps: ramp_bytes as f64 / ramp_secs,
            steady_bps: steady_bytes as f64 / steady_secs,
            dup_pct,
            fairness,
            soj_p99_ms: percentile_ms(&mut all_soj, 0.99),
            delta_probe_p99_ms: (probe_p99 - rtt_ms as f64).max(0.0),
            fct_p50_ms: percentile_ms(&mut fct_us, 0.50),
            fct_p99_ms: percentile_ms(&mut fct_us, 0.99),
            fct_done: fct_us.len(),
            ovf_pct: 100.0 * (stats.dropped_overflow_pkts as f64) / enq,
            aqm_pct: 100.0 * (stats.dropped_aqm_pkts as f64) / enq,
        }
    }

    #[test]
    fn netsim_aqm_cc_retransmit_eval() {
        setup_logging();
        let ccs = [
            tcp::CongestionControl::None,
            tcp::CongestionControl::Reno,
            tcp::CongestionControl::Cubic,
        ];
        let qdiscs = [QdiscKind::DropTail, QdiscKind::CoDel, QdiscKind::FqCodel];
        let bw_20m: u64 = 20_000_000 / 8; // 2.5 MB/s

        println!("\n=== Tier 1 Upgraded AQM x CC x Selective-Retransmit Eval (20 Mbps, 80ms RTT, 8s) ===");

        // E1: Single-flow, 256K queue, 0% & 1% loss (exposes IW2 vs IW10 ramp + SACK x CC loss recovery)
        println!(
            "\n[E1 Single-Flow: 256K queue, 256K buf, 8s (Ramp 0-2s vs Steady 2-8s)]\n{:>5} {:>6} {:>8} | {:>9} {:>9} {:>6} {:>7} {:>6} {:>6}",
            "Loss", "CC", "Qdisc", "RampB/s", "SteadyB/s", "Dup%", "SojP99", "Ovf%", "Aqm%"
        );
        for &loss in &[0.0f64, 0.01] {
            for &cc in &ccs {
                for &qkind in &qdiscs {
                    let m = run_eval_case(cc, qkind, 1, loss, bw_20m, 256 * 1024, 256 * 1024, 8, false);
                    println!(
                        "{:>5.2} {:>6} {:>8} | {:>9.0} {:>9.0} {:>5.2}% {:>6.2}ms {:>5.2}% {:>5.2}%",
                        loss,
                        cc_name(cc),
                        qkind.name(),
                        m.ramp_bps,
                        m.steady_bps,
                        m.dup_pct,
                        m.soj_p99_ms,
                        m.ovf_pct,
                        m.aqm_pct
                    );
                }
            }
        }

        // E2: 4-flow elephant + 10 Hz UDP probe + periodic 32 KiB short TCP FCT, 64K queue, 0% & 1% loss
        println!(
            "\n[E2 4-Flow + 10Hz Probe + 32KiB Short-Flow FCT: 64K queue, 128K buf, 8s]\n{:>5} {:>6} {:>8} | {:>9} {:>6} {:>6} {:>8} {:>8} {:>8} {:>4} {:>6} {:>6}",
            "Loss", "CC", "Qdisc", "SteadyB/s", "Dup%", "Jain", "dPrbP99", "FctP50", "FctP99", "Fct#", "Ovf%", "Aqm%"
        );
        for &loss in &[0.0f64, 0.01] {
            for &cc in &ccs {
                for &qkind in &qdiscs {
                    let m = run_eval_case(cc, qkind, 4, loss, bw_20m, 64 * 1024, 128 * 1024, 8, true);
                    println!(
                        "{:>5.2} {:>6} {:>8} | {:>9.0} {:>5.2}% {:>6.3} {:>6.2}ms {:>6.1}ms {:>6.1}ms {:>4} {:>5.2}% {:>5.2}%",
                        loss,
                        cc_name(cc),
                        qkind.name(),
                        m.steady_bps,
                        m.dup_pct,
                        m.fairness,
                        m.delta_probe_p99_ms,
                        m.fct_p50_ms,
                        m.fct_p99_ms,
                        m.fct_done,
                        m.ovf_pct,
                        m.aqm_pct
                    );
                }
            }
        }

        // E3: Commodity phone 16-flow download, 64K queue, 1% loss, 8s
        println!(
            "\n[E3 Commodity Phone Profile 16-Flow: 64K queue, 128K buf, 1% loss, 8s]\n{:>6} {:>8} | {:>9} {:>6} {:>6} {:>7} {:>6} {:>6}",
            "CC", "Qdisc", "SteadyB/s", "Dup%", "Jain", "SojP99", "Ovf%", "Aqm%"
        );
        for &cc in &ccs {
            for &qkind in &qdiscs {
                let m = run_eval_case(cc, qkind, 16, 0.01, bw_20m, 64 * 1024, 128 * 1024, 8, false);
                println!(
                    "{:>6} {:>8} | {:>9.0} {:>5.2}% {:>6.3} {:>6.2}ms {:>5.2}% {:>5.2}%",
                    cc_name(cc),
                    qkind.name(),
                    m.steady_bps,
                    m.dup_pct,
                    m.fairness,
                    m.soj_p99_ms,
                    m.ovf_pct,
                    m.aqm_pct
                );
            }
        }
    }

    #[test]
    fn netsim_realistic_test_profiles() {
        setup_logging();
        let ccs = [
            tcp::CongestionControl::None,
            tcp::CongestionControl::Reno,
            tcp::CongestionControl::Cubic,
        ];
        let qdiscs = [QdiscKind::DropTail, QdiscKind::FqCodel];

        // Profile A: Ethernet Laptop (2 ms RTT, 250 Mbps = 31.25 MB/s, 256K queue, 128K sock buf, 3s)
        let bw_250m: u64 = 250_000_000 / 8;
        println!("\n=== Tier 1 Realistic Test Profiles ===");
        println!(
            "\n[Profile A: Ethernet Laptop (2ms RTT, 250 Mbps, 256K Q, 128K buf, 3s)]\n{:>5} {:>5} {:>6} {:>8} | {:>9} {:>9} {:>6} {:>6} {:>7} {:>6} {:>6}",
            "Flows", "Loss", "CC", "Qdisc", "RampMbps", "StdyMbps", "Dup%", "Jain", "SojP99", "Ovf%", "Aqm%"
        );
        for &(nflows, loss) in &[(1usize, 0.0f64), (1, 0.001), (4, 0.0), (4, 0.001)] {
            for &cc in &ccs {
                for &qkind in &qdiscs {
                    let m = run_eval_case_rtt(
                        cc,
                        qkind,
                        nflows,
                        loss,
                        bw_250m,
                        256 * 1024,
                        128 * 1024,
                        3,
                        2,
                        false,
                    );
                    println!(
                        "{:>5} {:>5.3} {:>6} {:>8} | {:>9.1} {:>9.1} {:>5.2}% {:>6.3} {:>6.2}ms {:>5.2}% {:>5.2}%",
                        nflows,
                        loss,
                        cc_name(cc),
                        qkind.name(),
                        m.ramp_bps * 8.0 / 1_000_000.0,
                        m.steady_bps * 8.0 / 1_000_000.0,
                        m.dup_pct,
                        m.fairness,
                        m.soj_p99_ms,
                        m.ovf_pct,
                        m.aqm_pct
                    );
                }
            }
        }

        // Profile B: Commodity Phone WiFi AP (14 ms RTT, 80 Mbps = 10 MB/s, 128K Q, 128K buf, 4s)
        let bw_80m: u64 = 80_000_000 / 8;
        println!(
            "\n[Profile B1: WiFi 1-Flow & 4-Flow + Probe + 32KiB FCT (14ms RTT, 80 Mbps, 128K Q, 4s)]\n{:>5} {:>5} {:>6} {:>8} | {:>9} {:>9} {:>6} {:>6} {:>8} {:>8} {:>8} {:>6} {:>6}",
            "Flows", "Loss", "CC", "Qdisc", "RampMbps", "StdyMbps", "Dup%", "Jain", "dPrbP99", "FctP50", "FctP99", "Ovf%", "Aqm%"
        );
        for &(nflows, loss, probe) in &[
            (1usize, 0.0f64, false),
            (1, 0.01, false),
            (4, 0.0, true),
            (4, 0.01, true),
        ] {
            for &cc in &ccs {
                for &qkind in &qdiscs {
                    let m = run_eval_case_rtt(
                        cc,
                        qkind,
                        nflows,
                        loss,
                        bw_80m,
                        128 * 1024,
                        128 * 1024,
                        4,
                        14,
                        probe,
                    );
                    println!(
                        "{:>5} {:>5.2} {:>6} {:>8} | {:>9.1} {:>9.1} {:>5.2}% {:>6.3} {:>6.2}ms {:>6.1}ms {:>6.1}ms {:>5.2}% {:>5.2}%",
                        nflows,
                        loss,
                        cc_name(cc),
                        qkind.name(),
                        m.ramp_bps * 8.0 / 1_000_000.0,
                        m.steady_bps * 8.0 / 1_000_000.0,
                        m.dup_pct,
                        m.fairness,
                        m.delta_probe_p99_ms,
                        m.fct_p50_ms,
                        m.fct_p99_ms,
                        m.ovf_pct,
                        m.aqm_pct
                    );
                }
            }
        }

        // Profile B2: Commodity Phone 16-Flow WiFi Download (14 ms RTT, 80 Mbps, 128K Q, 1% & 2% loss, 4s)
        println!(
            "\n[Profile B2: Commodity Phone 16-Flow WiFi (14ms RTT, 80 Mbps, 128K Q, 4s)]\n{:>5} {:>6} {:>8} | {:>9} {:>6} {:>6} {:>7} {:>6} {:>6}",
            "Loss", "CC", "Qdisc", "StdyMbps", "Dup%", "Jain", "SojP99", "Ovf%", "Aqm%"
        );
        for &loss in &[0.01f64, 0.02] {
            for &cc in &ccs {
                for &qkind in &qdiscs {
                    let m = run_eval_case_rtt(
                        cc,
                        qkind,
                        16,
                        loss,
                        bw_80m,
                        128 * 1024,
                        128 * 1024,
                        4,
                        14,
                        false,
                    );
                    println!(
                        "{:>5.2} {:>6} {:>8} | {:>9.1} {:>5.2}% {:>6.3} {:>6.2}ms {:>5.2}% {:>5.2}%",
                        loss,
                        cc_name(cc),
                        qkind.name(),
                        m.steady_bps * 8.0 / 1_000_000.0,
                        m.dup_pct,
                        m.fairness,
                        m.soj_p99_ms,
                        m.ovf_pct,
                        m.aqm_pct
                    );
                }
            }
        }
    }
}
