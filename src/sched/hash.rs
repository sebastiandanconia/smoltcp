// SPDX-License-Identifier: BSD-3-Clause

//! Clean-room `#![no_std]` SipHash-1-3 seeded L3/L4 5-tuple flow hasher.
//!
//! Built-in packet inspection expects buffers starting at the IPv4/IPv6 header
//! (offset 0, e.g. `Medium::Ip`). L2 (`Medium::Ethernet`) callers should strip
//! the Ethernet header before calling [`FlowHasher::hash_packet`] or supply a
//! pre-computed [`FlowHash`] in [`super::EgressMeta`].

use super::FlowHash;

/// Seeded SipHash-1-3 flow hasher for IPv4/IPv6 5-tuples.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowHasher {
    k0: u64,
    k1: u64,
}

impl FlowHasher {
    /// Construct a flow hasher with an explicit 128-bit SipHash key `(k0, k1)`.
    pub const fn new(k0: u64, k1: u64) -> Self {
        Self { k0, k1 }
    }

    /// Hash an IP-layer packet buffer into a 64-bit [`FlowHash`].
    ///
    /// Returns [`FlowHash(0)`] for non-IP or truncated packets without panicking.
    pub fn hash_packet(&self, bytes: &[u8]) -> FlowHash {
        let Some(&first) = bytes.first() else {
            return FlowHash(0);
        };
        match first >> 4 {
            4 => {
                if bytes.len() < 20 {
                    return FlowHash(0);
                }
                let ihl = ((first & 0x0f) as usize) * 4;
                if ihl < 20 || bytes.len() < ihl {
                    return FlowHash(0);
                }
                let proto = bytes[9];
                let (src_port, dst_port) = if (proto == 6 || proto == 17) && bytes.len() >= ihl + 4
                {
                    (
                        u16::from_be_bytes([bytes[ihl], bytes[ihl + 1]]),
                        u16::from_be_bytes([bytes[ihl + 2], bytes[ihl + 3]]),
                    )
                } else {
                    (0, 0)
                };
                let mut tuple = [0u8; 14];
                tuple[0] = 4;
                tuple[1] = proto;
                tuple[2..6].copy_from_slice(&bytes[12..16]);
                tuple[6..10].copy_from_slice(&bytes[16..20]);
                tuple[10..12].copy_from_slice(&src_port.to_be_bytes());
                tuple[12..14].copy_from_slice(&dst_port.to_be_bytes());
                FlowHash(siphash13(self.k0, self.k1, &tuple))
            }
            6 => {
                if bytes.len() < 40 {
                    return FlowHash(0);
                }
                let next_hdr = bytes[6];
                let (src_port, dst_port) =
                    if (next_hdr == 6 || next_hdr == 17) && bytes.len() >= 44 {
                        (
                            u16::from_be_bytes([bytes[40], bytes[41]]),
                            u16::from_be_bytes([bytes[42], bytes[43]]),
                        )
                    } else {
                        (0, 0)
                    };
                let mut tuple = [0u8; 38];
                tuple[0] = 6;
                tuple[1] = next_hdr;
                tuple[2..18].copy_from_slice(&bytes[8..24]);
                tuple[18..34].copy_from_slice(&bytes[24..40]);
                tuple[34..36].copy_from_slice(&src_port.to_be_bytes());
                tuple[36..38].copy_from_slice(&dst_port.to_be_bytes());
                FlowHash(siphash13(self.k0, self.k1, &tuple))
            }
            _ => FlowHash(0),
        }
    }
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

fn siphash13(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let rem = chunks.remainder();
    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= (byte as u64) << (i * 8);
    }

    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_l4(
        proto: u8,
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
    ) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; 24];
        buf[0] = 0x45; // version 4, IHL 5 (20 bytes)
        buf[2..4].copy_from_slice(&24u16.to_be_bytes());
        buf[9] = proto;
        buf[12..16].copy_from_slice(&src);
        buf[16..20].copy_from_slice(&dst);
        buf[20..22].copy_from_slice(&src_port.to_be_bytes());
        buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
        buf
    }

    fn make_ipv6_l4(
        next_hdr: u8,
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
    ) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; 44];
        buf[0] = 0x60;
        buf[4..6].copy_from_slice(&4u16.to_be_bytes());
        buf[6] = next_hdr;
        buf[8..24].copy_from_slice(&src);
        buf[24..40].copy_from_slice(&dst);
        buf[40..42].copy_from_slice(&src_port.to_be_bytes());
        buf[42..44].copy_from_slice(&dst_port.to_be_bytes());
        buf
    }

    // Intent: IPv4 TCP and UDP 5-tuples distinguish protocol, source/destination IPs, and ports.
    #[test]
    fn hash_ipv4_tcp_and_udp_5tuple_distinguishes_ports_and_addrs() {
        let h = FlowHasher::new(0x0123_4567_89ab_cdef, 0xfedc_ba98_7654_3210);
        let tcp1 = make_ipv4_l4(6, [10, 0, 0, 1], [10, 0, 0, 2], 12345, 443);
        let tcp_diff_port = make_ipv4_l4(6, [10, 0, 0, 1], [10, 0, 0, 2], 12346, 443);
        let tcp_diff_dst = make_ipv4_l4(6, [10, 0, 0, 1], [10, 0, 0, 3], 12345, 443);
        let udp1 = make_ipv4_l4(17, [10, 0, 0, 1], [10, 0, 0, 2], 12345, 443);

        let h_tcp1 = h.hash_packet(&tcp1);
        assert_eq!(h_tcp1, h.hash_packet(&tcp1));
        assert_ne!(h_tcp1, h.hash_packet(&tcp_diff_port));
        assert_ne!(h_tcp1, h.hash_packet(&tcp_diff_dst));
        assert_ne!(h_tcp1, h.hash_packet(&udp1));
    }

    // Intent: IPv4 ICMP packets hash with zero ports (ignoring ICMP payload bytes)
    // and still distinguish different source/destination addresses.
    #[test]
    fn hash_ipv4_icmp_uses_zero_ports_and_distinguishes_addrs() {
        let h = FlowHasher::new(0x1111_2222_3333_4444, 0x5555_6666_7777_8888);
        let icmp_a1 = make_ipv4_l4(1, [10, 0, 0, 1], [10, 0, 0, 2], 0x0800, 0x1111);
        let icmp_a2 = make_ipv4_l4(1, [10, 0, 0, 1], [10, 0, 0, 2], 0x0000, 0x9999);
        let icmp_b = make_ipv4_l4(1, [10, 0, 0, 1], [10, 0, 0, 3], 0x0800, 0x1111);

        assert_eq!(h.hash_packet(&icmp_a1), h.hash_packet(&icmp_a2));
        assert_ne!(h.hash_packet(&icmp_a1), h.hash_packet(&icmp_b));
    }

    // Intent: IPv6 TCP 5-tuple hashing is deterministic for a fixed key and sensitive to 5-tuple fields.
    #[test]
    fn hash_ipv6_tcp_5tuple_deterministic_for_fixed_key() {
        let h = FlowHasher::new(0xdead_beef_cafe_babe, 0x0102_0304_0506_0708);
        let src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let pkt1 = make_ipv6_l4(6, src, dst, 50000, 80);
        let pkt2 = make_ipv6_l4(6, src, dst, 50001, 80);
        assert_eq!(h.hash_packet(&pkt1), h.hash_packet(&pkt1));
        assert_ne!(h.hash_packet(&pkt1), h.hash_packet(&pkt2));
    }

    // Intent: Different keys produce different hashes for the same 5-tuple (hash-flood resistance).
    #[test]
    fn hash_different_keys_produce_different_hashes_for_same_5tuple() {
        let h1 = FlowHasher::new(1, 2);
        let h2 = FlowHasher::new(3, 4);
        let pkt = make_ipv4_l4(6, [192, 168, 1, 10], [93, 184, 216, 34], 44444, 443);
        assert_ne!(h1.hash_packet(&pkt), h2.hash_packet(&pkt));
    }

    // Intent: Empty, truncated, invalid-IHL, or non-IP packets return FlowHash(0) without panicking.
    #[test]
    fn hash_malformed_or_short_packet_never_panics() {
        let h = FlowHasher::new(42, 99);
        assert_eq!(h.hash_packet(&[]), FlowHash(0));
        assert_eq!(h.hash_packet(&[0x45; 19]), FlowHash(0));
        // Invalid IHL (< 5)
        let mut bad_ihl = alloc::vec![0u8; 24];
        bad_ihl[0] = 0x43;
        assert_eq!(h.hash_packet(&bad_ihl), FlowHash(0));
        // IHL exceeds buffer length
        let mut big_ihl = alloc::vec![0u8; 24];
        big_ihl[0] = 0x4f;
        assert_eq!(h.hash_packet(&big_ihl), FlowHash(0));
        // Truncated IPv6
        assert_eq!(h.hash_packet(&[0x60; 39]), FlowHash(0));
        // Unknown IP version
        assert_eq!(h.hash_packet(&[0x30; 40]), FlowHash(0));
    }
}
