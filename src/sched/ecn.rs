// SPDX-License-Identifier: BSD-3-Clause

//! Feature-symmetric IPv4/IPv6 ECN inspection and CE marking.
//!
//! Buffers are expected to begin at the IPv4/IPv6 header (offset 0).
//! Both [`is_ecn_capable`] and [`try_mark_ecn_ce`] share identical
//! `proto-ipv4`/`proto-ipv6` feature gates so they never disagree.

/// Returns `true` if `bytes` is a valid IPv4 or IPv6 packet carrying ECT(0), ECT(1), or CE.
pub fn is_ecn_capable(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    match first >> 4 {
        #[cfg(feature = "proto-ipv4")]
        4 => match crate::wire::Ipv4Packet::new_checked(bytes) {
            Ok(pkt) => pkt.ecn() != 0,
            Err(_) => false,
        },
        #[cfg(feature = "proto-ipv6")]
        6 => match crate::wire::Ipv6Packet::new_checked(bytes) {
            Ok(pkt) => (pkt.traffic_class() & 0x03) != 0,
            Err(_) => false,
        },
        _ => false,
    }
}

/// Marks an ECT(0) or ECT(1) IPv4/IPv6 packet with ECN Congestion Experienced (`0b11`).
///
/// Updates the IPv4 header checksum after marking. Returns `true` if the packet is
/// already CE or was marked CE; returns `false` for Not-ECT (`0b00`), malformed packets,
/// or unsupported/disabled IP versions.
pub fn try_mark_ecn_ce(bytes: &mut [u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    match first >> 4 {
        #[cfg(feature = "proto-ipv4")]
        4 => match crate::wire::Ipv4Packet::new_checked(bytes) {
            Ok(mut pkt) => match pkt.ecn() {
                0b01 | 0b10 => {
                    pkt.set_ecn(0b11);
                    pkt.fill_checksum();
                    true
                }
                0b11 => true,
                _ => false,
            },
            Err(_) => false,
        },
        #[cfg(feature = "proto-ipv6")]
        6 => match crate::wire::Ipv6Packet::new_checked(bytes) {
            Ok(mut pkt) => {
                let tc = pkt.traffic_class();
                match tc & 0x03 {
                    0b01 | 0b10 => {
                        pkt.set_traffic_class((tc & 0xfc) | 0b11);
                        true
                    }
                    0b11 => true,
                    _ => false,
                }
            }
            Err(_) => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "proto-ipv4")]
    fn make_ipv4(dscp: u8, ecn: u8) -> alloc::vec::Vec<u8> {
        use crate::wire::Ipv4Packet;
        let mut buf = alloc::vec![0u8; 20];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        pkt.set_version(4);
        pkt.set_header_len(20);
        pkt.set_dscp(dscp);
        pkt.set_ecn(ecn);
        pkt.set_total_len(20);
        pkt.set_hop_limit(64);
        pkt.set_next_header(crate::wire::IpProtocol::Tcp);
        pkt.set_src_addr(crate::wire::Ipv4Address::new(10, 0, 0, 1));
        pkt.set_dst_addr(crate::wire::Ipv4Address::new(10, 0, 0, 2));
        pkt.fill_checksum();
        buf
    }

    #[cfg(feature = "proto-ipv6")]
    fn make_ipv6(dscp: u8, ecn: u8, flow_label: u32) -> alloc::vec::Vec<u8> {
        use crate::wire::Ipv6Packet;
        let mut buf = alloc::vec![0u8; 40];
        let mut pkt = Ipv6Packet::new_unchecked(&mut buf);
        pkt.set_version(6);
        pkt.set_traffic_class((dscp << 2) | (ecn & 0x03));
        pkt.set_flow_label(flow_label);
        pkt.set_payload_len(0);
        pkt.set_next_header(crate::wire::IpProtocol::Tcp);
        pkt.set_hop_limit(64);
        buf
    }

    // Intent: Not-ECT (0b00) IPv4 packet is not ECN-capable, try_mark_ecn_ce returns false,
    // and the packet bytes remain completely untouched.
    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn ecn_ipv4_not_ect_returns_false_and_leaves_packet_unchanged() {
        let orig = make_ipv4(0x2e, 0b00);
        let mut buf = orig.clone();
        assert!(!is_ecn_capable(&buf));
        assert!(!try_mark_ecn_ce(&mut buf));
        assert_eq!(buf, orig);
    }

    // Intent: ECT(0) and ECT(1) IPv4 packets are marked CE (0b11), DSCP is preserved,
    // and the IPv4 header checksum remains valid.
    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn ecn_ipv4_ect0_and_ect1_marked_ce_with_valid_header_checksum() {
        use crate::wire::Ipv4Packet;
        for ecn in [0b10u8, 0b01u8] {
            let mut buf = make_ipv4(0x28, ecn);
            assert!(is_ecn_capable(&buf));
            assert!(try_mark_ecn_ce(&mut buf));
            let pkt = Ipv4Packet::new_checked(&buf).unwrap();
            assert_eq!(pkt.ecn(), 0b11);
            assert_eq!(pkt.dscp(), 0x28);
            assert!(pkt.verify_checksum());
        }
    }

    // Intent: An already-CE (0b11) IPv4 packet returns true idempotently with unchanged bytes.
    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn ecn_ipv4_already_ce_returns_true_idempotent() {
        let orig = make_ipv4(0x12, 0b11);
        let mut buf = orig.clone();
        assert!(is_ecn_capable(&buf));
        assert!(try_mark_ecn_ce(&mut buf));
        assert_eq!(buf, orig);
    }

    // Intent: ECT(0) and ECT(1) IPv6 packets are marked CE while preserving DSCP and flow label.
    #[cfg(feature = "proto-ipv6")]
    #[test]
    fn ecn_ipv6_ect0_and_ect1_marked_ce_preserving_dscp_and_flow_label() {
        use crate::wire::Ipv6Packet;
        for ecn in [0b10u8, 0b01u8] {
            let mut buf = make_ipv6(0x2b, ecn, 0xabcde);
            assert!(is_ecn_capable(&buf));
            assert!(try_mark_ecn_ce(&mut buf));
            let pkt = Ipv6Packet::new_checked(&buf).unwrap();
            assert_eq!(pkt.traffic_class() & 0x03, 0b11);
            assert_eq!(pkt.traffic_class() >> 2, 0x2b);
            assert_eq!(pkt.flow_label(), 0xabcde);
        }
    }

    // Intent: Not-ECT IPv6 packet returns false and is untouched.
    #[cfg(feature = "proto-ipv6")]
    #[test]
    fn ecn_ipv6_not_ect_returns_false() {
        let orig = make_ipv6(0x10, 0b00, 0x12345);
        let mut buf = orig.clone();
        assert!(!is_ecn_capable(&buf));
        assert!(!try_mark_ecn_ce(&mut buf));
        assert_eq!(buf, orig);
    }

    // Intent: Empty, truncated, or unknown-version buffers return false without panicking.
    #[test]
    fn ecn_truncated_or_unknown_version_returns_false_no_panic() {
        let cases: &[&[u8]] = &[
            &[],
            &[0x45],
            &[0x45; 19],
            &[0x60; 39],
            &[0x70; 40],
        ];
        for case in cases {
            let mut buf = alloc::vec::Vec::from(*case);
            assert!(!is_ecn_capable(&buf));
            assert!(!try_mark_ecn_ce(&mut buf));
        }
    }

    // Intent: is_ecn_capable and try_mark_ecn_ce agree on every IPv4, IPv6, and malformed input
    // under any feature combination.
    #[test]
    fn ecn_is_capable_and_try_mark_agree_under_all_feature_combinations() {
        let mut samples: alloc::vec::Vec<alloc::vec::Vec<u8>> = alloc::vec![
            alloc::vec![],
            alloc::vec![0x45, 0x02, 0x00, 0x14],
            alloc::vec![0x60, 0x20, 0x00, 0x00],
            alloc::vec![0x30; 40],
        ];
        #[cfg(feature = "proto-ipv4")]
        for ecn in 0..=3u8 {
            samples.push(make_ipv4(0x0a, ecn));
        }
        #[cfg(feature = "proto-ipv6")]
        for ecn in 0..=3u8 {
            samples.push(make_ipv6(0x0a, ecn, 0x55555));
        }
        for sample in samples {
            let capable = is_ecn_capable(&sample);
            let mut copy = sample.clone();
            let marked = try_mark_ecn_ce(&mut copy);
            assert_eq!(capable, marked);
        }
    }
}
