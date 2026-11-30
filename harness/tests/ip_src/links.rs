//! Raw IP, Null/Loopback, Token Ring, and R-TAG cases for the ip.src oracle.

use crate::packets::*;

const PAYLOAD: &[u8] = b"fin-link-type\0\0";

fn v4() -> Vec<u8> {
    ipv4(OUTER, [10, 255, 255, 1], 17, &udp(12345, 53, PAYLOAD))
}

fn v6_ipip() -> Vec<u8> {
    ipv6(4, &ipv4(INNER, [10, 255, 255, 1], 17, &udp(9, 9, PAYLOAD)))
}

fn prefixed(prefix: &[u8], ip: &[u8]) -> Vec<u8> {
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(ip);
    frame
}

fn tr(fc: u8, src0: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x10, fc, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    frame.extend_from_slice(&[src0, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(payload);
    frame
}

fn snap(oui: [u8; 3], etype: u16, payload: &[u8]) -> Vec<u8> {
    let mut llc = vec![0xaa, 0xaa, 0x03];
    llc.extend_from_slice(&oui);
    llc.extend_from_slice(&etype.to_be_bytes());
    llc.extend_from_slice(payload);
    llc
}

fn r_tag(etype: u16, payload: &[u8]) -> Vec<u8> {
    let mut tag = vec![0, 0, 0, 7];
    tag.extend_from_slice(&etype.to_be_bytes());
    tag.extend_from_slice(payload);
    tag
}

fn with(ip: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut out = ip.to_vec();
    out[at..at + bytes.len()].copy_from_slice(bytes);
    out
}

pub fn cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = raw();
    out.extend(null());
    out.extend(token_ring());
    out.extend(rtag());
    out
}

fn raw() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = v4();
    let v6 = v6_ipip();
    let shorts: Vec<Vec<u8>> = (1..=20).map(|n| cut(&v4, n)).collect();
    let mut bogus = v4.clone();
    bogus[0] = 0x55;
    vec![
        ("raw4-udp", pcap(228, std::slice::from_ref(&v4))),
        ("raw4-v6-nibble", pcap(228, std::slice::from_ref(&v6))),
        ("raw4-bogus", pcap(228, std::slice::from_ref(&bogus))),
        ("raw4-short", pcap(228, &shorts)),
        ("raw6-ipip", pcap(229, std::slice::from_ref(&v6))),
        ("raw6-v4-nibble", pcap(229, std::slice::from_ref(&v4))),
        ("raw-v4", pcap(101, std::slice::from_ref(&v4))),
        ("raw-v6-ipip", pcap(101, std::slice::from_ref(&v6))),
        ("raw-bogus", pcap(101, &[bogus])),
        ("raw-short", pcap(101, &shorts)),
        ("raw-zeros-v4", pcap(101, &[prefixed(&[0; 10], &v4)])),
        ("raw-zeros-v6", pcap(101, &[prefixed(&[0; 10], &v6)])),
        ("raw-zeros-9", pcap(101, &[prefixed(&[0; 9], &v4)])),
        (
            "raw-ppp-0",
            pcap(101, &[prefixed(&[0xff, 0x03, 0x00, 0x21], &v4)]),
        ),
        ("raw-ppp-1", pcap(101, &[with(&v4, 1, &[0xff, 0x03])])),
        ("raw-ppp-6", pcap(101, &[with(&v4, 6, &[0xff, 0x03])])),
        (
            "raw-ppp-6-fake-mac",
            pcap(
                101,
                &[prefixed(&[1, 2, 3, 4, 5, 6, 0xff, 0x03, 0x00, 0x21], &v4)],
            ),
        ),
        ("raw-12", pcap(12, &[v4.clone(), v6.clone()])),
        ("raw-14", pcap(14, &[v4, v6])),
    ]
}

fn null() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = v4();
    let v6 = v6_ipip();
    let vlan_v4 = prefixed(&[0, 1, 0x08, 0x00], &v4);
    let headers: Vec<Vec<u8>> = [
        [2, 0, 0, 0],
        [0, 0, 0, 2],
        [0, 2, 0, 0],
        [0, 0, 2, 0],
        [0x00, 0x08, 0x00, 0x00],
        [0x00, 0x00, 0x08, 0x00],
        [0xab, 0xcd, 0x08, 0x00],
        [0x08, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x00, 0x08],
    ]
    .iter()
    .map(|h| prefixed(h, &v4))
    .collect();
    let v6_families: Vec<Vec<u8>> = [24u32, 28, 30, 2, 7, 23]
        .iter()
        .map(|af| prefixed(&af.to_le_bytes(), &v6))
        .collect();
    let others: Vec<Vec<u8>> = [7u32, 16, 23, 99, 1500, 1501]
        .iter()
        .map(|af| prefixed(&af.to_le_bytes(), &v4))
        .collect();
    let loops: Vec<Vec<u8>> = [2u32, 24, 28, 30, 7, 0x0200_0000]
        .iter()
        .map(|af| {
            prefixed(
                &af.to_be_bytes(),
                &if *af == 2 { v4.clone() } else { v6.clone() },
            )
        })
        .collect();
    let null_v4 = prefixed(&[2, 0, 0, 0], &v4);
    let null_shorts: Vec<Vec<u8>> = (1..=20).map(|n| cut(&null_v4, n)).collect();
    vec![
        ("null-headers", pcap(0, &headers)),
        ("null-v6-families", pcap(0, &v6_families)),
        ("null-other-families", pcap(0, &others)),
        (
            "null-vlan",
            pcap(0, &[prefixed(&[0x00, 0x81, 0, 0], &vlan_v4)]),
        ),
        (
            "null-ppp",
            pcap(0, &[prefixed(&[0xff, 0x03, 0x00, 0x21], &v4)]),
        ),
        ("null-short", pcap(0, &null_shorts)),
        ("loop-families", pcap(108, &loops)),
        ("loop-short", pcap(108, &[vec![0, 0], vec![0, 0, 0, 2]])),
    ]
}

fn token_ring() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = v4();
    let v6 = v6_ipip();
    let llc_v4 = snap([0, 0, 0], 0x0800, &v4);
    let frame = tr(0x40, 0x00, &llc_v4);
    let shorts: Vec<Vec<u8>> = (1..=30).map(|n| cut(&frame, n)).collect();
    let mut i_frame = vec![0xaa, 0xaa, 0x00, 0x00, 0, 0, 0, 0x08, 0x00];
    i_frame.extend_from_slice(&v4);
    let mut sap_ip = vec![0x06, 0x06, 0x03];
    sap_ip.extend_from_slice(&v4);
    let mut rif = vec![0x02, 0x30];
    rif.extend_from_slice(&llc_v4);
    vec![
        ("tr-snap-v4", pcap(6, std::slice::from_ref(&frame))),
        (
            "tr-snap-v6",
            pcap(6, &[tr(0x40, 0, &snap([0, 0, 0], 0x86dd, &v6))]),
        ),
        (
            "tr-snap-cisco",
            pcap(6, &[tr(0x40, 0, &snap([0, 0, 0xf8], 0x0800, &v4))]),
        ),
        (
            "tr-snap-other-oui",
            pcap(6, &[tr(0x40, 0, &snap([0, 0x80, 0xc2], 0x0800, &v4))]),
        ),
        ("tr-mac", pcap(6, &[tr(0x00, 0, &llc_v4)])),
        (
            "tr-reserved",
            pcap(6, &[tr(0x80, 0, &llc_v4), tr(0xc0, 0, &llc_v4)]),
        ),
        ("tr-routed", pcap(6, &[tr(0x40, 0x80, &rif)])),
        ("tr-i-frame", pcap(6, &[tr(0x40, 0, &i_frame)])),
        ("tr-sap-ip", pcap(6, &[tr(0x40, 0, &sap_ip)])),
        ("tr-short", pcap(6, &shorts)),
    ]
}

fn rtag() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = v4();
    let tagged = eth(0xf1c1, &r_tag(0x0800, &v4));
    let shorts: Vec<Vec<u8>> = (14..=24).map(|n| cut(&tagged, n)).collect();
    let mut vlan_tag = vec![0, 1, 0x08, 0x00];
    vlan_tag.extend_from_slice(&v4);
    vec![
        ("rtag-v4", pcap(LINK_ETHERNET, &[tagged])),
        (
            "rtag-v6",
            pcap(LINK_ETHERNET, &[eth(0xf1c1, &r_tag(0x86dd, &v6_ipip()))]),
        ),
        (
            "rtag-rtag",
            pcap(
                LINK_ETHERNET,
                &[eth(0xf1c1, &r_tag(0xf1c1, &r_tag(0x0800, &v4)))],
            ),
        ),
        (
            "rtag-vlan",
            pcap(LINK_ETHERNET, &[eth(0xf1c1, &r_tag(0x8100, &vlan_tag))]),
        ),
        (
            "vlan-rtag",
            pcap(LINK_ETHERNET, &[vlan(0xf1c1, &r_tag(0x0800, &v4))]),
        ),
        (
            "rtag-llc",
            pcap(LINK_ETHERNET, &[eth(0xf1c1, &r_tag(0x0040, &v4))]),
        ),
        ("rtag-short", pcap(LINK_ETHERNET, &shorts)),
        (
            "sll-rtag",
            pcap(LINK_SLL, &[sll(0xf1c1, &r_tag(0x0800, &v4))]),
        ),
        (
            "null-rtag",
            pcap(0, &[prefixed(&[0xc1, 0xf1, 0, 0], &r_tag(0x0800, &v4))]),
        ),
    ]
}
