//! SLL hatype cases, and the new link types in big-endian and mixed-interface files.

use crate::packets::*;

const PAYLOAD: &[u8] = b"fin-link-file\0\0";

fn udp_v4(src: [u8; 4]) -> Vec<u8> {
    ipv4(src, [10, 255, 255, 1], 17, &udp(12345, 53, PAYLOAD))
}

fn v6_ipip() -> Vec<u8> {
    ipv6(4, &udp_v4(INNER))
}

fn u16b(value: u16, big: bool) -> [u8; 2] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

fn u32b(value: u32, big: bool) -> [u8; 4] {
    if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    }
}

/// Classic pcap with a chosen magic (written in `big` order) and version.
fn pcap_with(magic: u32, big: bool, minor: u16, link: u32, frames: &[Vec<u8>]) -> Vec<u8> {
    let mut file = Vec::from(u32b(magic, big));
    file.extend_from_slice(&u16b(2, big));
    file.extend_from_slice(&u16b(minor, big));
    file.extend_from_slice(&[0; 8]);
    file.extend_from_slice(&u32b(65535, big));
    file.extend_from_slice(&u32b(link, big));
    for frame in frames {
        file.extend_from_slice(&[0; 8]);
        let len = frame.len() as u32;
        file.extend_from_slice(&u32b(len, big));
        file.extend_from_slice(&u32b(len, big));
        file.extend_from_slice(frame);
    }
    file
}

fn block(kind: u32, body: &[u8], big: bool) -> Vec<u8> {
    let total = (12 + body.len()) as u32;
    let mut out = Vec::from(u32b(kind, big));
    out.extend_from_slice(&u32b(total, big));
    out.extend_from_slice(body);
    out.extend_from_slice(&u32b(total, big));
    out
}

/// pcapng with one IDB per link type and EPBs `(interface, frame)`.
fn pcapng_with(big: bool, links: &[u16], frames: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut shb = Vec::from(u32b(0x1A2B_3C4D, big));
    shb.extend_from_slice(&u16b(1, big));
    shb.extend_from_slice(&u16b(0, big));
    shb.extend_from_slice(&[0xff; 8]);
    let mut file = block(0x0A0D_0D0A, &shb, big);
    for link in links {
        let mut idb = Vec::from(u16b(*link, big));
        idb.extend_from_slice(&[0, 0]);
        idb.extend_from_slice(&u32b(65535, big));
        file.extend(block(1, &idb, big));
    }
    for (interface, frame) in frames {
        let mut epb = Vec::from(u32b(*interface, big));
        epb.extend_from_slice(&[0; 8]);
        epb.extend_from_slice(&u32b(frame.len() as u32, big));
        epb.extend_from_slice(&u32b(frame.len() as u32, big));
        epb.extend_from_slice(frame);
        while epb.len() % 4 != 0 {
            epb.push(0);
        }
        file.extend(block(6, &epb, big));
    }
    file
}

fn sll_hatype(hatype: u16, proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0, 0];
    frame.extend_from_slice(&hatype.to_be_bytes());
    frame.extend_from_slice(&[0, 6, 2, 0, 0, 0, 0, 1, 0, 0]);
    frame.extend_from_slice(&proto.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn sll2_hatype(hatype: u16, proto: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::from(proto.to_be_bytes());
    frame.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&hatype.to_be_bytes());
    frame.extend_from_slice(&[0, 6, 2, 0, 0, 0, 0, 1, 0, 0]);
    frame.extend_from_slice(payload);
    frame
}

fn prefixed(prefix: &[u8], ip: &[u8]) -> Vec<u8> {
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(ip);
    frame
}

pub fn cases() -> Vec<(&'static str, Vec<u8>)> {
    let mut out = sll_hatypes();
    out.extend(files());
    out
}

fn sll_hatypes() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = udp_v4(OUTER);
    let mut vlan_v4 = vec![0, 1, 0x08, 0x00];
    vlan_v4.extend_from_slice(&v4);
    let mut rtag_v4 = vec![0, 0, 0, 1, 0x08, 0x00];
    rtag_v4.extend_from_slice(&v4);
    let teb = eth(0x0800, &v4);
    let protos: [(u16, &[u8]); 7] = [
        (0x0800, &v4),
        (0x86dd, &v6_ipip()),
        (0x6558, &teb),
        (0x8100, &vlan_v4),
        (0xf1c1, &rtag_v4),
        (0x8847, &v4),
        (0x0004, &v4),
    ];
    let mut v1 = Vec::new();
    let mut v2 = Vec::new();
    for hatype in [1u16, 770, 778, 803, 823, 824] {
        for (proto, payload) in protos {
            v1.push(sll_hatype(hatype, proto, payload));
            v2.push(sll2_hatype(hatype, proto, payload));
        }
    }
    let netlink = sll_hatype(824, 0x0800, &v4);
    let netlink2 = sll2_hatype(824, 0x0800, &v4);
    let short: Vec<Vec<u8>> = (1..=18).map(|n| cut(&netlink, n)).collect();
    let short2: Vec<Vec<u8>> = (1..=22).map(|n| cut(&netlink2, n)).collect();
    vec![
        ("sll-hatypes", pcap(LINK_SLL, &v1)),
        ("sll2-hatypes", pcap(LINK_SLL2, &v2)),
        ("sll-netlink-short", pcap(LINK_SLL, &short)),
        ("sll2-netlink-short", pcap(LINK_SLL2, &short2)),
    ]
}

fn files() -> Vec<(&'static str, Vec<u8>)> {
    let v4 = udp_v4(OUTER);
    let null_le = prefixed(&[2, 0, 0, 0], &v4);
    let null_be = prefixed(&[0, 0, 0, 2], &v4);
    let loop_be = prefixed(&[0, 0, 0, 2], &udp_v4(INNER));
    let mut tr = vec![
        0x10, 0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 1,
    ];
    tr.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
    tr.extend_from_slice(&udp_v4(EMBED));
    let nulls = vec![null_le.clone(), null_be.clone()];
    let mixed: Vec<(u32, Vec<u8>)> = vec![
        (0, null_le.clone()),
        (1, udp_v4(EMBED)),
        (2, v6_ipip()),
        (3, prefixed(&[0; 10], &udp_v4(INNER))),
        (4, loop_be.clone()),
        (5, tr.clone()),
        (6, eth(0x0800, &v4)),
        (7, sll2_hatype(778, 0x0800, &v4)),
        (0, null_be.clone()),
    ];
    let links = [0u16, 228, 229, 101, 108, 6, 1, 276];
    vec![
        ("null-pcap-be", pcap_with(0xa1b2_c3d4, true, 4, 0, &nulls)),
        (
            "null-pcap-nsec-be",
            pcap_with(0xa1b2_3c4d, true, 4, 0, &nulls),
        ),
        (
            "loop-pcap-be",
            pcap_with(0xa1b2_c3d4, true, 4, 108, &[loop_be]),
        ),
        (
            "null-pcapng-le",
            pcapng_with(false, &[0], &[(0, null_le.clone()), (0, null_be.clone())]),
        ),
        (
            "null-pcapng-be",
            pcapng_with(true, &[0], &[(0, null_le), (0, null_be)]),
        ),
        ("mixed-pcapng-le", pcapng_with(false, &links, &mixed)),
        ("mixed-pcapng-be", pcapng_with(true, &links, &mixed)),
        (
            "token-ring-nsec-2-2",
            pcap_with(0xa1b2_3c4d, false, 2, 6, std::slice::from_ref(&tr)),
        ),
        (
            "token-ring-usec-2-3",
            pcap_with(0xa1b2_c3d4, false, 3, 6, std::slice::from_ref(&tr)),
        ),
        ("token-ring-be", pcap_with(0xa1b2_c3d4, true, 4, 6, &[tr])),
    ]
}
