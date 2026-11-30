//! http.host over Raw IP, Null/Loopback, Token Ring, and R-TAG.

use crate::packets::*;

fn prefixed(prefix: &[u8], ip: &[u8]) -> Vec<u8> {
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(ip);
    frame
}

pub fn link_cases() -> Vec<(&'static str, Vec<u8>)> {
    let req = get("link.example.com");
    let v4 = ipv4(OUTER, 6, &tcp(50000, 80, &req));
    let v6 = ipv6(6, &tcp(50000, 80, &req));
    let mut tr = vec![
        0x10, 0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 1,
    ];
    tr.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
    tr.extend_from_slice(&v4);
    let mut tag = vec![0, 0, 0, 1, 0x08, 0x00];
    tag.extend_from_slice(&v4);
    vec![
        ("host-raw4", pcap(228, std::slice::from_ref(&v4))),
        ("host-raw6", pcap(229, std::slice::from_ref(&v6))),
        ("host-raw", pcap(101, std::slice::from_ref(&v4))),
        ("host-null", pcap(0, &[prefixed(&[2, 0, 0, 0], &v4)])),
        ("host-null-v6", pcap(0, &[prefixed(&[24, 0, 0, 0], &v6)])),
        ("host-loop", pcap(108, &[prefixed(&[0, 0, 0, 2], &v4)])),
        ("host-token-ring", pcap(6, &[tr])),
        ("host-rtag", pcap(LINK_ETHERNET, &[eth(0xf1c1, &tag)])),
    ]
}
