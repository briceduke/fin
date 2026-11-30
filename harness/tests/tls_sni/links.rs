//! TLS and QUIC server names over Raw IP, Null/Loopback, Token Ring, and R-TAG.

use crate::packets::*;
use crate::quic::{crypto, hello_msg, Initial};

fn prefixed(prefix: &[u8], ip: &[u8]) -> Vec<u8> {
    let mut frame = prefix.to_vec();
    frame.extend_from_slice(ip);
    frame
}

fn token_ring_snap(ip: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x10, 0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    frame.extend_from_slice(&[0, 0, 0, 0, 0, 1]);
    frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0, 0x08, 0x00]);
    frame.extend_from_slice(ip);
    frame
}

pub fn link_cases() -> Vec<(&'static str, Vec<u8>)> {
    let hello = client_hello(Some("link.example.com"));
    let v4 = ipv4(OUTER, 6, &tcp(50000, 443, &hello));
    let v6 = ipv6(6, &tcp(50000, 443, &hello));
    let quic = Initial::new(crypto(0, &hello_msg(Some("quic.link.example")))).seal();
    let quic_v4 = ipv4(OUTER, 17, &udp(50000, 443, &quic));
    let mut tag = vec![0, 0, 0, 1, 0x08, 0x00];
    tag.extend_from_slice(&v4);
    let ppp_then_quic = vec![prefixed(&[0xff, 0x03, 0x00, 0x21], &v4), quic_v4.clone()];
    let mut sll_gre = vec![0, 0, 0x03, 0x0a, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x08, 0x00];
    sll_gre.extend_from_slice(&v4);
    let mut sll_gre_vlan = vec![0, 0, 0x03, 0x0a, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0, 0x81, 0x00];
    sll_gre_vlan.extend_from_slice(&[0, 1, 0x08, 0x00]);
    sll_gre_vlan.extend_from_slice(&v4);
    vec![
        ("sni-sll-ipgre", pcap(LINK_SLL, &[sll_gre, sll_gre_vlan])),
        ("sni-raw4", pcap(228, std::slice::from_ref(&v4))),
        ("sni-raw6", pcap(229, std::slice::from_ref(&v6))),
        ("sni-raw", pcap(101, &[v4.clone(), v6.clone()])),
        ("sni-raw-zeros", pcap(101, &[prefixed(&[0; 10], &v4)])),
        ("sni-null", pcap(0, &[prefixed(&[2, 0, 0, 0], &v4)])),
        ("sni-null-v6", pcap(0, &[prefixed(&[30, 0, 0, 0], &v6)])),
        ("sni-loop", pcap(108, &[prefixed(&[0, 0, 0, 2], &v4)])),
        ("sni-token-ring", pcap(6, &[token_ring_snap(&v4)])),
        ("sni-rtag", pcap(LINK_ETHERNET, &[eth(0xf1c1, &tag)])),
        ("sni-pcapng-raw4", pcapng(228, &[v4])),
        ("quic-raw4", pcap(228, std::slice::from_ref(&quic_v4))),
        ("quic-null", pcap(0, &[prefixed(&[2, 0, 0, 0], &quic_v4)])),
        ("quic-after-ppp", pcap(101, &ppp_then_quic)),
    ]
}
