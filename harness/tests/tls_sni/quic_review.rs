//! QUIC cases from the PR 23 review: state tshark 4.6.9 learns from places
//! the first cut of fin did not read. fin must count every one of these.

use crate::packets::*;
use crate::quic::{crypto, hello_msg, Initial, DCID, SCID, V1};

const H1: [u8; 4] = [10, 0, 0, 1];
const H2: [u8; 4] = [10, 255, 255, 1];
const H3: [u8; 4] = [10, 0, 0, 3];
const H4: [u8; 4] = [10, 255, 255, 4];
const X: [u8; 8] = [0x58; 8];

fn udp4(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, p: &[u8]) -> Vec<u8> {
    eth(0x0800, &ipv4_to(src, dst, 17, &udp(sport, dport, p)))
}

fn file(frames: &[Vec<u8>]) -> Vec<u8> {
    pcap(LINK_ETHERNET, frames)
}

/// NEW_CONNECTION_ID with sequence 1, retire 0, and a reset token.
fn new_cid(cid: &[u8]) -> Vec<u8> {
    let mut f = vec![0x18, 0x01, 0x00, cid.len() as u8];
    f.extend_from_slice(cid);
    f.extend_from_slice(&[0x77; 16]);
    f
}

fn preferred_address(cid: &[u8]) -> Vec<u8> {
    let mut v = vec![1, 2, 3, 4, 0x01, 0xbb];
    v.extend_from_slice(&[0; 18]);
    v.push(cid.len() as u8);
    v.extend_from_slice(cid);
    v.extend_from_slice(&[0x66; 16]);
    let mut tp = vec![0x0d, v.len() as u8];
    tp.extend_from_slice(&v);
    tp
}

/// A Handshake (`first` 0xe0) or 0-RTT (0xd0) packet with filler.
fn long(first: u8, dcid: &[u8], scid: &[u8], body: usize) -> Vec<u8> {
    let mut p = vec![first];
    p.extend_from_slice(&V1.to_be_bytes());
    p.push(dcid.len() as u8);
    p.extend_from_slice(dcid);
    p.push(scid.len() as u8);
    p.extend_from_slice(scid);
    p.extend_from_slice(&[0x40 | (body >> 8) as u8, body as u8]);
    p.extend(std::iter::repeat_n(0x11, body));
    p
}

pub fn quic_review_cases() -> Vec<(&'static str, Vec<u8>)> {
    let hello_a = hello_msg(Some("a.example"));
    let hello_b = hello_msg(Some("b.example"));
    let init_a = Initial::new(crypto(0, &hello_a)).seal();
    let init_x = Initial {
        dcid: &X,
        scid: &[0x99; 4],
        ..Initial::new(crypto(0, &hello_b))
    }
    .seal();
    let init_s = Initial {
        dcid: &SCID,
        scid: &[0x98; 4],
        ..Initial::new(crypto(0, &hello_b))
    }
    .seal();
    let then_x = |first: Vec<u8>| file(&[first, udp4(H3, H4, 50001, 443, &init_x)]);
    let then_s = |first: Vec<u8>| file(&[first, udp4(H3, H4, 50001, 443, &init_s)]);

    let pa = client_hello_exts(Some("a.example"), &[(57, &preferred_address(&X))])[5..].to_vec();
    let mut nci = crypto(0, &hello_a);
    nci.extend(new_cid(&X));
    let server_nci = Initial {
        dcid: &SCID,
        scid: &[0x5a; 8],
        server_of: Some(&DCID),
        ..Initial::new(new_cid(&X))
    }
    .seal();

    let inner = ipv4_to(H1, H2, 17, &udp(50000, 443, &init_a));
    let mut gre = vec![0x00, 0x00, 0x08, 0x00];
    gre.extend(&inner);
    let mut mpls = vec![0x00, 0x01, 0x01, 0x40];
    mpls.extend(&inner);
    let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend(&inner);
    let dgram = udp(50000, 443, &init_a);
    let (f1, f2) = dgram.split_at(800);
    let frag = |off8: u16, more: bool, p: &[u8]| {
        let mut ip = ipv4_to(H1, H2, 17, p);
        ip[4..6].copy_from_slice(&7u16.to_be_bytes());
        ip[6..8].copy_from_slice(&(off8 | if more { 0x2000 } else { 0 }).to_be_bytes());
        eth(0x0800, &ip)
    };

    let init_b2 = Initial {
        pn: 1,
        ..Initial::new(crypto(hello_a.len() as u16, &hello_b))
    }
    .seal();
    let coalesced = |mid: Vec<u8>| {
        let mut d = init_a.clone();
        d.extend(mid);
        d.extend(&init_b2);
        file(&[udp4(H1, H2, 50000, 443, &d)])
    };
    let z = [0x5a; 8];
    let b_after = Initial {
        dcid: &z,
        key_dcid: Some(&DCID),
        pn: 1,
        ..Initial::new(crypto(hello_a.len() as u16, &hello_b))
    }
    .seal();
    let mut two_hs = long(0xe0, &z, &SCID, 30);
    two_hs.extend(long(0xe0, &z, &SCID, 30));
    two_hs.extend(&b_after);

    let mut tp_over = vec![0x01, 0x40, 0xff];
    tp_over.extend_from_slice(&[0x40]);
    let throw_then_sni =
        client_hello_exts(None, &[(57, &tp_over), (0, &sni_ext("c.example"))])[5..].to_vec();

    vec![
        (
            "quic-preferred-address-cid",
            then_x(udp4(
                H1,
                H2,
                50000,
                443,
                &Initial::new(crypto(0, &pa)).seal(),
            )),
        ),
        (
            "quic-new-connection-id",
            then_x(udp4(H1, H2, 50000, 443, &Initial::new(nci).seal())),
        ),
        (
            "quic-server-new-connection-id",
            file(&[
                udp4(H1, H2, 50000, 443, &init_a),
                udp4(H2, H1, 443, 50000, &server_nci),
                udp4(H3, H4, 50001, 443, &init_x),
            ]),
        ),
        (
            "quic-gre-scid",
            then_s(eth(
                0x0800,
                &ipv4_to([192, 168, 0, 1], [192, 168, 0, 2], 47, &gre),
            )),
        ),
        ("quic-mpls-scid", then_s(eth(0x8847, &mpls))),
        (
            "quic-icmp-scid",
            then_s(eth(0x0800, &ipv4_to([10, 1, 1, 1], H1, 1, &icmp))),
        ),
        (
            "quic-fragment-scid",
            file(&[
                frag(0, true, f1),
                frag(100, false, f2),
                udp4(H3, H4, 50001, 443, &init_s),
            ]),
        ),
        (
            "quic-coalesced-handshake-initial",
            coalesced(long(0xe0, &DCID, &SCID, 40)),
        ),
        (
            "quic-coalesced-0rtt-initial",
            coalesced(long(0xd0, &DCID, &SCID, 40)),
        ),
        (
            "quic-two-handshakes-then-initial",
            file(&[
                udp4(H1, H2, 50000, 443, &init_a),
                udp4(H2, H1, 443, 50000, &long(0xe0, &SCID, &z, 40)),
                udp4(H1, H2, 50000, 443, &two_hs),
            ]),
        ),
        (
            "quic-tp-throw-before-sni",
            file(&[udp4(
                H1,
                H2,
                50000,
                443,
                &Initial::new(crypto(0, &throw_then_sni)).seal(),
            )]),
        ),
        ("quic-snaplen-cut", snaplen_cut(&init_a, 60)),
    ]
}

/// SNI extension data for one host name.
fn sni_ext(host: &str) -> Vec<u8> {
    let h = host.as_bytes();
    let mut v = ((h.len() + 3) as u16).to_be_bytes().to_vec();
    v.push(0);
    v.extend_from_slice(&(h.len() as u16).to_be_bytes());
    v.extend_from_slice(h);
    v
}

/// One frame whose pcap record keeps the original length but drops the
/// last `cut` bytes.
fn snaplen_cut(payload: &[u8], cut: usize) -> Vec<u8> {
    let frame = udp4(H1, H2, 50000, 443, payload);
    let mut out = file(std::slice::from_ref(&frame));
    let rec = out.len() - frame.len() - 16;
    let incl = (frame.len() - cut) as u32;
    out[rec + 8..rec + 12].copy_from_slice(&incl.to_le_bytes());
    out.truncate(out.len() - cut);
    out
}
