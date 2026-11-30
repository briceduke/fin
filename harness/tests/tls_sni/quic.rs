//! Encrypted QUIC client Initials for the SNI oracle. Sealing is written
//! here, apart from the reader's decrypt path; only RFC-checked key
//! derivation is shared.

use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use reader::quic::{client_initial_keys, hp_mask, nonce, server_initial_keys};

use crate::packets::*;

pub const V1: u32 = 1;
pub const V2: u32 = 0x6b33_43cf;
pub const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
pub const SCID: [u8; 4] = [0xaa, 0xbb, 0xcc, 0xdd];

/// One client Initial. `frames` is padded with PADDING to a 1200-byte datagram.
pub struct Initial<'a> {
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub pn: u32,
    pub pn_len: usize,
    pub frames: Vec<u8>,
    /// Seal as the server, with keys from this client DCID.
    pub server_of: Option<&'a [u8]>,
    /// Client keys from this DCID instead of `dcid`, as on a later Initial
    /// sent to the server's CID.
    pub key_dcid: Option<&'a [u8]>,
}

impl<'a> Initial<'a> {
    pub fn new(frames: Vec<u8>) -> Self {
        Self {
            version: V1,
            dcid: &DCID,
            scid: &SCID,
            pn: 0,
            pn_len: 1,
            frames,
            server_of: None,
            key_dcid: None,
        }
    }

    pub fn seal(&self) -> Vec<u8> {
        let ty = if self.version == V2 { 1 } else { 0 };
        self.seal_first(0xc0 | (ty << 4) | (self.pn_len as u8 - 1))
    }

    /// Seal with a chosen unprotected first byte. Header protection still
    /// covers only the low nibble, so a cleared fixed bit stays visible.
    pub fn seal_first(&self, first: u8) -> Vec<u8> {
        let keys = match self.server_of {
            Some(dcid) => server_initial_keys(self.version, dcid),
            None => client_initial_keys(self.version, self.key_dcid.unwrap_or(self.dcid)),
        }
        .unwrap();
        let mut header = vec![first];
        header.extend_from_slice(&self.version.to_be_bytes());
        header.push(self.dcid.len() as u8);
        header.extend_from_slice(self.dcid);
        header.push(self.scid.len() as u8);
        header.extend_from_slice(self.scid);
        header.push(0); // token length
        let fixed = header.len() + 2 + self.pn_len + 16;
        let mut plain = self.frames.clone();
        if fixed + plain.len() < 1200 {
            plain.resize(1200 - fixed, 0);
        }
        let len = self.pn_len + plain.len() + 16;
        header.extend_from_slice(&[0x40 | (len >> 8) as u8, len as u8]);
        let pn_offset = header.len();
        header.extend_from_slice(&self.pn.to_be_bytes()[4 - self.pn_len..]);
        let cipher = Aes128Gcm::new((&keys.key).into());
        let iv = nonce(&keys.iv, u64::from(self.pn));
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), &header, &mut plain)
            .unwrap();
        let mut packet = header;
        packet.extend_from_slice(&plain);
        packet.extend_from_slice(&tag);
        let mask = hp_mask(&keys.hp, &packet[pn_offset + 4..pn_offset + 20]);
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..self.pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }
}

/// CRYPTO frame with a two-byte length.
pub fn crypto(offset: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x06, 0x40 | (offset >> 8) as u8, offset as u8];
    out.extend_from_slice(&[0x40 | (data.len() >> 8) as u8, data.len() as u8]);
    out.extend_from_slice(data);
    out
}

/// ClientHello handshake message, without the TLS record header.
pub fn hello_msg(sni: Option<&str>) -> Vec<u8> {
    client_hello_exts(sni, &[(57, &[0x01, 0x02, 0x47, 0xd0])])[5..].to_vec()
}

fn udp_frame(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    eth_ipv4_udp(OUTER, sport, dport, payload)
}

fn one(payload: &[u8]) -> Vec<u8> {
    pcap(LINK_ETHERNET, &[udp_frame(50000, 443, payload)])
}

pub fn quic_cases() -> Vec<(&'static str, Vec<u8>)> {
    let hello = hello_msg(Some("quic.example.com"));
    let plain = Initial::new(crypto(0, &hello)).seal();
    let mid = hello.len() / 2;
    let (head, tail) = hello.split_at(mid);
    let mut split = crypto(0, head);
    split.extend(crypto(mid as u16, tail));
    let mut shuffled = crypto(mid as u16, tail);
    shuffled.extend(crypto(0, head));
    let mut ping_first = vec![0x01, 0x00, 0x00];
    ping_first.extend(crypto(0, &hello));
    let mut ack = vec![0x02, 0x00, 0x00, 0x00, 0x00];
    ack.extend(crypto(0, &hello));
    let mut bad_tag = plain.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 1;
    let mut coalesced = plain.clone();
    coalesced.extend(
        Initial {
            pn: 1,
            ..Initial::new(crypto(
                hello.len() as u16,
                &hello_msg(Some("second.example")),
            ))
        }
        .seal(),
    );
    let mut trailing = plain.clone();
    trailing.extend_from_slice(&[0x5a; 40]);
    let v6 = eth(0x86dd, &ipv6(17, &udp(50000, 443, &plain)));
    let mut dplay_dcid = [0x33u8; 18];
    dplay_dcid[14..18].copy_from_slice(b"play");
    vec![
        ("quic-v1-sni", one(&plain)),
        (
            "quic-v2-sni",
            one(&Initial {
                version: V2,
                ..Initial::new(crypto(0, &hello))
            }
            .seal()),
        ),
        (
            "quic-v1-fixed-bit-clear",
            one(&Initial::new(crypto(0, &hello)).seal_first(0x80)),
        ),
        (
            "quic-v2-fixed-bit-clear",
            one(&Initial {
                version: V2,
                ..Initial::new(crypto(0, &hello))
            }
            .seal_first(0x90)),
        ),
        (
            "quic-no-sni",
            one(&Initial::new(crypto(0, &hello_msg(None))).seal()),
        ),
        (
            "quic-pn-len-4",
            one(&Initial {
                pn: 0x0102_0304,
                pn_len: 4,
                ..Initial::new(crypto(0, &hello))
            }
            .seal()),
        ),
        (
            "quic-dcid-20-no-scid",
            one(&Initial {
                dcid: &[7; 20],
                scid: &[],
                ..Initial::new(crypto(0, &hello))
            }
            .seal()),
        ),
        ("quic-split-crypto", one(&Initial::new(split).seal())),
        ("quic-shuffled-crypto", one(&Initial::new(shuffled).seal())),
        (
            "quic-crypto-offset",
            one(&Initial::new(crypto(5, &hello)).seal()),
        ),
        (
            "quic-truncated-hello",
            one(&Initial::new(crypto(0, &hello[..hello.len() - 10])).seal()),
        ),
        ("quic-ping-first", one(&Initial::new(ping_first).seal())),
        ("quic-ack", one(&Initial::new(ack).seal())),
        ("quic-bad-tag", one(&bad_tag)),
        ("quic-coalesced-initial", one(&coalesced)),
        ("quic-trailing-junk", one(&trailing)),
        ("quic-ipv6", pcap(LINK_ETHERNET, &[v6])),
        (
            "quic-port-4433",
            pcap(LINK_ETHERNET, &[udp_frame(50000, 4433, &plain)]),
        ),
        (
            "quic-client-port-53",
            pcap(LINK_ETHERNET, &[udp_frame(53, 443, &plain)]),
        ),
        (
            "quic-retransmit",
            pcap(
                LINK_ETHERNET,
                &[udp_frame(50000, 443, &plain), udp_frame(50000, 443, &plain)],
            ),
        ),
        (
            "quic-after-other-udp",
            pcap(
                LINK_ETHERNET,
                &[
                    udp_frame(50000, 443, b"hello there"),
                    udp_frame(50000, 443, &plain),
                ],
            ),
        ),
        (
            "quic-two-connections",
            pcap(
                LINK_ETHERNET,
                &[
                    udp_frame(50000, 443, &plain),
                    udp_frame(
                        50001,
                        443,
                        &Initial {
                            dcid: &[9; 8],
                            ..Initial::new(crypto(0, &hello_msg(Some("b.example"))))
                        }
                        .seal(),
                    ),
                ],
            ),
        ),
        (
            "quic-dplay-dcid",
            one(&Initial {
                dcid: &dplay_dcid,
                ..Initial::new(crypto(0, &hello))
            }
            .seal()),
        ),
        (
            "quic-lbtru-ports",
            pcap(LINK_ETHERNET, &[udp_frame(14385, 14370, &plain)]),
        ),
        (
            "quic-after-lls",
            pcap(
                LINK_ETHERNET,
                &[
                    eth(
                        0x0800,
                        &ipv4_to(
                            [10, 9, 9, 9],
                            [224, 0, 23, 60],
                            17,
                            &udp(4937, 4937, b"lls"),
                        ),
                    ),
                    udp_frame(50000, 443, &plain),
                ],
            ),
        ),
        (
            "quic-after-tftp-rrq",
            pcap(
                LINK_ETHERNET,
                &[
                    udp_frame(50000, 69, b"\x00\x01file\x00octet\x00"),
                    udp_frame(50000, 443, &plain),
                ],
            ),
        ),
        (
            "quic-reused-dcid",
            pcap(
                LINK_ETHERNET,
                &[udp_frame(50000, 443, &plain), udp_frame(50001, 443, &plain)],
            ),
        ),
    ]
}

/// Cases fin proves without a count. The oracle alone would pass if fin
/// counted them all.
pub const PROVED: &[&str] = &[
    "quic-v1-sni",
    "quic-v2-sni",
    "quic-v1-fixed-bit-clear",
    "quic-v2-fixed-bit-clear",
    "quic-no-sni",
    "quic-pn-len-4",
    "quic-dcid-20-no-scid",
    "quic-ping-first",
    "quic-trailing-junk",
    "quic-ipv6",
    "quic-port-4433",
    "quic-two-connections",
];
