//! QUIC v1/v2 Initial protection and client Initial SNI from one datagram,
//! matching tshark 4.6.9 packet-quic.c. `quic_seen.rs` decides whether a
//! datagram starts a fresh connection; this file reads it.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::quic_wire::{long_header, packets, Kind, Long};
pub use crate::quic_wire::{looks_like_quic_initial, V1, V2};
use crate::tls_sni::{hello_names, quic_varint};

const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const TAG: usize = 16;
const FRAME_PADDING: u8 = 0x00;
const FRAME_PING: u8 = 0x01;
const FRAME_CRYPTO: u8 = 0x06;

/// What one UDP datagram proves about QUIC SNI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicSni {
    /// A client Initial whose ClientHello names these servers.
    Names(Vec<String>, Option<&'static str>),
    /// A QUIC Initial fin cannot prove.
    Count(&'static str),
}

/// Packet keys for one direction of Initial protection.
pub struct InitialKeys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Client Initial keys from the first client Initial DCID (RFC 9001 5.2,
/// RFC 9369 3.3.1).
pub fn client_initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    initial_keys(version, dcid, "client in")
}

/// Server Initial keys, from the same client DCID.
pub fn server_initial_keys(version: u32, dcid: &[u8]) -> Option<InitialKeys> {
    initial_keys(version, dcid, "server in")
}

fn initial_keys(version: u32, dcid: &[u8], side: &str) -> Option<InitialKeys> {
    let (salt, prefix) = match version {
        V1 => (&SALT_V1, "quic"),
        V2 => (&SALT_V2, "quicv2"),
        _ => return None,
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut secret = [0u8; 32];
    expand_label(&initial, side, &mut secret)?;
    let secret = Hkdf::<Sha256>::from_prk(&secret).ok()?;
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&secret, &format!("{prefix} key"), &mut keys.key)?;
    expand_label(&secret, &format!("{prefix} iv"), &mut keys.iv)?;
    expand_label(&secret, &format!("{prefix} hp"), &mut keys.hp)?;
    Some(keys)
}

fn expand_label(hkdf: &Hkdf<Sha256>, label: &str, out: &mut [u8]) -> Option<()> {
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    hkdf.expand(&info, out).ok()
}

/// AES-128-ECB header protection mask for one 16-byte sample.
pub fn hp_mask(hp: &[u8; 16], sample: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(hp.into());
    let mut block = aes::Block::clone_from_slice(sample);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// AEAD nonce: `iv` XOR the packet number, left-padded.
pub fn nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut out = *iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        out[4 + i] ^= b;
    }
    out
}

/// Remove header protection and open one Initial packet, with the packet
/// number rebuilt from `max_pn` as quic_set_full_packet_number does (0 on a
/// new connection). Returns the plaintext and the full packet number.
pub(crate) fn open(
    packet: &[u8],
    h: &Long<'_>,
    keys: &InitialKeys,
    max_pn: u64,
) -> Option<(Vec<u8>, u64)> {
    let sample = packet.get(h.pn_offset + 4..h.pn_offset + 20)?;
    let mask = hp_mask(&keys.hp, sample);
    let first = h.first ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    let header_len = h.pn_offset + pn_len;
    if packet.len() < header_len + TAG + 1 {
        return None;
    }
    let mut header = packet[..header_len].to_vec();
    header[0] = first;
    let mut truncated: u64 = 0;
    for i in 0..pn_len {
        header[h.pn_offset + i] ^= mask[1 + i];
        truncated = (truncated << 8) | u64::from(header[h.pn_offset + i]);
    }
    let pn = full_pn(max_pn, truncated, 8 * pn_len as u32);
    // quic_decrypt_message writes the full number back into the AAD.
    for i in 0..pn_len {
        header[header_len - 1 - i] = (pn >> (8 * i)) as u8;
    }
    let tag_at = packet.len() - TAG;
    let mut body = packet[header_len..tag_at].to_vec();
    let cipher = Aes128Gcm::new((&keys.key).into());
    let iv = nonce(&keys.iv, pn);
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&iv),
            &header,
            &mut body,
            Tag::from_slice(&packet[tag_at..]),
        )
        .ok()?;
    Some((body, pn))
}

/// packet-quic.c quic_pkt_adjust_pkt_num.
fn full_pn(max: u64, pn: u64, bits: u32) -> u64 {
    let k = if max == u64::MAX { max } else { max + 1 };
    let u = k & !((1u64 << bits) - 1);
    let a = u | pn;
    let b = (u.wrapping_add(1u64 << bits)) | pn;
    let a1 = a.abs_diff(k);
    let b1 = b.abs_diff(k);
    if a1 < b1 {
        a
    } else {
        b
    }
}

/// SNI from a client Initial that starts a fresh connection. The caller has
/// already proved that tshark reaches `dissect_quic` with no connection.
pub fn client_initial_sni(payload: &[u8]) -> QuicSni {
    let Some(h) = long_header(payload) else {
        return QuicSni::Count("quic");
    };
    if h.kind != Kind::Initial || h.overrun {
        return QuicSni::Count("quic");
    }
    let (coalesced, unread) = packets(payload);
    if unread
        || coalesced
            .iter()
            .skip(1)
            .any(|(_, p)| p.kind == Kind::Initial)
    {
        return QuicSni::Count("quic-coalesced");
    }
    let Some(keys) = client_initial_keys(h.version, h.dcid) else {
        return QuicSni::Count("quic");
    };
    let Some((plain, _)) = open(&payload[..h.end], &h, &keys, 0) else {
        return QuicSni::Count("quic");
    };
    crypto_hello(&plain)
}

/// PADDING and PING around exactly one CRYPTO frame at offset 0 that holds
/// one whole ClientHello. Anything else is counted.
fn crypto_hello(plain: &[u8]) -> QuicSni {
    let mut offset = 0;
    let mut hello = None;
    while offset < plain.len() {
        match plain[offset] {
            FRAME_PADDING | FRAME_PING => offset += 1,
            FRAME_CRYPTO if hello.is_none() => {
                let Some((data, next)) = crypto_frame(plain, offset + 1) else {
                    return QuicSni::Count("quic-crypto");
                };
                hello = Some(data);
                offset = next;
            }
            _ => return QuicSni::Count("quic-frame"),
        }
    }
    let Some(data) = hello else {
        return QuicSni::Count("quic-crypto");
    };
    match hello_names(data) {
        Some((names, counted)) => QuicSni::Names(names, counted),
        None => QuicSni::Count("quic-crypto"),
    }
}

/// CRYPTO data at offset 0 and the offset after the frame.
fn crypto_frame(plain: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let (crypto_offset, n) = quic_varint(plain.get(at..)?)?;
    if crypto_offset != 0 {
        return None;
    }
    let at = at + n;
    let (len, n) = quic_varint(plain.get(at..)?)?;
    let start = at + n;
    let end = start.checked_add(len)?;
    Some((plain.get(start..end)?, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    /// RFC 9001 A.1 and RFC 9369 A.1 keys for DCID 8394c8f03e515708.
    #[test]
    fn initial_keys_match_rfc_vectors() {
        let v1 = client_initial_keys(V1, &DCID).unwrap();
        assert_eq!(hex(&v1.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&v1.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&v1.hp), "9f50449e04a0e810283a1e9933adedd2");
        let v2 = client_initial_keys(V2, &DCID).unwrap();
        assert_eq!(hex(&v2.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex(&v2.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex(&v2.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
        let server = server_initial_keys(V1, &DCID).unwrap();
        assert_eq!(hex(&server.key), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(hex(&server.iv), "0ac1493ca1905853b0bba03e");
        assert_eq!(hex(&server.hp), "c206b8d9b9f0f37644430b490eeaa314");
    }

    /// RFC 9001 A.2 header protection sample and mask.
    #[test]
    fn hp_mask_matches_rfc_vector() {
        let keys = client_initial_keys(V1, &DCID).unwrap();
        let sample = unhex("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(hex(&hp_mask(&keys.hp, &sample)[..5]), "437b9aec36");
    }

    #[test]
    fn full_pn_matches_quic_pkt_adjust_pkt_num() {
        assert_eq!(full_pn(0, 0xff, 8), 0xff);
        assert_eq!(full_pn(0, 0xffff_ffff, 32), 0xffff_ffff);
        assert_eq!(full_pn(300, 45, 8), 301);
        assert_eq!(full_pn(300, 200, 8), 456); // tshark only tries u and u + 2^n
    }

    #[test]
    fn draft_versions_have_no_keys() {
        assert!(client_initial_keys(0xff00_001d, &[1; 8]).is_none());
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
