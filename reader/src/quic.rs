//! QUIC v1/v2 client Initial SNI from one datagram, matching tshark 4.6.9
//! packet-quic.c. Only a fresh connection is proved: the first datagram on
//! its UDP conversation, with a DCID no earlier long header used.

use std::collections::HashSet;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes128;
use aes_gcm::aead::AeadInPlace;
use aes_gcm::{Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::ip_src::{FlowHost, TcpFlow};
use crate::tls_sni::{hello_names, quic_varint};

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
const MAX_CID: usize = 20;
/// ATSC 3.0 LLS, whose SLT feeds the ALC heuristic.
const LLS_PORT: u16 = 4937;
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
    let (salt, prefix) = match version {
        V1 => (&SALT_V1, "quic"),
        V2 => (&SALT_V2, "quicv2"),
        _ => return None,
    };
    let initial = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client = [0u8; 32];
    expand_label(&initial, "client in", &mut client)?;
    let secret = Hkdf::<Sha256>::from_prk(&client).ok()?;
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

/// One long header up to the packet number. Lengths are checked against `bytes`.
struct Long<'a> {
    first: u8,
    version: u32,
    dcid: &'a [u8],
    pn_offset: usize,
    /// End of this packet: `pn_offset` plus the Length field.
    end: usize,
}

fn long_header(bytes: &[u8]) -> Option<Long<'_>> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?);
    let dcid_len = *bytes.get(5)? as usize;
    let dcid = bytes.get(6..6 + dcid_len)?;
    let scid_at = 6 + dcid_len;
    let scid_len = *bytes.get(scid_at)? as usize;
    let mut offset = scid_at + 1 + scid_len;
    bytes.get(..offset)?;
    let (token, n) = quic_varint(bytes.get(offset..)?)?;
    offset = offset.checked_add(n)?.checked_add(token)?;
    let (len, n) = quic_varint(bytes.get(offset..)?)?;
    let pn_offset = offset.checked_add(n)?;
    let end = pn_offset.checked_add(len)?;
    Some(Long {
        first,
        version,
        dcid,
        pn_offset,
        end,
    })
}

fn is_initial(first: u8, version: u32) -> bool {
    let ty = (first >> 4) & 0x03;
    match version {
        V1 => ty == 0,
        V2 => ty == 1,
        _ => false,
    }
}

/// Every DCID and SCID in the coalesced long headers of one datagram.
fn cids(mut bytes: &[u8], out: &mut Vec<Vec<u8>>) {
    while let Some(&first) = bytes.first() {
        if first & 0x80 == 0 || bytes.len() < 7 {
            return;
        }
        let dcid_len = bytes[5] as usize;
        if let Some(dcid) = bytes.get(6..6 + dcid_len) {
            out.push(dcid.to_vec());
        }
        let scid_at = 6 + dcid_len;
        let Some(&scid_len) = bytes.get(scid_at) else {
            return;
        };
        if let Some(scid) = bytes.get(scid_at + 1..scid_at + 1 + scid_len as usize) {
            out.push(scid.to_vec());
        }
        match long_header(bytes) {
            Some(h) if h.end < bytes.len() => bytes = &bytes[h.end..],
            _ => return,
        }
    }
}

/// Connection state tshark 4.6.9 keeps across datagrams, as a superset.
#[derive(Default)]
pub(crate) struct QuicSeen {
    /// UDP conversations already carrying a datagram.
    flows: HashSet<TcpFlow>,
    /// UDP conversations that `dissect_quic_heur` claimed on a fresh Initial.
    quic_flows: HashSet<TcpFlow>,
    /// Host pairs with any other UDP, an IP fragment, or an ICMP quote. A
    /// wildcard conversation such as a TFTP request's may cover a later flow.
    tainted: HashSet<(FlowHost, FlowHost)>,
    /// Endpoints of any other UDP. Wildcard conversations (TFTP, SNMP,
    /// L2TP, and others) keep one endpoint of the packet that made them.
    ends: HashSet<(FlowHost, u16)>,
    /// Every CID seen in a long header.
    cids: HashSet<Vec<u8>>,
    /// tshark may hold state fin cannot see: ATSC LLS tables (udp 4937) that
    /// let ALC claim any address, or IP fin does not walk.
    blind: bool,
}

fn pair(a: FlowHost, b: FlowHost) -> (FlowHost, FlowHost) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

impl QuicSeen {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn taint_hosts(&mut self, a: FlowHost, b: FlowHost) {
        self.tainted.insert(pair(a, b));
    }

    pub(crate) fn blind(&mut self) {
        self.blind = true;
    }

    /// Record this datagram and say whether it may start a fresh QUIC
    /// connection: a new conversation between untainted hosts, and a DCID
    /// no earlier long header used.
    pub(crate) fn fresh(&mut self, flow: Option<TcpFlow>, payload: &[u8]) -> bool {
        let new_flow = match flow {
            Some(f) => {
                if f.sport == LLS_PORT || f.dport == LLS_PORT {
                    self.blind = true;
                }
                self.flows.insert(f)
                    && !self.blind
                    && !self.tainted.contains(&pair(f.src, f.dst))
                    && !self.ends.contains(&(f.src, f.sport))
                    && !self.ends.contains(&(f.dst, f.dport))
            }
            None => false,
        };
        let new_dcid = long_header(payload)
            .map(|h| !h.dcid.is_empty() && !self.cids.contains(h.dcid))
            .unwrap_or(false);
        let mut seen = Vec::new();
        cids(payload, &mut seen);
        self.cids.extend(seen);
        new_flow && new_dcid
    }

    /// `dissect_quic_heur` claimed this flow and set QUIC as its dissector.
    pub(crate) fn claim(&mut self, flow: TcpFlow) {
        self.quic_flows.insert(flow);
    }

    /// Any UDP datagram not on a claimed QUIC flow taints its host pair.
    pub(crate) fn after(&mut self, flow: Option<TcpFlow>) {
        if let Some(f) = flow {
            if !self.quic_flows.contains(&f) {
                self.taint_flow(f);
            }
        }
    }

    pub(crate) fn taint_flow(&mut self, f: TcpFlow) {
        if f.sport == LLS_PORT || f.dport == LLS_PORT {
            self.blind = true;
        }
        self.taint_hosts(f.src, f.dst);
        self.ends.insert((f.src, f.sport));
        self.ends.insert((f.dst, f.dport));
    }
}

/// SNI from a client Initial that starts a fresh connection. The caller has
/// already proved that tshark reaches `dissect_quic` with no connection.
pub fn client_initial_sni(payload: &[u8]) -> QuicSni {
    let Some(h) = long_header(payload) else {
        return QuicSni::Count("quic");
    };
    if !is_initial(h.first, h.version) || h.dcid.len() > MAX_CID || h.end > payload.len() {
        return QuicSni::Count("quic");
    }
    if rest_has_initial(&payload[h.end..], h.dcid) {
        return QuicSni::Count("quic-coalesced");
    }
    let Some(plain) = decrypt(&payload[..h.end], &h) else {
        return QuicSni::Count("quic");
    };
    crypto_hello(&plain)
}

/// A later coalesced Initial on the same DCID could carry more CRYPTO.
fn rest_has_initial(rest: &[u8], dcid: &[u8]) -> bool {
    let mut bytes = rest;
    while !bytes.is_empty() {
        let Some(h) = long_header(bytes) else {
            return bytes[0] & 0x80 != 0;
        };
        if h.dcid != dcid {
            return false;
        }
        if is_initial(h.first, h.version) || h.version != V1 && h.version != V2 {
            return true;
        }
        if h.end >= bytes.len() {
            return false;
        }
        bytes = &bytes[h.end..];
    }
    false
}

fn decrypt(packet: &[u8], h: &Long<'_>) -> Option<Vec<u8>> {
    let keys = client_initial_keys(h.version, h.dcid)?;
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
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[h.pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[h.pn_offset + i]);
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
    Some(body)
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

    /// RFC 9001 A.1 and RFC 9369 A.1 client keys for DCID 8394c8f03e515708.
    #[test]
    fn client_keys_match_rfc_vectors() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let v1 = client_initial_keys(V1, &dcid).unwrap();
        assert_eq!(hex(&v1.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&v1.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&v1.hp), "9f50449e04a0e810283a1e9933adedd2");
        let v2 = client_initial_keys(V2, &dcid).unwrap();
        assert_eq!(hex(&v2.key), "8b1a0bc121284290a29e0971b5cd045d");
        assert_eq!(hex(&v2.iv), "91f73e2351d8fa91660e909f");
        assert_eq!(hex(&v2.hp), "45b95e15235d6f45a6b19cbcb0294ba9");
    }

    /// RFC 9001 A.2 header protection sample and mask.
    #[test]
    fn hp_mask_matches_rfc_vector() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = client_initial_keys(V1, &dcid).unwrap();
        let sample = unhex("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(hex(&hp_mask(&keys.hp, &sample)[..5]), "437b9aec36");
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
