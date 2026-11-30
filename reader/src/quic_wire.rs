//! QUIC long headers and coalesced packets, split the way tshark 4.6.9
//! splits a datagram (packet-quic.c quic_get_message_tvb and
//! check_dcid_on_coalesced_packet).

use crate::tls_sni::quic_varint;

pub const V1: u32 = 0x0000_0001;
pub const V2: u32 = 0x6b33_43cf;
const MAX_CID: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    /// Version 0 or a forcing version 0x?a?a?a?a.
    Negotiation,
}

/// One long-header packet. Offsets are from the packet start.
pub(crate) struct Long<'a> {
    pub first: u8,
    pub version: u32,
    pub kind: Kind,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    /// Packet number offset; 0 for Retry and Version Negotiation.
    pub pn_offset: usize,
    /// End of tshark's message tvb for this packet.
    pub end: usize,
    /// The Length field reached past the datagram, so tshark kept the rest.
    pub overrun: bool,
}

/// quic_get_long_packet_type: v2 renumbers the types.
fn kind(first: u8, version: u32) -> Kind {
    if version == 0 || version & 0x0f0f_0f0f == 0x0a0a_0a0a {
        return Kind::Negotiation;
    }
    let ty = (first >> 4) & 0x03;
    let order = if version == V2 {
        [Kind::Retry, Kind::Initial, Kind::ZeroRtt, Kind::Handshake]
    } else {
        [Kind::Initial, Kind::ZeroRtt, Kind::Handshake, Kind::Retry]
    };
    order[ty as usize]
}

/// Long header bytes through the SCID: first byte, version, DCID, SCID, and
/// the offset after the SCID.
type Ids<'a> = (u8, u32, &'a [u8], &'a [u8], usize);

fn ids(bytes: &[u8]) -> Option<Ids<'_>> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let version = u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?);
    let dcil = *bytes.get(5)? as usize;
    if dcil > MAX_CID {
        return None;
    }
    let dcid = bytes.get(6..6 + dcil)?;
    let scil = *bytes.get(6 + dcil)? as usize;
    if scil > MAX_CID {
        return None;
    }
    let after = 7 + dcil + scil;
    let scid = bytes.get(7 + dcil..after)?;
    Some((first, version, dcid, scid, after))
}

pub(crate) fn long_header(bytes: &[u8]) -> Option<Long<'_>> {
    let (first, version, dcid, scid, mut offset) = ids(bytes)?;
    let kind = kind(first, version);
    let mut long = Long {
        first,
        version,
        kind,
        dcid,
        scid,
        pn_offset: 0,
        end: bytes.len(),
        overrun: false,
    };
    if matches!(kind, Kind::Retry | Kind::Negotiation) {
        return Some(long);
    }
    if kind == Kind::Initial {
        let (token, n) = quic_varint(bytes.get(offset..)?)?;
        offset = offset.checked_add(n)?.checked_add(token)?;
    }
    let (len, n) = quic_varint(bytes.get(offset..)?)?;
    long.pn_offset = offset.checked_add(n)?;
    let declared = long.pn_offset.checked_add(len)?;
    // `length < remaining` gives a subset; otherwise tshark keeps the rest.
    if declared < bytes.len() && len <= i32::MAX as usize {
        long.end = declared;
    }
    long.overrun = declared > bytes.len();
    Some(long)
}

/// The long-header packets tshark dissects in one datagram, with their
/// start offsets. It stops at a DCID that differs from the first packet's,
/// at a short header, or after Retry and Version Negotiation. `true` means a
/// later long header fin could not read.
pub(crate) fn packets(payload: &[u8]) -> (Vec<(usize, Long<'_>)>, bool) {
    let mut out: Vec<(usize, Long<'_>)> = Vec::new();
    let mut at = 0;
    while at < payload.len() {
        let rest = &payload[at..];
        let Some(long) = long_header(rest) else {
            let unread = !out.is_empty() && rest[0] & 0x80 != 0;
            return (out, unread);
        };
        if out
            .first()
            .is_some_and(|(_, first)| first.dcid != long.dcid)
        {
            break;
        }
        let end = long.end;
        let last = matches!(long.kind, Kind::Retry | Kind::Negotiation);
        out.push((at, long));
        if last {
            break;
        }
        at += end;
    }
    (out, false)
}

/// Any packet in the datagram may be an Initial. Used to count, so the first
/// packet needs only its header through the SCID.
pub fn looks_like_quic_initial(payload: &[u8]) -> bool {
    if let Some((first, version, ..)) = ids(payload) {
        if version != 0 && kind(first, version) == Kind::Initial {
            return true;
        }
    }
    let (packets, unread) = packets(payload);
    unread || packets.iter().any(|(_, p)| p.kind == Kind::Initial)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(first: u8, version: u32, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![first];
        p.extend_from_slice(&version.to_be_bytes());
        p.push(8);
        p.extend_from_slice(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        p.push(0);
        p.extend_from_slice(rest);
        p
    }

    #[test]
    fn quic_initial_does_not_require_the_fixed_bit() {
        assert!(looks_like_quic_initial(&header(0x80, V1, &[])));
        assert!(looks_like_quic_initial(&header(0x90, V2, &[])));
        assert!(looks_like_quic_initial(&header(0xc0, V1, &[])));
        assert!(!looks_like_quic_initial(&header(0x00, V1, &[])));
    }

    #[test]
    fn handshake_has_no_token_so_a_later_initial_is_found() {
        // Handshake: Length 3, then 3 bytes; then an Initial with token 0.
        let mut dgram = header(0xe0, V1, &[0x03, 1, 2, 3]);
        dgram.extend(header(0xc0, V1, &[0x00, 0x02, 9, 9]));
        let (pkts, unread) = packets(&dgram);
        assert!(!unread);
        assert_eq!(
            pkts.iter().map(|(_, p)| p.kind).collect::<Vec<_>>(),
            [Kind::Handshake, Kind::Initial]
        );
        assert!(looks_like_quic_initial(&dgram));
    }

    #[test]
    fn walk_reaches_a_third_packet() {
        let mut dgram = header(0xe0, V1, &[0x01, 1]);
        dgram.extend(header(0xe0, V1, &[0x01, 1]));
        dgram.extend(header(0xc0, V1, &[0x00, 0x01, 9]));
        assert!(looks_like_quic_initial(&dgram));
    }

    #[test]
    fn a_different_dcid_ends_the_walk() {
        let mut dgram = header(0xe0, V1, &[0x01, 1]);
        let mut other = header(0xc0, V1, &[0x00, 0x01, 9]);
        other[6] ^= 1;
        dgram.extend(other);
        assert!(!looks_like_quic_initial(&dgram));
    }
}
