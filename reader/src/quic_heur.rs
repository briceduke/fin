//! tshark 4.6.9 UDP heuristics against a QUIC long header.
//!
//! A heuristic that claims moves to the head of the udp list
//! (packet.c dissector_try_heuristic), so the run order changes during a
//! file. The proof does not use order: `dissect_quic_heur` claims, and every
//! other enabled udp heuristic rejects this payload.

const RAKNET_MAGIC: [u8; 16] = [
    0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78,
];

/// True when `dissect_quic_heur` is the only enabled udp heuristic that
/// claims this payload. The caller has excluded port and conversation
/// dissectors.
pub(crate) fn only_quic_heuristic_claims(sport: u16, dport: u16, payload: &[u8]) -> bool {
    quic_heur_claims(payload)
        && !waveagent_claims(payload)
        && !raknet_claims(payload)
        && !dplay_claims(payload)
        && !mojito_claims(payload)
        && !port_heuristic_claims(sport, dport, payload)
}

/// packet-quic.c dissect_quic_heur for a long header: v1 and v2 only.
fn quic_heur_claims(p: &[u8]) -> bool {
    if p.len() < 13 || p[0] & 0x80 == 0 {
        return false;
    }
    let version = u32::from_be_bytes([p[1], p[2], p[3], p[4]]);
    if version != 0x0000_0001 && version != 0x6b33_43cf {
        return false;
    }
    let dcil = p[5] as usize;
    dcil <= 20 && 6 + dcil < p.len() && p[6 + dcil] as usize <= 20
}

/// packet-waveagent.c dissect_waveagent: magic at 16, byte0 0xcc or 0xdd,
/// and 0xE2 at 15.
fn waveagent_claims(p: &[u8]) -> bool {
    p.len() >= 52
        && matches!(p[0], 0xcc | 0xdd)
        && p[15] == 0xe2
        && u32::from_be_bytes([p[16], p[17], p[18], p[19]]) & 0x0fff_ffff == 0x0f87_c3a5
}

/// packet-raknet.c test_raknet_heur: offline magic at 1, 9, or 17.
fn raknet_claims(p: &[u8]) -> bool {
    [1usize, 9, 17]
        .iter()
        .any(|&at| p.get(at..at + 16) == Some(&RAKNET_MAGIC[..]))
}

/// packet-dplay.c heur_dissect_dplay: "play" at 20.
fn dplay_claims(p: &[u8]) -> bool {
    p.len() >= 25 && &p[20..24] == b"play"
}

/// packet-mojito.c dissect_mojito_heuristic: 0x44 at 16 and a LE32 length at 19.
fn mojito_claims(p: &[u8]) -> bool {
    p.len() >= 60
        && p[16] == 0x44
        && u32::from_le_bytes([p[19], p[20], p[21], p[22]]) as usize == p.len() - 23
}

/// Heuristics keyed on ports, as a superset of their address checks:
/// fortinet_sso (dst 8002, BE16 length at 0), lsd (dst 6771), lbtru
/// (14380-14389 with 14360-14379), lbmr (dst 12965, or 15380 with
/// 14402-14406), and adwin_config (7000, which rx also owns).
fn port_heuristic_claims(sport: u16, dport: u16, p: &[u8]) -> bool {
    let either = |a: std::ops::RangeInclusive<u16>, b: std::ops::RangeInclusive<u16>| {
        (a.contains(&sport) && b.contains(&dport)) || (a.contains(&dport) && b.contains(&sport))
    };
    (dport == 8002 && usize::from(u16::from_be_bytes([p[0], p[1]])) == p.len())
        || dport == 6771
        || either(14380..=14389, 14360..=14379)
        || dport == 12965
        || either(15380..=15380, 14402..=14406)
        || sport == 7000
        || dport == 7000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initial(version: u32, dcid: &[u8]) -> Vec<u8> {
        let mut p = vec![if version == 1 { 0xc0 } else { 0xd0 }];
        p.extend_from_slice(&version.to_be_bytes());
        p.push(dcid.len() as u8);
        p.extend_from_slice(dcid);
        p.push(0);
        p.resize(1200, 0x55);
        p
    }

    #[test]
    fn plain_v1_and_v2_initials_are_quic_only() {
        assert!(only_quic_heuristic_claims(50000, 443, &initial(1, &[1; 8])));
        assert!(only_quic_heuristic_claims(
            50000,
            443,
            &initial(0x6b33_43cf, &[1; 8])
        ));
    }

    #[test]
    fn waveagent_bytes_in_the_dcid_claim_first() {
        let mut dcid = [0u8; 14];
        dcid[9] = 0xe2;
        dcid[10..14].copy_from_slice(&[0x0f, 0x87, 0xc3, 0xa5]);
        let mut p = initial(1, &dcid);
        p[0] = 0xcc;
        assert!(!only_quic_heuristic_claims(50000, 443, &p));
        p[0] = 0xcd;
        assert!(only_quic_heuristic_claims(50000, 443, &p));
    }

    #[test]
    fn raknet_magic_in_the_dcid_claims_first() {
        let mut dcid = [0u8; 19];
        dcid[3..19].copy_from_slice(&RAKNET_MAGIC);
        assert!(!only_quic_heuristic_claims(50000, 443, &initial(1, &dcid)));
    }

    #[test]
    fn dplay_and_mojito_bytes_claim_first() {
        let mut dcid = [0u8; 18];
        dcid[14..18].copy_from_slice(b"play");
        assert!(!only_quic_heuristic_claims(50000, 443, &initial(1, &dcid)));
        let mut p = initial(1, &[0u8; 17]);
        p[16] = 0x44;
        let len = (p.len() - 23) as u32;
        p[19..23].copy_from_slice(&len.to_le_bytes());
        assert!(!only_quic_heuristic_claims(50000, 443, &p));
    }

    #[test]
    fn port_keyed_heuristics_claim_first() {
        let p = initial(1, &[1; 8]);
        for (s, d) in [
            (50000, 6771),
            (14385, 14370),
            (14403, 15380),
            (50000, 12965),
            (7000, 443),
        ] {
            assert!(!only_quic_heuristic_claims(s, d, &p), "{s}->{d}");
        }
        let mut fsso = initial(1, &[1; 8]);
        fsso.resize(0xc000, 0);
        assert!(!only_quic_heuristic_claims(50000, 8002, &fsso));
        assert!(only_quic_heuristic_claims(50000, 8003, &fsso));
    }

    #[test]
    fn drafts_are_not_proved() {
        assert!(!only_quic_heuristic_claims(
            50000,
            443,
            &initial(0xff00_001d, &[1; 8])
        ));
    }
}
