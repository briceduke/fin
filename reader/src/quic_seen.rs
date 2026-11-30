//! QUIC state across datagrams, kept as a superset of what tshark 4.6.9
//! learns, so fin proves a client Initial only when tshark starts a new
//! connection for it.
//!
//! tshark looks a connection up by any CID it has learned: header CIDs, and
//! CIDs inside Initials it can decrypt (NEW_CONNECTION_ID, preferred_address).
//! fin opens every Initial whose keys it can derive, and indexes each 8-byte
//! window of the plaintext, so a learned CID or stateless reset token is
//! always a known window.

use std::collections::{HashMap, HashSet};

use crate::ip_src::{FlowHost, TcpFlow};
use crate::quic::{client_initial_keys, open, server_initial_keys};
use crate::quic_wire::{long_header, packets, Kind, V1, V2};

/// ATSC 3.0 LLS, whose SLT feeds the ALC heuristic.
pub(crate) const LLS_PORT: u16 = 4937;
/// A client's first DCID is at least 8 bytes (RFC 9000 7.2). A shorter one
/// could match a learned CID that the 8-byte windows do not catch.
const MIN_DCID: usize = 8;
/// More key candidates on one CID than this is not a real capture.
const MAX_KEYS: usize = 8;

type Dcid = Box<[u8]>;

#[derive(Default)]
pub(crate) struct QuicSeen {
    /// UDP conversations already carrying a datagram.
    flows: HashSet<TcpFlow>,
    /// UDP conversations that `dissect_quic_heur` claimed on a fresh Initial.
    quic_flows: HashSet<TcpFlow>,
    /// Host pairs with other UDP, an IP fragment, or an ICMP quote.
    tainted: HashSet<(FlowHost, FlowHost)>,
    /// Endpoints of other UDP. Wildcard conversations (TFTP, SNMP, L2TP, and
    /// others) keep one endpoint of the packet that made them.
    ends: HashSet<(FlowHost, u16)>,
    /// Hashes of every CID in a long header.
    cids: HashSet<u64>,
    /// Every 8-byte window of opened Initial plaintext.
    windows: HashSet<u64>,
    /// CID hash to the client DCIDs whose Initial keys may protect it.
    keys: HashMap<u64, Vec<Dcid>>,
    flow_keys: HashMap<TcpFlow, Vec<Dcid>>,
    /// Last opened packet number per client DCID and side.
    max_pn: HashMap<(Dcid, bool), u64>,
    /// tshark may hold state fin cannot see.
    blind: bool,
}

fn pair(a: FlowHost, b: FlowHost) -> (FlowHost, FlowHost) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

fn fnv(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ bytes.len() as u64;
    for b in bytes {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn window(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes[..8].try_into().unwrap())
}

fn add(list: &mut Vec<Dcid>, more: &[Dcid]) {
    for d in more {
        if !list.contains(d) {
            list.push(d.clone());
        }
    }
}

impl QuicSeen {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Stop proving QUIC for the rest of the file.
    pub(crate) fn blind(&mut self) {
        self.blind = true;
    }

    pub(crate) fn taint_hosts(&mut self, a: FlowHost, b: FlowHost) {
        self.tainted.insert(pair(a, b));
    }

    pub(crate) fn taint_flow(&mut self, f: TcpFlow) {
        if f.sport == LLS_PORT || f.dport == LLS_PORT {
            self.blind = true;
        }
        self.taint_hosts(f.src, f.dst);
        self.ends.insert((f.src, f.sport));
        self.ends.insert((f.dst, f.dport));
    }

    /// Record the conversation and say whether this datagram may start a
    /// fresh connection: a new flow on untainted hosts and endpoints, a long
    /// DCID tshark has never learned, and no known reset token at the end.
    pub(crate) fn fresh(&mut self, flow: Option<TcpFlow>, payload: &[u8]) -> bool {
        let Some(f) = flow else {
            return false;
        };
        if f.sport == LLS_PORT || f.dport == LLS_PORT {
            self.blind = true;
        }
        let new_flow = self.flows.insert(f);
        if self.blind
            || !new_flow
            || self.tainted.contains(&pair(f.src, f.dst))
            || self.ends.contains(&(f.src, f.sport))
            || self.ends.contains(&(f.dst, f.dport))
        {
            return false;
        }
        let Some(h) = long_header(payload) else {
            return false;
        };
        h.dcid.len() >= MIN_DCID
            && !self.cids.contains(&fnv(h.dcid))
            && !self.windows.contains(&window(h.dcid))
            && !(payload.len() >= 16
                && self
                    .windows
                    .contains(&window(&payload[payload.len() - 16..])))
    }

    /// `dissect_quic_heur` claimed this flow and set QUIC as its dissector.
    pub(crate) fn claim(&mut self, flow: TcpFlow) {
        self.quic_flows.insert(flow);
    }

    /// Any UDP datagram not on a claimed QUIC flow taints its hosts.
    pub(crate) fn after(&mut self, flow: Option<TcpFlow>) {
        if let Some(f) = flow {
            if !self.quic_flows.contains(&f) {
                self.taint_flow(f);
            }
        }
    }

    /// Learn what tshark may learn from this datagram: its header CIDs, and
    /// the plaintext of every Initial fin can open.
    pub(crate) fn learn(&mut self, flow: Option<TcpFlow>, payload: &[u8]) {
        let (pkts, _) = packets(payload);
        for (at, p) in &pkts {
            let mut cand: Vec<Dcid> = vec![p.dcid.into()];
            for cid in [p.dcid, p.scid] {
                if let Some(more) = self.keys.get(&fnv(cid)) {
                    add(&mut cand, &more.clone());
                }
            }
            if let Some(more) = flow.and_then(|f| self.flow_keys.get(&f)) {
                add(&mut cand, &more.clone());
            }
            let known = cand.len() > 1 || flow.is_some_and(|f| self.flow_keys.contains_key(&f));
            if p.kind == Kind::Initial && matches!(p.version, V1 | V2) {
                let packet = &payload[*at..*at + p.end];
                let opened = self.open_any(packet, p, &cand);
                if !opened
                    && (known || p.dcid.len() < MIN_DCID || self.windows.contains(&window(p.dcid)))
                {
                    self.blind = true;
                }
            }
            for cid in [p.dcid, p.scid] {
                if !cid.is_empty() {
                    self.cids.insert(fnv(cid));
                }
            }
            if !p.scid.is_empty() {
                let list = self.keys.entry(fnv(p.scid)).or_default();
                add(list, &cand);
                if list.len() > MAX_KEYS {
                    self.blind = true;
                }
            }
            if let Some(f) = flow {
                let list = self.flow_keys.entry(f).or_default();
                add(list, &cand);
                if list.len() > MAX_KEYS {
                    self.blind = true;
                }
            }
        }
    }

    /// Try every candidate DCID, both sides, and both versions.
    fn open_any(&mut self, packet: &[u8], p: &crate::quic_wire::Long<'_>, cand: &[Dcid]) -> bool {
        let other = if p.version == V1 { V2 } else { V1 };
        for d in cand {
            for server in [false, true] {
                for version in [p.version, other] {
                    let keys = if server {
                        server_initial_keys(version, d)
                    } else {
                        client_initial_keys(version, d)
                    };
                    let Some(keys) = keys else {
                        continue;
                    };
                    let key = (d.clone(), server);
                    let max = self.max_pn.get(&key).copied().unwrap_or(0);
                    if let Some((plain, pn)) = open(packet, p, &keys, max) {
                        for w in plain.windows(8) {
                            self.windows.insert(window(w));
                        }
                        self.max_pn.insert(key, pn);
                        return true;
                    }
                }
            }
        }
        false
    }
}
