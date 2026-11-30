//! One-frame `ip.src` walk. Counts any path tshark 4.6.9 may still follow.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use crate::http_host::{
    looks_like_http2_preface, looks_like_http_heuristic, parse_http_pending, HttpParse, HttpProved,
};
use crate::ports::{snapshot, PortPick, PortTables};
use crate::quic::{client_initial_sni, looks_like_quic_initial, QuicSni};
use crate::quic_heur::only_quic_heuristic_claims;
use crate::quic_seen::QuicSeen;
use crate::tls_sni::{
    draft_after_claimed, looks_like_dtls_handshake, looks_like_tls_handshake, parse_tls,
    parse_tls_seen, truncated_handshake_prefix, TlsOutcome, TlsParse,
};
use crate::Frame;

mod link;

/// Link types the walker reads. Classic pcap refuses any other.
pub(crate) const WALKED: [u32; 11] = [
    link::NULL,
    ETHERNET,
    link::TOKEN_RING,
    link::RAW_12,
    link::RAW_14,
    link::RAW,
    link::LOOP,
    SLL,
    link::RAW_IPV4,
    link::RAW_IPV6,
    SLL2,
];

const ETHERNET: u32 = 1;
const SLL: u32 = 113;
const SLL2: u32 = 276;
const ETH_HEADER: usize = 14;
const SLL_HEADER: usize = 16;
const SLL2_HEADER: usize = 20;
const VLAN_TAG: usize = 4;
const IPV4_SRC: usize = 12;
const IPV4_MIN: usize = 20;
const IPV6_HEADER: usize = 40;
const UDP_HEADER: usize = 8;
const TCP_MIN: usize = 20;
const ICMP_HEADER: usize = 8;
const VXLAN_HEADER: usize = 8;
const AH: u8 = 51;
const ESP: u8 = 50;
const IPV6_HOP: u8 = 0;
const IPV6_ROUTE: u8 = 43;
const IPV6_FRAG: u8 = 44;
const IPV6_DEST: u8 = 60;
const IPV6_NO_NEXT: u8 = 59;
const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const GRE: u8 = 47;
const IPIP: u8 = 4;
const IPV6: u8 = 41;
const ICMPV6: u8 = 58;
const ETHERIP: u8 = 97;
const TEB: u16 = 0x6558;
const R_TAG: u16 = 0xf1c1;
const R_TAG_LEN: usize = 6;
const DEPTH: usize = 8;

/// Proved field values from one frame, and a count if the walk stopped short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cell {
    pub values: Vec<String>,
    pub tls_sni: Vec<String>,
    pub http_host: Vec<String>,
    pub counted: Option<&'static str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FlowHost {
    V4(Ipv4Addr),
    V6([u8; 16]),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct TcpFlow {
    pub(crate) src: FlowHost,
    pub(crate) dst: FlowHost,
    pub(crate) sport: u16,
    pub(crate) dport: u16,
}

impl TcpFlow {
    /// TLS claim and in-order stitch live on the TCP conversation, not one direction.
    fn conversation(self) -> Self {
        if (self.src, self.sport) <= (self.dst, self.dport) {
            self
        } else {
            Self {
                src: self.dst,
                dst: self.src,
                sport: self.dport,
                dport: self.sport,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpSeq {
    src: FlowHost,
    dst: FlowHost,
    sport: u16,
    dport: u16,
    seq: u32,
}

#[derive(Debug, Clone)]
struct TlsNeed {
    next_seq: u32,
    prefix: Vec<u8>,
    /// Completing segment after an uncertain last ClientHello extension.
    uncertain: bool,
}

/// Session state for a sequential field walk.
pub struct IpSrc {
    tables: &'static PortTables,
    tls_seen: HashSet<TcpSeq>,
    tls_need: HashMap<TcpFlow, TlsNeed>,
    /// Direction that had pending TLS bytes or GREASE after claimed TLS.
    /// Later ClientHellos on this direction are Unproved.
    tls_later: HashSet<TcpFlow>,
    /// Conversation keys. A named TLS port or a proved first record claims it.
    tls_claimed: HashSet<TcpFlow>,
    /// Next unused TCP seq on that direction. SYN consumes one.
    /// A gap, retransmission, or overlap is not a one-segment Host.
    http_next_seq: HashMap<TcpFlow, u32>,
    /// Direction waiting for `http.desegment_body` continuation.
    http_desegment: HashSet<TcpFlow>,
    /// Heuristic `http_tcp` or an HTTP/2 preface on a named `http` port
    /// sticks the TCP conversation, matching tshark 4.6.9.
    http_claimed: HashSet<TcpFlow>,
    /// `SSTP_DUPLEX_POST` waiting for a complete 200, matching packet-http.c.
    /// A 1xx does not clear this; tshark 4.6.9 `push_res` keeps `request_method`.
    http_sstp: HashSet<TcpFlow>,
    /// CONNECT waiting for a 2xx. The value is the URI port after `:`,
    /// or `None` when the URI has no colon. tshark 4.6.9
    /// `http_conversation_is_connect` then `http_payload_subdissector`.
    http_connect: HashMap<TcpFlow, Option<u32>>,
    /// Conversation switched off HTTP; later Hosts are counted `http-tunnel`.
    http_tunnel: HashSet<TcpFlow>,
    /// UDP conversations and CIDs for a fresh QUIC connection.
    quic: QuicSeen,
    /// The capture carries decryption secrets.
    secrets: bool,
    want_ip: bool,
    want_tls: bool,
    want_http: bool,
}

impl Default for IpSrc {
    fn default() -> Self {
        Self::query(true, false)
    }
}

impl IpSrc {
    pub fn new() -> Self {
        Self::default()
    }

    /// Walk only the fields the CLI asked for.
    pub fn query(ip_src: bool, tls_sni: bool) -> Self {
        Self::fields(ip_src, tls_sni, false)
    }

    /// Walk `ip.src`, TLS SNI, and/or `http.host`.
    pub fn fields(ip_src: bool, tls_sni: bool, http_host: bool) -> Self {
        Self {
            tables: snapshot(),
            tls_seen: HashSet::new(),
            tls_need: HashMap::new(),
            tls_later: HashSet::new(),
            tls_claimed: HashSet::new(),
            http_next_seq: HashMap::new(),
            http_desegment: HashSet::new(),
            http_claimed: HashSet::new(),
            http_sstp: HashSet::new(),
            http_connect: HashMap::new(),
            http_tunnel: HashSet::new(),
            quic: QuicSeen::new(),
            secrets: false,
            want_ip: ip_src || (!tls_sni && !http_host),
            want_tls: tls_sni,
            want_http: http_host,
        }
    }

    /// The capture carries decryption secrets: tshark may learn QUIC
    /// connection IDs from Handshake and 1-RTT packets, so none are proved.
    ///
    /// tshark may also decrypt TLS, WireGuard, and other tunnels and print
    /// values from inside, so every TCP or UDP payload is counted for the
    /// TLS and HTTP fields.
    pub fn decryption_secrets(&mut self) {
        self.quic.blind();
        self.secrets = true;
    }

    pub fn walk(&mut self, frame: &Frame<'_>) -> Cell {
        walk_ip_src(frame, self)
    }
}

/// Walk one frame. `session` holds the port snapshot and conversation state.
pub fn walk_ip_src(frame: &Frame<'_>, session: &mut IpSrc) -> Cell {
    let mut walk = Walk {
        values: Vec::new(),
        tls_sni: Vec::new(),
        http_host: Vec::new(),
        counted: None,
        tables: session.tables,
        tls_seen: &mut session.tls_seen,
        tls_need: &mut session.tls_need,
        tls_later: &mut session.tls_later,
        tls_claimed: &mut session.tls_claimed,
        http_next_seq: &mut session.http_next_seq,
        http_desegment: &mut session.http_desegment,
        http_claimed: &mut session.http_claimed,
        http_sstp: &mut session.http_sstp,
        http_connect: &mut session.http_connect,
        http_tunnel: &mut session.http_tunnel,
        quic: &mut session.quic,
        secrets: session.secrets,
        want_ip: session.want_ip,
        want_tls: session.want_tls,
        want_http: session.want_http,
        flow_src: None,
        flow_dst: None,
        depth: 0,
        tcp_syn: false,
        icmp_quote: false,
    };
    walk.link(frame.link_type, frame.captured);
    Cell {
        values: walk.values,
        tls_sni: walk.tls_sni,
        http_host: walk.http_host,
        counted: walk.counted,
    }
}

struct Walk<'a> {
    values: Vec<String>,
    tls_sni: Vec<String>,
    http_host: Vec<String>,
    counted: Option<&'static str>,
    tables: &'static PortTables,
    tls_seen: &'a mut HashSet<TcpSeq>,
    tls_need: &'a mut HashMap<TcpFlow, TlsNeed>,
    tls_later: &'a mut HashSet<TcpFlow>,
    tls_claimed: &'a mut HashSet<TcpFlow>,
    http_next_seq: &'a mut HashMap<TcpFlow, u32>,
    http_desegment: &'a mut HashSet<TcpFlow>,
    http_claimed: &'a mut HashSet<TcpFlow>,
    http_sstp: &'a mut HashSet<TcpFlow>,
    http_connect: &'a mut HashMap<TcpFlow, Option<u32>>,
    http_tunnel: &'a mut HashSet<TcpFlow>,
    quic: &'a mut QuicSeen,
    secrets: bool,
    want_ip: bool,
    want_tls: bool,
    want_http: bool,
    flow_src: Option<FlowHost>,
    flow_dst: Option<FlowHost>,
    depth: usize,
    /// This TCP segment has SYN; tshark 4.6.9 nxtseq is seq+len+1.
    tcp_syn: bool,
    /// Walking a packet quoted by ICMP; QUIC there is never proved.
    icmp_quote: bool,
}

impl Walk<'_> {
    fn count(&mut self, reason: &'static str) {
        // Any reason not listed may hide IP that tshark walks and fin does
        // not, so later QUIC is unproved. Fragments and ICMP quotes are
        // handled where they are read.
        let after_transport = reason.starts_with("quic")
            || matches!(
                reason,
                "tls-handshake"
                    | "tls-hello-ext-uncertain"
                    | "http"
                    | "http-heuristic"
                    | "http-over-tls"
                    | "http-udp"
                    | "dtls"
                    | "fragment"
                    | "icmp"
                    | "heuristics"
                    | "may-reject"
            );
        if self.want_tls && !after_transport {
            self.quic.blind();
        }
        if self.counted.is_none() {
            self.counted = Some(reason);
        }
    }

    fn nest(&mut self) -> bool {
        if self.depth >= DEPTH {
            self.count("other");
            return false;
        }
        self.depth += 1;
        true
    }

    fn link(&mut self, link_type: u32, bytes: &[u8]) {
        match link_type {
            ETHERNET => self.ethernet(bytes),
            SLL => self.sll(bytes),
            SLL2 => self.sll2(bytes),
            link::RAW | link::RAW_12 | link::RAW_14 => self.raw_ip(bytes),
            link::RAW_IPV4 => self.ipv4(bytes),
            link::RAW_IPV6 => self.ipv6(bytes),
            link::NULL => self.null(bytes),
            link::LOOP => self.loopback(bytes),
            link::TOKEN_RING => self.token_ring(bytes),
            _ => self.count("unsupported-link"),
        }
    }

    fn ethernet(&mut self, bytes: &[u8]) {
        if bytes.len() < ETH_HEADER {
            return;
        }
        let etype = u16::from_be_bytes([bytes[12], bytes[13]]);
        self.ethertype(etype, &bytes[ETH_HEADER..]);
    }

    fn sll(&mut self, bytes: &[u8]) {
        if bytes.len() < SLL_HEADER {
            return;
        }
        let proto = u16::from_be_bytes([bytes[14], bytes[15]]);
        self.cooked(proto, &bytes[SLL_HEADER..]);
    }

    fn sll2(&mut self, bytes: &[u8]) {
        if bytes.len() < SLL2_HEADER {
            return;
        }
        let proto = u16::from_be_bytes([bytes[0], bytes[1]]);
        self.cooked(proto, &bytes[SLL2_HEADER..]);
    }

    fn cooked(&mut self, proto: u16, payload: &[u8]) {
        if proto <= 1536 {
            if !payload.is_empty() {
                self.count("llc");
            }
            return;
        }
        self.ethertype(proto, payload);
    }

    fn ethertype(&mut self, mut etype: u16, mut payload: &[u8]) {
        loop {
            if !is_vlan(etype) {
                break;
            }
            if payload.len() < VLAN_TAG {
                return;
            }
            etype = u16::from_be_bytes([payload[2], payload[3]]);
            payload = &payload[VLAN_TAG..];
        }
        match etype {
            0x0800 => self.ipv4(payload),
            0x86dd => self.ipv6(payload),
            TEB => {
                if self.nest() {
                    self.ethernet(payload);
                }
            }
            R_TAG => self.r_tag(payload),
            0x8847 | 0x8848 => self.maybe("mpls", payload),
            0x8863 | 0x8864 => self.maybe("pppoe", payload),
            etype if etype <= 1536 => self.maybe("llc", payload),
            _ => self.maybe("ethertype", payload),
        }
    }

    /// IEEE 802.1CB R-TAG: 2 reserved, 2 sequence, 2 ethertype, then the
    /// `ethertype` dissector (packet-rtag.c and packet-ieee8021cb.c agree).
    fn r_tag(&mut self, payload: &[u8]) {
        if payload.len() < R_TAG_LEN {
            return;
        }
        let etype = u16::from_be_bytes([payload[4], payload[5]]);
        if self.nest() {
            self.ethertype(etype, &payload[R_TAG_LEN..]);
        }
    }

    fn maybe(&mut self, reason: &'static str, payload: &[u8]) {
        if !payload.is_empty() {
            self.count(reason);
        }
    }

    fn ipv4(&mut self, bytes: &[u8]) {
        if bytes.len() < IPV4_SRC + 4 {
            return;
        }
        if bytes[0] >> 4 == 6 {
            self.ipv6(bytes);
            return;
        }
        if bytes[0] >> 4 != 4 {
            return;
        }
        let ihl = (bytes[0] & 0x0f) as usize * 4;
        if ihl < IPV4_MIN {
            return;
        }
        let total = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if total != 0 && total < ihl {
            return;
        }
        let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
        if self.want_ip {
            self.values.push(src.to_string());
        }
        if bytes.len() < ihl {
            return;
        }
        let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
        if self.want_tls || self.want_http {
            self.flow_src = Some(FlowHost::V4(src));
            self.flow_dst = Some(FlowHost::V4(dst));
        }
        let frag = u16::from_be_bytes([bytes[6], bytes[7]]);
        let offset = frag & 0x1fff;
        let more = frag & 0x2000 != 0;
        let proto = bytes[9];
        let rest = &bytes[ihl..];
        let payload = if total == 0 {
            rest
        } else {
            take_len(rest, total - ihl)
        };
        if more || offset != 0 {
            self.quic_fragment(proto, offset == 0, payload);
            self.count("fragment");
            return;
        }
        self.ip_proto(proto, payload, false);
    }

    fn ipv6(&mut self, bytes: &[u8]) {
        if bytes.len() < IPV6_HEADER {
            return;
        }
        if bytes[0] >> 4 != 6 {
            return;
        }
        if self.want_tls || self.want_http {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&bytes[8..24]);
            dst.copy_from_slice(&bytes[24..40]);
            self.flow_src = Some(FlowHost::V6(src));
            self.flow_dst = Some(FlowHost::V6(dst));
        }
        let plen = u16::from_be_bytes([bytes[4], bytes[5]]) as u32;
        let mut next = bytes[6];
        let body = &bytes[IPV6_HEADER..];
        let want = if plen == 0 && next == IPV6_HOP {
            jumbo_payload_len(body).unwrap_or(0)
        } else {
            plen
        };
        let mut rest = take_ipv6_payload(body, want);
        loop {
            match next {
                IPV6_NO_NEXT => return,
                ESP => return,
                AH => {
                    let Some((nxt, body)) = take_ah(rest) else {
                        return;
                    };
                    next = nxt;
                    rest = body;
                }
                IPV6_HOP | IPV6_DEST => match hop_dest(rest) {
                    HopDest::Next(nxt, body) => {
                        next = nxt;
                        rest = body;
                    }
                    HopDest::Truncated => return,
                    HopDest::Count => {
                        self.count("ipv6");
                        return;
                    }
                },
                IPV6_ROUTE => match take_routing(rest) {
                    HopDest::Next(nxt, body) => {
                        next = nxt;
                        rest = body;
                    }
                    HopDest::Truncated => return,
                    HopDest::Count => {
                        self.count("ipv6");
                        return;
                    }
                },
                IPV6_FRAG => {
                    if rest.len() < 8 {
                        return;
                    }
                    let frag_off = u16::from_be_bytes([rest[2], rest[3]]) >> 3;
                    let more = rest[3] & 1 != 0;
                    next = rest[0];
                    rest = &rest[8..];
                    if more || frag_off != 0 {
                        self.quic_fragment(next, frag_off == 0, rest);
                        self.count("fragment");
                        return;
                    }
                }
                _ => {
                    self.ip_proto(next, rest, true);
                    return;
                }
            }
        }
    }

    fn ip_proto(&mut self, proto: u8, payload: &[u8], over_ipv6: bool) {
        match proto {
            ICMP => self.icmp(payload),
            ICMPV6 => self.icmpv6(payload),
            TCP => self.tcp(payload),
            UDP => self.udp(payload, over_ipv6),
            IPIP => {
                if self.nest() {
                    self.ipv4(payload);
                }
            }
            IPV6 => {
                if self.nest() {
                    self.ipv6(payload);
                }
            }
            GRE => self.maybe("gre", payload),
            AH => {
                let Some((nxt, body)) = take_ah(payload) else {
                    return;
                };
                if self.nest() {
                    self.ip_proto(nxt, body, over_ipv6);
                }
            }
            ETHERIP => {
                if payload.len() < 2 {
                    return;
                }
                if self.nest() {
                    self.ethernet(&payload[2..]);
                }
            }
            ESP => {}
            _ => self.maybe("ip-proto", payload),
        }
    }

    fn icmp(&mut self, bytes: &[u8]) {
        if bytes.len() < ICMP_HEADER {
            return;
        }
        if matches!(bytes[0], 3 | 4 | 5 | 11 | 12) {
            let mut embed = &bytes[ICMP_HEADER..];
            if bytes[0] == 5 && !embed.is_empty() {
                let cap = ((embed[0] & 0x0f) as usize) * 4 + 8;
                embed = take_len(embed, cap);
            } else if let Some(cap) = rfc4884_embed_len(bytes) {
                embed = take_len(embed, cap);
            }
            self.embedded_ipv4(embed);
        }
    }

    fn icmpv6(&mut self, bytes: &[u8]) {
        if bytes.len() < ICMP_HEADER {
            return;
        }
        if matches!(bytes[0], 1..=4) && bytes.len() > ICMP_HEADER + IPV6_HEADER {
            let inner = &bytes[ICMP_HEADER..];
            self.taint_quoted(
                FlowHost::V6(v6(&inner[8..24])),
                FlowHost::V6(v6(&inner[24..40])),
            );
            if inner[6] == UDP {
                let (src, dst) = (
                    FlowHost::V6(v6(&inner[8..24])),
                    FlowHost::V6(v6(&inner[24..40])),
                );
                self.quote_ports(&inner[IPV6_HEADER..], src, dst);
            }
            self.count("icmp");
        }
    }

    fn embedded_ipv4(&mut self, bytes: &[u8]) {
        if bytes.len() < IPV4_SRC + 4 {
            return;
        }
        if bytes[0] >> 4 == 6 {
            self.icmp_quote = true;
            self.ipv6(bytes);
            return;
        }
        if bytes[0] >> 4 != 4 {
            return;
        }
        if bytes.len() >= IPV4_MIN {
            let src = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
            let dst = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
            self.taint_quoted(FlowHost::V4(src), FlowHost::V4(dst));
            let ihl = (bytes[0] & 0x0f) as usize * 4;
            if bytes[9] == UDP && ihl >= IPV4_MIN {
                let udp = bytes.get(ihl..).unwrap_or(&[]);
                self.quote_ports(udp, FlowHost::V4(src), FlowHost::V4(dst));
            }
        }
        let ihl = (bytes[0] & 0x0f) as usize * 4;
        if ihl < IPV4_MIN {
            return;
        }
        let total = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if total != 0 && total < ihl {
            if bytes.len() > ihl {
                self.count("icmp");
            }
            return;
        }
        if self.want_ip {
            self.values
                .push(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).to_string());
        }
        if bytes.len() > ihl {
            self.count("icmp");
        }
    }

    fn udp(&mut self, bytes: &[u8], over_ipv6: bool) {
        let Some((src, dst)) = udp_ports(bytes) else {
            return;
        };
        let ulen = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
        let rest = if bytes.len() > UDP_HEADER {
            &bytes[UDP_HEADER..]
        } else {
            &[]
        };
        let payload = if ulen == 0 && over_ipv6 {
            rest
        } else if ulen < UDP_HEADER {
            return;
        } else {
            take_len(rest, ulen - UDP_HEADER)
        };
        let cut = ulen >= UDP_HEADER && rest.len() < ulen - UDP_HEADER;
        if payload.is_empty() {
            if self.want_tls {
                if let Some(flow) = self.tcp_flow(src, dst) {
                    self.quic.taint_flow(flow.conversation());
                }
            }
            return;
        }
        let pick = self.tables.udp(src, dst);
        self.quic_blind_if_reaches_ip(pick);
        self.count_if_secrets();
        if self.want_tls || self.want_http {
            if pick.is_vxlan() {
                self.vxlan(payload);
                return;
            }
            if self.want_tls {
                self.tls_from_udp(src, dst, pick, payload, cut);
            }
            if self.want_http {
                if looks_like_http_heuristic(payload) {
                    self.count("http-udp");
                } else if pick.reaches_ip && !pick.is_vxlan() {
                    self.count("http-tunnel");
                }
            }
            if self.want_ip {
                self.after_ports(pick, payload);
            }
            return;
        }
        self.after_ports(pick, payload);
    }

    fn tcp(&mut self, bytes: &[u8]) {
        if bytes.len() < TCP_MIN {
            return;
        }
        let src = u16::from_be_bytes([bytes[0], bytes[1]]);
        let dst = u16::from_be_bytes([bytes[2], bytes[3]]);
        let data_off = (bytes[12] >> 4) as usize * 4;
        if data_off < TCP_MIN || bytes.len() < data_off {
            return;
        }
        let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let flags = bytes[13];
        let fin = flags & 0x01 != 0;
        let rst = flags & 0x04 != 0;
        self.tcp_syn = flags & 0x02 != 0;
        if bytes.len() == data_off {
            // Empty SYN consumes a seq, including SYN+RST.
            if self.want_http && self.tcp_syn {
                self.note_http_next(self.tcp_flow(src, dst), seq, 0);
            }
            return;
        }
        let pick = self.tables.tcp(src, dst);
        self.quic_blind_if_reaches_ip(pick);
        self.count_if_secrets();
        let payload = &bytes[data_off..];
        // tshark 4.6.9 never hands RST payload to dissect_tcp_payload.
        if self.want_tls && !rst {
            self.tls_from_tcp(src, dst, seq, pick, payload);
        }
        if self.want_http && rst {
            // RST skips HTTP dissection. SYN still sets nxtseq to seq+1;
            // tshark 4.6.9 never hands RST payload to dissect_tcp_payload,
            // so that length does not advance HTTP's in-order seq.
            if self.tcp_syn {
                self.note_http_next(self.tcp_flow(src, dst), seq, 0);
            }
        } else if self.want_http {
            self.http_from_tcp(src, dst, seq, fin, pick, payload);
        }
        if self.want_ip {
            self.after_ports(pick, payload);
        }
    }

    fn tcp_flow(&self, sport: u16, dport: u16) -> Option<TcpFlow> {
        Some(TcpFlow {
            src: self.flow_src?,
            dst: self.flow_dst?,
            sport,
            dport,
        })
    }

    fn http_from_tcp(
        &mut self,
        sport: u16,
        dport: u16,
        seq: u32,
        fin: bool,
        pick: PortPick,
        payload: &[u8],
    ) {
        let flow = self.tcp_flow(sport, dport);
        if let Some(direction) = flow {
            if let Some(&next) = self.http_next_seq.get(&direction) {
                let ahead = seq.wrapping_sub(next) as i32;
                if ahead != 0 {
                    let end = seq.wrapping_add(payload.len() as u32);
                    if ahead > 0 || (end.wrapping_sub(next) as i32) <= 0 {
                        return;
                    }
                    self.http_desegment.insert(direction);
                    self.note_http_next(flow, seq, payload.len() as u32);
                    self.count("http");
                    return;
                }
            }
        }
        if let Some(direction) = flow {
            if self.http_desegment.contains(&direction) {
                self.note_http_next(flow, seq, payload.len() as u32);
                self.count("http");
                return;
            }
            if self.http_tunnel.contains(&direction.conversation()) {
                self.note_http_next(flow, seq, payload.len() as u32);
                self.count("http-tunnel");
                return;
            }
        }
        let sstp_pending = flow
            .map(|flow| self.http_sstp.contains(&flow.conversation()))
            .unwrap_or(false);
        let connect_pending = flow
            .map(|flow| self.http_connect.contains_key(&flow.conversation()))
            .unwrap_or(false);
        if pick.is_http() {
            if let Some(direction) = flow {
                if self.http_claimed.contains(&direction.conversation()) {
                    self.note_http_next(flow, seq, payload.len() as u32);
                    self.count("http");
                    return;
                }
            }
            if looks_like_http2_preface(payload) {
                if let Some(flow) = flow {
                    self.http_claimed.insert(flow.conversation());
                }
                self.note_http_next(flow, seq, payload.len() as u32);
                self.count("http");
                return;
            }
            match parse_http_pending(payload, fin, sstp_pending, connect_pending) {
                HttpParse::Message(proved) => {
                    self.note_http_next(flow, seq, payload.len() as u32);
                    if let Some(flow) = flow {
                        if proved.http2 {
                            self.http_claimed.insert(flow.conversation());
                        }
                        if proved.desegment {
                            self.http_desegment.insert(flow);
                        }
                        self.extend_http_hosts(flow, proved);
                    } else {
                        self.http_host.extend(proved.hosts);
                    }
                }
                HttpParse::Partial(hosts) => {
                    self.note_http_next(flow, seq, payload.len() as u32);
                    if let Some(flow) = flow {
                        self.http_desegment.insert(flow);
                    }
                    self.http_host.extend(hosts);
                    self.count("http");
                }
                HttpParse::Unproved => {
                    self.note_http_next(flow, seq, payload.len() as u32);
                    if let Some(flow) = flow {
                        self.http_desegment.insert(flow);
                    }
                    self.count("http");
                }
                HttpParse::Other => {
                    self.note_http_next(flow, seq, payload.len() as u32);
                    self.count("http");
                }
            }
            return;
        }
        let claimed = flow
            .map(|flow| self.http_claimed.contains(&flow.conversation()))
            .unwrap_or(false);
        if claimed || looks_like_http_heuristic(payload) {
            if let Some(flow) = flow {
                self.http_claimed.insert(flow.conversation());
            }
            self.note_http_next(flow, seq, payload.len() as u32);
            self.count("http-heuristic");
            return;
        }
        if pick.is_tls() {
            self.note_http_next(flow, seq, payload.len() as u32);
            self.count("http-over-tls");
        }
    }

    fn note_http_next(&mut self, flow: Option<TcpFlow>, seq: u32, len: u32) {
        let Some(flow) = flow else {
            return;
        };
        // tshark 4.6.9 TCP nxtseq after SYN is seq+len+1; SYN consumes a seq.
        let end = seq.wrapping_add(len).wrapping_add(u32::from(self.tcp_syn));
        match self.http_next_seq.get(&flow).copied() {
            Some(next) if (end.wrapping_sub(next) as i32) <= 0 => {}
            _ => {
                self.http_next_seq.insert(flow, end);
            }
        }
    }

    /// tshark 4.6.9 `dissect_http_on_stream` hands leftover after a complete
    /// 101 with `Upgrade` or `SSTP_DUPLEX_POST` plus 200 to `next_handle`.
    /// Complete headers on that 200 or 101 are enough: `try_desegment_body`
    /// is false, so no Content-Length, a short Content-Length, or
    /// Transfer-Encoding still switches. Those later Hosts are an unwalked
    /// tunnel, including leftover in this same segment.
    ///
    /// CONNECT plus 2xx is different: `dissect_http_tcp` calls
    /// `http_conversation_is_connect` on *later* segments and hands them
    /// to `http_payload_subdissector` using the URI port. Same-segment
    /// leftover on the 2xx frame stays HTTP. A 101 with no Upgrade stays
    /// HTTP.
    fn extend_http_hosts(&mut self, flow: TcpFlow, proved: HttpProved) {
        self.note_http_switch(flow, &proved);
        let status_2xx = proved.status_2xx;
        let has_final_response = proved.has_final_response;
        if !self.http_tunnel.contains(&flow.conversation()) {
            self.http_host.extend(proved.hosts);
            self.arm_connect_tunnel(flow, status_2xx, has_final_response);
            return;
        }
        let leftover = if proved.switching_upgrade {
            proved.leftover_after_upgrade
        } else {
            proved.leftover_after_response
        };
        if proved.switching_upgrade {
            self.http_host.extend(proved.hosts);
        } else {
            let keep = proved
                .hosts
                .len()
                .saturating_sub(proved.hosts_after_response.len());
            self.http_host.extend(proved.hosts.into_iter().take(keep));
        }
        if leftover {
            self.count("http-tunnel");
        }
        self.arm_connect_tunnel(flow, status_2xx, has_final_response);
    }

    fn note_http_switch(&mut self, flow: TcpFlow, proved: &HttpProved) {
        let conv = flow.conversation();
        if proved.switching_upgrade {
            self.http_tunnel.insert(conv);
        }
        if proved.sstp_duplex_post {
            self.http_sstp.insert(conv);
        }
        if proved.connect {
            self.http_connect.insert(conv, proved.connect_port);
        }
        if proved.status_200 && self.http_sstp.contains(&conv) {
            self.http_tunnel.insert(conv);
        }
        if proved.has_final_response {
            self.http_sstp.remove(&conv);
        }
    }

    /// tshark 4.6.9 `http_conversation_is_connect` is true after CONNECT
    /// plus 2xx. `http_payload_subdissector` then `decode_tcp_ports` on
    /// the URI port. `http` and `tls` still print a later GET (`tls`
    /// rejects HTTP, then the HTTP heuristic claims). Any other port,
    /// or a URI with no colon, is not HTTP.
    fn arm_connect_tunnel(&mut self, flow: TcpFlow, status_2xx: bool, has_final_response: bool) {
        let conv = flow.conversation();
        if status_2xx {
            if let Some(port) = self.http_connect.remove(&conv) {
                if !self.connect_uri_stays_http(port) {
                    self.http_tunnel.insert(conv);
                }
            }
        } else if has_final_response {
            self.http_connect.remove(&conv);
        }
    }

    fn connect_uri_stays_http(&self, port: Option<u32>) -> bool {
        let Some(port) = port.and_then(|port| u16::try_from(port).ok()) else {
            return false;
        };
        let pick = self.tables.tcp(port, port);
        pick.is_http() || pick.is_tls()
    }

    fn tls_from_tcp(&mut self, sport: u16, dport: u16, seq: u32, pick: PortPick, payload: &[u8]) {
        let flow = match (self.flow_src, self.flow_dst) {
            (Some(src), Some(dst)) => Some(TcpFlow {
                src,
                dst,
                sport,
                dport,
            }),
            _ => None,
        };
        let key = flow.map(|flow| TcpSeq {
            src: flow.src,
            dst: flow.dst,
            sport,
            dport,
            seq,
        });
        if let Some(key) = key {
            if self.tls_seen.contains(&key) {
                return;
            }
        }
        if let Some(flow) = flow {
            if let Some((outcome, parsed)) = self.take_tls_need(flow, seq, payload) {
                if let Some(key) = key {
                    self.tls_seen.insert(key);
                }
                self.apply_tls_outcome(Some(flow), seq, &parsed, payload.len(), outcome);
                return;
            }
            if self.tls_later.contains(&flow) {
                self.apply_tls_outcome(
                    Some(flow),
                    seq,
                    payload,
                    payload.len(),
                    TlsOutcome {
                        kind: TlsParse::Unproved,
                        claimed: false,
                        counted: None,
                    },
                );
                return;
            }
        }
        if pick.is_tls() || pick.name.is_none() {
            let seen = flow
                .map(|flow| self.tls_claimed.contains(&flow.conversation()))
                .unwrap_or(false);
            let claimed = pick.is_tls() || seen;
            let outcome = parse_tls_seen(payload, !claimed, seen);
            self.apply_tls_outcome(flow, seq, payload, payload.len(), outcome);
            return;
        }
        if looks_like_tls_handshake(payload) {
            self.count("tls-handshake");
        }
    }

    fn apply_tls_outcome(
        &mut self,
        flow: Option<TcpFlow>,
        seq: u32,
        parsed: &[u8],
        payload_len: usize,
        outcome: TlsOutcome,
    ) {
        if let Some(flow) = flow {
            let conv = flow.conversation();
            let already_claimed = self.tls_claimed.contains(&conv);
            if outcome.claimed {
                self.tls_claimed.insert(conv);
                self.set_tls_need(
                    flow,
                    seq,
                    parsed,
                    payload_len,
                    matches!(outcome.counted, Some("tls-hello-ext-uncertain")),
                );
            }
            if draft_after_claimed(parsed, already_claimed) {
                self.tls_later.insert(flow);
            }
        }
        if let Some(reason) = outcome.counted {
            self.count(reason);
        }
        match outcome.kind {
            TlsParse::ClientHello(names) => {
                if let Some(flow) = flow {
                    self.tls_seen.insert(TcpSeq {
                        src: flow.src,
                        dst: flow.dst,
                        sport: flow.sport,
                        dport: flow.dport,
                        seq,
                    });
                }
                self.tls_sni.extend(names);
            }
            TlsParse::Unproved => {
                if let Some(flow) = flow {
                    self.tls_seen.insert(TcpSeq {
                        src: flow.src,
                        dst: flow.dst,
                        sport: flow.sport,
                        dport: flow.dport,
                        seq,
                    });
                }
                self.count("tls-handshake");
            }
            TlsParse::Other => {}
        }
    }

    fn set_tls_need(
        &mut self,
        flow: TcpFlow,
        seq: u32,
        parsed: &[u8],
        payload_len: usize,
        uncertain: bool,
    ) {
        match truncated_handshake_prefix(parsed) {
            Some(prefix) => {
                self.tls_later.insert(flow);
                self.tls_need.insert(
                    flow,
                    TlsNeed {
                        next_seq: seq.wrapping_add(payload_len as u32),
                        prefix: prefix.to_vec(),
                        uncertain,
                    },
                );
            }
            None => {
                self.tls_need.remove(&flow);
            }
        }
    }

    fn take_tls_need(
        &mut self,
        flow: TcpFlow,
        seq: u32,
        payload: &[u8],
    ) -> Option<(TlsOutcome, Vec<u8>)> {
        let need = self.tls_need.get(&flow)?;
        if seq != need.next_seq {
            return None;
        }
        let uncertain = need.uncertain;
        let mut buf = need.prefix.clone();
        buf.extend_from_slice(payload);
        let mut outcome = parse_tls(&buf, false);
        if matches!(outcome.kind, TlsParse::Other) {
            outcome.kind = TlsParse::Unproved;
        }
        if uncertain && outcome.counted.is_none() {
            outcome.counted = Some("tls-hello-ext-uncertain");
        }
        Some((outcome, buf))
    }

    /// `cut` is a datagram shorter than its UDP length. tshark's heuristics
    /// and decryption see the reported length, so nothing is proved.
    fn tls_from_udp(&mut self, sport: u16, dport: u16, pick: PortPick, payload: &[u8], cut: bool) {
        let flow = self.tcp_flow(sport, dport).map(TcpFlow::conversation);
        let fresh = self.quic.fresh(flow, payload) && !cut;
        self.quic_from_udp(flow, fresh, sport, dport, pick, payload);
        self.quic.learn(flow, payload);
        self.quic.after(flow);
    }

    fn quic_from_udp(
        &mut self,
        flow: Option<TcpFlow>,
        fresh: bool,
        sport: u16,
        dport: u16,
        pick: PortPick,
        payload: &[u8],
    ) {
        if looks_like_dtls_handshake(payload) {
            self.count("dtls");
            return;
        }
        if !looks_like_quic_initial(payload) {
            return;
        }
        // tshark 4.6.9 reaches dissect_quic_heur only after port dissectors,
        // and any enabled UDP heuristic may run first.
        let (Some(flow), true) = (flow, fresh) else {
            self.count("quic");
            return;
        };
        if self.icmp_quote
            || pick.name.is_some()
            || !only_quic_heuristic_claims(sport, dport, payload)
        {
            self.count("quic");
            return;
        }
        self.quic.claim(flow);
        match client_initial_sni(payload) {
            QuicSni::Names(names, counted) => {
                self.tls_sni.extend(names);
                if let Some(reason) = counted {
                    self.count(reason);
                }
            }
            QuicSni::Count(reason) => self.count(reason),
        }
    }

    /// An IP fragment or ICMP-quoted packet may carry UDP that tshark
    /// dissects and fin does not, so neither direction is a fresh QUIC flow.
    /// tshark reassembles the datagram that fin counts. Only a first UDP
    /// fragment shows ports; anything else may hide inner IP.
    fn quic_fragment(&mut self, proto: u8, first: bool, payload: &[u8]) {
        if !self.want_tls {
            return;
        }
        if let (Some(a), Some(b)) = (self.flow_src, self.flow_dst) {
            self.quic.taint_hosts(a, b);
        }
        if !first {
            return;
        }
        let Some((sport, dport)) = udp_ports(payload) else {
            self.quic.blind();
            return;
        };
        match proto {
            UDP => {
                if let Some(flow) = self.tcp_flow(sport, dport) {
                    self.quic.taint_flow(flow.conversation());
                }
                // tshark reassembles and may open an Initial fin cannot.
                if looks_like_quic_initial(&payload[UDP_HEADER..]) {
                    self.quic.blind();
                }
                self.quic.learn(None, &payload[UDP_HEADER..]);
            }
            TCP => self.quic_blind_if_reaches_ip(self.tables.tcp(sport, dport)),
            _ => self.quic.blind(),
        }
    }

    /// With decryption secrets tshark may print TLS or HTTP values from
    /// inside any encrypted payload.
    fn count_if_secrets(&mut self) {
        if self.secrets && (self.want_tls || self.want_http) {
            self.count("decryption-secrets");
        }
    }

    fn quic_blind_if_reaches_ip(&mut self, pick: PortPick) {
        if self.want_tls && pick.reaches_ip && !pick.is_vxlan() {
            self.quic.blind();
        }
    }

    /// A quoted UDP header on the LLS port may feed the ALC table.
    /// tshark dissects the quoted UDP, including QUIC connection tracking
    /// and the LLS table, so fin learns from it too.
    fn quote_ports(&mut self, udp: &[u8], src: FlowHost, dst: FlowHost) {
        if !self.want_tls {
            return;
        }
        if let Some((sport, dport)) = udp_ports(udp) {
            let flow = TcpFlow {
                src,
                dst,
                sport,
                dport,
            }
            .conversation();
            self.quic.taint_flow(flow);
            self.quic.learn(Some(flow), &udp[UDP_HEADER..]);
        }
    }

    fn taint_quoted(&mut self, a: FlowHost, b: FlowHost) {
        if self.want_tls {
            self.quic.taint_hosts(a, b);
        }
    }

    fn after_ports(&mut self, pick: PortPick, payload: &[u8]) {
        if pick.is_vxlan() {
            self.vxlan(payload);
            return;
        }
        if pick.name.is_none() {
            self.count("heuristics");
            return;
        }
        if pick.may_reject {
            self.count("may-reject");
            return;
        }
        if pick.reaches_ip {
            self.count("reaches-ip");
        }
    }

    fn vxlan(&mut self, bytes: &[u8]) {
        if bytes.len() < VXLAN_HEADER {
            return;
        }
        if self.nest() {
            self.ethernet(&bytes[VXLAN_HEADER..]);
        }
    }
}

fn v6(bytes: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    out
}

fn udp_ports(bytes: &[u8]) -> Option<(u16, u16)> {
    if bytes.len() < UDP_HEADER {
        return None;
    }
    let src = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst = u16::from_be_bytes([bytes[2], bytes[3]]);
    Some((src, dst))
}

fn is_vlan(etype: u16) -> bool {
    matches!(etype, 0x8100 | 0x88a8 | 0x9100)
}

fn take_len(bytes: &[u8], want: usize) -> &[u8] {
    if bytes.len() > want {
        &bytes[..want]
    } else {
        bytes
    }
}

/// tshark 4.6.9 `dissect_icmp` RFC 4884 clip of the original datagram tvbuff.
fn rfc4884_embed_len(icmp: &[u8]) -> Option<usize> {
    let length = icmp[5] as usize;
    if length == 0 || icmp.len() < ICMP_HEADER + 4 {
        return None;
    }
    let orig = length * 4;
    if icmp.len() <= ICMP_HEADER + orig {
        return None;
    }
    let tot_len = u16::from_be_bytes([icmp[ICMP_HEADER + 2], icmp[ICMP_HEADER + 3]]) as usize;
    if tot_len <= orig {
        return None;
    }
    let ihl_nibble = (icmp[ICMP_HEADER] & 0x0f) as usize;
    Some((ihl_nibble + length) * 4)
}

/// tshark 4.6.9 `set_actual_length(tvb, 40 + plen)` in uint32.
fn take_ipv6_payload(body: &[u8], plen: u32) -> &[u8] {
    let actual = (IPV6_HEADER as u32).wrapping_add(plen);
    if actual < IPV6_HEADER as u32 {
        &[]
    } else {
        take_len(body, actual as usize - IPV6_HEADER)
    }
}

/// tshark 4.6.9 `ipv6_get_jumbo_plen`: hop-by-hop option 0xC2, length 4, value > 65535.
fn jumbo_payload_len(hop: &[u8]) -> Option<u32> {
    if hop.len() < 2 {
        return None;
    }
    let end = (hop[1] as usize + 1) * 8;
    let mut offset = 2;
    while offset < end && hop.len().saturating_sub(offset) >= 6 {
        let opt_type = hop[offset];
        offset += 1;
        if opt_type == 0 {
            continue;
        }
        let opt_len = hop[offset] as usize;
        offset += 1;
        if opt_type == 0xc2 && opt_len == 4 {
            let jumbo = u32::from_be_bytes([
                hop[offset],
                hop[offset + 1],
                hop[offset + 2],
                hop[offset + 3],
            ]);
            return (jumbo > u16::MAX as u32).then_some(jumbo);
        }
        offset += opt_len;
    }
    None
}

fn take_ext8(bytes: &[u8]) -> Option<(u8, &[u8])> {
    if bytes.len() < 2 {
        return None;
    }
    let len = (bytes[1] as usize + 1) * 8;
    if bytes.len() < len {
        return None;
    }
    Some((bytes[0], &bytes[len..]))
}

enum HopDest<'a> {
    Next(u8, &'a [u8]),
    Truncated,
    Count,
}

/// Pad1/PadN that fit in the capture walk next. Jumbo whose 2+opt_len
/// overruns the captured payload is truncated like PadN. Jumbo walks next
/// when its 4-byte read consumes the rest of this header. Leftover TLV
/// bytes after that read are counted so a later throw cannot print an
/// inner `ip.src`. Any other option is counted.
fn hop_dest(bytes: &[u8]) -> HopDest<'_> {
    let Some((next, rest)) = take_ext8(bytes) else {
        return HopDest::Truncated;
    };
    let end = (bytes[1] as usize + 1) * 8;
    let mut offset = 2;
    while offset < end {
        if offset >= bytes.len() {
            return HopDest::Truncated;
        }
        let typ = bytes[offset];
        if typ == 0 {
            offset += 1;
            continue;
        }
        if offset + 1 >= bytes.len() {
            return HopDest::Truncated;
        }
        let opt_len = bytes[offset + 1] as usize;
        if typ == 0xc2 {
            // tshark 4.6.9 `dissect_opts` `proto_tree_add_none_format`s
            // 2+opt_len from the hop/dest tvb before `dissect_opt_jumbo`.
            if offset + 2 + opt_len > bytes.len() {
                return HopDest::Truncated;
            }
            // tshark 4.6.9 `dissect_opt_jumbo` always `proto_tree_add_item` 4.
            if offset + 6 > bytes.len() {
                return HopDest::Truncated;
            }
            if offset + 6 < end {
                return HopDest::Count;
            }
            return HopDest::Next(next, rest);
        }
        if typ != 1 {
            return HopDest::Count;
        }
        if offset + 2 + opt_len > bytes.len() {
            return HopDest::Truncated;
        }
        offset += 2 + opt_len;
    }
    HopDest::Next(next, rest)
}

/// Type 0 and unknown routing walk next. Types 2–6 have throw paths
/// tshark 4.6.9 uses to skip `ipv6_dissect_next`; count instead of matching.
fn take_routing(bytes: &[u8]) -> HopDest<'_> {
    let Some((next, rest)) = take_ext8(bytes) else {
        return HopDest::Truncated;
    };
    if bytes.len() < 3 {
        return HopDest::Truncated;
    }
    if (2..=6).contains(&bytes[2]) {
        return HopDest::Count;
    }
    HopDest::Next(next, rest)
}

fn take_ah(bytes: &[u8]) -> Option<(u8, &[u8])> {
    if bytes.len() < 2 {
        return None;
    }
    let len = (bytes[1] as usize + 2) * 4;
    if bytes.len() < len {
        return None;
    }
    Some((bytes[0], &bytes[len..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(captured: &[u8]) -> Cell {
        walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured,
            },
            &mut IpSrc::new(),
        )
    }

    fn eth_ipv6(next: u8, plen: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
        ];
        frame.extend_from_slice(&plen.to_be_bytes());
        frame.push(next);
        frame.push(64);
        frame.extend_from_slice(&[0u8; 32]);
        frame.extend_from_slice(payload);
        frame
    }

    fn hopopt_jumbo(next: u8, jumbo: u32, payload: &[u8]) -> Vec<u8> {
        let mut ext = vec![next, 0, 0xc2, 4];
        ext.extend_from_slice(&jumbo.to_be_bytes());
        ext.extend_from_slice(payload);
        ext
    }

    fn routing6(
        next: u8,
        hdrlen: u8,
        typ: u8,
        segs_left: u8,
        specific: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let total = (hdrlen as usize + 1) * 8;
        let mut hdr = vec![0u8; total];
        hdr[0] = next;
        hdr[1] = hdrlen;
        hdr[2] = typ;
        hdr[3] = segs_left;
        let n = specific.len().min(total - 4);
        hdr[4..4 + n].copy_from_slice(&specific[..n]);
        hdr.extend_from_slice(payload);
        hdr
    }

    fn route_frame(hdrlen: u8, typ: u8, specific: &[u8]) -> Vec<u8> {
        route_frame_segs(hdrlen, typ, 0, specific)
    }

    fn route_frame_segs(hdrlen: u8, typ: u8, segs_left: u8, specific: &[u8]) -> Vec<u8> {
        let payload = routing6(4, hdrlen, typ, segs_left, specific, &ipv4_udp_discard());
        eth_ipv6(43, payload.len() as u16, &payload)
    }

    fn hopopt_hdr(next: u8, hdrlen: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        let total = (hdrlen as usize + 1) * 8;
        let mut ext = vec![0u8; total];
        ext[0] = next;
        ext[1] = hdrlen;
        let n = options.len().min(total.saturating_sub(2));
        ext[2..2 + n].copy_from_slice(&options[..n]);
        ext.extend_from_slice(payload);
        ext
    }

    fn opts_frame(ext: u8, options: &[u8]) -> Vec<u8> {
        opts_frame_hdr(ext, 0, options)
    }

    fn opts_frame_hdr(ext: u8, hdrlen: u8, options: &[u8]) -> Vec<u8> {
        opts_frame_ip(ext, hdrlen, options, &ipv4_udp_discard())
    }

    fn opts_frame_ip(ext: u8, hdrlen: u8, options: &[u8], ip: &[u8]) -> Vec<u8> {
        let payload = hopopt_hdr(4, hdrlen, options, ip);
        eth_ipv6(ext, payload.len() as u16, &payload)
    }

    fn last_tlv(typ: u8) -> [u8; 5] {
        [0, 0, 0, 0, typ]
    }

    fn ipv4_tso(ihl: u8, captured: usize) -> Vec<u8> {
        let mut ip = vec![0u8; captured];
        if captured == 0 {
            return ip;
        }
        ip[0] = ihl;
        if captured > 8 {
            ip[8] = 64;
        }
        if captured > 9 {
            ip[9] = 17;
        }
        if captured >= 16 {
            ip[12..16].copy_from_slice(&[10, 9, 9, 9]);
        }
        ip
    }

    fn ipv4_udp_discard() -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        let udp = [0, 9, 0, 9, 0, 16, 0, 0, b'f', b'i', b'n', 0, 0, 0, 0, 0];
        let total = (20 + udp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[10, 9, 9, 9, 10, 255, 255, 1]);
        ip.extend_from_slice(&udp);
        ip
    }

    fn proved(values: &[&str]) -> Cell {
        Cell {
            values: values.iter().map(|value| (*value).to_string()).collect(),
            tls_sni: Vec::new(),
            http_host: Vec::new(),
            counted: None,
        }
    }

    fn blank() -> Cell {
        Cell {
            values: Vec::new(),
            tls_sni: Vec::new(),
            http_host: Vec::new(),
            counted: None,
        }
    }

    fn counted(reason: &'static str) -> Cell {
        Cell {
            values: Vec::new(),
            tls_sni: Vec::new(),
            http_host: Vec::new(),
            counted: Some(reason),
        }
    }

    fn vxlan_inner_eth() -> Vec<u8> {
        let inner = ipv4_udp_discard();
        let mut eth = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        eth.extend_from_slice(&inner);
        let mut udp = vec![0xc3, 0x50, 0x12, 0xb5, 0, 0, 0, 0];
        let payload_len = (8 + 8 + eth.len()) as u16;
        udp[4..6].copy_from_slice(&payload_len.to_be_bytes());
        udp.extend_from_slice(&[0x08, 0, 0, 0, 0, 0, 1, 0]);
        udp.extend_from_slice(&eth);
        udp
    }

    #[test]
    fn hopopt_jumbo_65536_walks_ipip() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 65536, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), proved(&["10.9.9.9"]));
    }

    #[test]
    fn hopopt_jumbo_65536_walks_vxlan() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(17, 65536, &vxlan_inner_eth()));
        assert_eq!(walk(&frame), proved(&["10.9.9.9"]));
    }

    #[test]
    fn hopopt_jumbo_65535_stays_blank() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 65535, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), blank());
    }

    #[test]
    fn hopopt_jumbo_ffffffd7_walks_ipip() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 0xffff_ffd7, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), proved(&["10.9.9.9"]));
    }

    #[test]
    fn hopopt_jumbo_ffffffd8_stays_blank() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 0xffff_ffd8, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), blank());
    }

    #[test]
    fn hopopt_jumbo_fffffffe_stays_blank() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 0xffff_fffe, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), blank());
    }

    #[test]
    fn hopopt_jumbo_ffffffff_stays_blank() {
        let frame = eth_ipv6(0, 0, &hopopt_jumbo(4, 0xffff_ffff, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), blank());
    }

    #[test]
    fn zero_plen_without_hopopt_stays_blank() {
        let frame = eth_ipv6(4, 0, &ipv4_udp_discard());
        assert_eq!(walk(&frame), blank());
    }

    #[test]
    fn dstopts_jumbo_is_ignored() {
        let frame = eth_ipv6(60, 0, &hopopt_jumbo(4, 65536, &ipv4_udp_discard()));
        assert_eq!(walk(&frame), blank());
    }

    fn eth_ipv4_icmp(icmp: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0];
        let total = (20 + icmp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[10, 0, 0, 1, 10, 255, 255, 1]);
        ip.extend_from_slice(icmp);
        let mut eth = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        eth.extend_from_slice(&ip);
        eth
    }

    fn icmp_embed(typ: u8, orig_words: u8, inner: &[u8]) -> Vec<u8> {
        let mut icmp = vec![typ, 0, 0, 0, 0, orig_words, 0, 0];
        icmp.extend_from_slice(inner);
        icmp
    }

    fn ipv6_flow(next: u8, flow_low: u16, payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, 0, next, 64];
        ip[2..4].copy_from_slice(&flow_low.to_be_bytes());
        ip[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        ip.extend_from_slice(&[0u8; 32]);
        ip.extend_from_slice(payload);
        ip
    }

    fn icmp_v6_embed(typ: u8, orig_words: u8, flow_low: u16) -> Vec<u8> {
        eth_ipv4_icmp(&icmp_embed(
            typ,
            orig_words,
            &ipv6_flow(4, flow_low, &ipv4_udp_discard()),
        ))
    }

    #[test]
    fn icmp_rfc4884_ipv6_types_clip_flow_0100_len_1() {
        for typ in [3, 4, 11, 12] {
            assert_eq!(
                walk(&icmp_v6_embed(typ, 1, 0x0100)),
                proved(&["10.0.0.1"]),
                "type {typ}"
            );
        }
    }

    #[test]
    fn icmp_rfc4884_ipv6_len_0_prints_inner() {
        assert_eq!(
            walk(&icmp_v6_embed(3, 0, 0x0100)),
            proved(&["10.0.0.1", "10.9.9.9"])
        );
    }

    #[test]
    fn icmp_rfc4884_ipv6_flow_1_len_1_prints_inner() {
        assert_eq!(
            walk(&icmp_v6_embed(3, 1, 1)),
            proved(&["10.0.0.1", "10.9.9.9"])
        );
    }

    #[test]
    fn icmp_rfc4884_ipv6_len_1_to_13_clips_flow_0100() {
        for length in 1..=13 {
            assert_eq!(
                walk(&icmp_v6_embed(3, length, 0x0100)),
                proved(&["10.0.0.1"]),
                "length {length}"
            );
        }
    }

    #[test]
    fn icmp_rfc4884_ipv6_len_14_prints_inner() {
        assert_eq!(
            walk(&icmp_v6_embed(3, 14, 0x0100)),
            proved(&["10.0.0.1", "10.9.9.9"])
        );
    }

    #[test]
    fn icmp_type_5_len_14_stays_outer_only() {
        assert_eq!(walk(&icmp_v6_embed(5, 14, 0x0100)), proved(&["10.0.0.1"]));
    }

    #[test]
    fn icmp_rfc4884_ipv4_embed_len_1_prints_src() {
        let frame = eth_ipv4_icmp(&icmp_embed(3, 1, &ipv4_udp_discard()));
        let cell = walk(&frame);
        assert_eq!(cell.values, ["10.0.0.1", "10.9.9.9"]);
        assert_eq!(cell.counted, Some("icmp"));
    }

    #[test]
    fn routing_type2_type4_short_header_stays_blank() {
        for (typ, hdrlen, specific) in [
            (2, 0, &[] as &[u8]),
            (2, 1, &[]),
            (4, 0, &[]),
            (4, 1, &[]),
            (4, 2, &[255]),
        ] {
            assert_eq!(
                walk(&route_frame(hdrlen, typ, specific)),
                counted("ipv6"),
                "type {typ} hdrlen {hdrlen}"
            );
        }
    }

    #[test]
    fn routing_hdrlen0_types_that_walk() {
        for typ in [0, 99] {
            assert_eq!(
                walk(&route_frame(0, typ, &[])),
                proved(&["10.9.9.9"]),
                "type {typ}"
            );
        }
        assert_eq!(walk(&route_frame(0, 3, &[])), counted("ipv6"));
    }

    #[test]
    fn routing_type4_hdrlen2_last_entry1_stays_blank() {
        assert_eq!(walk(&route_frame(2, 4, &[1])), counted("ipv6"));
    }

    #[test]
    fn routing_type3_hdrlen1_stays_blank() {
        for cmpr in [0u8, 0x11] {
            assert_eq!(
                walk(&route_frame(1, 3, &[cmpr])),
                counted("ipv6"),
                "cmpr {cmpr:#04x}"
            );
        }
    }

    #[test]
    fn routing_type5_type6_nonzero_sids_stays_blank() {
        assert_eq!(walk(&route_frame(0, 5, &[0, 1, 0, 1])), counted("ipv6"));
        assert_eq!(walk(&route_frame(0, 6, &[0, 1, 0, 1])), counted("ipv6"));
    }

    #[test]
    fn routing_type5_type6_hdrlen1_segleft255_stays_blank() {
        for typ in [5u8, 6] {
            assert_eq!(
                walk(&route_frame_segs(1, typ, 255, &[])),
                counted("ipv6"),
                "type {typ}"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_overrun_stays_blank() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0x05, 255])),
                counted("ipv6"),
                "ext {ext} rtalert 255"
            );
            assert_eq!(
                walk(&opts_frame(ext, &[0, 0, 0, 0, 0, 1])),
                blank(),
                "ext {ext} five Pad1 then type 1"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_padn_overruns_header_walks_ipip() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0x01, 6])),
                proved(&["10.9.9.9"]),
                "ext {ext}"
            );
        }
    }

    #[test]
    fn hopopt_six_pad1_walks_ipip() {
        assert_eq!(
            walk(&opts_frame(0, &[0, 0, 0, 0, 0, 0])),
            proved(&["10.9.9.9"])
        );
    }

    #[test]
    fn hopopt_padn_len_40_walks_and_41_stays_blank() {
        assert_eq!(walk(&opts_frame(0, &[0x01, 40])), proved(&["10.9.9.9"]));
        assert_eq!(walk(&opts_frame(0, &[0x01, 41])), blank());
    }

    #[test]
    fn hopopt_and_dstopts_calipso_short_stays_blank() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0x07])),
                counted("ipv6"),
                "ext {ext} CALIPSO on 8-byte header"
            );
        }
    }

    #[test]
    fn hopopt_calipso_cmpt255_stays_blank() {
        let options = [0x07, 8, 0, 0, 0, 0, 255, 0, 0, 0];
        assert_eq!(walk(&opts_frame_hdr(0, 1, &options)), counted("ipv6"));
    }

    #[test]
    fn hopopt_and_dstopts_apn6_last_tlv_short_stays_blank() {
        let ip = ipv4_tso(0x45, 16);
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame_ip(ext, 0, &last_tlv(0x13), &ip)),
                counted("ipv6"),
                "ext {ext}"
            );
        }
        assert_eq!(
            walk(&opts_frame_ip(
                0,
                1,
                &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x13],
                &ip
            )),
            counted("ipv6")
        );
        assert_eq!(
            walk(&opts_frame_ip(0, 0, &last_tlv(0x13), &ipv4_tso(0x45, 19))),
            counted("ipv6")
        );
    }

    #[test]
    fn hopopt_and_dstopts_smf_last_tlv_short_stays_blank() {
        let ip = ipv4_tso(0x4f, 16);
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame_ip(ext, 0, &last_tlv(0x08), &ip)),
                counted("ipv6"),
                "ext {ext}"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_jumbo_len0_trailing_0x40_walks_ipip() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0xc2, 0, 0, 0, 0, 0x40])),
                proved(&["10.9.9.9"]),
                "ext {ext}"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_jumbo_first_tlv_of_8_walks_ipip() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0xc2, 4, 0, 1, 0, 0])),
                proved(&["10.9.9.9"]),
                "ext {ext}"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_jumbo_opt_len_overruns_capture_stays_blank() {
        for ext in [0u8, 60] {
            assert_eq!(
                walk(&opts_frame(ext, &[0xc2, 0xff, 0, 1, 0, 0])),
                blank(),
                "ext {ext} jumbo opt_len 255"
            );
            assert_eq!(
                walk(&opts_frame(ext, &[0xc2, 41])),
                blank(),
                "ext {ext} jumbo opt_len 41"
            );
            assert_eq!(
                walk(&opts_frame(ext, &[0, 0, 0, 0, 0xc2, 255])),
                blank(),
                "ext {ext} four Pad1 then jumbo opt_len 255"
            );
            assert_eq!(
                walk(&opts_frame(ext, &[0, 0, 0, 0, 0, 0xc2])),
                blank(),
                "ext {ext} five Pad1 then jumbo as last header byte"
            );
        }
    }

    #[test]
    fn hopopt_and_dstopts_jumbo_leftover_tlv_is_counted() {
        let jumbo = [0xc2, 4, 0, 1, 0, 0];
        let prefixes: [&[u8]; 4] = [&[0, 0], &[1, 0], &[0, 0, 0, 0, 0], &[0, 0, 0, 0, 0, 0, 0]];
        for ext in [0u8, 60] {
            for prefix in prefixes {
                for leftover in [0x07u8, 0x13, 0x04, 0x05] {
                    let mut options = prefix.to_vec();
                    options.extend_from_slice(&jumbo);
                    options.extend_from_slice(&[leftover, 0, 0, 0, 0, 0]);
                    let hdrlen = (2 + options.len()).div_ceil(8).saturating_sub(1) as u8;
                    assert_eq!(
                        walk(&opts_frame_hdr(ext, hdrlen, &options)),
                        counted("ipv6"),
                        "ext {ext} prefix {prefix:?} leftover {leftover:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn hopopt_and_dstopts_tel_rtalert_dff_leftover_jumbo_stays_blank() {
        for ext in [0u8, 60] {
            for typ in [0x04u8, 0x05, 0xee] {
                assert_eq!(
                    walk(&opts_frame(ext, &[typ, 0, 0xc2, 0, 0, 0x40])),
                    counted("ipv6"),
                    "ext {ext} typ {typ:#x}"
                );
            }
        }
    }

    const CLIENT: [u8; 4] = [10, 0, 0, 1];
    const SERVER: [u8; 4] = [10, 255, 255, 1];
    const V6_CLIENT: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const V6_SERVER: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    fn eth_ipv4_tcp(src: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        eth_ipv4_tcp_seq(src, sport, dport, 1, payload)
    }

    fn eth_ipv4_tcp_seq(src: [u8; 4], sport: u16, dport: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        eth_ipv4_tcp_flow(src, SERVER, sport, dport, seq, payload)
    }

    fn eth_ipv4_tcp_flow(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        eth_ipv4_tcp_flow_flags(src, dst, sport, dport, seq, 0x18, payload)
    }

    fn eth_ipv4_tcp_fin(src: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        eth_ipv4_tcp_flow_flags(src, SERVER, sport, dport, 1, 0x19, payload)
    }

    fn eth_ipv4_tcp_flow_flags(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::from(sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0, 0x50, flags, 0, 64, 0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 6, 0, 0];
        let total = (20 + tcp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(&tcp);
        let mut eth = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        eth.extend_from_slice(&ip);
        eth
    }

    fn eth_ipv6_tcp_flow(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        eth_ipv6_tcp_flow_flags(src, dst, sport, dport, seq, 0x18, payload)
    }

    fn eth_ipv6_tcp_flow_flags(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::from(sport.to_be_bytes());
        tcp.extend_from_slice(&dport.to_be_bytes());
        tcp.extend_from_slice(&seq.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0, 0x50, flags, 0, 64, 0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let mut frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x86, 0xdd, 0x60, 0, 0, 0,
        ];
        frame.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        frame.push(6);
        frame.push(64);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&tcp);
        frame
    }

    fn sni_hello(name: &str) -> Vec<u8> {
        sni_hello_host(name.as_bytes())
    }

    fn sni_hello_host(host: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x00, 0x2f, 1, 0]);
        let entry_len = 1 + 2 + host.len();
        let sni_data_len = 2 + entry_len;
        let ext_len = 4 + sni_data_len;
        body.extend_from_slice(&(ext_len as u16).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&(sni_data_len as u16).to_be_bytes());
        body.extend_from_slice(&(entry_len as u16).to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        body.extend_from_slice(host);
        let hs_len = body.len() as u32;
        let mut hs = vec![1, (hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn walk_tls(captured: &[u8]) -> Cell {
        walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured,
            },
            &mut IpSrc::query(false, true),
        )
    }

    fn walk_http(captured: &[u8]) -> Cell {
        walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured,
            },
            &mut IpSrc::fields(false, false, true),
        )
    }

    #[test]
    fn tls_sni_on_443() {
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &sni_hello("www.example.com"));
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, ["www.example.com"]);
        assert_eq!(cell.values, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn tls_sni_on_ipv6() {
        let hello = sni_hello("v6.example");
        let mut tcp = vec![
            0xc3, 0x50, 0x01, 0xbb, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x18, 0, 64, 0, 0, 0, 0,
        ];
        tcp.extend_from_slice(&hello);
        let frame = eth_ipv6(6, tcp.len() as u16, &tcp);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, ["v6.example"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn no_sni_client_hello_is_blank() {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x00, 0x2f, 1, 0, 0, 0]);
        let hs_len = body.len() as u32;
        let mut hs = vec![1, (hs_len >> 16) as u8, (hs_len >> 8) as u8, hs_len as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &rec);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_on_443_is_blank() {
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, b"GET / HTTP/1.1\r\nHost: x\r\n");
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_host_on_80() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, ["www.example.com"]);
        assert_eq!(cell.counted, None);
        assert_eq!(cell.values, [] as [&str; 0]);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
    }

    #[test]
    fn http_host_on_8080_and_3689() {
        for port in [8080u16, 3689] {
            let frame = eth_ipv4_tcp(
                [10, 0, 0, 1],
                50000,
                port,
                b"GET / HTTP/1.1\r\nHost: alt.example\r\n\r\n",
            );
            let cell = walk_http(&frame);
            assert_eq!(cell.http_host, ["alt.example"], "{port}");
            assert_eq!(cell.counted, None, "{port}");
        }
    }

    #[test]
    fn http_on_443_is_counted_heuristic() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            443,
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http-heuristic"));
    }

    #[test]
    fn http_incomplete_headers_are_counted() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: cut.example",
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    #[test]
    fn http_retransmit_prints_once() {
        let payload = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";
        let first = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 80, 1, payload);
        let second = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 80, 1, payload);
        let mut session = IpSrc::fields(false, false, true);
        let a = walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured: &first,
            },
            &mut session,
        );
        let b = walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured: &second,
            },
            &mut session,
        );
        assert_eq!(a.http_host, ["www.example.com"]);
        assert_eq!(a.counted, None);
        assert_eq!(b.http_host, [] as [&str; 0]);
        assert_eq!(b.counted, None);
    }

    #[test]
    fn http_same_seq_longer_is_continuation() {
        let first = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let second = b"GET / HTTP/1.1\r\nHost: inner.example\r\n\r\n";
        assert_eq!(first.len(), 35);
        assert_eq!(second.len(), 39);
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, second),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    #[test]
    fn http_same_seq_longer_after_handshake_is_continuation() {
        let first = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let second = b"GET / HTTP/1.1\r\nHost: inner.example\r\n\r\n";
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 0, 0x02, b""),
            eth_ipv4_tcp_flow_flags(SERVER, CLIENT, 80, 50000, 0, 0x12, b""),
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, 0x10, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, second),
        ]);
        for cell in &cells[..3] {
            assert_eq!(cell.http_host, [] as [&str; 0]);
            assert_eq!(cell.counted, None);
        }
        assert_eq!(cells[3].http_host, ["a.example"]);
        assert_eq!(cells[3].counted, None);
        assert_eq!(cells[4].http_host, [] as [&str; 0]);
        assert_eq!(cells[4].counted, Some("http"));
    }

    #[test]
    fn http_same_seq_same_length_retransmit_stays_blank() {
        let first = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let second = b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n";
        assert_eq!(first.len(), 35);
        assert_eq!(second.len(), 35);
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, second),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
    }

    #[test]
    fn http_same_seq_shorter_is_retransmit() {
        let first = b"GET / HTTP/1.1\r\nHost: inner.example\r\n\r\n";
        let second = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        assert_eq!(first.len(), 39);
        assert_eq!(second.len(), 35);
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, second),
        ]);
        assert_eq!(cells[0].http_host, ["inner.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
    }

    #[test]
    fn http_same_seq_open_response_prefix_then_get_stays_blank() {
        let resp = b"HTTP/1.1 200 OK\r\nHost: st.example\r\n\r\n";
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, &resp[..20]),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, INNER_GET),
        ]);
        assert_eq!(cells[0].http_host, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("http"));
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    #[test]
    fn http_overlapping_later_seq_is_continuation() {
        for seq in [2u32, 5, 35] {
            let cells = walk_http_frames(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, seq, INNER_GET),
            ]);
            assert_eq!(cells[0].http_host, ["a.example"], "seq {seq}");
            assert_eq!(cells[0].counted, None, "seq {seq}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "seq {seq}");
            assert_eq!(cells[1].counted, Some("http"), "seq {seq}");
        }
    }

    #[test]
    fn http_in_order_seq_after_first_payload_prints_host() {
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 36, INNER_GET),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, ["inner.example"]);
        assert_eq!(cells[1].counted, None);
    }

    #[test]
    fn http_gap_after_nxtseq_is_not_http() {
        for seq in [37u32, 100] {
            let cells = walk_http_frames(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, seq, INNER_GET),
            ]);
            assert_eq!(cells[0].http_host, ["a.example"], "seq {seq}");
            assert_eq!(cells[0].counted, None, "seq {seq}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "seq {seq}");
            assert_eq!(cells[1].counted, None, "seq {seq}");
        }
    }

    #[test]
    fn http_syn_payload_nxtseq_skips_seq_plus_len() {
        for (label, flags) in SYN_HTTP_FLAGS {
            let cells = syn_http_then(flags, 35, 80);
            assert_eq!(cells[0].http_host, ["a.example"], "{label} extra");
            assert_eq!(cells[0].counted, None, "{label} extra");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{label} extra");
            assert_eq!(cells[1].counted, Some("http"), "{label} extra");
        }
        let ipv6 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x1a, GET_A),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 35, INNER_GET),
        ]);
        assert_eq!(ipv6[0].http_host, ["a.example"]);
        assert_eq!(ipv6[0].counted, None);
        assert_eq!(ipv6[1].http_host, [] as [&str; 0]);
        assert_eq!(ipv6[1].counted, Some("http"));
        let port = syn_http_then(0x1a, 35, 8080);
        assert_eq!(port[0].http_host, ["a.example"]);
        assert_eq!(port[0].counted, None);
        assert_eq!(port[1].http_host, [] as [&str; 0]);
        assert_eq!(port[1].counted, Some("http"));
    }

    #[test]
    fn http_syn_payload_nxtseq_prints_in_order_after_syn() {
        for (label, flags) in SYN_HTTP_FLAGS {
            let cells = syn_http_then(flags, 36, 80);
            assert_eq!(cells[0].http_host, ["a.example"], "{label} drop");
            assert_eq!(cells[0].counted, None, "{label} drop");
            assert_eq!(cells[1].http_host, ["inner.example"], "{label} drop");
            assert_eq!(cells[1].counted, None, "{label} drop");
        }
        let ipv6 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x1a, GET_A),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 36, INNER_GET),
        ]);
        assert_first_a_then_inner(&ipv6, "ipv6-syn");
        let port = syn_http_then(0x1a, 36, 8080);
        assert_first_a_then_inner(&port, "8080-syn");
    }

    #[test]
    fn http_empty_syn_then_get_at_seq_1_prints_host() {
        for (label, flags) in EMPTY_SYN_FLAGS {
            let cells = empty_syn_then_get(flags, 1, 80, 0x18);
            assert_eq!(cells[0].http_host, [] as [&str; 0], "{label}");
            assert_eq!(cells[0].counted, None, "{label}");
            assert_eq!(cells[1].http_host, ["a.example"], "{label}");
            assert_eq!(cells[1].counted, None, "{label}");
        }
        let isn = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x02, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1001, GET_A),
        ]);
        assert_eq!(isn[0].http_host, [] as [&str; 0]);
        assert_eq!(isn[0].counted, None);
        assert_eq!(isn[1].http_host, ["a.example"]);
        assert_eq!(isn[1].counted, None);
        let handshake = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 0, 0x02, b""),
            eth_ipv4_tcp_flow_flags(SERVER, CLIENT, 80, 50000, 0, 0x12, b""),
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, 0x10, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
        ]);
        assert_eq!(handshake[3].http_host, ["a.example"]);
        assert_eq!(handshake[3].counted, None);
    }

    #[test]
    fn http_empty_syn_then_get_not_at_nxtseq_is_not_http() {
        for (label, flags) in EMPTY_SYN_FLAGS {
            let counted = empty_syn_then_get(flags, 0, 80, 0x18);
            assert_empty_syn_then_counted(&counted, &format!("{label} seq 0"));
            let blank = empty_syn_then_get(flags, 2, 80, 0x18);
            assert_empty_syn_then_blank(&blank, &format!("{label} seq 2"));
        }
        let psh0 = empty_syn_then_get(0x02, 0, 80, 0x08);
        assert_empty_syn_then_counted(&psh0, "psh-no-ack seq 0");
        let psh2 = empty_syn_then_get(0x02, 2, 80, 0x08);
        assert_empty_syn_then_blank(&psh2, "psh-no-ack seq 2");
        let v6_0 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x02, b""),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 0, GET_A),
        ]);
        assert_empty_syn_then_counted(&v6_0, "ipv6 seq 0");
        let v6_2 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x02, b""),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 2, GET_A),
        ]);
        assert_empty_syn_then_blank(&v6_2, "ipv6 seq 2");
        for dport in [8080u16, 3128] {
            let counted = empty_syn_then_get(0x02, 0, dport, 0x18);
            assert_empty_syn_then_counted(&counted, &format!("{dport} seq 0"));
            let blank = empty_syn_then_get(0x02, 2, dport, 0x18);
            assert_empty_syn_then_blank(&blank, &format!("{dport} seq 2"));
        }
        let src80_0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x02, b""),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, 0, GET_A),
        ]);
        assert_empty_syn_then_counted(&src80_0, "src80 seq 0");
        let src80_2 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x02, b""),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, 2, GET_A),
        ]);
        assert_empty_syn_then_blank(&src80_2, "src80 seq 2");
        let isn0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x02, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1000, GET_A),
        ]);
        assert_empty_syn_then_counted(&isn0, "isn seq 0");
        let isn2 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x02, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1002, GET_A),
        ]);
        assert_empty_syn_then_blank(&isn2, "isn seq 2");
        let hs0 = empty_syn_handshake_then_get(0);
        assert_eq!(hs0[0].http_host, [] as [&str; 0], "hs syn 0");
        assert_eq!(hs0[0].counted, None, "hs syn 0");
        assert_eq!(hs0[3].http_host, [] as [&str; 0], "hs get 0");
        assert_eq!(hs0[3].counted, Some("http"), "hs get 0");
        let hs2 = empty_syn_handshake_then_get(2);
        assert_eq!(hs2[0].http_host, [] as [&str; 0], "hs syn 2");
        assert_eq!(hs2[0].counted, None, "hs syn 2");
        assert_eq!(hs2[3].http_host, [] as [&str; 0], "hs get 2");
        assert_eq!(hs2[3].counted, None, "hs get 2");
    }

    #[test]
    fn http_empty_syn_rst_then_get_at_seq_1_prints_host() {
        for (label, flags) in SYN_RST_FLAGS {
            let cells = empty_syn_then_get(flags, 1, 80, 0x18);
            assert_eq!(cells[0].http_host, [] as [&str; 0], "{label}");
            assert_eq!(cells[0].counted, None, "{label}");
            assert_eq!(cells[1].http_host, ["a.example"], "{label}");
            assert_eq!(cells[1].counted, None, "{label}");
        }
        let isn = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x06, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1001, GET_A),
        ]);
        assert_eq!(isn[0].http_host, [] as [&str; 0]);
        assert_eq!(isn[0].counted, None);
        assert_eq!(isn[1].http_host, ["a.example"]);
        assert_eq!(isn[1].counted, None);
    }

    #[test]
    fn http_empty_syn_rst_then_get_not_at_nxtseq_is_not_http() {
        for (label, flags) in SYN_RST_FLAGS {
            let counted = empty_syn_then_get(flags, 0, 80, 0x18);
            assert_empty_syn_then_counted(&counted, &format!("{label} seq 0"));
            let blank = empty_syn_then_get(flags, 2, 80, 0x18);
            assert_empty_syn_then_blank(&blank, &format!("{label} seq 2"));
        }
        let v6_0 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x06, b""),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 0, GET_A),
        ]);
        assert_empty_syn_then_counted(&v6_0, "ipv6 seq 0");
        let v6_2 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x06, b""),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 2, GET_A),
        ]);
        assert_empty_syn_then_blank(&v6_2, "ipv6 seq 2");
        for dport in [8080u16, 3128] {
            let counted = empty_syn_then_get(0x06, 0, dport, 0x18);
            assert_empty_syn_then_counted(&counted, &format!("{dport} seq 0"));
            let blank = empty_syn_then_get(0x06, 2, dport, 0x18);
            assert_empty_syn_then_blank(&blank, &format!("{dport} seq 2"));
        }
        let src80_0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x06, b""),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, 0, GET_A),
        ]);
        assert_empty_syn_then_counted(&src80_0, "src80 seq 0");
        let src80_2 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x06, b""),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, 2, GET_A),
        ]);
        assert_empty_syn_then_blank(&src80_2, "src80 seq 2");
        let isn0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x06, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1000, GET_A),
        ]);
        assert_empty_syn_then_counted(&isn0, "isn seq 0");
        let isn2 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x06, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1002, GET_A),
        ]);
        assert_empty_syn_then_blank(&isn2, "isn seq 2");
    }

    #[test]
    fn http_syn_rst_payload_then_later_get_is_not_http() {
        for (label, flags) in SYN_RST_FLAGS {
            let counted = syn_rst_payload_then(flags, 0, 80);
            assert_empty_syn_then_counted(&counted, &format!("{label} seq 0"));
            for seq in [35u32, 36, 37] {
                let cells = syn_rst_payload_then(flags, seq, 80);
                assert_empty_syn_then_blank(&cells, &format!("{label} seq {seq}"));
            }
        }
        let v6_0 = walk_http_frames(&[
            eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x06, GET_A),
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 0, INNER_GET),
        ]);
        assert_empty_syn_then_counted(&v6_0, "ipv6 seq 0");
        for seq in [35u32, 36, 37] {
            let v6 = walk_http_frames(&[
                eth_ipv6_tcp_flow_flags(V6_CLIENT, V6_SERVER, 50000, 80, 0, 0x06, GET_A),
                eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, seq, INNER_GET),
            ]);
            assert_empty_syn_then_blank(&v6, &format!("ipv6 seq {seq}"));
            for dport in [8080u16, 3128] {
                let cells = syn_rst_payload_then(0x06, seq, dport);
                assert_empty_syn_then_blank(&cells, &format!("{dport} seq {seq}"));
            }
            let src80 = walk_http_frames(&[
                eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x06, GET_A),
                eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, seq, INNER_GET),
            ]);
            assert_empty_syn_then_blank(&src80, &format!("src80 seq {seq}"));
            let isn = walk_http_frames(&[
                eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x06, GET_A),
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1000 + seq, INNER_GET),
            ]);
            assert_empty_syn_then_blank(&isn, &format!("isn seq {seq}"));
        }
        for dport in [8080u16, 3128] {
            let cells = syn_rst_payload_then(0x06, 0, dport);
            assert_empty_syn_then_counted(&cells, &format!("{dport} seq 0"));
        }
        let src80_0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 80, 50000, 0, 0x06, GET_A),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 80, 50000, 0, INNER_GET),
        ]);
        assert_empty_syn_then_counted(&src80_0, "src80 seq 0");
        let isn0 = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1000, 0x06, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1000, INNER_GET),
        ]);
        assert_empty_syn_then_counted(&isn0, "isn seq 0");
    }

    #[test]
    fn http_syn_rst_payload_then_get_at_seq_1_prints_host() {
        for (label, flags) in SYN_RST_FLAGS {
            let cells = syn_rst_payload_then(flags, 1, 80);
            assert_eq!(cells[0].http_host, [] as [&str; 0], "{label}");
            assert_eq!(cells[0].counted, None, "{label}");
            assert_eq!(cells[1].http_host, ["inner.example"], "{label}");
            assert_eq!(cells[1].counted, None, "{label}");
        }
    }

    #[test]
    fn http_get_fin_without_syn_still_prints_in_order() {
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, 0x19, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 36, INNER_GET),
        ]);
        assert_first_a_then_inner(&cells, "get-fin");
    }

    #[test]
    fn http_unproved_prefix_extend_suffix_counts_in_order_inner() {
        for n in [1usize, 2, 3, 17, 18, 19, 20] {
            let cells = truncated_suffix_then_in_order(&INNER_GET[..n]);
            assert_eq!(cells[0].http_host, ["a.example"], "cut {n}");
            assert_eq!(cells[0].counted, None, "cut {n}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "cut {n}");
            assert_eq!(cells[1].counted, Some("http"), "cut {n}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "cut {n}");
            assert_eq!(cells[2].counted, Some("http"), "cut {n}");
        }
        let cut = b"GET / HTTP/1.1\r\nHost: ";
        let cells = truncated_suffix_then_in_order(cut);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http"));
        let mut second = vec![b'X'];
        second.extend_from_slice(b"GET / HTTP/1.1\r\nHos");
        let nxtseq = 35 + second.len() as u32;
        let overlap = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 35, &second),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, nxtseq, INNER_GET),
        ]);
        assert_eq!(overlap[0].http_host, ["a.example"]);
        assert_eq!(overlap[0].counted, None);
        assert_eq!(overlap[1].http_host, [] as [&str; 0]);
        assert_eq!(overlap[1].counted, Some("http"));
        assert_eq!(overlap[2].http_host, [] as [&str; 0]);
        assert_eq!(overlap[2].counted, Some("http"));
    }

    #[test]
    fn http_unproved_prefix_extend_host_value_only_is_counted() {
        let mut mid = GET_A.to_vec();
        mid.extend_from_slice(b"GET / HTTP/1.1\r\nHost: ");
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, &mid),
            eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                80,
                1 + mid.len() as u32,
                b"inner.example\r\n\r\n",
            ),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http"));
    }

    #[test]
    fn http_split_headers_then_overlap_at_seq_1_is_continuation() {
        let full = b"GET / HTTP/1.1\r\nHost: split.example\r\n\r\n";
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, &full[..20]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 21, &full[20..]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, INNER_GET),
        ]);
        assert_eq!(cells[0].http_host, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("http"));
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, None);
    }

    #[test]
    fn http_same_seq_prefix_extension_non_request_stays_blank() {
        for extra in [b"X".as_slice(), b"not a request".as_slice()] {
            let mut second = GET_A.to_vec();
            second.extend_from_slice(extra);
            let cells = walk_http_frames(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
                eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, &second),
            ]);
            assert_eq!(cells[0].http_host, ["a.example"], "{extra:?}");
            assert_eq!(cells[0].counted, None, "{extra:?}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{extra:?}");
            assert_eq!(cells[1].counted, Some("http"), "{extra:?}");
        }
    }

    #[test]
    fn http_rst_does_not_print_host() {
        let payload = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        for flags in [0x04u8, 0x14, 0x1c, 0x05, 0x06] {
            let frame = eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, flags, payload);
            let cell = walk_http(&frame);
            assert_eq!(cell.http_host, [] as [&str; 0], "{flags:#x}");
            assert_eq!(cell.counted, None, "{flags:#x}");
        }
        for flags in [0x18u8, 0x10, 0x01, 0x02, 0x12] {
            let frame = eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, flags, payload);
            let cell = walk_http(&frame);
            assert_eq!(cell.http_host, ["a.example"], "{flags:#x}");
            assert_eq!(cell.counted, None, "{flags:#x}");
        }
    }

    #[test]
    fn http_no_host_is_blank_not_counted() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            80,
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n",
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_chunked_is_counted() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            80,
            b"POST / HTTP/1.1\r\nHost: chunk.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    #[test]
    fn http_heuristic_split_counts_the_completing_segment() {
        let full = b"GET / HTTP/1.1\r\nHost: split.example\r\n\r\n";
        let cut = full.len() / 2;
        let first = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 12345, 1, &full[..cut]);
        let second = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 12345, 1 + cut as u32, &full[cut..]);
        let mut session = IpSrc::fields(false, false, true);
        let a = walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured: &first,
            },
            &mut session,
        );
        let b = walk_ip_src(
            &Frame {
                link_type: ETHERNET,
                captured: &second,
            },
            &mut session,
        );
        assert_eq!(a.http_host, [] as [&str; 0]);
        assert_eq!(a.counted, Some("http-heuristic"));
        assert_eq!(b.http_host, [] as [&str; 0]);
        assert_eq!(b.counted, Some("http-heuristic"));
    }

    #[test]
    fn http_over_tls_on_443_is_counted() {
        let frame = eth_ipv4_tcp(
            [10, 0, 0, 1],
            50000,
            443,
            &[
                0x17, 0x03, 0x03, 0x00, 0x10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            ],
        );
        let cell = walk_http(&frame);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http-over-tls"));
    }

    #[test]
    fn http_udp_ssdp_is_counted() {
        let payload = b"NOTIFY * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\n\r\n";
        let mut udp = Vec::from(1900u16.to_be_bytes());
        udp.extend_from_slice(&1900u16.to_be_bytes());
        udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(payload);
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        let total = (20 + udp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&[10, 0, 0, 1, 239, 255, 255, 250]);
        ip.extend_from_slice(&udp);
        let mut eth = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0, 0, 0, 1, 0x08, 0x00,
        ];
        eth.extend_from_slice(&ip);
        let cell = walk_http(&eth);
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http-udp"));
    }

    fn walk_http_frames(frames: &[Vec<u8>]) -> Vec<Cell> {
        let mut session = IpSrc::fields(false, false, true);
        frames
            .iter()
            .map(|captured| {
                walk_ip_src(
                    &Frame {
                        link_type: ETHERNET,
                        captured,
                    },
                    &mut session,
                )
            })
            .collect()
    }

    const SYN_HTTP_FLAGS: [(&str, u8); 5] = [
        ("syn", 0x02),
        ("syn-psh", 0x0a),
        ("syn-ack", 0x12),
        ("syn-psh-ack", 0x1a),
        ("syn-psh-ack-fin", 0x1b),
    ];

    const EMPTY_SYN_FLAGS: [(&str, u8); 5] = [
        ("syn", 0x02),
        ("syn-psh", 0x0a),
        ("syn-ack", 0x12),
        ("syn-fin", 0x03),
        ("syn-psh-ack", 0x1a),
    ];

    const SYN_RST_FLAGS: [(&str, u8); 4] = [
        ("syn-rst", 0x06),
        ("syn-rst-ack", 0x16),
        ("syn-rst-psh", 0x0e),
        ("syn-rst-fin", 0x07),
    ];

    fn syn_http_then(flags: u8, seq: u32, dport: u16) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, dport, 0, flags, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, dport, seq, INNER_GET),
        ])
    }

    fn empty_syn_then_get(flags: u8, seq: u32, dport: u16, get_flags: u8) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, dport, 0, flags, b""),
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, dport, seq, get_flags, GET_A),
        ])
    }

    fn syn_rst_payload_then(flags: u8, seq: u32, dport: u16) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, dport, 0, flags, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, dport, seq, INNER_GET),
        ])
    }

    fn empty_syn_handshake_then_get(seq: u32) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 0, 0x02, b""),
            eth_ipv4_tcp_flow_flags(SERVER, CLIENT, 80, 50000, 0, 0x12, b""),
            eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 80, 1, 0x10, b""),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, seq, GET_A),
        ])
    }

    fn assert_empty_syn_then_blank(cells: &[Cell], label: &str) {
        assert_eq!(cells[0].http_host, [] as [&str; 0], "{label} syn");
        assert_eq!(cells[0].counted, None, "{label} syn");
        assert_eq!(cells[1].http_host, [] as [&str; 0], "{label} get");
        assert_eq!(cells[1].counted, None, "{label} get");
    }

    fn assert_empty_syn_then_counted(cells: &[Cell], label: &str) {
        assert_eq!(cells[0].http_host, [] as [&str; 0], "{label} syn");
        assert_eq!(cells[0].counted, None, "{label} syn");
        assert_eq!(cells[1].http_host, [] as [&str; 0], "{label} get");
        assert_eq!(cells[1].counted, Some("http"), "{label} get");
    }

    fn truncated_suffix_then_in_order(cut: &[u8]) -> Vec<Cell> {
        let mut mid = GET_A.to_vec();
        mid.extend_from_slice(cut);
        walk_http_frames(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, GET_A),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1, &mid),
            eth_ipv4_tcp_seq(CLIENT, 50000, 80, 1 + mid.len() as u32, INNER_GET),
        ])
    }

    fn assert_first_a_then_inner(cells: &[Cell], label: &str) {
        assert_eq!(cells[0].http_host, ["a.example"], "{label}");
        assert_eq!(cells[0].counted, None, "{label}");
        assert_eq!(cells[1].http_host, ["inner.example"], "{label}");
        assert_eq!(cells[1].counted, None, "{label}");
    }

    fn http_req_resp_get(req: &[u8], resp: &[u8], later: &[u8]) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, req),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, resp),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1 + req.len() as u32, later),
        ])
    }

    fn http_req_resp_same_dir(req: &[u8], resp: &[u8], later: &[u8]) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, req),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, resp),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1 + resp.len() as u32, later),
        ])
    }

    fn http_req_interim_resp_get(
        req: &[u8],
        interim: &[u8],
        resp: &[u8],
        later: &[u8],
    ) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, req),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, interim),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1 + interim.len() as u32, resp),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1 + req.len() as u32, later),
        ])
    }

    fn assert_sstp_then_inner_is_tunnel(cells: &[Cell]) {
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http-tunnel"));
    }

    fn http_req_resp_get_ports(
        sport: u16,
        dport: u16,
        req: &[u8],
        resp: &[u8],
        later: &[u8],
    ) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, sport, dport, 1, req),
            eth_ipv4_tcp_flow(SERVER, CLIENT, dport, sport, 1, resp),
            eth_ipv4_tcp_flow(CLIENT, SERVER, sport, dport, 1 + req.len() as u32, later),
        ])
    }

    #[test]
    fn http_sstp_200_counts_a_later_get() {
        let cells = http_req_resp_get(
            b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
        );
        assert_sstp_then_inner_is_tunnel(&cells);
    }

    #[test]
    fn http_sstp_200_complete_headers_switch_without_a_body() {
        let resps = [
            b"HTTP/1.1 200 Connection Established\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 100\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: identity\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.0 200 Connection Established\r\n\r\n",
            b"ICY 200 Connection Established\r\n\r\n",
        ];
        for resp in resps {
            let cells = http_req_resp_get(SSTP_REQ, resp, INNER_GET);
            assert_sstp_then_inner_is_tunnel(&cells);
        }
        let cells = http_req_resp_get(
            SSTP_REQ,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            INNER_GET,
        );
        assert_sstp_then_inner_is_tunnel(&cells);
        let fin = walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, SSTP_REQ),
            eth_ipv4_tcp_flow_flags(
                SERVER,
                CLIENT,
                80,
                50000,
                1,
                0x19,
                b"HTTP/1.1 200 Connection Established\r\n\r\n",
            ),
            eth_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + SSTP_REQ.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_sstp_then_inner_is_tunnel(&fin);
        for port in [80u16, 8080, 3128] {
            let to_port = http_req_resp_get_ports(50000, port, SSTP_REQ, resps[0], INNER_GET);
            assert_sstp_then_inner_is_tunnel(&to_port);
            let from_port = http_req_resp_get_ports(port, 50000, SSTP_REQ, resps[0], INNER_GET);
            assert_sstp_then_inner_is_tunnel(&from_port);
        }
        const V6_CLIENT: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const V6_SERVER: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let ipv6 = walk_http_frames(&[
            eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 1, SSTP_REQ),
            eth_ipv6_tcp_flow(V6_SERVER, V6_CLIENT, 80, 50000, 1, resps[0]),
            eth_ipv6_tcp_flow(
                V6_CLIENT,
                V6_SERVER,
                50000,
                80,
                1 + SSTP_REQ.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_sstp_then_inner_is_tunnel(&ipv6);
    }

    const SSTP_REQ: &[u8] = b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\n";
    const SSTP_200: &[u8] = b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n";
    const GET_A: &[u8] = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    const INNER_GET: &[u8] = b"GET / HTTP/1.1\r\nHost: inner.example\r\n\r\n";

    #[test]
    fn http_sstp_1xx_then_200_counts_a_later_get() {
        let interims = [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 102 Processing\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        ];
        for interim in interims {
            let cells = http_req_interim_resp_get(SSTP_REQ, interim, SSTP_200, INNER_GET);
            assert_eq!(cells[0].http_host, ["sstp.example"], "{interim:?}");
            assert_eq!(cells[0].counted, None, "{interim:?}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{interim:?}");
            assert_eq!(cells[1].counted, None, "{interim:?}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "{interim:?}");
            assert_eq!(cells[2].counted, None, "{interim:?}");
            assert_eq!(cells[3].http_host, [] as [&str; 0], "{interim:?}");
            assert_eq!(cells[3].counted, Some("http-tunnel"), "{interim:?}");
        }
    }

    #[test]
    fn http_sstp_1xx_then_200_same_segment_leftover_is_tunnel() {
        let leftover = [SSTP_200, INNER_GET].concat();
        let interims = [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            b"HTTP/1.1 102 Processing\r\n\r\n",
            b"HTTP/1.1 103 Early Hints\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\n\r\n",
        ];
        for interim in interims {
            let cells = walk_http_frames(&[
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, SSTP_REQ),
                eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, interim),
                eth_ipv4_tcp_flow(
                    SERVER,
                    CLIENT,
                    80,
                    50000,
                    1 + interim.len() as u32,
                    &leftover,
                ),
            ]);
            assert_eq!(cells[0].http_host, ["sstp.example"], "{interim:?}");
            assert_eq!(cells[0].counted, None, "{interim:?}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{interim:?}");
            assert_eq!(cells[1].counted, None, "{interim:?}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "{interim:?}");
            assert_eq!(cells[2].counted, Some("http-tunnel"), "{interim:?}");
        }
    }

    #[test]
    fn http_sstp_two_100s_then_200_counts_a_later_get() {
        let c100 = b"HTTP/1.1 100 Continue\r\n\r\n";
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, SSTP_REQ),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, c100),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1 + c100.len() as u32, c100),
            eth_ipv4_tcp_flow(
                SERVER,
                CLIENT,
                80,
                50000,
                1 + 2 * c100.len() as u32,
                SSTP_200,
            ),
            eth_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + SSTP_REQ.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[4].http_host, [] as [&str; 0]);
        assert_eq!(cells[4].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_sstp_and_100_same_segment_then_200_counts_a_later_get() {
        let client = [SSTP_REQ, b"HTTP/1.1 100 Continue\r\n\r\n".as_slice()].concat();
        let cells = http_req_resp_get(&client, SSTP_200, INNER_GET);
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_sstp_same_segment_100_and_200_leftover_is_tunnel() {
        let leftover = [
            b"HTTP/1.1 100 Continue\r\n\r\n".as_slice(),
            SSTP_200,
            INNER_GET,
        ]
        .concat();
        let cells = http_req_resp(SSTP_REQ, &leftover);
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_sstp_2xx_then_200_still_prints_a_later_host() {
        let finals = [
            b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 203 Non-Authoritative Information\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\n\r\n",
        ];
        for resp in finals {
            let cells = http_req_interim_resp_get(SSTP_REQ, resp, SSTP_200, INNER_GET);
            assert_eq!(cells[0].http_host, ["sstp.example"], "{resp:?}");
            assert_eq!(cells[0].counted, None, "{resp:?}");
            assert_eq!(cells[3].http_host, ["inner.example"], "{resp:?}");
            assert_eq!(cells[3].counted, None, "{resp:?}");
        }
    }

    #[test]
    fn http_101_upgrade_with_transfer_encoding_counts_a_later_get() {
        let cells = http_req_resp_get(
            b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nTransfer-Encoding: identity\r\n\r\n",
            INNER_GET,
        );
        assert_eq!(cells[0].http_host, ["ws.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_101_upgrade_counts_a_later_get() {
        let later = b"GET / HTTP/1.1\r\nHost: after-upgrade.example\r\n\r\n";
        for proto in [b"websocket".as_slice(), b"h2c"] {
            let mut req = b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nUpgrade: ".to_vec();
            req.extend_from_slice(proto);
            req.extend_from_slice(b"\r\nConnection: Upgrade\r\n\r\n");
            let mut resp = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: ".to_vec();
            resp.extend_from_slice(proto);
            resp.extend_from_slice(b"\r\nConnection: Upgrade\r\nHost: sw.example\r\n\r\n");
            let cells = http_req_resp_get(&req, &resp, later);
            assert_eq!(
                cells[0].http_host,
                ["ws.example"],
                "{}",
                proto.escape_ascii()
            );
            assert_eq!(cells[0].counted, None, "{}", proto.escape_ascii());
            assert_eq!(
                cells[1].http_host,
                ["sw.example"],
                "{}",
                proto.escape_ascii()
            );
            assert_eq!(cells[1].counted, None, "{}", proto.escape_ascii());
            assert_eq!(
                cells[2].http_host,
                [] as [&str; 0],
                "{}",
                proto.escape_ascii()
            );
            assert_eq!(
                cells[2].counted,
                Some("http-tunnel"),
                "{}",
                proto.escape_ascii()
            );
        }
    }

    #[test]
    fn http_101_without_upgrade_still_prints_a_later_host() {
        let cells = http_req_resp_get(
            b"GET /chat HTTP/1.1\r\nHost: ws.example\r\n\r\n",
            b"HTTP/1.1 101 Switching Protocols\r\nHost: sw.example\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: after-upgrade.example\r\n\r\n",
        );
        assert_eq!(cells[0].http_host, ["ws.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, ["sw.example"]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].http_host, ["after-upgrade.example"]);
        assert_eq!(cells[2].counted, None);
    }

    #[test]
    fn http_connect_200_still_prints_a_later_host() {
        let cells = http_req_resp_get(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: after-connect.example\r\n\r\n",
        );
        assert_eq!(cells[0].http_host, ["example.com:443"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].http_host, ["after-connect.example"]);
        assert_eq!(cells[2].counted, None);
    }

    #[test]
    fn http_connect_200_without_content_length_still_prints_a_later_host() {
        let cells = http_req_resp_get(
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            INNER_GET,
        );
        assert_eq!(cells[0].http_host, ["example.com:443"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[2].http_host, ["inner.example"]);
        assert_eq!(cells[2].counted, None);
    }

    fn connect_req(uri: &str) -> Vec<u8> {
        let mut req = b"CONNECT ".to_vec();
        req.extend_from_slice(uri.as_bytes());
        req.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        req.extend_from_slice(uri.as_bytes());
        req.extend_from_slice(b"\r\n\r\n");
        req
    }

    const CONNECT_200: &[u8] = b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n";
    const CONNECT_201: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";

    #[test]
    fn http_connect_2xx_non_http_uri_port_counts_a_later_get() {
        let ports = [
            21u16, 22, 23, 25, 53, 110, 143, 587, 1194, 1883, 3306, 5060, 5432, 5900, 6379,
        ];
        for port in ports {
            let uri = format!("example.com:{port}");
            let cells = http_req_resp_get(&connect_req(&uri), CONNECT_200, INNER_GET);
            assert_eq!(cells[0].http_host, [uri.as_str()], "{port}");
            assert_eq!(cells[0].counted, None, "{port}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{port}");
            assert_eq!(cells[1].counted, None, "{port}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "{port}");
            assert_eq!(cells[2].counted, Some("http-tunnel"), "{port}");
        }
    }

    #[test]
    fn http_connect_no_port_or_201_counts_a_later_get() {
        let req = connect_req("example.com");
        for resp in [CONNECT_200, CONNECT_201] {
            let cells = http_req_resp_get(&req, resp, INNER_GET);
            assert_eq!(cells[0].http_host, ["example.com"], "{resp:?}");
            assert_eq!(cells[0].counted, None, "{resp:?}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "{resp:?}");
            assert_eq!(cells[2].counted, Some("http-tunnel"), "{resp:?}");
        }
        let cells = http_req_resp_get(&connect_req("example.com:22"), CONNECT_201, INNER_GET);
        assert_eq!(cells[0].http_host, ["example.com:22"]);
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http-tunnel"));
        let cells = http_req_resp_get(
            &connect_req("example.com:22"),
            b"HTTP/1.1 201 Created\r\n\r\n",
            INNER_GET,
        );
        assert_eq!(cells[0].http_host, ["example.com:22"]);
        assert_eq!(cells[2].http_host, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_connect_http_or_tls_uri_port_still_prints_a_later_get() {
        for port in [443u16, 80, 8080, 465, 993, 995] {
            let uri = format!("example.com:{port}");
            let cells = http_req_resp_get(&connect_req(&uri), CONNECT_200, INNER_GET);
            assert_eq!(cells[0].http_host, [uri.as_str()], "{port}");
            assert_eq!(cells[0].counted, None, "{port}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{port}");
            assert_eq!(cells[1].counted, None, "{port}");
            assert_eq!(cells[2].http_host, ["inner.example"], "{port}");
            assert_eq!(cells[2].counted, None, "{port}");
        }
    }

    #[test]
    fn http_desegment_body_counts_a_later_same_direction_get() {
        let get = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let resps = [
            b"HTTP/1.1 200 OK\r\nHost: resp.example\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];
        for resp in resps {
            let cells = http_req_resp_same_dir(get, resp, INNER_GET);
            assert_eq!(cells[0].http_host, ["a.example"], "{resp:?}");
            assert_eq!(cells[0].counted, None, "{resp:?}");
            assert_eq!(cells[1].http_host, [] as [&str; 0], "{resp:?}");
            assert_eq!(cells[1].counted, Some("http"), "{resp:?}");
            assert_eq!(cells[2].http_host, [] as [&str; 0], "{resp:?}");
            assert_eq!(cells[2].counted, Some("http"), "{resp:?}");
        }
        let post = b"POST / HTTP/1.1\r\nHost: post.example\r\nContent-Length: 100\r\n\r\n";
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, post),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1 + post.len() as u32, INNER_GET),
        ]);
        assert_eq!(cells[0].http_host, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("http"));
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
        let mut pipeline = get.to_vec();
        pipeline.extend_from_slice(post);
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &pipeline),
            eth_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + pipeline.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    const HTTP2_MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    fn cl24_magic_then_get(start: &[u8]) -> Vec<u8> {
        let mut payload = start.to_vec();
        payload.extend_from_slice(b"\r\nHost: a.example\r\nContent-Length: 24\r\n\r\n");
        payload.extend_from_slice(HTTP2_MAGIC);
        payload.extend_from_slice(INNER_GET);
        payload
    }
    const HTTP2_PREFIX: &[u8] = b"PRI * HTTP/2.0\r\n\r\n";
    const HTTP2_FIRST_LINE: &[u8] = b"PRI * HTTP/2.0\r\n";
    const HTTP2_V6_CLIENT: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    const HTTP2_V6_SERVER: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    fn http2_then_get(preface: &[u8], opposite: bool) -> Vec<Cell> {
        http2_then_get_ipv4(CLIENT, SERVER, 50000, 80, preface, opposite)
    }

    fn http2_then_get_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        preface: &[u8],
        opposite: bool,
    ) -> Vec<Cell> {
        let later = eth_ipv4_tcp_flow(
            if opposite { dst } else { src },
            if opposite { src } else { dst },
            if opposite { dport } else { sport },
            if opposite { sport } else { dport },
            if opposite {
                1
            } else {
                1 + preface.len() as u32
            },
            INNER_GET,
        );
        walk_http_frames(&[eth_ipv4_tcp_flow(src, dst, sport, dport, 1, preface), later])
    }

    fn assert_http2_then_get_is_counted(cells: &[Cell]) {
        assert_eq!(cells[0].http_host, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("http"));
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    fn eth_vlan_ipv4_tcp_flow(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let frame = eth_ipv4_tcp_flow(src, dst, sport, dport, seq, payload);
        let mut tagged = Vec::with_capacity(frame.len() + 4);
        tagged.extend_from_slice(&frame[..12]);
        tagged.extend_from_slice(&[0x81, 0x00, 0x00, 0x01]);
        tagged.extend_from_slice(&frame[12..]);
        tagged
    }

    fn leading_crlf_magic() -> Vec<u8> {
        let mut preface = b"\r\n".to_vec();
        preface.extend_from_slice(HTTP2_MAGIC);
        preface
    }

    #[test]
    fn http2_preface_on_named_http_counts_later_segments() {
        let crlf_magic = leading_crlf_magic();
        for preface in [
            HTTP2_MAGIC,
            HTTP2_PREFIX,
            HTTP2_FIRST_LINE,
            crlf_magic.as_slice(),
        ] {
            assert_http2_then_get_is_counted(&http2_then_get(preface, false));
            assert_http2_then_get_is_counted(&http2_then_get(preface, true));
        }
        for (src, dst, sport, dport) in [
            (CLIENT, SERVER, 50000u16, 80u16),
            (SERVER, CLIENT, 80, 50000),
            (CLIENT, SERVER, 50000, 8080),
        ] {
            for preface in [HTTP2_FIRST_LINE, HTTP2_MAGIC] {
                assert_http2_then_get_is_counted(&http2_then_get_ipv4(
                    src, dst, sport, dport, preface, false,
                ));
                assert_http2_then_get_is_counted(&http2_then_get_ipv4(
                    src, dst, sport, dport, preface, true,
                ));
            }
        }
        let v6 = walk_http_frames(&[
            eth_ipv6_tcp_flow(
                HTTP2_V6_CLIENT,
                HTTP2_V6_SERVER,
                50000,
                80,
                1,
                HTTP2_FIRST_LINE,
            ),
            eth_ipv6_tcp_flow(
                HTTP2_V6_CLIENT,
                HTTP2_V6_SERVER,
                50000,
                80,
                1 + HTTP2_FIRST_LINE.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_http2_then_get_is_counted(&v6);
        let vlan = walk_http_frames(&[
            eth_vlan_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, HTTP2_FIRST_LINE),
            eth_vlan_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + HTTP2_FIRST_LINE.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_http2_then_get_is_counted(&vlan);
        let crlf = walk_http_frames(&[
            eth_vlan_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &crlf_magic),
            eth_vlan_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + crlf_magic.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_http2_then_get_is_counted(&crlf);
        let mut leftover = HTTP2_MAGIC.to_vec();
        leftover.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &leftover));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    fn http1_then_http2_then_get(first: &[u8], leftover: &[u8]) -> Vec<Cell> {
        http1_then_http2_then_get_ipv4(CLIENT, SERVER, 50000, 80, first, leftover)
    }

    fn http1_then_http2_then_get_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        first: &[u8],
        leftover: &[u8],
    ) -> Vec<Cell> {
        let mut payload = first.to_vec();
        payload.extend_from_slice(leftover);
        walk_http_frames(&[
            eth_ipv4_tcp_flow(src, dst, sport, dport, 1, &payload),
            eth_ipv4_tcp_flow(src, dst, sport, dport, 1 + payload.len() as u32, INNER_GET),
        ])
    }

    fn assert_http1_http2_then_blank(cells: &[Cell], host: &str) {
        assert_eq!(cells[0].http_host, [host]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    #[test]
    fn http2_leftover_after_http1_counts_later_segments() {
        let firsts = [
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nHost: a.example\r\n\r\n",
        ];
        for first in firsts {
            for leftover in [HTTP2_MAGIC, HTTP2_FIRST_LINE] {
                assert_http1_http2_then_blank(
                    &http1_then_http2_then_get(first, leftover),
                    "a.example",
                );
            }
        }
        for leftover in [HTTP2_MAGIC, HTTP2_FIRST_LINE] {
            let cells = http1_then_http2_then_get(
                b"NOTIFY / HTTP/1.1\r\nHost: a.example\r\n\r\n",
                leftover,
            );
            assert_eq!(cells[0].http_host, [] as [&str; 0]);
            assert_eq!(cells[0].counted, Some("http"));
            assert_eq!(cells[1].http_host, [] as [&str; 0]);
            assert_eq!(cells[1].counted, Some("http"));
        }
        let get = firsts[0];
        for (src, dst, sport, dport) in [
            (CLIENT, SERVER, 50000u16, 80u16),
            (SERVER, CLIENT, 80, 50000),
            (CLIENT, SERVER, 50000, 8080),
        ] {
            assert_http1_http2_then_blank(
                &http1_then_http2_then_get_ipv4(src, dst, sport, dport, get, HTTP2_MAGIC),
                "a.example",
            );
        }
        let mut payload = get.to_vec();
        payload.extend_from_slice(HTTP2_MAGIC);
        let v6 = walk_http_frames(&[
            eth_ipv6_tcp_flow(HTTP2_V6_CLIENT, HTTP2_V6_SERVER, 50000, 80, 1, &payload),
            eth_ipv6_tcp_flow(
                HTTP2_V6_CLIENT,
                HTTP2_V6_SERVER,
                50000,
                80,
                1 + payload.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_http1_http2_then_blank(&v6, "a.example");
        let vlan = walk_http_frames(&[
            eth_vlan_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &payload),
            eth_vlan_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1 + payload.len() as u32,
                INNER_GET,
            ),
        ]);
        assert_http1_http2_then_blank(&vlan, "a.example");
    }

    #[test]
    fn http_content_length_magic_body_still_prints_leftover_get() {
        assert_eq!(HTTP2_MAGIC.len(), 24);
        let starts = [
            b"GET / HTTP/1.1".as_slice(),
            b"PUT / HTTP/1.1",
            b"OPTIONS / HTTP/1.1",
            b"POST / HTTP/1.1",
            b"HTTP/1.1 200 OK",
        ];
        for start in starts {
            let cell = walk_http(&eth_ipv4_tcp_flow(
                CLIENT,
                SERVER,
                50000,
                80,
                1,
                &cl24_magic_then_get(start),
            ));
            assert_eq!(
                cell.http_host,
                ["a.example", "inner.example"],
                "{}",
                start.escape_ascii()
            );
            assert_eq!(cell.counted, None, "{}", start.escape_ascii());
        }
        let no_body = walk_http(&eth_ipv4_tcp_flow(
            CLIENT,
            SERVER,
            50000,
            80,
            1,
            &cl24_magic_then_get(b"HTTP/1.1 204 No Content"),
        ));
        assert_eq!(no_body.http_host, [] as [&str; 0]);
        assert_eq!(no_body.counted, Some("http"));
        let cl0 = walk_http(&eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &{
            let mut payload =
                b"GET / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\n".to_vec();
            payload.extend_from_slice(HTTP2_MAGIC);
            payload.extend_from_slice(INNER_GET);
            payload
        }));
        assert_eq!(cl0.http_host, ["a.example"]);
        assert_eq!(cl0.counted, None);
    }

    #[test]
    fn http_content_length_magic_body_later_frame_is_counted() {
        let mut first =
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 24\r\n\r\n".to_vec();
        first.extend_from_slice(HTTP2_MAGIC);
        let cells = walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &first),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1 + first.len() as u32, INNER_GET),
        ]);
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[0].counted, None);
        // A later frame after a CL-24 Magic body is a counted miss
        // (allowed): the unbounded-body HTTP/2 stick also covers a
        // Content-Length body that consumed the rest of the payload.
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http"));
    }

    #[test]
    fn http_desegment_body_opposite_direction_still_prints() {
        let cells = http_req_resp_get(
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nHost: resp.example\r\n\r\n",
            INNER_GET,
        );
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[2].http_host, ["inner.example"]);
        assert_eq!(cells[2].counted, None);
    }

    #[test]
    fn http_head_200_still_prints_a_later_opposite_host() {
        let cells = http_req_resp_get(
            b"HEAD / HTTP/1.1\r\nHost: a.example\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nHost: resp.example\r\n\r\n",
            INNER_GET,
        );
        assert_eq!(cells[0].http_host, ["a.example"]);
        assert_eq!(cells[2].http_host, ["inner.example"]);
        assert_eq!(cells[2].counted, None);
    }

    fn http_req_resp(req: &[u8], resp: &[u8]) -> Vec<Cell> {
        walk_http_frames(&[
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, req),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, resp),
        ])
    }

    #[test]
    fn http_101_upgrade_same_segment_leftover_is_tunnel() {
        let leftovers = [
            (
                b"websocket".as_slice(),
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nHost: sw.example\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n".as_slice(),
                &["sw.example"][..],
            ),
            (
                b"foo",
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: foo\r\nHost: sw.example\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n",
                &["sw.example"],
            ),
            (
                b"websocket-no-host",
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n",
                &[],
            ),
        ];
        for (label, resp, hosts) in leftovers {
            let cells = http_req_resp(
                b"GET /chat HTTP/1.1\r\nHost: ws.example\r\nUpgrade: websocket\r\n\r\n",
                resp,
            );
            assert_eq!(
                cells[0].http_host,
                ["ws.example"],
                "{}",
                label.escape_ascii()
            );
            assert_eq!(cells[0].counted, None, "{}", label.escape_ascii());
            assert_eq!(cells[1].http_host, hosts, "{}", label.escape_ascii());
            assert_eq!(
                cells[1].counted,
                Some("http-tunnel"),
                "{}",
                label.escape_ascii()
            );
        }
    }

    #[test]
    fn http_sstp_same_segment_leftover_is_tunnel() {
        let cells = http_req_resp(
            b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n",
        );
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].http_host, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("http-tunnel"));

        let cells = http_req_resp(
            b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\n",
            b"HTTP/1.1 200 Connection Established\r\nContent-Length: 4\r\nHost: resp.example\r\n\r\nxxxxGET / HTTP/1.1\r\nHost: after.example\r\n\r\n",
        );
        assert_eq!(cells[0].http_host, ["sstp.example"]);
        assert_eq!(cells[1].http_host, ["resp.example"]);
        assert_eq!(cells[1].counted, Some("http-tunnel"));
    }

    #[test]
    fn http_connect_200_same_segment_leftover_still_prints() {
        for uri in ["example.com:443", "example.com:22", "example.com:80"] {
            let mut leftover = CONNECT_200.to_vec();
            leftover.extend_from_slice(b"GET / HTTP/1.1\r\nHost: after-connect.example\r\n\r\n");
            let cells = http_req_resp(&connect_req(uri), &leftover);
            assert_eq!(cells[0].http_host, [uri], "{uri}");
            assert_eq!(cells[0].counted, None, "{uri}");
            assert_eq!(cells[1].http_host, ["after-connect.example"], "{uri}");
            assert_eq!(cells[1].counted, None, "{uri}");
        }
    }

    fn http_cl_then(status: &[u8], pad: &[u8]) -> Vec<u8> {
        let mut payload = status.to_vec();
        payload.extend_from_slice(b"\r\nHost: st.example\r\nContent-Length: 4\r\n\r\n");
        payload.extend_from_slice(pad);
        payload.extend_from_slice(b"GET / HTTP/1.1\r\nHost: after.example\r\n\r\n");
        payload
    }

    #[test]
    fn http_rfc_no_body_content_length_leftover_matches_tshark() {
        let statuses = [
            b"HTTP/1.1 100 Continue".as_slice(),
            b"HTTP/1.1 101 Switching Protocols",
            b"HTTP/1.1 102 Processing",
            b"HTTP/1.1 204 No Content",
            b"HTTP/1.1 304 Not Modified",
            b"ICY 204 No Content",
        ];
        const V6_CLIENT: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        const V6_SERVER: [u8; 16] = [0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        for status in statuses {
            let extra = http_cl_then(status, b"");
            let drop = http_cl_then(status, b"xxxx");
            let frames = [
                eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, &extra),
                eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, &drop),
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 80, 1, &extra),
                eth_ipv6_tcp_flow(V6_SERVER, V6_CLIENT, 80, 50000, 1, &extra),
                eth_ipv6_tcp_flow(V6_SERVER, V6_CLIENT, 80, 50000, 1, &drop),
            ];
            for frame in &frames {
                let cell = walk_http(frame);
                assert_eq!(cell.http_host, [] as [&str; 0], "{status:?}");
                assert_eq!(cell.counted, Some("http"), "{status:?}");
            }
        }
        for status in [
            b"HTTP/1.1 200 OK".as_slice(),
            b"HTTP/1.1 203 Non-Authoritative Information",
        ] {
            let extra = walk_http(&eth_ipv4_tcp_flow(
                SERVER,
                CLIENT,
                80,
                50000,
                1,
                &http_cl_then(status, b""),
            ));
            assert_eq!(extra.http_host, ["st.example"], "{status:?}");
            assert_eq!(extra.counted, None, "{status:?}");
            let drop = walk_http(&eth_ipv4_tcp_flow(
                SERVER,
                CLIENT,
                80,
                50000,
                1,
                &http_cl_then(status, b"xxxx"),
            ));
            assert_eq!(
                drop.http_host,
                ["st.example", "after.example"],
                "{status:?}"
            );
            assert_eq!(drop.counted, None, "{status:?}");
        }
        let upgrade = walk_http(&eth_ipv4_tcp_flow(
            SERVER,
            CLIENT,
            80,
            50000,
            1,
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nHost: sw.example\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n",
        ));
        assert_eq!(upgrade.http_host, ["sw.example"]);
        assert_eq!(upgrade.counted, Some("http-tunnel"));
    }

    #[test]
    fn http_sstp_request_and_200_same_segment_leftover_is_tunnel() {
        let payload = b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\nHTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n";
        let with_resp = b"SSTP_DUPLEX_POST / HTTP/1.1\r\nHost: sstp.example\r\n\r\nHTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\nHost: resp.example\r\n\r\nGET / HTTP/1.1\r\nHost: after.example\r\n\r\n";
        for (src, dst, sport, dport) in [
            (CLIENT, SERVER, 50000u16, 80u16),
            (SERVER, CLIENT, 80, 50000),
        ] {
            let cell = walk_http(&eth_ipv4_tcp_flow(src, dst, sport, dport, 1, payload));
            assert_eq!(cell.http_host, ["sstp.example"], "{sport}->{dport}");
            assert_eq!(cell.counted, Some("http-tunnel"), "{sport}->{dport}");
            let cell = walk_http(&eth_ipv4_tcp_flow(src, dst, sport, dport, 1, with_resp));
            assert_eq!(
                cell.http_host,
                ["sstp.example", "resp.example"],
                "{sport}->{dport} resp"
            );
            assert_eq!(cell.counted, Some("http-tunnel"), "{sport}->{dport} resp");
        }
    }

    #[test]
    fn http_extra_crlf_pipeline_prints_both_hosts() {
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n\r\nGET /b HTTP/1.1\r\nHost: b.example\r\n\r\n",
        ));
        assert_eq!(cell.http_host, ["a.example", "b.example"]);
        assert_eq!(cell.counted, None);
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\n\r\nGET /b HTTP/1.1\r\nHost: b.example\r\n\r\n",
        ));
        assert_eq!(cell.http_host, ["a.example", "b.example"]);
        assert_eq!(cell.counted, None);
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n\r\n\r\nGET /b HTTP/1.1\r\nHost: b.example\r\n\r\n",
        ));
        assert_eq!(cell.http_host, ["a.example"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_long_status_token_without_fin_is_counted() {
        let payloads = [
            b"HTTP/1.1 1010 X\r\nHost: st.example\r\n\r\nhello".as_slice(),
            b"HTTP/1.1 2040 X\r\nHost: st.example\r\n\r\nhello",
            b"HTTP/1.1 3040 X\r\nHost: st.example\r\n\r\nhello",
            b"HTTP/1.1 1000 X\r\nHost: st.example\r\n\r\nhello",
            b"HTTP/1.1 101X X\r\nHost: st.example\r\n\r\nhello",
            b"HTTP/1.1 204X X\r\nHost: st.example\r\n\r\nhello",
            b"ICY 1010 X\r\nHost: st.example\r\n\r\nhello",
        ];
        for payload in payloads {
            let cell = walk_http(&eth_ipv4_tcp(SERVER, 80, 50000, payload));
            assert_eq!(cell.http_host, [] as [&str; 0], "{payload:?}");
            assert_eq!(cell.counted, Some("http"), "{payload:?}");
            let cell = walk_http(&eth_ipv4_tcp_fin(SERVER, 80, 50000, payload));
            assert_eq!(cell.http_host, ["st.example"], "{payload:?}");
            assert_eq!(cell.counted, None, "{payload:?}");
        }
        let cell = walk_http(&eth_ipv4_tcp(
            SERVER,
            80,
            50000,
            b"HTTP/1.1 101 Switching Protocols\r\nHost: st.example\r\n\r\nhello",
        ));
        assert_eq!(cell.http_host, ["st.example"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_trailing_cr_blank_is_counted() {
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: cr.example\r\n\r",
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\rHost: cr.example\r\r",
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: cr.example\r\n\r\n",
        ));
        assert_eq!(cell.http_host, ["cr.example"]);
        assert_eq!(cell.counted, None);
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: cr.example\r",
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    #[test]
    fn http_content_length_vt_ff_and_nul_are_counted_without_a_body() {
        let unreadable = [
            b"POST / HTTP/1.1\r\nHost: cllead.example\r\nContent-Length: \x0b4\r\n\r\n".as_slice(),
            b"POST / HTTP/1.1\r\nHost: cllead.example\r\nContent-Length: \x0c4\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: cllead.example\r\nContent-Length: 4\x0c\r\n\r\n",
        ];
        for payload in unreadable {
            let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, payload));
            assert_eq!(cell.http_host, [] as [&str; 0], "{payload:?}");
            assert_eq!(cell.counted, Some("http"), "{payload:?}");
            let mut with_body = payload.to_vec();
            with_body.extend_from_slice(b"body");
            let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &with_body));
            assert_eq!(cell.http_host, [] as [&str; 0], "{payload:?}");
            assert_eq!(cell.counted, Some("http"), "{payload:?}");
        }
        let nul = b"POST / HTTP/1.1\r\nHost: cllead.example\r\nContent-Length: 4\x00\r\n\r\n";
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, nul));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let mut with_body = nul.to_vec();
        with_body.extend_from_slice(b"body");
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &with_body));
        assert_eq!(cell.http_host, ["cllead.example"]);
        assert_eq!(cell.counted, None);
    }

    fn http_junk_cl4(start: &[u8], after_junk: &[u8]) -> Vec<u8> {
        let mut payload = start.to_vec();
        payload.extend_from_slice(b"\r\nHost: a.example\r\nContent-Length: 4\r\nnot-a-header\r\n");
        payload.extend_from_slice(after_junk);
        payload.extend_from_slice(INNER_GET);
        payload
    }

    #[test]
    fn http_no_colon_content_length_without_body_after_blank_is_counted() {
        let starts = [
            b"HTTP/1.1 200 OK".as_slice(),
            b"HTTP/1.1 201 Created",
            b"POST / HTTP/1.1",
            b"GET / HTTP/1.1",
        ];
        for start in starts {
            for pad in [b"xxxx".as_slice(), b""] {
                let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &http_junk_cl4(start, pad)));
                assert_eq!(cell.http_host, [] as [&str; 0], "{:?} {:?}", start, pad);
                assert_eq!(cell.counted, Some("http"), "{:?} {:?}", start, pad);
            }
        }
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &http_junk_cl4(b"HTTP/1.1 200 OK", b"\r\nxxxx"),
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let cell = walk_http(&eth_ipv4_tcp_fin(
            CLIENT,
            50000,
            80,
            &http_junk_cl4(b"HTTP/1.1 200 OK", b"xxxx"),
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    fn http_after_junk(start: &[u8], rest: &[u8]) -> Vec<u8> {
        let mut payload = start.to_vec();
        payload.extend_from_slice(b"\r\nHost: a.example\r\nnot-a-header\r\n");
        payload.extend_from_slice(rest);
        payload
    }

    #[test]
    fn http_no_colon_later_content_length_and_chunked_are_counted() {
        let extras = [
            http_after_junk(
                b"POST / HTTP/1.1",
                b"Content-Length: 100\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            http_after_junk(b"GET / HTTP/1.1", b"Content-Length: 4\r\n\r\n"),
            http_after_junk(b"POST / HTTP/1.1", b"junk2\r\nContent-Length: 50\r\n\r\n"),
            b"POST / HTTP/1.1\r\nHost: a.example\r\n extra\r\nContent-Length: 50\r\n\r\n".to_vec(),
            http_after_junk(
                b"NOTIFY / HTTP/1.1",
                b"Content-Length: 100\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            http_after_junk(
                b"OPTIONS / HTTP/1.1",
                b"Content-Length: 100\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            http_after_junk(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked\r\n\r\n"),
            http_after_junk(b"POST / HTTP/1.1", b"Transfer-Encoding: chunked\r\n\r\n1"),
        ];
        for payload in extras {
            let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &payload));
            assert_eq!(
                cell.http_host,
                [] as [&str; 0],
                "{}",
                payload.escape_ascii()
            );
            assert_eq!(cell.counted, Some("http"), "{}", payload.escape_ascii());
        }
        let mut complete = http_after_junk(
            b"POST / HTTP/1.1",
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        );
        complete.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &complete));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let mut with_body = http_after_junk(b"POST / HTTP/1.1", b"Content-Length: 4\r\n\r\nxxxx");
        with_body.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &with_body));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &http_after_junk(
                b"HTTP/1.1 204 No Content",
                b"Content-Length: 100\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let mut fin = http_after_junk(b"POST / HTTP/1.1", b"Content-Length: 100\r\n\r\n");
        fin.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp_fin(CLIENT, 50000, 80, &fin));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    #[test]
    fn http_content_length_trailing_vt_leftover_is_continuation() {
        let mut payload =
            b"POST / HTTP/1.1\r\nHost: cl.example\r\nContent-Length: 4\x0b\r\n\r\nxxxx".to_vec();
        payload.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &payload));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"POST / HTTP/1.1\r\nHost: cl.example\r\nContent-Length: 4\x0b\r\n\r\n",
        ));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
        let mut lead =
            b"POST / HTTP/1.1\r\nHost: cllead.example\r\nContent-Length: \x0b4\r\n\r\nxxxx"
                .to_vec();
        lead.extend_from_slice(INNER_GET);
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &lead));
        assert_eq!(cell.http_host, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("http"));
    }

    fn get_then_http(rest: &[u8]) -> Vec<u8> {
        let mut payload = GET_A.to_vec();
        payload.extend_from_slice(rest);
        payload
    }

    fn assert_counted_a_example(frame: &[u8], label: &str) {
        let cell = walk_http(frame);
        assert_eq!(cell.http_host, ["a.example"], "{label}");
        assert_eq!(cell.counted, Some("http"), "{label}");
    }

    fn assert_counted_hosts_on_named_ports(payload: &[u8], hosts: &[&str], label: &str) {
        let frames = [
            (eth_ipv4_tcp(CLIENT, 50000, 80, payload), label.to_string()),
            (
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 8080, 1, payload),
                format!("{label} dest 8080"),
            ),
            (
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 3128, 1, payload),
                format!("{label} dest 3128"),
            ),
            (
                eth_ipv4_tcp_flow(SERVER, CLIENT, 80, 50000, 1, payload),
                format!("{label} src 80"),
            ),
            (
                eth_ipv6_tcp_flow(V6_CLIENT, V6_SERVER, 50000, 80, 1, payload),
                format!("{label} ipv6"),
            ),
        ];
        for (frame, port_label) in frames {
            let cell = walk_http(&frame);
            assert_eq!(cell.http_host, hosts, "{port_label}");
            assert_eq!(cell.counted, Some("http"), "{port_label}");
        }
    }

    fn assert_counted_a_on_named_ports(payload: &[u8], label: &str) {
        assert_counted_hosts_on_named_ports(payload, &["a.example"], label);
    }

    #[test]
    fn http_leftover_notify_after_get_is_counted() {
        let leftovers = [
            b"NOTIFY / HTTP/1.1\r\nHost: n.example\r\n\r\n".as_slice(),
            b"SUBSCRIBE / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"UNSUBSCRIBE / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"M-NOTIFY / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"SEARCH / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"PROPFIND / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"TRACE / HTTP/1.1\r\nHost: n.example\r\n\r\n",
        ];
        for rest in leftovers {
            assert_counted_a_example(
                &eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(rest)),
                &rest.escape_ascii().to_string(),
            );
        }
        assert_counted_a_on_named_ports(
            &get_then_http(b"NOTIFY / HTTP/1.1\r\nHost: n.example\r\n\r\n"),
            "leftover NOTIFY",
        );
        assert_counted_a_example(
            &eth_ipv4_tcp(
                CLIENT,
                50000,
                80,
                b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\nNOTIFY / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            ),
            "OPTIONS then NOTIFY",
        );
        assert_counted_a_example(
            &eth_ipv4_tcp(
                CLIENT,
                50000,
                80,
                b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\nNOTIFY / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            ),
            "POST CL 0 then NOTIFY",
        );
    }

    #[test]
    fn http_leftover_no_colon_after_get_is_counted() {
        let payload = get_then_http(b"GET / HTTP/1.1\r\nHost: b.example\r\nnot-a-header\r\n\r\n");
        assert_counted_a_on_named_ports(&payload, "leftover no-colon");
        let solo = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: b.example\r\nnot-a-header\r\n\r\n",
        ));
        assert_eq!(solo.http_host, [] as [&str; 0]);
        assert_eq!(solo.counted, Some("http"));
    }

    #[test]
    fn http_leftover_rfc_no_body_content_length_after_get_is_counted() {
        let rests = [
            b"HTTP/1.1 204 No Content\r\nHost: b.example\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 304 Not Modified\r\nHost: b.example\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\nHost: b.example\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nHost: b.example\r\nContent-Length: 4\r\n\r\nxxxx",
        ];
        for rest in rests {
            assert_counted_a_example(
                &eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(rest)),
                &rest.escape_ascii().to_string(),
            );
        }
        assert_counted_a_on_named_ports(
            &get_then_http(
                b"HTTP/1.1 204 No Content\r\nHost: b.example\r\nContent-Length: 0\r\n\r\n",
            ),
            "leftover 204 CL 0",
        );
    }

    #[test]
    fn http_leftover_unreadable_content_length_after_get_is_counted() {
        let payload = get_then_http(
            b"POST / HTTP/1.1\r\nHost: cl.example\r\nContent-Length: 4\x0b\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
        );
        assert_counted_a_on_named_ports(&payload, "leftover unreadable CL");
    }

    fn rpc_message(method: &[u8]) -> Vec<u8> {
        let mut rest = method.to_vec();
        rest.extend_from_slice(b" / HTTP/1.1\r\nHost: rpc.example\r\n\r\n");
        rest
    }

    fn mid_header_get(inner: &[u8]) -> Vec<u8> {
        let mut rest = b"GET / HTTP/1.1\r\nHost: b.example\r\n".to_vec();
        rest.extend_from_slice(inner);
        rest.extend_from_slice(b"\r\nHost: inner.example\r\n\r\n");
        rest
    }

    #[test]
    fn http_leftover_rpc_after_get_is_counted() {
        for method in [b"RPC_IN_DATA".as_slice(), b"RPC_OUT_DATA", b"RPC_CONNECT"] {
            assert_counted_a_example(
                &eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(&rpc_message(method))),
                &method.escape_ascii().to_string(),
            );
        }
        assert_counted_a_on_named_ports(
            &get_then_http(&rpc_message(b"RPC_IN_DATA")),
            "leftover RPC_IN_DATA",
        );
        let mut two_gets = get_then_http(b"GET / HTTP/1.1\r\nHost: b.example\r\n\r\n");
        two_gets.extend_from_slice(&rpc_message(b"RPC_IN_DATA"));
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &two_gets));
        assert_eq!(cell.http_host, ["a.example", "b.example"]);
        assert_eq!(cell.counted, Some("http"));
        let mut get_rpc_get = get_then_http(&rpc_message(b"RPC_IN_DATA"));
        get_rpc_get.extend_from_slice(INNER_GET);
        assert_counted_a_example(
            &eth_ipv4_tcp(CLIENT, 50000, 80, &get_rpc_get),
            "GET then RPC then GET",
        );
        assert_counted_a_example(
            &eth_ipv4_tcp(
                CLIENT,
                50000,
                80,
                b"HTTP/1.1 204 No Content\r\nHost: a.example\r\n\r\nRPC_IN_DATA / HTTP/1.1\r\nHost: rpc.example\r\n\r\n",
            ),
            "204 no-CL then RPC",
        );
        assert_counted_hosts_on_named_ports(
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\nRPC_IN_DATA / HTTP/1.1\r\nHost: rpc.example\r\n\r\n",
            &[],
            "no-Host GET then RPC",
        );
        let solo = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &rpc_message(b"RPC_IN_DATA"),
        ));
        assert_eq!(solo.http_host, [] as [&str; 0]);
        assert_eq!(solo.counted, Some("http"));
    }

    #[test]
    fn http_leftover_mid_header_request_after_get_is_counted() {
        let inners = [
            b"GET / HTTP/1.1".as_slice(),
            b"POST / HTTP/1.1",
            b"HTTP/1.1 200 OK",
            b"ICY 200",
        ];
        for inner in inners {
            assert_counted_a_example(
                &eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(&mid_header_get(inner))),
                &inner.escape_ascii().to_string(),
            );
        }
        assert_counted_a_on_named_ports(
            &get_then_http(&mid_header_get(b"GET / HTTP/1.1")),
            "leftover mid-header GET",
        );
        assert_counted_a_example(
            &eth_ipv4_tcp(
                CLIENT,
                50000,
                80,
                b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\nGET / HTTP/1.1\r\nHost: b.example\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            "OPTIONS then mid-header GET",
        );
        assert_counted_a_example(
            &eth_ipv4_tcp(
                CLIENT,
                50000,
                80,
                b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\nHost: b.example\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            "POST CL 0 then mid-header GET",
        );
        assert_counted_hosts_on_named_ports(
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\nGET / HTTP/1.1\r\nHost: b.example\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            &[],
            "no-Host GET then mid-header GET",
        );
        let solo = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &mid_header_get(b"GET / HTTP/1.1"),
        ));
        assert_eq!(solo.http_host, [] as [&str; 0]);
        assert_eq!(solo.counted, Some("http"));
    }

    #[test]
    fn http_leftover_short_post_after_get_still_prints() {
        let payload =
            get_then_http(b"POST / HTTP/1.1\r\nHost: b.example\r\nContent-Length: 100\r\n\r\nno");
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &payload));
        assert_eq!(cell.http_host, ["a.example"]);
        assert_eq!(cell.counted, None);
    }

    fn leftover_after_head(rest: &[u8]) -> Vec<u8> {
        let mut payload = b"HEAD / HTTP/1.1\r\nHost: h.example\r\n\r\n".to_vec();
        payload.extend_from_slice(rest);
        payload
    }

    #[test]
    fn http_leftover_incomplete_200_after_head_is_counted() {
        let rests = [
            b"HTTP/1.1 200 OK\r\nHost: r.example\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nHost: r.example\r\nContent-Length: 100\r\n\r\nno",
            b"HTTP/1.1 200 OK\r\nHost: r.example\r\nContent-Length: 100\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
        ];
        for rest in rests {
            let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &leftover_after_head(rest)));
            assert_eq!(cell.http_host, ["h.example"], "{}", rest.escape_ascii());
            assert_eq!(cell.counted, Some("http"), "{}", rest.escape_ascii());
        }
        assert_counted_hosts_on_named_ports(
            &leftover_after_head(
                b"HTTP/1.1 200 OK\r\nHost: r.example\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
            &["h.example"],
            "leftover incomplete 200 after HEAD",
        );
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\nHEAD / HTTP/1.1\r\nHost: h.example\r\n\r\nHTTP/1.1 200 OK\r\nHost: r.example\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
        ));
        assert_eq!(cell.http_host, ["a.example", "h.example"]);
        assert_eq!(cell.counted, Some("http"));
        assert_counted_hosts_on_named_ports(
            b"HEAD / HTTP/1.1\r\nUser-Agent: x\r\n\r\nHTTP/1.1 200 OK\r\nHost: r.example\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            &[],
            "no-Host HEAD then incomplete 200",
        );
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &leftover_after_head(
                b"HTTP/1.1 200 OK\r\nHost: r.example\r\nContent-Length: 0\r\n\r\nGET / HTTP/1.1\r\nHost: inner.example\r\n\r\n",
            ),
        ));
        assert_eq!(cell.http_host, ["h.example", "r.example", "inner.example"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn http_leftover_host_header_after_get_is_counted() {
        let rests = [
            b"Host: n.example\r\n\r\n".as_slice(),
            b"X-Foo: bar\r\nHost: n.example\r\n\r\n",
            b"FOO:BAR / HTTP/1.1\r\nHost: n.example\r\n\r\n",
            b"Host:n.example\r\n\r\n",
            b"Host:\tn.example\r\n\r\n",
            b"X-Foo:bar\r\nHost: n.example\r\n\r\n",
            b"FOO:BAR\r\nHost: n.example\r\n\r\n",
            b"Content-Length:4\r\n\r\nxxxxGET / HTTP/1.1\r\nHost: n.example\r\n\r\n",
        ];
        for rest in rests {
            assert_counted_a_example(
                &eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(rest)),
                &rest.escape_ascii().to_string(),
            );
        }
        assert_counted_a_on_named_ports(
            &get_then_http(b"Host: n.example\r\n\r\n"),
            "leftover Host header",
        );
        assert_counted_a_on_named_ports(
            &get_then_http(b"Host:n.example\r\n\r\n"),
            "compact leftover Host",
        );
        let after_complete = [
            (
                b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\nHost: n.example\r\n\r\n".as_slice(),
                "OPTIONS then leftover Host",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\nHost: n.example\r\n\r\n",
                "POST CL 0 then leftover Host",
            ),
            (
                b"HTTP/1.1 204 No Content\r\nHost: a.example\r\n\r\nHost: n.example\r\n\r\n",
                "204 no-CL then leftover Host",
            ),
            (
                b"OPTIONS * HTTP/1.1\r\nHost: a.example\r\n\r\nHost:n.example\r\n\r\n",
                "OPTIONS then compact leftover Host",
            ),
            (
                b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 0\r\n\r\nHost:n.example\r\n\r\n",
                "POST CL 0 then compact leftover Host",
            ),
            (
                b"HTTP/1.1 204 No Content\r\nHost: a.example\r\n\r\nHost:n.example\r\n\r\n",
                "204 no-CL then compact leftover Host",
            ),
        ];
        for (payload, label) in after_complete {
            assert_counted_a_example(&eth_ipv4_tcp(CLIENT, 50000, 80, payload), label);
        }
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &leftover_after_head(b"Host:n.example\r\n\r\n"),
        ));
        assert_eq!(cell.http_host, ["h.example"]);
        assert_eq!(cell.counted, Some("http"));
        assert_counted_hosts_on_named_ports(
            b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\nHost:n.example\r\n\r\n",
            &[],
            "no-Host GET then compact leftover Host",
        );
        let cell = walk_http(&eth_ipv4_tcp(CLIENT, 50000, 80, &get_then_http(b"junk")));
        assert_eq!(cell.http_host, ["a.example"]);
        assert_eq!(cell.counted, None);
        let cell = walk_http(&eth_ipv4_tcp(
            CLIENT,
            50000,
            80,
            &get_then_http(b"not-a-header\r\nHost: n.example\r\n\r\n"),
        ));
        assert_eq!(cell.http_host, ["a.example"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn truncated_tls_record_is_counted() {
        let mut hello = sni_hello("cut.example");
        hello.truncate(hello.len() - 8);
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &hello);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("tls-handshake"));
    }

    #[test]
    fn smtp_client_hello_is_counted() {
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 25, &sni_hello("mail.example"));
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("tls-handshake"));
    }

    #[test]
    fn ip_src_query_does_not_fill_sni() {
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &sni_hello("www.example.com"));
        let cell = walk(&frame);
        assert_eq!(cell.values, ["10.0.0.1"]);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("may-reject"));
    }

    fn walk_tls_seq(frames: &[Vec<u8>]) -> Vec<Cell> {
        let mut session = IpSrc::query(false, true);
        frames
            .iter()
            .map(|captured| {
                walk_ip_src(
                    &Frame {
                        link_type: ETHERNET,
                        captured,
                    },
                    &mut session,
                )
            })
            .collect()
    }

    fn tls_hello_record(msg_type: u8, body: &[u8]) -> Vec<u8> {
        let hs_len = body.len() as u32;
        let mut hs = vec![
            msg_type,
            (hs_len >> 16) as u8,
            (hs_len >> 8) as u8,
            hs_len as u8,
        ];
        hs.extend_from_slice(body);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn tls_server_hello() -> Vec<u8> {
        let mut body = Vec::from(0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x2f]);
        body.push(0);
        tls_hello_record(2, &body)
    }

    fn grease_sni_hello(name: &str) -> Vec<u8> {
        let mut hello = sni_hello(name);
        hello[1..3].copy_from_slice(&0x0a0au16.to_be_bytes());
        hello
    }

    fn bump_handshake_u24(mut rec: Vec<u8>, extra: u32) -> Vec<u8> {
        let msg_len = (u32::from(rec[6]) << 16) | (u32::from(rec[7]) << 8) | u32::from(rec[8]);
        let n = msg_len + extra;
        rec[6] = (n >> 16) as u8;
        rec[7] = (n >> 8) as u8;
        rec[8] = n as u8;
        rec
    }

    fn tls_record_leftover(mut rec: Vec<u8>, leftover: &[u8]) -> Vec<u8> {
        let n = u16::from_be_bytes([rec[3], rec[4]]) as usize + leftover.len();
        rec[3..5].copy_from_slice(&(n as u16).to_be_bytes());
        rec.extend_from_slice(leftover);
        rec
    }

    fn tls_hello_request(version: u16) -> Vec<u8> {
        let mut rec = vec![0x16];
        rec.extend_from_slice(&version.to_be_bytes());
        rec.extend_from_slice(&[0x00, 0x04, 0x00, 0x00, 0x00, 0x00]);
        rec
    }

    fn two_hello_requests_leftover(leftover: &[u8]) -> Vec<u8> {
        let mut body = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        body.extend_from_slice(leftover);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);
        rec
    }

    #[test]
    fn split_client_hello_prints_sni_on_the_completing_segment() {
        let hello = sni_hello("www.example.com");
        let cut = 40;
        assert!(hello.len() > cut);
        let first = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 443, 1, &hello[..cut]);
        let second = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 443, 1 + cut as u32, &hello[cut..]);
        let cells = walk_tls_seq(&[first, second]);
        assert_eq!(cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, ["www.example.com"]);
        assert_eq!(cells[1].counted, None);
    }

    #[test]
    fn split_client_hello_before_record_header_prints_sni() {
        let hello = sni_hello("www.example.com");
        for cut in 1..5 {
            let first = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 443, 1, &hello[..cut]);
            let second = eth_ipv4_tcp_seq([10, 0, 0, 1], 50000, 443, 1 + cut as u32, &hello[cut..]);
            let mut session = IpSrc::query(false, true);
            let start = walk_ip_src(
                &Frame {
                    link_type: ETHERNET,
                    captured: &first,
                },
                &mut session,
            );
            let rest = walk_ip_src(
                &Frame {
                    link_type: ETHERNET,
                    captured: &second,
                },
                &mut session,
            );
            assert_eq!(start.tls_sni, [] as [&str; 0], "cut {cut}");
            assert_eq!(start.counted, Some("tls-handshake"), "cut {cut}");
            assert_eq!(rest.tls_sni, ["www.example.com"], "cut {cut}");
            assert_eq!(rest.counted, None, "cut {cut}");
        }
    }

    #[test]
    fn unnamed_port_tls13_record_version_is_blank() {
        let mut hello = sni_hello("www.example.com");
        hello[1..3].copy_from_slice(&0x0304u16.to_be_bytes());
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 40001, 40002, &hello);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn unnamed_port_ccs_prefix_is_blank() {
        let hello = sni_hello("www.example.com");
        let mut payload = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        payload.extend_from_slice(&hello);
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 40001, 40002, &payload);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn sni_stops_at_nul() {
        let hello = sni_hello_host(b"www\0.example");
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &hello);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, ["www"]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn ccs_then_grease_hello_is_counted() {
        let mut hello = sni_hello("www.example.com");
        hello[1..3].copy_from_slice(&0x0a0au16.to_be_bytes());
        let mut payload = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        payload.extend_from_slice(&hello);
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &payload);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, Some("tls-handshake"));
    }

    #[test]
    fn truncated_handshake_after_complete_record_prints_sni() {
        let hello = sni_hello("www.example.com");
        let cut = 40;
        assert!(hello.len() > cut);
        let prefixes: &[(&str, &[u8])] = &[
            ("ccs", &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            ("empty-ccs", &[0x14, 0x03, 0x03, 0x00, 0x00]),
            ("alert", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            ("app-data", &[0x17, 0x03, 0x03, 0x00, 0x01, 0x01]),
            (
                "hello-request",
                &[0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            ),
        ];
        for (label, prefix) in prefixes {
            let mut first_payload = prefix.to_vec();
            first_payload.extend_from_slice(&hello[..cut]);
            let first = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &first_payload);
            let second = eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                443,
                1 + first_payload.len() as u32,
                &hello[cut..],
            );
            let cells = walk_tls_seq(&[first, second]);
            assert_eq!(cells[0].tls_sni, [] as [&str; 0], "{label}");
            assert_eq!(cells[0].counted, Some("tls-handshake"), "{label}");
            assert_eq!(cells[1].tls_sni, ["www.example.com"], "{label}");
            assert_eq!(cells[1].counted, None, "{label}");
        }
    }

    #[test]
    fn complete_hello_then_truncated_second_hello_prints_each_sni() {
        let first = sni_hello("www.example.com");
        let second = sni_hello("other.example");
        let mut payload = first.clone();
        payload.extend_from_slice(&second[..10]);
        let start = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &payload);
        let rest = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + payload.len() as u32, &second[10..]);
        let cells = walk_tls_seq(&[start, rest]);
        assert_eq!(cells[0].tls_sni, ["www.example.com"]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, ["other.example"]);
        assert_eq!(cells[1].counted, None);
    }

    #[test]
    fn later_grease_hello_after_tls_record_is_counted() {
        let grease = grease_sni_hello("www.example.com");
        let prefixes: &[(&str, &[u8])] = &[
            ("ccs", &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            ("alert", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            ("app-data", &[0x17, 0x03, 0x03, 0x00, 0x01, 0x01]),
            (
                "hello-request",
                &[0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            ),
        ];
        for (label, prefix) in prefixes {
            let first = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, prefix);
            let second = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + prefix.len() as u32, &grease);
            let cells = walk_tls_seq(&[first, second]);
            assert_eq!(cells[0].tls_sni, [] as [&str; 0], "{label}");
            assert_eq!(cells[1].tls_sni, [] as [&str; 0], "{label}");
            assert_eq!(cells[1].counted, Some("tls-handshake"), "{label}");
        }
        let server = tls_server_hello();
        let first = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &server);
        let second = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + server.len() as u32, &grease);
        let cells = walk_tls_seq(&[first, second]);
        assert_eq!(cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
        let reverse = walk_tls_seq(&[
            eth_ipv4_tcp_flow(
                SERVER,
                CLIENT,
                443,
                50000,
                1,
                &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
            ),
            eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 443, 1, &grease),
        ]);
        assert_eq!(reverse[0].tls_sni, [] as [&str; 0]);
        assert_eq!(reverse[1].tls_sni, [] as [&str; 0]);
        assert_eq!(reverse[1].counted, Some("tls-handshake"));
    }

    #[test]
    fn truncated_grease_after_claimed_tls_counts_the_completing_segment() {
        let prefixes: &[(&str, &[u8])] = &[
            ("ccs", &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            ("empty-ccs", &[0x14, 0x03, 0x03, 0x00, 0x00]),
            ("alert", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            ("app-data", &[0x17, 0x03, 0x03, 0x00, 0x01, 0x01]),
            (
                "hello-request",
                &[0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            ),
            (
                "heartbeat",
                &[0x18, 0x03, 0x03, 0x00, 0x03, 0x01, 0x00, 0x00],
            ),
        ];
        let versions = [0x0a0au16, 0x0002, 0x0100, 0x7f1c, 0xfb17, 0xfeff, 0x0305];
        for version in versions {
            let mut hello = sni_hello("www.example.com");
            hello[1..3].copy_from_slice(&version.to_be_bytes());
            assert!(hello.len() > 50, "{version:#06x}");
            for (label, prefix) in prefixes {
                for cut in [5usize, 6, 10, 20, 40, 50] {
                    assert_truncated_grease_completing_is_counted(
                        prefix,
                        &hello,
                        cut,
                        &format!("{label} {version:#06x} cut {cut}"),
                    );
                }
            }
            let server = tls_server_hello();
            assert_truncated_grease_completing_is_counted(
                &server,
                &hello,
                40,
                &format!("server-hello {version:#06x}"),
            );
            let reverse = walk_tls_seq(&[
                eth_ipv4_tcp_flow(
                    SERVER,
                    CLIENT,
                    443,
                    50000,
                    1,
                    &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                ),
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 443, 1, &hello[..40]),
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 443, 1 + 40, &hello[40..]),
            ]);
            assert_split_grease_cells(&reverse, &format!("reverse-ccs {version:#06x}"));
            let mut same = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
            same.extend_from_slice(&hello[..40]);
            let cells = walk_tls_seq(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &same),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + same.len() as u32, &hello[40..]),
            ]);
            assert_eq!(
                cells[0].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[0].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
        }
        let grease = grease_sni_hello("www.example.com");
        for cut in 1..5 {
            assert_truncated_grease_completing_is_counted(
                &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                &grease,
                cut,
                &format!("ccs short cut {cut}"),
            );
        }
        let mut empty_then_grease = vec![0x14, 0x03, 0x03, 0x00, 0x00];
        empty_then_grease.extend_from_slice(&grease[..40]);
        let empty = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &empty_then_grease),
            eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                443,
                1 + empty_then_grease.len() as u32,
                &grease[40..],
            ),
        ]);
        assert_eq!(empty[0].tls_sni, [] as [&str; 0]);
        assert_eq!(empty[1].tls_sni, [] as [&str; 0]);
        assert_eq!(empty[1].counted, Some("tls-handshake"));
    }

    fn assert_truncated_grease_completing_is_counted(
        prefix: &[u8],
        hello: &[u8],
        cut: usize,
        label: &str,
    ) {
        let first = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, prefix);
        let second = eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + prefix.len() as u32, &hello[..cut]);
        let third = eth_ipv4_tcp_seq(
            CLIENT,
            50000,
            443,
            1 + prefix.len() as u32 + cut as u32,
            &hello[cut..],
        );
        assert_split_grease_cells(&walk_tls_seq(&[first, second, third]), label);
    }

    fn assert_split_grease_cells(cells: &[Cell], label: &str) {
        assert_eq!(cells.len(), 3, "{label}");
        assert_eq!(cells[0].tls_sni, [] as [&str; 0], "{label}");
        assert_eq!(cells[1].tls_sni, [] as [&str; 0], "{label}");
        assert_eq!(cells[1].counted, Some("tls-handshake"), "{label}");
        assert_eq!(cells[2].tls_sni, [] as [&str; 0], "{label}");
        assert_eq!(cells[2].counted, Some("tls-handshake"), "{label}");
    }

    #[test]
    fn complete_grease_then_truncated_hello_counts_the_completing_segment() {
        let prefixes: &[(&str, &[u8])] = &[
            ("ccs", &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            ("alert", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            ("app-data", &[0x17, 0x03, 0x03, 0x00, 0x01, 0x01]),
            (
                "hello-request",
                &[0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            ),
        ];
        let other = sni_hello("other.example");
        assert!(other.len() > 40);
        for version in [0x0a0au16, 0x0002, 0x0305] {
            let mut grease = sni_hello("www.example.com");
            grease[1..3].copy_from_slice(&version.to_be_bytes());
            for (label, prefix) in prefixes {
                for cut in [3usize, 4, 5, 10, 40] {
                    let mut second = grease.clone();
                    second.extend_from_slice(&other[..cut]);
                    let cells = walk_tls_seq(&[
                        eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, prefix),
                        eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + prefix.len() as u32, &second),
                        eth_ipv4_tcp_seq(
                            CLIENT,
                            50000,
                            443,
                            1 + prefix.len() as u32 + second.len() as u32,
                            &other[cut..],
                        ),
                    ]);
                    assert_split_grease_cells(&cells, &format!("{label} {version:#06x} cut {cut}"));
                }
            }
            let server = tls_server_hello();
            let mut after_server = grease.clone();
            after_server.extend_from_slice(&other[..40]);
            let cells = walk_tls_seq(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &server),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + server.len() as u32, &after_server),
                eth_ipv4_tcp_seq(
                    CLIENT,
                    50000,
                    443,
                    1 + server.len() as u32 + after_server.len() as u32,
                    &other[40..],
                ),
            ]);
            assert_split_grease_cells(&cells, &format!("server-hello {version:#06x}"));
            let mut after_ccs = grease.clone();
            after_ccs.extend_from_slice(&other[..40]);
            let reverse = walk_tls_seq(&[
                eth_ipv4_tcp_flow(
                    SERVER,
                    CLIENT,
                    443,
                    50000,
                    1,
                    &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                ),
                eth_ipv4_tcp_flow(CLIENT, SERVER, 50000, 443, 1, &after_ccs),
                eth_ipv4_tcp_flow(
                    CLIENT,
                    SERVER,
                    50000,
                    443,
                    1 + after_ccs.len() as u32,
                    &other[40..],
                ),
            ]);
            assert_split_grease_cells(&reverse, &format!("reverse-ccs {version:#06x}"));
            let mut same = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
            same.extend_from_slice(&grease);
            same.extend_from_slice(&other[..40]);
            let cells = walk_tls_seq(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &same),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + same.len() as u32, &other[40..]),
            ]);
            assert_eq!(
                cells[0].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[0].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
        }
        let grease = grease_sni_hello("www.example.com");
        let mut completing = grease[40..].to_vec();
        completing.extend_from_slice(&other[..40]);
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &grease[..40]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 47, &completing),
            eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                443,
                47 + completing.len() as u32,
                &other[40..],
            ),
        ]);
        assert_eq!(cells.len(), 4);
        assert_eq!(cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        assert_eq!(cells[3].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[3].counted, Some("tls-handshake"));
        let later = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &grease),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7 + grease.len() as u32, &other),
        ]);
        assert_eq!(later[2].tls_sni, [] as [&str; 0]);
        assert_eq!(later[2].counted, Some("tls-handshake"));
        let mut lone = grease.clone();
        lone.extend_from_slice(&other[..40]);
        let lone_cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &lone),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + lone.len() as u32, &other[40..]),
        ]);
        assert_eq!(lone_cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(lone_cells[0].counted, None);
        assert_eq!(lone_cells[1].tls_sni, [] as [&str; 0]);
        let mut empty = vec![0x14, 0x03, 0x03, 0x00, 0x00];
        empty.extend_from_slice(&grease);
        empty.extend_from_slice(&other[..40]);
        let empty_cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &empty),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + empty.len() as u32, &other[40..]),
        ]);
        assert_eq!(empty_cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(empty_cells[1].tls_sni, [] as [&str; 0]);
    }

    #[test]
    fn incomplete_grease_handshake_after_claimed_tls_does_not_print_later_hello() {
        let prefixes: &[(&str, &[u8])] = &[
            ("ccs", &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            ("alert", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            ("app-data", &[0x17, 0x03, 0x03, 0x00, 0x01, 0x01]),
            (
                "heartbeat",
                &[0x18, 0x03, 0x03, 0x00, 0x03, 0x01, 0x00, 0x00],
            ),
            (
                "hello-request",
                &[0x16, 0x03, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00],
            ),
        ];
        let other = sni_hello("other.example");
        for version in [0x0a0au16, 0x0002, 0x0305, 0x7f1c] {
            let mut grease = sni_hello("www.example.com");
            grease[1..3].copy_from_slice(&version.to_be_bytes());
            let overrun = bump_handshake_u24(grease, 40);
            for (label, prefix) in prefixes {
                let cells = walk_tls_seq(&[
                    eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, prefix),
                    eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + prefix.len() as u32, &overrun),
                    eth_ipv4_tcp_seq(
                        CLIENT,
                        50000,
                        443,
                        1 + prefix.len() as u32 + overrun.len() as u32,
                        &other,
                    ),
                ]);
                assert_split_grease_cells(&cells, &format!("{label} {version:#06x}"));
            }
            let mut same = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
            same.extend_from_slice(&overrun);
            let cells = walk_tls_seq(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &same),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + same.len() as u32, &other),
            ]);
            assert_eq!(
                cells[0].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[0].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].tls_sni,
                [] as [&str; 0],
                "same-payload {version:#06x}"
            );
            assert_eq!(
                cells[1].counted,
                Some("tls-handshake"),
                "same-payload {version:#06x}"
            );
        }
        for body in [&[0x01u8][..], &[0x01, 0x00, 0x00]] {
            let mut short = vec![0x16, 0x0a, 0x0a];
            short.extend_from_slice(&(body.len() as u16).to_be_bytes());
            short.extend_from_slice(body);
            let cells = walk_tls_seq(&[
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &short),
                eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7 + short.len() as u32, &other),
            ]);
            assert_split_grease_cells(&cells, &format!("short-body {body:?}"));
        }
        let overrun = bump_handshake_u24(sni_hello("www.example.com"), 40);
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &overrun),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7 + overrun.len() as u32, &other),
        ]);
        assert_split_grease_cells(&cells, "valid-0x0301-overrun");
    }

    fn walk_ccs_then_later_hello(second: &[u8]) -> Vec<Cell> {
        walk_ccs_then_later_hello_gap(second, 0)
    }

    fn walk_ccs_then_later_hello_gap(second: &[u8], gap: i32) -> Vec<Cell> {
        let other = sni_hello("other.example");
        let next = 7 + second.len() as u32;
        walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, second),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, next.wrapping_add_signed(gap), &other),
        ])
    }

    fn walk_ccs_then_later_hellos(second: &[u8], names: &[&str]) -> Vec<Cell> {
        let ccs = [0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        let hellos: Vec<Vec<u8>> = names.iter().map(|name| sni_hello(name)).collect();
        let mut seq = 1u32;
        let mut frames = vec![eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq, &ccs)];
        seq += ccs.len() as u32;
        frames.push(eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq, second));
        seq += second.len() as u32;
        for hello in &hellos {
            frames.push(eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq, hello));
            seq += hello.len() as u32;
        }
        walk_tls_seq(&frames)
    }

    #[test]
    fn incomplete_later_handshake_does_not_print_later_hello() {
        let hello = sni_hello("www.example.com");
        let hs = hello[5..].to_vec();
        for n in 1..=8 {
            let cells = walk_ccs_then_later_hello(&tls_record_leftover(hello.clone(), &hs[..n]));
            assert_eq!(cells[0].tls_sni, [] as [&str; 0], "leftover {n}");
            assert_eq!(cells[1].tls_sni, ["www.example.com"], "leftover {n}");
            assert_eq!(cells[1].counted, Some("tls-handshake"), "leftover {n}");
            assert_eq!(cells[2].tls_sni, [] as [&str; 0], "leftover {n}");
            assert_eq!(cells[2].counted, Some("tls-handshake"), "leftover {n}");
        }
        for leftover in [&[0x01u8][..], &[0x01, 0x00]] {
            let cells = walk_ccs_then_later_hello(&tls_record_leftover(
                tls_hello_request(0x0301),
                leftover,
            ));
            assert_eq!(cells[0].tls_sni, [] as [&str; 0], "hr {leftover:?}");
            assert_eq!(cells[1].tls_sni, [] as [&str; 0], "hr {leftover:?}");
            assert_eq!(cells[1].counted, Some("tls-handshake"), "hr {leftover:?}");
            assert_eq!(cells[2].tls_sni, [] as [&str; 0], "hr {leftover:?}");
            assert_eq!(cells[2].counted, Some("tls-handshake"), "hr {leftover:?}");
        }
        let cells = walk_ccs_then_later_hello(&two_hello_requests_leftover(&[0x01]));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let cells =
            walk_ccs_then_later_hello(&tls_record_leftover(tls_hello_request(0x0a0a), &[0x01]));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let mut grease = sni_hello("www.example.com");
        grease[1..3].copy_from_slice(&0x0a0au16.to_be_bytes());
        let cells = walk_ccs_then_later_hello(&tls_record_leftover(grease, &[0x01]));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let mut same = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        same.extend_from_slice(&tls_record_leftover(
            tls_hello_request(0x0301),
            &hello[5..15],
        ));
        let other = sni_hello("other.example");
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &same),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + same.len() as u32, &other),
        ]);
        assert_eq!(cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
        let filled = walk_ccs_then_later_hello(&hello);
        assert_eq!(filled[1].tls_sni, ["www.example.com"]);
        assert_eq!(filled[2].tls_sni, ["other.example"]);
        let empty_rec = walk_ccs_then_later_hello(&[0x16, 0x03, 0x01, 0x00, 0x00]);
        assert_eq!(empty_rec[2].tls_sni, ["other.example"]);
        let empty_msg = walk_ccs_then_later_hello(&tls_hello_request(0x0301));
        assert_eq!(empty_msg[2].tls_sni, ["other.example"]);
    }

    #[test]
    fn gapped_later_hello_after_leftover_is_counted() {
        let hello = sni_hello("www.example.com");
        let hs = hello[5..].to_vec();
        let leftover1 = tls_record_leftover(hello.clone(), &hs[..1]);
        for gap in [1i32, 2, 8, 10, 40, 100, -1] {
            let cells = walk_ccs_then_later_hello_gap(&leftover1, gap);
            assert_eq!(cells[0].tls_sni, [] as [&str; 0], "gap {gap}");
            assert_eq!(cells[1].tls_sni, ["www.example.com"], "gap {gap}");
            assert_eq!(cells[1].counted, Some("tls-handshake"), "gap {gap}");
            assert_eq!(cells[2].tls_sni, [] as [&str; 0], "gap {gap}");
            assert_eq!(cells[2].counted, Some("tls-handshake"), "gap {gap}");
        }
        let leftover4 = tls_record_leftover(hello.clone(), &hs[..4]);
        let cells = walk_ccs_then_later_hello_gap(&leftover4, 1);
        assert_eq!(cells[1].tls_sni, ["www.example.com"]);
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let cells = walk_ccs_then_later_hello_gap(
            &tls_record_leftover(tls_hello_request(0x0301), &[0x01]),
            1,
        );
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let first = tls_record_leftover(hello, &[0x01]);
        let other = sni_hello("other.example");
        let next = 1 + first.len() as u32;
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, next.wrapping_add_signed(1), &other),
        ]);
        assert_eq!(cells[0].tls_sni, ["www.example.com"]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
    }

    fn assert_later_hellos_counted(cells: &[Cell], first: &[&str], n: usize, label: &str) {
        assert_eq!(cells[0].tls_sni, [] as [&str; 0], "{label}");
        assert_eq!(cells[1].tls_sni, first, "{label}");
        assert_eq!(cells[1].counted, Some("tls-handshake"), "{label}");
        for i in 0..n {
            assert_eq!(cells[2 + i].tls_sni, [] as [&str; 0], "{label} later {i}");
            assert_eq!(
                cells[2 + i].counted,
                Some("tls-handshake"),
                "{label} later {i}"
            );
        }
    }

    #[test]
    fn abutting_later_hello_after_leftover_does_not_print_a_second_hello() {
        let hello = sni_hello("www.example.com");
        let hs = hello[5..].to_vec();
        let later = ["other.example", "third.example"];
        for n in [1usize, 2, 3, 4, 5, 8] {
            let cells =
                walk_ccs_then_later_hellos(&tls_record_leftover(hello.clone(), &hs[..n]), &later);
            assert_later_hellos_counted(&cells, &["www.example.com"], 2, &format!("leftover {n}"));
        }
        let cells = walk_ccs_then_later_hellos(
            &tls_record_leftover(tls_hello_request(0x0301), &[0x01]),
            &later,
        );
        assert_later_hellos_counted(&cells, &[], 2, "hello-request leftover 1");
        let cells = walk_ccs_then_later_hellos(&two_hello_requests_leftover(&[0x01]), &later);
        assert_later_hellos_counted(&cells, &[], 2, "two hello-requests leftover");
        let mut grease = sni_hello("www.example.com");
        grease[1..3].copy_from_slice(&0x0a0au16.to_be_bytes());
        let cells = walk_ccs_then_later_hellos(&tls_record_leftover(grease, &[0x01]), &later);
        assert_later_hellos_counted(&cells, &[], 2, "grease leftover");
        let first = tls_record_leftover(hello.clone(), &[0x01]);
        let other = sni_hello("other.example");
        let third = sni_hello("third.example");
        let seq2 = 1 + first.len() as u32;
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq2, &other),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq2 + other.len() as u32, &third),
        ]);
        assert_eq!(cells[0].tls_sni, ["www.example.com"]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let mut same = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        same.extend_from_slice(&tls_record_leftover(hello.clone(), &[0x01]));
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &same),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + same.len() as u32, &other),
            eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                443,
                1 + same.len() as u32 + other.len() as u32,
                &third,
            ),
        ]);
        assert_eq!(cells[0].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        assert_eq!(cells[1].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[1].counted, Some("tls-handshake"));
        assert_eq!(cells[2].tls_sni, [] as [&str; 0]);
        assert_eq!(cells[2].counted, Some("tls-handshake"));
        let leftover1 = tls_record_leftover(hello.clone(), &hs[..1]);
        let next = 7 + leftover1.len() as u32;
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &leftover1),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, next, &other),
            eth_ipv4_tcp_seq(
                CLIENT,
                50000,
                443,
                (next + other.len() as u32).wrapping_add_signed(1),
                &third,
            ),
        ]);
        assert_later_hellos_counted(&cells, &["www.example.com"], 2, "abutting then gapped");
        let four = ["other.example", "b.example", "c.example", "d.example"];
        let cells = walk_ccs_then_later_hellos(&leftover1, &four);
        assert_later_hellos_counted(&cells, &["www.example.com"], 4, "four later hellos");
        let third_gapped = sni_hello("third.example");
        let gap2 = 7 + leftover1.len() as u32 + 1 + other.len() as u32 + 1;
        let two_gapped = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &leftover1),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7 + leftover1.len() as u32 + 1, &other),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, gap2, &third_gapped),
        ]);
        assert_later_hellos_counted(&two_gapped, &["www.example.com"], 2, "two gapped");
        let cut = 40;
        let truncated = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &hello[..cut]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1 + cut as u32 + 1, &other),
        ]);
        assert_eq!(truncated[0].tls_sni, [] as [&str; 0]);
        assert_eq!(truncated[0].counted, Some("tls-handshake"));
        assert_eq!(truncated[1].tls_sni, [] as [&str; 0]);
        assert_eq!(truncated[1].counted, Some("tls-handshake"));
        let reverse = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 7, &leftover1),
            eth_ipv4_tcp_flow(SERVER, CLIENT, 443, 50000, 1, &other),
        ]);
        assert_eq!(reverse[1].tls_sni, ["www.example.com"]);
        assert_eq!(reverse[2].tls_sni, ["other.example"]);
        let filled = walk_ccs_then_later_hellos(&hello, &later);
        assert_eq!(filled[1].tls_sni, ["www.example.com"]);
        assert_eq!(filled[2].tls_sni, ["other.example"]);
        assert_eq!(filled[3].tls_sni, ["third.example"]);
    }

    #[test]
    fn later_hellos_after_pending_are_counted() {
        let hello = sni_hello("www.example.com");
        let leftover = tls_record_leftover(hello.clone(), &[0x01]);
        let second = sni_hello("other.example");
        let third = sni_hello("third.example");
        let gapped = sni_hello("gapped.example");
        let seq2 = 1 + leftover.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        let seq4 = seq3 + third.len() as u32 + 8;
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &leftover),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq2, &second),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq3, &third),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq4, &gapped),
        ]);
        assert_eq!(cells[0].tls_sni, ["www.example.com"]);
        assert_eq!(cells[0].counted, Some("tls-handshake"));
        for (i, label) in [(1, "second"), (2, "third"), (3, "gapped")] {
            assert_eq!(cells[i].tls_sni, [] as [&str; 0], "{label}");
            assert_eq!(cells[i].counted, Some("tls-handshake"), "{label}");
        }
    }

    #[test]
    fn clean_flow_prints_each_sni() {
        let first = sni_hello("www.example.com");
        let second = sni_hello("other.example");
        let third = sni_hello("third.example");
        let seq2 = 1 + first.len() as u32;
        let seq3 = seq2 + second.len() as u32;
        let cells = walk_tls_seq(&[
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, 1, &first),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq2, &second),
            eth_ipv4_tcp_seq(CLIENT, 50000, 443, seq3, &third),
        ]);
        assert_eq!(cells[0].tls_sni, ["www.example.com"]);
        assert_eq!(cells[0].counted, None);
        assert_eq!(cells[1].tls_sni, ["other.example"]);
        assert_eq!(cells[1].counted, None);
        assert_eq!(cells[2].tls_sni, ["third.example"]);
        assert_eq!(cells[2].counted, None);
    }

    #[test]
    fn lone_grease_hello_on_tls_port_is_blank() {
        let frame = eth_ipv4_tcp(CLIENT, 50000, 443, &grease_sni_hello("www.example.com"));
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, [] as [&str; 0]);
        assert_eq!(cell.counted, None);
    }

    #[test]
    fn later_hello_in_the_same_payload_is_counted() {
        let first = sni_hello("www.example.com");
        let second = sni_hello("other.example");
        let mut hs = first[5..].to_vec();
        hs.extend_from_slice(&second[5..]);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        let frame = eth_ipv4_tcp([10, 0, 0, 1], 50000, 443, &rec);
        let cell = walk_tls(&frame);
        assert_eq!(cell.tls_sni, ["www.example.com"]);
        assert_eq!(cell.counted, Some("tls-handshake"));
    }

    #[test]
    fn rst_client_hello_is_blank() {
        let hello = sni_hello("www.example.com");
        for flags in [0x04u8, 0x14, 0x1c] {
            let frame = eth_ipv4_tcp_flow_flags(CLIENT, SERVER, 50000, 443, 1, flags, &hello);
            let cell = walk_tls(&frame);
            assert_eq!(cell.tls_sni, [] as [&str; 0], "flags {flags:#04x}");
            assert_eq!(cell.counted, None, "flags {flags:#04x}");
        }
    }
}
