//! Linux cooked capture v1 and v2, as packet-sll.c `dissect_sll_common`
//! and `dissect_payload` read them in tshark 4.6.9.

use super::Walk;

const SLL_HEADER: usize = 16;
const SLL2_HEADER: usize = 20;
/// The netlink dissector gets the whole frame; its payloads may hold packets.
const ARPHRD_NETLINK: u16 = 824;
/// These hatypes look the protocol up in `gre.proto`, not `ethertype`.
const ARPHRD_IPGRE: u16 = 778;
const ARPHRD_IP6GRE: u16 = 823;
const GRE_IP: u16 = 0x0800;
const GRE_IPV6: u16 = 0x86dd;
const GRE_TEB: u16 = 0x6558;

impl Walk<'_> {
    pub(super) fn sll(&mut self, bytes: &[u8]) {
        // pkttype at 0, then hatype at 2.
        if bytes.len() < 4 {
            return;
        }
        let hatype = u16::from_be_bytes([bytes[2], bytes[3]]);
        if hatype == ARPHRD_NETLINK {
            self.count("netlink");
            return;
        }
        if bytes.len() < SLL_HEADER {
            return;
        }
        let proto = u16::from_be_bytes([bytes[14], bytes[15]]);
        self.cooked(hatype, proto, &bytes[SLL_HEADER..]);
    }

    pub(super) fn sll2(&mut self, bytes: &[u8]) {
        // pkttype at 10, then hatype at 8.
        if bytes.len() < 12 {
            return;
        }
        let hatype = u16::from_be_bytes([bytes[8], bytes[9]]);
        if hatype == ARPHRD_NETLINK {
            self.count("netlink");
            return;
        }
        if bytes.len() < SLL2_HEADER {
            return;
        }
        let proto = u16::from_be_bytes([bytes[0], bytes[1]]);
        self.cooked(hatype, proto, &bytes[SLL2_HEADER..]);
    }

    fn cooked(&mut self, hatype: u16, proto: u16, payload: &[u8]) {
        // At or below 1536: the sll.hatype, then sll.ltype tables.
        if proto <= 1536 {
            self.maybe("llc", payload);
            return;
        }
        if hatype != ARPHRD_IPGRE && hatype != ARPHRD_IP6GRE {
            self.ethertype(proto, payload);
            return;
        }
        match proto {
            // packet-ip.c registers the "ip" handle: version 4 or 6.
            GRE_IP => self.ipv4(payload),
            GRE_IPV6 => self.ipv6(payload),
            GRE_TEB => {
                if self.nest() {
                    self.ethernet(payload);
                }
            }
            _ => self.maybe("gre", payload),
        }
    }
}
