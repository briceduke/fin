//! Link layers besides Ethernet and Linux cooked capture, as tshark 4.6.9
//! dissects them: packet-raw.c, packet-null.c, and packet-tr.c with
//! packet-llc.c SNAP. A path fin cannot prove is counted.

use super::Walk;

pub(crate) const NULL: u32 = 0;
pub(crate) const TOKEN_RING: u32 = 6;
/// DLT_RAW on every platform but OpenBSD and BSD/OS (pcap-common.c).
pub(crate) const RAW_12: u32 = 12;
pub(crate) const RAW_14: u32 = 14;
pub(crate) const RAW: u32 = 101;
pub(crate) const LOOP: u32 = 108;
pub(crate) const RAW_IPV4: u32 = 228;
pub(crate) const RAW_IPV6: u32 = 229;

const PPP_HDLC: [u8; 2] = [0xff, 0x03];
const IEEE_802_3_MAX_LEN: u32 = 1500;
const BSD_AF_INET: u32 = 2;
const BSD_AF_ISO: u32 = 7;
const BSD_AF_APPLETALK: u32 = 16;
const BSD_AF_IPX: u32 = 23;
const BSD_AF_INET6: [u32; 3] = [24, 28, 30];
const TR_HEADER: usize = 14;
const OUI_ENCAP_ETHER: [u8; 3] = [0, 0, 0];
const OUI_CISCO_90: [u8; 3] = [0, 0, 0xf8];

impl Walk<'_> {
    /// `dissect_raw`: PPP-in-HDLC probes, ten zero bytes, then the version nibble.
    pub(super) fn raw_ip(&mut self, bytes: &[u8]) {
        // tvb_get_ntohs at 0, then at 6, throw on a shorter frame.
        if bytes.len() < 2 {
            return;
        }
        if bytes[..2] == PPP_HDLC {
            self.count("ppp");
            return;
        }
        if bytes.len() < 8 {
            return;
        }
        if bytes[6..8] == PPP_HDLC || bytes[1..3] == PPP_HDLC {
            self.count("ppp");
            return;
        }
        if bytes.len() >= 10 && bytes[..10] == [0; 10] {
            // The "ip" handle: version 4 or 6, else bogus. ipv4() does both.
            self.ipv4(&bytes[10..]);
            return;
        }
        match bytes[0] >> 4 {
            4 => self.ipv4(bytes),
            6 => self.ipv6(bytes),
            _ => {}
        }
    }

    /// `dissect_null`: a host-order (little-endian) 4-byte AF or ethertype.
    pub(super) fn null(&mut self, bytes: &[u8]) {
        if bytes.len() < 2 {
            return;
        }
        if bytes[..2] == PPP_HDLC {
            self.count("ppp");
            return;
        }
        if bytes.len() < 4 {
            return;
        }
        let header = null_header(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
        if header > IEEE_802_3_MAX_LEN {
            self.ethertype(header as u16, &bytes[4..]);
        } else {
            self.bsd_af(header, &bytes[4..]);
        }
    }

    /// `dissect_loop`: a network-order 4-byte AF.
    pub(super) fn loopback(&mut self, bytes: &[u8]) {
        if bytes.len() < 4 {
            return;
        }
        let family = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        self.bsd_af(family, &bytes[4..]);
    }

    /// The `null.type` table.
    fn bsd_af(&mut self, family: u32, payload: &[u8]) {
        match family {
            BSD_AF_INET => self.ipv4(payload),
            family if BSD_AF_INET6.contains(&family) => self.ipv6(payload),
            BSD_AF_ISO | BSD_AF_APPLETALK | BSD_AF_IPX => self.maybe("null-family", payload),
            _ => {}
        }
    }

    /// `dissect_tr` with `fix_linux_botches` off (its default), then LLC.
    pub(super) fn token_ring(&mut self, bytes: &[u8]) {
        // The RIF length byte at 14 is read on every frame.
        if bytes.len() <= TR_HEADER {
            return;
        }
        let payload = &bytes[TR_HEADER..];
        if bytes[8] & 0x80 != 0 {
            self.maybe("token-ring-route", payload);
            return;
        }
        // Frame type 0 is MAC (packet-trmac.c, no subdissector); 2 and 3 are data.
        if bytes[1] >> 6 == 1 {
            self.llc(payload);
        }
    }

    /// `dissect_llc`: only a UI frame with SNAP to an ethertype is walked.
    fn llc(&mut self, bytes: &[u8]) {
        if bytes.len() < 3 || bytes[..3] != [0xaa, 0xaa, 0x03] {
            self.maybe("llc", bytes);
            return;
        }
        if bytes.len() < 8 {
            return;
        }
        let oui = [bytes[3], bytes[4], bytes[5]];
        if oui != OUI_ENCAP_ETHER && oui != OUI_CISCO_90 {
            self.count("llc");
            return;
        }
        let etype = u16::from_be_bytes([bytes[6], bytes[7]]);
        self.ethertype(etype, &bytes[8..]);
    }
}

/// The AF or ethertype `dissect_null` derives from the host-order word.
fn null_header(word: u32) -> u32 {
    if word & 0xffff_0000 != 0 {
        if word & 0xff00_0000 == 0 && word & 0x00ff_0000 < 0x0006_0000 {
            word >> 16
        } else {
            word.swap_bytes()
        }
    } else if word & 0xff == 0 && word & 0xff00 < 0x0600 {
        (word as u16).swap_bytes() as u32
    } else {
        word
    }
}

#[cfg(test)]
mod tests {
    use super::null_header;

    #[test]
    fn null_header_matches_packet_null() {
        assert_eq!(null_header(2), 2);
        assert_eq!(null_header(0x0200_0000), 2);
        assert_eq!(null_header(0x0002_0000), 2);
        assert_eq!(null_header(0x0000_0200), 2);
        assert_eq!(null_header(0x0000_0008), 8);
        assert_eq!(null_header(0x0000_0800), 0x0800);
        assert_eq!(null_header(0x0008_0000), 0x0000_0800);
        assert_eq!(null_header(0x1234_5678), 0x7856_3412);
    }
}
