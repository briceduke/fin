---
id: 2026-11-30-read-raw-ip-null-loop-token-ring-and-r-tag
kind: decision
date: 2026-11-30
supersedes: []
---

## Context

fin refused classic pcap link types other than Ethernet, SLL, and SLL2, and counted every frame of any other pcapng interface. On Wireshark's test captures fin missed 847 ip.src values there: Raw IPv4 (228), Raw IP (101), Null/Loopback (0), Token Ring (6), and 802.1CB R-TAG frames on Ethernet.

## Options

- Keep refusing them, and miss every value
- Read every link type tshark 4.6.9 maps and count every frame
- Walk each link layer as tshark 4.6.9 dissects it, and count what fin cannot prove

## Choice

Walk Raw IP (101, 12, 14), Raw IPv4 (228), Raw IPv6 (229), Null (0), Loop (108), Token Ring (6), and R-TAG (0xf1c1) as packet-raw.c, packet-null.c, packet-tr.c, and packet-rtag.c do; count PPP-in-HDLC, source-routed Token Ring, non-SNAP LLC, and OSI/AppleTalk/IPX families, and refuse a microsecond pcap 2.2 with network 6, which libpcap.c reads as AIX Ethernet.

## Why

Each walker reaches the same ipv4/ipv6/ethertype functions, so TLS, HTTP, and QUIC need no new rules. Raw IP keeps dissect_raw's PPP probes at offsets 0, 6, and 1 and its ten-zero-byte prefix. Null reads its word in host order (little-endian on every pinned platform) and keeps the IRIX and byte-swap rules, including the u16 truncation of the ethertype. 12 is DLT_RAW except on OpenBSD and BSD/OS, where tshark is not pinned. Counted paths are rare and would need the PPP, RIF, or LLC SAP dissectors.
