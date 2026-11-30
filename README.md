# fin

> TLS server names on a 368 MB capture: 0.206 seconds, against 6.39 seconds for tshark 4.6.9. 791,615 frames, 1,251 proved names.

**Status:** `fin -r <file> [-n] -T fields -e ip.src`, `-e tls.handshake.extensions_server_name`, and `-e http.host` map the file and print the field. Classic pcap, pcapng, and stdin use the sequential reader. QUIC v1/v2 Initials print server names from one datagram. Next is CRYPTO reassembly across Initials.

fin is an open-source packet analyzer.

A capture file is a recording of packets. A packet is one message sent across a network: a few headers, then the contents. Wireshark is the usual program for opening these files. tshark is its command-line version.

## How fin differs from tshark

tshark and Wireshark decode every layer of every packet, then show you the part you asked about. On tshark 4.6.9, `-e ip.src` takes about as long as `-e frame.number`. Disabling UDP, TCP, DNS, HTTP, TLS, and data saves about 22%. The time is the per-packet engine.

fin compiles the question into one plan and reads only the bytes that plan needs. The same rows answer the CLI, an index over a directory of captures, a Parquet export, and a desktop app. The app replaces Wireshark: it decodes the packets on screen, not the whole file.

fin may print less than tshark with default preferences. It never prints a different value. A value it cannot prove is dropped, that packet is counted, and the process exits nonzero.

## How it works

The CLI takes tshark's flags and filters. A query compiles to one plan. The reader follows that plan through the captures and emits rows of proved values, at the speed of memory or disk.

```mermaid
flowchart LR
  query[Query] --> plan[Plan]
  captures[Captures] --> reader[Reader]
  plan --> reader
  reader --> rows[Rows]
  rows --> cli[CLI]
  rows --> index[Index]
  rows --> parquet[Parquet]
  rows --> app[App]
```

A capture file becomes frames: link type and the captured bytes. The sequential reader walks a mapped file front to back on one core. pcapng, stdin, and live capture use that reader too.

Header fields are read from the packet in hand. A TLS server name is proved from a ClientHello `server_name` extension. An in-order split of one TLS record prints the name on the TCP segment that completes it; out-of-order and multi-record stitches are counted. Rows come out in file order.

Those rows are the product. The CLI prints them as `-T fields`. The index answers the same query over an archive of captures. Parquet is the export. The desktop app is the Wireshark replacement, and it decodes only the packets on screen.

## How correctness is checked

Matching tshark is the product, so the checker is built first. It runs tshark 4.6.9 and fin on the same files and compares the output line by line. tshark always runs with an empty config directory, so personal preferences can't change the result. Two rules must hold on every test file:

- Every line where fin differs from tshark is a packet fin counted.
- On a counted packet, every value fin printed is one tshark printed.

The output is pinned to tshark 4.6.9. When the target version moves, its port tables are snapshotted again.

## What v1 supports

```
fin -r capture.pcapng -T fields -e ip.src -e tls.handshake.extensions_server_name -e http.host
```

- **Fields:** `ip.src` (the IPv4 source address), `tls.handshake.extensions_server_name` (the TLS server name), and `http.host` (the HTTP/1.x Host header).
- **Flags:** `-r`, `-n`, `-T fields`, `-e`, and `-o tcp.reassemble_out_of_order:TRUE`.
- **Files:** classic pcap and pcapng.
- **Link types:** Ethernet (with 802.1CB R-TAG), Linux cooked capture (SLL and SLL2), Raw IP (101, 12, 14), Raw IPv4 (228), Raw IPv6 (229), Null/Loopback (0), OpenBSD loopback (108), and Token Ring (6) with LLC/SNAP.

Inside those, fin counts the frames it cannot prove:

- PPP-in-HDLC on Raw IP or Null (`ppp`);
- a Null or Loop family of OSI, AppleTalk, or IPX (`null-family`), and a Null word that becomes an ethertype fin does not walk or one at or below 1536 (`ethertype`, `llc`, and the like);
- source-routed Token Ring (`token-ring-route`), LLC that is not a UI frame with SNAP, and SNAP with an OUI other than 000000 or 0000f8 (`llc`);
- an SLL or SLL2 frame with hatype ARPHRD_NETLINK (`netlink`), and a protocol other than IPv4, IPv6, or Ethernet bridging on hatype ARPHRD_IPGRE or ARPHRD_IP6GRE, which tshark looks up in `gre.proto` (`gre`).

Any other field, flag, or display filter is an error, never a silently empty column. On a classic pcap, any other link type is an error too: the file fails before any row. So is a microsecond pcap 2.2 with link type 6, which tshark reads as AIX Ethernet. A pcapng file can mix interfaces, and an unsupported interface there is a counted frame. fin prints numeric addresses and never looks up names.

## Build order

Each step is checked against the one before it.

1. The checker and a corpus of test captures. Done.
2. The sequential reader. Done. `read_capture` reads a file front to back on one core and returns frames: link type and the captured bytes. Tests cover the four pcap magics, pcapng blocks, and the file faults tshark 4.6.9 raises, including ISB, NRB, DSB, custom blocks, and systemd journal export.
3. `ip.src`. Done. The walker covers Ethernet, classic SLL, SLL2, Raw IP, Null/Loopback, Token Ring, VLAN, QinQ, R-TAG, IPv4, IPv6 extension headers, ICMP errors, IP-in-IP, and VXLAN. UDP/TCP use the snapshotted tshark 4.6.9 port table. Any path it cannot prove is counted on stderr. HTTP is not in this step.
4. The chunk split. Removed. Classic pcap uses `read_capture` on one core, same as pcapng.
5. TLS server names. Done. ClientHello `server_name` / `host_name`. An in-order split of one TLS record prints the name on the completing segment. Out-of-order stitches, a second TLS record, QUIC, or DTLS are counted. Notes: `docs/tls-sni.md`.
6. HTTP. Done. `http.host` from HTTP/1.x requests and responses whose headers and body fit in one TCP segment on the snapshotted HTTP ports. Split headers, body desegment, Transfer-Encoding, HTTP/2, HTTP over TLS, and heuristic ports are counted. Notes: `docs/http-host.md`.

7. QUIC Initials. Done for one datagram. A fresh v1 or v2 client Initial is decrypted and its ClientHello read with the TCP parser. Split or shuffled CRYPTO frames, two-packet hellos, and any state fin cannot see are counted. Notes: `docs/quic-sni.md`.

Next is CRYPTO reassembly across Initials. The index, the Parquet export, and the desktop app follow.

## Frame walk, 10 Oct 2026

Intel Core i9-14900HX, 32 GB RAM, Windows 11. One warmup, then the median of three runs, so files were read from a warm cache. Stdout discarded. tshark was passed `-n`. The file is the million-packet Ethernet capture. tshark printed `frame.number`. fin walked frames and did not extract a field.

| Walk | Time |
| --- | ---: |
| tshark 4.6.9 `-e frame.number` | 7.69 s |
| fin process | 0.057 s |
| fin in-memory walk | 0.019 s |

The process time is 136× the tshark floor. The 0.038s between process start and the in-memory walk is the next cut.

## TLS server names, 21 Oct 2026

Linux VM, 4 cores. One warmup, then the median of three, warm cache. Release `fin`, stdout and stderr discarded. tshark 4.6.9 was passed `-n` and an empty config directory.

| Query | Capture | tshark 4.6.9 | fin |
| --- | --- | ---: | ---: |
| TLS server name | bigFlows.pcap, 368 MB, 791,615 packets | 6.39 s | 0.206 s |
| `ip.src` | 1,000,000 Ethernet + IPv4 + UDP, 74 MB | 5.83 s | 0.345 s |
| `ip.src` | 1,000,000 QinQ + IPv4 + UDP, 82 MB | 6.74 s | 0.343 s |

791,615 frames compared on bigFlows. 1,251 proved names against tshark's 1,252. The one miss is a ClientHello on TCP 5222 (XMPP STARTTLS); it is counted.

## bigFlows again, 29 Nov 2026

Apple M6, 12 cores, macOS. Same method, at commit 4c6acc9. The checker passes both queries.

| Query | tshark 4.6.9 | fin | Proved |
| --- | ---: | ---: | ---: |
| TLS server name | 3.25 s | 0.236 s | 1,251 of 1,252 |
| `http.host` | 3.38 s | 0.120 s | 5,611 of 21,093 |

The October fin binary took 0.598 s for server names on this machine, so the November changes made it faster, not slower.

## License

MIT
