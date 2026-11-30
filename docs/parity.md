# Parity with tshark 4.6.9

`fin-parity` runs fin and tshark 4.6.9 on every capture under the given paths, one field at a time, and scores what fin reproduces:

```
cargo build --release
target/release/fin-parity --fin target/release/fin --tshark <tshark 4.6.9> [--files] <captures>...
```

- **Recall** is the share of tshark's printed values that fin also prints. This is the parity figure.
- **Exact** is the share of frames whose output matches tshark's exactly, blank frames included.
- **Counted** frames are frames where fin knows it may differ from tshark.
- **Violations** are frames that differ without a count, or where fin printed a value tshark did not print. This must be 0.
- **Unread** files are captures fin refuses, such as unsupported link types. Every tshark value in them counts as a miss.
- Gzip captures are unpacked first, because tshark reads gzip and fin does not yet.
- `--files` lists each file by missed values.

Wireshark's own test suite checks full dissection, many CLI flags, decryption, and statistics. It cannot score three fields, so its capture files are used as a corpus instead.

## 30 Nov 2026, after PR 23

Apple M6, release fin, tshark 4.6.9 with an empty config directory.

**Wireshark 4.6.9 `test/captures`:** 202 files, of which 176 have frames; 17 are unread (link types 228 and 6).

| Field | tshark values | fin values | Recall | Exact frames | Violations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ip.src` | 10,182 | 9,315 | 91.5% | 65.2% | 0 |
| `tls.handshake.extensions_server_name` | 47 | 19 | 40.4% | 66.1% | 0 |
| `http.host` | 187 | 15 | 8.0% | 65.3% | 0 |

**bigFlows.pcap:** 791,615 frames.

| Field | tshark values | fin values | Recall | Exact frames | Violations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ip.src` | 801,170 | 792,644 | 98.9% | 99.9% | 0 |
| `tls.handshake.extensions_server_name` | 1,252 | 1,251 | 99.9% | 100.0% | 0 |
| `http.host` | 21,093 | 5,611 | 26.6% | 98.0% | 0 |

## 30 Nov 2026, after link types

Same machine and command. fin now walks Raw IP (101, 12, 14), Raw IPv4 (228), Raw IPv6 (229), Null/Loopback (0), OpenBSD loopback (108), Token Ring (6), and 802.1CB R-TAG.

**Wireshark 4.6.9 `test/captures`:** 202 files, of which 176 have frames; 8 are unread, and tshark prints no `ip.src` in any of them.

| Field | tshark values | fin values | Recall | Exact frames | Violations |
| --- | ---: | ---: | ---: | ---: | ---: |
| `ip.src` | 10,182 | 10,162 | 99.8% | 69.8% | 0 |
| `tls.handshake.extensions_server_name` | 47 | 22 | 46.8% | 69.8% | 0 |
| `http.host` | 187 | 15 | 8.0% | 69.0% | 0 |

**bigFlows.pcap** is Ethernet, so its figures are unchanged.

The 20 `ip.src` values still missed are counted: 16 in `wireguard-ping-tcp-dsb.pcapng`, where tshark decrypts a tunnel with the file's keys, and 4 in `nfs.pcap`, an FDDI (10) interface fin does not walk.

## Biggest misses

- **`ip.src`:** on `test/captures`, decrypted tunnels and FDDI. On bigFlows, the paths the walker counts.
- **Server names:**
  - QUIC hellos split across Initials (`quic-fragmented-handshakes`, 17 names), which is the next change;
  - captures with decryption secrets, which are counted on purpose;
  - TLS records split across TCP segments.
- **`http.host`:** requests whose headers span TCP segments (`logistics_multicast`, 88 hosts), out-of-order streams, and HTTP inside decrypted TLS.

## Found by this run

`wireguard-ping-tcp-dsb.pcapng` carries WireGuard keys. tshark decrypted the tunnel and printed a server name that fin left blank without counting. With decryption secrets present, fin now counts every TCP or UDP payload for the TLS and HTTP fields.
