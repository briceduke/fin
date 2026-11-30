# QUIC Initial server names vs tshark 4.6.9

Three files under `reader/src/` do the work:
- `quic_wire.rs` splits a datagram into packets the way `quic_get_message_tvb` does.
- `quic.rs` removes Initial protection and reads the ClientHello with the TCP hello rules from `tls_sni.rs`.
- `quic_seen.rs` keeps the cross-datagram state that decides whether a connection is new.

`quic_heur.rs` proves that tshark hands the datagram to QUIC. Live checks use an empty `WIRESHARK_CONFIG_DIR`.

A counted miss is allowed. Fin never prints a server name tshark did not print.

## What is proved

A datagram prints its server names when all of these hold:

- **Fresh connection.** tshark then creates a new connection and derives the client keys from this DCID (`dissect_quic_long_header`). That requires all of:
  - It is the first datagram on its UDP conversation.
  - No other UDP, IP fragment, or ICMP quote has touched its host pair or either endpoint.
  - The DCID is at least 8 bytes, no earlier long header used it, and no opened Initial contains it.
  - The last 16 bytes are not a reset token from an opened Initial.
  - The datagram is not cut short of its UDP length.
- **QUIC is the dissector.** Neither port has a `udp.port` dissector, and `dissect_quic_heur` is the only enabled UDP heuristic that claims the payload.
- **One whole ClientHello.** The first packet is a v1 or v2 Initial that decrypts. Its frames are PADDING, PING, and exactly one CRYPTO frame at offset 0 holding the whole ClientHello and nothing else. No later packet in the datagram is an Initial.
- **No transport parameter throws.** Every parameter's reads stay inside the hello, using the widths `ssl_dissect_hnd_hello_ext_quic_transport_parameters` reads: fixed fields, varint widths, and the CID length in preferred_address. TCP ClientHellos use the same check.

## Connection IDs tshark learns

tshark finds a connection by any CID it has learned. That includes CIDs inside Initials it can decrypt: NEW_CONNECTION_ID frames, preferred_address, and stateless reset tokens.

fin tries to open every v1/v2 Initial in every datagram. It derives keys from each candidate client DCID, on both sides and in both versions:
- the packet's own DCID;
- client DCIDs already tied to its DCID, SCID, or flow;
- packet numbers rebuilt as `quic_pkt_adjust_pkt_num` does.

Every 8-byte window of the plaintext goes into an index, so a learned CID or token is always a known window. Header CIDs are kept as hashes.

## Stop proving

fin proves no more QUIC for the rest of the file after:
- a pcapng Decryption Secrets Block anywhere in the file;
- UDP port 4937 (ATSC LLS, which feeds the ALC heuristic);
- any count reason that may hide inner IP: GRE, MPLS, PPPoE, other ethertypes, other IP protocols, IPv6 options, LLC, the depth limit, reaches-IP ports, or HTTP tunnels;
- a first IP fragment that is not UDP, or a UDP one that carries a QUIC Initial;
- an Initial that fails to open on a known connection, or whose DCID is short or a known window.

## UDP heuristics

tshark moves the last heuristic to claim to the head of the udp list. A heuristic listed after quic therefore runs first once it has claimed any earlier frame, so the proof checks every enabled heuristic, in any order. tshark 4.6.9 enables 64 besides quic:

- 52 reject every v1/v2 Initial, on byte0, the version bytes, or fixed lengths.
- waveagent, raknet, dplay, and mojito claim on header bytes; fin checks those bytes.
- fortinet_sso, lsd, lbtru, lbmr, and adwin_config claim on ports; fin counts those ports.
- alc claims any address in a file-wide table built from LLS.
- json_acdr and t38_acdr need an AudioCodes wrapper in the same frame.

## Known gaps

- A TCP or UDP heuristic, or a port dissector that may reject, that reaches inner IP is not tracked. The same gap exists on the TCP path.
- Signaling (SDP and similar) can open wildcard conversations for third-party addresses. RTP and RTCP reject a QUIC payload, so they cannot divert it. T.38, SPRT, OSMUX, BFCP, RDT, and MS-MMS are not checked.
- Split or shuffled CRYPTO frames and two-packet hellos are counted until CRYPTO reassembly lands.
