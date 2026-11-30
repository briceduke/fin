# QUIC Initial server names vs tshark 4.6.9

`reader/src/quic.rs` decrypts a QUIC client Initial and reads its ClientHello with the TCP hello rules from `tls_sni.rs`. `reader/src/quic_heur.rs` proves that tshark hands the datagram to QUIC. Live checks use an empty `WIRESHARK_CONFIG_DIR`.

A counted miss is allowed. Fin never prints a server name tshark did not print.

## What is proved

A datagram prints its server names when all of these hold:

- **Fresh connection.** It is the first datagram on its UDP conversation. No other UDP, IP fragment, or ICMP quote has touched its host pair or either endpoint. No earlier long header used its DCID. tshark then creates a new connection and derives the client keys from this DCID (`dissect_quic_long_header`).
- **QUIC is the dissector.** Neither port has a `udp.port` dissector, and `dissect_quic_heur` is the only enabled UDP heuristic that claims the payload.
- **One whole ClientHello.** The first packet is a v1 or v2 Initial that decrypts. Its frames are PADDING, PING, and exactly one CRYPTO frame at offset 0 that holds the whole ClientHello and nothing else. No coalesced Initial follows on the same DCID.

## UDP heuristics

tshark moves the last heuristic to claim to the head of the udp list, so a heuristic listed after quic runs first once it has claimed any earlier frame. The proof therefore checks every enabled heuristic, in any order. Of the 64 enabled in 4.6.9:

- 53 reject every v1/v2 Initial, on byte0, the version bytes, or fixed lengths.
- waveagent, raknet, dplay, and mojito claim on header bytes; fin checks those bytes.
- fortinet_sso, lsd, lbtru, lbmr, and adwin_config claim on ports; fin counts those ports.
- alc claims any address in a file-wide table built from ATSC 3.0 LLS (udp 4937); fin stops proving QUIC once it sees that port.
- json_acdr and t38_acdr need an AudioCodes wrapper in the same frame.

## Counted

| Case | Why |
| --- | --- |
| Draft and Google versions | Other salts and frame formats. |
| A later datagram on the flow, a reused DCID, other UDP on the hosts or endpoints | tshark's connection or wildcard-conversation state may differ (TFTP, SNMP, L2TP, and others anchor on one endpoint). |
| A port dissector on either port | It runs before heuristics. |
| Header bytes or ports another heuristic claims | That heuristic may run first. |
| CRYPTO split, shuffled, or not at offset 0; ACK or other frames | Chrome chaos protection and two-packet hellos need CRYPTO reassembly, which comes next. |
| A coalesced Initial on the same DCID | tshark reads its CRYPTO too and may print a second name. |
| Decryption or header-protection failure | Blank in tshark too, but not proved. |
| Anything after udp 4937, a reaches-IP port, an unwalked IP protocol, LLC, a tunnel, or a non-UDP first fragment | tshark may hold state from IP fin does not walk. |

## Known gaps

- A TCP or UDP heuristic, or a port dissector that may reject, that reaches inner IP is not tracked. The same gap exists on the TCP path.
- Signaling (SDP and similar) can open wildcard conversations for third-party addresses. RTP and RTCP reject a QUIC payload, so they cannot divert it. T.38, SPRT, OSMUX, BFCP, RDT, and MS-MMS are not checked.
