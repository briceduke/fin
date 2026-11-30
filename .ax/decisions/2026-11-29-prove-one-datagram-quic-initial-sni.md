---
id: 2026-11-29-prove-one-datagram-quic-initial-sni
kind: decision
date: 2026-11-29
---

## Context
QUIC Initials are the first work after v1. tshark 4.6.9 reaches QUIC on UDP only through dissect_quic_heur. A heuristic that claims moves to the head of the udp list (packet.c dissector_try_heuristic), so the run order changes during a file. Client Initial keys come from the DCID of the first client Initial of a connection. Reading one needs HKDF-SHA256, AES-128-GCM, and AES-128 header protection. Chrome's post-quantum ClientHello spans two Initials.

## Options
- RustCrypto crates (aes, aes-gcm, hkdf, sha2), ring, or hand-written AES and GCM
- Track tshark's heuristic order, or prove that only QUIC claims in any order
- Prove two-datagram ClientHellos in the first QUIC change

## Choice
QUIC v1/v2 client Initials decrypt with RustCrypto and print SNI only on a fresh one-datagram ClientHello that no other enabled UDP heuristic can claim; all else is counted.

## Why
RustCrypto is pure Rust with no C build. Order tracking is impossible when fin cannot see most heuristic outcomes; of all 64 enabled udp heuristics, 53 always reject a v1/v2 Initial, 9 claim on bytes or ports fin checks, and ALC's file-wide LLS table makes fin stop proving after udp 4937. Fresh means a new conversation, untainted host pair and endpoints, and an unused DCID, which keeps tshark's connection and wildcard-conversation state empty. Cross-datagram CRYPTO reassembly is the next change.
