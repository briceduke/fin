---
id: 2026-11-30-track-quic-cids-tshark-learns-from-initials
kind: decision
date: 2026-11-30
supersedes:
  - 2026-11-29-prove-one-datagram-quic-initial-sni
---

## Context
Review of PR 23 found fresh client Initials that fin proved but tshark 4.6.9 decrypted as server packets. tshark had learned their DCID from places fin did not read: NEW_CONNECTION_ID frames and preferred_address in Initials it decrypted, QUIC inside GRE, MPLS, fragments, and ICMP quotes, and coalesced packets after a Handshake or 0-RTT. A transport parameter that overran the hello also threw before the server_name extension.

## Options
- Count after any Initial fin cannot fully read
- Open every Initial fin can key, index its plaintext, and stop proving only when tshark may know more

## Choice
fin opens every QUIC Initial it can key, treats any 8-byte plaintext window as a learned CID, and stops proving QUIC after IP it does not walk, decryption secrets, or a failed open on a known connection.

## Why
Counting after any unread Initial would end proofs after the first connection in real captures. tshark derives Initial keys only from client DCIDs fin also sees, so trying every candidate DCID, both sides, and both versions opens everything tshark opens. A learned CID or reset token is plaintext bytes, so the window index is a cheap superset. Header CIDs are stored as hashes to bound memory. Transport parameters follow ssl_dissect_hnd_hello_ext_quic_transport_parameters read widths, shared with TCP.
