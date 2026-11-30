---
id: 2026-11-30-fin-parity-recall-on-wireshark-captures-and-bigflows
kind: observation
date: 2026-11-30
method: fin-parity over wireshark-4.6.9 test/captures (176 files with frames) and bigFlows, tshark 4.6.9 empty config dir, Apple M6
---

value recall vs tshark 4.6.9 is ip.src 91.5%, tls sni 40.4%, http.host 8.0% on Wireshark's test captures and 98.9%, 99.9%, 26.6% on bigFlows, with 0 violations after counting payloads in captures with decryption secrets
