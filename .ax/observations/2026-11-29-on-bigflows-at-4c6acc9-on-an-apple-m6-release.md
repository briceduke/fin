---
id: 2026-11-29-on-bigflows-at-4c6acc9-on-an-apple-m6-release
kind: observation
date: 2026-11-29
method: one warmup, hyperfine mean of three, stdout discarded, macOS Apple M6 12 cores, tshark 4.6.9 empty config dir
---

on bigFlows at 4c6acc9 on an Apple M6, release fin tls sni is 0.236s vs 3.25s for tshark 4.6.9 and http.host is 0.120s vs 3.38s; 1251 proved names vs 1252 and 5611 proved hosts vs 21093; fin-diff passes both
