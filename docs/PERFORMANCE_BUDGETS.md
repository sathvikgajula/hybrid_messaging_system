# Performance budgets

**Status:** Provisional engineering targets — not user-mandated SLAs. Freeze before treating as hard gates.

Derived from course-project desktop messenger expectations and classical RSA-2048 hybrid costs. Absolute tolerances preferred over percentage-only gates for already-fast ops.

| Metric | Provisional budget | Notes |
|---|---|---|
| DM seal latency (RSA path, 1 KiB text) | p95 ≤ 50 ms local CPU | Revisit after PQ |
| DM open latency | p95 ≤ 50 ms | |
| Account keygen (RSA-2048 only) | p95 ≤ 2 s | |
| Keyfile unlock (200k PBKDF2) | p95 ≤ 1.5 s on this arm64 host | Measure before raising iters |
| Relay `/send` verify+queue | p95 ≤ 20 ms excl. network | Larger PQ sigs will increase |
| Group fan-out N=32 pairwise | p95 ≤ 2 s seal wall | Measure bandwidth amp |
| XFTP encrypt throughput | ≥ 50 MB/s local AES-GCM | Hardware-dependent |
| GUI main thread | No >100 ms stalls for crypto | Use background workers |
| Peak client RSS idle | Document; no hard fail yet | |
| PQ vs classical DM seal | Document unavoidable KEM/SIG overhead separately from avoidable JSON/base64 waste | |
| PQ DM seal (`sealed-pq-v1`, 1 KiB) | p95 ≤ 50 ms local CPU | Same absolute gate as classical DM seal |
| PQ DM open (1 KiB) | p95 ≤ 50 ms | |
| PQ pairwise fan-out N=32 | p95 ≤ 2 s seal wall | Harness: `benchmark_pq.py` |

Do not loosen budgets after observing a regression merely to pass a gate.

Re-run: `python3 benchmark_pq.py` (optional `SEALED_PQ_BENCH_OUT=path.json`). Gate failures exit non-zero.
