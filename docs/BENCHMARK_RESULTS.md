# Benchmark results

## Classical microbaseline — 2026-12-03

Command: `SEALED_BENCH_OUT=... python3 benchmark.py`

| Field | Value |
|---|---|
| Commit | `635d473` (parent of M01-06 work) |
| OS | macOS 15.5 arm64 |
| Python | 3.12.0 |
| PyCryptodome | 3.22.0 |

### Key generation (single shot)

| Operation | Seconds |
|---|---|
| RSA-2048 | ~1.06 |
| ElGamal-512 (educational) | ~3.35 |
| Rabin 512-bit primes (educational) | ~0.20 |

### Per-operation mean latency

| Operation | Mean ms | Notes |
|---|---|---|
| RSA-2048 OAEP wrap+unwrap | ~43.2 | Operational path |
| ElGamal-512 wrap+unwrap | ~3.1 | Educational only |
| Rabin wrap+unwrap | ~2.1 | Educational; insecure short-message construction |
| AES-256-GCM 1 KiB roundtrip | ~0.088 | |

Limitations: single host; no end-to-end relay/GUI numbers yet; educational Rabin timing is not a security endorsement.

## PQ vs classical seal microbench — 2026-12-03 (M08 seed)

Local CPU only on the migration host (`arm64`, Python 3.12, `cryptography==51.0.0`). **Not** a release gate. Classical path here used **RSA-1024 test keys** (faster than production RSA-2048); do not treat the classical column as the hardened baseline above.

| Operation | n | mean ms | p95 ms | max ms |
|---|---|---|---|---|
| Classical RSA-1024 hybrid seal, 1 KiB | 25 | 11.358 | 12.635 | 14.117 |
| `sealed-pq-v1` seal, 1 KiB | 25 | 1.233 | 3.950 | 10.288 |
| PQ pairwise fan-out N=8 seals | 10 | 4.892 | 6.455 | 7.756 |

Notes: PQ seal is ML-KEM-768 encaps + AES-GCM + ML-DSA-65 sign. Fan-out is eight independent seals (current group design). Re-run against RSA-2048 before comparing to `PERFORMANCE_BUDGETS.md` DM seal budget.

## PQ gated harness — 2026-12-03 (M08 / `benchmark_pq.py`)

Command: `python3 benchmark_pq.py` on migration host (`cryptography==51.0.0`). **All provisional gates passed** (`gate_failures: []`).

| Operation | n | mean ms | p95 ms | Budget p95 |
|---|---|---|---|---|
| PQ DM seal 1 KiB | 25 | 0.605 | 0.922 | ≤ 50 |
| PQ DM open 1 KiB | 25 | 0.222 | 0.226 | ≤ 50 |
| Fan-out N=8 | 15 | 4.124 | 4.944 | (informational) |
| Fan-out N=32 | 10 | 17.296 | 19.068 | ≤ 2000 |

Single-host only; not a multi-platform release gate.

## M14 performance follow-ups (no param weakening)

Observed PQ seal/open/fan-out on this arm64 host are **well under** provisional budgets (see gated harness above). No ML-KEM/ML-DSA parameter reduction is authorized. Optional future work (non-blocking): reduce JSON/base64 churn in envelopes; background GUI workers for keygen; multi-host CI bench matrix.
