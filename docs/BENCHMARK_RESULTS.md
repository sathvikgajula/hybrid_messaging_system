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
