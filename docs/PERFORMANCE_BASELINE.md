# Performance baseline

**Status:** Classical microbaseline recorded 2026-12-03 (`docs/BENCHMARK_RESULTS.md`).

## Environment (audit host)

| Field | Value |
|---|---|
| OS | macOS 15.5 (Darwin 24.5.0) |
| Arch | arm64 |
| Python | 3.12.0 |
| PyCryptodome | 3.22.0 |
| Commit at bench | `635d473` |

## Caveats

- Prior `benchmark.py` used ElGamal/Rabin **1024-bit** params while generators default to **512** — superseded.
- GUI operational path is RSA-only wrap + AES-GCM + RSA sign.
- End-to-end relay/group/XFTP baselines still pending.

## How to reproduce

```bash
SEALED_BENCH_OUT=/tmp/sealed_bench.json python3 benchmark.py
```
