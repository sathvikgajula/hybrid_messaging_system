# Performance baseline

**Status:** Scaffold — controlled classical baseline not yet frozen.

## Environment (audit host)

| Field | Value |
|---|---|
| OS | Darwin 24.5.0 (macOS) |
| Arch | arm64 |
| Python | 3.12.0 |
| PyCryptodome | 3.22.0 |
| Commit | `adfcd9e` |

## Caveats

- Existing `benchmark.py` times RSA-2048 vs ElGamal-**1024** vs Rabin-**1024**, while defaults for ElGamal/Rabin keygen are **512**-bit. Do not publish those numbers as the operational baseline.
- GUI operational path is RSA-only wrap + AES-GCM + RSA sign.

## Planned baseline suite (`PQC-M01-06`)

Micro: RSA keygen/wrap/sign/verify; AES-GCM; PBKDF2 unlock; serialization.  
E2E: register, lookup, DM send/recv, inbox, group fan-out N∈{2,4,8,16,32}, XFTP 1/10/100 MB (local), startup.

Record: commit, CPU, RAM, iterations, warm-up, p50/p95/p99, peak RSS, errors.
