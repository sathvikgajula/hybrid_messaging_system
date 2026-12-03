# ADR 0004: `crypto_backend` package boundaries

## Status

Accepted (2026-12-03)

## Context

M03 requires a small abstraction over ML-KEM, ML-DSA, AES-GCM, and HKDF without enabling PQ messaging in the GUI/relay yet.

## Decision

Introduce package `crypto_backend/` with modules `suites`, `kem`, `signatures`, `aead`, `kdf`, `exceptions`.

- Allowlist suite `sealed-pq-v1` only.
- KEM and signing keys are independent types/APIs.
- Encapsulate returns shared secret separately from ciphertext; never use ciphertext as a key.
- New AEAD path uses 96-bit nonces (distinct from legacy `aes_utils` 128-bit nonces).
- Production send/receive remains classical until M04 wires the suite explicitly.

## Consequences

- `cryptography==51.0.0` is a hard dependency for tests/CI.
- Packaging must ship PQ-capable wheels.
- Classical educational code stays in existing `*_utils.py` modules.
