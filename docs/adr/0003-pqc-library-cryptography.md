# ADR 0003: Use pyca `cryptography` for ML-KEM / ML-DSA

## Status

Accepted (2026-12-03) — pending addition to application `requirements.txt` when M03 lands.

## Context

Operational PQ needs finalized FIPS 203/204 primitives without inventing lattice math. Candidates considered:

| Option | Verdict |
|---|---|
| pyca `cryptography` ≥48 (wheels with OpenSSL ≥3.5) | Preferred |
| liboqs / liboqs-python | Experimental upstream caution historically; not selected for operational path |
| Hand-rolled | Forbidden |

## Verification performed (this host)

- Installed `cryptography==51.0.0` in isolated `.venv-pqc` (not the system 46.0.3).
- Wheel reports OpenSSL **4.1.1**.
- Modules: `cryptography.hazmat.primitives.asymmetric.mlkem` / `mldsa`.
- Available sets: **ML-KEM-768, ML-KEM-1024** (no ML-KEM-512 class in this build); **ML-DSA-44/65/87**.
- Official docs: `MLKEM768PublicKey.encapsulate()` returns **`(shared_secret, ciphertext)`** — shared secret first (32 bytes), ciphertext second (1088 bytes for 768). Wrappers must not swap.
- Private keys serialize as **64-byte seed** via `private_bytes_raw()` / `from_seed_bytes`.
- Public ML-KEM-768 raw size **1184** bytes.
- ML-DSA-65 generate/sign/verify succeeded in smoke test (`sign` ~3309-byte signatures; raw public key 1952 bytes; `private_bytes_raw()` seed **32** bytes).
- Rough microbench on this host (not a frozen CI gate): ML-KEM-768 encap+decap ~0.04 ms mean; ML-DSA-65 sign+verify ~0.42 ms mean — far below RSA-2048 wrap (~43 ms) on the same machine.

Access date for docs: 2026-12-03 — https://cryptography.io/en/stable/hazmat/primitives/asymmetric/mlkem/

## Decision

1. Operational PQ backend: **`cryptography==51.0.0`** (pin; revisit advisories).
2. Initial suite: **ML-KEM-768 + ML-DSA-65**.
3. Do not use liboqs for production messaging.
4. Keep PyCryptodome for transitional AES/PBKDF2/educational classical until those paths migrate.
5. Abstraction layer (M03) must encode encapsulate return order and seed-only private key semantics explicitly.

## Consequences

- Packaging must ship cryptography wheels with PQ-capable OpenSSL (already true for 51.0.0 official wheels).
- System LibreSSL / older cryptography installs will raise `UnsupportedAlgorithm` — fail closed.
- SLH-DSA not available in this library yet — out of scope for initial suite.
