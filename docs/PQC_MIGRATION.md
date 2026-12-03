# PQC migration roadmap

Access date for standards checks: **2026-12-03**.

## Goals

Replace quantum-vulnerable application-layer asymmetric crypto with NIST-final ML-KEM / ML-DSA, remediate verified classical weaknesses, preserve untrusted-relay E2EE, add documented forward secrecy / PCS later (M10), and measure overhead honestly.

## Standards status (verified)

| Standard | Status | Notes |
|---|---|---|
| FIPS 203 ML-KEM | Final (2024-08-13) | NIST notes errata planned (planning note 2025-11-17) |
| FIPS 204 ML-DSA | Final (2024-08-13) | Minor errata noted (planning note 2026-07-31) |
| FIPS 205 SLH-DSA | Final (2024-08-13) | Evaluate for select use cases; not initial default |
| NIST IR 8547 | Final | Transition guidance; classical deprecation timeline toward 2035 |
| RFC 9180 HPKE | Standard | PQ HPKE drafts evolving — evaluate before custom envelopes |
| Signal PQXDH / SPQR / Triple Ratchet | Specs | Research for M10; do not claim Signal equivalence if composed differently |

## Target operational profile (initial)

| Function | Algorithm |
|---|---|
| Key establishment | ML-KEM-768 |
| Identity / message signatures | ML-DSA-65 |
| Bulk encryption | AES-256-GCM (prefer 96-bit nonces for new envelopes) |
| KDF | HKDF-SHA-384, context-bound |
| Fingerprints | Full SHA-384 or SHA3-384 digest internally |
| Password KDF (local) | PBKDF2-HMAC-SHA256 with measured work factor (evaluate Argon2id separately vs NIST SP 800-132) |
| Transport | Prefer standardized hybrid TLS groups when available (e.g. X25519MLKEM768); document gaps |

## Milestones

| ID | Milestone | Focus |
|---|---|---|
| M00 | Audit & planning | Inventory, architecture, backlog |
| M01 | Remediation & baselines | Fix classical vulns; measure classical hardened baseline |
| M02 | Library selection | ADR: `cryptography` vs alternatives |
| M03 | Primitives abstraction | KEM/SIG/AEAD/KDF/suites |
| M04 | Versioned PQ messaging protocol | Envelope, downgrade resistance |
| M05 | Identity & trust | Separate signing/KEM keys; TOFU hardening |
| M06 | Relay / API / DB | Schemas, DoS bounds for larger keys |
| M07 | GUI / CLI | UX without unsafe algo pickers |
| M08 | Groups | Pairwise fan-out first; measure |
| M09 | Attachments / XFTP | PQ file-key distribution |
| M10 | FS / PCS | Reviewed ratchet / prekeys |
| M11 | Voice / media | Signaling vs media; SFrame eval |
| M12 | TLS / infra | Hybrid TLS where supported |
| M13 | Security verification | Vectors, adversarial tests |
| M14 | Performance | Optimize measured bottlenecks |
| M15 | Compatibility & release | Migration/runbook; packaging |

## Library direction (pending ADR)

- Prefer **pyca/cryptography ≥ 48.0.0** (wheels with OpenSSL ≥ 3.5 expose ML-KEM/ML-DSA; latest checked **51.0.0**).
- Host currently has **46.0.3** installed — upgrade required before M03.
- liboqs remains experimental per historical OQS guidance; re-verify before any operational use.
- Retain PyCryptodome only for educational classical paths and transitional AES/PBKDF2 until migrated.

## Compatibility policy (draft)

- New operational conversations: PQ suite only after M04+M05 land.
- Classical RSA path: temporary hardened classical during M01–M06; then legacy recover/educational only.
- ElGamal/Rabin: educational / tests only; never networked GUI default.
- No silent downgrade.

## Success criteria

See assignment §30 and `docs/TEST_STRATEGY.md`. Do not claim “post-quantum secure” as a single boolean; use the coverage matrix in the final report.
