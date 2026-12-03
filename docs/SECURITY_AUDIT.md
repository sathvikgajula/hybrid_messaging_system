# Security audit status (sanitized public record)

**Date:** 2026-12-03  
**Scope:** Source review at `adfcd9e`  
**Detailed exploit notes:** gitignored `private/SECURITY_FINDINGS.md` (do not publish)

Severity reflects operational impact on the networked GUI/relay path unless noted.

| ID | Finding | Severity | Status |
|---|---|---|---|
| S-01 | Textbook Rabin wrap of short AES key (educational path) | Critical if enabled | Confirmed; relay/GUI reject educational schemes (`PQC-M01-03`); local demos only |
| S-02 | ElGamal 512-bit modulus + malleable encoding | High if enabled | Confirmed; same fail-closed allowlist (`PQC-M01-03`) |
| S-03 | RSA-OAEP uses SHA-1 default | Medium | Fixed locally in `PQC-M01-04` (explicit SHA-256); old wraps incompatible |
| S-04 | Same RSA key for encrypt + sign | High (design) | Confirmed; address in M05/PQ |
| S-05 | RSA PKCS#1 v1.5 signatures | Medium | Confirmed |
| S-06 | Safety number truncated to 64 bits | Medium | Fixed locally in `PQC-M01-05` (full SHA-256 stored; UI abbreviates) |
| S-07 | TOFU first-contact substitution | High (threat model) | Confirmed limitation |
| S-08 | Auth transcript reusable across inbox/ICE/XFTP/WS | High | Fixed locally in `PQC-M01-01` (purpose-bound `sealed-auth-v1` transcripts) |
| S-09 | Replay cache memory-only / bounded | Medium | Confirmed |
| S-10 | CLI may skip unsigned bundle verify | Low–Med | Confirmed CLI-only |
| S-11 | No forward secrecy | High (design) | Confirmed; M10 |
| S-12 | AES-GCM 128-bit random nonces (messages) | Low (policy) | Confirmed; prefer 96-bit in new protocol |
| S-13 | Non-atomic keyfile write | Medium | Fixed locally in `PQC-M01-02` (atomic replace + iteration bounds) |
| S-14 | PBKDF2 200k only | Medium | Confirmed |
| S-15 | Unpinned dependencies | Medium | Fixed locally in `PQC-M01-06` (pinned `requirements.txt`) |
| S-16 | Classical TLS / DTLS-SRTP only | High (HN-DR) | Confirmed; M12/M11 |
| S-17 | Open registration | Info | By design for course |
| S-18 | In-memory rate limits | Low | Confirmed |

## Remediation priority

1. Domain-separated auth (`PQC-M01-01`)
2. Atomic keyfile (`PQC-M01-02`)
3. Fail-closed educational schemes on operational paths (`PQC-M01-03`)
4. OAEP SHA-256 + fingerprint full digest (`PQC-M01-04`, `PQC-M01-05`)
5. Pin deps + baselines (`PQC-M01-06`)
6. PQ migration M02+

## Disclosure

This repository is public. Do not paste raw exploit PoCs, live credentials, or user plaintext into issues/PRs. Coordinate sensitive disclosure with the repository owner.
