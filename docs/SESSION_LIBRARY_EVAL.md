# COR-12 / COR-13 — PQ session library evaluation

**Date:** 2026-12-03  
**Scope:** Forward secrecy (FS) / post-compromise security (PCS) for Sealed  
**Operational path:** unchanged — `sealed-pq-v1` remains stateless (no FS vs later LT KEM compromise)

## Sealed requirements (summary)

- Offline async initiation (recipient may be offline; prekeys or equivalent)
- PQ confidentiality (ML-KEM-class)
- PQ authentication preferred (ML-DSA-class); must not mislabel classical mutual-auth hybrids as fully PQ-authenticated
- FS and PCS after session establishment
- Out-of-order / duplicate handling
- Durable session state with crash-safe updates (coordinate with pending_outbox)
- Python packaging on Windows / macOS / Linux; prefer pyca `cryptography` wheels
- Untrusted relay: no silent classical downgrade
- Licensing compatible with project distribution (owner decision for AGPL)

## Candidate comparison

| Candidate | Protocol | PQ conf. | PQ auth | FS/PCS | Offline init | Python | License | Review / maintenance | Sealed fit |
|---|---|---|---|---|---|---|---|---|---|
| **Signal PQXDH** (spec) | Async AKE | Yes (KEM) | **No** — mutual auth still ECDLP in rev. 2024-01-23 | Handshake FS PQ; ongoing needs ratchet | Yes (prekeys) | Spec only | Spec | Reviewed Signal spec | Handshake blueprint only; **not** fully PQ-authenticated |
| **Signal Double Ratchet** (spec) | DR | Classical DH PCS | N/A (session) | Classical FS/PCS | After handshake | Spec | Spec | Reviewed | Needs PQ public ratchet for quantum PCS |
| **Signal SPQR** ([SparsePostQuantumRatchet](https://github.com/signalapp/SparsePostQuantumRatchet)) | ML-KEM braid + symmetric chain; Triple Ratchet when mixed with DR | Yes | Auth key supplied by outer protocol | Designed PQ FS/PCS (component) | Component | **Rust crate**; no official Python API | **AGPL-3.0** | Signal-maintained; hax/F* + ProVerif models; `cargo test` **72 passed** locally (2026-12-03) | Strongest reviewed PQ ratchet **component**; not a complete messaging stack; AGPL + FFI packaging burden |
| **libsignal** | PQXDH + DR + SPQR (product) | Yes | Classical ECDLP auth in PQXDH | Product FS/PCS | Yes | Official: Java / Swift / TypeScript over Rust — **third-party use unsupported** | AGPL-3.0 | Signal clients only; APIs change without notice | Unsuitable as Sealed dependency |
| **ratchetkit 3.0.0** | X3DH/PQXDH-style + Double/Triple Ratchet; ML-KEM/ML-DSA suites via pyca | Yes (ML-KEM-768) | ML-DSA-65 available on Double suite | Implements ratchet behaviors | Prekey bundles | Pure Python + `cryptography` | AGPL-3.0-only | **No independent audit**; not Signal-wire-compatible; single-maintainer PyPI | Best **runnable** Python feasibility vehicle; **not** authorized for operational claims |
| Ad-hoc GitHub ML-KEM DR ports | Various | Claims vary | Often unclear | Unreviewed | Varies | Often Python | MIT/other | No credible review | Reject for production |

### Important non-claims

- PQXDH alone is **not** fully PQ-authenticated messaging (Signal PQXDH § explicitly retains discrete-log mutual authentication).
- SPQR alone is **not** a complete authenticated messaging protocol; it emits message keys for a hybrid outer protocol.
- Replacing Signal authentication with ML-DSA / composing SPQR+ML-DSA without a reviewed design does **not** inherit Signal’s proofs.
- Python tests do **not** prove physical memory erasure or protocol security.

## Feasibility results (isolated)

### A. Signal SPQR (Rust)

- Cloned `signalapp/SparsePostQuantumRatchet`; `cargo test --lib` → **72 passed** (2026-12-03).
- Demonstrates upstream component health; no Sealed integration attempted (AGPL, no Python API, incomplete stack).

### B. ratchetkit Double Ratchet (ML-KEM-768 + ML-DSA-65)

Harness: `experiments/pq_session_feasibility/run_ratchetkit_feasibility.py` (optional dep).

**Demonstrated in software:** session establishment; async initiation via prekey bundle; independent sender/recipient state; sequential exchange; out-of-order delivery; duplicate rejection (`DuplicateMessage`); session serialize/reload; continued operation after orphan encrypt.

**Median microbench (this host, n≈8 handshakes / 30 steady samples):**

| Metric | ratchetkit DR (ML-KEM-768/ML-DSA-65) | Current `sealed-pq-v1` (stateless) |
|---|---|---|
| Handshake initiate | ~0.94 ms | n/a (per-message) |
| Handshake accept | ~0.40 ms | n/a |
| Initial handshake wire | ~12 142 B | n/a |
| Steady encrypt+decrypt | ~0.045 ms | seal ~0.53 ms + open ~0.22 ms |
| Steady wire message | ~2 330 B | JSON envelope ~6 139 B (32 B payload) |
| Session state (Alice/Bob) | ~15–18 KiB | 0 (stateless) |
| Raw asym material (docs) | ratchet headers + PQ material | 4 397 B CT+sig before serialization |

**Interpretation:** Steady-state asymmetric cost can be lower than per-message ML-KEM+ML-DSA, but durable session persistence, prekey storage, skipped-message state, and snapshot cost may dominate in the full app (see COR-16). These numbers are microbenchmarks, not E2E capacity.

## Blockers for operational COR-12/13 Complete

1. **No reviewed, Python-supported, non-Signal-unsupported full stack** that provides PQ confidentiality + PQ authentication + FS/PCS under a license the owner accepts.
2. **AGPL** on SPQR / libsignal / ratchetkit requires an explicit owner licensing decision before packaging friends builds.
3. **Novel composition** (e.g. ML-DSA identities + SPQR + Sealed relay) needs independent expert review before operational security claims.
4. Session durable-state must integrate with pending_outbox limitations tracked on COR-04/10/16/17.

## Decision for now

- Keep COR-12 / COR-13 **open** (designed + feasibility spike; **not** Complete).
- Do **not** enable session code in ordinary application paths.
- Preferred research direction if AGPL is acceptable: evaluate embedding SPQR (or a reviewed Triple Ratchet) behind a new suite ID with ML-DSA identity binding designed under expert review — not a home-grown ratchet.
- If AGPL is unacceptable: remain on `sealed-pq-v1` until a compatible reviewed library appears; continue COR-10/11/14–20.

## References (accessed 2026-12-03)

- https://signal.org/docs/specifications/pqxdh/ (rev updated 2024-01-23)
- https://signal.org/docs/specifications/doubleratchet/
- https://signal.org/blog/spqr/ (2025-10-02)
- https://github.com/signalapp/libsignal
- https://github.com/signalapp/SparsePostQuantumRatchet
- NIST SP 800-227 (final Sep 2025); FIPS 203; FIPS 204
- ADR [`0005-forward-secrecy-pcs.md`](adr/0005-forward-secrecy-pcs.md)
