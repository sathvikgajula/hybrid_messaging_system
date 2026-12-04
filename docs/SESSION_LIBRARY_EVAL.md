# COR-12 / COR-13 — PQ session library evaluation

**Date:** 2026-12-03 (updated)  
**Scope:** Forward secrecy (FS) / post-compromise security (PCS) for Sealed  
**Operational path:** unchanged — `sealed-pq-v1` remains stateless (no FS vs later LT KEM compromise)  
**Licensing package:** [`LICENSING_DECISION_PACKAGE.md`](LICENSING_DECISION_PACKAGE.md)  
**Activation:** experimental harness only — **not** ordinary production messaging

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

## Adversary / guarantee matrix (session threat model)

| Adversary | sealed-pq-v1 today | Target session properties |
|---|---|---|
| Passive network recorder (classical) | AEAD + ML-KEM hide content | Same + FS so later LT KEM leak does not open **past** session traffic |
| Future quantum decrypt of recorded traffic | Protected if ML-KEM holds | Same; FS still depends on erased prior chain keys |
| Active classical MITM / malicious relay | ML-DSA auth + TOFU; relay sees metadata | Same application-layer auth; relay still DoS/metadata |
| Active quantum-capable at auth time | ML-DSA intended PQ auth | Must not rely on ECDLP-only mutual auth (PQXDH limitation) |
| Temporary endpoint ratchet-state compromise | N/A (stateless) | PCS after fresh KEM contributions + healing; **not** vs continuous endpoint control |
| Long-term KEM secret compromise | Past+future sealed-pq-v1 under that key exposed | Past session msgs protected if FS; future needs PCS/rotation |
| Long-term signing-key compromise | Forgery until rotation/revocation | Separate from FS; needs lifecycle (COR-05) |
| Prekey compromise | N/A | Limits offline init guarantees for those prekeys |
| Device backup / rollback | Keyfile restore risks | Explicit anti-rollback / versioning required |
| Compromised group participant | Pairwise fan-out: that peer’s traffic | MLS: leave/epoch; cannot erase already-received plaintext |

**Do not conflate:** PQ confidentiality ≠ PQ authentication ≠ FS ≠ PCS ≠ deniability ≠ metadata privacy ≠ endpoint security.

Continuous endpoint control is **not** defeated by ratcheting alone.

## Candidate comparison

| Candidate | Protocol | PQ conf. | PQ auth | FS/PCS | Offline init | Groups | Python | License | Review / maintenance | Sealed fit |
|---|---|---|---|---|---|---|---|---|---|---|
| **Signal PQXDH** | Async AKE | Yes (KEM) | **No** — ECDLP mutual auth (2024-01-23) | Handshake PQ FS; needs ratchet | Yes | N/A | Spec | Spec | Reviewed Signal | Blueprint only |
| **Signal Double Ratchet** | DR | Classical DH PCS | N/A | Classical FS/PCS | After HS | Pairwise | Spec | Spec | Reviewed | Needs PQ public ratchet |
| **Signal SPQR** | ML-KEM braid + chain; Triple Ratchet w/ DR | Yes | Outer protocol | Designed PQ FS/PCS (component) | Component | Via Triple/outer | Rust only | **AGPL-3.0** | Signal; formal models; local `cargo test` 72 passed | Strongest reviewed **component**; incomplete stack |
| **libsignal** | Product stack | Yes | ECDLP in PQXDH | Product | Yes | Yes | Java/Swift/TS | AGPL-3.0 | Signal-only support | Unsuitable |
| **ratchetkit 3.0.0** | Lib Double/Triple Ratchet; **not** Signal-wire | ML-KEM-768 | ML-DSA-65 option | Behaviors only | Prekeys | No MLS | Python+pyca | **AGPL-3.0-only** | No independent audit; Beta | Feasibility only |
| **MLS RFC 9420** | Group/2-party | Classical suites | Classical | MLS FS/PCS | Commit/welcome model | Native | Via bindings | Spec | IETF standard | Classical ≠ PQ |
| **MLS PQ ciphersuites** | draft-ietf-mls-pq-ciphersuites-08 | ML-KEM / hybrids | Some suites classical sig only; some ML-DSA | MLS model | Draft | Native | OpenMLS Rust (feature) | Draft | IESG Last Call (2026-12); **not RFC** | Promising; draft + packaging |
| **OpenMLS** | MLS impl | PQ behind draft feature | Per suite | Yes (MLS) | Yes | Yes | Rust; no first-party Python | MIT/Apache crates (verify) | Active; PQ HPKE KDF broke 0.9↔0.10 | Research path if PQ suites finalize |
| Ad-hoc GitHub DR ports | Various | Claims | Unclear | Unreviewed | Varies | No | Often Py | MIT/other | None | Reject |

### Important non-claims

- PQXDH alone is **not** fully PQ-authenticated messaging.
- SPQR alone is **not** a complete authenticated messaging protocol.
- Composing SPQR + ML-DSA without expert review does **not** inherit Signal proofs.
- RFC 9420 classical cipher suites are **not** post-quantum.
- OpenMLS supporting ML-KEM in a backend ≠ shipping standardized PQ MLS for Sealed.
- ratchetkit `CipherAlg.AES256` is **AES-CTR + HMAC synthetic-IV**, **not** AES-256-GCM.

## Messaging Layer Security (expanded)

- Base: [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html).
- PQ suites: [draft-ietf-mls-pq-ciphersuites-08](https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/) — IESG Last Call ending ~2026-12-03; telechat 2026-12-17; **not an RFC**.
- Draft notes suites with traditional signatures give PQ **confidentiality** (incl. HNDL) but **not** full PQ authenticity.
- HPKE PQ: [draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/).
- OpenMLS: PQ suites behind feature flags; version skew on DeriveKeyPair breaks interop across 0.9/0.10.
- Sealed today: pairwise fan-out (COR-10). MLS would be a major architecture change (DS, credentials, commits) — do not invent a custom group ratchet.

## Feasibility results (isolated)

### A. Signal SPQR (Rust)

- `cargo test --lib` → **72 passed** (2026-12-03). No Sealed integration.

### B. ratchetkit 3.0.0 Double Ratchet (corrected harness)

Harness: `experiments/pq_session_feasibility/run_ratchetkit_feasibility.py`.

| Category | Result |
|---|---|
| Functional demonstrated | Establish; async prekey init; independent state; sequential; OOO; orphan local encrypt (peer continues); 32 B steady-state |
| Adversarial tested | Duplicate raises **`DuplicateMessage`** (fail closed if not) |
| Persistence tested | In-memory serialize/reload only |
| Reviewed-analysis FS/PCS | **Empty** — not established by harness |
| Not established | FS, PCS, durable outbox+session atomicity, relay OPK consumption, Triple Ratchet, GCM equivalence, audit, operational use |
| Cipher | AES-CTR + HMAC-SIV — **not** Sealed GCM |
| Private state in output | **false** (sizes only) |

Microbench medians (library-only; non-equivalent wire vs JSON envelopes): initiate ~0.8 ms; accept ~0.4 ms; handshake wire ~12142 B; steady enc+dec ~0.046 ms; wire ~2330 B; state ~15–18 KiB.

## Architectural decision (honest)

**No candidate currently satisfies Sealed’s complete operational requirements** without either:

1. Owner-approved AGPL adoption + independent review of a Signal-component composition, or  
2. Waiting for standardized PQ MLS + maintainable Python/Rust packaging + review, or  
3. Remaining on `sealed-pq-v1` (PQ conf+auth, **no** FS/PCS).

Do not predetermine a winner. Do not invent a custom ratchet to close issues.

## Blockers (unchanged class — continue independent COR work)

1. Licensing / AGPL owner decision ([package](LICENSING_DECISION_PACKAGE.md)).
2. Independent expert review for novel compositions.
3. Python + packaging for SPQR/OpenMLS.
4. Draft status of PQ MLS suites.

## Decision for now

- COR-12 / COR-13 remain **open**.
- Experimental code stays isolated; **no** AGPL in production requirements.
- Continue COR-04 outbox durability, COR-10/11/14–20, COR-15 TLS independently.

## References (accessed 2026-12-03)

- https://signal.org/docs/specifications/pqxdh/
- https://signal.org/docs/specifications/doubleratchet/
- https://signal.org/blog/spqr/
- https://github.com/signalapp/libsignal
- https://github.com/signalapp/SparsePostQuantumRatchet
- https://pypi.org/project/ratchetkit/3.0.0/
- https://www.rfc-editor.org/rfc/rfc9420.html
- https://datatracker.ietf.org/doc/draft-ietf-mls-pq-ciphersuites/
- https://github.com/openmls/openmls
- NIST SP 800-227; FIPS 203; FIPS 204
- ADR [`0005-forward-secrecy-pcs.md`](adr/0005-forward-secrecy-pcs.md)
