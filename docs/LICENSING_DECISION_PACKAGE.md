# Licensing decision package — session / SPQR candidates (COR-12/13)

**Status:** Owner decision required — **no relicensing and no AGPL adoption authorized.**  
**Date:** 2026-12-03  
**This document is engineering input, not legal advice.**

## Sealed project license status

| Observation | Evidence |
|---|---|
| README states “MIT” | `README.md` § License |
| No `LICENSE` / `COPYING` file in tree | `ls LICENSE*` empty |
| GitHub `license` field | `null` (public repo) |
| Conclusion | Licensing status is **unclear / incomplete** for distribution purposes. Do not assume MIT, Apache, GPL, or AGPL solely because the repo is public. |

Owner decisions needed (independent of session work): add an explicit license file matching the intended grant, or clarify that the project remains all-rights-reserved / course-only.

## Candidates under consideration

| Dependency | Version / commit | License | Role | Production today |
|---|---|---|---|---|
| `ratchetkit` | **3.0.0** (PyPI) | **AGPL-3.0-only** | Isolated Double Ratchet feasibility | **No** — experiments only |
| Signal `SparsePostQuantumRatchet` | upstream main (eval clone) | **AGPL-3.0** | PQ ratchet component | **No** |
| Signal `libsignal` | upstream | **AGPL-3.0** | Full product stack | **No** — third-party use unsupported |
| OpenMLS | Rust, MIT/Apache-2.0 typical | (verify per crate) | MLS group protocol | **Not integrated**; PQ suites still draft-feature |
| Sealed `sealed-pq-v1` | this repo | project license TBD | Operational messaging | **Yes** |

Exact AGPL text: https://www.gnu.org/licenses/agpl-3.0.en.html  
GPL FAQ: https://www.gnu.org/licenses/gpl-faq.html

## Integration architectures (implications to decide)

### 1. Continue isolated local experiments (current)

- Synthetic identities; optional venv; not in `requirements.txt`; not in friends binaries.
- **Impact:** Research only. Lowest distribution risk while AGPL decision is pending.
- **Remaining uncertainty:** Still do not copy AGPL source into the operational tree.

### 2. Distribute a client incorporating `ratchetkit`

- Would ship AGPL-covered Python code with the desktop app.
- AGPL typically requires corresponding source availability for modified/combined works when distributed; network-use terms differ for AGPL §13 (server).
- **Friends binaries / PyInstaller:** almost certainly a distribution event → source + notices obligations if AGPL applies to the combination.
- **Not authorized** without owner AGPL + counsel decision.

### 3. Link / FFI a Rust SPQR component

- Dynamic linking / FFI / subprocess **does not automatically** remove AGPL obligations for a combined work.
- Packaging still distributes a binary that includes or depends on AGPL code.
- **Not authorized** without owner decision.

### 4. Use libsignal

- Same AGPL family; official bindings Java/Swift/TypeScript; third-party use unsupported.
- Unsuitable even aside from licensing.

### 5. Choose another maintained compatible implementation

- **OpenMLS** (MLS): stronger standardization path for groups; PQ ciphersuites via `draft-ietf-mls-pq-ciphersuites` (IESG Last Call as of 2026-12, **not an RFC yet**). Rust-native; Python would need bindings. Classical RFC 9420 suites are **not** PQ. Pure-PQ / hybrid suites with ML-DSA exist behind draft feature flags — verify version interop (0.9↔0.10 HPKE KDF break).
- No currently identified **reviewed, Python-native, non-AGPL** Double/Triple Ratchet + ML-DSA stack that meets Sealed’s full requirements.

### 6. Keep `sealed-pq-v1` until an appropriate alternative exists

- Operational path stays stateless ML-KEM-768 + ML-DSA-65 + AES-256-GCM.
- Honest limitation: **no FS vs later LT KEM compromise; no PCS.**
- **Recommended default** until licensing + independent review clear a session design.

## Client vs relay

| Surface | Distribution | AGPL §13 note |
|---|---|---|
| Desktop GUI/CLI friends builds | Binary distribution to users | Source/notice obligations if AGPL code is included |
| Self-hosted relay as a network service | If AGPL code runs in the service, §13 may require offering corresponding source to network users | Relay currently has **no** AGPL deps |

## Required owner decisions

1. Clarify / publish Sealed’s project license (file + SPDX).
2. Approve or reject **operational** AGPL dependencies (`ratchetkit`, SPQR, libsignal).
3. If AGPL rejected: authorize continued `sealed-pq-v1` + independent COR work; optionally fund/review an MLS or other non-AGPL path when PQ suites standardize.
4. Independent cryptographic review remains required before enabling any novel session composition for real-world use (separate from licensing).

## Alternatives summary

| Path | PQ conf. | PQ auth | FS/PCS | License fit | Ready? |
|---|---|---|---|---|---|
| Keep sealed-pq-v1 | Yes | Yes (ML-DSA) | No | Current tree | Operational now |
| ratchetkit integrate | Yes (ML-KEM) | ML-DSA available | Design-dependent; AEAD is HMAC-SIV/CTR not GCM | AGPL | Blocked on license + review |
| SPQR + custom auth | Component | Must be designed | Component claims | AGPL | Blocked |
| OpenMLS PQ suites | Draft | Draft ML-DSA suites | MLS FS/PCS model | Typically permissive crates | Draft + Rust/Python gap |

**Do not** implement IPC/subprocess “license workarounds.”  
**Do not** change the project license in this workstream.
