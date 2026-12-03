# ADR 0005: Forward secrecy / post-compromise security (M10 spike)

## Status

Proposed (design spike only — **not** implemented for operational messaging)

## Context

Sealed’s current operational suites (`rsa` classical path and `sealed-pq-v1`) are **static-identity**: long-lived ML-DSA / ML-KEM (or RSA) keys protect each message independently. Compromise of a device’s long-term private keys retrospectively exposes past envelopes that an adversary stored (no FS) and allows forging/decrypting future traffic until keys rotate (weak PCS).

Signal’s PQXDH / SPQR / Triple Ratchet and MLS provide reviewed blueprints. NIST IR 8547 frames transition timelines; this project must not invent novel ratchets.

## Decision (spike conclusions)

1. **Do not** ship a custom lattice ratchet or ad-hoc “epoch key” scheme in Sealed without an external design review.
2. Prefer evaluating **reviewed building blocks** in this order for a future M10 implementation issue:
   - Short-lived **signed prekey / one-time KEM prekeys** (PQXDH-style) for session start, stored encrypted at rest.
   - A **symmetric ratchet** over AEAD keys derived from successive KEMs (SPQR/Triple Ratchet literature) for PCS after compromise of old chain keys — only with a written threat-model mapping to Sealed’s untrusted relay.
   - Group FS/PCS via **pairwise sessions first** (current fan-out) before MLS.
3. Keep `sealed-pq-v1` as the outer envelope suite; any ratchet lives **inside** or as a successor suite ID (e.g. `sealed-pq-v2`) with fail-closed negotiation — never silent downgrade.
4. Educational classical schemes remain out of scope for FS/PCS.

## Non-goals (this ADR)

- Implementing ratchet code, prekey servers, or claim of Signal equivalence.
- Weakening ML-KEM-768 / ML-DSA-65 parameters for speed.

## Consequences

- Current Sealed PQ messaging remains **without FS/PCS** until a dedicated implementation milestone lands behind a new suite ID.
- Docs and threat model must state this limitation honestly.
- Follow-on issue should be blocked on design review sign-off before production enablement.

## References (access date 2026-12-03)

- NIST FIPS 203/204; NIST IR 8547
- Signal PQXDH / SPQR / Double Ratchet documentation (external)
- Sealed `docs/CRYPTOGRAPHIC_SPEC.md`, `docs/PQC_MIGRATION.md` M10
