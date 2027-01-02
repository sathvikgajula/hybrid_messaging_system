# Isolated PQ Transparent STARK Relay-Admission PoC (Research-Only)

> **Status: ISOLATED RESEARCH-ONLY (`never linked into Sealed product binaries`).**

For the [shared epoch experiment](epoch/README.md), use the independently masked three-view proof. The older single-commitment experiment below remains a comparison only.

## Statement Proved (`winterfell 0.13.1`, MIT, Blake3-256 + `f128`, ZERO Pairings, ZERO Trusted Setup)

Given public inputs `(cred_commitment, epoch_id, relay_id, nullifier)`, the prover constructs a genuine Winterfell 0.13.1 FRI STARK proof demonstrating knowledge of a single private witness `secret_seed` such that:
1. `MiMC63_A(secret_seed) == cred_commitment`
2. `MiMC63_B(secret_seed + epoch_id + relay_id) == nullifier`
3. Both chains are algebraically bound to the **same** `secret_seed` at row 0 via periodic constraint `p_first[0] * (col1[0] - col0[0] - (epoch_id + relay_id)) == 0`.

## Mandatory Security & Zero-Knowledge Honesty Boundary

- **What this PoC proves:** Real end-to-end transparent post-quantum FRI STARK generation, serialization, cryptographic verification, and rejection of tampered proofs, wrong commitments/epochs/relays/nullifiers, and duplicate nullifier replays.
- **What this PoC does NOT claim:** Vanilla Winterfell 0.13.1 FRI STARKs guarantee **transparent post-quantum computational integrity (proof of knowledge)**, NOT formal statistical zero-knowledge without audited trace-blinding polynomials and a peer-reviewed anonymous credential / PQ-RLN issuance protocol.
- **Architectural conclusion:** Compared to Sealed's operational single-use commitment + `ML-DSA-65` capability baseline (`< 0.5 ms`, `~3.3 KiB`), STARK proofs are ~10× larger and slower per admission while still requiring a reviewed Sybil-resistant credential issuer. Permissionless anonymous admission therefore remains honestly gated (`#81`).
