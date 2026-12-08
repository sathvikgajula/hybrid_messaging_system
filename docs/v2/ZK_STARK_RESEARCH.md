# Isolated zk-STARK Research & Baseline Comparison (V2.1 P10)

> **Status: Research-only, disabled by default (`-DSEALED_RESEARCH_STARK=OFF`).** Zero STARK code is linked into any Sealed product binary (enforced by `packaging-install-audit`). **No production activation is authorized.**

## 1. Evaluation Mandate & Security Requirements

Before considering transparent post-quantum zero-knowledge proofs (zk-STARKs) anywhere in Sealed, any candidate system MUST satisfy six hard security invariants:

1. **True Zero-Knowledge (HVZK blinding), NOT integrity-only STARKs:** Many rollup-oriented STARK provers ship integrity-only (succinctness without hiding) by default. Any privacy-sensitive statement (such as anonymous relay admission) MUST explicitly enable trace blinding and FRI/WHIR masking polynomials so proof transcripts leak zero bits of witness secrets (credential secrets, account identity, or Merkle path position).
2. **Pure Post-Quantum Transparency (zero pairings / zero Groth16 wrappers):** Security must rely strictly on collision-resistant symmetric hashes (e.g., SHA-256, BLAKE3, Poseidon2 with conservative rounds) and Reed-Solomon IOP soundness (FRI/STIR/WHIR). Wrapping a STARK inside a pairing-based Groth16/BN254 SNARK for smaller proofs **breaks post-quantum soundness** and is strictly forbidden for any Sealed PQ claim.
3. **Concrete Post-Quantum Soundness ($\ge 100$-bit proven / $128$-bit target):** Must account for quantum Grover speedups on hash grinding / Fiat-Shamir queries and adhere to proven proximity-gap bounds (Johnson bound or peer-reviewed STIR/WHIR soundness theorems), not aggressive heuristic conjectures.
4. **Permissive Licensing:** Apache-2.0 / MIT / BSD only (zero GPL/AGPL/proprietary licenses).
5. **Verification DoS Resistance:** Relay verifiers exposed to untrusted clients must enforce strict proof-size caps, pre-verification admission rate limits, and millisecond-scale verification times so an attacker cannot exhaust relay CPU by flooding invalid proofs.
6. **Clear Security Advantage Over Simpler Baselines:** STARKs must NOT be introduced where commitment-only capabilities, Merkle inclusion proofs, or `ML-DSA-65` signed checkpoints already solve the security problem at 100×–10,000× lower cost.

## 2. Comparative Survey of Reviewed STARK Ecosystems

| Framework | License | Field & PCS | True ZK Blinding | PQ Transparency | Maturity & Mobile Feasibility |
|---|---|---|---|---|---|
| **Stwo** (StarkWare) | Apache-2.0 | Circle STARKs over Mersenne31 (`M31`), Circle FRI | Optional (must explicitly enable blinding; rollup default is integrity-only) | Transparent hash-based; PQ if no pairing wrapper | High prover throughput on desktop/server; rapidly evolving API; Rust dependency |
| **Plonky3** (Polygon Zero) | MIT / Apache-2.0 | Modular toolkit (BabyBear, KoalaBear, Goldilocks, M31; FRI / STIR / WHIR) | Modular (caller must compose ZK-blinded PCS + trace blinding carefully) | Transparent hash-based (BLAKE3/Keccak/Poseidon2) | Widely used building blocks, NOT a turnkey audited end-user circuit; high footgun surface if misconfigured |
| **RISC Zero** | Apache-2.0 | RISC-V zkVM, BabyBear, DEEP-ALI + batched FRI | Yes (zkVM execution trace blinding supported in STARK mode) | **PQ ONLY in raw STARK receipt mode** (on-chain Groth16 wrapper is classical/non-PQ and forbidden) | Easiest prototyping, but general zkVM adds heavy prover overhead (hundreds of ms to seconds) and ~200+ KiB raw STARK receipts; poor mobile battery fit for per-message proofs |
| **Winterfell** (Meta) | MIT / Apache-2.0 | Custom AIR + FRI over 64/128-bit fields | Integrity-only by default (does not provide turnkey full HVZK blinding) | Transparent hash-based | Clean reference Rust AIR/FRI implementation; lacks turnkey ZK blinding and active next-gen PCS (STIR/WHIR) |

## 3. Candidate Statement Analysis vs. Simpler Sealed Baselines

### Candidate Statement A: Anonymous Relay Admission + Bounded-Use Nullifiers (PQ-RLN / Unlinkable Credits)

- **Statement:** Prove in zero knowledge that the client knows a secret credential $s$ whose commitment $\text{Com}(s)$ is in the current witness-signed epoch accumulator root $R$, AND that the deterministic epoch nullifier $N = H(\text{epoch} \parallel \text{relay\_id} \parallel \text{slot} \parallel s)$ is correctly derived for $\text{slot} \in [0, B)$.
- **Threat Analysis:**
  - *Credential issuance & Sybil resistance:* A zk-STARK **does not solve Sybil resistance by itself**. An issuer or anti-abuse authority must still gate who enters accumulator $R$ (proof-of-work, invite graph, or regulated/paid admission).
  - *Replay & cross-relay double-spend:* Within a single relay, recording seen nullifiers $N$ in SQLite stops replay. Across independent relays without real-time global consensus, a client can spend the same credential on each relay unless $N$ is bound per-relay (bounded quota per relay) or relays synchronize nullifiers.
  - *Freshness & revocation:* Membership root $R$ rotates per epoch (e.g., hourly/daily); revoking a compromised credential requires waiting until the next epoch root (or non-membership witnesses, which increase circuit complexity).
  - *Verification DoS:* A 50–200 KiB STARK takes ~1–10 ms to verify (vs `0.12 ms` for `ML-DSA-65` and `0.0005 ms` for `SHA-256` capability lookup), requiring stateless outer DoS mitigation (QUIC address validation + rate limits) before invoking the STARK verifier.
  - *Linkability:* Genuine security advantage ONLY if unlinkability between credential issuance and relay deposit is required **and** transport metadata (IP address, timing) is simultaneously hidden via multi-hop privacy routing (OHTTP/MASQUE/mixnet). Without transport anonymity, IP correlation defeats zk-STARK unlinkability!

### Candidate Statement B: Batched Verifiable Directory / Mailbox State Transitions

- **Statement:** Directory authority or mailbox node proves that a batch of $K$ updates (e.g., $K = 1,000$ handle/key insertions or mailbox quota updates) transitioned Merkle root $R_t \to R_{t+1}$ validly under protocol rules.
- **Comparison against Sealed's existing architecture:**
  - Sealed already uses a **3-of-4 Byzantine witness quorum** (`SLCP3` + `SLEQ1` equivocation proofs + `SLTT1` inclusion proofs) where any single honest client or witness verifies a 20-level SHA-256 Merkle inclusion proof in **~6 µs** (`672 B`) and verifies a 3-of-4 `ML-DSA-65` checkpoint in **~0.34 ms** (`9,927 B`).
  - A STARK over $1,000$ Merkle updates eliminates trust in witness execution *correctness* (integrity), NOT *availability* or *censorship resistance* (an authority can still withhold updates), while adding heavy server-side proving infrastructure and a large new Rust/algebraic TCB.

## 4. Measured Sealed Baselines vs. Literature STARK Budgets

Measured locally on Apple M1 (macOS 15.5 arm64, Apple Clang 17 Release, OpenSSL 3.6.2, `native/research/zk_stark/stark_baseline_compare.cpp`, raw CSV [`native/bench/v2-13-stark-comparison-macos-arm64.csv`](../../native/bench/v2-13-stark-comparison-macos-arm64.csv)):

| Mechanism | Source | Proof / Artifact Size | Client / Prover Time | Verifier Time | PQ Transparent | Unlinkable |
|---|---|---:|---:|---:|---|---|
| Commitment capability (`SHA-256(token)`) | **Measured (Sealed)** | 32 B | 0.71 µs | 0.71 µs | Yes | No (per-capability) |
| 20-level SHA-256 Merkle proof ($2^{20}$ leaves) | **Measured (Sealed)** | 672 B | 10.29 µs | 10.29 µs | Yes | No |
| Single `ML-DSA-65` checkpoint | **Measured (Sealed)** | 3,309 B | 1,401.07 µs | 228.15 µs | Yes (FIPS 204) | No |
| 3-of-4 Byzantine witness quorum (`SLCP3`) | **Measured (Sealed)** | 9,927 B | 4,203.20 µs (1,401 µs parallel) | 684.46 µs | Yes (FIPS 204) | No |
| 1,000-leaf Merkle inclusion batch verify | **Measured (Sealed)** | 672,000 B (uncompressed) | 12,176.67 µs | 12,176.67 µs | Yes | No |
| Custom AIR/FRI/Circle STARK (Stmt A, Merkle+nullifier) | *Literature ref (Stwo/Plonky3, not executed)* | ~45–120 KiB | ~20–250 ms | ~1–8 ms | Yes (if no Groth16 wrap) | Yes (with HVZK blinding + anonymous transport) |
| General zkVM raw STARK (Stmt A/B, RISC Zero raw) | *Literature ref (not executed)* | ~180–350 KiB | ~300–2,000 ms | ~5–20 ms | Yes (raw STARK only) | Yes (with blinding) |

## 5. Architectural Decision (V2.1 P10)

1. **Do NOT adopt zk-STARKs for operational Sealed V2 messaging, mailbox admission, or directory consistency.** Simpler FIPS-standardized baselines (`SHA-256` commitment capabilities, Merkle proofs, `ML-DSA-65` signed 3-of-4 witness checkpoints) are 100×–10,000× cheaper in bandwidth, CPU, and mobile battery and have a dramatically smaller, audited TCB.
2. **Retain as an isolated, disabled-by-default research track (`-DSEALED_RESEARCH_STARK=OFF`)** strictly for future **permissionless anonymous admission** (Statement A) — contingent on:
   - Explicit owner approval of Gate P (permissionless admission) + multi-hop anonymous transport (OHTTP/MASQUE),
   - Verified HVZK trace+PCS blinding with $\ge 100$-bit proven PQ soundness (no pairing/Groth16 wrappers),
   - Independent cryptographic review and mobile battery/thermal benchmarking on physical hardware.

Related issues: #81, #50, #51. Acceptance remains outstanding (research-only; unactivated).
