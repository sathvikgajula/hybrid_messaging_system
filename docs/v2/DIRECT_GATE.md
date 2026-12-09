# Gate D decision: Option D2b selected for development & verification (production activation remains gated)

**Gate D status:**
- **Protocol direction:** **OWNER-SELECTED — Option D2b** (`sealed.v3.d2b.v1`, pure-PQ `ML-DSA-65` session setup + `ML-KEM-768` SPK/OPK + continuous `ML-KEM-768` PCS ratchet + symmetric-only `AES-256-GCM` ordinary DMs). Preserves **P1–P7** strictly; explicitly scopes out **P8** (handshake-participation deniability).
- **Production activation:** **REMAINS GATED** pending independent external cryptographic/systems review and explicit production release authorization. Implementation and E2E verification proceed under explicit development-candidate isolation.

> **Authoritative V3 Specification:** See [../v3/D2B_PROTOCOL_SPEC.md](../v3/D2B_PROTOCOL_SPEC.md) for the complete wire-exact D2b specification and [GATE_D_OWNER_DOSSIER.md](GATE_D_OWNER_DOSSIER.md) for the comparative P1–P8 analysis and measured primitive benchmarks (`native/bench/v2-05-gate-d-feasibility-macos-arm64.csv`). Symbolic ProVerif verification (`gate_d_d2b.pv`, `gate_d_d2b_pcs.pv`, `gate_d_d2b_kci.pv`) is executed automatically in CI. No hybrid/classical fallback, stateless signed DM envelope, or two-party MLS substitute is used.

---

## 1. Security property decomposition (P1–P8)

Previous reviews conflated *ordinary-DM authorship deniability* with *handshake-participation deniability*. To keep security claims honest and make the owner decision explicit, Gate D decomposes direct-session requirements into eight distinct properties against an **active quantum attacker at authentication time**:

| ID | Security Property | Exact Meaning & Failure Boundary |
|---|---|---|
| **P1** | **Pure-PQ mutual authentication** | Mutual endpoint authentication relies solely on finalized NIST PQ primitives (`ML-KEM-768` / `ML-DSA-65`) bound to verified `SLCR1` device credentials — zero discrete-log (X25519/Ed25519) dependency against an active quantum MITM at handshake time. |
| **P2** | **Pure-PQ confidentiality** | IND-CCA2 `ML-KEM-768` + `HKDF-SHA-384` + `AES-256-GCM` (128-bit tags); no classical KEM or plaintext leakage before authentication. |
| **P3** | **Asynchronous first contact** | Initiator can establish a session and send an initial encrypted message while the responder's device is offline, using directory-verified/prekey bundles with transactional one-time slot consumption and no silent weaker prekey-exhaustion fallback. |
| **P4** | **Forward Secrecy (FS)** | Per-message symmetric chain key derivation and best-effort key erasure (bounded skipped-key store), preventing compromise of current session state from decrypting already-erased past messages. (Retained plaintext history/backups are explicitly outside FS.) |
| **P5** | **Post-Compromise Security (PCS)** | Continuous fresh uncompromised `ML-KEM-768` contributions heal session confidentiality/authenticity after temporary state compromise ends, with explicitly measured healing bounds across bidirectional, one-way, idle, loss, and reorder schedules. |
| **P6** | **Symmetric-only ordinary DM auth** | Ordinary direct-message payloads are authenticated strictly via symmetric AEAD/MAC keys derived from the session ratchet — **no** public `ML-DSA-65` signature on ordinary DM payloads. |
| **P7** | **Ordinary-DM authorship non-transferability (message-level deniability)** | Because both endpoints hold the symmetric ratchet/AEAD key, a recipient can always forge any transcript of ordinary DM payloads; therefore, a third-party judge cannot be cryptographically convinced that the sender authored a specific DM payload. (A recipient can still retain or disclose plaintext socially.) |
| **P8** | **Handshake-participation deniability (AKE-level deniability)** | Even the *initial handshake transcript* yields no third-party-verifiable cryptographic proof that Alice initiated a session with Bob (requires designated-verifier, ring-signature, split-KEM, or strictly implicit-auth KEM-only AKE — violated if Alice places an ordinary `ML-DSA-65` signature over a transcript naming Bob). |

Signed `SLCR1` device credentials are public evidence of *account-to-device authorization*, not evidence that the device authored a particular conversation. However, signing a handshake transcript with `ML-DSA-65` creates transferable proof of handshake participation (violating **P8** while still preserving **P6** and **P7** for subsequent ordinary DMs).

---

## 2. Reconciling Owner C13 against strict Gate D

- **Owner C13 objective** specifies explicit public-key authentication at session establishment (binding verified `SLCR1` device keys) combined with symmetric per-message authentication and deniability for ordinary DMs (**P1–P7**).
- **Strict Gate D ([DECISIONS.md](DECISIONS.md))** currently requires **P1–P7 AND P8** ("reviewed pure-PQ mutually authenticated deniable key establishment" excluding handshake-level third-party proof).

This distinction between **P7** and **P8** is the exact technical reason Gate D remains blocked:

1. **Under P1–P8 (strict handshake deniability required):** No peer-reviewed, standardized, permissively licensed pure-PQ `ML-KEM-768` asynchronous deniable AKE + continuous PQ ratchet implementation exists today. Every existing P8-capable pure-PQ handshake either requires non-standard primitives (designated-verifier KEM/signatures, split-KEM modifications to ML-KEM, or RingXKEM) without a reviewed complete AKE-to-ratchet implementation, or falls back to hybrid classical DH (PQXDH) under AGPL-3.0.
2. **Under P1–P7 (C13 scope — explicit `ML-DSA-65` session setup, or implicit-auth KEM-only AKE without non-standard split-KEM, plus pure-PQ KEM ratchet):** Technically achievable using finalized FIPS 203 (`ML-KEM-768`) and FIPS 204 (`ML-DSA-65`) without modifying NIST primitives or adopting AGPL-3.0 code — **but** still requires selecting one exact protocol specification, formal verification (e.g., ProVerif/Tamarin) of the AKE-to-ratchet composition and simultaneous-initiation rules, independent cryptographic review, and explicit owner authorization of the exact P8 trade-off.

---

## 3. Evaluation of candidate protocols and implementations

| Candidate / Reference | Auth & Key Establishment | Pure-PQ vs Hybrid | Async First Contact (P3) | FS / PCS (P4–P5) | Ordinary DM Deniability (P6–P7) | Handshake Deniability (P8) | Maintained Implementation & License | Gate D Gap / Verdict |
|---|---|---|---|---|---|---|---|---|
| **Brendel et al.** ([ePrint 2021/769 v1.3](https://eprint.iacr.org/2021/769)) | Designated-verifier KEM/signature async AKE | Pure-PQ (conceptual) | Yes | AKE only (explicitly excludes multi-stage ratchet) | Yes (if paired with symmetric ratchet) | Yes (designated verifier) | No standardized FIPS/RFC category-3 library or complete AKE+ratchet implementation | **Not selectable.** Ordinary ML-DSA cannot substitute for the designated-verifier primitive; no reviewed complete composition or maintained library. |
| **K-Waay** ([USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/collins); [FrodoKEX+](https://github.com/lehugueni/frodokexp-rust/tree/e552e68c50c11f40c49d2f96facc1a8e13145e4e)) | Split-KEM asynchronous deniable AKE | Pure-PQ (FrodoKEM/split-KEM) | Yes | AKE only | Yes (with ratchet) | Yes (split-KEM) | Academic component prototype; **no license identifier** on GitHub | **Not selectable.** Modifying ML-KEM internals to expose a split-KEM breaks FIPS 203 compliance; unlicensed research code; no complete ratchet. |
| **Katsumata et al. / RingXKEM** ([ePrint 2025/1090](https://eprint.iacr.org/2025/1090)) | Ring-signature + KEM deniability taxonomy (standard & relaxed deniability) | Pure-PQ | Yes | AKE analysis only | Yes (with ratchet) | Yes (relaxed/standard depending on judge model) | No reviewed persistent native session library identified | **Not selectable.** Academic security-game analysis without standardized category-3 implementation or reviewed ratchet composition. |
| **Signal PQXDH rev. 3 + Double Ratchet + SPQR / ML-KEM Braid rev. 1** ([PQXDH](https://signal.org/docs/specifications/pqxdh/), [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/), [ML-KEM Braid](https://signal.org/docs/specifications/mlkembraid/), [libsignal](https://github.com/signalapp/libsignal/tree/10415b1cce9e96880e6c0161d0380ec133790efc), [SparsePostQuantumRatchet](https://github.com/signalapp/SparsePostQuantumRatchet/tree/3a69df8f01179fce970693f072b710a8ab8dc6c2)) | X25519/XEdDSA + ML-KEM-1024 prekey AKE + hybrid Triple Ratchet (classical DH + sparse ML-KEM Braid) | **Hybrid** (retains discrete-log X25519 mutual auth!) | Yes (with last-resort prekey nuance) | Yes (formally verified SPQR Rust component) | Yes | Classical-dependent (broken by active quantum adversary) | Production Rust (`libsignal`, `SPQR`), **AGPL-3.0** | **Not selectable under current policy.** Fails pure-PQ authentication against an active quantum attacker (P1), fails pure-PQ P8, and introduces **AGPL-3.0** licensing conflict. |
| **Implicit-Auth Pure-PQ KEM-AKE + Pure-PQ Continuous KEM Ratchet** (e.g., long-term `ML-KEM-768` identity keys + medium/one-time `ML-KEM-768` prekeys per Hashimoto et al. / Cremers-Dax-Medinger KEM-only AKE + clean-room sparse `ML-KEM-768` PQ ratchet) | Implicit mutual auth via long-term + ephemeral `ML-KEM-768` encapsulations (recipient bundle certified by `SLCR1`) | **Pure-PQ** (FIPS 203 + FIPS 204 cert binding) | Yes (note: offline initiator authenticity requires responder-to-initiator KEM confirmation on reply, or 1-RTT interactive mutual auth) | Yes (pure-PQ FS + PCS) | Yes (P6 + P7) | **Offline deniable** (no initiator handshake signature over peer ID; formal online-judge / KCI / replay analysis still required) | No maintained permissively licensed C++/Rust implementation yet | **Leading pure-PQ research candidate** if owner commissions formal specification & independent review (Option D2a). |
| **Explicit-Auth Pure-PQ AKE + Pure-PQ Continuous KEM Ratchet** (literal Owner C13 scope) | Initiator signs session-setup transcript with `SLCR1`-bound `ML-DSA-65` + encapsulates to responder's signed `ML-KEM-768` prekeys; ratchet uses symmetric AEAD + fresh `ML-KEM-768` epochs | **Pure-PQ** (FIPS 203 + FIPS 204) | Yes (immediate 0-RTT initiator authentication against active quantum MITM) | Yes (pure-PQ FS + PCS) | Yes (P6 + P7 strictly preserved for ordinary DMs) | **No** (handshake transcript proves Alice initiated a session; does NOT prove ordinary DM contents) | No pinned off-the-shelf library; clean-room spec + review required | **Simplest C13-aligned pure-PQ path** if owner explicitly accepts handshake non-deniability while preserving P6/P7 for ordinary DMs (Option D2b). |
| **Two-party MLS (`0x0021`)** | RFC 9420 TreeKEM + `ML-DSA-65` | Pure-PQ (draft `-08`) | Partial (KeyPackage welcome) | Yes | **No** (every ordinary message is `ML-DSA-65`-signed) | **No** | OpenMLS (experimental, draft identifiers) | **Explicitly excluded for DMs.** Violates P6 & P7; heavy overhead for 1:1. |
| **V1 `ratchetkit` / Stateless signed envelopes** ([SESSION_LIBRARY_EVAL.md](../SESSION_LIBRARY_EVAL.md)) | Python V1 classical/hybrid or stateless envelopes | Not native V2 pure-PQ | — | Incomplete / none | Violates P6–P7 if signed | No | Python V1 legacy only | **Explicitly excluded.** |

---

## 4. Positive engineering prerequisites already verified

An isolated native SQLCipher test (`vault-restarts` / `native/src/vault.cpp`) already exercises transactional one-time prekey-slot reservation: racing **distinct** logical attempts against revision zero of the same synthetic slot with capacity for both ensures exactly one commits, its exact duplicate is idempotent, and the competing attempt remains rejected across restart. A pre-commit crash leaves the slot available; after commit, a lost return does not resurrect it.

This verifies the local transactional storage boundary required by any future prekey lifecycle. It does **not** perform an AKE and does **not** claim FS, PCS, deniability, or safe simultaneous initiation.

---

## 5. Explicit owner decision options to unblock Gate D

Because selecting between **P1–P8** and **P1–P7** alters a stated security objective (and adopting AGPL-3.0 or hybrid auth violates repository policy), engineering will **not** silently choose or invent a direct-session protocol. Gate D stays **CLOSED** until the owner selects one of the following options and its required external review completes:

1. **Option D1 — Retain strict P1–P8 (status quo):** Keep Gate D closed and direct messaging disabled until a peer-reviewed, standardized, permissively licensed pure-PQ asynchronous deniable AKE (satisfying P8 against an active quantum adversary) + pure-PQ ratchet implementation exists.
2. **Option D2 — Commission formal specification & independent cryptographic review of a pure-PQ `ML-KEM-768` AKE + pure-PQ KEM ratchet (recommended path to close Gate D without hybrid downgrade or AGPL-3.0):**
   - **D2a (Implicit-Auth KEM-Only AKE + Pure-PQ KEM Ratchet):** Uses `SLCR1`-certified long-term `ML-KEM-768` identity keys + prekeys for implicit mutual authentication (achieving P1–P7 and offline handshake deniability without non-standard split-KEMs, while accepting explicit 1-RTT initiator authentication confirmation on first reply).
   - **D2b (Explicit `ML-DSA-65` Session Setup + Pure-PQ KEM Ratchet — literal C13):** Achieves immediate 0-RTT pure-PQ mutual authentication (P1–P7) with zero signatures on ordinary DMs (preserving P6 & P7), while explicitly documenting in the threat model that the initial handshake transcript is non-deniable (scoping out P8).
   - Under either D2a or D2b, activation requires: (a) written formal specification (transcript, credential/role binding, key confirmation, prekey exhaustion/consumption, simultaneous-initiation tie-breaking, bounded skipped keys, recovery rate limits), (b) symbolic/computational review (ProVerif/Tamarin + external applied cryptographer), (c) deterministic cross-implementation test vectors and crash/replay/out-of-order/healing tests, and (d) explicit owner sign-off.
3. **Option D3 — Policy & license override for hybrid PQXDH + SPQR (`libsignal` AGPL-3.0):** Explicitly **not recommended**; documented only for completeness because it requires both relaxing pure-PQ authentication (P1) to hybrid discrete-log AND granting explicit AGPL-3.0 compliance approval.

---

## 6. Activation checklist (remains unsatisfied)

Before Gate D can open under any approved option:
- Pin an exact protocol specification, reviewed implementation, and approved license.
- Document exact authentication/key-confirmation transcripts, `SLCR1` credential/role binding, exact deniability game (including compromise timing), prekey exhaustion/consumption (no silent weaker fallback), and simultaneous-initiation rules.
- Provide deterministic interoperable transcripts, negative/tamper/replay cases, bounded parser/wire/skipped-key/state sizes, durable send/receive/erasure behavior, and process-restart tests.
- Measure PCS healing only **after fresh uncompromised PQ contributions** across bidirectional, one-way, idle, loss, and reorder schedules (unbounded delivery delays rule out universal time-to-heal claims).
- Verify that decryption failure never silently resets identity or session trust.

Keep [V2-05](https://github.com/sathvikgajula/hybrid_messaging_system/issues/73), [COR-45 (FS)](https://github.com/sathvikgajula/hybrid_messaging_system/issues/45), and [COR-46 (PCS)](https://github.com/sathvikgajula/hybrid_messaging_system/issues/46) open.
