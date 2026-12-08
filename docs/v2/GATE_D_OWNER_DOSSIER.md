# Gate D Owner Decision Dossier & Formal Candidate Specifications (V2.1 P03 → V3 D2b)

**Owner Direction Decision (V3):** **Option D2b SELECTED** for formal specification, automated symbolic verification, native implementation, and E2E testing under explicit development-candidate isolation.  
**Production Activation Gate:** **STILL GATED** — independent external cryptographic/systems review and explicit production release authorization remain mandatory before production activation.  
**Related issues:** `#73` (`V2-05`), `#45` (`COR-12` FS), `#46` (`COR-13` PCS).

This dossier records the comparative P1–P8 analysis between **Option D2b** (owner-selected) and **Option D2a** (retained as historical research reference). The authoritative wire-exact specification for D2b is now maintained in [../v3/D2B_PROTOCOL_SPEC.md](../v3/D2B_PROTOCOL_SPEC.md).

---

## 1. Decision Required From Owner (No Silent Assumption Made)

As established in [DIRECT_GATE.md](DIRECT_GATE.md), the core decision is whether Sealed V2 requires **P8 (handshake-participation deniability)** in addition to **P1–P7** (pure-PQ mutual auth, pure-PQ confidentiality, async first contact, FS, PCS, symmetric-only ordinary DMs, and **ordinary-DM authorship non-transferability**):

- **Option D2b (Leading C13 engineering candidate — P1–P7, explicit handshake non-deniability):** Initiator authenticates the session-setup transcript with its `SLCR1`-bound `ML-DSA-65` device key (providing immediate **0-RTT pure-PQ mutual authentication** against an active quantum MITM), while every ordinary DM is authenticated strictly via symmetric AEAD keys derived from a continuous `ML-KEM-768` ratchet (**P6 + P7 strictly preserved**; recipient can always forge any DM transcript). **Explicit trade-off:** The initial setup transcript proves Alice initiated a session with Bob (does **not** satisfy P8).
- **Option D2a (Offline handshake-deniable candidate — P1–P7 + offline P8, 1-RTT mutual auth):** Replaces the initiator handshake signature with `SLCR1`-certified long-term `ML-KEM-768` identity keys (`ikA`, `ikB`). Bob can simulate the entire handshake transcript using only Alice's public `ikA_pk` (achieving offline handshake deniability without non-standard split-KEMs). **Explicit trade-off:** Responder cannot authenticate the initiator at 0-RTT; mutual authentication completes only after Bob sends an `ML-KEM-768` challenge to `ikA_pk` and Alice returns a symmetric key-confirmation MAC (1-RTT), and KCI/online-judge analysis is subtler.
- **Option D1 (Retain strict P1–P8):** Keep Gate D closed until a standardized, peer-reviewed, permissively licensed pure-PQ 0-RTT asynchronous deniable AKE + continuous ratchet exists.
- **Option D3 (Hybrid PQXDH + SPQR / `libsignal` AGPL-3.0):** Not recommended — violates pure-PQ P1 (retains discrete-log X25519 mutual auth) and introduces AGPL-3.0 licensing conflict.

---

## 2. Exact Candidate Specifications (Draft for External Review — Not Activated)

Both D2b and D2a build strictly on finalized NIST primitives (`ML-KEM-768` FIPS 203, `ML-DSA-65` FIPS 204, `AES-256-GCM`, `HKDF-SHA-384`, `HMAC-SHA-384`) on Apache-2.0 OpenSSL 3.5+ with zero custom lattice math.

### 2.1 Candidate D2b Wire & State Specification
- **Prekey Bundle (published per device, signed by `SLCR1`-authorized `ML-DSA-65` device key `skB`):**
  - `PrekeyBundle = (device_id_B, slcr1_B, spk_id, spk_pk_B, opk_id, opk_pk_B, not_before, not_after, ML-DSA-65_Sign(skB, ctx="sealed.v2.prekey.v1", body))`
- **Message 0 (Initiator Alice → Offline Responder Bob, 0-RTT):**
  - Verify `slcr1_B` against pinned peer `root_vk_B` (and revocation set) and verify `PrekeyBundle` signature; refuse expired/missing OPK (no silent OPK-less downgrade).
  - Generate fresh ephemeral ratchet keypair `(ek_A_sk, ek_A_pk) = ML-KEM-768.KeyGen()`.
  - `(ct_spk, ss_spk) = Encap(spk_pk_B)`, `(ct_opk, ss_opk) = Encap(opk_pk_B)`.
  - `transcript = canonical_cbor(version, "D2B-v1", idA, idB, slcr1_digest_A, slcr1_digest_B, spk_id, opk_id, ct_spk, ct_opk, ek_A_pk)`.
  - `sig_init = ML-DSA-65.Sign(skA, ctx="sealed.v2.d2b.init.v1", transcript)`.
  - `rk_0 = HKDF-SHA-384(ikm = ss_spk || ss_opk, salt = 0^48, info = "sealed.v2.d2b.rk0" || SHA-384(transcript), len = 48)`.
  - Derive `kc_key`, `send_chain_0`, and `session_id = SHA-256("sid" || transcript)`.
  - Persist `{session_id, rk_0, ek_A_sk, send_chain_0, outbox_ct0}` atomically in SQLCipher BEFORE transmitting `(idA, slcr1_A, spk_id, opk_id, ct_spk, ct_opk, ek_A_pk, sig_init, aead_dm0)`.
- **Responder Accept & PCS Epoch 1 (Bob → Alice):**
  - Verify `slcr1_A` and `sig_init`; transactionally consume `opk_id` in SQLCipher (atomic one-time slot reservation — exact retry idempotent, competing initiation rejected).
  - Decapsulate `ss_spk`, `ss_opk`; compute `rk_0`, decrypt `aead_dm0`, commit verified inbox handoff BEFORE emitting ACK.
  - Generate fresh `skB_next = ML-KEM-768.KeyGen()`, `(ct_pcs, ss_pcs) = Encap(ek_A_pk)`, `rk_1 = HKDF-SHA-384(rk_0 || ss_pcs, info = "sealed.v2.d2b.rk1" || pkB_next)`, `kc_mac = HMAC-SHA-384(kc_key, transcript || ct_pcs || pkB_next)`.
- **Continuous Pure-PQ Ratchet (Ordinary DMs — Zero Signatures):**
  - Every ordinary DM advances a symmetric `HKDF-SHA-384` chain key (`ck_{n+1}, mk_n = HKDF(ck_n)`) and erases `mk_n` immediately after encrypt/decrypt.
  - Every directional turn (or configured sparse chunk cadence modeled on Signal's SPQR/ML-KEM Braid concept) attaches a fresh `ML-KEM-768` ciphertext + next public key (`2,296 B`) to mix fresh post-quantum entropy into `rk_{e+1}` and heal PCS.

### 2.2 Candidate D2a Differences (Implicit KEM-Only AKE)
- Devices publish `SLCR1`-certified long-term `ML-KEM-768` identity keys `ik_pk` alongside `spk_pk` and `opk_pk`.
- Message 0 omits `sig_init` and encapsulates to `(ik_pk_B, spk_pk_B, opk_pk_B)` (`4,512 B` overhead), deriving a provisional key `rk_prov`.
- Bob replies with `(ct_a_ik, ct_a_ek, mac_b)` encapsulating to Alice's `ik_pk_A` and `ek_A_pk` (`2,256 B`); Alice confirms via `mac_a`. Only after `mac_a` verifies does Bob treat the session as mutually authenticated.

---

## 3. Complete 15-Dimension Security & Operational Analysis

| # | Dimension | Candidate D2b Analysis | Candidate D2a Analysis |
|---|---|---|---|
| 1 | **Auth & Key Confirmation** | Immediate 0-RTT pure-PQ initiator auth (`ML-DSA-65` over full transcript); symmetric `HMAC-SHA-384` responder key confirmation on reply. | 1-RTT implicit mutual auth via `ik_pk_A`/`ik_pk_B` encapsulations + dual `HMAC-SHA-384` confirmation; no 0-RTT initiator auth. |
| 2 | **Async First Contact** | Full 0-RTT offline initiation with authenticated payload delivery on Message 0. | Provisional 0-RTT delivery possible only as unauthenticated-sender ciphertext until 1-RTT reply completes. |
| 3 | **Forward Secrecy (FS)** | Per-message symmetric chain erasure + one-time OPK erasure; past messages protected once erased from `active.db`. | Same FS properties after OPK and chain-key erasure. |
| 4 | **Post-Compromise Security (PCS)** | Heals after 1 full uncompromised bidirectional `ML-KEM-768` turn (`ek_A` → `ct_pcs` → `pkB_next` → `ct3`). One-way traffic requires periodic responder ratchet beacons; healing time is strictly bounded by message turns, **not** universal wall-clock time under arbitrary delay. | Identical continuous `ML-KEM-768` ratchet PCS healing bounds. |
| 5 | **Prekey Lifecycle** | Medium-term SPK + transactional single-use OPK; **fail-closed refusal** on OPK exhaustion (hold pending initiation and retry; zero silent OPK-less fallback). | Same fail-closed OPK policy + long-term `ik_kem` bound to `SLCR1`. |
| 6 | **Replay & Simultaneous Initiation** | Single-use OPK prevents Message-0 replay; deterministic lexicographic tie-breaker on `(device_id_A, device_id_B)` resolves simultaneous initiation without dropping pending outbox payloads. | Same OPK anti-replay and deterministic tie-breaker; simultaneous 1-RTT challenges require explicit half-open state table bounds. |
| 7 | **Identity & Credential Binding** | Full `SLCR1` digest, `account_id`, `device_id`, `root_vk`, `device_vk`, validity window, and revocation epoch bound inside signed transcript & HKDF `info`. | Same `SLCR1` binding over `ik_pk` + `device_vk`. |
| 8 | **Key Compromise Impersonation (KCI)** | Compromising Bob's `spk`/`opk` or `skB` alone does **not** let an attacker impersonate Alice to Bob because Alice signs `transcript` with `skA`. | Compromising Bob's `ikB`/`spk`/`opk` allows attacker to compute `rk_prov`, **but** Alice's `ikA` decapsulation challenge in step 2 blocks impersonation of Alice once 1-RTT completes (must be formally proven in QROM). |
| 9 | **Loss & Reordering** | Epoch + monotonic message index in AEAD AAD; bounded skipped-key map (`<= 256` keys per chain, `<= 1,024` total per session, 14-day TTL eviction). | Identical bounded skipped-key map. |
| 10 | **Crash Recovery** | SQLCipher `BEGIN IMMEDIATE` commits outgoing ratchet advance + exact outbox ciphertext atomically; incoming commits verified handoff + OPK consumption BEFORE ACK (already verified at storage layer in `vault-restarts`). | Identical transactional SQLCipher boundaries. |
| 11 | **Skipped-Key & DoS Bounds** | Strict exact wire-length and pre-crypto signature/header checks; hard cap on skipped keys and pending half-open handshakes (`<= 16` per peer). | Hard cap on provisional unconfirmed handshakes (`<= 8` per peer) to prevent OPK-drain DoS by unauthenticated 0-RTT initiators! |
| 12 | **Deniability (Explicit Adversarial Models)** | **P7 holds:** Ordinary DM payloads use symmetric AEAD only — Bob can forge any conversation transcript; third-party judge cannot verify DM authorship. **P8 does NOT hold:** `sig_init` is transferable proof that Alice initiated a session with Bob. | **P7 holds** + **offline P8 holds** (Bob can simulate Message 0 & confirmation using only `ik_pk_A`). Online-judge / active-coercion deniability still requires explicit QROM/UC proof. |
| 13 | **Secure Erasure Limitations** | Best-effort `OPENSSL_cleanse` in RAM + SQLCipher `DELETE`/`secure_delete`; **does NOT guarantee** erasure across SSD wear-leveling, OS swap/hibernation, filesystem snapshots, or recipient copies. | Identical platform erasure limitations. |
| 14 | **Storage Rollback** | Snapshot restore can resurrect consumed OPK or old ratchet epoch (enabling replay or nonce/key reuse risk unless monotonic hardware counters exist — explicitly modeled as platform limitation). | Identical storage rollback limitations. |
| 15 | **Licensing & Maturity** | 100% Apache-2.0 OpenSSL 3.5+ FIPS 203/204 primitives; zero AGPL-3.0; requires formal verification & external cryptographic review before P05. | 100% Apache-2.0 OpenSSL 3.5+; requires deeper KCI/OPK-DoS/deniability formal proof & external review before P05. |

---

## 4. Formal Verification Artifacts (Symbolic vs Computational Honesty)

Three machine-readable symbolic models have been authored for external verification:
- [`native/research/formal/gate_d_d2b.pv`](../../native/research/formal/gate_d_d2b.pv) (ProVerif — D2b secrecy, injective auth, key confirmation, symmetric ordinary-DM auth)
- [`native/research/formal/gate_d_d2b.spthy`](../../native/research/formal/gate_d_d2b.spthy) (Tamarin Prover — D2b linear single-use OPK, state compromise rule `Compromise_Epoch0`, and PCS healing lemma `pcs_healing_m1`)
- [`native/research/formal/gate_d_d2a.pv`](../../native/research/formal/gate_d_d2a.pv) (ProVerif — D2a KEM-only 1-RTT mutual auth and secrecy)

**Mandatory honesty boundaries:**
1. **Execution status:** Neither `proverif` nor `tamarin-prover` is installed on this build host (audited in P00). These models are **not yet tool-executed** and MUST be run with ProVerif >= 2.05 and Tamarin Prover >= 1.10 during independent review.
2. **Symbolic vs computational proofs:** Even once ProVerif/Tamarin pass, symbolic Dolev-Yao models abstract away concrete lattice/QROM reductions, side channels, nonce misuse, and tight security bounds. Computational/QROM review by an independent applied cryptographer remains mandatory before opening Gate D.

---

## 5. Measured Primitive & Wire-Overhead Feasibility (`research-gate-d-cost-model`)

Host: Apple M1, macOS 15.5 arm64, Apple Clang 17 Release, OpenSSL 3.6.2. Raw CSV: [`native/bench/v2-05-gate-d-feasibility-macos-arm64.csv`](../../native/bench/v2-05-gate-d-feasibility-macos-arm64.csv).

| Stage (Feasibility Primitive Composition) | Wire Overhead (B) | Samples | p50 (µs) | p95 (µs) | p99 (µs) |
|---|---:|---:|---:|---:|---:|
| `d2b_initiator_setup_0rtt` | 6,749 | 200 | 829.88 | 2,435.17 | 3,653.38 |
| `d2b_responder_accept_pcs` | 2,352 | 200 | 262.88 | 326.50 | 783.88 |
| `d2a_initiator_setup_kem_only` | 4,512 | 200 | 234.71 | 366.29 | 617.92 |
| `d2a_responder_challenge_1rtt` | 2,256 | 200 | 166.17 | 173.63 | 500.67 |
| `ordinary_dm_symmetric_1kib` (no sig, no KEM) | 40 | 800 | 3.92 | 4.29 | 20.67 |
| `pcs_kem_ratchet_turn` (`ML-KEM-768` encap+decap+keygen) | 2,296 | 200 | 101.29 | 108.13 | 179.71 |

**Takeaway:** Ordinary DM throughput is virtually free (`3.92 µs`, `40 B` overhead) and pure-PQ PCS ratchet turns cost only `101 µs` and `2,296 B`. The deciding factor between D2b and D2a is strictly the security/UX trade-off (**0-RTT auth & OPK-DoS resistance without P8** in D2b vs **offline P8 at 1-RTT mutual auth** in D2a).

---

## 6. Status of Package P05

**P05 (*Approved direct-session implementation and verification*) is explicitly BLOCKED** until:
1. The project owner explicitly selects one option (**D1**, **D2a**, **D2b**, or **D3**) in writing; and
2. The selected specification completes symbolic verification (`ProVerif`/`Tamarin`) and independent cryptographic review.

Direct messaging send controls remain disabled; sequential work proceeds to dependency-ready **P04**.
