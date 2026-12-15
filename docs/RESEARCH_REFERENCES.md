# Sealed V3 — Research References & Standards

## Module A — Distributed Committee Proactive Secret Sharing
- Hu et al., *Optimistic Asynchronous Dynamic-committee Proactive Secret Sharing*, IACR ePrint 2025/880 (Algorithms 1–5: `wpACSS.Share` → `masked_acss.hpp::Dealing`, `BatchedRecover` → `committee_state.hpp::make_batch_call`/`Recover`, `DPSS.Handoff` → `optimistic.hpp` & `committee_node.cpp`, `GetNewCom` → `new_commitments.hpp::derive_next_vector_from_certs`, `DPRF` → `masked_acss.hpp::contribute`/`verify_partial`). **Deviation:** uses explicit Feldman/Pedersen coefficient commitments and extra $n'(t'+1)$ receiver-specific `repair` polynomials over classical subgroup $p=2^{521}-1$ instead of transparent polynomial/vector commitments, so communication does NOT achieve the paper's $O(\lambda n^2 \log n)$ optimistic / $O(\lambda n^3)$ worst-case asymptotic bounds.
- Maram et al., *CHURP: Dynamic-Committee Proactive Secret Sharing*, IACR ePrint 2019/017 — `committee.hpp`.
- Miller et al., *The Honey Badger of BFT Protocols*, IACR ePrint 2016/199 — ACS reduction in `mvba.hpp`.
- Cachin & Zanolini, *From Symmetric to Asymmetric Asynchronous Byzantine Consensus*, arXiv:2005.08795 (§§4 & 6, Algorithms 3–4) — validated binary consensus in `mvba.hpp` (honest emission of both `aux(0)` and `aux(1)` per `(slot, step)` permitted; per-type conflict rules enforced).
- Das et al., *Practical Asynchronous High-threshold Distributed Key Generation and Distributed Polynomial Sampling*, USENIX Security '23 / IACR ePrint 2022/1389 (§4, Alg. 1, Fig. 2) — `dkg.hpp`. **Deviation:** implements Feldman VSS with signed availability ACKs and lock-before-sign quorum `SetVote` on $\ge t+1$ certified dealers (no full ABA/MVBA wrapper around genesis set selection yet; genesis DKG runs before any coin-dependent handoff to avoid circular coin bootstrap).
- **Post-quantum committee candidates (research pending, zero release deps added):**
  - *Lattice Bingo*, IACR ePrint 2026/2432 (historical lead; verify full text/assumptions prior to any implementation) — packed asynchronous lattice VSS candidate.
  - L. Yang et al., *Robust and Scalable Lattice-Based Distributed Key Generation for Asynchronous Networks*, IACR ePrint 2025/1946 — post-quantum asynchronous DKG candidate for genesis & coin bootstrap.
  - Kate, Mukherjee, Saleem, Sarkar & Sinha, *Practical Post-Quantum Secure Publicly Verifiable Secret Sharing and Applications*, IACR ePrint 2026/813 — PQ PVSS research candidate for direct lattice replacement of classical DL/Ristretto255 sharing.

## Module B — Private Social Recovery & Collaborative Tracing
- Hajra et al., *Traceable Bottom-Up Secret Sharing and Law & Order on Community Social Key Recovery*, IACR ePrint 2025/2089 — `bottom_up.hpp`, `nitbuss.hpp` (classical).
- Dey et al., *Towards Public Tracing: Collaborative Traceable Secret Sharing*, IACR ePrint 2026/181 — `collaborative.hpp`, `cts_malicious.hpp` (classical Ristretto255).
- Farràs & Guiot, *Traceable Secret Sharing Schemes for General Access Structures*, IACR ePrint 2025/1120 (§5) — `projection.hpp`.
- Goyal, Jain & Partap, *Traceable Secret Sharing Revisited*, IACR ePrint 2025/1980 — strengthened tracing definitions & explicit `EvidenceKind` taxonomy in `cts_malicious.hpp`.
- Farràs & Guiot, *Stateful / Restricted Traceable Secret Sharing*, IACR ePrint 2026/435 — restricted positive constructions and impossibility result for their stateful model (keep stronger accountability goals as research; return inconclusive on ambiguity).
- Su & Yuan, *Dumbo-MPC* (USENIX Security '25) — benchmark reference for asynchronous distributed MPC preprocessing vs. online multiplication overhead before expanding distributed MPC network costs.
- *Distributed Gold PRF*, IACR ePrint 2026/1953 — post-quantum small-committee OPRF research candidate (requires separate composition argument; ML-DSA signatures do NOT make Ristretto255/DL OPRF post-quantum).
- Benaloh & Leichter (1988) / Beimel, *Generalized Secret Sharing and Monotone Functions* (Monotone Span Program LSSS) — `access_structure.hpp` (peer-isolated branch rotation).
- IETF RFC 9497 (§§3 & 5) — *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups* (`ristretto255-SHA512`) — `private_enrollment.hpp`, `collaborative_test.cpp`.
- Shamir (1979), *How to Share a Secret*, CACM 22(11).

## Module C — Erasure-Free Sharing & Hardware Epoch Retirement
- Cojocaru et al., *Proactive Secret Sharing without Erasures*, IACR ePrint 2026/1072 — `off_grid.hpp`, `quantum_erasure.hpp`.
- Shmueli & Zhandry, *On One-Shot Signatures, Quantum vs Classical Binding, and Obfuscating Permutations*, arXiv:2507.12456 — `epoch_security.hpp`, `quantum_erasure.hpp`.
- *A Quantum Algorithm for One-Shot Signatures*, arXiv:2606.23612 (eq. 3.66) — `AffineRelation` & `PreObfuscationAffineCheck`.
- Trusted Computing Group, *TPM 2.0 Library Specification* & `tpm2-software/tpm2-tss` — `tpm_ratchet.hpp`, `tpm_quote.hpp`, `ratchet_journal.hpp`.

## Module D — Stateless Endpoint & Confidential Hardware
- NVIDIA Confidential Computing Threat Model & PPCIE Attestation SDK — `off_grid.hpp`, `endpoint_hal.hpp`.
- HDCP 2.3 on DisplayPort / HDMI specifications — `NvidiaPath`, `AttestationEnvelope`.
- Synopsys SRAM PUF & photonic PUF literature (arXiv:2611.26079); Linux `mlock(2)` & `prctl(PR_SET_DUMPABLE)` — `volatile_terminal.cpp`, `endpoint_hal.hpp`.

## Module E — Independent Off-Grid Transport
- Meshtastic Client API, pinned `meshtastic/protobufs`, `meshtastic/firmware`, MeshCore — `mesh.hpp`, `mesh_linux.hpp`, `mesh_reliable.hpp`.
- IETF RFC 7252 §2.2 (CoAP message/receipt semantics) & IETF RFC 9171 §5.7 (Bundle Protocol status/receipt concepts) — informed `DeliveryReceipt` (`RREC1`) & bounded SACK hints in `mesh_reliable.hpp` (application authorization policy remains Sealed-defined).
- Semtech SX126x LoRa airtime equations — `lora_airtime_ms`, `estimate_lora_budget`, `measure_framed_budget` (exact 37 B reliable overhead → 155 B payload/frag at MTU 192).
- Long-term physical layer: J-band self-curving THz (Nature Comms Eng. 2024), Bessel beams, LWIR meta-optics (Nature Comms 2024), OAM multiplexing (MIT), NIST Rydberg vapor-cell RF receivers, UV-C daylight free-space QKD (2026).

## Module F — Blind & Verifiable Delegated Computation
- *Universal Blind and Verifiable Delegated Quantum Computation with Classical Clients*, IACR ePrint 2025/734 (classical LWE client, graph hiding, trap verification).
- Broadbent, Fitzsimons & Kashefi, *Universal Blind Quantum Computation*, arXiv:0807.4154 (quantum client, blind only).
- Fitzsimons & Kashefi, *Unconditionally Verifiable Blind Quantum Computation*, arXiv:1203.5217 (quantum client, isolated trap qubits, graph hiding).
- Leichtle et al., *Verifying BQP Computations on Noisy Devices with Minimal Overhead*, arXiv:2109.04042 (quantum client, repeated computation/trap rounds, bounded hardware noise tolerance, majority/threshold acceptance rules).
- Mahadev, *Classical Verification of Quantum Computations*, arXiv:1804.01082 (classical LWE client, verifiable only).

## Module H — Cryptographic & Messaging Standards
- **NIST FIPS 203** (`ML-KEM-768`), **NIST FIPS 204** (`ML-DSA-65`), **NIST FIPS 205** (`SLH-DSA-SHAKE-192s`) — pinned official NIST ACVP vectors (`usnistgov/ACVP-Server` KeyGen + `ML-KEM-encapDecap-FIPS203` tgId=2/5, `ML-DSA-sigVer-FIPS204` tgId=3 pass/fail, `SLH-DSA-sigVer-FIPS205` tgId=27 pass/fail) in `standards_kat_test.cpp` + `acvp_extended_kats.hpp`.
- **RFC 9605** (`SFrame` `0x0005` `AES_256_GCM_SHA512_128`), **RFC 9420** (MLS, isolated draft `0x0021`), **RFC 9497** (VOPRF `ristretto255-SHA512` Appendix A.1.2 vectors pinned in `cts_malicious_test.cpp`), **RFC 9380 / RFC 9496** (`expand_message_xmd`), **RFC 5869** (HKDF), **RFC 8446** (TLS 1.3).
- **Crypto Agility Standards (P4):** NIST CSWP 39 (upd. 1), NIST SP 800-227 (KEM recommendations), RFC 9794 (PQ/T Hybrid Terminology), TUF (The Update Framework), RFC 9124 — `crypto_agility.hpp`, `crypto_agility_test.cpp`.

## Workspace, Predictive UI & Proving-System Research (P1–P3)
- [Sun et al., SADL](https://arxiv.org/abs/2611.21596), [reference matrix functions](https://github.com/zju3dv/SADL/blob/45dc31a0c7019231932fe28dce28d49037a8cdda/src/model/collapse_study/regularizers.py) and [SIGReg](https://github.com/zju3dv/SADL/blob/45dc31a0c7019231932fe28dce28d49037a8cdda/src/model/module.py). `predictor_bench.hpp` applies forward Eqs. 2–9 to synthetic source and predicted latents. The rank cap follows the paper even for short batches. The sketch uses 17 knots and 1,024 seeded Gaussian directions, with SNR 9, relative ridge 0.001 and floor 0.000001. C++ RNG draws can differ across standard libraries. There is no Eq. 10 training or claim of Torch parity.
- [Independent INTACT reproduction](https://github.com/vanwayplus/open_solved_jepa/tree/fe5a80305fbfded21a6a9d4c81e4aad59253b38d) and [GUI-JEPA](https://arxiv.org/abs/2610.36877) are comparative research. Robot success rates and GPU inference intervals do not measure secure UI latency. The native target imports no model or weights.
- Preview scoring uses `H × hits − C × corrections − I × previews` with `H=1, C=2, I=0.25` and zero for abstention. A preview requires confidence above 0.75. The benchmark prints estimated worker storage excluding inference scratch and allocator overhead.
- **Proving-System & Secret-Shared Backend Comparisons (P3):**
  - Executed & measured in C++20: **Shamir/Pedersen-VSS + one-time Beaver-triple MPC** (`workspace_mpc.hpp`, `n=4,t=1` and `n=7,t=2`, 48 triples/op, 2 modeled opening batches with no measured network rounds).
  - Documented research comparisons (**unmeasured**; zero external proof-system deps added): **IV-MPC** (`ePrint 2026/2721`), **Collaborative IVC** (`ePrint 2026/410`), **Code-based Collaborative SNARKs** (`ePrint 2026/729`), **VDORAM** (`ePrint 2025/039`), and **HasteBoots** (`USENIX Security '26`).

## Research integration boundaries

- [RFC 9497](https://www.rfc-editor.org/rfc/rfc9497.html#appendix-A.1.2) vectors exercise the relation checker. A same-fixture cross-path test in `cts_malicious_test.cpp` locks the incompatibility between legacy `GuardianNode`/`MCE1` and `SOPRF1`/`SOVR1`. Unified versioned statement **`SOVS2`** (`oprf_relation_checker.hpp`) keeps IETF RFC 9497 VOPRF bytes intact, binds pre-enrolled guardian credentials (`H_cred`, distinct from ML-DSA signing keys), device ceremony auth, roster, server pin, epoch, nonce, and accepted VSS commitment list digest, and pairs with fail-closed `ClosedOperationalProofVerifier` + `AtomicEnrollmentLedger`. Operational ZK acceptance remains closed and `allow_unproven_oprf_to_vss_link=false` until a reviewed ZK backend and external audit exist.
- [T-LeOPaRd](https://opencryptology.org/2026/3292) and its [2-of-3 artifact](https://github.com/dingdangdangwhx/T-LeOPaRd-Artifacts/tree/2f67570d629d2b80c8e21bd99707a4f8e5beb32b) provide a separate lattice threshold OPRF experiment. [Lattice Bingo](https://opencryptology.org/2026/2432) and [subcubic coin tossing](https://arxiv.org/abs/2603.02071) have distinct fault and setup assumptions. None establishes security of the composed committee here.
- [ACVP-Server input snapshot](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files) uses `internalProjection.json` for ML-KEM 26/86, ML-DSA 32/31 and SLH-DSA 368/365. The last two signatures are compiled as adjacent short literals and checked for their 16,224-byte size. These are selected functional tests, with no certification implied.

## Adopt / Reject / Defer Research Matrix (P5)

| Technology / Paper Family | Disposition | Concrete Security, Performance & Maintenance Rationale |
|---|---|---|
| **Pure-PQ Core (`ML-KEM-768`, `ML-DSA-65`, `SLH-DSA-SHAKE-192s`, `AES-256-GCM`, `HKDF-SHA-384`, `Argon2id`)** | **Adopt (Core)** | Standardized (NIST FIPS 203/204/205), audited in OpenSSL 3.5+, verified via pinned ACVP KATs & ProVerif 2.05 (27/27) + Tamarin 1.12.0 (7 models, 39 lemmas). Production Gate D still requires external human audit. |
| **RFC 9605 SFrame (`0x0005`) + Opus over Private LAN / SFU** | **Adopt (Research -> Gate Media)** | Clean per-frame E2EE independent of untrusted relay; verified tamper, replay, and epoch rekey excluding removed peers in `research-media-pq-call` & `blackout-independence-acceptance`. |
| **Transparent STARKs & zkVMs (`facebook/winterfell`, `Plonky3`, `risc0`) for `SOVS2`** | **Defer (Isolated Research PoC · Operational Verifier Closed)** | `Winterfell 0.13.1` runs 100% offline (`12,582 B`, `5.65 ms` prove / `0.16 ms` verify, 6/6 adversarial checks) but upstream warns it provides computational integrity, NOT perfect zero-knowledge out of the box. `Plonky3` is a modular PIOP/FRI toolkit whose soundness and ZK blinding depend on the assembled circuit/parameters. `RISC Zero` supports private guest inputs via zk-STARK seals but adds heavy zkVM prover RAM/toolchain overhead to prove a classical Ristretto255 statement. Prefer migrating Module B4 directly to reviewed PQ lattice OPRF/PVSS (`ePrint 2026/813`, `2025/1946`) rather than building unreviewed non-native Ristretto255 STARK arithmetic. Keep `ClosedOperationalProofVerifier` closed and `allow_unproven_oprf_to_vss_link=false`. |
| **Signal SPQR / ML-KEM Braid (`signalapp/SparsePostQuantumRatchet`)** | **Reject for Direct Product Import (Comparative Reference Only)** | Licensed `AGPL-3.0-only` (incompatible with copyleft-free product SBOM without explicit owner authorization) and designed as a hybrid parallel ratchet alongside Signal's classical DH ratchet rather than pure-PQ mutual authentication (`D2b`). |
| **PQ MLS (`draft-ietf-mls-pq-ciphersuites-08`, `draft-ietf-hpke-pq-05`)** | **Defer (Gate G Closed)** | Verified via IETF Datatracker (2026-12-15): `draft-ietf-mls-pq-ciphersuites` is revision `-08` (In IETF Last Call / IESG Processing) and `draft-ietf-hpke-pq` is revision `-05` (Active WG Draft). Neither is a finalized RFC; isolated OpenMLS `0x0021` harness measured 2/32/100/500 leaves (`v2-06-group-scale-macos-arm64.csv`); 1,000-leaf & 2nd-impl interop remain open. |
| **Shamir/Pedersen-VSS + Beaver-Triple MPC (`workspace_mpc.hpp`, `cts_malicious.hpp`)** | **Defer (Research Only)** | Classical discrete-log commitments (not PQ); single-process harness models payload widths (`69–121 KiB` online, `184–294 ms` for 16 slots) without distributed multi-host privacy or authenticated preprocessing. |
| **PQ Lattice VSS / ADKG (`Lattice Bingo 2026/2432`, `LADKG 2025/1946`) & PQ OPRF (`T-LeOPaRd 2026/3292`, `Gold PRF 2026/1953`)** | **Defer (Primary B4/A PQ Target)** | Most credible path to remove classical DL/Ristretto255 from Committees and Social Recovery without non-native STARK arithmetic; awaiting peer-reviewed C/C++ implementations and composition proofs. |
| **Fully Homomorphic Encryption (FHE) for Live Messaging / Workspace** | **Reject (Near-Term Product)** | Prohibitive ciphertext expansion, bootstrapping latency, and 8 GiB Apple Silicon / mobile memory budgets relative to E2EE messaging and bounded 16-slot workspace needs. |
| **Vendor TEEs / Confidential GPUs / HDCP 2.3 (`endpoint_hal.hpp`)** | **Defer (Hardware Pending, Defense-in-Depth Only)** | Commodity hosts lack independently attested PUF boot memory, confidential GPU scanout, and authenticated panel controllers; never treat vendor TEE/HDCP as sole trust root or photon-to-eye boundary. |
| **Quantum Erasure-Free OSS / Extractable WE (`2026/1072`, `2507.12456`, `2606.23612`) & Blind Quantum (`2025/734`, `1203.5217`, `2109.04042`)** | **Defer (Research Pending / Fail-Closed)** | Requires unavailable quantum hardware, secure iO (closing pre-obfuscation attacks in `2606.23612`), and noise-calibrated soundness; keep interfaces fail-closed and strictly separate from classical TPM 2.0 ratchets. |
| **Predictive UI Models (`B0`/`B1`/`B2`/`J1-sim`, SADL / JEPA)** | **Reject for Authority · Defer for Preview** | Prediction weights are **permanently rejected** as cryptographic/protocol authority (`prediction_weights_trusted=false` enforced in `SCAM1` & `PreviewBoundary.spthy`). On synthetic 60-step traces, simple rule baseline `B1` (`+5.25`) beat `J1-sim` (`−0.75`); UI preview stays disabled by default. |
| **Sub-THz J-band / LWIR / Metasurfaces / OAM / Rydberg / UV-C QKD (`off_grid.hpp`)** | **Defer (Hardware Pending)** | Retained strictly as fail-closed `TransportHAL` interfaces requiring physical laboratory hardware and calibration; conventional application-layer PQ E2EE remains mandatory regardless of physical medium. |
