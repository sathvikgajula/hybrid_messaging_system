# Sealed V3 — Research References & Standards

## Module A — Distributed Committee Proactive Secret Sharing
- Hu et al., *Optimistic Asynchronous Dynamic-committee Proactive Secret Sharing*, IACR ePrint 2025/880 — `optimistic.hpp`, `new_commitments.hpp`, `masked_acss.hpp`, `committee_state.hpp`.
- Maram et al., *CHURP: Dynamic-Committee Proactive Secret Sharing*, IACR ePrint 2019/017 — `committee.hpp`.
- Miller et al., *The Honey Badger of BFT Protocols*, IACR ePrint 2016/199 — ACS reduction in `mvba.hpp`.
- Cachin & Zanolini, *From Symmetric to Asymmetric Asynchronous Byzantine Consensus*, arXiv:2005.08795 (Algorithms 3–4) — validated binary consensus in `mvba.hpp`.
- Das et al., *Practical Asynchronous High-threshold Distributed Key Generation and Distributed Polynomial Sampling*, IACR ePrint 2022/1389 — dealerless distributed polynomial sampling & threshold coin setup in `dkg.hpp`.

## Module B — Private Social Recovery & Collaborative Tracing
- Hajra et al., *Traceable Bottom-Up Secret Sharing and Law & Order on Community Social Key Recovery*, IACR ePrint 2025/2089 — `bottom_up.hpp`, `nitbuss.hpp`.
- Dey et al., *Towards Public Tracing: Collaborative Traceable Secret Sharing*, IACR ePrint 2026/181 — `collaborative.hpp`, `cts_malicious.hpp`.
- Farràs & Guiot, *Traceable Secret Sharing Schemes for General Access Structures*, IACR ePrint 2025/1120 — `projection.hpp`.
- Goyal, Jain & Partap, *Traceable Secret Sharing Revisited*, IACR ePrint 2025/1980 — strengthened tracing definitions & evidence taxonomy in `cts_malicious.hpp`.
- Benaloh & Leichter (1988) / Beimel, *Generalized Secret Sharing and Monotone Functions* (Monotone Span Program LSSS) — `access_structure.hpp`.
- IETF RFC 9497 — *Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups* (`ristretto255-SHA512`) — `private_enrollment.hpp`, `collaborative_test.cpp`.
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
- Semtech SX126x LoRa airtime equations — `lora_airtime_ms`, `estimate_lora_budget`.
- Long-term physical layer: J-band self-curving THz (Nature Comms Eng. 2024), Bessel beams, LWIR meta-optics (Nature Comms 2024), OAM multiplexing (MIT), NIST Rydberg vapor-cell RF receivers, UV-C daylight free-space QKD (2026).

## Module F — Blind & Verifiable Delegated Computation
- *Universal Blind and Verifiable Delegated Quantum Computation with Classical Clients*, IACR ePrint 2025/734.
- Broadbent, Fitzsimons & Kashefi, *Universal Blind Quantum Computation*, arXiv:0807.4154.
- Fitzsimons & Kashefi, *Unconditionally Verifiable Blind Quantum Computation*, arXiv:1203.5217.
- Mahadev, *Classical Verification of Quantum Computations*, arXiv:1804.01082.

## Module H — Cryptographic & Messaging Standards
- **NIST FIPS 203** (`ML-KEM-768`), **NIST FIPS 204** (`ML-DSA-65`), **NIST FIPS 205** (`SLH-DSA-SHAKE-192s`).
- **RFC 9605** (`SFrame` `0x0005` `AES_256_GCM_SHA512_128`), **RFC 9420** (MLS, isolated draft `0x0021`), **RFC 9497** (OPRF), **RFC 5869** (HKDF), **RFC 8446** (TLS 1.3).
