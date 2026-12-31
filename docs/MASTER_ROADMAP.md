# Sealed V3 — Master Roadmap

Historical phase names in this table predate the current deployment profiles. Use the [dated acceptance ledger](v3/COMPLETION_LEDGER.md#acceptance-update--29-december-2026) for current evidence and prerequisites.

| Priority | Phase | Objective | Current State |
|---|---|---|---|
| **P0** | Baseline & Architecture Audit | Sync `main` (`1c5a92e`), verify local Apple Silicon build, inspect PRs #145–#150 and CI | **Complete** |
| **P1** | Distributed Committee DPSS & Multi-Process Execution (Module A) | Dealerless DKG + threshold common coin, durable vote locking, MVBA equivocation proofs, batched recovery, epoch finality, 4 & 7 independent OS processes | **Tested (local + ASan/UBSan)** |
| **P2** | Malicious-Secure Private Guardian Enrollment (Module B1) | RFC 9497 OPRF + Pedersen-VSS active input consistency (`V_{i,0}=C_i`), Chaum–Pedersen multiplication Sigma proofs, `IdentifiableAbort`, multi-process isolation | **Tested (local + ASan/UBSan)** |
| **P3** | Collaborative Tracing & General Access Structures (Module B2–B3) | Public CTS over $\mathbb{F}_\ell$, error-tolerant Berlekamp–Welch/Cantor–Zassenhaus, post-disclosure epoch rotation, Benaloh–Leichter LSSS (`2/3 family AND 1/2 neighbor AND anchor`), dynamic branch rotation | **Tested (local + ASan/UBSan)** |
| **P4** | Crash-Safe Hardware Epoch Retirement & Quantum Interface (Module C) | 3-phase WAL journal resolving NV/PCR15 interruption window, offline-verifiable signed `EpochRecord` chain, quarantine/replacement ceremony, formally separated quantum OSS/WE interfaces | **Software Tested · Hardware Pending (TPM 2.0)** |
| **P5** | Reliable Off-Grid Control Plane & Transport Separation (Module E) | Priority P0 veto over Meshtastic, selective ACK/NACK retry, disconnect store-and-forward, US915/EU868 1% quota, SX126x PQ airtime budgets | **Software Tested · Hardware Pending (LoRa)** |
| **P6** | Usable Messenger Application Integration (Module G) | Cross-platform Security Capabilities Status, QR Pairing URI (`sealed://pair/v1`), Emergency Terminate & Lock across CLI & Qt 6 Desktop; iOS/Android mobile C ABI preserved | **Integrated & Tested · External Gate D/G Closed** |
| **P7** | Stateless Endpoint HAL & Confidential Boundary (Module D) | Local capability discovery, signed attestation envelope freshness/revocation/complete-pipeline checks, `SecureMediaBuffer` mlock + wipe-on-failure | **Software Tested · Hardware Pending (CC GPU / HDCP 2.3 / PUF)** |
| **P8** | Independent Verification & Formal Models (Module H) | Official RFC 5869 + FIPS 203/204/205 + RFC 9605 KATs, ASan/UBSan, new ProVerif models (`guarded_recovery_veto.pv`, `committee_epoch_separation.pv`), SBOM | **Tested · External Audit Pending** |
| **P9** | Physical Bench Validation & `v1.0-alpha` Release | Execute two-host Linux bench (ThinkCentre M70q TPM 2.0 + Heltec LoRa 32 V3), physical iOS/Android hardware runs, independent audit, owner signing keys | **Hardware & External Gate Pending** |
| **P10** | Advanced Post-Quantum & Quantum Research (Modules B4, C2, E3, F) | Lattice OPRF/VSS/ZK for PQ social recovery, succinct PQ polynomial commitments, practical quantum OSS/extractable WE, blind quantum executors, J-band/LWIR/Rydberg/UV-C QKD | **Research & Hardware Pending** |
