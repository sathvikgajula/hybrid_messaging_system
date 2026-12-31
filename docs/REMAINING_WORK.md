# Sealed V3 — Exact Remaining Work (Mathematical, Software, and Hardware)

Use the [29 December ledger](v3/COMPLETION_LEDGER.md#acceptance-update--29-december-2026) for current issue status, qualified observations and pass conditions. The research questions here remain distinct from P0 acceptance.

## 1. Exact Remaining Mathematical & Cryptographic Research Challenges
1. **Post-quantum OPRF, VSS & malicious MPC for Module B4:** Replacing Ristretto255 OPRF, Pedersen commitments, Pedersen-VSS, and Chaum–Pedersen multiplication proofs with practical, peer-reviewed lattice-based equivalents (MLWE/MSIS commitments + lattice ZK consistency proofs).
2. **Transparent succinct polynomial commitments for Module A3:** Achieving Hu et al.'s $O(\lambda n^2 \log n)$ optimistic and $O(\lambda n^3)$ worst-case communication bounds (eliminating our explicit coefficient commitments and extra $n'(t'+1)$ `repair` backup polynomials) using audited transparent (and ideally PQ) polynomial/vector commitments and signature aggregation.
3. **Full list decoding & adaptive/stateful oracle models for Module B2:** Extending Berlekamp–Welch unique decoding ($M > f + 2e$) to full Guruswami–Sudan list decoding and analyzing adaptive/stateful adversarial reconstruction boxes (ePrint 2025/1980).
4. **Accountable threshold decryption:** Identical reconstructed secret bytes cannot identify which authorized coalition reconstructed them; enforcing post-decryption accountability requires an accountable threshold decryption device or verifiable execution environment.
5. **Quantum one-shot signatures, obfuscation & extractable witness encryption (Module C2):** Practical quantum state preparation, secure indistinguishability obfuscation (closing the pre-obfuscation forgery gap of arXiv:2606.23612), and post-quantum extractable/functional witness encryption (ePrint 2026/1072).
6. **Practical classical-client UVCQC & noise-aware VBQC (Module F):** Complete finite-noise soundness calibration and concrete quantum hardware execution for ePrint 2025/734 / arXiv:1203.5217.
7. **Covert anamorphic duress composition (Module B5):** Composing a peer-reviewed post-quantum anamorphic channel (`ePrint 2026/1638`, `2026/3103`, `2026/3343`, `2026/645`) with D2b and guardian recovery under formal key-deniability, counter-reuse, and traffic-analysis models; operational activation remains **CLOSED** (`research-anamorphic-duress` enforces threat-model negative controls only).
8. **Formal computational proofs (QROM) & independent external cryptographic audit:** Required to open production Gate D (`sealed.v3.d2b.v1`) and Gate G (PQ MLS `0x0021`, also blocked on IETF PQ MLS/HPKE finalization).

## 2. Exact Remaining Hardware Dependencies
1. **Two dedicated Linux lab hosts with discrete TPM 2.0** (e.g., Lenovo ThinkCentre M70q Gen 4 Tiny) to qualify `sealed-tpm-bench` (`NV_Increment` + `PCR15` barrier + `Quote` + `CrashSafeRatchet` power-loss drill).
2. **Two US915/EU868 Meshtastic LoRa radios** (e.g., Heltec WiFi LoRa 32 V3 + matched antennas) to execute the physical two-radio `sealed-mesh` veto drill and `ReliableControlLink` packet-loss/range qualification.
3. **Four to seven independent hosts** to run `sealed-committee-node` across physically separate machines (beyond loopback multi-process IPC).
4. **Physical Apple iPhone (Secure Enclave) and Android phone (StrongBox)** for hardware key-protection, background push wakeups, and battery/thermal profiling.
5. **Confidential computing endpoint hardware (Module D):** Read-only measured boot, SRAM/photonic PUF boot memory controller, hardware RAM encryption, NVIDIA CC GPU + PPCIE + protected scanout + authenticated HDCP 2.3 sink, and board-level side-channel / EM / tamper testing.
6. **Long-term physical-layer hardware (Module E3):** Sub-THz J-band / LWIR optics, programmable metasurfaces, OAM transceivers, calibrated Rydberg atomic vapor-cell receivers, and UV-C daylight QKD transceivers.
7. **Attested quantum execution hardware (Modules C2 & F).**

## 3. Remaining External Governance & Packaging Gates
- **Active Milestone 18 issues (`#72`–`#82`, 11 open):** Legacy Python Milestone 17 (`#37`–`#53`) is retired and superseded (see `docs/LEGACY_RETIREMENT.md`); criterion-by-criterion evidence and exact blockers are maintained in `docs/v3/ISSUE_PARITY_AUDIT.md`.
- Independent external cryptographic and systems security audits (`docs/v3/INDEPENDENT_REVIEW_PACKAGE.md`).
- **Network blackout scope distinction:** Single-namespace loopback + `tc netem` AND two-namespace private `veth` zero-egress qualification (`deploy/controlled/netns_blackout_check.sh`) are **CI-verified on Ubuntu 24.04** — including Stage 5 executing REAL pure-PQ TLS 1.3 (`MLKEM768`+`mldsa65`, SPKI-pinned) `sealed-mailbox-node` in `ns-relay` (`10.200.0.2`) and real Alice & Bob encrypted D2b message + `SLD2A` ACK transactions from `ns-client` (`10.200.0.1`) with zero default route and zero relay plaintext; **physical two-host LAN/radio bench qualification across physically separate machines remains pending**.
- **Canonical Photon-to-Eye specification:** All five owner axioms, profile separation (`P0`/`P1`/`P2`/`RES`), role-specific persistence boundaries, and restored B5 covert anamorphic duress obligations are governed by [`docs/PHOTON_TO_EYE_MASTER_SPEC.md`](PHOTON_TO_EYE_MASTER_SPEC.md).
- **Mobile runtime scope distinction:** Android APK (`app-debug.apk`) intentionally omits `INTERNET` permission while Gates D & G stay closed (offline encrypted vault + identity + JNI shell, NOT yet a networked messenger); physical iPhone (Secure Enclave) and Android (StrongBox) hardware tests remain pending.
- Owner offline `SLH-DSA-SHAKE-192s` release-signing keys (`SLUR2`), Apple/Google/Microsoft OS code-signing credentials, and Windows SQLCipher + native desktop installer packaging.
- Explicit owner authorization before flipping `can_send_direct()`, `can_send_group()`, or `permissionless` from `false` to `true`.
