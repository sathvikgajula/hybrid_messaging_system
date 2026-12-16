# Sealed V3 — Photon-to-Eye Reproducible Experiment Ledger

This ledger records **exact commands, git commit SHAs, build modes, host environments, measured metrics, negative controls, and scope boundaries** for every executed benchmark and verification harness. External paper claims are NEVER mixed into local measurements.

---

## 1. Authoritative Core & Formal Verification Baselines

| Experiment | Exact Command | Build / Tool Version | Observed Result | Scope Boundary |
|---|---|---|---|---|
| **Release Native Suite** | `ctest --test-dir build/v3-work --output-on-failure --no-tests=error` | Apple Clang 17 Release, OpenSSL 3.6.2 (local) / 3.5.10 (CI), SQLCipher 4.21.0 | **59/59 PASS** (`be7c9c5`, `58.07 s`); updated to **62/62 PASS** on current branch | Single-host / multi-process / loopback & software simulators (NOT physical TPM/LoRa/multi-host) |
| **Clang ASan + UBSan Suite** | `build/v3-asan/sealed-bridge-test build/v3-asan/tmp` + research sanitizer targets | Clang ASan + UBSan (`-fno-sanitize-recover=all`), HTTP/2 + HTTP/3 + Opus + SQLCipher | `desktop-bridge-security` **146/146 PASS** (including `#73` pre-outbox crash recovery & live SFrame/Opus/JPEG threads); `research-anamorphic-duress` **20/20 PASS** | Memory & UB safety on Apple Silicon arm64 + Ubuntu x86_64 CI |
| **ProVerif 2.05 Symbolic Models** | `PATH="$PWD/build/proverif-bin:$PATH" bash native/tools/verify_proverif.sh` | ProVerif 2.05 | **27/27 assertions PASS** across 7 models (including weakened negative control `guarded_recovery_veto_weak.pv` confirmed falsified) | Symbolic Dolev–Yao model; NOT a QROM computational proof |
| **Tamarin 1.12.0 + Maude 3.5.1** | `PATH="$PWD/build/tamarin-bin/tamarin-prover/1.12.0/bin:$PWD/build/tamarin-bin/maude:$PWD/build/tamarin-bin/shims:$PATH" bash native/tools/verify_tamarin.sh` | Tamarin 1.12.0 + Maude 3.5.1 | **33 lemmas across 6 models verified (including 2 expected negative falsifications) + `bounds.cpp` == `bounds.csv`** (`RecoveryObserved`, `RecoveryRelaxed`, `RecoveryAccountHead`, `PreviewBoundary`, `NegativePreviewBoundary`, `NegativeStaleCopy`) | Symbolic multiset-rewriting model; bounded protocol abstraction |
| **NIST FIPS 203/204/205 + RFC 9605 + RFC 5869 KATs** | `build/v3-work/sealed-standards-kat-test` | OpenSSL 3.6.2 / 3.5.10 | PASS (`ML-KEM-768` tgId=2/5, `ML-DSA-65` tgId=3 pass/fail, `SLH-DSA-SHAKE-192s` tgId=27 pass/fail, RFC 9605 `0x0005`, RFC 5869) | Selected official ACVP vectors; no FIPS 140-3 certification implied |
| **React 19 UI + SBOM + Zero-Python** | `npm --prefix native/apps/react-ui test`, `./build/v3-work/sealed-sbom-gen --verify`, `git ls-files '*.py'` | Node 22 / Vitest / CycloneDX 1.5 | Vitest **7/7 PASS**, SBOM `sbom-verify-ok components=296`, `0` tracked `.py` files | Product build & static UI; macOS `Sealed.app` (`21 MB` bundle / `8.5 MB` zip) |

---

## 2. Cryptographic & Research Experiment Runs

### 2.1 Contact Discovery & Privacy Routing Baselines (Archived + Active)
- **Command:** `build/v3-work/sealed-privacy-routing-bench` & `discovery_bench.cpp` (`native/bench/v2-04-contact-discovery-macos-arm64.csv`)
- **Measured Local Results (Apple M1 arm64, Release):**
  - Local out-of-band QR/invite verification (`ML-DSA-65` + anti-confusable handle): `127.09 µs`, `0 B` directory traffic (Sealed default).
  - SimplePIR LWE full round-trip (`n_lwe=128`, 1,000 records = `64 KB` DB): offline hint `129,536 B` (`126.5 KiB`), online wire `2,024 B`, server scan `4.85 µs` (`13.19 GB/s`).
  - Pure-PQ layered routing overhead (`ML-KEM-768` + `AES-256-GCM` = `1,104 B/hop`): fail-closed operator-diversity selection enforced (`AdmissionPolicy.permissionless == false`).
- **Negative Finding / Architectural Conflict:** Offline PIR hint size grows linearly with $\sqrt{N} \cdot n_{\text{lwe}}$, directly conflicting with `P1`/`P2` zero-local-persistence statelessness unless re-downloaded per ephemeral session; furthermore, PIR hides query indices ONLY and does NOT provide network/timing anonymity.

### 2.2 Verifiable PIR (`research-verifiable-pir`)
- **Command:** `build/v3-work/sealed-verifiable-pir-test` (CTest `research-verifiable-pir`)
- **What is measured:** Complete LWE SimplePIR round-trip (`mod 2^32`, `n_lwe=128`, `Delta=2^24`) augmented with a VeriSimplePIR-style random linear integrity check (`C * ans == V * q` across 16 rows, ML-DSA-65 signed offline manifest) across `1,000`, `4,000`, and `16,000` 64-byte records, plus 7 negative tamper controls.
- **Measured Results (Apple M1 arm64, Clang 17 Release, OpenSSL 3.6.2):**
  - `n=1,000` (`64,000 B` DB): hint `129,536 B` + check `16,192 B` (`2.28x` DB), online wire `2,024 B`, query `3.25 µs`, server `3.58 µs`, verify+decrypt `0.85 µs`
  - `n=4,000` (`256,000 B` DB): hint `259,072 B` + check `32,384 B` (`1.14x` DB), online wire `4,048 B`, query `5.67 µs`, server `12.59 µs`, verify+decrypt `1.50 µs`
  - `n=16,000` (`1,024,000 B` DB): hint `518,144 B` + check `64,768 B` (`0.57x` DB), online wire `8,096 B`, query `11.76 µs`, server `51.32 µs`, verify+decrypt `2.78 µs`
  - **Negative Controls (7/7 PASS):** 1-bit target row flip, 1-bit non-target row flip, post-preprocessing DB cell substitution, forged ML-DSA-65 manifest sig, stale epoch hint, tampered check matrix `V`, and truncated answer vector all rejected fail-closed.

### 2.3 Independent Offline RATS (`RFC 9334`) / EAT (`RFC 9711`) Attestation & 11-Node `P2` Graph (`research-attestation-rats`)
- **Command:** `build/v3-work/sealed-attestation-verifier-test` (CTest `research-attestation-rats`)
- **What is verified:** Offline ML-DSA-65 signed reference-value & revocation-list collateral (zero cloud calls), challenge-nonce freshness, TTL expiration, revocation-epoch monotonicity, mid-session revocation, complete 13-node `P2` path (`boot_root -> firmware -> memory_controller_puf -> cpu_tee -> input_iommu -> pcie_transfer -> gpu_vram -> compositor -> scanout -> display_bus -> panel_controller` + `audio_capture_render` + `camera_capture`), exact `first_unqualified_node` reporting on every single broken boundary, and strict refusal of `P2` admission for `UnavailableProvider` and `SimulatorOnly`.
- **Measured Results (Apple M1 arm64, Release & Clang ASan+UBSan):** **PASS** (all 13 individual missing-node tests + `UnavailableProvider`/`SimulatorOnly` refusal + replay/expiry/tamper/forged-manifest/mid-session-revocation/CRL-rollback/revoked-key-digest tests).

### 2.4 Comparative PQ Recovery, Quorum Signatures & `ePrint 2026/2018` APSS Bounds (`research-pq-recovery-compare`)
- **Command:** `build/v3-work/sealed-pq-recovery-compare-test` (CTest `research-pq-recovery-compare`)
- **Measured Results (Apple M1 arm64, Clang 17 Release, OpenSSL 3.6.2):**
  - `ePrint 2026/2018` async PSS resilience invariant ($n \ge 3t+1$) enforced across $n \in \{3,4,5,6,7,10\}$ (over-threshold policies rejected fail-closed).
  - **Explicit OpenSSL ML-DSA-65 Quorum Certificates** (zero threshold nonce-reuse exposure; comparator vs `Quorus 2.0`/`Triptych`/`Beskar`):
    - `n=4, t=1, q=3`: `9,983 B` wire, `2,086.84 µs` sign (all 3), `382.56 µs` verify (`0.38 ms`)
    - `n=7, t=2, q=5`: `16,609 B` wire, `3,351.83 µs` sign (all 5), `689.38 µs` verify (`0.69 ms`)
    - Duplicate signer ID, 1-bit tampered sig, sub-quorum (`< n-t`), and wrong-epoch certificates all rejected fail-closed.
  - **PQ Recovery Comparator Guardrails:** `SOVS2-Ristretto255` classified honestly as classical (NOT PQ), `AESOP` as 2-party (non-threshold), and `operational_zk_enrollment_allowed == false` across all candidates (`BeaverDam`, `T-LeOPaRd`, `AESOP`, `Gold`, `PQ PVSS`, `SOVS2`) until reviewed composition proofs exist.

### 2.5 Multi-Namespace Zero-Egress Encrypted App Transactions & P1 Volatile Lifecycle Audit (Linux CI)
- **Commands (Ubuntu 24.04 CI):**
  - `sudo bash deploy/controlled/netns_blackout_check.sh "$PWD/build/native" /tmp/sealed-ci-netns`
  - `bash deploy/controlled/p1_volatile_audit.sh "$PWD/build/native"`
- **What is verified:**
  - `netns_blackout_check.sh` Stage 5 runs a REAL pure-PQ TLS 1.3 (`MLKEM768` + `mldsa65`, SPKI-pinned) `sealed-mailbox-node` bound to `10.200.0.2` in `ns-relay` and executes real Alice & Bob encrypted D2b message + `SLD2A` ACK transactions from `ns-client` (`10.200.0.1`) over a zero-egress `veth` link (zero default route, zero external egress, fail-closed rejection of public IP bind/connect).
  - `p1_volatile_audit.sh` verifies non-TTY startup refusal (exit 3), invalid argument refusal (exit 2), zero app-owned persistent file creation across `sealed-volatile-terminal` lifecycle, and explicit recording when container `RLIMIT_MEMLOCK` skips live PTY pairing (exit 77).

---

## 3. Hardware & External Gates Still Pending (Honest Boundary)

- **Physical Discrete TPM 2.0 Bench (`C1`):** Requires physical Linux host with discrete TPM 2.0 (`libtpms` ESAPI simulator passed in Linux CI, NOT physical silicon).
- **Physical Two-Radio LoRa Bench (`E1`):** Requires two region-correct Heltec LoRa 32 V3 radios with Wi-Fi/Ethernet disabled (`mesh_reliable.hpp` tested in-process, NOT RF bench).
- **Physical Multi-Host LAN/Direct Link (`E2`):** Linux `ip netns` two-namespace `veth` verifies zero-egress kernel isolation on one host, NOT two physically separate machines.
- **Physical `P2` Hardware (`D2`/`D3`):** Requires physical SRAM/photonic PUF boot memory, confidential GPU/PCIe/NVLink scanout, and authenticated HDCP 2.3 panel controllers.
- **External Human Audit & Owner Release Authorization (`Gates D, G, Media, Permissionless`):** Remain **CLOSED** regardless of green CI.
