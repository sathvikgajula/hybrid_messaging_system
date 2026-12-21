# Sealed V3 — Photon-to-Eye Reproducible Experiment Ledger

**2026-12-21** · [December 21 checkpoint](v3/HANDOVER_2026-12-21.md) and [recorded samples](../native/bench/2026-12-21/) add the current candidate. Previous results are historical.

This ledger records **exact commands, git commit SHAs, build modes, host environments, measured metrics, negative controls, and scope boundaries** for every executed benchmark and verification harness. External paper claims are NEVER mixed into local measurements.

---

## 1. Authoritative Core & Formal Verification Baselines

| Experiment | Exact Command | Build / Tool Version | Observed Result | Scope Boundary |
|---|---|---|---|---|
| **Release Native Suite** | `ctest --test-dir build/v3-work --output-on-failure --no-tests=error` | Apple Clang 17 Release, OpenSSL 3.6.2 (local) / 3.5.10 (CI), SQLCipher 4.21.0 | **59/59 PASS** (`be7c9c5`, `58.07 s`); updated to **62/62 PASS** on current branch | Single-host / multi-process / loopback & software simulators (NOT physical TPM/LoRa/multi-host) |
| **Clang ASan + UBSan Suite** | `build/v3-asan/sealed-bridge-test build/v3-asan/tmp` + research sanitizer targets | Clang ASan + UBSan (`-fno-sanitize-recover=all`), HTTP/2 + HTTP/3 + Opus + SQLCipher | `desktop-bridge-security` **146/146 PASS** (including `#73` pre-outbox crash recovery & live SFrame/Opus/JPEG threads); `research-anamorphic-duress` **20/20 PASS** | Memory & UB safety on Apple Silicon arm64 + Ubuntu x86_64 CI |
| **ProVerif 2.05 Symbolic Models** | `PATH="$PWD/build/proverif-bin:$PATH" bash native/tools/verify_proverif.sh` | ProVerif 2.05 | **27/27 assertions PASS** across 7 models (including weakened negative control `guarded_recovery_veto_weak.pv` confirmed falsified) | Symbolic Dolev–Yao model; NOT a QROM computational proof |
| **Tamarin 1.12.0 + Maude 3.5.1** | `PATH="$PWD/build/tamarin-bin/tamarin-prover/1.12.0/bin:$PWD/build/tamarin-bin/maude:$PWD/build/tamarin-bin/shims:$PATH" bash native/tools/verify_tamarin.sh` | Tamarin 1.12.0 + Maude 3.5.1 | **39 lemmas across 7 models verified (37 positive verified + 2 expected negative falsifications) + `bounds.cpp` == `bounds.csv`** (`RecoveryObserved` 6, `RecoveryRelaxed` 7, `RecoveryAccountHead` 7, `PreviewBoundary` 6, `NegativePreviewBoundary` 6 [1 expected falsified], `NegativeStaleCopy` 1 [expected falsified; file has 7 total], `CheckerVeto` 6). Legacy unrun `.spthy` files honestly accounted: `formal/guarded_recovery_veto.spthy` exhausts 1050 MB heap (superseded by `tamarin/Recovery*.spthy` + `CheckerVeto.spthy`), `formal/gate_d_d2b.spthy` hits a wellformedness warning (D2b verified in ProVerif `gate_d_d2b.pv`). | Symbolic multiset-rewriting model; bounded protocol abstraction |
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

### 2.2 Verifiable PIR (v2 Designated-Verifier $\mathbb{F}_{2^{61}-1}$) & Upstream `ahenzinger/simplepir` Reproduction (`research-verifiable-pir`)
- **Commands:** `build/v3-work/sealed-verifiable-pir-test` (CTest `research-verifiable-pir`, Release & Clang ASan+UBSan) + isolated scratch reproduction of upstream [`ahenzinger/simplepir`](https://github.com/ahenzinger/simplepir) (`e9020b03bf2872c75b8954e749e32408b5db87ed`, MIT, `pir/pir.c` & `pir/params.csv`)
- **v1 Soundness Flaw Correction & v2 Security Boundary:** Independent audit reproduced a concrete failing witness against v1's public odd-$C \bmod 2^{32}$ check: flipping the MSB (`0x80000000`) on any even number of answer rows always cancelled modulo $2^{32}$ (an index-oblivious server flipping all-but-one rows succeeded on `252/253` targets at `n=1,000`), refuting the prior `<= 2^{-16}` claim. Replaced in v2 with a **designated-verifier secret-coefficient linear check over the Mersenne prime field $\mathbb{F}_{2^{61}-1}$** ($k=2$ rows, exact `u64` server answers + range check $[0, B] < p$, per-forgery error $\le p^{-2} < 2^{-121.9}$, OpenSSL CSPRNG LWE secrets/noise, whole-answer index-independent verification per `ePrint 2026/3039`) under explicit load-bearing assumptions **A1–A3** (trusted non-colluding publisher, confidential `(seed, W)`, discard `C` on reject). Explicitly NOT VeriSimplePIR (not publicly verifiable); `n_lwe=128` + uniform `[-2, 2]` error remains a toy harness.
- **Measured Local Results (Apple M1 arm64, Clang 17 Release, OpenSSL 3.5.10):**
  - v2 Toy `n_lwe=128`: `1K` (`64 KB` DB → `129,536 B` hint + `4,080 B` secret check = `2.09x`, `3,036 B` online, `query=5.91 µs`, `server=5.28 µs`, `verify+dec=1.76 µs`), `4K` (`1.04x`, `20.94 µs` server), `16K` (`0.52x`, `71.88 µs` server).
  - v2 Concrete `n_lwe=1024` (`n=1,000`, `64 KB` DB): **`hint = 1,036,288 B` (`1.01 MiB`, `16.19x` DB)** — quantifying the exact `P1`/`P2` stateless hint conflict.
  - **Upstream `ahenzinger/simplepir` (`e9020b03`) C `matMulVec` (exact `params.csv` `n=1024, logq=32, sigma=6.4`):**
    - `128×64` (`32 KiB` DB, `512 KiB` hint = `16.0x`): `0.48 µs` (**`68.27 GB/s`**)
    - `256×128` (`128 KiB` DB, `1.00 MiB` hint = `8.0x`): `2.08 µs` (**`63.02 GB/s`**)
    - `512×256` (`512 KiB` DB, `2.00 MiB` hint = `4.0x`): `10.94 µs` (**`47.92 GB/s`**)
  - **Negative Controls (PASS in Release & ASan+UBSan):** reproduces v1 two-row MSB acceptance as a permanent negative control; v2 rejects it, all `253/253` index-oblivious all-but-one MSB forgeries, `+2^32`, `+p` aliasing, out-of-range `> B`, 1-bit target/non-target flips, DB cell substitution, truncation, `2,000` random sparse forgeries (`0` accepted), forged/stale manifest, tampered `H`/`W`/`seed`, wrong `client_id`, and non-canonical `W >= p`.

### 2.3 Independent Offline RATS Verifier & 11-Core + 2-A/V (13-Node) `P2` Graph (`research-attestation-rats`)
- **Command:** `build/v3-work/sealed-attestation-verifier-test` (CTest `research-attestation-rats`)
- **What is verified:** Offline ML-DSA-65 signed reference-value & revocation-list collateral with `max_collateral_age_s` staleness rejection (zero cloud calls), non-empty hardware provenance enforcement, internal binary prototype `SEAT1` (explicitly NOT RFC 9711 CBOR/COSE EAT), 11 core display/compute nodes (`boot_root -> firmware -> memory_controller_puf -> cpu_tee -> input_iommu -> pcie_transfer -> gpu_vram -> compositor -> scanout -> display_bus -> panel_controller`) + 2 mandatory A/V branches (`audio_capture_render`, `camera_capture`), exact `first_unqualified_node` across all 13 boundaries, and refusal of `UnavailableProvider` / `SimulatorOnly`.
- **Measured Results (Apple M1 arm64, Release & Clang ASan+UBSan):** **PASS** (all 13 missing-node checks + `UnavailableProvider`/`SimulatorOnly` refusal + missing provenance + stale collateral age + replay/expiry/tamper/forged-manifest/mid-session-revocation/CRL-rollback/revoked-key-digest).

### 2.4 Corrected `ePrint 2026/2018` Table 1 APSS Bounds & Non-Threshold ML-DSA-65 Quorum Comparator (`research-pq-recovery-compare`)
- **Command:** `build/v3-work/sealed-pq-recovery-compare-test` (CTest `research-pq-recovery-compare`)
- **Measured Results (Apple M1 arm64, Clang 17 Release):**
  - **Blum et al. `ePrint 2026/2018` Table 1 (18 regression cases PASS):** Strictly separates static BFT ($n \ge 3f+1$) from all 4 mobile APSS regimes: `BOTH+part.mal` ($3f+1, t=2f$), `SINGLE+part.mal` ($4f+1, t=3f$), `BOTH+mal` ($5f+1, t=3f$), `SINGLE+mal` ($6f+1, t=4f$; confirming $n=7 \implies f \le 1$ and $n=13$ needed for $f=2$).
  - **Non-Threshold Explicit OpenSSL ML-DSA-65 Quorum Certificates** (comparative baseline ONLY — NOT a threshold signature scheme):
    - `n=4, f_static=1, q=3`: `9,983 B` wire, `2,361.11 µs` sign (all 3), `488.71 µs` verify (`0.49 ms`)
    - `n=7, f_static=2, q=5`: `16,609 B` wire, `3,587.54 µs` sign (all 5), `670.15 µs` verify (`0.67 ms`)
  - **PQ Recovery Comparator Guardrails:** `SOVS2-Ristretto255` classified honestly as classical (NOT PQ), `AESOP` as 2-party (non-threshold), and `operational_zk_enrollment_allowed == false` across all candidates.

### 2.5 Upstream High-Assurance PQCA Reproduction (`mlkem-native` & `mldsa-native` vs OpenSSL)
- **Pinned Upstream Commits (isolated scratch, Apache-2.0/ISC/MIT):** `pq-code-package/mlkem-native` (`e03f864b922a3162f31f32d62b49080a4ad9919c`) & `pq-code-package/mldsa-native` (`dc29c507bb0d9bae4e6c64b8095dc0518f5c58d2`), compiled with AArch64 NEON assembly on Apple M1 arm64 (`-O3`, 500 runs each).
- **Live Cross-Implementation Interoperability:**
  - `mlkem-native` KeyGen + OpenSSL Encap → `mlkem-native` Decap: **byte-identical 32-byte shared secret PASS**.
  - `mldsa-native` KeyGen + Sign → OpenSSL Verify (+ 1-bit tamper rejection): **PASS**.
- **Head-to-Head Latency (M1 arm64, `-O3`, 500 runs):**
  - `ML-KEM-768`: `mlkem-native` (`29.22 / 29.37 / 23.84 µs`) vs OpenSSL (`107.23 / 44.40 / 69.04 µs`) — **1.51–3.67× faster**.
  - `ML-DSA-65`: `mldsa-native` (`108.83 / 227.08 / 67.86 µs`) vs OpenSSL (`235.32 / 1,224.07 / 296.01 µs`) — **2.16–5.39× faster**.
- **Scope Boundary:** CBMC + HOL-Light formal verification in upstream `mlkem-native`/`mldsa-native` is NOT FIPS 140-3 module validation; OpenSSL 3.5.10 remains Sealed's single operational provider.

### 2.6 Real-Time Media & Transport Upgrade (`media-quality-acceptance`, ADR 0010, `#80`)
- **Commands:** `./build/v3-work/sealed-media-quality-test` (Release, OpenSSL 3.5.10, Opus 1.6.1, Apple VideoToolbox) & `./build/v3-asan/sealed-media-quality-test` (Clang ASan+UBSan)
- **Measured Before vs. After (Apple M1 arm64, 720p30 NV12 + 48 kHz Opus SFrame loopback):**
  - Old 320px `CIContext` JPEG (`0.58`, every-3rd-frame skip): `10 fps` capture / `5.56 fps` UI poll, `26.47 ms/frame` encode, `13,562 B/frame` wire.
  - Historical #164 observed 29.42 reassembled fps and 82 native updates. [Corrected definitions and repeat tests](MEDIA_QUALITY_ACCEPTANCE.md) separate submission, reassembly, decoded polling, drawing and presentation. [Capacity replay](TRANSPORT_QOS.md) also records bulk starvation.

### 2.7 Multi-Party Relay-Only SFrame SFU Scale (`#80`) & Interrupted 256 MiB Shard-Loss Soak (`#77`)

Historical relay results below count receipts. Only the first receiver decrypted. See the [updated receiver checks and scope](v2/MEDIA_GATE.md#receiver-verification).

- **Relay-Only SFrame SFU (`./build/v3-work/sealed-media-relay-test`, independent SFU OS process holding ZERO keys, loopback UDP):**
  - `2 participants`: `50/50` deliveries, `p50=0.087 ms`, `p95=0.137 ms`, `0.00%` drop
  - `6 participants`: `250/250` deliveries, `p50=0.098 ms`, `p95=0.159 ms`, `0.00%` drop
  - `25 participants`: `1,200/1,200` deliveries, `p50=0.161 ms`, `p95=0.371 ms`, `0.00%` drop
  - `50 participants`: `2,450/2,450` deliveries, `p50=0.295 ms`, `p95=0.597 ms`, `0.00%` drop
- **Interrupted 256 MiB Streaming File Transfer + 2-of-5 Shard Loss Repair (`./build/v3-work/sealed-files-4gib-soak --bytes 268435456`, bounded for 16 GiB free disk on M1):**
  - Encrypt `0.87 s` (`293.44 MiB/s`), resume+shard `1.49 s` (`171.47 MiB/s`, `ct_ratio=1.000015x`, `shard_ratio=1.669922x`), 2-shard repair `0.69 s` (`371.69 MiB/s`), reconstruct+decrypt `1.58 s` (`161.88 MiB/s`), **`sha256_match=true`**, **`peak_rss_mib=6.95 MiB`**.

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
