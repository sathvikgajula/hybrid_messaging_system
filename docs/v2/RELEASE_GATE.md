# System and release acceptance (V2-14)

The matrix records V2 and V2.1 milestones. Versions, test counts and platform coverage describe those runs. The Gate D and release verifier entries below reflect the V3 design. For later work see the [completion ledger](../v3/COMPLETION_LEDGER.md), [migration status](../MIGRATION_STATUS.md) and [dependency assurance scope](../v3/SBOM_AND_DEPENDENCY_ASSURANCE.md).

**No production activation, public WAN deployment, or live user migration is authorized.** Gates D and G, permissionless admission, mobile hardware verification, signed release infrastructure and independent external security review remain prerequisites.

## 1. End-to-end verification matrix

| Area | Status | Verified evidence / remaining gap |
|---|---|---|
| NIST/provider vectors + refusal | **done** | V2-01 (`native-primitives`, `provider-refusal`, `python-native-profile`, OpenSSL 3.5.10 CI / 3.6.2 local) |
| Encrypted SQLCipher vault + SLWK v2 Argon2id + schema v6 | **done** | V2-02/10 (`vault-restarts`, `shared-client-core`, `platform-vaults`; Argon2id `>=64 MiB/t=3/p=4`, independent active/history keys, crash-recoverable 3-phase backup import) |
| PoP device-link authorization, rotation & revocation | **done** | V2-04 PR #114 (`SLRQ1` → root-signed `SLCR1`, two-step `SLRT1` → `SLCR1`, root-signed `SLRV1`, atomic schema v5/v6 crash/race tests) |
| Durable directory + 3-of-4 Byzantine witness consistency | **done** | V2-13 PR #115 (`SLDR2`, `SLCP3`, `WitnessNode`, `CheckpointTracker`, `SLEQ1`, `SLTT1`, `controlled-network`, 5-decoder `sealed-network-fuzz`) |
| Transactional SQLite WAL mailbox + standalone loopback daemons | **done** | V2-08 PRs #117/#118 (`mailbox-harness`, `mailbox-restarts`, schema v2 O(1) counters: 13,600x faster `visibility()` @ 10k, flat O(1) to 50k @ 10.14 MiB RSS, 2.31x 8-process throughput; `sealed-authority-node`, `sealed-witness-node`, `sealed-mailbox-node`, 10-process `controlled-network-services`) |
| Pure-PQ TLS 1.3 + persistent H2 (TCP) + H3 (UDP) loopback + WAN fault emulation | **partial** | V2-07 + V2.1 P08 (`pure-pq-transport`, `controlled-e2e-mailbox-rpc`, `transport-wan-fault-emulation` verifying 0/50/100 ms RTT, 2%/5% QUIC UDP loss recovery, TCP RST reconnect, and malformed TCP/UDP floods @ 10.66 MiB RSS); multi-host public WAN deployment & non-OpenSSL interop open |
| Tink streaming files + 3-of-5 striped RS + 4 GiB network soak | **partial** | V2-09 PRs #110/#116/#118 (`streaming-files-engine`, TOCTOU-free `"STNR"` `tink-cc` v2.4.0 helper cached in Ubuntu CI, HMAC `SLCP` v2 / `SLDC` v1, default `NoClobber`, genuine 4 GiB local soak 108.81 s / 14.38 MiB RSS, AND **5-node multi-process pure-PQ HTTP/2 4 GiB network soak** 121.88 s / 323.28 MiB/s up / 263.36 MiB/s down / 9.78 MiB max daemon RSS / 41.53 MiB total max RSS with `SIGKILL` + 2-node loss recovery); WAN soak open |
| CLI & Qt 6 Desktop parity | **partial** | V2-10 PR #121 + V2.1 P07 (`shared-client-core`, `cli-passphrase-smoke`, `desktop-offscreen-smoke`: encrypted settings, loopback endpoint pins, streaming file seal/repair/open, device revocation, live SPKI-pinned H2 health, anti-confusable `handle-check`, `SLRA1` `recovery-anchor-verify`); messaging send disabled while Gates D/G closed |
| Native iOS (SwiftPM/SwiftUI) & Android (JNI/Gradle/Compose) | **partial** | V2-11 PR #122 + V2.1 P07 (`mobile-abi` 34/34 adding `sealed_mobile_normalize_handle`, `sealed_mobile_safety_number`, `sealed_mobile_verify_recovery_anchor`, SwiftPM `SealedMobile` + `SealedMobileSmoke` 15/15 linked against native C++ via Swift 6.1.2, complete Android Gradle/NDK/JNI/Compose project with `FLAG_SECURE`/`allowBackup=false`/`ProcessLifecycleOwner`); Android APK compilation (SDK/NDK absent locally), physical Secure Enclave / StrongBox, and battery/push measurements open |
| Direct session (Gate D) | **blocked for production** | The owner selected [D2b](DIRECT_GATE.md) for development and verification with P1–P7 as targets. P8 is outside scope. Independent review and production authorization remain open. |
| Group MLS `0x0021` (Gate G) | **blocked** | V2-06 PR #120 (isolated durable OpenMLS adapter: AES-256-GCM disk state `SLGS1`, `SLCR1`+`SLML1` checks, 3-epoch offline catch-up, PCS exclusion, fork recovery, non-circular `ML-KEM-768` + 3-of-5 RS bulk transport); awaiting IETF finalization, second-implementation interop, authenticated ordering & independent review |
| SFrame media research (V2-12) | **partial / blocked** | V2-12 PR #123 (bidirectional byte-for-byte `cisco/sframe` `6a37f061` interop + `MLSContext`, multi-process loopback UDP SFU relay with zero keys + `JitterBuffer` + rekey + 2/6/25/50 fan-out CSV); real codecs/WebRTC/RTP-over-QUIC, WAN calls & PQ call keying blocked on Gates D/G |
| Privacy routing & permissionless admission (V2-13) | **blocked** | V2-13 PR #124 (anti-collusion operator-diversity route selection + pure-PQ 1/2/3-hop overhead CSV + OHTTP/MASQUE/Outfox evaluation); `AdmissionPolicy.permissionless == false`; PQ blind signatures / PQ-RLN blocked |
| Framing + network wire fuzzing (libFuzzer) | **done** | V2-03/14 (`sealed-framing-fuzz` 50,000 runs + `sealed-network-fuzz` 50,000 runs under LLVM 22.1.5 ASan/UBSan locally & Ubuntu CI, 0 crashes) |
| ASan/UBSan & Python-free native product build | **done** | Required `python-free-product-verify` CI job (blocks `python`/`python3` on `PATH`, asserts zero tracked `.py` files) + full Debug ASan/UBSan (including SQLCipher vault/mailbox/client/services) |
| Packaging install/uninstall + linked-lib audit + CycloneDX 1.5 SBOM | **done** | `cmake --install` rules + `native/tools/verify_packaging.sh` (`packaging-install-audit` CTest: verifies 6 product binaries, SHA-256 manifest, zero Python/Rust/research linkage, clean uninstall) + native C++23 `sealed-sbom-gen` (`native/tools/sbom_gen.cpp`, `sbom-generator-verify`, zero Python, zero copyleft in product targets) |
| V1 Python archival baseline | **archived** | Immutable tag `archive/v1-python-baseline` (`2aed3d5170a63a21445666f528d7fee2fc51d50c`, verified `300 passed, 6 subtests passed`); retired from active `main` in V2.1 P01 ([PYTHON_RETIREMENT_PARITY.md](PYTHON_RETIREMENT_PARITY.md)) |
| FIPS 205 `SLH-DSA-SHAKE-192s` offline account recovery, handle hygiene & witness diversity | **done** | V2.1 P04/P07 (`identity-recovery-freshness` 27/27 + `cli-passphrase-smoke` + `mobile-abi` 34/34 across Linux, macOS, and Windows MSVC; `SLRA1`/`SLRR1`, `normalize_handle`, 60-digit safety numbers, `WitnessQuorum::verify_operator_diversity`) |
| Single-use capability consolidation & race verification | **done** | V2.1 P09 (`SINGLE_USE_CAPABILITIES.md`, `single-use-capabilities` 16/16 including 8-way concurrent `get_budget=1` race & `SLRQ1` idempotent/expiry verification; offline disk-clone boundary explicitly documented) |
| PQ TUF-style release update manifest & anti-rollback verifier | **partial** | Section 3 covers the four-role verifier and local file staging. Production signing, installer integration and distribution remain gated. |
| Advanced cryptographic research evaluations (zk-STARK, PIR/PSI, vFHE, Obfuscation/OTP) | **research-only (not adopted)** | V2.1 P10–P13 ([ZK_STARK_RESEARCH.md](ZK_STARK_RESEARCH.md), [PRIVATE_CONTACT_DISCOVERY.md](PRIVATE_CONTACT_DISCOVERY.md), [VERIFIABLE_FHE_RESEARCH.md](VERIFIABLE_FHE_RESEARCH.md), [OBFUSCATION_OTP_RESEARCH.md](OBFUSCATION_OTP_RESEARCH.md)); strictly isolated (`OFF` by default) with measured baseline CSVs; zero operational activation |
| Independent external crypto & systems security review | **open** | External prerequisite; review dossier provided below; must not be claimed until performed |
| Formal verification of selected messaging protocols | **partial** | [D2b symbolic results](../v3/FORMAL_VERIFICATION_LOG.md) cover selected properties in idealized models. Source correspondence, independent review and Gate G remain open. |
| Public WAN deployment / live user migration | **forbidden without owner authorization** | Controlled loopback only |

## 2. Historical V2 CI platform matrix

CMake prints an explicit `Sealed V2 component matrix` on every configure so CI logs never obscure platform scope:
- **Ubuntu 24.04 (`ubuntu-24.04`)**: OpenSSL 3.5.10 (static), SQLCipher 4.21.0, `libnghttp2`, `libnghttp3`, cached `tink-cc` v2.4.0 OpenSSL helper, Rust 1.96.1 OpenMLS research adapter, `packaging-install-audit`, plus Clang Debug ASan/UBSan + dual 50k libFuzzer job.
- **macOS 15 (`macos-15`)**: OpenSSL 3.5.10 (static), SQLCipher 4.21.0, `libnghttp2`, `libnghttp3`, Qt 6 `sealed-desktop` offscreen smoke, `packaging-install-audit`.
- **Windows 2022 (`windows-2022`)**: OpenSSL 3.5.10 (static) — explicitly reports `SQLCipher stack: OFF (primitives/transport/network/streaming-files only)`, `HTTP/2: OFF`, `HTTP/3: OFF`, `Qt 6 desktop: OFF`, exercising core PQ crypto, framing, transport/QUIC, directory wire logic, FIPS 205 `SLH-DSA-SHAKE-192s` recovery, cross-platform Win32 `fs_atomic::write_file_atomic`, privacy-routing math, native C++23 `sealed-sbom-gen`, and streaming-files engine under MSVC. Full Windows SQLCipher + Qt desktop packaging requires shipping prebuilt Windows SQLCipher + `nghttp2`/`nghttp3` artifacts (explicitly tracked as remaining Windows packaging work).

## 3. Four-role release verification and local staging

The [verifier](../../native/src/update_manifest.cpp) uses a [project-specific signed format](../../native/include/sealed/update_manifest.hpp) inspired by TUF. The caller provisions the initial trust anchors. Root starts at version 1. Each rotation advances exactly one version and needs both the pinned and the incoming signature thresholds.

| Role | Signed commitment |
|---|---|
| Offline Root (`SLUR2`) | A threshold of SLH-DSA-SHAKE-192s keys authorizes the root key set, threshold and three distinct ML-DSA-65 role keys. |
| Timestamp (`SLUM2`) | Snapshot version and SHA-384 of the exact Snapshot bytes |
| Snapshot (`SLUN2`) | Targets version and SHA-384 of the exact Targets bytes |
| Targets (`SLUT2`) | Artifact name, platform, byte size and SHA-384 |

Every role has an inclusive deadline (`now_s <= expires_at`). The caller must supply trustworthy time and stop installation if it is unavailable. The library accepts an unsigned second count. It cannot detect a missing or rolled-back clock. Retaining trustworthy local state also matters. `SLUS2` stores the root keys and threshold plus all four versions and metadata digests. The verifier reloads newer persisted state before comparison, rejects older versions and requires exact digest equality for a repeated version. Restoring an entire old installation can also restore these local pins.

`verify_and_stage_release_file` reads the candidate once, verifies those bytes, saves verifier state and then stages those same bytes. State and staging use separate atomic writes. A staging I/O error after verification can leave advanced state without a new staged file.

In a configured native test build, run the [synthetic fixture](../../native/tests/update_manifest_test.cpp) with

```sh
cmake --build build/v3-work --target sealed-update-manifest-test
ctest --test-dir build/v3-work --output-on-failure --no-tests=error -R '^release-update-manifest-verify$'
```

For each role independently the fixture checks a signed rotation at the deadline and one second later, starting from identical version 1 installations. Acceptance must persist all four version 2 pins and stage the exact candidate. Expiry must leave the version 1 state and staged file intact. Both paths compare memory with disk and preserve the download. The test uses ephemeral keys and simulated timestamps.

**Distribution remains disabled.** Production key custody, signing, cross-platform installers and hosting require explicit owner authorization. The synthetic tests do not satisfy the independent review gate.

## 4. Independent cryptographic & systems review dossier

External reviewers auditing Sealed V2 before any Gate D/G or release sign-off should inspect these authoritative modules and invariants:

| Subsystem | Source / Spec Paths | Primary Invariants to Audit |
|---|---|---|
| Pure-PQ EVP Provider | `native/src/crypto.cpp`, `native/include/sealed/crypto.hpp` | Strict FIPS 203 `ML-KEM-768` / FIPS 204 `ML-DSA-65` context-bound signing, implicit rejection, authenticated-only AES-256-GCM, `Secret` cleansing, provider fail-closed refusal |
| Encrypted Vault & SLWK v2 | `native/src/vault.cpp`, `native/src/platform.cpp` | SQLCipher pages+WAL, independent `active.db` / `history.db` keys, Argon2id `>=64 MiB/t=3/p=4` with untrusted parameter ceilings, SLWK v2 header AAD, 3-phase crash-recoverable offline backup import |
| Device Identity Authorization | `native/src/client.cpp`, `docs/v2/IDENTITY_GATE.md` | PoP-bound `SLRQ1` → root-signed `SLCR1`, two-step `SLRT1` → `SLCR1` rotation (zero self-signed inheritance), root-signed `SLRV1` revocation, zero root seed export to linked devices |
| Directory & 3-of-4 Witnesses | `native/src/network.cpp`, `docs/v2/ADMISSION_GATE.md` | Independent authority issuer vs node PoP (`node_key != authority_key`), atomic `SLDR2`, hash-chained `SLCP3`, `WitnessQuorum::for_byzantine_tolerance(f=1)`, `SLEQ1` equivocation proofs, dual-signed `SLTT1` |
| Pure-PQ Transport & Services | `native/src/transport.cpp`, `quic.cpp`, `http2.cpp`, `http3.cpp`, `mailbox.cpp`, `services.cpp` | `MLKEM768` + `TLS_AES_256_GCM_SHA384` + `mldsa65`, mandatory SPKI pins, zero 0-RTT/session tickets, SQLite WAL mailbox schema v2 commitment-only capabilities, ML-DSA receipts (`SLSR1`), exact-byte retry |
| Streaming Files & 3-of-5 RS | `native/src/streaming_files.cpp`, `native/research/tink_helper/`, `docs/v2/FILES_GATE.md` | Exact Tink `AES256_GCM_HKDF_1MB`, pipe-keyed process isolation, single-pass `"STNR"` digest (no encrypt TOCTOU), HMAC-SHA384 `SLCP` v2 / `SLDC` v1, encrypted-only `.part`, `PublishPolicy::NoClobber` |
| Mobile C ABI & Platform Apps | `native/mobile/src/mobile_abi.cpp`, `native/mobile/ios/`, `native/mobile/android/` | Zero secret-key export across FFI, `FLAG_SECURE`, `allowBackup=false`, background lock, `KeystoreProtector` / Keychain separation |
| Isolated Research Modules | `native/research/openmls/`, `native/research/media_relay/`, `native/research/privacy_routing/` | Strictly isolated from product binaries (enforced by `packaging-install-audit`); OpenMLS `0x0021` `SLGS1`, `cisco/sframe` `0x0005` interop, anti-collusion routing |

## 5. Reproducible native benchmark artifacts

All raw CSV files live under `native/bench/` (measured on Apple M1, macOS 15.5 arm64, Apple Clang 17 Release, OpenSSL 3.6.2, SQLCipher 4.21.0, `libnghttp2` 1.69.0, `libnghttp3` 1.15.0):

| Artifact | Scope & Key Verified Results |
|---|---|
| [v2-01-macos-arm64.csv.gz](../../native/bench/v2-01-macos-arm64.csv.gz) | Pure-PQ primitives: ML-KEM-768 encap 23.3 µs / decap 36.7 µs; ML-DSA-65 sign 511.8 µs / verify 116.2 µs |
| [v2-02-warm.csv](../../native/bench/v2-02-warm.csv) | SQLCipher incremental warm commit p50 **0.191 ms** vs V1 whole-keyfile JSON save **34.890 ms** |
| [v2-04-contact-discovery-macos-arm64.csv](../../native/bench/v2-04-contact-discovery-macos-arm64.csv) | P11 private contact discovery: local QR/invite `127.09 µs` / `0 B`; 100k SimplePIR LWE scan `134.44 µs` (`47.61 GB/s`) / `10.1 KB` online wire |
| [v2-05-gate-d-feasibility-macos-arm64.csv](../../native/bench/v2-05-gate-d-feasibility-macos-arm64.csv) | P03 Gate D cost model: D2b init `6,749 B` / `829.9 µs`; D2a init `4,512 B` / `234.7 µs`; ordinary symmetric DM `40 B` / `3.9 µs`; PCS KEM ratchet `2,296 B` / `101.3 µs` |
| [v2-06-durable-mls-macos-arm64.csv](../../native/bench/v2-06-durable-mls-macos-arm64.csv) & [v2-06-group-scale-macos-arm64.csv](../../native/bench/v2-06-group-scale-macos-arm64.csv) | P06 isolated OpenMLS `0x0021` durable encrypted adapter + 2/32/100/500-leaf scale (constant `3,413 B` app msg vs `5.50 MiB` 500-leaf Add Commit) |
| [v2-07-transport-wan-emulation-macos-arm64.csv](../../native/bench/v2-07-transport-wan-emulation-macos-arm64.csv) | P08 pure-PQ HTTP/2 & HTTP/3 WAN emulation: 0/50/100 ms RTT, 2%/5% QUIC UDP loss recovery, TCP RST reconnect, malformed floods @ `10.66 MiB` peak RSS |
| [v2-08-mailbox-capacity-macos-arm64.csv](../../native/bench/v2-08-mailbox-capacity-macos-arm64.csv) | SQLite WAL schema v2 @ 1k–50k objects & 1/4/8 procs: `visibility()` 0.006 ms @ 10k (13,600x speedup), 0.007 ms @ 50k (10.14 MiB RSS), 2,442.4 ops/s @ 8 procs |
| [v2-12-media-relay-macos-arm64.csv](../../native/bench/v2-12-media-relay-macos-arm64.csv) | Loopback UDP key-less SFU SFrame fan-out at 2/6/25/50 participants: p50 0.131–0.356 ms, p95 0.171–0.777 ms, 0% drop |
| [v2-13-privacy-routing-macos-arm64.csv](../../native/bench/v2-13-privacy-routing-macos-arm64.csv) & [v2-13-stark-comparison-macos-arm64.csv](../../native/bench/v2-13-stark-comparison-macos-arm64.csv) | Pure-PQ 1/2/3-hop layered wrap/peel + P10 zk-STARK vs Sealed baseline comparison (`0.71 µs` capability, `10.29 µs` 20-level Merkle, `684.46 µs` 3-of-4 witness quorum) |
| [v2-14-system-macos-arm64.csv](../../native/bench/v2-14-system-macos-arm64.csv) | Vault 1k/10k, mailbox PUT/GET/verify, H2/H3 loopback RPC, 16 MiB Tink+RS seal/open |
| [v2-14-network-4gib-macos-arm64.csv](../../native/bench/v2-14-network-4gib-macos-arm64.csv) | **5-node multi-process pure-PQ H2 4 GiB soak:** 121.88 s total, 323.28 MiB/s up, 263.36 MiB/s 3-of-5 down after killing 2 nodes + uploader/downloader `SIGKILL` resume, 9.78 MiB max daemon RSS, 41.53 MiB total max RSS, 1.666870x amplification |
| [sbom-cyclonedx.json](../../native/bench/sbom-cyclonedx.json) | Native C++23 dependency-derived CycloneDX 1.5 SBOM (256 components, zero Python, verified zero copyleft in product targets) |

Note: Single-host loopback measurements exclude WAN latency, internet packet loss, NAT traversal, multi-tenant server contention, and physical mobile battery/thermal draw.

Related issues: #82, #49, #50, #51, #52, #53. Acceptance remains outstanding.
