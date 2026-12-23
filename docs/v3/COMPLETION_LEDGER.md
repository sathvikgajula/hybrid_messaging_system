# Sealed V3 — Authoritative Product Completion Ledger

**Single source of truth** for Sealed V3 implementation, verification, CI, benchmarks, and remaining external release gates.

## Classification Taxonomy (Exact Definitions)

| Classification | Meaning |
|---|---|
| `NOT STARTED` | No implementation exists. |
| `IN PROGRESS` | Partial implementation exists; acceptance tests incomplete. |
| `IMPLEMENTED` | Source implementation complete; not yet verified end-to-end. |
| `LOCALLY VERIFIED` | Verified locally with automated tests and reproducible evidence. |
| `CI VERIFIED` | Verified automatically across applicable GitHub Actions CI jobs. |
| `INTEGRATION VERIFIED` | Multi-component / multi-process / cross-platform vertical slice verified with persistence, crash recovery, and CI. |
| `INDEPENDENTLY REVIEWED` | Audited by a qualified external cryptographer or systems security reviewer. *(None yet claimed.)* |
| `BLOCKED` | External prerequisite (owner signing keys, external review, standards finalization, physical mobile hardware, or public deployment authorization) prevents activation. |
| `ACCEPTED` | All technical, review, and owner release gates genuinely satisfied. *(None yet claimed for live messaging activation.)* |

---

## 1. Integrated Sealed V3 Pull Request & CI Provenance (`main`)

| PR | Scope | Merged `main` SHA | Verified `main` CI Run | CI Result |
|---|---|---|---|---|
| **#138** | Phase 1: Hardened `fs_atomic.hpp` (Win32 `CreateFileW` reparse-safe + POSIX `O_NOFOLLOW`/dir-`fsync`) & 4-role threshold PQ TUF release verifier (`SLUR2`/`SLUN2`/`SLUM2`/`SLUT2`/`SLUS2`, 15/15 assertions) | `818abdc5b5a45c49674db95739f661da82819ff6` | `48190134531` | 4/4 PASS |
| **#139** | Phase 2A: Owner D2b decision recorded, wire-exact `docs/v3/D2B_PROTOCOL_SPEC.md`, pinned **ProVerif 2.05** CI job (`formal-verification-proverif`, 4 models, **18/18 assertions PASSED**), Tamarin reachability lemma | `7e83c2a8fd0c5c06d6fbe0fd075fb365dada3d6e` | `48197029646` | 5/5 PASS |
| **#140** | Phase 2B: Cross-platform `sealed-direct-session` (`SLD2I`, `SLD2M` symmetric-only 86 B overhead / zero public sigs, `ML-KEM-768` PCS ratchet, `SLD2A` ACKs, bounded skipped keys, `SLDS1` persistence, **30/30 E2E scenarios**, 50k libFuzzer, M1 bench CSV) | `b0952b4419f7b0722faed72e9070c44c6a684738` | `48199918002` | 5/5 PASS |
| **#141** | Phase 3: SQLCipher Vault **Schema v7**, `sealed-client` D2b dev-candidate APIs (`can_send_direct() == false` gate preserved), `sealed-cli`, Qt 6 `sealed-desktop` (`Direct Messages (Dev)`), `sealed-mobile` C ABI, two-vault `direct-messaging-client-e2e` | `25079d543ef45116d92c7a9aa44d07a7bd5b2989` | `48202869442` | 5/5 PASS |
| **#142** | Phase 4: Swift D2b bindings + 17/17 `SealedMobileSmoke` + Xcode **`generic/platform=iOS Simulator`** CI (`ios-mobile-build`); Android JNI/Kotlin D2b + full C++23 NDK build + real **17 MiB `app-debug.apk`** CI (`android-apk-build`) | `18907b408b4f0a85f022307cc884d9f5d622d857` | `48205982210` | 7/7 PASS |
| **#143** | Phase 5: Real `libopus` + RFC 9605 SFrame `0x0005` + D2b-signaled PQ audio/video call pipeline (`sealed-media-call`, `research-media-pq-call`, M1 bench CSV) + zero-Python controlled multi-host deployment kit (`deploy/controlled/`) | `e7538771e7400eedc792226c0b7351b1e9882d8e` | `48208344798` | 7/7 PASS |
| **#144** | Phase 6: Isolated **Winterfell 0.13.1** transparent PQ STARK relay-admission PoC (valid 12,582 B proof + 6/6 adversarial rejections + M1 CSV) + corrected **SimplePIR LWE** end-to-end cryptographic round-trip benchmark | `9205beb2c3426cc655c0b17885e9fdacb2b218d1` | `48210431361` | 7/7 PASS |
| **#145** | Phase 7: SBOM/linked-binary assurance (`sealed-sbom-gen` 3.0.0, 296 components), 4th libFuzzer target (`sealed-update-manifest-fuzz`, 4×50k = 200k CI runs), Authoritative V3 Completion Ledger & Independent Review Package | *(current PR)* | *(pending merge)* | — |

---

## 2. Capability-by-Capability Status Matrix

| Capability | Status | Evidence (Tests / CI / Benchmarks) | Remaining External Blocker (if any) |
|---|---|---|---|
| **Zero-Python native core & CI** | `CI VERIFIED` | `python-free-product-verify` asserts 0 tracked `.py` files and blocks `python`/`python3` on `PATH` | None |
| **Pure-PQ crypto baseline (ML-KEM-768, ML-DSA-65, SLH-DSA-SHAKE-192s, AES-256-GCM, HKDF-SHA-384, Argon2id)** | `CI VERIFIED` | `native-primitives`, `provider-refusal`, `native-profile-wire` across Linux, macOS, Windows MSVC; `v2-01-macos-arm64.csv.gz` | Independent review; note: FIPS 140-3 module validation is not claimed |
| **Hardened atomic filesystem persistence (`fs_atomic.hpp`)** | `CI VERIFIED` | Win32 `CreateFileW` reparse-safe + POSIX `lstat`/`O_NOFOLLOW`/dir-`fsync` + `cleanup_stale_temps` | None |
| **4-role threshold PQ TUF release update verifier** | `CI VERIFIED` | `release-update-manifest-verify` (15/15 adversarial assertions, Linux/macOS/Windows) + `sealed-update-manifest-fuzz` (50k ASan/UBSan) | Owner offline `SLH-DSA` root keys, signed installers, and release CDN |
| **Encrypted local storage (SQLCipher schema 8 + SLWK v2 Argon2id)** | `INTEGRATION VERIFIED` | `vault-restarts`, `platform-vaults`, `shared-client-core`, `direct-messaging-client-e2e`; [peer pin measurements](../v2/IDENTITY_GATE.md#reproduction). Earlier warm commit measurements predate schema 8 | Physical mobile Secure Enclave / StrongBox hardware tests |
| **Identity, PoP device linking, rotation, revocation & SLH-DSA recovery** | `INTEGRATION VERIFIED` | `SLRQ1`→`SLCR1`, `SLRT1`→`SLCR1`, `SLRV1`, `SLRA1`/`SLRR1`, `identity-recovery-freshness` (27/27), `shared-client-core`, `direct-messaging-client-e2e` | Independent external crypto review before live activation |
| **Direct messaging (`sealed.v3.d2b.v1`, Gate D dev candidate)** | `INTEGRATION VERIFIED` / `BLOCKED` *(for prod activation)* | Owner approved D2b direction; `D2B_PROTOCOL_SPEC.md`; **ProVerif 2.05 18/18 PASS** in CI; **30/30 E2E scenarios** across Linux/macOS/Windows; **50k libFuzzer**; Preview vault + CLI + Qt 6 Desktop + Mobile C ABI/Swift/JNI E2E; ordinary 1 KiB DM p50 **5.92 µs** enc / **7.04 µs** dec (**86 B** overhead, **0 public sigs**) (`v3-direct-messaging-macos-arm64.csv`) | **External Gate:** Independent external cryptographic review & production activation sign-off (`can_send_direct()` remains `false`) |
| **Group messaging (PQ MLS `0x0021`, Gate G isolated adapter)** | `INTEGRATION VERIFIED` / `BLOCKED` *(for prod activation)* | Isolated Rust OpenMLS `0x0021` durable encrypted adapter (`SLGS1`, `SLCR1`+`SLML1`, 3-epoch catch-up, PCS removal, fork recovery, non-circular 3-of-5 RS Welcome/Commit, 2–500 leaf benchmarks `v2-06-*.csv`) | **External Gate:** IETF `draft-ietf-mls-pq-ciphersuites` / HPKE PQ finalization, second-implementation interop, authenticated delivery ordering, independent review |
| **Pure-PQ TLS 1.3 + HTTP/2 + HTTP/3 + QUIC transport** | `INTEGRATION VERIFIED` | `pure-pq-transport`, `controlled-e2e-mailbox-rpc`, `transport-wan-fault-emulation` (0/50/100 ms RTT, 2%/5% UDP loss, TCP RST, malformed flood @ 10.66 MiB RSS, `v2-07-transport-wan-emulation-macos-arm64.csv`); `deploy/controlled/` multi-host cluster kit | Public WAN multi-host soak (requires authorized non-loopback hosts) & Windows `nghttp2`/`nghttp3` packaging |
| **Transactional SQLite WAL mailbox & standalone daemons** | `INTEGRATION VERIFIED` | Schema v2 O(1) counters (`v2-08-mailbox-capacity-macos-arm64.csv`: 1k–50k objects @ 10.14 MiB RSS, 2,442 ops/s @ 8 procs), `SLSR1` receipts, 10-process `controlled-network-services`, `single-use-capabilities` (16/16), 3-of-4 Byzantine witness consistency (`SLDR2`/`SLCP3`/`SLEQ1`/`SLTT1`) | Multi-operator production deployment authorization |
| **Encrypted attachments up to 4 GiB (Tink + 3-of-5 striped RS)** | `INTEGRATION VERIFIED` | `streaming-files-engine`, cached TOCTOU-free `"STNR"` `tink-cc` v2.4.0 helper in Ubuntu CI, 4 GiB local soak (108.81 s / 14.38 MiB RSS) + **5-node multi-process pure-PQ H2 4 GiB network soak** (121.88 s, 323.28 MiB/s up, 263.36 MiB/s 3-of-5 down after 2 node kills + `SIGKILL` resume, 9.78 MiB max daemon RSS, `v2-14-network-4gib-macos-arm64.csv`) | Public WAN multi-host 4 GiB transfer soak |
| **Encrypted audio & video calls (`libopus` + RFC 9605 SFrame `0x0005`)** | `INTEGRATION VERIFIED` / `BLOCKED` *(for prod activation)* | `sealed-media-call` (`research-media-pq-call`): D2b-derived epoch keys, real `libopus` 48 kHz VoIP + FEC/PLC, MTU-1150 video fragmentation, 10% loss + reorder recovery, mid-call Epoch 2 rekey excluding removed peer, key-less UDP SFU relay (`research-media-sfu-relay`, 2–50 peers `v2-12-media-relay-macos-arm64.csv`), `cisco/sframe` interop, `v3-media-call-macos-arm64.csv` (avg 95 B/frame, 177 µs enc / 22.9 µs dec) | **External Gate:** Blocked on Gate D/G production activation, real NAT/TURN WAN transport, and independent review |
| **Desktop & CLI applications (Linux, macOS, Windows)** | `CI VERIFIED` | `sealed-cli` + Qt 6 `sealed-desktop` verified in Linux/macOS CI (`cli-passphrase-smoke`, `desktop-offscreen-smoke`, `packaging-install-audit`); Windows MSVC verifies core/crypto/transport/network/update/D2b/streaming-files | Windows SQLCipher + Qt 6 desktop installer packaging & owner release signing keys |
| **iOS native application (`SwiftUI` / `SwiftPM` / `Xcode`)** | `CI VERIFIED` | `ios-mobile-build` CI job (`macos-15`): 17/17 `SealedMobileSmoke` (incl. Swift-to-Swift D2b) + `xcodebuild` for `generic/platform=iOS Simulator` (`arm64-apple-ios16.0-simulator`) | Physical iPhone hardware, Secure Enclave attestation, push/battery profiling, Apple signing |
| **Android native application (`Gradle` / `NDK` / `JNI` / `Compose`)** | `CI VERIFIED` | `android-apk-build` CI job (`ubuntu-24.04`): cross-compiled pinned OpenSSL 3.5.10 + SQLCipher 4.21.0 + full C++23 JNI (`libsealed-mobile-jni.so`, 9.1 MiB) packaged into verified **17 MiB `app-debug.apk`** | Physical Android device StrongBox, instrumented emulator UI/battery tests, release keystore |
| **Permissionless anonymous admission & private contact discovery** | `LOCALLY VERIFIED` / `BLOCKED` *(research-only)* | Isolated **Winterfell 0.13.1** PQ STARK PoC (12,582 B proof, 5.37 ms prove / 0.15 ms verify, 6/6 adversarial rejections, `v3-pq-stark-admission-macos-arm64.csv`) + full cryptographic **SimplePIR LWE** round-trip (`v2-04-contact-discovery-macos-arm64.csv`) + privacy-routing overhead (`v2-13-*.csv`) | **External Gate:** Peer-reviewed anonymous PQ credential/Sybil scheme (formal ZK + blinding/issuance protocol) and independent review (`permissionless == false`) |
| **SBOM, binary audit & memory-safety fuzzing** | `CI VERIFIED` | `sealed-sbom-gen` 3.0.0 (`sbom-cyclonedx.json`, 296 components, 0 copyleft in product), `packaging-install-audit` (`ldd`/`otool -L`), Linux Debug ASan/UBSan + **4×50,000 = 200,000 libFuzzer runs** (`framing`, `network`, `direct-session`, `update-manifest`) | Independent external systems security & penetration review |

---

## 3. GitHub issue disposition

On 22 December 2026, GitHub had **11 open issues**, all in [Milestone 18](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/18). The historical count of 27 included 16 retired COR issues.

Per Sealed governance, issues remain **OPEN** whenever any external review, standards finalization, physical hardware test, or owner release-signing prerequisite remains unmet.

### V2 Milestone (#18) Issues (`#72`–`#82`)

| Issue | Title | Current V3 Classification | Remaining Blocker Keeping Issue Open |
|---|---|---|---|
| `#72` | V2-04 Identity and directory | `IMPLEMENTED` / `BLOCKED` | [Controlled checkpoint expiry and renewal](../v2/IDENTITY_GATE.md#controlled-directory-checkpoint-freshness) cover local tests. Peer-visible rotation, independent-host partition recovery, interoperable transparency and independent credential review remain open. |
| `#73` | V2-05 Direct session gate D | `INTEGRATION VERIFIED` / `BLOCKED` | D2b composition, prekey and loss recovery review, licensing and explicit Gate D authorization. |
| `#74` | V2-06 MLS gate G | `INTEGRATION VERIFIED` / `BLOCKED` | Final suite selection, second-implementation interoperability, authenticated ordering, independent review and Gate G authorization. |
| `#75` | V2-07 Pure-PQ transport | `INTEGRATION VERIFIED` | Private multi-host H2/H3 qualification, live certificate and pin rotation under load, Windows packaging and independent review. |
| `#76` | V2-08 Relay and mailbox harness | `INTEGRATION VERIFIED` | Crash and capacity trials across independently operated hosts, cross-store audit and independent review. Separate from permissionless admission. |
| `#77` | V2-09 Files and shards | `INTEGRATION VERIFIED` | Reviewed end-to-end file key delivery, bounded-memory multi-host transfer and independent review. The recorded five-process 4 GiB run used loopback. |
| `#78` | V2-10 Shared core and desktop | `INTEGRATION VERIFIED` | Cross-client interoperability under sustained use, crash consistency of import and retry, Windows packaging and live Gates D and G. |
| `#79` | V2-11 Mobile and platform vaults | `CI VERIFIED` | Hardware wrapping, lock and restore tests on iOS and Android devices, opaque wakeups, battery and thermal trials. |
| `#80` | V2-12 Media gate | `INTEGRATION VERIFIED` / `BLOCKED` | Reviewed sender keys and removal, enforced relay-only product paths, sustained measurements for 2/6/25/50 independent participants and physical A/V tests. |
| `#81` | V2-13 Permissionless admission | `LOCALLY VERIFIED` / `BLOCKED` | Reviewed anonymous PQ quotas, bootstrap, revocation, double-spend handling, operator diversity and economic analysis. Permissionless mode stays off. |
| `#82` | V2-14 System and release acceptance | `CI VERIFIED` / `BLOCKED` | Signed installers and provenance, owner-controlled keys, offline migration and rollback tests, external cryptographic and systems review and explicit release approval. |

### Historical COR Milestone (#17) Issues (`#37`–`#40`, `#42`–`#53`)

The [retirement record](../LEGACY_RETIREMENT.md) maps the 16 superseded issues to native successors. GitHub lists those 16 as closed with reason `not_planned`. Five other COR issues closed as completed. Outstanding acceptance criteria still apply to the successors above.

- `#37` (COR-04 replay/ACKs) → succeeded by `#73`/`#76` (D2b `SLD2A` ACKs + SQLCipher v7 + mailbox receipts verified; awaiting Gate D external review)
- `#38` (COR-05 identity/rotation) → succeeded by `#72`/`#78` (`SLRQ1`/`SLCR1`/`SLRT1`/`SLRV1` verified; awaiting independent review)
- `#39` (COR-06 RSA account migration) → succeeded by `#72`/`#82` (V1 Python archived at `archive/v1-python-baseline`; offline-only migration policy documented)
- `#40` (COR-07 networked CLI) → succeeded by `#78`/`#79` (`sealed-cli` full D2b + H2/H3 + files verified; awaiting Gate D activation)
- `#42` (COR-09 encrypted storage perf) → succeeded by `#77`/`#78`/`#79` (SQLCipher v7 p50 0.191 ms + 4 GiB files verified; awaiting mobile hardware/release acceptance)
- `#43` (COR-10 group security/scale) → succeeded by `#74` (Gate G OpenMLS `0x0021` isolated adapter verified; awaiting IETF finalization)
- `#44` (COR-11 attachments/XFTP) → succeeded by `#77` (5-node 4 GiB H2 soak verified; awaiting WAN soak)
- `#45` / `#46` (COR-12/13 FS & PCS session) → succeeded by `#73` (D2b ProVerif FS/PCS/KCI verified + 30/30 E2E; awaiting independent crypto review)
- `#47` (COR-14 PQ voice media) → succeeded by `#80` (`libopus` + RFC 9605 SFrame + D2b keying + SFU verified; awaiting Gate D/G & WAN)
- `#48` (COR-15 PQ TLS/certs) → succeeded by `#75` (pure-PQ TLS 1.3 + H2 + H3 + SPKI pins verified; awaiting WAN soak)
- `#49` / `#50` (COR-16/17 benchmarks & capacity) → succeeded by `#76`/`#81`/`#82` (15 raw benchmark CSVs in `native/bench/`; awaiting WAN/mobile hardware measurements)
- `#51` (COR-18 fuzzing & independent review) → succeeded by `#82` (ProVerif 2.05 18/18 + 4×50k libFuzzer + ASan/UBSan in CI; awaiting external audit)
- `#52` (COR-19 packaging & cross-platform) → succeeded by `#79`/`#82` (Linux/macOS/Windows/iOS-Sim/Android-APK CI green; awaiting Windows SQLCipher/Qt & signed releases)
- `#53` (COR-20 final release readiness) → succeeded by `#82` (awaiting independent review & owner release authorization)

---

## 4. Genuine External Prerequisites Required Before Live Release

Alongside the remaining engineering work in section 3, acceptance requires the following external evidence and approvals.

1. **Independent External Cryptographic Review:** Formal & computational audit of `docs/v3/D2B_PROTOCOL_SPEC.md`, `native/src/direct_session.cpp`, `native/research/formal/gate_d_d2b*.pv`, `native/src/client.cpp` (device auth), and `native/src/network.cpp` (3-of-4 witness directory).
2. **Independent External Systems Security Audit:** Review of memory safety, SQLCipher vault boundaries, `fs_atomic.hpp`, 4-role PQ TUF verifier, `sealed-mailbox-node` HTTP/2/HTTP/3 daemons, and `sealed-mobile` FFI.
3. **Physical Mobile Hardware Verification:** Real iPhone (Secure Enclave, background push, battery/thermal) and real Android device (StrongBox, background lifecycle, battery/thermal) testing using the CI-built iOS/Android artifacts.
4. **Owner Offline Signing Keys & Distribution Infrastructure:** Provisioning offline `SLH-DSA-SHAKE-192s` Root keys for `SLUR2`, Apple/Google/Microsoft OS code-signing credentials, and authorized multi-host WAN test nodes.
5. **External Standards Finalization (for Gate G & V2-13):** IETF finalization + second-implementation interoperability for PQ MLS (`draft-ietf-mls-pq-ciphersuites`), and peer-reviewed anonymous PQ admission before setting `AdmissionPolicy.permissionless = true`.
