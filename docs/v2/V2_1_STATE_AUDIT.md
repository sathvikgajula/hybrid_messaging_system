# Sealed V2.1 — Repository State Audit & Package Reconciliation (P00)

**Audit date:** 2026-12-08  
**Audited `main` SHA:** `2153b317d0ecb39ede16557a35d275be5a2dac58` (exact match between local `HEAD` and `origin/main`)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

---

## 1. Git & GitHub Repository State

- **Working tree:** Clean (`git status -sb` reports `## main...origin/main`, zero modified or untracked files, zero stashes).
- **Branches & worktrees:** Single local branch (`main`), single remote branch (`origin/main`), single worktree (`/Users/max/Desktop/PHd courses/practical aspects of modern cryptography/hybrid_messaging_system`).
- **Tags & Releases:** 2 historical V1 tags/releases (`friends-20260912`, `friends-20260916`). No V2 tags or releases exist; no immutable Python archival tag existed prior to P01.
- **Pull Requests:** **0 open PRs**. PRs `#106`–`#125` merged cleanly to `main`.
- **Open Issues:** **27 open issues** across two active milestones:
  - Milestone `#18` (*Sealed V2 — native private messaging*): **11 open** (`#72`–`#82`), 4 closed (`#68`–`#71`).
  - Milestone `#17` (*Corrective PQ migration (COR)*): **16 open** (`#37`–`#40`, `#42`–`#53`), 5 closed (`#33`–`#36`, `#41`).
  - Historical milestones `#6`–`#16` (`M05`–`M15`) remain open with 0 open issues.

---

## 2. GitHub Actions CI Audit (Run `48055488332` on `2153b317`)

Two workflows exist:
1. [`.github/workflows/test.yml`](../../.github/workflows/test.yml) (*Hybrid Messaging CI* — active on PR/push):
   - **`build-and-test` (Python 3.12 V1 legacy):** `success` (2m17s) — runs legacy V1 Python `pytest`.
   - **`native-profile (ubuntu-24.04)`:** `success` (4m14s)
     - Executed: **31/31 Release CTests** (22.63 s) including SQLCipher vault/mailbox/client/services, cached `tink-cc` v2.4.0 OpenSSL helper, OpenMLS `0x0021` durable adapter, `research-media-sfu-relay`, `research-privacy-routing-overhead`, `python-native-profile`, `sbom-generator-verify`, `packaging-install-audit`.
     - Executed: **15/15 Debug ASan/UBSan CTests** (3.20 s) + dual 50k libFuzzer (`sealed-framing-fuzz`, `sealed-network-fuzz`).
     - Skipped steps: OpenSSL source checkout/build (cache hit), Tink helper build (cache hit), Windows OpenSSL build.
     - **Gap:** Debug ASan/UBSan job runs without `SEALED_SQLCIPHER_DIR` (15 tests, excluding vault/mailbox/client/services under ASan in CI).
     - **Gap:** Required CI job still runs `actions/setup-python`, `python native/tools/sqlcipher_amalgamation.py`, `pip install -r native/tests/oracle-requirements.txt`, `python-native-profile`, and `generate_sbom.py` — no dedicated **Python-free required CI job** exists yet.
   - **`native-profile (macos-15)`:** `success` (4m29s) — **29/29 Release CTests** (21.69 s), including Qt 6 `desktop-offscreen-smoke` and `packaging-install-audit`. Skipped: Tink helper (Linux-only), OpenMLS (Linux-only), sanitizers (Linux-only).
   - **`native-profile (windows-2022)`:** `success` (1m15s) — **16/16 Release CTests** (1.29 s). Explicitly prints `SQLCipher stack: OFF`, `HTTP/2: OFF`, `HTTP/3: OFF`, `Qt 6 desktop: OFF`. Exercises primitives, framing, transport/QUIC, directory wire logic, privacy-routing math, streaming-files engine, and SBOM/Python oracle.
   - **Artifacts uploaded:** `0`.
2. [`.github/workflows/package.yml`](../../.github/workflows/package.yml) (*Package Sealed* — manual / `v*` tag):
   - **Obsolete V1 PyInstaller workflow** (`pip install -r requirements.txt pyinstaller`, `pyinstaller --noconfirm sealed.spec`, publishes `FRIENDS.md`). Does not package native V2 binaries at all.

---

## 3. Complete Tracked Python & Legacy V1 Inventory (for P01)

| Category | Tracked Files | P01 Disposition |
|---|---|---|
| **V1 Python App & Crypto (26 files)** | `main.py`, `server.py`, `client_app.py`, `client_gui.py`, `pq_auth.py`, `pq_client.py`, `pq_envelope.py`, `pq_identity.py`, `pq_migrate.py`, `pq_rotate.py`, `protocol.py`, `database.py`, `keyfile.py`, `netconfig.py`, `user_operations.py`, `xftp.py`, `aes_utils.py`, `rsa_utils.py`, `elgamal_utils.py`, `rabin_utils.py`, `benchmark.py`, `benchmark_pq.py`, `crypto_backend/{__init__,aead,exceptions,kdf,kem,signatures,suites}.py` | Preserve in immutable tag `archive/v1-python-baseline` (`2153b31`), then remove from active `main` after native parity verification. |
| **V1 Python Tests (39 files)** | `tests/conftest.py`, `tests/test_*.py` (38 test modules covering 300 tests + 6 subtests) | Audit every security invariant, port any uncovered invariants to native C++23 CTests with explicit parity mapping, archive at tag, then remove from active `main`. |
| **V1 WebView UI, Packaging, Deploy & Scripts (32 files)** | `ui/{app.css,app.js,index.html}`, `Dockerfile`, `sealed.spec`, `sealed.example.json`, `FRIENDS.md`, `requirements.txt`, `requirements-pqc.txt`, `deploy/{Caddyfile,Caddyfile.host,docker-compose.yml,env.example,run-caddy.sh,run-host-app.sh,run-relay.sh,tls-staging/*}`, `scripts/*` (9 files), `experiments/{media_capability/*,pq_session_feasibility/*}` | Archive at tag; remove obsolete V1 Python/WebView/PyInstaller files and `.github/workflows/package.yml` PyInstaller steps; rewrite root `README.md` for native V2. |
| **Native Build/Test/Tooling Python (9 files)** | `native/tools/sqlcipher_amalgamation.py`, `native/tools/generate_sbom.py`, `native/tools/sbom_stub.py`, `native/tests/vault_restarts.py`, `native/tests/mailbox_restarts.py`, `native/tests/interop.py`, `native/tests/oracle-requirements.txt`, `native/bench/vault_compare.py`, `native/research/openmls/measure.py` | **Replace with zero-Python native equivalents:** `sqlcipher_amalgamation.sh` (POSIX shell), native C++23 `sealed-sbom-gen` (cross-platform CycloneDX 1.5 SBOM + license enforcer), native C++23 `sealed-vault-restarts-test` & `sealed-mailbox-restarts-test`, native NIST ACVP/KAT self-verification (replacing OpenSSL-vs-OpenSSL Python `interop.py`), and remove `vault_compare.py`/`measure.py` Python runners. |
| **Transitive Build Dependency Audit** | OpenSSL 3.5.10 build uses Perl (not Python); SQLCipher amalgamation uses `sh`/`make`/`tclsh`-free `--disable-tcl` (`awk`/C `lemon`); Qt 6 / nghttp2 / nghttp3 / Rust Cargo use zero Python. | Document exact transitive build dependencies honestly in `README.md` and `RELEASE_GATE.md`. |

---

## 4. Component Maturity Classification (Verified Against Source Code)

| Component | Classification | Source Evidence & Verified Scope | Remaining Gaps / Blockers |
|---|---|---|---|
| `sealed-crypto` (ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA-384, SHA-256/384, Argon2id) | **Production Candidate** | `native/src/crypto.cpp`, NIST KATs, provider refusal, ASan/UBSan | Independent review; FIPS module validation not claimed. |
| `sealed-framing` (bounded binary + deterministic CBOR) | **Production Candidate** | `native/src/framing.cpp`, 50k libFuzzer (0 crashes) | Independent review. |
| `sealed-vault` + `sealed-platform` (SQLCipher, SLWK v2 Argon2id, schema v6) | **Production Candidate (POSIX)** | `native/src/vault.cpp`, `platform.cpp`, crash/restart tests | Windows SQLCipher build (`V2-10`/`P07`), hardware-backed Keychain/StrongBox testing. |
| `sealed-client` + `sealed-cli` + `sealed-desktop` | **Incomplete (Messaging Gated)** | `client.cpp`, `cli_main.cpp`, `desktop_main.cpp`; PoP `SLRQ1`→`SLCR1`, `SLRT1`, `SLRV1`, encrypted files/settings, SPKI-pinned H2 health | Messaging send/receive disabled pending Gates D & G; identity recovery (`SLH-DSA`) not yet implemented. |
| `sealed-mobile` + iOS SwiftPM/SwiftUI + Android Gradle/JNI/Compose | **Incomplete (Hardware/SDK Open)** | `mobile_abi.cpp` (29/29), `SealedMobileSmoke` (15/15 via Swift 6.1.2), Android project files | Android SDK/NDK build unverified locally; physical Secure Enclave / StrongBox & battery/push unmeasured. |
| `sealed-transport` + `sealed-quic` + `sealed-http2` + `sealed-http3` | **Production Candidate (Loopback)** | Pure-PQ TLS 1.3 (`MLKEM768` + `mldsa65` + `TLS_AES_256_GCM_SHA384`), mandatory SPKI pin, H2/H3 multi-stream | Windows nghttp2/nghttp3, WAN loss/reconnect emulation, directory-anchored trust updates, non-OpenSSL interop. |
| `sealed-network` + `sealed-mailbox` + `sealed-services` + 3 Daemons | **Development-Only / Controlled Network** | `SLDR2`, `SLCP3`, 3-of-4 Byzantine witnesses, `SLEQ1`, `SLTT1`, SQLite WAL schema v2 (50k O(1), 2,442 ops/s @ 8 procs), 10-proc services E2E | Multi-host authorized testing, WAN soak, permissionless anonymous admission (`#81`). |
| `sealed-streaming-files` + `sealed-tink-stream-helper` | **Production Candidate (Controlled)** | Tink `AES256_GCM_HKDF_1MB`, TOCTOU-free `"STNR"`, 3-of-5 RS, HMAC checkpoints, `NoClobber`, 4 GiB local + 5-node H2 network soak | WAN soak, multi-host failure domains. |
| Direct Session (Gate D) | **Externally Blocked** | `DIRECT_GATE.md` P1–P8 matrix & options D1/D2a/D2b/D3 | Formal protocol spec + Tamarin/ProVerif models (P03), owner scope decision, independent review (P05). |
| Group Messaging OpenMLS `0x0021` (Gate G) | **Research-Only / Blocked** | `native/research/openmls/` durable `SLGS1` + `SLCR1`/`SLML1` + non-circular bulk RS transport | IETF draft finalization, 2nd-implementation interop, authenticated ordering, license audit, independent review. |
| SFrame Media + SFU Relay (`V2-12`) | **Research-Only / Blocked** | `cisco/sframe` `6a37f061` bidirectional interop + loopback UDP key-less SFU relay + 2/6/25/50 CSV | Real codecs/WebRTC/RoQ, WAN calls, PQ call keying (blocked on Gates D/G). |
| Privacy Routing & Permissionless Admission (`V2-13`) | **Research-Only / Blocked** | Operator-diversity route selection + pure-PQ 1/2/3-hop overhead CSV | PQ blind signatures / PQ-RLN / zk-STARK evaluation (P10), finalized pure-PQ OHTTP/Outfox. |
| zk-STARKs / Private Contact Discovery / vFHE / Obfuscation-OTP | **Not Yet Started (Research)** | Scheduled sequentially in P10–P13 | Isolated feasibility, security proofs, benchmarks vs simpler alternatives. |

---

## 5. Local Host Toolchain Audit

- **Host:** Apple M1, macOS 15.5 arm64
- **Available:** Apple Clang 17, Homebrew LLVM 22.1.5 (with libFuzzer), CMake 4.3.2, OpenSSL 3.6.2, Qt 6.9.3, `libnghttp2` 1.69.0, `libnghttp3` 1.15.0, Rust/Cargo 1.96.1, Apple Swift 6.1.2, Node.js, prebuilt SQLCipher 4.21.0 (`build/vault-dep`), prebuilt Tink v2.4.0 OpenSSL helper (`build/tink-probe/build/tink_stream_probe`).
- **Not installed locally:** `tamarin-prover`, `proverif`, `opam`/`ocaml`, `ninja`, `go`, Android SDK/NDK/Gradle, full Xcode (`XCTest`).

---

## 6. Sealed V2.1 Sequential Package → GitHub Issue Map (P00–P14)

Existing open issues `#72`–`#82` and `#37`–`#53` cover all V2.1 packages without creating duplicate tracker noise:

| Package | Scope | Mapped Existing Issues | V2.1 Status & Integrated Evidence |
|---|---|---|---|
| **P00** | Repository & GitHub reconciliation | `#82`, `#53` | **Integrated** (`PR #126`, `2aed3d5`, CI `48080421703`) |
| **P01** | Complete Python retirement + archival tag `archive/v1-python-baseline` + Python-free CI | `#82`, `#52`, `#53` | **Integrated** (`PR #127`, `dcf9522`, CI `48085919598`, 0 tracked `.py`) |
| **P02** | Native architecture & dependency simplification (`codec.hpp`, `hmac_sha256/384`, `serve_loopback_rpc`, retired legacy `files.cpp`) | `#82`, `#78`, `#76`, `#72` | **Integrated** (`PR #128`, `edb816e`, CI `48089222674`) |
| **P03** | Direct-session Gate D owner dossier (`GATE_D_OWNER_DOSSIER.md`), symbolic `.pv`/`.spthy` models, cost CSV | `#73`, `#45`, `#46` | **Integrated** (`PR #129`, `0bd05ec`, CI `48091829528`) |
| **P04** | FIPS 205 `SLH-DSA-SHAKE-192s` offline recovery (`SLRA1`/`SLRR1`), anti-confusable handles, safety numbers, witness diversity | `#72`, `#38`, `#39` | **Integrated** (`PR #130`, `398a382`, CI `48095869526`) |
| **P05** | Approved direct-session implementation & verification | `#73`, `#45`, `#46` | **EXPLICITLY BLOCKED** on owner Gate D selection (`D1`/`D2a`/`D2b`/`D3`), ProVerif/Tamarin execution & independent cryptographic review |
| **P06** | PQ MLS Gate G malicious-DS adversarial hardening, `purge_inactive_group`, 2..500-leaf scale CSV & interop audit | `#74`, `#43` | **Integrated** (`PR #131`, `676a524`, CI `48101129175`; Gate G remains OPEN) |
| **P07** | Cross-platform native completion (`fs_atomic.hpp` POSIX/Win32, `sealed-recovery` in CLI/Mobile C ABI, SwiftPM smoke) | `#78`, `#79`, `#40`, `#42`, `#52` | **Integrated** (`PR #132`, `d1b91c0`, CI `48107852149`) |
| **P08** | Pure-PQ HTTP/2 & HTTP/3 controlled WAN-emulation & fault-injection harness (RTT, UDP loss, TCP RST, malformed floods) | `#75`, `#76`, `#77`, `#44`, `#48`, `#49`, `#50` | **Integrated** (`PR #133`, `21e39ae`, CI `48115639399`) |
| **P09** | Single-use capability consolidation (`SINGLE_USE_CAPABILITIES.md`, 8-way race test, rollback boundary) | `#76`, `#72`, `#37` | **Integrated** (`PR #134`, `abdff07`, CI `48123496464`) |
| **P10** | Isolated zk-STARK research (`ZK_STARK_RESEARCH.md`, `-DSEALED_RESEARCH_STARK=OFF`, baseline CSV) | `#81`, `#50`, `#51` | **Integrated** (`PR #135`, `d218b20`; research-only, not adopted) |
| **P11** | Private contact-discovery alternatives (`PRIVATE_CONTACT_DISCOVERY.md`, `-DSEALED_RESEARCH_DISCOVERY=OFF`, PIR CSV) | `#72`, `#81` | **Integrated** (`PR #136`, `db88c8a`; local QR/invite remains default) |
| **P12** | Verifiable FHE research (`VERIFIABLE_FHE_RESEARCH.md`, Viand/Knabenhans/Hithnawi CCA1/reaction analysis) | `#81`, `#72` | **Integrated** (`PR #136`, `db88c8a`; rejected for normal messaging) |
| **P13** | Program obfuscation, one-time programs & distributed-trust research (`OBFUSCATION_OTP_RESEARCH.md`) | `#72`, `#76`, `#81` | **Integrated in P13–P14** (obfuscation explicitly rejected for key protection) |
| **P14** | PQ TUF-style release update verifier (`sealed-update-manifest`, `SLH-DSA-SHAKE-192s` + `ML-DSA-65`), SBOM refresh, full traceability sync | `#82`, `#51`, `#52`, `#53` | **Integrated in P13–P14** (external review, release keys & owner sign-off remain open) |
