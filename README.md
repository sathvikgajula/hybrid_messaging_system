# Sealed V3 — Native Pure-Post-Quantum Messaging Architecture

Sealed is a native **C++23** pure-post-quantum communication system built on finalized NIST post-quantum standards (**FIPS 203 `ML-KEM-768`**, **FIPS 204 `ML-DSA-65`**, **FIPS 205 `SLH-DSA-SHAKE-192s`**), **OpenSSL 3.5+**, **SQLCipher 4.21.0** (Schema v7), **libnghttp2 / libnghttp3** (HTTP/2 & HTTP/3 over pure-PQ TLS 1.3 / QUIC), **Tink `AES256_GCM_HKDF_1MB`** streaming files with 3-of-5 striped Reed-Solomon erasure coding, **Qt 6** desktop UI, and native **iOS (SwiftUI/SwiftPM/Xcode Simulator)** & **Android (Gradle/NDK/JNI/Compose APK)** clients over a zero-key-export C ABI.

> **Authoritative V3 Status & Activation Gates:** See the single authoritative **[Sealed V3 Product Completion Ledger](docs/v3/COMPLETION_LEDGER.md)** and **[Independent Review Package](docs/v3/INDEPENDENT_REVIEW_PACKAGE.md)**. Per Owner decision, **`sealed.v3.d2b.v1` (Option D2b)** is implemented end-to-end across `sealed-direct-session`, SQLCipher v7, CLI, Qt 6 Desktop, iOS SwiftPM, and Android JNI/APK with **ProVerif 2.05 (18/18 PASS)** in CI and **30/30 E2E scenarios**. Production live-messaging activation (**Gate D**, **Gate G**, **Media**, and **Permissionless Admission**) remains explicitly **closed** pending independent external cryptographic/systems review, physical mobile hardware tests, owner offline signing keys, and deployment authorization.

> **Legacy Python V1 Archive:** Python was retired from active development in V2.1 P01 (zero Python runtime, build, test, or CI dependency). The complete verified V1 Python baseline (`300 passed, 6 subtests passed`) is preserved permanently in the immutable Git tag [`archive/v1-python-baseline`](https://github.com/sathvikgajula/hybrid_messaging_system/tree/archive/v1-python-baseline). See [Python Retirement & Parity Audit](docs/v2/PYTHON_RETIREMENT_PARITY.md).

---

## Cryptographic Baseline

- **KEM:** `ML-KEM-768` (FIPS 203) — pure-PQ only, zero silent classical/hybrid fallback.
- **Signatures:** `ML-DSA-65` (FIPS 204) with mandatory domain-separation contexts.
- **Symmetric & KDF:** `AES-256-GCM` (128-bit tags), `HKDF-SHA-384`, `SHA-256` / `SHA-384`, `HMAC-SHA-384`.
- **Transport:** TLS 1.3 (`MLKEM768` + `mldsa65` + `TLS_AES_256_GCM_SHA384`), mandatory leaf SPKI SHA-256 pinning, 0-RTT & session tickets disabled; HTTP/3 (`nghttp3` + OpenSSL QUIC with address validation) and HTTP/2 (`nghttp2`).
- **Local Storage:** SQLCipher-encrypted SQLite WAL (separate active & history keys), SLWK v2 authenticated password wrapping (`Argon2id >= 64 MiB / t=3 / p=4`), crash-recoverable 3-phase offline history backup/import.
- **Large Files (up to 4 GiB):** Tink `AES256_GCM_HKDF_1MB` streaming AEAD + O(1)-memory striped 3-of-5 GF(2⁸) Reed-Solomon sharding/repair + HMAC-SHA384 checkpoints + `PublishPolicy::NoClobber`.
- *Note:* Using standardized NIST algorithms does **not** imply FIPS 140-3 module validation.

---

## Building Sealed V2 (Zero Python)

### Prerequisites

- **C++23 compiler** (Clang 17+, GCC 13+, or MSVC 2022) and **CMake >= 3.25**
- **OpenSSL >= 3.5** with ML-KEM / ML-DSA EVP support (e.g. `brew install openssl@3` on macOS or pinned static OpenSSL 3.5.10)
- **POSIX full build (Linux / macOS):**
  - Pinned SQLCipher 4.21.0 amalgamation generated without Python via `bash native/tools/sqlcipher_amalgamation.sh` (requires `sh`, `tar`, `make`, `awk`, C compiler)
  - Optional HTTP/2 & HTTP/3: `libnghttp2`, `libnghttp3`, `pkg-config`
  - Optional Desktop GUI: **Qt 6 Widgets** (`-DSEALED_DESKTOP=ON`)
- **Transitive source-build tools:** Building OpenSSL from source requires **Perl**; neither OpenSSL, SQLCipher (`--disable-tcl`), nghttp2/nghttp3, Qt 6, SwiftPM, nor Cargo requires Python.

### Configure, Build, Test & Install (POSIX)

```bash
# 1. Generate pinned SQLCipher 4.21.0 amalgamation (once)
curl --fail --location -o build/sqlcipher-4.21.0.tgz \
  https://api.github.com/repos/sqlcipher/sqlcipher/tarball/367f8d64f4252a7c1dd478a56ebe4b31c66b1867
bash native/tools/sqlcipher_amalgamation.sh build/sqlcipher-4.21.0.tgz build/vault-dep

# 2. Configure native product (zero Python; add -DSEALED_DESKTOP=ON for Qt 6 GUI)
cmake -S native -B build/native -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3 \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep"

# 3. Build & run full native test suite (including packaging-install-audit & sbom-generator-verify)
cmake --build build/native -j
ctest --test-dir build/native --output-on-failure --no-tests=error

# 4. Stage installation (CLI, daemons, static libs, headers)
cmake --install build/native --prefix build/stage
```

### Opt-In Isolated Research Targets (`OFF` by default in product builds)

- `-DSEALED_RESEARCH_MLS=ON` — Isolated experimental OpenMLS `0x0021` Rust/C ABI adapter (requires Rust 1.96.1; never linked into product binaries).
- `-DSEALED_RESEARCH_MEDIA=ON` — Isolated RFC 9605 `AES_256_GCM_SHA512_128` SFrame harness, D2b-keyed `libopus` + video call pipeline (`sealed-media-call`), multi-process loopback UDP key-less SFU relay, and optional `-DSEALED_CISCO_SFRAME_DIR=...` interop test.
- `-DSEALED_RESEARCH_TINK=ON` — Isolated pipe-keyed `tink-cc` v2.4.0 OpenSSL helper process.
- `-DSEALED_FUZZ_FRAMING=ON` — Clang libFuzzer targets (`sealed-framing-fuzz`, `sealed-network-fuzz`, `sealed-direct-session-fuzz`, `sealed-update-manifest-fuzz`).
- `native/research/pq_zk_admission/` — Isolated Winterfell 0.13.1 transparent PQ STARK relay-admission PoC (Cargo-only; never linked into product).

---

## Platform Matrix & Limitations

| Platform | Verified Components (7/7 Active CI Jobs) | Remaining External Gates |
|---|---|---|
| **Formal Verification (`formal-verification-proverif`)** | Pinned **ProVerif 2.05** running 4 D2b symbolic models (**18/18 assertions PASSED**) | Computational proof & independent human crypto audit |
| **Linux (Ubuntu 24.04 x86_64)** | Full native core, SQLCipher v7 vault/mailbox/client/services, D2b (30 E2E), 4-role PQ TUF verifier, H2/H3, CLI, 3 daemons, Tink helper, `libopus` media research, ASan/UBSan + **4×50k libFuzzer**, `packaging-install-audit`, `python-free-product-verify` | Multi-host WAN soak, owner-signed packages, external audit |
| **macOS 15 (arm64)** | Full native core, SQLCipher v7, D2b, H2/H3, CLI, Qt 6 Desktop (`sealed-desktop` with `Direct Messages (Dev)`), 3 daemons, `libopus` media research, `packaging-install-audit` | Owner-signed notarized `.dmg`, external audit |
| **Windows 2022 (MSVC x64)** | `sealed-crypto`, `sealed-framing`, `sealed-transport`, `sealed-quic`, `sealed-network`, `sealed-recovery`, `sealed-update-manifest` (15/15), `sealed-direct-session` (30/30 E2E), `sealed-streaming-files`, `sealed-sbom-gen` | Windows SQLCipher + `nghttp2`/`nghttp3` + Qt 6 desktop installer packaging |
| **iOS (`ios-mobile-build`, macOS 15 CI)** | Zero-key-export `sealed-mobile` C ABI, SwiftPM `SealedMobile` + `SealedApp` + `SealedMobileSmoke` (17/17 incl. Swift-to-Swift D2b) + Xcode `generic/platform=iOS Simulator` build | Physical iPhone Secure Enclave, background push & battery profiling, Apple signing |
| **Android (`android-apk-build`, Ubuntu CI)** | Cross-compiled pinned OpenSSL 3.5.10 + SQLCipher 4.21.0 + full C++23 JNI (`libsealed-mobile-jni.so`, 9.1 MiB) + Kotlin/Compose D2b shell packaged into verified **17 MiB `app-debug.apk`** | Physical Android StrongBox, instrumented UI/battery tests, release keystore |

---

## Key Documentation

- **[V3 Authoritative Product Completion Ledger](docs/v3/COMPLETION_LEDGER.md)** · **[Independent Review Package](docs/v3/INDEPENDENT_REVIEW_PACKAGE.md)**
- **[D2b Wire Protocol Specification](docs/v3/D2B_PROTOCOL_SPEC.md)** · **[ProVerif 2.05 Formal Verification Log](docs/v3/FORMAL_VERIFICATION_LOG.md)** · **[SBOM & Dependency Assurance](docs/v3/SBOM_AND_DEPENDENCY_ASSURANCE.md)**
- **[Controlled Multi-Host Deployment Kit (Zero Python)](deploy/controlled/README.md)**
- [Architecture](docs/v2/ARCHITECTURE.md) · [Threat Model](docs/v2/THREAT_MODEL.md) · [Security Decisions & Gates](docs/v2/DECISIONS.md) · [V2 Historical Status](docs/v2/STATUS.md) · [Release Gate](docs/v2/RELEASE_GATE.md)
- [Gate D (Direct Session)](docs/v2/DIRECT_GATE.md) · [Gate G (MLS Groups)](docs/v2/GROUP_GATE.md) · [Files Gate](docs/v2/FILES_GATE.md) · [Transport Gate](docs/v2/TRANSPORT_GATE.md) · [Media Gate](docs/v2/MEDIA_GATE.md) · [Admission & Privacy Routing Gate](docs/v2/ADMISSION_GATE.md)
- [Python Retirement & Test Parity Audit](docs/v2/PYTHON_RETIREMENT_PARITY.md) · [COR Traceability](docs/v2/TRACEABILITY.md) · [COR Disposition](docs/v2/COR_DISPOSITION.md)
