# Sealed V3 — SBOM, Linked Binary Audit, and Dependency Assurance

This document records the authoritative dependency, SBOM, license-boundary, and linked-artifact audit for Sealed V3 (`native/bench/sbom-cyclonedx.json`, `native/tools/sbom_gen.cpp`, and `native/tools/verify_packaging.sh`).

## 1. SBOM Tooling Assessment: Native `sealed-sbom-gen` vs Syft

Sealed V3 preserves the zero-Python native C++23 CycloneDX 1.5 generator (`native/tools/sbom_gen.cpp`, `sealed-sbom-gen`) and evaluates maintained standalone SBOM tooling (`anchore/syft`):

| Criterion | `sealed-sbom-gen` (C++23 native) | `anchore/syft` (standalone Go CLI) |
|---|---|---|
| Zero-Python / cross-platform CI parity | Runs identically on Linux, macOS, and Windows MSVC as part of `ctest` (`sbom-generator-verify`) with zero external binary download | Requires downloading/pinning external Go release binary per runner OS |
| Source-pin fidelity | Parses exact `.github/workflows/test.yml` Git SHAs (OpenSSL 3.5.10, SQLCipher 4.21.0, ProVerif 2.05 SHA-256), `native/research/tink_helper/CMakeLists.txt` SHA-256, `CMakeCache.txt` configured versions, and both `Cargo.lock` files (OpenMLS + Winterfell) | Excels at scanning finished filesystem layers, OCI images, Android APKs, and OS package databases, but does not automatically extract custom CMake/GitHub Actions SHA pins |
| License policy gate | Built-in fail-closed check rejecting `AGPL`, `GPL-2`, `GPL-3` on every `product` component | Requires separate policy engine (e.g., Grype / OPA / license scanner) |
| Role in Sealed V3 | **Primary deterministic manifest-derived SBOM & CTest license gate** (`native/bench/sbom-cyclonedx.json`, 296 components) | **Recommended release-pipeline complement** when scanning signed container images, `.deb`/`.rpm`/`.dmg`/`.msi` installers, and release APKs during Phase 7 signed distribution |

## 2. Actual Linked Binary Audit

A manifest parser alone does not prove binary isolation. Sealed V3 enforces dynamic-library auditing in both automated CI (`packaging-install-audit` via `native/tools/verify_packaging.sh` on Linux and macOS) and direct inspection of built artifacts.

### 2.1 macOS arm64 Product Binaries (`otool -L build/native-v3/*`)

Verified on Apple M1, macOS 15.5 arm64, OpenSSL 3.6.2, SQLCipher 4.21.0 (statically linked), `libnghttp2` 1.69.0, `libnghttp3` 1.15.0, Qt 6.9.3:

| Binary | Linked Dynamic Libraries | Prohibited / Research Linkage |
|---|---|---|
| `sealed-cli` | `Security.framework`, `CoreFoundation.framework`, `libSystem.B.dylib`, `libc++.1.dylib`, `libssl.3.dylib`, `libcrypto.3.dylib`, `libnghttp2.14.dylib`, `libnghttp3.9.dylib` | **NONE** (0 Python, 0 Rust/OpenMLS, 0 Winterfell, 0 libopus, 0 Tink/BoringSSL, 0 AGPL) |
| `sealed-desktop` | Same as `sealed-cli` + dynamically linked `QtWidgets`, `QtGui`, `QtCore` (`LGPL-3.0-only`) and macOS GUI frameworks (`AppKit`, `Metal`, `OpenGL`, `ImageIO`, `IOKit`, `DiskArbitration`, `UniformTypeIdentifiers`) | **NONE** (dynamic Qt6 linkage satisfies LGPL-3.0-only relinking requirements) |
| `sealed-mailbox-node`, `sealed-authority-node`, `sealed-witness-node` | `libSystem.B.dylib`, `libc++.1.dylib`, `libssl.3.dylib`, `libcrypto.3.dylib`, `libnghttp2.14.dylib`, `libnghttp3.9.dylib` | **NONE** |

### 2.2 Linux x86_64 CI Product Binaries (`packaging-install-audit`)

Every Ubuntu 24.04 CI run executes `cmake --install` followed by `native/tools/verify_packaging.sh`, which inspects every staged binary with `ldd` and fails closed if any binary links `libpython`, `libsealed_mls`, `libopus`, or `libboringssl`, generates a deterministic SHA-256 staging manifest, and verifies clean uninstallation.

### 2.3 Android arm64-v8a APK (`android-apk-build` CI job)

- Verified APK artifact: `app-debug.apk` (~17 MiB) containing `lib/arm64-v8a/libsealed-mobile-jni.so` (9,104,512 B), statically linking pinned OpenSSL 3.5.10 (`android-arm64`, API 26), SQLCipher 4.21.0, and the full C++23 `sealed-mobile` + `sealed-client` + `sealed-direct-session` + `sealed-vault` + `sealed-streaming-files` + `sealed-crypto` stack with zero Python, zero Rust, and zero AGPL code.

## 3. Complete Component & License Matrix (`native/bench/sbom-cyclonedx.json`)

Total components tracked in `native/bench/sbom-cyclonedx.json`: **296** (`6` product/optional-product + `2` excluded research/CI tools + `250` OpenMLS research crates + `38` Winterfell PQ STARK research crates).

| Component | Scope | Pin / Version | License | Linkage / Boundary |
|---|---|---|---|---|
| `openssl` | `required` | `3.5.10` (`938b2b47eb2a7c2d12fd0f23aa14b560249883ca`) | `Apache-2.0` | Static in CI/Android; pure-PQ ML-KEM-768, ML-DSA-65, SLH-DSA-SHAKE-192s, TLS 1.3, QUIC, AES-256-GCM, HKDF, Argon2id |
| `sqlcipher` | `required` | `4.21.0` (`367f8d64f4252a7c1dd478a56ebe4b31c66b1867`) | `BSD-3-Clause` | Static amalgamation built without Python (`native/tools/sqlcipher_amalgamation.sh`) |
| `nghttp2` | `optional` | System pkg-config (`1.69.0` macOS / Ubuntu apt) | `MIT` | POSIX HTTP/2 framing (`sealed-http2`) |
| `nghttp3` | `optional` | System pkg-config (`1.15.0` macOS / Ubuntu apt) | `MIT` | POSIX HTTP/3 framing (`sealed-http3`) |
| `qt6-widgets` | `optional` | System Qt 6 (`6.9.3` macOS) | `LGPL-3.0-only` | **Dynamically linked** into `sealed-desktop` only |
| `tink-cc` | `optional` | `v2.4.0` (SHA-256 pinned in `tink_helper/CMakeLists.txt`) | `Apache-2.0` | Separate process-isolated helper (`sealed-tink-stream-helper`), built against OpenSSL (zero BoringSSL) |
| `libopus` | `excluded` | `1.6.1` macOS / Ubuntu `libopus-dev` | `BSD-3-Clause` | Opt-in `SEALED_RESEARCH_MEDIA=ON` only; never linked into default product targets |
| `proverif` | `excluded` | `2.05` (SHA-256 `4871f53c...9ceabc4`) | `GPL-2.0-or-later` | CI formal verification tool only; never linked or shipped |
| `openmls` crates (250) | `excluded` | Locked `native/research/openmls/Cargo.lock` | Permissive (`MIT` / `Apache-2.0`) | Opt-in `SEALED_RESEARCH_MLS=ON` only; never linked into product |
| `winterfell` crates (38) | `excluded` | Locked `native/research/pq_zk_admission/Cargo.lock` (`winterfell 0.13.1`) | `MIT` / `Apache-2.0` | Isolated `cargo` crate only; never built by CMake or linked into product |

## 4. Honest Inventory of External Classical Trust Dependencies

Per Sealed V3 cryptographic policy, Sealed's own communication, storage, directory, update verification, and session layers enforce pure-PQ cryptography with zero classical fallback. The following **external** ecosystem trust boundaries remain outside Sealed's cryptographic control and are explicitly documented so no false "100% quantum-immune supply chain" claim is made:

1. **Operating system & app-store code signing:** Apple Developer ID / App Store notarization, Google Play APK signing, and Microsoft Authenticode currently rely on classical RSA/ECDSA root CAs controlled by OS vendors. Sealed's 4-role PQ TUF verifier (`SLUR2` `SLH-DSA-SHAKE-192s` + `ML-DSA-65`) provides an independent pure-PQ authenticity layer on top of OS packaging once owner offline keys are provisioned.
2. **Build-time package fetchers:** GitHub HTTPS, Homebrew, Ubuntu `apt`, crates.io, and Maven/Gradle use standard WebPKI TLS during CI/developer builds. Mitigated by pinning exact Git commit SHAs and SHA-256 hashes (OpenSSL, SQLCipher, Tink, ProVerif, `Cargo.lock`) verified before compilation.
3. **Platform hardware keystores:** Apple Secure Enclave and Android StrongBox currently execute classical ECC hardware attestation internally; Sealed binds local vault unlocking via pure-symmetric Argon2id (`>= 64 MiB, t=3, p=4`) + SLWK v2 `AES-256-GCM` without delegating end-to-end messaging keys to classical hardware curves.
