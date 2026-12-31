# Sealed V3 — SBOM, Linked Binary Audit, and Dependency Assurance

The native generator inventories selected manifests. The [checked-in example](../../native/bench/sbom-cyclonedx.json) is a 9 December 2026 snapshot from generator 3.0.0. Its blanket exclusion of Opus is obsolete. Release evidence requires fresh output from the selected build and inspection of the packaged binaries.

### Native media profiles · 29 December 2026

Generator 3.1.0 reads the effective consumer recorded on each CMake configure. Discovery values such as `OPUS_VERSION` can survive a later configure with media disabled. Use the same build directory for configuration, generation and linkage checks. A supplied cache with a missing or unknown profile requires reconfiguration.

| `sealed:opus_profile` | Libopus scope | What the report establishes |
|---|---|---|
| `bridge-and-qt` or `bridge` | optional | The preview bridge and any configured Qt desktop target depend on Opus through the native call pipeline. |
| `research` | excluded | The media library has Opus support without a native desktop consumer. |
| `disabled` or `unavailable` | excluded | CMake disabled media or did not find Opus. The report ignores old version values. |
| `unspecified` | optional | No build directory was supplied. Actual usage is unknown. |

From the project root, after configuring a native test build, regenerate and check the inventory.

```sh
cmake --build build/v3-work --target sealed-sbom-gen
ctest --test-dir build/v3-work --no-tests=error --output-on-failure -R '^sbom-'
```

`sbom-generator-verify` writes `sbom-test.json` under the build directory. `sbom-media-profiles` checks synthetic caches including a disabled build with a stale version. The generator checks the declared licenses for the product entries it lists. Its native manifest counts include optional dependencies. Other declared pins, such as the workflow's OpenSSL revision, do not identify an installed library. The timestamp varies.

For each shipped configuration, record hashes and inspect linked libraries independently. For example, compare `otool -L` on the Qt executable and the packaged macOS executable with the selected build. Tauri's separate Rust build script can request Opus independently of CMake. This report does not enumerate Tauri or React transitive dependencies, bundled assets, static linkage or installers. Those require separate inventories, provenance and license review.

## 1. SBOM Tooling Assessment: Native `sealed-sbom-gen` vs Syft

Sealed V3 preserves the zero-Python native C++23 CycloneDX 1.5 generator (`native/tools/sbom_gen.cpp`, `sealed-sbom-gen`) and evaluates maintained standalone SBOM tooling (`anchore/syft`):

| Criterion | `sealed-sbom-gen` (C++23 native) | `anchore/syft` (standalone Go CLI) |
|---|---|---|
| Zero-Python / cross-platform CI parity | Runs identically on Linux, macOS, and Windows MSVC as part of `ctest` (`sbom-generator-verify`) with zero external binary download | Requires downloading/pinning external Go release binary per runner OS |
| Source-pin fidelity | Parses exact `.github/workflows/test.yml` Git SHAs (OpenSSL 3.5.10, SQLCipher 4.21.0, ProVerif 2.05 SHA-256), `native/research/tink_helper/CMakeLists.txt` SHA-256, `CMakeCache.txt` configured versions, and both `Cargo.lock` files (OpenMLS + Winterfell) | Excels at scanning finished filesystem layers, OCI images, Android APKs, and OS package databases, but does not automatically extract custom CMake/GitHub Actions SHA pins |
| License policy gate | Built-in fail-closed check rejecting `AGPL`, `GPL-2`, `GPL-3` on every `product` component | Requires separate policy engine (e.g., Grype / OPA / license scanner) |
| Role in Sealed V3 | Selected native manifests and a CTest license check | Complementary scan of finished installers and packages |

## 2. Actual Linked Binary Audit

A manifest parser alone does not prove binary isolation. Sealed V3 enforces dynamic-library auditing in both automated CI (`packaging-install-audit` via `native/tools/verify_packaging.sh` on Linux and macOS) and direct inspection of built artifacts.

### 2.1 Historical macOS arm64 sample (`otool -L build/native-v3/*`)

Verified on Apple M1, macOS 15.5 arm64, OpenSSL 3.6.2, SQLCipher 4.21.0 (statically linked), `libnghttp2` 1.69.0, `libnghttp3` 1.15.0, Qt 6.9.3:

| Binary | Linked Dynamic Libraries | Prohibited / Research Linkage |
|---|---|---|
| `sealed-cli` | `Security.framework`, `CoreFoundation.framework`, `libSystem.B.dylib`, `libc++.1.dylib`, `libssl.3.dylib`, `libcrypto.3.dylib`, `libnghttp2.14.dylib`, `libnghttp3.9.dylib` | **NONE** (0 Python, 0 Rust/OpenMLS, 0 Winterfell, 0 libopus, 0 Tink/BoringSSL, 0 AGPL) |
| `sealed-desktop` | Same as `sealed-cli` + dynamically linked `QtWidgets`, `QtGui`, `QtCore` (`LGPL-3.0-only`) and macOS GUI frameworks (`AppKit`, `Metal`, `OpenGL`, `ImageIO`, `IOKit`, `DiskArbitration`, `UniformTypeIdentifiers`) | **NONE** (dynamic Qt6 linkage satisfies LGPL-3.0-only relinking requirements) |
| `sealed-mailbox-node`, `sealed-authority-node`, `sealed-witness-node` | `libSystem.B.dylib`, `libc++.1.dylib`, `libssl.3.dylib`, `libcrypto.3.dylib`, `libnghttp2.14.dylib`, `libnghttp3.9.dylib` | **NONE** |

### 2.2 Linux x86_64 CI Product Binaries (`packaging-install-audit`)

The [packaging check](../../native/tools/verify_packaging.sh) stages selected binaries, searches their dynamic dependency listings for `libpython`, `sealed_mls_trial`, `libsframe` and `tink`, writes SHA-256 hashes and removes its temporary staging directory. It permits Opus. A successful run alone does not establish the full dependency set.

### 2.3 Android arm64-v8a APK (`android-apk-build` CI job)

- Verified APK artifact: `app-debug.apk` (~17 MiB) containing `lib/arm64-v8a/libsealed-mobile-jni.so` (9,104,512 B), statically linking pinned OpenSSL 3.5.10 (`android-arm64`, API 26), SQLCipher 4.21.0, and the full C++23 `sealed-mobile` + `sealed-client` + `sealed-direct-session` + `sealed-vault` + `sealed-streaming-files` + `sealed-crypto` stack with zero Python, zero Rust, and zero AGPL code.

## 3. Native component catalog

The historical example contains 296 entries. With the same pins and a media-enabled desktop, Opus moves into the product count, increasing that count from six to seven without adding another component.

| Component | Scope | Pin / Version | License | Linkage / Boundary |
|---|---|---|---|---|
| `openssl` | `required` | `3.5.10` (`938b2b47eb2a7c2d12fd0f23aa14b560249883ca`) | `Apache-2.0` | Static in CI/Android; pure-PQ ML-KEM-768, ML-DSA-65, SLH-DSA-SHAKE-192s, TLS 1.3, QUIC, AES-256-GCM, HKDF, Argon2id |
| `sqlcipher` | `required` | `4.21.0` (`367f8d64f4252a7c1dd478a56ebe4b31c66b1867`) | `BSD-3-Clause` | Static amalgamation built without Python (`native/tools/sqlcipher_amalgamation.sh`) |
| `nghttp2` | `optional` | System pkg-config (`1.69.0` macOS / Ubuntu apt) | `MIT` | POSIX HTTP/2 framing (`sealed-http2`) |
| `nghttp3` | `optional` | System pkg-config (`1.15.0` macOS / Ubuntu apt) | `MIT` | POSIX HTTP/3 framing (`sealed-http3`) |
| `qt6-widgets` | `optional` | System Qt 6 (`6.9.3` macOS) | `LGPL-3.0-only` | **Dynamically linked** into `sealed-desktop` only |
| `tink-cc` | `optional` | `v2.4.0` (SHA-256 pinned in `tink_helper/CMakeLists.txt`) | `Apache-2.0` | Separate process-isolated helper (`sealed-tink-stream-helper`), built against OpenSSL (zero BoringSSL) |
| `libopus` | profile-dependent | Configured version if enabled and detected | `BSD-3-Clause` | Native preview or isolated media library, as detailed above |
| `proverif` | `excluded` | `2.05` (SHA-256 `4871f53c...9ceabc4`) | `GPL-2.0-or-later` | CI formal verification tool only; never linked or shipped |
| `openmls` crates (250) | `excluded` | Locked `native/research/openmls/Cargo.lock` | Per-crate review required, including [HPKE dependencies](../v2/GROUP_GATE.md) | Isolated `SEALED_RESEARCH_MLS=ON` trial |
| `winterfell` crates (38) | `excluded` | Locked `native/research/pq_zk_admission/Cargo.lock` (`winterfell 0.13.1`) | `MIT` / `Apache-2.0` | Isolated `cargo` crate only; never built by CMake or linked into product |

## 4. Honest Inventory of External Classical Trust Dependencies

Per Sealed V3 cryptographic policy, Sealed's own communication, storage, directory, update verification, and session layers enforce pure-PQ cryptography with zero classical fallback. The following **external** ecosystem trust boundaries remain outside Sealed's cryptographic control and are explicitly documented so no false "100% quantum-immune supply chain" claim is made:

1. **Operating system & app-store code signing:** Apple Developer ID / App Store notarization, Google Play APK signing, and Microsoft Authenticode currently rely on classical RSA/ECDSA root CAs controlled by OS vendors. Sealed's 4-role PQ TUF verifier (`SLUR2` `SLH-DSA-SHAKE-192s` + `ML-DSA-65`) provides an independent pure-PQ authenticity layer on top of OS packaging once owner offline keys are provisioned.
2. **Build-time package fetchers:** GitHub HTTPS, Homebrew, Ubuntu `apt`, crates.io, and Maven/Gradle use standard WebPKI TLS during CI/developer builds. Mitigated by pinning exact Git commit SHAs and SHA-256 hashes (OpenSSL, SQLCipher, Tink, ProVerif, `Cargo.lock`) verified before compilation.
3. **Platform hardware keystores:** Apple Secure Enclave and Android StrongBox currently execute classical ECC hardware attestation internally; Sealed binds local vault unlocking via pure-symmetric Argon2id (`>= 64 MiB, t=3, p=4`) + SLWK v2 `AES-256-GCM` without delegating end-to-end messaging keys to classical hardware curves.
