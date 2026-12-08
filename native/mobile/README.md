# Native iOS & Android Applications (V2-11)

Buildable native SwiftUI (iOS/macOS) and Kotlin/Jetpack Compose (Android) applications over the zero-key-export `sealed-mobile` C ABI (`sealed_mobile_abi.h` -> `sealed-client` + `sealed-streaming-files` + SQLCipher v6 + OpenSSL 3.5+ ML-KEM-768/ML-DSA-65).

| Component | Path | Status & Verified Evidence |
|---|---|---|
| C ABI | `include/sealed_mobile_abi.h`, `src/mobile_abi.cpp` | Verified on Linux & macOS CI (`mobile-abi` CTest, 29/29 assertions): SLWK v2 key wrapping, SQLCipher v6 vault create/lock/unlock, contacts, PoP device linking (`SLRQ1`/`SLCR1`), revocation, encrypted privacy settings, history backup/import, and streaming files (`NoClobber`). Zero raw vault or ML-DSA private keys cross the C ABI. |
| iOS SwiftUI App & SwiftPM | `ios/Package.swift`, `ios/SealedMobile/`, `ios/SealedApp/`, `ios/SealedMobileSmoke/` | **Built and executed** via Apple Swift 6.1.2 (`swift build` + `SealedMobileSmoke`, 15/15 assertions linked directly against `libsealed-mobile.a`, `libsealed-client.a`, `libsealed-streaming-files.a`, `libsealed-sqlcipher.a`, `libcrypto`): auto-lock on resign-active (`AppLifecycle`), contacts, PoP device linking/revocation, privacy settings, backup/import fresh-trust reset, 3-of-5 RS file repair/open (`NoClobber`), opaque push wakeup, and disabled Send controls while Gates D & G stay closed. |
| Android Gradle / NDK / Compose | `android/settings.gradle.kts`, `android/build.gradle.kts`, `android/app/build.gradle.kts`, `android/CMakeLists.txt`, `android/src/main/cpp/sealed_mobile_jni.cpp`, `android/src/main/java/app/sealed/mobile/` | Complete Gradle + NDK CMake + JNI + Jetpack Compose app (`FLAG_SECURE`, `android:allowBackup="false"`, `ProcessLifecycleOwner` background lock, `ConnectivityManager` offline banner, `KeystoreProtector`, `NativeVaultClient`, `MainActivity`). **Not compiled to APK locally** because Android SDK/NDK/Gradle are not installed on this workstation. |

## Build & verify iOS SwiftPM locally (macOS)

```bash
cmake -S native -B build/mobile-rel -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep"
cmake --build build/mobile-rel --target sealed-mobile -j8
swift build --package-path native/mobile/ios \
  -Xlinker -L"$PWD/build/mobile-rel" \
  -Xlinker -lsealed-mobile -Xlinker -lsealed-client -Xlinker -lsealed-vault \
  -Xlinker -lsealed-platform -Xlinker -lsealed-recovery -Xlinker -lsealed-streaming-files \
  -Xlinker -lsealed-crypto -Xlinker -lsealed-sqlcipher \
  -Xlinker -L"$(brew --prefix openssl@3)/lib" -Xlinker -lcrypto -Xlinker -lc++ \
  -Xlinker -framework -Xlinker Security -Xlinker -framework -Xlinker CoreFoundation
native/mobile/ios/.build/debug/SealedMobileSmoke
```

## Honest verification limits (open hardware prerequisites)

- Physical iOS Secure Enclave / Keychain hardware behavior, iOS Simulator / App Store signing, and APNs background wakeup are **unverified** (require physical iOS hardware and full Xcode).
- Android APK compilation, NDK cross-compilation of OpenSSL 3.5+/SQLCipher, Android StrongBox/TEE hardware behavior, and physical battery/memory-pressure telemetry are **unverified** (require Android SDK/NDK/Gradle and physical Android hardware).
- Direct and group messaging send controls remain disabled while Gates D and G stay closed.

Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) and [COR-52](https://github.com/sathvikgajula/hybrid_messaging_system/issues/52) open.
