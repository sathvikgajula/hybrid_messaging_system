# Native iOS & Android Applications (V2-11)

The SwiftUI and Android previews use the same native client and encrypted P0 vault (schema 11). The mobile ABI does not export vault or signing keys. Platform hardware wrapping is a separate qualification.

| Component | Path | Status & Verified Evidence |
|---|---|---|
| C ABI | `include/sealed_mobile_abi.h`, `src/mobile_abi.cpp` | `mobile-abi` covers encrypted storage, device lifecycle, history, files and direct-message buffer bounds. Host tests do not attest mobile hardware. |
| SwiftUI | `ios/SealedMobile`, `ios/SealedMobileSmoke` | The main actor locks the native vault synchronously on inactive and background transitions. The host smoke uses synthetic accounts, disables permission and network observation, checks redaction and requires explicit unlock. Rendered drafts and app-switch snapshots still require device observation. |
| Android | `android/app`, `android/src/main` | The offline app requests network state only. The [#191 CI build](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52490548306/job/162387315816) assembled a debug arm64 APK. Device launch and restoration remain unverified. |

## Build & verify iOS SwiftPM locally (macOS)

```bash
cmake -S native -B build/mobile-rel -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)" \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep"
cmake --build build/mobile-rel --target sealed-mobile -j8
swift build --package-path native/mobile/ios \
  -Xcc "-I$PWD/native/mobile/include" \
  -Xlinker -L"$PWD/build/mobile-rel" \
  -Xlinker -lsealed-mobile -Xlinker -lsealed-client -Xlinker -lsealed-direct-session -Xlinker -lsealed-vault \
  -Xlinker -lsealed-platform -Xlinker -lsealed-recovery -Xlinker -lsealed-streaming-files \
  -Xlinker -lsealed-crypto -Xlinker -lsealed-sqlcipher \
  -Xlinker -L"$(brew --prefix openssl@3)/lib" -Xlinker -lcrypto -Xlinker -lc++ \
  -Xlinker -framework -Xlinker Security -Xlinker -framework -Xlinker CoreFoundation
smoke_root="$(mktemp -d)"
native/mobile/ios/.build/debug/SealedMobileSmoke "$smoke_root"
```

The smoke fixture uses a private UUID directory and resolves its physical path before creating any account. On macOS, Foundation can shorten `/private/var` to the `/var` symlink even after URL resolution. The vault refuses that alias. Keep the production no-follow policy. The [arm64 host procedure](../bench/2026-12-29/swift-host.sh) checks the same 30 assertions under the project build directory and the system temporary directory. These are two runs of one suite.

## Honest verification limits (open hardware prerequisites)

- CI compiles for the generic iOS Simulator SDK. Real simulator launch, Secure Enclave and Keychain behavior, store signing and background delivery need separate evidence.
- A debug APK does not test StrongBox, device transfer restrictions, background lock, battery or memory pressure. Test these on supported devices.
- Direct and group messaging send controls remain disabled while Gates D and G stay closed.

Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open. It inherits the platform obligations of retired COR-52.
