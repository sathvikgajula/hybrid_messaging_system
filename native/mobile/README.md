# Mobile shells (V2-11 foundations)

Swift (iOS) and Kotlin (Android) adapters plus a C ABI over `sealed-platform`.

| Component | Path | Status |
|---|---|---|
| C ABI | `include/sealed_mobile_abi.h`, `src/mobile_abi.cpp` | Built in POSIX CI when vault is enabled (`mobile-abi` CTest) |
| iOS Keychain / lifecycle / opaque wake | `ios/SealedMobile/` | Source sketch; not hardware-verified in CI |
| Android Keystore / lifecycle / opaque wake | `android/.../mobile/` | Source sketch; not StrongBox-verified in CI |

**Honesty.** These shells do not activate messaging, restore ratchet keys, open sockets, or claim Secure Enclave / StrongBox evidence. Battery and background measurements require physical devices.

Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open until platform builds, device measurements, and full restore acceptance are complete.
