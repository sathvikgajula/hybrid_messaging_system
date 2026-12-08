# Mobile shells (V2-11 foundations)

Swift (iOS) and Kotlin (Android) adapters plus a C ABI over `sealed-platform`.

| Component | Path | Status |
|---|---|---|
| C ABI | `include/sealed_mobile_abi.h`, `src/mobile_abi.cpp` | Built in POSIX CI when vault is enabled (`mobile-abi` CTest); raw keys never cross ABI |
| iOS Swift Package | `ios/Package.swift`, `ios/CSealedMobile/`, `ios/SealedMobile/` | Compiles via SwiftPM against `sealed_mobile_abi.h`; hardware Secure Enclave & iOS device tests open |
| Android JNI / Kotlin | `android/CMakeLists.txt`, `android/src/main/cpp/sealed_mobile_jni.cpp`, `android/src/main/java/.../NativeSession.kt` | JNI/Kotlin bridge over C ABI; Android NDK/StrongBox/device battery measurements open |

**Honesty.** These shells do not activate messaging, restore ratchet keys, open sockets, or claim Secure Enclave / StrongBox evidence. Battery and background measurements require physical devices.

Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open until platform builds, device measurements, and full restore acceptance are complete.
