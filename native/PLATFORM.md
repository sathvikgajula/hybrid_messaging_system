# Platform key protection (V2-11)

`sealed-platform` wraps vault and backup key material and defines lock/restore boundaries for desktop and mobile shells.

**Passphrase wrap (SLWK v2, POSIX CI).** Argon2id (OpenSSL KDF) derives a 32-byte wrapping key and AES-256-GCM seals keys with the complete 36-byte versioned header (`magic`, `version=2`, `ProtectorKind`, `kdf_alg`, `WrapPurpose`, `mem_kib`, `iterations`, `lanes`, `salt`) authenticated as AAD. Production policy enforces `mem_kib >= 65536` (64 MiB), `iterations >= 3`, `lanes >= 1` (default 4) and caps untrusted headers (`<= 512 MiB`, `<= 16` iterations/lanes) before allocation. Runtime environment KDF downgrade overrides (`SEALED_PLATFORM_FAST_KDF`) are removed from product code.

**macOS Keychain (optional).** When `SEALED_MACOS_KEYCHAIN=ON` (default on Apple), a random wrapping key is stored as a generic password (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and the SLWK v2 sealed blob remains file-local. Not claimed as Secure Enclave or hardware-backed PQ.

**Lock session.** `Session` holds unwrapped keys only while unlocked; `lock()` cleanses them. Locked access throws `LockedError`.

**Restore.** `assert_history_backup_only` requires `history-backup.db` from `Vault::backup_history` and refuses symlinks, `active.db` / outbox paths, and legacy unwrapped `backup.key` files. Active ratchets are never restored (none exist in V2 client mode yet); restore must force fresh sessions when a protocol is later activated.

**Opaque wakeups.** Token-only encoding; no account, device, peer or key bytes.

**Mobile foundations.** Thread-safe, exception-contained C ABI (`sealed-mobile`, `mobile-abi` CTest) provisions and unwraps SLWK v2 blobs strictly inside native code — raw vault keys never cross the C ABI boundary. Swift Keychain/lifecycle/opaque-wake sketches and Kotlin Keystore/lifecycle/opaque-wake sketches live under `native/mobile/`. No Secure Enclave / StrongBox claims; no device battery measurements in CI. See [mobile/README.md](mobile/README.md).

**Still open.** Full iOS/Android app packaging, hardware-backed verification on devices, AFU exposure matrix, battery/background measurements. Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open.
