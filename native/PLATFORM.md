# Platform key protection (V2-11)

`sealed-platform` wraps vault key material and defines lock/restore boundaries for desktop and future mobile shells.

**Passphrase wrap (POSIX CI).** Argon2id (OpenSSL KDF) derives a 32-byte wrapping key; AES-256-GCM seals `active||history`. Tests set `SEALED_PLATFORM_FAST_KDF=1` for reduced memcost; production default is 64 MiB / t=3 / p=4 lanes.

**macOS Keychain (optional).** When `SEALED_MACOS_KEYCHAIN=ON` (default on Apple), a random wrapping key is stored as a generic password (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) and the sealed blob remains file-local. Not claimed as Secure Enclave or hardware-backed PQ.

**Lock session.** `Session` holds unwrapped keys only while unlocked; `lock()` cleanses them. Locked access throws `LockedError`.

**Restore.** `assert_history_backup_only` requires `history-backup.db` from `Vault::backup_history` and refuses `active.db` / outbox paths. Active ratchets are never restored (none exist in V2 client mode yet); restore must force fresh sessions when a protocol is later activated.

**Opaque wakeups.** Token-only encoding; no account, device, peer or key bytes.

**Not in this package.** iOS Keychain/Secure Enclave Swift shell, Android Keystore Kotlin shell, battery/background measurements on devices, AFU exposure matrix. Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open.
