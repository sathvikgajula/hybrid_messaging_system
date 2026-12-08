# Shared client core (V2-10)

`sealed-client` is the single application service used by `sealed-cli` and the optional Qt 6 `sealed-desktop` shell. It wraps the development vault, local account/device identifiers, contact trust markers, opaque outbox/inbox persistence and honest protocol availability reporting.

**Not messaging.** Direct-session gate D and MLS gate G remain blocked. `can_send_direct()` and `can_send_group()` always return false. The UI must not present fabricated sessions or silent V1 fallback. Outbox entries are durable opaque bytes for offline retry exercises, not authenticated protocol ciphertext.

**Key protection.** Prefer `Core::create_with_passphrase` / `open_with_passphrase` (Argon2id wrap via `sealed-platform`, lock clears in-memory keys). Legacy development-file keys (`development-file-keys-v1`) remain for older harness paths only and are not acceptable as final application key protection. Mobile Keychain/Keystore shells remain V2-11.

**Build (POSIX vault required):**

```sh
cmake -S native -B build/native-client -DCMAKE_BUILD_TYPE=Release \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_DESKTOP=ON \
  -DCMAKE_PREFIX_PATH="$(brew --prefix qt)" \
  -DPython3_EXECUTABLE="$PWD/.venv-pqc/bin/python" \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build/native-client
ctest --test-dir build/native-client -R 'shared-client-core|cli-passphrase-smoke|desktop-offscreen-smoke|vault-restarts' --output-on-failure
```

`SEALED_DESKTOP` is optional and off by default on Linux/Windows CI. macOS native CI enables it and runs `desktop-offscreen-smoke` (`sealed-desktop --smoke` with `QT_QPA_PLATFORM=offscreen`). `cli-passphrase-smoke` exercises passphrase create/lock/unlock on all POSIX vault builds.

**Offline history import.** `backup_history` writes `history-backup.db` plus `backup.key`. `import_offline_history` validates the history-only gate, imports idempotent history rows, writes `import-fresh-trust.marker`, and resets all contacts to `unverified`. No sessions are restored (gates D/G remain blocked).

Keep [V2-10](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) open until full CLI/desktop feature parity and authorized linking acceptance are complete.
