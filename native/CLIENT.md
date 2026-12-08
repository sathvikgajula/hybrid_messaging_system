# Shared client core (V2-10)

`sealed-client` is the single application service used by `sealed-cli` and the optional Qt 6 `sealed-desktop` shell. It wraps the encrypted SQLCipher vaults (`active.db` and `history.db`), local account/device identifiers, contact trust markers, import provenance, opaque outbox/inbox persistence, and honest protocol availability reporting.

**Not messaging.** Direct-session gate D and MLS gate G remain blocked. `can_send_direct()` and `can_send_group()` always return false. The UI must not present fabricated sessions or silent V1 fallback. Outbox entries are durable opaque bytes for offline retry exercises, not authenticated protocol ciphertext.

**Key protection & encrypted metadata.** Operational accounts use `Core::create_with_passphrase` / `open_with_passphrase` with SLWK v2 Argon2id key wrapping (`>=64 MiB / t=3 / p=4`, authenticated header AAD; no runtime weak-KDF env overrides). Account metadata, contact graph, trust markers, and import provenance live inside the encrypted SQLCipher `active.db` (schema v3), not in plaintext `account.bin` or `.contact` files, and require an unlocked session. Legacy raw `keys/active.key` / `keys/history.key` directories are refused on open. CLI reads passphrases from TTY (echo off), stdin, or fd (never argv); desktop prompts via masked password dialog and defaults to the native private app-data directory.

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

`SEALED_DESKTOP` is optional and off by default on Linux/Windows CI. macOS native CI enables it and runs `desktop-offscreen-smoke` (`sealed-desktop --smoke --passphrase-stdin` with `QT_QPA_PLATFORM=offscreen`). `cli-passphrase-smoke` exercises passphrase create/open/lock/unlock/contacts/backup/import on all POSIX vault builds using production Argon2id parameters.

**Offline history backup & import.** `backup_history(dest, backup_passphrase)` stages into an exclusive private directory, checkpoints a standalone `history-backup.db`, wraps the random 256-bit backup key + `history-backup.db` SHA-256 commitment + backup ID under `backup_passphrase` in `backup.wrap` (SLWK v2), and atomically publishes `dest` without clobbering existing paths. No raw `backup.key` is ever written. `import_offline_history` refuses legacy `backup.key` archives, verifies the wrapper and SHA-256 commitment before opening, and executes a crash-recoverable 3-phase state machine (Phase 1 atomically journals the pending import and resets all contacts to `unverified` in `active.db` before Phase 2 imports history rows into `history.db`, then Phase 3 commits provenance). No sessions are restored (gates D/G remain blocked).

Keep [V2-10](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) open until full CLI/desktop feature parity and authorized linking acceptance are complete.
