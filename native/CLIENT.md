# Shared client core (V2-10)

`sealed-client` is the single application service used by `sealed-cli` and the optional Qt 6 `sealed-desktop` shell. It wraps the development vault, local account/device identifiers, contact trust markers, opaque outbox/inbox persistence and honest protocol availability reporting.

**Not messaging.** Direct-session gate D and MLS gate G remain blocked. `can_send_direct()` and `can_send_group()` always return false. The UI must not present fabricated sessions or silent V1 fallback. Outbox entries are durable opaque bytes for offline retry exercises, not authenticated protocol ciphertext.

**Key protection.** Development builds store independent 32-byte vault keys under `keys/` with marker `development-file-keys-v1`. This is not OS keychain wrapping; platform vault adapters remain V2-11.

**Build (POSIX vault required):**

```sh
cmake -S native -B build/native-client -DCMAKE_BUILD_TYPE=Release \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_DESKTOP=ON \
  -DCMAKE_PREFIX_PATH="$(brew --prefix qt)" \
  -DPython3_EXECUTABLE="$PWD/.venv-pqc/bin/python" \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build/native-client
ctest --test-dir build/native-client -R 'shared-client-core|vault-restarts' --output-on-failure
```

`SEALED_DESKTOP` is optional and off by default so Linux/Windows CI without Qt stays green. Local macOS desktop verification uses Homebrew Qt 6.

Keep [V2-10](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) open until CLI/desktop parity, offline history import with fresh trust/sessions, and authorized linking acceptance are complete.
