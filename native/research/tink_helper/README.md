# Tink Streaming AEAD helper (research)

Process-isolated probe for **tink-cc v2.4.0** with **`TINK_USE_SYSTEM_OPENSSL=ON`**.

## Local evidence (2026-12-07, Apple M1, OpenSSL 3.6.2)

- Configured and linked `Aes256GcmHkdf1MB` key generation + StreamingAead primitive.
- Runtime linked `/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib`.
- **No BoringSSL dylib** in `otool -L`.
- Undefined symbols include `EVP_*` from system OpenSSL.

This does **not** pin Tink into product CI (FetchContent of abseil/protobuf remains large). It demonstrates that the preferred Streaming AEAD format can use OpenSSL instead of BoringSSL when built as a separate helper.

```sh
cmake -S native -B build/native-tink -DSEALED_RESEARCH_TINK=ON \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DOPENSSL_ROOT_DIR="$(brew --prefix openssl@3)"
cmake --build build/native-tink --target sealed-tink-stream-helper
ctest --test-dir build/native-tink -R research-tink-openssl-helper --output-on-failure
```

Keep [V2-09](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77) open until product CI pins the helper, streaming file integration, and 4 GiB soak are complete.
