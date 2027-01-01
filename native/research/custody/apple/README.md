# Disposable macOS Keychain restart check

From the repository root on a disposable macOS runner, after building the pinned static OpenSSL provider, run

```sh
bash native/research/custody/apple/test.sh "$PWD/build/provider"
```

The test creates a mode 0700 directory in the system temporary area. Its only Keychain path is `fixture.keychain` under that directory. The same compiled helper runs in fresh processes, with user prompts disabled in each helper. The controller provides a random temporary unlock password over a pipe. No existing credential, login keychain, default keychain, search-list change, account setup, network or signing key is needed. The controller never receives the generated wrapping keys. The private item is deleted and its absence checked on success. The script also removes the test directory on exit.

The [product API](../../../src/platform.cpp) has no parameter for selecting a disposable store. This research helper therefore uses explicit file-based macOS Keychain references. These legacy APIs are deprecated. Their use is restricted to this test. The record encryption and decryption call the repository's [OpenSSL wrappers](../../../src/crypto.cpp). A 33-byte private item holds one generation byte and the corresponding random wrapping key. Separate 61-byte encrypted test rows use a fresh nonce, the generation as authenticated data and a fixed synthetic payload.

The controller requires a flushed checkpoint followed by SIGKILL in each of three writers. The first creates generation 1. The second stops after staging a candidate for generation 2, before publication. A new process must deny the future row and reopen generation 1. The third publishes a fresh generation 2 item. Further processes must open the new row, deny the old one, and open the new row again. Only a generation mismatch returns 41. Provider failures, authentication errors and missing data are failures. Each real reopening locks and unlocks the private store explicitly.

The separate Linux control runs with OpenSSL 3.5 headers, C++20, Bash and Node.

```sh
bash native/research/custody/apple/test.sh --public-model
```

This explicit control uses a plain marker and public deterministic test keys. It passed locally with all three process terminations, both version checks and cleanup. Apple SDK compilation and actual Keychain execution require the macOS command above. The Apple path cannot fall back to the public model.

The trial assumes one writer, an available test unlock input and an intact fresh Keychain. It tests process death while the OS and storage service remain up. It provides no monotonic hardware counter, joint rollback defense for the Keychain and rows, host power-loss durability, secure physical deletion, Secure Enclave attestation, MLS production integration or P1/P2 storage exception. No activation gate changes.

[Apple Keychain API](https://developer.apple.com/documentation/security/keychains) · [Apple implementation of private search-list policy](https://github.com/apple-oss-distributions/Security/blob/main/OSX/libsecurity_keychain/lib/StorageManager.cpp)
