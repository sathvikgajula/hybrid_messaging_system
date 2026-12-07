# Transactional storage (POSIX development component)

`sealed-vault` stores opaque protocol records, **not** a ratchet. No client or network mode invokes it. `Vault::create` requires a new private directory below a trusted physical parent and independent random 32-byte active/history keys. Reopen never creates a missing database or selects plaintext SQLite. Creation interrupted between databases leaves an incomplete directory rather than replacing it. The caller must handle unlock, wrapping, retention and recovery; supplying a password as a raw key is invalid. No automatic backup or live import.

The optional build uses [SQLCipher Community 4.21.0](https://github.com/sqlcipher/sqlcipher/tree/367f8d64f4252a7c1dd478a56ebe4b31c66b1867) and the existing OpenSSL dependency, not system SQLite. Its [BSD-style license](https://github.com/sqlcipher/sqlcipher/blob/367f8d64f4252a7c1dd478a56ebe4b31c66b1867/LICENSE.md) requires retained notices at redistribution; the generator copies the notice alongside the amalgamation. This is not a change to the Sealed license or a shipping approval. With Python 3.12, a C toolchain, make and Tcl:

```sh
mkdir -p build
gh api repos/sqlcipher/sqlcipher/tarball/367f8d64f4252a7c1dd478a56ebe4b31c66b1867 > build/sqlcipher-4.21.0.tgz
.venv-pqc/bin/python native/tools/sqlcipher_amalgamation.py build/sqlcipher-4.21.0.tgz build/vault-dep
cmake -S native -B build/native-vault -DCMAKE_BUILD_TYPE=Release \
  -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" -DPython3_EXECUTABLE="$PWD/.venv-pqc/bin/python"
cmake --build build/native-vault
ctest --test-dir build/native-vault --no-tests=error --output-on-failure
```

The archive hash must match before generation. Add the normal `OPENSSL_ROOT_DIR` hint on macOS. No Python linkage in the library. Windows private-directory and platform unlock adapters remain separate acceptance; no permissive substitute.

**Outgoing:** commit the expected stream revision, next state and exact ciphertext in one `BEGIN IMMEDIATE` transaction. On uncertain completion enumerate the outbox and resend those bytes. A verified delivery confirmation replaces the queue entry with a durable ID tombstone. No retry resealing or silent queue eviction.

**Incoming:** the caller must already have authenticated the wire record. Commit the next state, operation ID, stream, wire digest and encrypted history handoff in the active vault. Then insert or verify the exact row in the history vault. Only after that commit, clear the active handoff payload and persist ACK eligibility. `complete_received()` success is the receipt boundary; it is safe to repeat after either commit or a lost ACK. Conflicting wire replays are rejected. Databases have separate role markers, a shared random pairing ID and explicit schema versions. Concurrent writers use a single lock order and revision checks. Neither two WAL commits nor multi-device updates are assumed atomic.

**Limits and recovery:** 1 MiB per record; default 1024 pending operations / 16 MiB per direction, hard configuration bounds and 65536 main-database pages per vault. On exhaustion fail without discarding pending state. Confirmed IDs are retained within that disk limit; there is no protocol-specific safe expiry policy yet. WAL size under a long reader, quotas across users, full operation/UI lifecycle and fair network scheduling need separate acceptance. The API does not claim all V1 COR-04 delivery requirements. Synchronous FULL and WAL are enabled. `_Exit` test boundaries establish process recovery, **not** power-failure or anti-rollback guarantees.

**Backup:** copy only history rows from a consistent read transaction into a new independently keyed encrypted snapshot with a distinct role. Its completion marker and rows commit together. Never substitute it for either live vault; an importer would need to validate that marker, verify trust separately and create fresh session state. No active-state restore, hardware erase or protection of an unlocked process is claimed. Encrypted-page/WAL observations, wrong-key/page-tamper tests and stock SQLite refusal are in `tests/vault_restarts.py`. Fault injection exists only in the synthetic CLI fixture.

Compare isolated warm appends (2 KiB stub, 1000–1099 existing operations) with the actual V1 warm keyfile writer using `.venv-pqc/bin/python native/bench/vault_compare.py build/native-vault/sealed-vault-fixture`. This compares persistence paths, not identical encodings or end-to-end messaging.
