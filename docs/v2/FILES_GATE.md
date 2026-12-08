# Files and shards (V2-09) — format gate and research harness

## Preferred streaming format

Candidate: Tink C++ Streaming AEAD **`AES256_GCM_HKDF_1MB`**
([Streaming AEAD](https://developers.google.com/tink/streaming-aead),
[AES-GCM-HKDF](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming)).

Evaluated maintained package: [tink-cc](https://github.com/tink-crypto/tink-cc) **v2.4.0**
(CMake `tink::static`, option `TINK_USE_SYSTEM_OPENSSL`).

| Requirement | Finding |
|---|---|
| Exact reviewed wire format | Yes — Tink Streaming AEAD segments, nOAE properties, location-bound segments |
| C++ API | `StreamingAead` encrypting/decrypting streams |
| License | Apache-2.0 |
| Crypto backend (default) | BoringSSL via FetchContent when `TINK_USE_SYSTEM_OPENSSL=OFF` |
| Crypto backend (isolated) | **OpenSSL 3.x via `TINK_USE_SYSTEM_OPENSSL=ON`** — verified locally |
| Coexistence | Helper built as a **separate executable** (`sealed-tink-stream-helper`); not linked into `sealed-crypto` / client |
| Packaging | Still FetchContent of abseil + protobuf; too heavy for default CI — opt-in `SEALED_RESEARCH_TINK` |

### Isolation evidence (local)

Host: Apple M1, macOS 15.5, OpenSSL 3.6.2 Homebrew. Built `native/research/tink_helper` with `SEALED_RESEARCH_TINK=ON` / `TINK_USE_SYSTEM_OPENSSL=ON`.

- Probe printed `tink-openssl-probe-ok template=Aes256GcmHkdf1MB openssl_header=OpenSSL 3.6.2 …`
- `otool -L` showed `libcrypto.3.dylib` and **no BoringSSL**
- Undefined symbols included OpenSSL `EVP_*` entry points

**Remaining before production pin:** enable/reproducible CI job for the helper, integrate streaming encrypt/decrypt into the file pipeline (bounded memory), 4 GiB interrupted transfer soak, and explicit owner approval of the FetchContent dependency budget. Process isolation is the intended boundary if product binaries must keep a single OpenSSL EVP provider.

Do **not** treat the research segmented-GCM profile below as Tink-compatible or as satisfying COR-11 / #77 complete acceptance.

## Research-only development profile

`SEALED_RESEARCH_FILES` builds an isolated harness (`sealed-files`, `files-shards` CTest). It is not linked into client/node product targets.

Properties of this harness (not a release format):

- AES-256-GCM segments via the existing OpenSSL EVP provider; HKDF-SHA-384 with a **per-seal random context** (no deterministic reseal of the same key/id/index).
- Plaintext capped at `crypto::record_limit` (16 MiB) so shard AEAD stays within the primitive bound. **4 GiB is blocked** until a reviewed streaming dependency is pinned in CI.
- `ready` is written only after ciphertext + manifest are durable; incomplete directories refuse reseal.
- Plaintext export stages under an exclusive temp path and publishes only after full authentication; failed opens must not replace an existing destination.
- 3-of-5 GF(2^8) systematic shards with authenticated shard wrappers; availability only. Handwritten codec remains research-only pending a maintained erasure library evaluation.

Keep [V2-09](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77), [COR-42](https://github.com/sathvikgajula/hybrid_messaging_system/issues/42) and [COR-44](https://github.com/sathvikgajula/hybrid_messaging_system/issues/44) open.
