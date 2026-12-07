# Files and shards (V2-09) — format gate and research harness

## Preferred streaming format (blocked for production pin)

Candidate: Tink C++ Streaming AEAD **`AES256_GCM_HKDF_1MB`**
([Streaming AEAD](https://developers.google.com/tink/streaming-aead),
[AES-GCM-HKDF](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming)).

Evaluated maintained package: [tink-cc](https://github.com/tink-crypto/tink-cc)
(latest setup docs reference v2.7.0+; CMake `tink::static`).

| Requirement | Finding |
|---|---|
| Exact reviewed wire format | Yes — Tink Streaming AEAD segments, nOAE properties, location-bound segments |
| C++ API | `StreamingAead` encrypting/decrypting streams |
| License | Apache-2.0 |
| Crypto backend | **BoringSSL** (tink-cc ≥2.4 pins BoringSSL; not our OpenSSL ≥3.5 static EVP CI) |
| Coexistence | Second TLS/crypto stack risks symbol/provider conflicts with pinned `libcrypto`/`libssl` |
| Packaging | FetchContent pulls protobuf + abseil + BoringSSL — incompatible with the current cache key / static-OpenSSL workflow without a separate authorized dependency decision |

**Blocker:** no production pin of Tink (or equivalent) under the approved OpenSSL-native dependency policy. Resolving it requires an explicit owner decision to (a) authorize BoringSSL alongside or instead of OpenSSL for file crypto only, with symbol isolation and CI budget, or (b) select another reviewed streaming AEAD that builds against OpenSSL 3.5+.

Do **not** treat the research profile below as Tink-compatible or as satisfying COR-11 / #77 complete acceptance.

## Research-only development profile

`SEALED_RESEARCH_FILES` builds an isolated harness (`sealed-files`, `files-shards` CTest). It is not linked into client/node product targets.

Properties of this harness (not a release format):

- AES-256-GCM segments via the existing OpenSSL EVP provider; HKDF-SHA-384 with a **per-seal random context** (no deterministic reseal of the same key/id/index).
- Plaintext capped at `crypto::record_limit` (16 MiB) so shard AEAD stays within the primitive bound. **4 GiB is blocked** until a reviewed streaming dependency exists.
- `ready` is written only after ciphertext + manifest are durable; incomplete directories refuse reseal.
- Plaintext export stages under an exclusive temp path and publishes only after full authentication; failed opens must not replace an existing destination.
- 3-of-5 GF(2^8) systematic shards with authenticated shard wrappers; availability only. Handwritten codec remains research-only pending a maintained erasure library evaluation.

Keep [V2-09](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77), [COR-42](https://github.com/sathvikgajula/hybrid_messaging_system/issues/42) and [COR-44](https://github.com/sathvikgajula/hybrid_messaging_system/issues/44) open.
