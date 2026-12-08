# Files and shards (V2-09) — format gate, streaming engine and 4 GiB soak

## Reviewed streaming format: Tink `AES256_GCM_HKDF_1MB`

Target wire format: Google Tink Streaming AEAD **`AES256_GCM_HKDF_1MB`**
([Streaming AEAD](https://developers.google.com/tink/streaming-aead),
[AES-GCM-HKDF](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming)).

### Tink C++ dependency & OpenSSL/BoringSSL coexistence analysis

- Evaluated pinned release: [tink-cc](https://github.com/tink-crypto/tink-cc) **v2.4.0** (`SHA256=06c4d49b0b1357f0b8c3abc77a7d920130dc868e4597d432a9ce1cda4f65e382`, Apache-2.0) with `TINK_USE_SYSTEM_OPENSSL=ON`.
- Upstream Tink C++ **v3.0.0** removed OpenSSL backend support and mandates BoringSSL. Linking BoringSSL and OpenSSL 3.5+ into the same address space risks symbol collisions and undefined behavior.
- **Process-isolation boundary (`sealed-tink-stream-helper`)**: `native/research/tink_helper/probe.cpp` builds a standalone helper executable supporting `probe`, `encrypt <in> <out>`, and `decrypt <in> <out>`. The 32-byte key (`ikm`) and associated data are passed **strictly over an anonymous `STDIN_FILENO` pipe** (`"STNK" || v1 || ikm(32) || be32(aad_len) || aad`) — never via command-line arguments, environment variables, or disk files. Both `O_NOFOLLOW` symlink checks and strict trailing-byte rejection after the final Tink segment are enforced. During single-pass streaming, the helper hashes the exact consumed/written plaintext bytes and emits a 53-byte `"STNR"` v1 digest report on `STDOUT_FILENO` (`plain_bytes || plain_sha256 || ct_bytes`), eliminating encrypt TOCTOU between source hashing and Tink encryption.
- Because the helper runs in an isolated process, it remains safe regardless of whether Tink is compiled against system OpenSSL (`v2.4.0`) or BoringSSL (`v3.0.0`), while keeping `sealed-crypto` strictly on OpenSSL 3.5+ EVP.
- **Reproducible CI verification**: `.github/workflows/test.yml` builds and caches the pinned `tink-cc` v2.4.0 `sealed-tink-stream-helper` against static OpenSSL 3.5.10 on Ubuntu 24.04, runs `probe`, and exports `SEALED_TINK_HELPER_BIN` so `streaming-files-engine` verifies bidirectional Tink C++ interoperability on every PR and `main` commit.

## Bounded-memory streaming & striped 3-of-5 Reed-Solomon engine (`sealed-streaming-files`)

Implemented in `native/include/sealed/streaming_files.hpp` and `native/src/streaming_files.cpp` (CTest `streaming-files-engine`, soak binary `sealed-files-4gib-soak`):

- **Hard 4 GiB plaintext ceiling**: `kMaxPlaintextBytes = 4,294,967,296` bytes exact; `4 GiB + 1` is rejected before I/O.
- **Exact Tink `AES256_GCM_HKDF_1MB` wire format**:
  - 40-byte header (`[0x28] || 32B random salt || 7B random nonce prefix`), `HKDF-SHA256(ikm, salt, aad, 32)`, 1 MiB ciphertext segments (`1,048,520` B first-segment plaintext, `1,048,560` B subsequent segments), 12-byte nonce (`prefix || be32(seg) || last_flag`), AES-256-GCM 16-byte tags, and strict trailing-byte rejection.
  - Supports both `StreamBackend::TinkHelperProcess` (invoking `sealed-tink-stream-helper` via `pipe`/`fork`/`execv` without shell) and `StreamBackend::OpenSSLStreaming` (portable OpenSSL 3.5+ EVP streaming on POSIX and Windows).
  - **Bidirectional cross-interoperability verified** against Google's `tink-cc` v2.4.0 (`SEALED_TINK_HELPER_BIN=... sealed-streaming-files-test`): empty, 1 B, exact segment boundaries (`1,048,520` B, `1,048,521` B, 2-segment boundary), multi-segment, and trailing-byte rejection pass identically in both directions (`tink-helper-bidirectional-interop-ok`).
- **Bounded-memory striped 3-of-5 GF(2^8) Reed-Solomon**:
  - Operates in O(1) memory (`256 KiB` per shard per stripe = `768 KiB` ciphertext stripe) over the already-authenticated Tink ciphertext (eliminating redundant double encryption and the legacy 16 MiB AEAD cap).
  - All 10 `C(5,3)` shard subsets reconstruct identically; `repair_missing_shards` regenerates lost shards in bounded streaming memory and verifies SHA-256 digests against the HMAC-SHA384-authenticated manifest.
- **Interrupted-transfer resume, encrypted partials & atomic no-clobber publication**:
  - `seal_and_shard_resumable` persists an **HMAC-SHA384 authenticated `TransferCheckpoint` (`SLCP` v2)** committing `object_id`, `source_size`, `source_sha256`, `ciphertext_size`, `ciphertext_sha256`, `stripe_chunk_bytes`, `phase`, `completed_stripes`, and `shards_ready_mask`. Resuming verifies the checkpoint MAC, source commitment, AND committed `object.ct` SHA-256 before reuse — refusing mutated sources, tampered/missing checkpoints in populated directories, or corrupted `object.ct` files.
  - `ResumableEncryptedDownload` persists **only encrypted shard `.part` files** and an HMAC-SHA384 authenticated `download.ckpt` (`SLDC` v1), trimming uncommitted crash tails on reopen, verifying shard SHA-256 before committing `shard-<i>.bin`, purging corrupt partials back to offset 0, and never writing plaintext until 3 shards verify and reconstruct.
  - Plaintext decryption stages into a sibling exclusive temp file (`0600`, `O_NOFOLLOW`), verifies full ciphertext and plaintext SHA-256 plus Tink authentication, and publishes under **`PublishPolicy::NoClobber` by default** (atomic `link(2)`+`unlink(2)` on POSIX / `MoveFileExW` without replace on Windows — refusing to overwrite an existing destination unless `PublishPolicy::OverwriteAuthorized` is explicitly specified). Existing destinations are never modified or truncated on error.
  - Real POSIX subprocess abrupt-exit (`_Exit(71)`) crash-recovery tests (`after-encrypt`, `after-shard`, `mid-download`) pass in `streaming-files-engine`.

## Genuine 4 GiB full-byte soak measurements (local)

Host: Apple M1, macOS 15.5 arm64, OpenSSL 3.6.2 Homebrew, Tink C++ v2.4.0 (`TINK_USE_SYSTEM_OPENSSL=ON`, `otool -L` confirms `libcrypto.3.dylib` only, zero BoringSSL).

Command:
```bash
/usr/bin/time -l build/step5-rel/sealed-files-4gib-soak \
  --work-dir build/step5-rel/soak-4gib-run \
  --tink-helper "$PWD/build/tink-probe/build/tink_stream_probe"
```

| Stage (4,294,967,296 B / 4,096.00 MiB non-sparse input) | Wall time (s) | Throughput (MiB/s) | Parent `ru_maxrss` (MiB) |
|---|---:|---:|---:|
| Generate non-sparse stream + SHA-256 (`78f43ecf...c10b3`) | 8.94 | 458.42 | 4.72 |
| Encrypt via pipe-isolated `tink-cc` v2.4.0 (`AES256_GCM_HKDF_1MB`) + interrupt | 19.23 | 212.95 | 5.14 |
| Resume + source verify + 3-of-5 striped RS shard + manifest | 30.63 | 133.73 | 5.14 |
| Delete 2 shards (`0`, `2`) + repair from `{1, 3, 4}` | 7.14 | 574.02 | 5.14 |
| Reconstruct from `{0, 2, 4}` + Tink decrypt + full 4 GiB SHA-256 verify | 33.83 | 121.07 | 5.14 |
| **Total end-to-end soak (`/usr/bin/time -l`)** | **108.81** | — | **14.38 MiB OS max RSS (incl. Tink child)** |

Measured storage amplification on exact 4 GiB (`4,294,967,296` B):
- Ciphertext: `4,295,032,888` B (**1.000015x**, +65,592 B for 40 B header + 4,097 × 16 B GCM tags).
- 5 RS shards total: `7,159,152,640` B (**1.666870x**, within 0.012% of theoretical 5/3).
- Recovered output: `4,294,967,296` B, `sha256_match=true`.

## Research-only legacy harness isolation

`SEALED_RESEARCH_FILES` (legacy 16 MiB segmented-GCM harness `sealed-files`) now defaults to **`OFF`** in `native/CMakeLists.txt` so product builds exclude it automatically. CI explicitly passes `-DSEALED_RESEARCH_FILES=ON` only in test jobs.

## Remaining before closing V2-09 / COR-42 / COR-44

- Owner approval for CI dependency budget / reproducible packaging of `sealed-tink-stream-helper` (or pinned prebuilt artifact) if upstream Tink binary is required in default CI builds.
- Evaluation of a maintained SIMD erasure-coding library (e.g. ISA-L / reed-solomon-simd) if higher multi-GB/s throughput is needed beyond the portable GF(2^8) table codec.
- Live controlled-relay network 4 GiB chunked upload/download resume soak once mailbox shard transport wiring is integrated.

Keep [V2-09](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77), [COR-42](https://github.com/sathvikgajula/hybrid_messaging_system/issues/42) and [COR-44](https://github.com/sathvikgajula/hybrid_messaging_system/issues/44) open.
