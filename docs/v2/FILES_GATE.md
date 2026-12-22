# Files and shards (V2-09) — format gate, streaming engine and 4 GiB soak

## Reproducing the interrupted transfer for #77

The [workflow](../../.github/workflows/test.yml) selects the full Linux run on manual dispatch, on a pull request with `[file-soak]` in its body or on a main push with that marker in its head commit message. It requires 16 GiB free, passes the pinned Tink helper explicitly to both executables and checks both backend and byte count before accepting the results. The Linux artifact contains `transfer.log`, `transfer.csv` and checksums. Run the commands below with fresh output paths. The CSV writer refuses an existing file. Both executables allocate a unique child under the supplied work directory and clean up that child on success or handled failure. A hard kill of the orchestrator can leave scratch data. Use a private temporary volume and synthetic inputs only.

The [local test](../../native/tests/files_4gib_soak.cpp) pauses after encryption, resumes sharding, removes the input and staged ciphertext, repairs two missing shards and uses both repaired shards to recover the original. The [network test](../../native/tests/network_4gib_soak.cpp) runs five daemons on one host. It interrupts the uploader with SIGKILL, checks committed and partial offsets and verifies five signed receipts against the expected node, object, shard index, size and digest. It stops two daemons, interrupts the downloader with SIGKILL and checks the encrypted files on disk before reopening. The checkpoint must identify exactly the committed shard and partial offset. Both tests compare recovered length and SHA-256 against the generated source.

For equal shard size `S`, chunk size `C = 1 MiB`, and partial length `P = floor(ceil(S/C)/2) × C`, each interrupted child has transferred one full shard and P bytes of the next. The resumed upload must transfer exactly `4S − P` bytes and the resumed download `2S − P`. Both chunk counts are checked. Client write counters include protocol data. Storage amplification uses the sum of all five shard lengths divided by plaintext bytes. Network rates use all five uploaded or three downloaded shards over each interrupted stage, including restart.

For concurrent traffic, each successful issue, put and get cycle consumes one new 1 KiB object on the first daemon. Its test clock never advances. To stay within the 1,024-object limit during a long upload, pause 50, 250, 1,000 and 5,000 ms after cycles in successive quarters of the quota. Every cycle must succeed. This is a changing background workload, so do not compare its latency directly with a fixed-rate test. HTTP/2 TCP data sockets now request `TCP_NODELAY` on both ends to avoid buffering sequential small writes behind an unacknowledged segment. This can increase packet count. The tests do not isolate its impact.

CSV memory samples for generation, sealing and recovery use the parent's cumulative high-water mark through each stage. Transfer rows use the corresponding resumed child's high-water mark. The daemon reading samples running processes, so transient peaks can be missed. GNU time and individual process readings cannot establish simultaneous whole-system memory usage.

[Two 64 MiB macOS arm64 smoke samples](../../native/bench/2026-12-21/file-soak-macos-arm64.txt) cover the native and helper backends separately. Each recovered 67,108,864 bytes with a matching digest after two repairs. These runs used the local Release build and the local helper probe reported OpenSSL 3.6.2 headers. The historical 4 GiB measurements below predate the stricter offset, accounting and workspace assertions.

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

## Genuine 4 GiB multi-process pure-PQ network soak measurements (local loopback)

Host: Apple M1, macOS 15.5 arm64, OpenSSL 3.6.2 Homebrew, `libnghttp2` 1.69.0, Tink C++ v2.4.0 (`TINK_USE_SYSTEM_OPENSSL=ON`).
Raw CSV: [`native/bench/v2-14-network-4gib-macos-arm64.csv`](../../native/bench/v2-14-network-4gib-macos-arm64.csv).

Launches **5 independent `sealed-mailbox-node` processes** on `127.0.0.1` (`--max-shard-bytes 2147483648`, ML-DSA-65 certs with mandatory SPKI pins), encrypts and 3-of-5 RS-shards a genuine `4,294,967,296`-byte non-sparse input, streams `1 MiB` RPC chunks over persistent pure-PQ HTTP/2 from an independent `uploader` child process (interrupted mid-upload with real **`SIGKILL`**, verified server `shard_head` exact partial offset, verified exact-byte committed shard retry & conflicting-byte refusal, relaunched to resume and collect 5 offline-verifiable ML-DSA-65 `ShardReceipt`s) while simultaneously executing **322** ordinary transactional mailbox `issue`+`put`+`get` cycles on `mailbox-0`, kills **2 of 5 storage daemons** (`mailbox-1`, `mailbox-3`), downloads 3 surviving shards `{0, 2, 4}` from an independent `downloader` child process (interrupted mid-download with real **`SIGKILL`** -> zero plaintext partials -> resumed via HMAC-SHA384 `download.ckpt`), and reconstructs + Tink-decrypts + verifies exact `4,294,967,296`-byte SHA-256 equality.

Command:
```bash
/usr/bin/time -l build/pkg5-rel/sealed-network-4gib-soak \
  --work-dir build/pkg5-rel/soak-net-4gib \
  --mailbox-bin build/pkg5-rel/sealed-mailbox-node \
  --tink-helper "$PWD/build/tink-probe/build/tink_stream_probe" \
  --bytes 4294967296 \
  --csv native/bench/v2-14-network-4gib-macos-arm64.csv
```

| Stage (4,294,967,296 B / 4,096.00 MiB non-sparse input) | Bytes transferred | Wall time (s) | Throughput (MiB/s) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|
| Generate non-sparse stream + SHA-256 (`78f43ecf...c10b3`) | 4,294,967,296 | 7.19 | 569.73 | 9.62 (parent) |
| Seal (`tink-cc` v2.4.0) + striped 3-of-5 RS shard (1.666870x) | 7,159,152,640 | 40.43 | 101.31 | 9.62 (parent) |
| 5-node pure-PQ HTTP/2 upload (1 MiB chunks, `SIGKILL` + resume + 5 ML-DSA receipts + 322 concurrent mailbox RPCs: p50=7.58 ms, p95=23.24 ms, 0 errors) | 7,159,152,640 | 21.12 | 323.28 | 29.56 (uploader) / 9.78 (max daemon) |
| Kill 2 of 5 daemons + 3-of-5 pure-PQ HTTP/2 download (`SIGKILL` + resume) | 4,295,491,584 | 15.55 | 263.36 | 39.22 (downloader) / 9.78 (max daemon) |
| Reconstruct from `{0, 2, 4}` + Tink decrypt + full 4 GiB SHA-256 verify | 4,294,967,296 | 28.52 | 143.63 | 9.62 (parent) |
| **Total end-to-end 4 GiB multi-process network soak (`/usr/bin/time -l`)** | — | **121.88** | — | **41.53 MiB OS max RSS (incl. children); 9.78 MiB max daemon RSS** |

The ordinary POSIX CTest `controlled-network-soak-smoke` runs the network executable at 4 MiB with the native OpenSSL streaming backend. The full helper run is selected separately as described above.

## Research-only legacy harness isolation

`SEALED_RESEARCH_FILES` (legacy 16 MiB segmented-GCM harness `sealed-files`) now defaults to **`OFF`** in `native/CMakeLists.txt` so product builds exclude it automatically. CI explicitly passes `-DSEALED_RESEARCH_FILES=ON` only in test jobs.

## Remaining before closing V2-09

[Issue #77](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77) carries the surviving attachment requirements from retired issues #42 and #44. The synthetic fixture passes test keys through a private scratch file. It cannot validate operational PQ file-key delivery. Require reviewed key delivery, multi-host memory and recovery measurements under competing traffic on a controlled private network and independent review. Release packaging remains gated. See the [completion ledger](../v3/COMPLETION_LEDGER.md).
