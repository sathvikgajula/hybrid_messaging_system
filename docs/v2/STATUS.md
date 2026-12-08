# Sealed V2 implementation status

[Architecture](ARCHITECTURE.md) · [Threat model](THREAT_MODEL.md) · [Decision and activation gates](DECISIONS.md) · [COR evidence and successors](TRACEABILITY.md) · [Transport gate](TRANSPORT_GATE.md) · [Mailbox harness](MAILBOX_HARNESS.md) · [Files gate](FILES_GATE.md) · [Media gate](MEDIA_GATE.md) · [V2 milestone](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/18)

V1 remains a separate regression baseline. Its consolidation [PR 66](https://github.com/sathvikgajula/hybrid_messaging_system/pull/66) reached `95e3573c798feac2c1fb208c34211853d56540bc` (300 tests plus six subtests previously reported). No V2 fallback, online importer or active session migration.

Native checkpoint: [PR 67](https://github.com/sathvikgajula/hybrid_messaging_system/pull/67), head `fb3e645b6ef1a83ae2f23171130240aa57473595`, main `7d11390a9309fedac27fb09b4ccdebdfd4af985e`. [PR CI](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47780217416) and [main CI](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47780563167): provider inventory and one-direction synthetic interop, not a session or two independent crypto implementations. No native messaging mode approved.

## Native provider evidence

- [Architecture PR 83](https://github.com/sathvikgajula/hybrid_messaging_system/pull/83) integrated at `b1700038b2db8d8f5e20b485cb8255aa407fcfeb` ([candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47784463664), [main](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47784730012)).
- V2-01 source and benchmark revision `4274600b34bd118e6f4d898a1fe198f4be639173`. See [native API limits and KAT provenance](../../native/README.md). Local Release and ASan/UBSan CTest: six cases passed; Python-disabled build: five native cases passed. Optional RFC vectors passed; split GCM-SIV payload updates did **not** reproduce the one-shot answer on this library. Interop tests exercise both directions with distinct OpenSSL versions, not independent algorithms. V1 `.venv-pqc/bin/python -m pytest tests/ -q --tb=line -ra` using isolated temporary storage: 300 passed, six subtests, zero skips/failures, one upstream Starlette `anyio.abc.BlockingPortal` alias deprecation.
- [Raw latencies](../../native/bench/v2-01-macos-arm64.csv.gz), uncompressed SHA-256 `342a6f86f06d07bbff42020d9abfe9856986533bec69526f94ee15fb4461ebf9`. Apple M1, macOS 15.5 arm64, Apple Clang 17.0.0, CMake 4.3.2 Release, native OpenSSL 3.6.2; Python 3.12.0/cryptography 51.0.0 with OpenSSL 4.1.1 used for interop, not timed. `build/native/sealed-primitive-bench`: ten untimed warmups and 500 samples per operation/size, steady clock, single process, zero errors. Nearest-rank p50/p95/p99 in µs: encapsulation 23.33/25.08/29.75, decapsulation 36.67/38.63/40.25, 1 KiB sign 511.79/1599.75/2080.21, verify 116.17/125.29/139.33. Includes provider calls, allocation and cleanup; excludes networking, disk and contention. No claim about application capacity.

V2-01 integrated in [PR 84](https://github.com/sathvikgajula/hybrid_messaging_system/pull/84), main `a23829171553ec1282f3dff847dfec3ae8617e8f`: [candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47786003859) and [main CI](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47787076044) passed V1 and native Linux, macOS and Windows. This closes only the provider acceptance.

## Native vault evidence

[POSIX SQLCipher development component and commands](../../native/VAULT.md); measured source `b2077b3f5cfb9ff5f88c1131d5254e836fe993e6`. Two independently keyed vaults, schema migration, exact outbox retry, encrypted handoff and history-only backup. Local Release: seven CTests, including six vault subprocess scenarios; C++ ASan/UBSan build also passed. Concurrent writer and abrupt-exit tests are not evidence of hardware anti-rollback or a real session protocol. No user data used or migrated.

[Raw 200 persistence timings](../../native/bench/v2-02-warm.csv): Apple M1, macOS 15.5, Apple Clang 17 Release, SQLCipher Community 4.21.0 + OpenSSL 3.6.2; Python 3.12.0 V1 baseline. Warm appends with 1000–1099 existing synthetic 2 KiB outbox entries; nearest-rank p50/p95/p99 native **0.191/0.265/0.277 ms**, V1 whole-keyfile save **34.890/41.522/55.389 ms**. Native times include state+outbox commit; V1 times include serialization of its different JSON representation. Not a transport, power-loss, or user-facing latency benchmark.

V2-02 integrated in [PR 85](https://github.com/sathvikgajula/hybrid_messaging_system/pull/85), main `75c73ce81f68cf6f082bf19525179cf908d6887e` ([candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47789537110), [main](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47790832909)). Vault exercised on macOS and Linux; Windows checks cover primitives only.

## Local framing evidence

[Bounded codec, CBOR subset and simulator](../../native/FRAMING.md): local combined Release CTest passed all eight targets. LLVM 22.1.5 libFuzzer/ASan/UBSan on arm64 macOS ran 100,000 units (`-max_len=8192 -seed=9420`), exit 0. This host's Apple Command Line Tools omit libFuzzer; the installed Homebrew LLVM build required `-DCMAKE_EXE_LINKER_FLAGS=-Wl,-ld_classic` with the installed Apple linker. No external traffic or protocol identifiers. Framing does not authenticate, suppress replay or establish a session.

V2-03 integrated in [PR 86](https://github.com/sathvikgajula/hybrid_messaging_system/pull/86), main `2b4ba73cc42df68b48fd448bf604bbb3d00f447b` ([candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47792079679), [main](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47792894726)).

## Identity research, not activation

[V2-04 feasibility and open gate](IDENTITY_GATE.md): synthetic ML-DSA-65 certificate link/rotation and signed CRL verification exercised; replaying a still-valid old CRL demonstrated the freshness limit. Two new research CTests; ten combined local Release tests and ten ASan/UBSan tests passed. No approved identity recovery or PQ private directory proof system. [V2-04](https://github.com/sathvikgajula/hybrid_messaging_system/issues/72) remains open; research on independent session/group/transport candidates can proceed.

Identity feasibility integrated in [PR 87](https://github.com/sathvikgajula/hybrid_messaging_system/pull/87), main `5105efce7fb7d5973214d002062b9d68d9ee5217` ([candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47794024860), [main](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47794642595)).

**Gate D remains blocked.** [Candidate evidence and activation requirements](DIRECT_GATE.md). Distinct synthetic one-time slot claims are tested at transactional crash boundaries. No evaluated implementation supplies the complete reviewed deniable asynchronous pure-PQ AKE plus FS/PCS session. No ordinary message signing, fallback or new composition.

Direct-session feasibility integrated in [PR 88](https://github.com/sathvikgajula/hybrid_messaging_system/pull/88), main `13f4eabb3f9aa7d72a78a5d7341a832aa50cc875` ([candidate](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47795386075), [main](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47795793310)).

**Gate G remains open.** [Exact draft-suite OpenMLS evidence](GROUP_GATE.md). Synthetic two-device tests pass for Welcome, application delivery, tampering, replay, removal, new-epoch exclusion and rejection of cross-fork application data. Identifying divergent epochs is not repair. No operational group connector or new Sealed membership credential.

## Pure-PQ transport evidence

[V2-07 gate notes](TRANSPORT_GATE.md). First integration [PR 90](https://github.com/sathvikgajula/hybrid_messaging_system/pull/90); foundation corrections in [PR 93](https://github.com/sathvikgajula/hybrid_messaging_system/pull/93); hardened QUIC loopback in [PR 105](https://github.com/sathvikgajula/hybrid_messaging_system/pull/105). Real multi-stream **HTTP/2** (`nghttp2`, `sealed-http2`) over pure-PQ TLS Memory-BIO and real `127.0.0.1` TCP loopback sockets, plus real **HTTP/3** (`nghttp3`, `sealed-http3`, RFC 9114 + QPACK control/encoder/decoder streams + concurrent bidi requests) over OpenSSL QUIC and real `127.0.0.1` UDP loopback sockets with full address validation (`SSL_new_listener(..., 0)`). POSIX CI installs `libnghttp2` and `libnghttp3`. Directory-anchored trust updates, WAN loss/reconnect soak, and public-network authorization remain open. Keep [V2-07](https://github.com/sathvikgajula/hybrid_messaging_system/issues/75) and [COR-48](https://github.com/sathvikgajula/hybrid_messaging_system/issues/48) open.

## Mailbox harness evidence

[V2-08 development harness](MAILBOX_HARNESS.md). First integration [PR 91](https://github.com/sathvikgajula/hybrid_messaging_system/pull/91); foundation corrections in [PR 93](https://github.com/sathvikgajula/hybrid_messaging_system/pull/93); transactional SQLite WAL migration replaces filesystem metadata/maps with `mailbox.db`, commitment-only verifiers (zero persisted bearer tokens), final-budget exact retry recovery, on-disk integrity checks on retry/receipt, ML-DSA-65 remotely verifiable receipts, capability revocation, 14/30-day TTL GC, flock-coordinated crash recovery, and subprocess crash/concurrency tests (`mailbox-harness`, `mailbox-restarts`). Network front-end, privacy routing, and permissionless admission remain open. Keep [V2-08](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76) open.

## Files and shards evidence

[V2-09 gate notes](FILES_GATE.md). First integration [PR 92](https://github.com/sathvikgajula/hybrid_messaging_system/pull/92); foundation corrections in [PR 93](https://github.com/sathvikgajula/hybrid_messaging_system/pull/93). Isolation probe: optional `SEALED_RESEARCH_TINK` builds process-separated `sealed-tink-stream-helper` with tink-cc v2.4.0 and **`TINK_USE_SYSTEM_OPENSSL=ON`** (local OpenSSL 3.6.2, no BoringSSL in `otool -L`). Default CI stays off pending dependency-budget approval; research `SEALED_RESEARCH_FILES` profile and 4 GiB soak remain. Keep [V2-09](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77), [COR-42](https://github.com/sathvikgajula/hybrid_messaging_system/issues/42) and [COR-44](https://github.com/sathvikgajula/hybrid_messaging_system/issues/44) open.

## Shared client core evidence

[Client core notes](../../native/CLIENT.md). Integrated in [PR 94](https://github.com/sathvikgajula/hybrid_messaging_system/pull/94); passphrase wrap/lock via platform in [PR 98](https://github.com/sathvikgajula/hybrid_messaging_system/pull/98); CLI/desktop smoke in [PR 101](https://github.com/sathvikgajula/hybrid_messaging_system/pull/101). P0 boundary hardening: removed runtime `SEALED_PLATFORM_FAST_KDF` downgrade, moved account metadata/contacts/trust/import provenance inside encrypted SQLCipher `active.db` (schema v3) gated on unlock, replaced raw `backup.key` with authenticated SLWK v2 `backup.wrap` binding `history-backup.db` SHA-256 + atomic exclusive publication, added crash-recoverable 3-phase offline history import with atomic fresh-trust reset, switched CLI/desktop to stdin/TTY/masked password input and private app-data paths. Authorized device linking and full UI feature parity remain open. Keep [V2-10](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) open.

## Platform vault evidence

[Platform notes](../../native/PLATFORM.md). Integrated in [PR 95](https://github.com/sathvikgajula/hybrid_messaging_system/pull/95). SLWK v2 Argon2id (`>=64 MiB / t=3 / p=4`, header AAD, untrusted parameter caps) wrap/lock plus mobile foundations: thread-safe `sealed-mobile` C ABI (`mobile-abi` CTest, no raw vault keys across ABI) and Swift/Kotlin Keychain/Keystore lifecycle sketches under `native/mobile/`. Hardware-backed claims and device battery measurements remain open. Keep [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open.

## Media research evidence

[V2-12 gate notes](MEDIA_GATE.md). Integrated in [PR 96](https://github.com/sathvikgajula/hybrid_messaging_system/pull/96), main `bb38885e8b62202b7051b848663be0e19ff4d0f5` ([candidate CI](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/47908088916); macOS job cancelled after other profiles passed). Research harness for RFC 9605 `AES_256_GCM_SHA512_128`. cisco/sframe remains the preferred pin candidate. Keep [V2-12](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) and [COR-47](https://github.com/sathvikgajula/hybrid_messaging_system/issues/47) open.

## Controlled network evidence

[Admission gate](ADMISSION_GATE.md). Integrated in [PR 97](https://github.com/sathvikgajula/hybrid_messaging_system/pull/97), main `7b8cf9bbb39f7fef1f49fc3bbd3ab216cdc33222`. `sealed-network` provisioned ML-DSA-65 node descriptors with roles, TTL, quotas, revocation and fail-closed permissionless policy. `controlled-network` CTest. Outfox/OHTTP/MASQUE remain evaluation-only; PQ blind signatures / PQ-RLN stay release blockers. Keep [V2-13](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81) open.

## Verification / backfill evidence

[COR disposition](COR_DISPOSITION.md) · [Release gate](RELEASE_GATE.md). Client passphrase wrap/lock/unlock integrated with `sealed-platform`. SBOM stub generator `native/tools/sbom_stub.py`. Keep [V2-14](https://github.com/sathvikgajula/hybrid_messaging_system/issues/82), [V2-10](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) and [V2-11](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) open.

**Issue hygiene.** PRs #93–#95 used negated closing keywords that still auto-closed #75/#78/#79; those issues were reopened. Prefer `Related issue: #N. Acceptance remains outstanding.`

## Sequential work packages

The rows define acceptance, not achievements. See evidence above and each linked issue for integration and CI. Dependencies govern integration/activation; independent feasibility work may proceed when a release gate is blocked.

| Package | Depends on | Acceptance evidence | V1 COR issues |
|---|---|---|---|
| [V2-00 Architecture baseline](https://github.com/sathvikgajula/hybrid_messaging_system/issues/68) | PR 67 | Version architecture, threat model, gates D/G, all residual COR mappings, evidence and sequential workflow; reconcile one milestone. | 51, 53 |
| [V2-01 Typed EVP provider](https://github.com/sathvikgajula/hybrid_messaging_system/issues/69) | 00 | Role-safe keys, strict lengths, standardized context signing, KEM implicit rejection, authenticated-only GCM output, HKDF/hash, RNG and cleansing. Bidirectional interop, official vectors, provider refusal, optional capability probes, release/sanitizer/no-Python builds, desktop matrix and measured primitive costs. | 49, 51, 52 |
| [V2-02 Encrypted transactional vault](https://github.com/sathvikgajula/hybrid_messaging_system/issues/70) | 01 | Actual SQLCipher pages/WAL, independent active/history keys, schema migration, encrypted replayable handoff, ACK only after durability, exact queued ciphertext on retry, quotas and synthetic crash/reopen CLI tests; benchmark incremental writes. | 37, 42 |
| [V2-03 Bounded framing and simulation](https://github.com/sathvikgajula/hybrid_messaging_system/issues/71) | 00 | Reject noncanonical, oversized, duplicate, critical unknown and trailing fields before expensive work; checked binary framing and deterministic CBOR, fuzzing and local deterministic transport tests. | 37, 51 |
| [V2-04 Identity and directory](https://github.com/sathvikgajula/hybrid_messaging_system/issues/72) | 01, 02, 03 | Separate device/root/recovery roles; verify link/rotate/revoke, first-contact trust, witness freshness/consistency, equivocation and partitions; review exact credentials before activation. | 38, 39 |
| [V2-05 Direct session gate D](https://github.com/sathvikgajula/hybrid_messaging_system/issues/73) | 01, 02, 04 | Compare pinned reviewed deniable asynchronous pure-PQ candidates; verify identity, FS/PCS healing, prekeys, replay/loss/restart and licensing on synthetic data. No activation without complete composition review. | 45, 46 |
| [V2-06 MLS gate G](https://github.com/sathvikgajula/hybrid_messaging_system/issues/74) | 01, 02, 04 | Verify exact pure-PQ suite, interoperable encodings, fork/epoch/role recovery and malicious delivery; benchmark 32/100/500/1000 leaves. No unreviewed MLS variant. | 43, 45, 46 |
| [V2-07 Pure-PQ transport](https://github.com/sathvikgajula/hybrid_messaging_system/issues/75) | 01, 03, 04 | Verify negotiated TLS group and PQ peer authentication, trust rotation, QUIC/HTTP3 and equally secure H2, 0-RTT disabled; fail closed on downgrade. | 48 |
| [V2-08 Relay and mailbox harness](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76) | 02, 03, 07 | Synthetic independently provisioned nodes, bounded expiring capabilities, durable receipts, retries, quotas and operator visibility tests. Separate routing and transparency gates; no public network. | 37, 50, 51 |
| [V2-09 Files and shards](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77) | 01, 02, 03 | Reviewed streaming format, authenticated 3-of-5 reconstruct/repair, encrypted partials, persist-before-send, complete 4 GiB synthetic interrupted transfer, corruption/truncation rejection and measured amplification. | 42, 44 |
| [V2-10 Shared core and desktop](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) | 02, 04, applicable 05/06 and 07/08 | CLI and desktop interoperate using same client core; test authorized linking, offline history import with fresh trust and sessions, offline retry and parity. | 37, 38, 39, 40 |
| [V2-11 Mobile and platform vaults](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) | 02, 04, 10 | Verify platform wrapping/lock/restore behavior, no restored active ratchets, opaque wakeups, no exposed keys or direct networking; measure battery and background limits. | 40, 42, 52 |
| [V2-12 Media gate](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) | 05/06 as applicable, 07 | Reviewed SFrame key management and sender limits; real relay-only peers, verify rekeys and no direct path; measure bitrate/latency/loss at 2/6/25/50 participants. | 47 |
| [V2-13 Permissionless admission](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81) | 04, 07, 08 | Reviewed PQ-compatible anonymous quotas, admission trust, double-spend/failure tests, operator diversity, bootstrap/revocation and economics; no public activation from tests. | 50, 51 |
| [V2-14 System and release acceptance](https://github.com/sathvikgajula/hybrid_messaging_system/issues/82) | All applicable packages | Reproducible workloads and raw measurements, platform builds/SBOM/provenance, secure PQ update/rollback, approved offline migration, independent crypto/systems review and explicit release approval. | 39, 49, 50, 51, 52, 53 |
