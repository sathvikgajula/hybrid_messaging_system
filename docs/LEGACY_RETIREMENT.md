# Legacy V1 Python / COR Milestone 17 Retirement & Supersession Record

**Authorization date:** 2026-12-15  
**Base `main` SHA at retirement:** `3e3d9baafa8c007bfcbeae45fe6bfcec5fa0ed9f`  
**Archived V1 Python baseline tag (preserved):** `archive/v1-python-baseline` (`2aed3d5170a63a21445666f528d7fee2fc51d50c`)  
**Retired milestone:** Milestone 17 (*Corrective PQ migration (COR)*) — closed after transferring every surviving security, reliability, migration, benchmarking, and verification obligation into active Milestone 18 (*Sealed V2 — native private messaging*, `#72`–`#82`).

> **Completion Honesty Notice:** Closing the 16 open legacy V1 COR issues with `--reason "not planned"` records **explicit owner-authorized supersession of the retired Python V1 implementation**, **NOT** proof that the underlying security requirements are complete or that any production gate is open. Every surviving non-Python obligation is tracked below and appended to its Milestone 18 successor issue(s).

---

## Summary Mapping Table (Milestone 17 -> Milestone 18)

| Legacy Issue | Title | Successor(s) | Legacy Closure Reason |
|---|---|---|---|
| `#37` | COR-04: Durable replay protection and delivery acknowledgements | `#76`, `#78` | Superseded (`not planned`) |
| `#38` | COR-05: Identity verification and authenticated key rotation | `#72`, `#78` | Superseded (`not planned`) |
| `#39` | COR-06: Existing RSA account migration | `#72`, `#78`, `#82` | Superseded (`not planned`) |
| `#40` | COR-07: Networked CLI PQ integration | `#78`, `#79` | Superseded (`not planned`) |
| `#42` | COR-09: Encrypted local storage and persistence performance | `#77`, `#79` | Superseded (`not planned`) |
| `#43` | COR-10: Complete group messaging security and scalability | `#74` | Superseded (`not planned`) |
| `#44` | COR-11: Attachment and XFTP security and resource management | `#77` | Superseded (`not planned`) |
| `#45` | COR-12: PQ-capable session architecture and forward secrecy | `#73`, `#74` | Superseded (`not planned`) |
| `#46` | COR-13: Post-compromise security and ratcheting | `#73`, `#74` | Superseded (`not planned`) |
| `#47` | COR-14: Post-quantum voice media protection | `#80` | Superseded (`not planned`) |
| `#48` | COR-15: Hybrid PQ TLS and certificate security | `#75` | Superseded (`not planned`) |
| `#49` | COR-16: End-to-end application benchmarks | `#82` | Superseded (`not planned`) |
| `#50` | COR-17: Profiling, capacity testing, and optimization | `#76`, `#81`, `#82` | Superseded (`not planned`) |
| `#51` | COR-18: Security verification, fuzzing, and independent review | `#76`, `#81`, `#82` | Superseded (`not planned`) |
| `#52` | COR-19: Migration, packaging, and cross-platform validation | `#79`, `#82` | Superseded (`not planned`) |
| `#53` | COR-20: Final requirements verification and release readiness | `#82` | Superseded (`not planned`) |

---

## Detailed Per-Issue Criterion & Comment Transfer Ledger

### `#37` — COR-04: Durable replay protection and delivery acknowledgements -> `#76`, `#78`
- **Original criteria:**
  1. Replay window/state persists across process restarts where required.
  2. Duplicate deliveries are detected and rejected or idempotently acknowledged per policy.
  3. ACK semantics are documented for client and relay.
  4. Tests cover restart durability and duplicate submission.
- **Unique comment-based requirements (PRs #54, #61, #62):**
  5. Durable-before-transmit: network submit must not continue if pending-envelope persistence fails.
  6. Bounded admission (count + byte budgets) without FIFO eviction of unresolved outgoing ops; explicit list/retry/cancel semantics.
  7. Manual retry must reuse the original operation ID rather than minting a fresh logical ID.
  8. Defined recovery policy for pending envelopes across account migration or key rotation.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native tests:* SQLCipher v7 `d2b_sessions` / `d2b_messages` + `sealed-mailbox` SQLite WAL + `PendingWireOutbox` (`SPWO1`/`SPWO2`) + `vault-restarts`, `mailbox-restarts`, `direct-messaging-client-e2e`, `blackout-independence-acceptance`.
  - *Unmet / carried forward to `#76` & `#78`:* End-to-end user-facing cancel/retry UX, cross-store atomic crash qualification between ratchet and outbox, explicit pending-envelope behavior across key rotation/migration, and multi-host relay restart soak.

### `#38` — COR-05: Identity verification and authenticated key rotation -> `#72`, `#78`
- **Original criteria:**
  1. Fingerprint/TOFU or equivalent verification UX/API surfaces unexpected key changes.
  2. Authenticated rotation path updates ML-DSA/ML-KEM material with explicit user-visible trust impact.
  3. Relay/client reject unsigned or unauthenticated identity replacements on operational paths.
  4. Tests cover rotation success and rejection of unauthenticated updates.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native tests:* 60-digit ML-DSA-65 safety numbers (`sealed-cli`, `sealed-desktop`, `SealedMobile`), root-signed `SLCR1`/`SLRT1`/`SLRV1` device credentials/rotation/revocation (`shared-client-core`, `direct-messaging-client-e2e`, `blackout-independence-acceptance`), `GuardedRecovery` + `AccountHeadStore` (`identity-recovery-freshness`).
  - *Unmet / carried forward to `#72` & `#78`:* Interoperable PQ key transparency / latest-state witness verification across partitions, explicit peer-visible key-change alert UX during live rotation, and external review before activation.

### `#39` — COR-06: Existing RSA account migration -> `#72`, `#78`, `#82`
- **Original criteria & unique comment requirements (PRs #55, #66):**
  1. Documented migration steps for existing classical accounts.
  2. Migrated accounts publish/use PQ identity material for operational messaging.
  3. Classical-only operational send/receive is blocked once PQ policy applies.
  4. Explicit fail-closed rollback/compat notes (an old local RSA backup is NOT a relay rollback; never restore active classical ratchets).
  5. Multi-device and recovery migration acceptance.
- **Native V2/V3 evidence & unmet gaps:**
  - *Retired:* Python V1 RSA-to-PQ live keyfile migrator (`archive/v1-python-baseline`).
  - *Verified in native V2/V3:* Pure-PQ only (zero RSA/ElGamal/Rabin operational fallback); `import_offline_history` resets contact trust and never restores active sessions (`shared-client-core`, `mobile-abi`, `SealedMobileSmoke`); `AgilityMigrationEngine` (`SCAM1`/`SCAH1`) defeats offline suite rollback (`crypto-agility-migration`).
  - *Unmet / carried forward to `#72`, `#78`, `#82`:* Approved offline data-migration runbook for any legacy history export and full multi-device recovery acceptance.

### `#40` — COR-07: Networked CLI PQ integration -> `#78`, `#79`
- **Original criteria & unique comment requirements (PRs #55, #66):**
  1. CLI registers/creates accounts and sends/receives using operational PQ suites only (no educational classical algorithms).
  2. CLI fails closed on disallowed suites/identities.
  3. Smoke tests cover networked CLI PQ flows.
  4. GUI-to-CLI and CLI-to-GUI interoperability and soak testing using the shared core.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native tests:* `sealed-cli` + `sealed-desktop` share `sealed-client` (`cli-passphrase-smoke`, `desktop-offscreen-smoke`, `direct-messaging-client-e2e`).
  - *Unmet / carried forward to `#78` & `#79`:* Full networked CLI-to-Desktop and Desktop-to-Mobile interoperability soak and Gate D activation review.

### `#42` — COR-09: Encrypted local storage and persistence performance -> `#77`, `#79`
- **Original criteria & unique comment requirements (PR #66):**
  1. Sensitive local stores use appropriate encryption/access controls per platform.
  2. Key material handling documented (zeroization/limits where applicable).
  3. Persistence benchmarks/notes for PQ-sized artifacts recorded.
  4. No plaintext secret dumps in logs/diagnostics by default.
  5. Resumable download partials must be encrypted at rest (not plaintext files relying only on filesystem permissions), plus platform backup exclusion coverage.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native tests:* SQLCipher 4.21.0 Schema v7 with SLWK v2 Argon2id (`>= 64 MiB, t=3, p=4`), encrypted `ResumableEncryptedDownload` shard staging (`streaming-files-engine`), `OPENSSL_cleanse` on secrets, `vault-restarts`, `platform-vaults`, `SealedMobileSmoke`.
  - *Unmet / carried forward to `#77` & `#79`:* Physical iOS Secure Enclave / Android StrongBox hardware key-wrapping & backup-exclusion verification, plus sustained state-growth persistence profiling.

### `#43` — COR-10: Complete group messaging security and scalability -> `#74`
- **Original criteria & unique comment requirements (PRs #56, #62):**
  1. Group send/receive paths use operational PQ suites with authenticated membership semantics.
  2. Scalability limits and fan-out costs documented with measured notes.
  3. Fail-closed behavior for missing member PQ keys.
  4. Tests cover multi-member send, rejection paths, and partial fan-out durable retry without FIFO eviction or regenerating already-accepted envelopes.
- **Native V2/V3 evidence & unmet gaps:**
  - *Current status:* `Core::can_send_group() == false` (Gate G CLOSED). Isolated OpenMLS draft `0x0021` research harness exists under `native/research/openmls/` (`SEALED_RESEARCH_MLS=ON` in Linux CI).
  - *Unmet / carried forward to `#74`:* Finalized IETF PQ MLS/HPKE RFCs, second-implementation interoperability, 32/100/500/1000-leaf benchmarks, fork/epoch/role recovery, and independent review before Gate G activation.

### `#44` — COR-11: Attachment and XFTP security and resource management -> `#77`
- **Original criteria & unique comment requirements (PRs #57, #66):**
  1. File-key wrapping uses operational PQ suites on networked paths (no silent classical wrapping).
  2. Resource limits, cleanup, no-clobber publication, and abuse controls enforced.
  3. Tests cover attach/download success, corruption/truncation rejection, and crash recovery.
  4. Full 4 GiB transfer class with interruption, restart, digest verification, bounded memory, and measured amplification.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native tests:* `sealed-streaming-files` (Tink `AES256_GCM_HKDF_1MB` + O(1)-memory 3-of-5 RS + `"STNR"` digest + NoClobber + `streaming-files-engine`, `controlled-network-soak-smoke`, `blackout-independence-acceptance`, plus `sealed-files-4gib-soak` / `sealed-network-4gib-soak` binaries).
  - *Unmet / carried forward to `#77`:* Recorded bounded-memory 4 GiB interrupted transfer + WAN soak evidence and external review.

### `#45` — COR-12: PQ-capable session architecture and forward secrecy -> `#73`, `#74`
- **Original criteria & unique comment requirements (PRs #60, #61):**
  1. Honest spec describing session key lifecycle, FS goals, and non-implementation status until authorized.
  2. Reviewed libraries and approved suites only (no unreviewed AGPL/novel lattice crypto).
  3. Message path activation gated behind explicit authorization, tests, and expert composition review.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* Owner-selected D2b (`sealed.v3.d2b.v1`, pure-PQ ML-KEM-768 + ML-DSA-65), ProVerif 2.05 symbolic suite (27/27 assertions), 30/30 E2E scenarios, 50k ASan/UBSan libFuzzer. `Core::can_send_direct()` remains `false` (Gate D CLOSED).
  - *Unmet / carried forward to `#73` & `#74`:* Independent external cryptographic composition review (QROM / computational proof, source-to-model audit, SPQR/ML-KEM Braid comparison) and explicit owner activation authorization.

### `#46` — COR-13: Post-compromise security and ratcheting -> `#73`, `#74`
- **Original criteria & unique comment requirements:**
  1. PCS/ratchet design documented with threat assumptions and library dependencies.
  2. Fail-closed on ratchet desync, replay, and skipped-key eviction bounds.
  3. Status docs distinguish feasibility/dev candidates from production-authorized behavior.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* Alternating ML-KEM-768 ratchet turns in `direct_session.cpp`, bounded skipped-key caches (`<= 256/chain`, `<= 1024/session`), `direct-session-e2e`, `blackout-independence-acceptance`. Gate D & Gate G remain CLOSED.
  - *Unmet / carried forward to `#73` & `#74`:* Independent external audit of PCS healing/desync boundaries and Gate D/G activation authorization.

### `#47` — COR-14: Post-quantum voice media protection -> `#80`
- **Original criteria:**
  1. Honest documentation of media crypto posture; no production claim until implemented, tested, and authorized.
  2. Reviewed PQ media protection (e.g., RFC 9605 SFrame) with explicit authorization before activation.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* `sealed-media-call` (`SEALED_RESEARCH_MEDIA=ON`) derives RFC 9605 SFrame `0x0005` keys from D2b epochs + Opus FEC/PLC + mid-call epoch rekey excluding removed peers (`research-media-sframe`, `research-media-pq-call`, `research-media-sfu-relay`, `blackout-independence-acceptance`).
  - *Unmet / carried forward to `#80`:* 2/6/25/50-participant relay-only bitrate/latency/loss qualification, physical two-host playback, independent review, and Gate Media activation.

### `#48` — COR-15: Hybrid PQ TLS and certificate security -> `#75`
- **Original criteria & unique comment requirements (PR #61):**
  1. Verified deployment/enablement of PQ TLS key exchange and certificate authentication (no silent downgrade, no claim that E2EE replaces transport security).
  2. Verified actual negotiated group and peer certificate algorithm separately.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V2/V3:* Pure-PQ TLS 1.3 (`MLKEM768` + `mldsa65` + `TLS_AES_256_GCM_SHA384` + mandatory SHA-256 SPKI pins + 0-RTT disabled + HTTP/2 & HTTP/3 loopback parity in `pure-pq-transport` and `transport-wan-fault-emulation`).
  - *Unmet / carried forward to `#75`:* Multi-host private WAN/LAN deployment qualification, certificate rotation under load, and external review.

### `#49` — COR-16: End-to-end application benchmarks -> `#82`
- **Original criteria & unique comment requirements:**
  1. Application-level PQ benchmarks (send/receive, offline delivery, attachments, groups as applicable) with environment/version metadata.
  2. Profile whole-state snapshot and encrypted persistence cost as outbox/replay DB/chats grow.
  3. Classical educational paths excluded; zero parameter weakening under performance pressure.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* `native/bench/v3-direct-messaging-macos-arm64.csv`, `v3-media-call-macos-arm64.csv`, `v3-pq-stark-admission-macos-arm64.csv`, `research-gate-d-cost-model`.
  - *Unmet / carried forward to `#82`:* Reproducible multi-platform application benchmarks covering warm-state SQLCipher growth and sustained multi-host workloads.

### `#50` — COR-17: Profiling, capacity testing, and optimization -> `#76`, `#81`, `#82`
- **Original criteria & unique comment requirements:**
  1. CPU/memory/network profiling identifying PQ hotspots (including pending outbox & snapshot growth).
  2. Capacity estimates for concurrent users/message rates with documented assumptions.
  3. Optimizations strictly measurement-driven without reducing cryptographic parameters; follow-ups tracked explicitly.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V2/V3:* O(1) SQLite mailbox counters, bounded 1 MiB chunks, bounded `PendingWireOutbox`, `research-privacy-routing-overhead`, `research-gate-d-cost-model`.
  - *Unmet / carried forward to `#76`, `#81`, `#82`:* Sustained multi-client relay concurrency/capacity profiling and permissionless abuse/economic modeling (optional for owner-controlled networks).

### `#51` — COR-18: Security verification, fuzzing, and independent review -> `#76`, `#81`, `#82`
- **Original criteria:**
  1. Adversarial/fuzz coverage for parsers, suite policy, and identity updates.
  2. Known failing cases tracked to fixes (no silent ignores).
  3. Independent review package prepared; public docs remain sanitized.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* 4×50k Clang ASan/UBSan libFuzzer jobs in Linux CI, `codec-fuzz-regression` (10 codecs, 15,000+ deterministic mutations under Release & ASan/UBSan), ProVerif 2.05 (27/27), Tamarin 1.12.0 (7 models, 39 lemmas), pinned NIST ACVP & RFC 9497 KATs, `docs/v3/INDEPENDENT_REVIEW_PACKAGE.md`.
  - *Unmet / carried forward to `#76`, `#81`, `#82`:* Actual external independent cryptographic & systems security review.

### `#52` — COR-19: Migration, packaging, and cross-platform validation -> `#79`, `#82`
- **Original criteria:**
  1. Packaging/runbook notes match verified install paths.
  2. Cross-platform smoke validation matrix recorded.
  3. Dependency pins documented for crypto/OpenSSL expectations.
  4. Packaging never re-enables classical operational defaults.
- **Native V2/V3 evidence & unmet gaps:**
  - *Verified in native V3:* 7/7 CI matrix (Ubuntu 24.04, macOS 15, Windows 2022, iOS Simulator + SwiftPM, Android arm64-v8a APK, product-only zero-Python verify, ProVerif), `packaging-install-audit`, CycloneDX 1.5 SBOM (`sbom-generator-verify`), pinned OpenSSL 3.5.10 & SQLCipher 4.21.0 digests.
  - *Unmet / carried forward to `#79` & `#82`:* Windows SQLCipher/Qt 6 installer, signed release packages (owner offline `SLH-DSA` + OS code signing), and physical iOS/Android hardware runs.

### `#53` — COR-20: Final requirements verification and release readiness -> `#82`
- **Original criteria:**
  1. Traceability matrix to verified code/tests/docs.
  2. Explicit list of out-of-scope / unmet items without invented claims.
  3. Honest release-readiness sign-off checklist; close only when blockers are resolved or explicitly waived in writing.
- **Native V2/V3 evidence & unmet gaps:**
  - *Carried forward completely to `#82`:* Final system & release acceptance, independent external audit, physical bench validation, offline signing keys, and explicit owner release authorization.
