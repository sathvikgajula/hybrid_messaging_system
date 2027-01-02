# Migration status

**2 January 2027 · After [PR #199](https://github.com/sathvikgajula/hybrid_messaging_system/pull/199).** [Measurements, commands and scope](../native/bench/2027-01-02-assurance/README.md) cover the Linux deadline failure, Apple clock and callback changes, paced datagrams, simulated contacts, desktop holds, conditional D2b proofs, bounded checks and shared-root RES admission. The 2,957 earlier work misses were on Linux. Two hosted macOS duplex trials at f9c2616 admitted only 100 of 150 audio frames. The follow-up separates the clock and codec workers and preserves the 125-frame minimum. No owner Mac result is recorded. Mixed OpenMLS and mls-rs recovered across two clean, NIC-free QEMU boots with a controller-held digest. Three replay checks and a stale digest were refused. Android API 35 publisher and subscriber code compiled. Device interoperability and power-loss recovery remain open. Ten Apple dependency records still contain declarations only. Keep #72–#82 open and Production blocked pending full acceptance, independent hosts, physical trials, third-party reviews and local owner signing.

**1 January 2027.** [Candidate checks and limitations](../native/bench/2027-01-01-field/README.md) cover protected base 193d1cc, mixed MLS rosters, delivery and veto models, offline forwarding, desktop trust and media timing. The 50-slot deadline failed. Production and issues #72–#82 remain blocked on the outstanding acceptance evidence.


**31 December 2026 · Offline qualification.** [Scope and results](../native/bench/2026-12-31-offline/README.md) cover base a7b5e7e and the new local controls. P0 remains a controlled preview. P1 and P2 require independent qualification. Production remains blocked.

**31 December 2026 · Qualification trials.** The [criterion register](v3/ACCEPTANCE_REGISTER.md) maps #72–#82 to exit evidence. [Local scope and exclusions](../native/bench/2026-12-31-qualification/README.md) distinguish model verdicts, simulated custody, platform trials and package comparisons from independent acceptance. Preserve all seven checks and the staged macOS runner. No profile change.

**31 December 2026 · Protected main.** See [verified integrations](v3/COMPLETION_LEDGER.md#protected-integrations--31-december-2026) and [execution records](../native/bench/2026-12-31-integration/README.md). Merged the HTTP interruption tests and scheduling, all 21 original follow-ups, the bounded retired-session policy and the opt-in interop trials. The evidence includes 30 verified transport reports. P0 stays controlled. P1, P2 and Production remain unqualified.

**30 December 2026 · Encrypted reference worker.** The [reciprocal trial](v2/GROUP_GATE.md#reciprocal-recovery) now persists both peers and checks both enrollments across worker exits. Seven opt-in MLS cases passed in each build. Only the worker can restart while the test supervisor holds its wrapping key. The [ledger](v3/COMPLETION_LEDGER.md#qualification-update--30-december-2026) separates the staged workflow on #191 from this local research change. P0 remains controlled, P1 is unqualified, P2 unavailable and Production blocked.

**30 December 2026 · Process-level MLS tests.** [Six Release cases and two C++ sanitizer cases](../native/bench/2026-12-30-interop/README.md) passed locally. The reference provider remains in memory. The Sealed adapter survives process exits either side of publication. [PR #191](https://github.com/sathvikgajula/hybrid_messaging_system/pull/191) remains blocked after the eleventh hosted macOS acquisition failure. No profile, integration or release gate changed.

**30 December 2026 · Local verification.** [Schema 12 and isolated two-engine MLS](v3/COMPLETION_LEDGER.md#qualification-update--30-december-2026) are local only. #191 awaits a hosted macOS ARM64 runner. No activation or qualification status changed. [Evidence and commands](../native/bench/2026-12-30/README.md).

**29 December 2026 · Local acceptance update.** [Current ledger](v3/COMPLETION_LEDGER.md#acceptance-update--29-december-2026) and [reproduction record](../native/bench/2026-12-29/README.md). Protected main ends at #190. #191 awaits its required macOS check. The following client work is local. Release passed 88 of 89 and ASan/UBSan passed 86 of 87, each with one codec skip. The Swift host, browser fixture, Android policy and research tests have separate scopes. The application, hardware and independent review gates remain open.

**29 December 2026 · #78 · Local queue and acknowledgement.** The CLI and both desktop views show [local dispatch state](adr/0011-preview-boundaries.md#local-queue-status-and-acknowledgement) alongside recipient acknowledgement. A late acknowledgement preserves local cancellation. A stale Cancel after a successful upload or acknowledgement removes the leftover file and preserves the original decision. Synthetic tests cover adjacent messages beyond 250 records, key changes, missing files, legacy vaults and both lost-reply paths. The mobile ABI and mailbox daemon are unchanged. Physical-device and independent-host acceptance remain open.

**29 December 2026 · #76 and #78 · Retry and cancellation after commit.** Four [cross-client tests](v2/MAILBOX_HARNESS.md#client-recovery-after-a-lost-reply) use CLI ciphertext, the desktop outbox and the mobile ABI over synthetic loopback fixtures. Both HTTP protocols retained one object and its original signed receipt. Retry produced one exact retry. Local cancellation prevented a retry even with a stale queue file, but the stored copy remained retrievable. A second read released no additional plaintext or acknowledgement. Physical devices and independent hosts remain untested here.

**29 December 2026 · #76 · Lost mailbox replies.** [Storage and protocol tests](v2/MAILBOX_HARNESS.md#lost-upload-replies) interrupt an upload after commit and before the caller receives the receipt. The HTTP/2 and HTTP/3 cases restart the ordinary daemon and compare the exact signed reply, payload, files and operator counts. A separate storage test checks admission budgets. The fault simulation is confined to test executables. Independent-host and power-loss behavior remain unverified.

**29 December 2026 · #75 and #82 · Mailbox CI evidence.** The [report verifier](v2/TRANSPORT_GATE.md#checking-ci-recovery-reports) checks both protocols against the run, checkout and test binaries. It checks the Linux queue readings independently of the reported drop count. Synthetic tests exercise rejection paths. The runner and checkout remain trusted. Independent-host and external verification remain open.

**28 December 2026 · #75 · HTTP/3 mailbox recovery.** The [stalled-read fixture](v2/TRANSPORT_GATE.md#mailbox-recovery-under-packet-loss) now exercises HTTP/3 when built alongside HTTP/2. Each transport must negotiate the expected protocol and pin, stop within one request budget plus scheduling tolerance, and recover the original mailbox identity on the same client. This test uses a single host. Independent-host recovery and sustained rotation remain open.

**28 December 2026 · #75 · P0 mailbox reconnect.** The [HTTP/2 recovery test](v2/TRANSPORT_GATE.md#mailbox-recovery-under-packet-loss) keeps a 750 ms budget on ordinary loopback. Under Linux network emulation it uses the preview's 10-second budget. The Ubuntu job requires a verified 2% loss setting and new packet drops during the service suite. The separate private link uses no injected loss. Independent hosts and external review remain open.

**27 December 2026 · #78 · P0 history import.** A [completed retry](v2/IDENTITY_GATE.md#history-import-and-local-trust) compares every archived row with local history. Missing or changed data and conflicting receipts cause an error without resetting trust or restoring rows. An older import without a receipt can pass if all rows match and the recorded count fits the archive. Synthetic restart tests cover 252 rows. Independent cross-store review, hosts and physical devices remain open.

**27 December 2026 · #78 · P0 conversation history.** [Recent messages](adr/0011-preview-boundaries.md#conversation-history-after-recovery) are selected by local commit order. The bounded display includes delayed arrivals after a long backlog. Queue recovery still uses encrypted handoff state independently of the display limit. Physical devices and independent-host acceptance remain open.

**27 December 2026 · #78 · P0 outbox consistency.** [Desktop recovery](adr/0011-preview-boundaries.md#unreadable-desktop-outbox) checks every active vault binding against the locked queue, including an absent directory. Missing or substituted files pause the queue. Late receipt staging preserves the original dispatch decision. This covers synthetic local restarts. Independent hosts, physical devices and external review remain open.

**26 December 2026 · #78 · P0 offline retry.** [Schema 11 and shared desktop recovery](adr/0011-preview-boundaries.md#offline-retry-across-clients) track pending sends and receipts independently of the 250-row history view. Both desktops can receive later messages across bounded mailbox gaps and still check earlier slots after restart. The 252-message test delays slot 249 and cancels slot 250. Older messages without dispatch evidence stay in history. Independent hosts, physical devices, missing session transitions and cross-store review remain open.

**25 December 2026 · #76 · P0 mailbox lifetime.** [New preview stores](v2/MAILBOX_HARNESS.md#preview-expiry-and-deletion) use Unix time. The desktop preview requests 60-second grants and gives each RPC a shared 10-second deadline. Failed file removal keeps the slot and bytes reserved. Legacy roots require review before reuse. Multi-host crash and capacity testing, cross-store consistency review and independent review remain open.

**25 December 2026 · #79 · Mobile buffers.** The P0 [mobile API](../native/mobile/include/sealed_mobile_abi.h) checks output capacity before committing prekeys, messages or session changes. A short receive reports both required sizes and returns no plaintext or acknowledgement bytes. Retrying the same wire after reopening the vault is covered in native tests. Physical device and background behavior remain open.

**22 December 2026 · #78 · Desktop outbox.** An incomplete queue read pauses automatic delivery and disables retry and cancellation until a complete read succeeds. [Preview behavior](adr/0011-preview-boundaries.md#unreadable-desktop-outbox) distinguishes queue state from acknowledgement. Cross-store recovery and sustained client parity remain open.

**22 December 2026 · #75 · Transport sockets.** POSIX HTTP/2 and HTTP/3 sockets close on exec. The macOS streaming helper only inherits its protocol pipes. The [controlled rotation test](v2/TRANSPORT_GATE.md#socket-lifetime-and-certificate-replacement) exercises live clients across an interrupted same-port restart. Independent hosts, sustained rotation under load and review remain open.

**22 December 2026 · #78 · Desktop preview.** The main renderer has no Tauri window or event permissions. Native media authorization remains an explicit user action. [Preview boundaries](adr/0011-preview-boundaries.md) document both application commands and the remaining review requirements.

**22 December 2026 · #72 · Public snapshots.** The [controlled directory reader](v2/IDENTITY_GATE.md#read-only-controlled-directory) accepts only verified public exports and an independently trusted checkpoint pin. A separate local operator command handles setup and explicit renewal. Restart only the reader to adopt a new snapshot. The mailbox preview has an independent lifecycle. Independent-host and credential review gates remain open.

**22 December 2026 · #72 · Controlled directory.** [Five-minute checkpoints and renewal measurements](v2/IDENTITY_GATE.md#controlled-directory-checkpoint-freshness) cover local time checks, restart, expiry and partial quorum. Missing expired intermediates still block catch-up. Independent-host transparency, authorized peer replacement and credential review remain open. The [active ledger](v3/COMPLETION_LEDGER.md#3-github-issue-disposition) tracks eleven active issues. The legacy milestone is retired.

**#78 · P0 import recovery.** [Schema 9](v2/IDENTITY_GATE.md#history-import-and-local-trust) records inserted row counts in the same SQLCipher transaction as the imported history. Completed replay preserves re-verification. Synthetic tests cover existing sessions and pending messages. Pre-upgrade counts lost to a crash cannot be recovered. Live migration remains closed.

**#77 · Synthetic file transfer.** The [resume checks](v2/FILES_GATE.md#reproducing-the-interrupted-transfer-for-77) now measure exact remaining payload and validate partials after interruption. Two 64 MiB local smoke runs passed. Operational key delivery, multi-host trials and independent review remain open.

**21 December 2026 · #72 · P0 preview.** [Peer key continuity](v2/IDENTITY_GATE.md#peer-key-continuity-in-the-p0-preview) now retains the original root, records mismatches across restart and holds new direct sends and queued desktop mailbox dispatch for that peer. Upgrading synthetic schema 7 fixtures resets unverifiable marks on pinned contacts. Live replacement, directory freshness under partitions, independent review and migration approval remain open.

**21 December 2026 · #80 · RES.** [PR #169](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80#issuecomment-7934134933) integrated paired sender measurements at `1363065`. The [two-way fixture](v2/MEDIA_GATE.md#two-way-voice-across-namespaces) adds simultaneous transmit and receive on both private links. The shared-host setup cannot qualify the product for relay-only calls or attest to membership removal. No gate changes.

**21 December 2026 · #80 · RES.** [PR #168](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80#issuecomment-7933253319) integrated paced Opus and the audio clock test correction at `4437fc2`. The [publisher comparison](v2/MEDIA_GATE.md#paced-opus-subscriptions) adds ordered two-worker preparation, serial controls and per-tick dispatch measurements in the isolated fixture. Production call keying, member removal, peer isolation on separate devices and independent review remain open.

**#80 · test correction.** [Cumulative sample accounting](v2/MEDIA_GATE.md#audio-clock-control-for-the-separate-mac-test) removes per-refill rounding drift from the Mac audio simulation. The first trial at `7e45ce8` predates the correction. Operational audio and acceptance thresholds are unchanged.

**21 December 2026 · #80 · RES.** [PR #167 integrated](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80#issuecomment-7931424231) at `b7e4004`. The follow-up exercises [paced Opus subscriptions](v2/MEDIA_GATE.md#paced-opus-subscriptions) with clean and predefined loss schedules. The socket-free matrix checks codec and routing logic. Linux CI separately checks paced namespace delivery. Neither qualifies a real call, the media key lifecycle or the production gates.

**21 December 2026 · #80.** [PR #166](https://github.com/sathvikgajula/hybrid_messaging_system/pull/166) is integrated at `4cd520a`. See the [short and sustained measurements](PROJECT_MEMORY.md) for the P0 native poll. The [relay follow-up](v2/MEDIA_GATE.md#receiver-verification) changes the isolated research benchmark to require authenticated contents at every receiver. No operational media, deployment or physical gate changes.

#80 · [15.89 fps diagnosis and new measurements](v3/VIDEO_EVIDENCE_2026-12-21.md#why-1589-frames-per-second) covers bounded cold-start decoding, explicit losses and the optional ten-minute native test. Physical presentation, audio and production gates remain outstanding.

[Video evidence and reproduction](v3/VIDEO_EVIDENCE_2026-12-21.md) · PR #165 is integrated at 12f8a89. The follow-up is a private P0 candidate. It changes Mac video scheduling and reports observed source IDs. No production or physical approval.

**2026-12-21 · P0 candidate on 5db8350.** The [December 21 checkpoint](v3/HANDOVER_2026-12-21.md) records a reproducible control/voice sequencing regression, the updated frame reader, capacity replay, fresh MLS and file measurements and blocked tests. Production D, G, Media, permissionless, SOVS2 and P2 remain closed. All eleven Milestone 18 issues remain open. The first two #165 macOS runs failed the playout minimum. The [bounded decoder and clock changes](MEDIA_QUALITY_ACCEPTANCE.md#first-pr-run-and-bounded-decode) preserve the thresholds and add a ring admission check. Use native CMake/CTest and platform commands for active work.

**2026-12-15 · Final Consolidation & Milestone 17 Retirement.** Owner-authorized retirement of legacy Python Milestone 17 (`Corrective PQ migration (COR)`) completed: all 16 legacy V1 issues (`#37`–`#40`, `#42`–`#53`) closed as superseded (`not planned`), every surviving security/reliability/migration/benchmark obligation transferred to active Milestone 18 issues (`#72`–`#82`) and documented in [LEGACY_RETIREMENT.md](LEGACY_RETIREMENT.md), Milestone 17 closed, and merged remote branch `v3/epoch-private-enrollment` deleted. Hardened `PendingWireOutbox` (`native/include/sealed/outbox_codec.hpp`: `SPWO1` checksum / `SPWO2` keyed HMAC-SHA-384, OS exclusive lock, symlink-safe reads, global/per-peer/byte quotas without FIFO eviction, conflict/overflow refusal), reconciled exact 11/11 codec fuzz parity across Release and Clang ASan/UBSan, and added the Linux `ip netns` + `tc netem` air-gapped blackout script (`deploy/controlled/netns_blackout_check.sh`). Production Gates D & G, `permissionless`, and `SOVS2` operational ZK acceptance remain **CLOSED**.

**2026-12-15 · Post-PR #151 blackout independence & codec fuzzing hardening.** PR #151 merged to `main` (`e74fd70`). Added crash-safe write-ahead `PendingWireOutbox` (`SPWO1`), hardened desktop emergency termination, `blackout-independence-acceptance` (45/45 checks against real pure-PQ `sealed-mailbox-node` across `SIGKILL` crashes, offline queuing, ACK recovery, tamper/replay/rollback rejection, and SFrame A/V rekey), `codec-fuzz-regression` (10 codecs, 15,000+ mutations under Release & ASan/UBSan), offline Winterfell 0.13.1 STARK measurement, and the Adopt/Reject/Defer research matrix. Production Gates D & G, `permissionless`, and `SOVS2` operational ZK acceptance remain **CLOSED**.

**2026-12-15 · PR #151 follow-up.** Linux header portability and MSVC literal limits are addressed in the native tests. The [research notes](RESEARCH_REFERENCES.md#research-integration-boundaries) distinguish the enrollment checker from integration, and the workspace benchmarks now separate utility, matrix diagnostics and modeled payloads. Production gates D and G remain closed pending review and hardware evidence.

**2026-12-14 · v1.0-alpha research & software readiness profile.** [Modules A–J](IMPLEMENTATION_STATUS.md) and [Project Memory](PROJECT_MEMORY.md) track all software, cryptographic, and hardware gates. Multi-process dealerless committee DKG/MVBA (`sealed-committee-node`, 4 & 7 nodes with `SIGKILL` recovery & `EpochFinalityCert`), malicious-secure Ristretto255 OPRF+Pedersen-VSS MPC & collaborative public tracing (`research-malicious-cts`), general LSSS access structures (`research-general-access-lsss`), crash-safe 3-phase WAL hardware ratchet reconciliation & quantum interfaces (`research-ratchet-quantum`), endpoint HAL / reliable LoRa control plane / blind QOTP delegation (`research-modules-def`), CLI/Desktop transparent capability status + QR pairing URI + emergency termination, and official standards KATs (`standards-kat-verification`) are locally verified under Release and ASan/UBSan. [Physical validation](PHYSICAL_VALIDATION.md) remains pending for discrete TPM 2.0, Meshtastic radios, physical iOS/Android devices, confidential display, external audit, and quantum hardware.

**2026-12-14 development profile.** [Volatile terminal and recovery](VOLATILE_TERMINAL.md) adds a Linux loopback text application, authenticated in-memory shard reconstruction and a local guarded identity transition. Desktop persistence, device testing, distributed enforcement, hardware and quantum dependencies remain open. Earlier checkpoints below are historical.

**Acceptance checkpoint: 2026-12-07.** See the [consolidation PR](https://github.com/sathvikgajula/hybrid_messaging_system/pull/66) for the exact reviewed head, merge commit and CI. The six source tips below are historical inputs, not six active branches. `main` before integration was `6b364f5608bff374cdbfbb99c5b69199435a4bc5`.

| Stream | Branch | Tip |
|---|---|---|
| XFTP / COR-11 | `pqc/cor-11-upload-relay-publication` | `07d667d` |
| Foundations | `pqc/cor-foundations-acceptance` | `67e1bb1` (`24ec0aa` evidence) |
| Rotation | `pqc/cor-05-pq-rotation` | `e111897` (`65816d5` impl) |
| Hybrid TLS | `pqc/cor-15-hybrid-tls` | `ad7594c` |
| Media | `pqc/cor-14-media-capability` | `e1fc5fb` |
| Benchmarks | `pqc/cor-16-17-app-benchmarks` | `7c9897e` |

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  

## Archived V1 combined verification

Historical V1 only. The archived command was `.venv-pqc/bin/python -m pytest tests/ -q --tb=line -ra` using isolated relay and client data. The [consolidation inventory](CONSOLIDATION_INVENTORY.md) records functional verification. The local Python cryptography backend and the interpreter's TLS stack are distinct; a passing ML-KEM test does not establish a hybrid TLS connection.

## Completion taxonomy (mandatory)

| Status | Meaning |
|---|---|
| Designed | Architecture/spec/ADR exists |
| Implemented | Operational code exists |
| Integrated | Application uses the implementation |
| Tested | Relevant tests executed successfully |
| Benchmarked | Relevant workloads measured |
| Verified | Acceptance criteria supported by evidence |
| Blocked | Unresolved dependency prevents completion |
| Deferred | Owner explicitly approved postponement |
| **Complete** | All applicable acceptance criteria satisfied |

An ADR / experimental harness / green CI / closed issue alone is **not** Complete.

## Honest reassessment of M00–M15

| Milestone | Honest status | Evidence / gap |
|---|---|---|
| M00–M02 | **Complete** | PR #10 |
| M03–M05 | **Complete** | PR #11/#13/#16/#17 |
| M06–M07 | **Mostly complete** | COR-07 live CLI process evidenced; long production soak / GUI interop still open |
| M08 groups | **Partial** | Epochs + membership pending; content fan-out durability expanding → COR-10 |
| M09 XFTP | **Partial** | COR-11 has resume/crash/padded recovery; max-size still open → #44 |
| M10 FS/PCS | **Designed + feasibility** | Not operational → COR-12/#13 (AGPL + review blockers) |
| M11 voice media | **Partial** | PQ signaling; DTLS-SRTP media; COR-14 capability harness @ `e1fc5fb` (not PQ media) |
| M12 hybrid TLS | **Staging + app HTTPS/WSS** | `ad7594c`: hybrid preferred/required via `.venv-cor15-app`; stock GUI OpenSSL 3.0.11 → #48 |
| M13–M15 | **Partial** | COR-16 harness started; COR-18–20 open |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | Verified | Milestone reconciled with backlog and traceability; testable Priority A criteria below. |
| COR-01 | #34 | Verified | Strict envelope/identity schemas, bounded JSON, authenticated field types, deterministic transcripts and ciphertext bounds. |
| COR-02 | #35 | Verified | Register and HTTP/WS policy reject incomplete/mixed/classical operational configurations; request-validation errors omit inputs. |
| COR-03 | #36 | Verified | Auth freshness vs seven-day open/retention; offline fetch, retry, ack and expiry. Unknown-age legacy rows have explicit operator treatment. |
| COR-04 | #37 | Partial | Durable accept/ack and recovery hooks; bounded client replay state and remaining lifecycle coverage. |
| COR-05 | #38 | Implemented + tested | Scoped authenticated rotation, history and outbox tested; broader GUI/contact acceptance remains. |
| COR-06 | #39 | Partial | Single-account live migration and pending-key recovery tested; multi-device/recovery acceptance outstanding. A classical backup is not a relay rollback. |
| COR-07 | #40 | Verified (network CLI) | Real CLI registration, reload, send, receive; invalid peer stops send. Full GUI interop/soak is not established by this CLI test. |
| COR-08 | #41 | Complete | Existing PQ-required cutover retained. |
| COR-09 | #42 | Partial | Encrypted keyfile, warm saves and growth samples verified; retained plaintext download partials and platform access/backup coverage remain. |
| COR-10 | #43 | in_progress | Group durability / scale |
| COR-11 | #44 | Implemented+Tested (partial) | Crash/padded/10MiB; 4 GiB transfer/recovery not verified |
| COR-12–13 | #45–#46 | blocked/design | Licensing + independent review |
| COR-14 | #47 | in_progress (not Complete) | Capability harness; no PQ media |
| COR-15 | #48 | Implemented+Tested (partial) | HTTPS/WSS hybrid; stock client + prod Caddy open |
| COR-16 | #49 | Benchmarked (partial) | App bench ≤10MiB; larger sizes open |
| COR-17 | #50 | in_progress | Outbox persist growth; capacity pending |
| COR-18–20 | #51–#53 | pending | Adversarial, packaging, final gate |

## Priority A acceptance boundaries

- COR-00: every COR maps to source/evidence, a milestone issue and a visible gap or acceptance decision.
- COR-01: invalid fields, types, lengths and ambiguous JSON fail closed; authenticated serialization is deterministic.
- COR-02: both HTTP and WS reject disallowed sender/recipient suites; invalid identities cannot register or authorize delivery.
- COR-03: eligible recipients can reopen queued ciphertext after the auth window; expired messages are rejected/purged according to the documented legacy policy.
- COR-04: process restart must not lose accepted pending deliveries or make duplicates fresh; retry/ack must be idempotent and failures observable.
- COR-05: only the current signer can authorize the scoped replacement; old sessions must lose authority, peers must explicitly re-pin, and interrupted operations must retain recoverable state.

## Native V2 work and V1 baseline

The [C++23 native provider check](../native/README.md) is a separate development
target. Its test fixture checks primitive interoperability against synthetic
Python baseline data. It does not implement V2 messaging or change any V1
acceptance decision above. V2 has no wire fallback to the Python application.

## Outstanding V1 transfer acceptance

COR-11: verify a full 4 GiB attachment with interruption/restart, digest-checked recovery and resource accounting. No capacity or power-loss claim follows from small transfers or process-crash tests. Use only the primary workspace per `AGENTS.md`.
