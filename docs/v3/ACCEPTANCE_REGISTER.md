# Milestone 18 acceptance register

**2 January 2027 · After [PR #200](https://github.com/sathvikgajula/hybrid_messaging_system/pull/200).** [Measurements and limits](../../native/bench/2027-01-02-dispatch/README.md) separate 2,947 prior hosted ARM misses from 5,595 new Linux VM misses in 7,500 ticks each. Linux repaired 90 H.264 pictures and passed 30 QUIC loopbacks. Capacity sharing is simulated. ProVerif passed 47 symbolic checks, CryptoVerif 19 conditional queries, and three bounded state models passed safety checks. Ten Rust binding declarations now have historical reference texts. Distribution review remains open. Qt serves the optional P0 preview and tests. P1 uses a Linux terminal. Keep #72–#82 and all unmet gates open. Production requires physical trials, independent hosts, external reviews and local owner signing.

**2 January 2027 · After [PR #199](https://github.com/sathvikgajula/hybrid_messaging_system/pull/199).** [Measurements, commands and scope](../../native/bench/2027-01-02-assurance/README.md) cover the Linux deadline failure, Apple clock and callback changes, paced datagrams, simulated contacts, desktop holds, conditional D2b proofs, bounded checks and shared-root RES admission. The 2,957 earlier work misses were on Linux. Two hosted macOS duplex trials at f9c2616 admitted only 100 of 150 audio frames. The follow-up separates the clock and codec workers and preserves the 125-frame minimum. No owner Mac result is recorded. Mixed OpenMLS and mls-rs recovered across two clean, NIC-free QEMU boots with a controller-held digest. Three replay checks and a stale digest were refused. Android API 35 publisher and subscriber code compiled. Device interoperability and power-loss recovery remain open. Ten Apple dependency records still contain declarations only. Keep #72–#82 open and Production blocked pending full acceptance, independent hosts, physical trials, third-party reviews and local owner signing.

**1 January 2027 · macOS focus qualification.** [PR #198](https://github.com/sathvikgajula/hybrid_messaging_system/pull/198) passed all seven checks and [independent replay](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53227485493) before merging. On the [merged tree](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53227618543) the macOS WebView timed out waiting for initial focus and bootstrap on two hosts. A queued retry had no runner. That run cannot qualify main. The revised fixture waits for event-loop dispatch, keeps the helper initially unfocused and checks real key-window transitions with a status-only refresh. Require three consecutive launches, the same 15-second stage and 60-second process limits, and unchanged empty Tauri permissions. Release and device gates remain closed.

**1 January 2027.** [Candidate checks and limitations](../../native/bench/2027-01-01-field/README.md) cover protected base 193d1cc, mixed MLS rosters, delivery and veto models, offline forwarding, desktop trust and media timing. The [four-worker hosted run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53214672859) finished 22,500 synthetic 50-slot ticks under 12 ms, including 7,500 paced ticks with no late finishes. The loaded eight-worker host missed deadlines. Field performance remains unverified. Production and issues #72–#82 remain blocked on the outstanding acceptance evidence.

The [first Linux transfer run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53209815886/job/164781334030) recovered 4 GiB locally and after interrupted loopback delivery. Both digests matched. All reported per-process memory values were below 32 MiB. The [iOS subscriber check](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53212312618/job/164783856096) passed with the scoped SDK. Physical trials and independent reviews remain open.

[Follow-up verification](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53211561523) covers five conditional CryptoVerif queries and bounded Kani, Miri and CBMC checks. [QUIC DATAGRAM trials](../../native/research/media_relay/DATAGRAM.md) exercised paced SFrame and ciphertext parity on loopback. The Metal path requires Apple qualification. The original iOS job selected an older SDK. Use Xcode 26.3 specifically for the isolated Aware subscriber. A passing isolated run does not replace any of the seven protected checks.


Reviewed on 31 December 2026 against [beb80715](https://github.com/sathvikgajula/hybrid_messaging_system/tree/beb80715aaf8b2d036f1ccedb5161075ed5de010). All eleven issues were open. The acceptance text and inherited requirements below are from the issue bodies and retirement comments. For each item, use the [evidence ledger](COMPLETION_LEDGER.md) and its linked measurements. A procedure below specifies work to verify. It does not attest to its completion.

Sequence the work by the dependency numbers in each issue. Keep research runs isolated. Preserve denied activations through measurement and require merged evidence before resolution. Dated issue comments may predate later engineering.

## [#72](https://github.com/sathvikgajula/hybrid_messaging_system/issues/72) V2-04 Identity and directory

Acceptance: Separate device/root/recovery roles; verify link/rotate/revoke, first-contact trust, witness freshness/consistency, equivocation and partitions; review exact credentials before activation.

Dependencies: 01, 02, 03. Related V1 issues (not superseded): #38, #39.

- **From #38 (COR-05):** Surface unexpected PQ identity key changes explicitly in verification UX/API; require authenticated ML-DSA/ML-KEM rotation with explicit user-visible trust impact; reject unsigned/unauthenticated identity replacements on all operational paths; test rotation success and unauthenticated-update rejection.
- **From #39 (COR-06):** Any legacy account/data migration must be offline, explicit, fail-closed, publish/use pure-PQ identity material only, block classical-only operational send/receive, never restore active classical ratchets (an old local backup is NOT a relay rollback), and cover multi-device/recovery acceptance.

**Execution and exit evidence**

Start with identity-recovery-freshness and controlled-directory-freshness. Provision three separately administered witness stores and take one offline through a rotation. Compare signed heads at both peers. Require visible contact changes, an explicit trust decision on each device, a persistent send hold at expiry or uncertain time, and refusal of rollback. Reconcile recovery on a fresh device after the full veto period. Keep signing local, checkpoints at most five minutes old and renewal explicit. Record independent credential review.

## [#73](https://github.com/sathvikgajula/hybrid_messaging_system/issues/73) V2-05 Direct session gate D

Acceptance: Compare pinned reviewed deniable asynchronous pure-PQ candidates; verify identity, FS/PCS healing, prekeys, replay/loss/restart and licensing on synthetic data. No activation without complete composition review.

Dependencies: 01, 02, 04. Related V1 issues (not superseded): #45, #46.

- **From #45 (COR-12):** Maintain honest spec/status distinguishing dev candidates from authorized production messaging; use reviewed libraries and approved suites only (no unreviewed AGPL or novel lattice crypto); keep direct-session activation gated behind explicit owner authorization, tests, and expert composition review.
- **From #46 (COR-13):** Document PCS/ratchet threat assumptions and library dependencies; enforce fail-closed behavior on ratchet desync, replay, and skipped-key eviction bounds; verify post-compromise healing semantics independently.

**Execution and exit evidence**

Reproduce the candidate comparison and licensing review in Gate D. Run direct-session, crossed-initiation, vault and lost-reply tests, then both proof drivers. Check a separate implementation against byte fixtures for both arrival orders, skipped keys, prekey reuse refusal and exact-session ACKs after restart. Never retain an old root or KEM seed to accept an unseen turn. Review the implementation against each P1–P7 claim and obtain owner approval. Signed setup deniability is outside the approved claim.

## [#74](https://github.com/sathvikgajula/hybrid_messaging_system/issues/74) V2-06 MLS gate G

Acceptance: Verify exact pure-PQ suite, interoperable encodings, fork/epoch/role recovery and malicious delivery; benchmark 32/100/500/1000 leaves. No unreviewed MLS variant.

Dependencies: 01, 02, 04. Related V1 issues (not superseded): #43, #45, #46.

- **From #43 (COR-10):** Group send/receive must use operational PQ suites with authenticated membership semantics; fail closed on missing member PQ keys; document measured scalability limits and fan-out costs; support durable retry of partial group fan-out failures without FIFO-evicting unresolved ops or regenerating already-accepted envelopes.
- **From #45 & #46 (COR-12, COR-13):** Reviewed PQ FS/PCS group session architecture, fail-closed desync/epoch handling, and explicit non-implementation/gated status until authorized.

**Execution and exit evidence**

Replay both engines with the pinned draft profile and the four leaf counts. Collect per-operation bytes, tails, peak memory and fan-out queue growth. Exercise concurrent and withheld commits, removal, old proposals, rejoin, history authorization and partial recipient completion through durable application state. Resolve a single authenticated order, retain accepted ciphertext and reject stale versions across worker and supervisor crashes. Repeat against final identifiers and submit the exact suite for composition and license review.

## [#75](https://github.com/sathvikgajula/hybrid_messaging_system/issues/75) V2-07 Pure-PQ transport

Acceptance: Verify negotiated TLS group and PQ peer authentication, trust rotation, QUIC/HTTP3 and equally secure H2, 0-RTT disabled; fail closed on downgrade.

Dependencies: 01, 03, 04. Related V1 issues (not superseded): #48.

- **From #48 (COR-15):** Deployable, verified PQ TLS configuration with separate verification of negotiated key-exchange group (`MLKEM768`) and peer certificate signature algorithm (`mldsa65`), explicit certificate/pin handling guidance, honest documentation of unsupported environments, no silent weak fallback, and no claim that application E2EE replaces transport hardening.

**Execution and exit evidence**

Keep H2 and H3 mandatory. Correlate each proof of MLKEM768 and ML-DSA-65 with pins, rotation, no early data, byte-level framing and measured impairment. Repeat across private hosts and Windows packages with active connections, stale pins and interrupted requests. Record first connection and reuse tails separately. Reject unsupported negotiation.

## [#76](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76) V2-08 Relay and mailbox harness

Acceptance: Synthetic independently provisioned nodes, bounded expiring capabilities, durable receipts, retries, quotas and operator visibility tests. Separate routing and transparency gates; no public network.

Dependencies: 02, 03, 07. Related V1 issues (not superseded): #37, #50, #51.

- **From #37 (COR-04):** Persist replay window/state across process restarts; detect/reject duplicates or idempotently acknowledge per policy; document client and relay ACK semantics; enforce durable-before-transmit, bounded admission (count + byte budgets) without FIFO eviction of unresolved ops, stable operation IDs on manual retry, and defined pending-envelope behavior across rotation/migration.
- **From #50 (COR-17):** Profile CPU/memory/network hotspots and pending-outbox/DB growth; run capacity tests with documented assumptions without weakening crypto parameters.
- **From #51 (COR-18):** Adversarial/fuzz coverage for relay parsers and policy enforcement, tracked fixes, and independent review.

**Execution and exit evidence**

Run isolated node, expiry, cleanup failure and receipt cases, followed by the full-loss interval and restart trial. Compare the saved object digest and receipt independently of retry status. Reconcile disk bytes, reserved slots, replay state and tenant fairness under sustained mixed traffic with crash and delayed cleanup. Repeat with independent witnesses, storage, clocks and operators and have operators review metadata boundaries.

## [#77](https://github.com/sathvikgajula/hybrid_messaging_system/issues/77) V2-09 Files and shards

Acceptance: Reviewed streaming format, authenticated 3-of-5 reconstruct/repair, encrypted partials, persist-before-send, complete 4 GiB synthetic interrupted transfer, corruption/truncation rejection and measured amplification.

Dependencies: 01, 02, 03. Related V1 issues (not superseded): #42, #44.

- **From #42 (COR-09):** Encrypt resumable download partials at rest (never plaintext files relying only on filesystem permissions); prevent plaintext secret dumps in logs/diagnostics; record PQ storage persistence overhead.
- **From #44 (COR-11):** Wrap file keys strictly with operational PQ suites (zero classical fallback); enforce resource limits, cleanup, no-clobber publication, corruption/truncation rejection, and complete full 4 GiB interrupted transfer/restart with digest verification, bounded memory, and measured amplification.

**Execution and exit evidence**

Use the pinned Tink helper with both 4 GiB trials. Reconcile input and output digests, encrypted partials, cumulative wire bytes and peak storage. Interrupt and resume through three of five shards, with corruption, two losses, repair and no-clobber export. Repeat with private hosts and simultaneous calls. Require format and operational key-distribution review before enabling it.

## [#78](https://github.com/sathvikgajula/hybrid_messaging_system/issues/78) V2-10 Shared core and desktop

Acceptance: CLI and desktop interoperate using same client core; test authorized linking, offline history import with fresh trust and sessions, offline retry and parity.

Dependencies: 02, 04, applicable 05/06 and 07/08. Related V1 issues (not superseded): #37, #38, #39, #40.

- **From #37 (COR-04):** Durable replay protection and ACK semantics across restarts; durable-before-transmit outbox; bounded count+byte admission without FIFO eviction; list/retry/cancel UX preserving operation IDs; pending-envelope recovery policy across rotation/migration.
- **From #38 (COR-05):** Verification UX surfacing unexpected PQ key changes and explicit user-visible trust impact on rotation.
- **From #39 (COR-06):** Offline, explicit, fail-closed legacy history migration never restoring classical active ratchets; multi-device recovery acceptance.
- **From #40 (COR-07):** Networked CLI PQ integration (zero classical operational fallback, fail-closed on disallowed suites) plus CLI-to-Desktop and Desktop-to-CLI interoperability and soak using the shared core.

**Execution and exit evidence**

Exercise both client directions and the shared core. Preserve cancellation as terminal, peer ACK as independent, exact peer and envelope matching, unreadable-queue suspension, recipient-specific holds and bounded late-slot recovery. Test relink, fresh-trust import, UI focus and assistive navigation on packaged clients. Require multi-device soak and explicit offline migration rehearsal.

## [#79](https://github.com/sathvikgajula/hybrid_messaging_system/issues/79) V2-11 Mobile and platform vaults

Acceptance: Verify platform wrapping/lock/restore behavior, no restored active ratchets, opaque wakeups, no exposed keys or direct networking; measure battery and background limits.

Dependencies: 02, 04, 10. Related V1 issues (not superseded): #40, #42, #52.

- **From #40 (COR-07):** Shared-core interoperability across CLI, Desktop, and Mobile with fail-closed PQ suite enforcement.
- **From #42 (COR-09):** Platform-encrypted local stores (iOS Secure Enclave / Android StrongBox), zeroization/limits documentation, backup-exclusion coverage, no plaintext secret logs, and PQ persistence benchmarks.
- **From #52 (COR-19):** Verified cross-platform packaging/install paths, pinned OpenSSL/SQLCipher dependencies, and zero classical operational defaults.

**Execution and exit evidence**

Build the ARM64 app, verify the offline manifest, then exercise a separate x86_64 AVD and the ARM64 iOS simulator. Compare app state with CLI and desktop after link, lock, wake and fresh restore. Collect physical StrongBox and Secure Enclave evidence for lock, replacement, invalidation, backup exclusion and no active-session restore. Measure energy, thermal throttling and background termination on devices.

## [#80](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) V2-12 Media gate

Acceptance: Reviewed SFrame key management and sender limits; real relay-only peers, verify rekeys and no direct path; measure bitrate/latency/loss at 2/6/25/50 participants.

Dependencies: 05/06 as applicable, 07. Related V1 issues (not superseded): #47.

- **From #47 (COR-14):** Maintain honest documentation of media crypto posture; evaluate and implement reviewed PQ media protection (RFC 9605 SFrame) with no production claim until implemented, verified across 2/6/25/50 relay-only participants, and explicitly authorized.

**Execution and exit evidence**

Run the 400-slot audio matrix, private relay and ten-minute native video trace. Enforce polling rate, latency, maximum starvation and duplex counters together. At 2, 6, 25 and 50 independent peers, record bandwidth, jitter, gaps and actual presentation under loss, removal and rekey. Verify relay-only routes and sender limits. Require external review of SFrame key distribution.

## [#81](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81) V2-13 Permissionless admission

Acceptance: Reviewed PQ-compatible anonymous quotas, admission trust, double-spend/failure tests, operator diversity, bootstrap/revocation and economics; no public activation from tests.

Dependencies: 04, 07, 08. Related V1 issues (not superseded): #50, #51.

- **From #50 (COR-17):** Capacity, abuse, and bottleneck profiling for permissionless PQ admission without weakening cryptographic parameters.
- **From #51 (COR-18):** Adversarial/fuzz verification and independent security review of anonymous PQ admission credentials before any public activation.

**Execution and exit evidence**

Exercise closed-fixture quota accounting against duplicate submissions, expiry, revocation, clock changes and concurrent writers. Compare to the isolated proof-of-knowledge experiment. Require a reviewed PQ-compatible blind issuance and redemption protocol, independent issuer diversity, unlinkability analysis, revocation and economic bounds before integration. Demonstrate bounded capacity under load and independent review. No public issuer or fallback.

## [#82](https://github.com/sathvikgajula/hybrid_messaging_system/issues/82) V2-14 System and release acceptance

Acceptance: Reproducible workloads and raw measurements, platform builds/SBOM/provenance, secure PQ update/rollback, approved offline migration, independent crypto/systems review and explicit release approval.

Dependencies: All applicable packages. Related V1 issues (not superseded): #39, #49, #50, #51, #52, #53.

- **From #39 (COR-06):** Approved offline legacy data-migration runbook, fail-closed rollback notes, and multi-device recovery acceptance.
- **From #49 (COR-16):** Application-level PQ benchmarks (send/receive, offline delivery, attachments, warm SQLCipher state-growth profiling) with environment metadata and zero parameter weakening.
- **From #50 (COR-17):** CPU/memory/network profiling and capacity estimates under PQ sizes with measurement-driven optimizations only.
- **From #51 (COR-18):** Full adversarial/fuzz coverage, tracked fixes, sanitized public docs, and completed independent external cryptographic & systems review.
- **From #52 (COR-19):** Verified cross-platform packaging/runbooks, pinned dependency provenance/SBOM, and zero classical defaults.
- **From #53 (COR-20):** Complete traceability matrix, explicit out-of-scope/unmet list without invented claims, and written owner release sign-off.

**Execution and exit evidence**

Collect exact source and job identities, raw workloads, state-growth and capacity profiles. Double-build each supported artifact with pinned toolchains. Compare payloads and signed metadata separately. Reconcile all dependencies, notices and distribution terms. Exercise approved offline restore and authenticated update rollback refusal. Review the packet independently, repeat the physical checklist, then obtain owner signing and release approval.
