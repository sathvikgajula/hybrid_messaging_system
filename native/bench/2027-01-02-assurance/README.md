# Qualification after cad8465

2 January 2027. This page distinguishes new experiments from the earlier [field fixtures](../2027-01-01-field/README.md). Keep Production blocked. The owner must sign locally after device trials, independent hosts, release-specific notices and third-party review. No P0, P1 or P2 activation follows from these results.

## Media timing and rendering

[PR #199](https://github.com/sathvikgajula/hybrid_messaging_system/pull/199) identifies the earlier 2,957 work misses as a Linux VM result. Its aggregate measurements cannot attribute individual misses. The new [CSV](deadline.csv) and [summary](voice.json) use eight workers on a shared Linux VM. Thirty fresh runs each exercised 250 synthetic ticks at 50 slots with two selected decoders per receiver and all four every tenth tick. Each run authenticates 50,000 deliveries, decodes 27,500 and suspends 22,500. No microphone, real network or display participated. In this historical Linux CSV, qos=1 meant the no-op succeeded. Current non-Apple runs report zero. No Apple policy was requested on Linux.

| Milliseconds | Median | p90 | p95 | p99 | Max |
|---|---:|---:|---:|---:|---:|
| Clock wake after target | 0.135 | 0.744 | 2.259 | 8.079 | 47.061 |
| Controller handoff | 0.061 | 0.186 | 0.361 | 1.325 | 64.049 |
| Previous tick overhang | 0 | 8.665 | 36.553 | 153.526 | 236.007 |
| Two worker rounds, elapsed | 6.773 | 16.874 | 22.281 | 41.019 | 114.343 |
| Process CPU, summed | 29.858 | 64.830 | 82.713 | 139.744 | 434.118 |
| Target to completion | 7.388 | 28.685 | 56.938 | 173.526 | 256.007 |

**Failed timing gate.** Work took at least 12 ms on 1,510 ticks. A further 525 completed at least 12 ms after their target despite shorter work. 1,117 finished after 20 ms. Wake and overhang can overlap. For each tick, finish equals work plus handoff plus the larger of wake and overhang. CPU includes concurrent threads. Work includes preemption during either round. This host, compiler and load cannot establish an Apple scheduling cause or a speedup.

Build the Release research target against Opus 1.6.1. Run `sealed-relay-voice-test --deadline-30 file.csv`, then `node native/tools/voice_timing.mjs file.csv /path/to/sealed-relay-voice-test --strict`. The strict command requires Apple policy success and every work and target-to-completion interval below 12 ms. Opt-in macOS CI records the verdict in the checksummed artifact. A green build cannot substitute for the verdict. The deadline thread uses absolute Mach time and requests time constraints. The worker pool requests interactive QoS. Neither guarantees core placement. CoreAudio owns the device threads. Audio starts muted when requested, with session-owned rings and an activity scoped to the engine. Entry interval error and callback duration have distinct records. Maxima cover the session and quantiles cover the first 1,024 samples.

The macOS NV12 path submits the caller preview before encoding. Outgoing ringing grants only a local plane. No incoming offer starts capture. Compatibility paths remain. Physical capture-to-scanout, device callback distributions, non-Apple hardware paths, cross-platform surface parity and owner hardware retesting remain open.

## Datagram and contact tests

[30 independent Linux loopbacks](datagram.txt) used the [pinned ngtcp2 and SCReAM sources](../../research/media_relay/DATAGRAM.md). Each negotiated ML-KEM, checked the ML-DSA pin and disabled early data. All recovered a missing synthetic video ciphertext with SFrame authentication. Expiry, duplicate, reversed arrival, altered parity and either loss have separate controls. The sender charges preparation time against 100 ms and bounds reverse feedback. A first development run failed a combined assertion. The rerun records time at ingress so receiver arrival is separate from later test work. No field capacity or loss claim follows.

The send-order sequence includes losses. The reference controller receives distinct UDP handoff, ingress and feedback creation times. The grant rechecks the budget for parity. The shared queue tests include 2,700 alternating grants and pauses with full-MTU video competing with voice. The tests cover EDF replacement after refusal, expiration during stalls, media yields and the 10% byte floor on every accepted saturated prefix. Other traffic includes synthetic descriptors. The live product has no unified QUIC carrier. MoQ stays excluded. The radio checks exercise five-second simulated contacts, complete progress-hint loss, periodic data loss and coalesced replies. Sparse D2b assembly now budgets two passes. Tests cover 21 and 118 fragments under every third loss and 118 under every second loss, with all reverse hints discarded. A three-message BPv7 fixture traversed a local store restart. No Braid interoperability, full BPSec qualification, paired-device or RF result follows.

On Android API 35 the RES publisher and subscriber compiled and passed the marker and UDP checks. Both peers must be explicitly selected by the test host. A 15-second setup deadline ends when the socket opens. The session owner closes the borrowed socket through the trial. The Apple system-paired subscriber has separate discovery semantics. Neither the Android tests nor the Apple type check establish cross-platform or hardware results.

## Correctness and profile boundaries

[Hosted isolation run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53272221423) at b2b232c passed the four selected jobs. The roster scaling job was intentionally skipped.

- [CryptoVerif](../../research/formal/cryptoverif/README.md) 2.13 with the PQ library proved 5 + 6 + 6 conditional queries, with repeated correspondences. The single-session exercises model one compromise and an honest recovery contribution. Multiple sessions, active takeover, nonce derivation and concrete erasure remain outside the result.
- TLC visited 60 outbox, 81 veto and 54 epoch states. Apalache checked safety to depth 12 with nine separate reachability controls. Two prior snapshots and one current epoch are modeled. The unilateral veto model does not change the implemented signer policy.
- CBMC reported 0 failures in 52 header, 19 record, 24 shard and 33 dispatch properties. The [Rust suite](../../research/formal/rust-wire/check.sh) exercises parser properties, Miri and three Kani harnesses. These finite domains and the native round trips do not establish universal safety or a machine-code proof.
- Existing MLS scaling evidence is unchanged. The [two-boot Linux trial](../../research/custody/RESTART.md) passed at epoch 2 with two earlier and two new messages, three refused replays and a refused stale digest. The guest boots used a common external controller, software token, clean shutdown and no network. Independent monotonic custody, physical restarts and cross-engine release review remain outstanding. Suite 0x0021 stays in RES.
- [Shared-root admission](../../research/pq_zk_admission/epoch/README.md) accepted eight distinct tokens, rejected eight duplicates and found zero exact labeled request disclosures in eight redemptions. The prior disclosed-path comparator linked all eight. A token is 10,813,440 bytes. The new result measures direct disclosure only. Formal unlinkability, quantum soundness of the transform, independent review and transport suitability remain open.
- Rendered Chromium fixtures tested both themes, Arabic shaping at 200% text size, keyboard focus, disabled actions, retained drafts and key comparison. Qt remains a CI and packaging dependency. The unavailable-outbox bridge result preserves directory and call status.

## Private review

Run [collect.sh](../../tools/licenses/collect.sh) outside the source destination with an absolute new output directory and target `aarch64-apple-darwin`. Then run `node native/tools/licenses/supplement.mjs notices.json supplement.json review.json` in a private review environment using the corresponding absolute paths. Exit 2 signals unresolved declarations or missing text. The Apple scan produced 200 direct Cargo candidates, five supplemental candidates and ten objc2-family declarations. The UI scan produced 102 direct and 47 supplemental locations including CSS build input tracking. The tool checks file and supplemental package identities. For upstream Cargo submissions it also binds each source manifest to the path, revision and original bytes in the published package. All 11 such matches passed. The later upstream [license addition](https://github.com/madsmtm/objc2/commit/ee9a7ada2131f5944b8750428e265c15632f2a19) is recorded privately as a lead for review. Candidate text is subject to review. The desktop normal and build dependency tree contains neither mls-rs nor debug_tree. The isolated interop build enables debug_tree through mls-rs std. Neither SDK terms, model licensing, Android release closure, source delivery obligations nor binary distribution have been cleared.
