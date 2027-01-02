# Dispatch, media and evidence after PR #200

Protected base [4d6c2b0](https://github.com/sathvikgajula/hybrid_messaging_system/commit/4d6c2b0bbe95df94af9ed57d194703951a097b8f). This record separates executable checks, ideal models and deployment conditions. Subsequent hosted results belong to the exact run and tree in the PR and signed-in Actions artifacts. Production stays blocked.

## Clock and codec

The [PR #200 hosted ARM64 trace](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53282223006/attempts/2) came from test merge 35487ab, three workers. The source archive Sealed-Media-Measurements-200.zip has SHA-256 1bf3cda1ca097bc9443715c9ee16119c77f1d4b154300d732dd3143186a364c4. [Recomputed summaries](voice.json) include CSV hashes, all five quantiles including maximum, per-run counts and clustering.

For each scheduled 20 ms tick, work spans controller start through both barriers. It includes preemption. Attribute a miss at 12 ms to work alone first, then work plus unfinished prior tick, then work plus clock delay, then residual handoff. Delay and backlog overlap on one crossing. Add only their maximum. Of 7,500 hosted ticks, 263 crossed on elapsed work alone, 23 on prior backlog, 2,620 on wake and 41 on handoff. The 2,947 misses formed 1,965 runs within trials, 1,408 isolated. The longest was nine ticks in trial 21, indices 219 through 227. Prior telemetry cannot distinguish pure thread compute, temperature, migration or core class.

| PR #200 elapsed ms | Median | p90 | p95 | p99 | Max |
|---|---:|---:|---:|---:|---:|
| Work | 8.127 | 10.355 | 11.366 | 15.209 | 32.084 |
| Clock delay | 3.049 | 5.015 | 5.595 | 6.728 | 10.070 |
| Scheduled to done | 11.360 | 14.328 | 15.400 | 19.770 | 36.589 |

The new RES trial counts per-worker CPU across TX and RX separately, excluding waits outside a round. CPU is additive across cores. It counts OpenSSL malloc and realloc through installed hooks during all ticks, including the epoch switch. The trial precomputes directional contexts, wipes keys and checks interoperable packets. It authenticates all four subscriptions at each of 50 slots, decodes the selected two and probes all four every tenth tick. Each 250-tick run requires 50,000 authentications, 27,500 decodes and no PLC substitutions. This in-order clean path does not replace the operational replay window.

On Apple ARM64, [the build](../../tools/opus.sh) supplies NEON declaration guards and uses direct dispatch, avoiding the CMake runtime-detection dependency in [xiph/opus#407](https://github.com/xiph/opus/issues/407). The required check inspects both live caller references and linked implementations in SILK, CELT and DNN. A Mach clock uses a 250 µs final spin. [AudioWorkIntervalCreate](https://developer.apple.com/documentation/audiotoolbox/audioworkintervalcreate) creates the public audio interval for joined workers. Performance-core count limits concurrency when available. QoS cannot guarantee placement. Linux requests allowed cores and FIFO. Policy failure remains visible.

[DTX control](../../research/media_relay/dtx_cost.cpp) alternated two independent decoders on identical packets with libopus 1.6.1 on x86-64 Linux. For 7,186 short packets out of 12,500, thread CPU fell from 5,215,977,086 to 674,569,681 ns when skipping neural concealment for authenticated comfort packets. For longer packets it changed from 307,794,362 to 343,448,462 ns. Both returned 960 samples per input. Decoder complexity returns to 5 for loss recovery. The test measures cost and cadence only.

| Linux VM, eight workers, 30 × 250 | Median RX CPU ms | Median worker CPU ms | Elapsed work ≥12 ms | Finish ≥12 ms | Provider allocations |
|---|---:|---:|---:|---:|---:|
| Before selective comfort handling | 52.051 | 71.914 | 6,025 | 6,896 | 0 |
| After | 11.077 | 38.589 | 4,401 | 5,595 | 0 |

Both failed. FIFO was unavailable. The host load varied. Zero provider calls does not establish system-wide allocation or lock freedom. No owner Mac was attached. Run the following on each macOS candidate and retain failures.

```sh
bin=build/native/sealed-relay-voice-test
bash native/tools/opus_neon.sh "$bin"
"$bin" --deadline-30 voice-deadlines.csv
node native/tools/voice_timing.mjs voice-deadlines.csv "$bin" --strict >voice-summary.json
```

## Media scope

* Linux software H.264 loopback assembled 90 pictures across three epochs from 1,266 fragments. Repaired one erased ciphertext per picture before authentication. The receiver tracks completed timestamps per sender across serial wrap and rejects stale authenticated arrivals. The Apple codec fixture also checks bi-planar decoder output via luma identities.
* [QUIC experiment](../../research/media_relay/DATAGRAM.md) passed 30 fresh UDP loopbacks with ML-KEM-768, certificate pinning, early data disabled, no streams, four received DATAGRAMs and one repaired ciphertext each. This uses test feedback coordinates and the reference pacer. Pair repair alone cannot establish adaptive FEC probe efficiency.
* [Simulated capacity](capacity.csv) records FIFO, split and adaptive controls. In the fourth scheduler arm, 800/800 voice packets finished within 100 ms, 322 stale video fragments expired, 6,595,000 of 7,875,958 admitted bytes were bulk. Completions by four-second window were 4,485,000, 26,000, 93,000 and 1,990,000 bytes. The continuously backlogged prefix check covers admitted service. A 4 GiB descriptor represents demand. No 4 GiB transfer ran here.
* The Android instrumentation APK now tests six timestamped EGL frames into MediaCodec, AVC output into a second codec and a SurfaceTexture. A one-pixel GPU probe distinguishes successive black and white frames. Codec classification and unsupported configurations are reported separately. SDK 35 compilation passed with Java 17 and warnings treated as errors. No camera or network permission was added.
* Hardware capture, encode, GPU presentation and integrated transport need joint evidence. No zero-copy or parity finding for D3D11/DXGI, MediaCodec Surface, VA-API/Wayland or physical Apple devices follows from these tests. MoQ stays excluded.

## Verification boundary

* ProVerif 2.05 passed 47 assertions across 13 models. [Swap](../../research/formal/admission_swap.pv) uses precise actions and a shared root with two labeled honest sibling leaves and six public leaves. Both redemption orders are observationally equivalent under the ideal hiding equations. [Spend](../../research/formal/admission_spend.pv) separately checks origin, injectivity and progress including repeated proof rejection. Two holders and one epoch bound the model. Proof-system hiding, timing, wallet compromise and cross-epoch anonymity remain outside it.
* [CryptoVerif 2.13](../../research/formal/cryptoverif/README.md) replayed 19 conditional results with the pinned PQ library, including a second consecutive post-refresh send. Assumptions about extraction, erasure, fresh uncompromised entropy, signing and nonce derivation remain. This gives no full implementation refinement.
* TLC explored 204 outbox, 91 veto and 54 retention states. Apalache checked all three safety properties to depth 12. Eleven expected counterexamples witness reachable paths, including recovery after receiver abort and unilateral veto after invalidation of a prior reboot proof. Atomic receipt and payload commit and delivery of a veto before consumption remain assumptions.
* CBMC passed 41 shard-layout checks including segment tag minimality. Eight Rust tests passed with four generated properties at 1,024 cases each, seed 197. The fourth Kani harness covers every byte of partial-tail encodings through 40 bytes at MTU 120. Miri and Kani require separate runner evidence. No whole-program safety claim.

## Desktop and redistribution

| Path | Qt requirement |
|---|---|
| Optional P0 preview with SEALED_DESKTOP | sealed-desktop requires Qt6 Widgets. Private LAN calls also require Multimedia and Network. The macOS Qt preview packager remains active. |
| Qt regression fixtures | sealed-ui-shots, sealed-ui-test / desktop-ui-behavior and desktop-offscreen-smoke require the optional shell build. |
| P0 React / Tauri and sealed-desktop-bridge | No Qt dependency. The native Apple video surface and control overlay are separate from Qt. |
| Linux P1 volatile | sealed-volatile-terminal links direct-session and recovery. PTY, namespace and audit tests use neither Qt nor a WebView. |

Retain Qt for the preview and tests. It supplies no P1 isolation guarantee. No P2 or RES capability is promoted.

The [load inventory](../../tools/licenses/apple_imports.mjs) classified nine merged #200 arm64 executables. Only sealed-desktop and sealed-ui-shots import Qt directly. Only canonical system paths under /System/Library/Frameworks or /usr/lib count as OS-provided. For example Foundation, Metal, CoreMedia and VideoToolbox are platform dependencies when loaded from the system. Homebrew libraries, Qt, embedded frameworks and Rust code require separate review. Direct commands omit transitive and runtime loads.

The input Sealed-Dependency-Review-200.zip has SHA-256 d154e999403dd323a0afe4afef29407b95756fba7a3a888126734885a20debaf. Run `node native/tools/licenses/apple_materials.mjs EXTRACTED EMPTY_OUTPUT` from the repository root. Both locks and exact reviewed package identities are pinned. Private output maps 215 cargo and 149 npm locations to 126 distinct texts. All ten declaration records are Rust bindings. The MIT group is block2, objc2, objc2-foundation and objc2-encode. The alternatives group is dispatch2, objc2-exception-helper, objc2-app-kit, objc2-core-foundation, objc2-quartz-core and objc2-web-kit. Both historical MIT notices and applicable alternate terms retain upstream object IDs. Zero locations lack materials. [Contributor attribution](https://github.com/madsmtm/objc2/issues/826), SDK applicability, alloc-stdlib and selectors, Qt version, source delivery and the final distributed closure still require review.

The iOS SwiftPM resource declares app-only appearance defaults (CA92.1) and container file metadata (C617.1). Simulator checks validate the plist and package declaration only. Verify archived app contents, data use, [third-party SDK manifests and signatures](https://developer.apple.com/support/third-party-SDK-requirements/) independently. No iOS declaration is extrapolated to desktop settings.
