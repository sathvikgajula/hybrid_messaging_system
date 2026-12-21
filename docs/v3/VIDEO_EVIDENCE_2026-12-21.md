# Where video time goes • 21 December 2026

**Decision for #80, P0 only.** Keep a single submitted source on the serial Mac camera queue. Finish compression through that source's presentation timestamp before passing the result to the sender. This bounds application submissions to the codec. A slow encode or send may block that queue and lose camera captures. There is no wall-clock bound. The receiver keeps the existing independent compressed-frame worker. No new wire fields, users, codec dependencies, session rules, public service or profile changes.

## Why measure beyond reassembly

The [main macOS job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50890403542/job/157084888608) on [12f8a89](https://github.com/sathvikgajula/hybrid_messaging_system/commit/12f8a8928672dcd749de4c688b6f8e08505bd736) counted 90 reassemblies at 27.56/s but only 25 distinct decoded IDs at the native poll (7.66/s), with 19 queue discards. Capture to poll for those 25 had median 93.97 ms, p95 166.74 ms and p99 835.37 ms. Both peers received 150 audio frames. Bob recorded 142 refills, 141 simulated ring admissions, one reset, 44 late wakes and one skipped slot. No observed PLC, FEC or decryption failures in that run. Different runner loads and source scheduling confound comparisons.

An accepted asynchronous encode did not establish when the bytes would be available. The provider callback also did paced network work. The earlier trace cannot attribute all 65 unobserved IDs to one cause. An unbounded compressed backlog would delay recovery. Arbitrarily dropping predicted frames can break decoding until a refresh. Serial completion trades parallelism for a simple ownership rule. Test the cost against real cameras, including resolution changes and thermal throttling, before selecting a production architecture.

## State transitions and evidence

| Boundary | Behavior to check | Evidence and limit |
|---|---|---|
| Start or resize | Recreate session, apply the same requested settings, reset the presentation clock and request a refresh. Report provider hardware flag (−1 unknown, 0 no, 1 yes) and status of realtime, profile, delay and reordering setters. | [Mac codec](../../native/apps/bridge/vt_h264_mac.hpp). A setter returning zero cannot certify time, rate or actual SPS profile. |
| Capture | Select raw samples by camera presentation timestamp. Rebase after a long gap or timestamp reset and reject duplicate timestamps. Count rate-limit skips separately from provider drops and invalid times. | Six synthetic input rates from 15 to 120 Hz crossed with four target rates (10, 15, 20 and 30) for ten minutes of timestamps each. This exercises scheduling logic only. Real devices may supply fewer frames than requested. |
| Encode | The callback only copies and validates output under a separate lock. Drain through the submitted timestamp. A dropped or absent sample requests refresh. Submission or drain failure invalidates the session and requires restart. | [Apple completion semantics](https://developer.apple.com/documentation/videotoolbox/vtcompressionsessioncompleteframes(_:untilpresentationtimestamp:)), [synchronous decode with flags zero](https://developer.apple.com/documentation/videotoolbox/vtdecompressionsessiondecodeframe(_:samplebuffer:flags:framerefcon:infoflagsout:)). Apple's [low latency rate control](https://developer.apple.com/documentation/videotoolbox/kvtvideoencoderspecification_enablelowlatencyratecontrol) documents a High profile constraint and infinite GOP. Keep the Baseline and periodic refresh requests here. |
| Byte conversion | Copy across block segments. Require four-byte lengths and a complete sequence before converting prefixes. Require SPS, PPS and IDR for sync output within the existing limit. | [Conversion and offsets](../../native/include/sealed/video_frame.hpp), [truncation, malformed and refresh fixtures](../../native/tests/media_playout_test.cpp). Local output framing checks do not validate the remote decoder. |
| Send and stop | Return from the codec before sending. For more than four fragments use absolute offsets from one start, at most 800 µs per step with a nominal span under 12 ms. Late fragments may bunch. Detach and drain the camera delegate before teardown. | [Session](../../native/apps/bridge/call_session.hpp), [Mac capture](../../native/apps/bridge/media_native_mac.mm), [TN2445](https://developer.apple.com/library/archive/technotes/tn2445/_index.html). Count dropped captures separately from missing outputs. This is not per-packet congestion control. |
| Display | After the first binary canvas update, clear the stale remote canvas and show “Video paused” on a timer tick at least one second after the last distinct draw. Resume on a newer sequence. | [React component](../../native/apps/react-ui/src/components/CallsWorkspace.tsx) and [mock tests](../../native/apps/react-ui/src/App.test.tsx). Timers can be throttled. This indicator cannot detect every freeze or prove physical presentation. |

The older camera code discarded every second or third sample based on a nominal 30 Hz camera. At a 60 Hz input this could admit 30 images per second for a 15 Hz target. The new scheduler uses source time with 1 ms of tolerance. JPEG has its own 10 Hz limit. The UI distinguishes the last fully sent codec from the last received codec. Both start pending. Legacy JPEG snapshots are encoded to Base64 only on explicit request, with tests for camera-off, binary-only and legacy readers. The encrypted media path is unchanged.

## Reproduce the trace

Use the Release configuration in the [checkpoint](HANDOVER_2026-12-21.md) with Apple frameworks, Opus and loopback UDP. The [fixture](../../native/tests/media_quality_acceptance_test.cpp) generates 90 numbered 1280 × 720 NV12 images paced at 30 Hz and requests 900 kb/s. Both directions submit 150 tone frames at 20 ms intervals. Capture here begins before synthetic allocation. Polling shares the source loop and can slip when the source runs late. Rates include the final 80 ms drain without extra polls. The [workflow](../../.github/workflows/test.yml) retains the trace in the Mac archive or reports encoder unavailability explicitly.

```sh
ctest --test-dir build/native -C Release -R '^media-quality-acceptance$' --output-on-failure --no-tests=error
awk '/^frame_trace,/{sub(/^frame_trace,/, ""); print}' build/native/Testing/Temporary/LastTest.log > video-stages.csv
```

All times are microseconds on one steady clock relative to run start. For each ID read capture, input, completed encode, encryption, final send return and fragment count. The remaining fields are assembly, dequeue, publication and poll return **only for observed IDs**. Blank means unknown. The receiver can assemble before the final send returns. Never subtract across unsynchronized hosts. The gap metric excludes startup and trailing time. The tail includes the drain. Quantiles use nearest rank. The old asynchronous submission metric is not comparable to capture through send. These samples include no pixels, keys, device IDs or conversations.

Preserve the smoke minimums of 75 reassemblies at ≥24/s, 20 distinct updates **total**, 135 audio receptions each, 125 Bob refills and 125 simulated admissions, with zero observed decrypt failures. An encoder skip does not count as a measurement. See [physical qualification](../MEDIA_QUALITY_ACCEPTANCE.md) for the unchanged ten-minute presentation, sound and recovery targets.

## First hosted measurement on this branch

[Commit 965f7db](https://github.com/sathvikgajula/hybrid_messaging_system/commit/965f7dbaced91c092f66ea41bcfaa34e073ba335) · [Mac job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50899429531/job/157115784190) · [90 source observations](../../native/bench/2026-12-21/video-stages-965f7db.csv) · SHA-256 `1fb46a3699d07168eddf3ff6d0e0cb9fe7869793ff604b573d9ff46bbf7ba287`. Extracted from the job log with the same prefix removal as the workflow. All seven jobs passed on this revision. Later revisions require their own evidence.

| Metric | Main 12f8a89 | Initial candidate 965f7db |
|---|---:|---:|
| Reassembled / 90 | 90 | 90 |
| Distinct poll IDs / 90 | 25 | 48 |
| Distinct poll IDs/s | 7.66 | 15.25 |
| Observed capture to poll p50 / p95 / p99, ms | 93.97 / 166.74 / 835.37 | 33.12 / 98.08 / 826.41 |
| Queue discards | 19 | 22 |
| Voice received by Alice / Bob | 150 / 150 | 150 / 150 |
| Bob refills / simulated admissions | 142 / 141 | 150 / 150 |
| Bob late wakes / skipped slots | 44 / 1 | 29 / 0 |

The provider reported hardware 1, realtime, reordering and profile status 0, and frame delay status −12900 (unsupported in the SDK's VTErrors.h). The median improved on the observed subset while queue discards increased. The first ID spent 126.411 ms in encoding and 582.453 ms between dequeue and publication. IDs 1 through 24 had no native poll observation. Across 48 observed IDs, publication to poll p95 was about 83 ms. That interval includes scheduling and copying. This run cannot isolate the contribution of either. No decryption failures or submitted decode errors were reported. This is still below the desired 24 distinct frames/s before the WebView and display.

**Follow-up on this branch.** Report poll schedule lag and time in the native poll separately for all 90 calls, including empty polls. Build the two SFRG slots directly in one exact-size C allocation, transferring ownership to the existing free function. This removes an intermediate vector and duplicate copy in the C bridge. Rust still copies into an owned response. The lock still spans a snapshot copy. Exercise the C ABI with the synthetic JPEG pair, profile mismatch, unchanged cursor, camera-off and hangup. Neither the three-second fixture nor the virtual cadence test executes the ten-minute hardware trial.

## Local evidence before hosted CI

The local Release suite ran 66 cases with 55 passes, ten socket-dependent failures and one unavailable codec skip. Four selected media ASan/UBSan tests passed. The no-Opus build passed three refusal or playout checks with one capacity skip. Nine React tests and the UI build passed. The arm64 preview passed local signature integrity and a temporary-home smoke test. The audio matrix and capacity CSV replay matched the prior files byte for byte. No microphone, camera, speaker, panel, field radio, two physical peers or independent reviewer contributed evidence.

The [historical input hashes](../../native/bench/2026-12-21/build-inputs.sha256) belong to 12f8a89. This candidate changes the workflow to retain trace data. Preserve that manifest. See the [research update](RESEARCH_2026-12-21.md) for external evidence. All issues #72–82 and production gates remain outstanding.
