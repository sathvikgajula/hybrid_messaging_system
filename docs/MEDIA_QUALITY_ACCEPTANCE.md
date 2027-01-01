# What the private call preview actually measures

**31 December 2026 · Offline qualification.** [Scope and results](../native/bench/2026-12-31-offline/README.md) cover base a7b5e7e and the new local controls. P0 remains a controlled preview. P1 and P2 require independent qualification. Production remains blocked.

The Apple codec and main video path now require an actual encoder. Unavailability fails that qualification. The separate Linux test encodes 90 frames with an external software codec and verifies all decoded IDs through three SFrame epochs. It supplies no hardware measurement.

[Video evidence and reproduction](v3/VIDEO_EVIDENCE_2026-12-21.md) · Follow-up to 12f8a89 • The new fixture measures completed encoding and final send separately. Previous asynchronous submission figures below are historical.

**2026-12-21 · #80 · P0 candidate based on 5db8350.** The device and production gates remain open requirements. See [measurements](../native/bench/2026-12-21/), [network policy](TRANSPORT_QOS.md) and [reproduction](v3/HANDOVER_2026-12-21.md).

## Voice regression and acceptance

The bridge rejects call setup and acceptance before signaling or requesting device access when the media module or Opus is missing. Previously the native sender could send encrypted PCM while the receiving playout thread required Opus. The isolated codec research fixture remains separate. The no-Opus build checks the explicit refusal even for a synthetic call.

The [published RFC 9605 vector](https://www.rfc-editor.org/rfc/rfc9605.html) for suite 0x0005 uses a 16-byte base key. The new test checks the header and provider ciphertext and tag from the published derived key, nonce and associated data. It also requires the operationally relevant 32-byte base-key profile to refuse that shorter input. The existing separate 32-byte test exercises derivation and round trip. This is partial interoperability evidence.

On both versions, interleave 30,000 authenticated voice payloads with one control report every 25 frames after the first. Deliver alternating reports, reject their replay, require one fresh SFrame counter per encryption, zero missing voice slots and no loss-induced backoff on the clean source. This is ten minutes of **virtual time** with one-byte payloads. It measures sequencing. It does not play ten minutes of audio.

| Implementation | Reports sent / delivered | Missing voice slots | Final modeled bitrate target |
|---|---:|---:|---:|
| Original | 1,199 / 600 | 1,199 | 200,000 bit/s |
| Candidate | 1,199 / 600 | 0 | 2,000,000 bit/s |

The sender advanced its voice sequence for control traffic. The receiver removed the control packet before playout. With 4 ms modeled jitter, the spurious loss was enough to repeatedly reduce the target. Feedback now consumes an independent SFrame counter as before and leaves the next voice slot alone. The authenticated header layout and cipher suite are unchanged. An old sender can still produce gaps. Test matched builds in the preview. No cross-version or live throughput claim follows.

On a missing slot the old loop could emit reconstructed audio and its successor on one tick. The new 20 ms clock tries FEC once and retains the successor for its own tick. A future gap of eight slots or more re-primes the queue, discarding stale buffered sound. This trades continuity for freshness. Empty queues wait, so idle periods and re-primes are distinct from counted loss. Feedback still uses observed voice samples. Silence and missing video can be invisible to the controller.

## Real Opus, synthetic arrivals

`media-playout-clock` also exercises duplicates, reordered packets, burst loss, rollover and outage recovery. The [64 rows](../native/bench/2026-12-21/audio-matrix.csv) cross 20/50/100/200 ms RTT with 0/10/30/60 ms maximum added delay and 0/1/3/5 percent deterministic loss. Each row uses 400 mono 48 kHz Opus frames, 960 samples per frame, encrypted separately. The first packet gets exactly half the RTT. Remaining arrivals add seeded, nonnegative jitter. The clock ticks every 20 ms and starts after two queued packets.

- 25,600 sent, 576 deliberately dropped, 26 late, 24,998 played directly, 598 FEC requests and 4 explicit PLC decisions. Opus may conceal a missing frame when FEC data is absent. The FEC count cannot measure recovered speech.
- 21 post-start idle ticks across all rows. Maximum observed occupancy was five packets within the eight-slot window. The maximum sequence span does not bound wall-clock latency during suspension.
- Row p95 ranged from 40 to 180 ms. Percentiles are nearest ranks for direct packets from virtual source time to playout decision. They exclude drops, repair, encoding time, audio device buffers and acoustic delay. The fixed loss pattern avoids a terminal loss and does not represent a distribution of radio conditions.
- All clean rows require zero gaps, concealments, late packets and idle ticks. The harness checks both arrival accounting and exactly 400 output slots per row. An unavailable Opus provider omits this matrix and prints a skip.

## Video and frontend

The [historical report](https://github.com/sathvikgajula/hybrid_messaging_system/pull/164) recorded 90 sent and 90 reassembled videos, 82 RGBA updates, 45 sent and received audio frames and zero observed decryption failures. Its 29.42 fps counted **reassembly**. The 1.81/3.23 ms p50/p95 measured sender work through asynchronous submission. The 6,370.83 bytes per video denominator included other received traffic. The old separate 320-pixel JPEG microbenchmark reported 26.47 ms and 13,562 bytes. Ratios between those different workloads cannot establish a speedup or compression gain. The previous 180 ms timer capped polling at 5.56 Hz.

The current checks observe three different boundaries.

1. On Apple, `media-codec-only` embeds an eight-bit source ID in 720p synthetic NV12. It flushes each encode, encrypts, decrypts, reassembles and checks decoded RGBA against the exact source sequence. Its CSV measures in-memory work and encrypted video bytes. Exit 77 explicitly means the encoder was unavailable. The current local run skipped.
2. `media-quality-acceptance` has a three-second Apple UDP case with 90 video submissions one way, 150 audio submissions each way and a decoded-ID check at the native frame poll. The current version reports completed send cost, p50/p95/p99 through poll, unique poll fps, reassembly and combined byte counts separately. Retained smoke thresholds include 24 reassembled fps and 20 distinct updates **total**. An unavailable encoder skips the video subsection. The separate 100-cycle test checks local JPEG framing, camera-off and post-stop slots. The local UDP bind failed before those cases. A passing smoke check alone cannot satisfy the product targets below.
3. The React tests use mock IPC and a canvas spy. They check first-frame drawing, duplicate suppression and invalid framing. Binary `SFRG` bytes 5–7 now hold a little-endian JPEG length or zero for RGBA. Update host and UI together. At most one frame per direction is accepted, RGBA dimensions are bounded at 1920 × 1080 and JPEG input at 256 KiB. The JPEG dimension check occurs **after** platform decoding. Decoder isolation and pre-decode memory qualification remain open. The UI counts completed canvas writes over elapsed time. A write says nothing about scanout.

## First PR run and bounded decode

[Run 50881220098](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50881220098/job/157053035235) at `02c0454` failed on hosted macOS. Bob received 150 voice packets but emitted only 27 playout callbacks. All 90 pictures reassembled (28.15 fps), yet the native poll observed 26 distinct updates (8.13 fps) with 521.54 ms p95 and 762.49 ms p99. Decrypt failures were zero. The separate codec-only test passed. This is evidence of missed output, insufficient to attribute the entire delay to one component.

Code inspection showed that receiving voice could wait on synchronous VideoToolbox decode, asynchronous frame completion and pixel conversion. On Apple the receive thread now hands off both video formats in arrival order to one worker. After a [one-time startup allowance](v3/VIDEO_EVIDENCE_2026-12-21.md#startup-and-steady-state) it holds up to six pending compressed frames (at most 3 MiB of payload, plus one in progress, decoder allocations and display slots). Overflow discards the pending chain. Prediction resumes on a sender-marked keyframe, with feedback requesting refresh after rejected deltas. This is a backlog limit, with no time guarantee. Stop signals the worker and joins it before invalidating the decoder and clearing display slots. Dedicated Apple playout and receive workers request interactive and user-initiated scheduling respectively. Scheduling remains best effort.

`media-playout-clock` checks overflow, keyframe recovery, ordering and format changes without hardware. The UDP test checks received JPEG publication before teardown and prints audio sequence resets, clock overruns, FEC requests, PLC, queue discards and failed decode submissions. The 125-callback minimum still counts concealment. The latest PR and merged workflow logs, when available, govern the follow-up result. The initial local package and recorded CSV files in the evidence directory predate this change.

## Late wakeups and the output buffer

[Run 50885671527](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50885671527/job/157068526349) at `9af1ca1` again failed. The worker version received 150 voice packets in both directions. Bob logged 58 callbacks, 38 playout overruns and 11 queue resets. It reported 90 reassemblies, 12 video queue drops, zero reported decode submission errors, 46 distinct polls (14.51 fps) and 103.38 ms p95. Host differences and simultaneous changes prevent attribution to any single change.

The old timer replaced the entire elapsed interval with a single decision after a late wakeup. A 60 ms wake period therefore serviced only one of three due slots. The follow-up preserves the absolute 20 ms phase. A late wakeup may refill up to six elapsed slots, counting older skipped deadlines separately. Each slot allows just one play, repair, conceal or wait. Packet arrival can wake the worker to recheck the deadline. No audio device callback waits for this worker. A long pause can still interrupt sound.

The previous CoreAudio producer could move the consumer cursor on overflow. The shared ring now rejects an entire incoming frame if accepting it would exceed 5,760 samples (120 ms) and counts that event. The render callback is the sole reader during playback. The native bridge reports overflow, render blocks with underruns, worker overruns, skipped slots, jitter resets, compressed video queue drops and decode submission errors. Counters are diagnostic and have different units.

Deterministic tests cover early, late, repeated and suspended wakeups, 150 ordered slots with 60 ms wakeups, overflow, wrap and clearing. The Apple UDP test additionally requires at least 125 accepted PCM frames in the actual ring with a simulated 48 kHz consumer. It retains the 125-callback minimum. A callback is a refill, not a rendered sound. Physical output, drift, speech quality, echo and A/V synchronization remain unqualified.

## Qualification still required

Use two separately administered, consented devices on owner wiring or a private access point with WAN physically disconnected. Use disposable test identities, local pins and generated visual counters and tones. Verify the link has no default route or external name service and capture interface counters for the entire run. Exercise fresh provisioning, restart, revocation, mailbox outage and signed update verification. Preserve timing and counts only. No personal recordings.

- Measure both screens against one calibrated external high-speed camera and audio against a common-clock stimulus and output sensor. Record frame interval, exposure and calibration uncertainty. If using separate clocks, bound offset and drift before and after each run. An unbounded clock error invalidates one-way results.
- For ten continuous minutes at 720p30 check at least 24 distinct presented fps, median video at most 150 ms and p95 at most 250 ms. Target two-host p95 audio at most 200 ms with 150 ms preferred. Log A/V skew, freeze durations, missing audio, queue depth, CPU, RSS and power. Exercise 100 repeat calls, device switches, refusal and revocation, camera off, mute, background, outage and teardown. Reject retained frames and automatic insecure reconnection.
- Repeat with real bandwidth changes and burst losses, competing messaging and 256 MiB then interrupted 4 GiB files. Record receipt latency, reconstructed hashes and fairness. Qualify the relay separately at 2/6/25/50 with disclosed subscriptions and membership churn. Verify removal and no media keys at the relay. See [field requirements](PHYSICAL_VALIDATION.md).
