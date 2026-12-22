# Media gate (V2-12) — SFrame interoperability and isolated SFU relay

Target: [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html) SFrame with cipher suite **`AES_256_GCM_SHA512_128` (`0x0005`)**, relay-only SFU forwarding (zero media decryption keys on the relay), and call keys derived from an authenticated pure-PQ session or MLS epoch. **Operational media calls remain blocked** until Gates D/G supply reviewed PQ key establishment and real media codecs/transport are integrated.

## Candidate maintained implementation

| Candidate | License / Crypto | Finding |
|---|---|---|
| [cisco/sframe](https://github.com/cisco/sframe) pinned at `6a37f061f4eda0c6594c91ecf99b5ff498c8c124` | **BSD-2-Clause** (with MIT `gsl-lite` only for C++17; C++23 uses `std::span`), **OpenSSL 3** backend (`-DCRYPTO=OPENSSL_3`, zero BoringSSL) | **Preferred maintained production candidate.** Supports RFC 9605 `CipherSuite::AES_GCM_256_SHA512` (`0x0005`) and RFC 10079 `sframe::MLSContext` epoch derivation (`add_epoch`, `purge_before`). Verified locally in C++23 against OpenSSL 3.6.2 (Release + Debug ASan/UBSan). |
| Binutils `libsframe` | GPL | Unrelated stack-frame format — not media SFrame. |
| Homegrown AEAD wrapping | — | Rejected as production media stack. |

## Verified isolated research artifacts (`-DSEALED_RESEARCH_MEDIA=ON`, `OFF` by default in product builds)

1. **Bidirectional `cisco/sframe` interoperability (`native/research/media_relay/cisco_sframe_interop_test.cpp`, optional `-DSEALED_CISCO_SFRAME_DIR=...`, CTest `research-media-cisco-sframe-interop`)**:
   - Built against pinned `cisco/sframe` `6a37f061f4eda0c6594c91ecf99b5ff498c8c124` on OpenSSL 3.6.2 (C++23 `std::span` ABI) under both Release and Debug ASan/UBSan.
   - Verified **exact byte-for-byte ciphertext equality** and bidirectional protect/unprotect between `sframe::Context(AES_GCM_256_SHA512)` and `sealed::media::Context` across compact (`KeyId = 3`) and multi-byte (`KeyId = 0x123456`) headers over 32 frames, plus tamper rejection.
   - Verified `sframe::MLSContext` epoch-1 derivation/protect/unprotect, epoch-2 advance, and `purge_before(2)` rejection of prior-epoch frames.
2. **Hardened `sealed::media` research harness (`research-media-sframe` CTest)**:
   - Cross-checked against independent Python RFC 9605 Section 4.4.2 derivation/framing.
   - Verified overflow-safe O(1)-jump replay window (near `UINT64_MAX`), per-key frame limits, sender ratchet, key cleansing, and bounded opaque SFU accounting.
3. **Loopback fixture** in [media_relay_test.cpp](../../native/research/media_relay/media_relay_test.cpp). The acceptance contract below supersedes the previous receipt counter.

### Receiver verification

The Unix fixture binds only IPv4 loopback. A separate relay process starts before generation of the test keys. Its input is a bound UDP socket. It forwards opaque datagrams only to joined source ports, with a maximum of 49 subscribers. Commands and statistics are local test controls. Port checks catch misrouting in the fixture. They do not authenticate a remote peer. No production code, user keys, new cryptographic construction, public address or signaling service participates.

- **Fault trial.** An independent receiver process gets its ephemeral fixture key through an anonymous pipe after the relay starts. The old key file and recursive cleanup of the caller's work directory are gone. The receiver checks two key IDs across 40 synthetic frames. The relay reverses pairs after dropping every tenth input. Two extra inputs test replay and altered data. The altered copy arrives before the original with the same counter. Expected totals are 42 in, 38 forwarded, 18 valid in each epoch, 2 distinct rejections and 4 missing source IDs (7, 17, 27, 37). Playout starts at known ID zero. The previous buffer initialized at the first arrival, ID one, and played only 35 frames. The new assertion requires all 36 in order.
- **Replication trial.** One sender and 1, 5, 24 or 49 separate receiver sockets share the driver process. Each receiver has its own SFrame context and replay state. Membership acknowledgements bracket the measured interval. The sender uses two fresh test keys for 25 frames each. Every receiver must verify the relay address and port, envelope, SFrame authentication, key ID, counter, payload equality and exact count. A missing datagram at the one-second receive timeout, extra delivery ahead of the leave acknowledgement, send error, wrong totals or child failure fails the run. Expected verified totals are 50, 250, 1,200 and 2,450. A failed run cannot count as a zero-loss sample.
- **Measurements.** Each of 50 unpaced batches starts before encryption and ends after the final receiver verifies the frame. The first socket rotates each batch. Report nearest-rank p50, p95 and maximum in milliseconds. Wall time includes generating the payloads. Byte totals include the one-byte fixture envelope and SFrame overhead, excluding IP, UDP headers and control messages. Each platform's Release job prints and archives five trials as `media-relay-1.csv` through `media-relay-5.csv`. Use only successful jobs for the matching revision. The Linux sanitizer run checks behavior separately.

Reproduce in a configured Unix build with `SEALED_RESEARCH_MEDIA=ON` and testing enabled.

```sh
cmake --build build/native --target sealed-media-relay-test
ctest --test-dir build/native -R '^research-media-(relay-verifier|sfu-relay)$' --no-tests=error -V
cat build/native/media-relay.csv
```

`research-media-relay-verifier` exercises the receiver checks without sockets. The full UDP test is separate and mandatory on supported CI hosts. CI also passes a populated directory via the old `--work-dir` option and checks that its sentinel survives. Only the explicit `--csv` file is written by the benchmark.

[RFC 9605 §§7.2–7.4](https://www.rfc-editor.org/rfc/rfc9605.html#section-7.2) distinguishes media integrity, sender authentication, key management and replay. A shared key cannot establish individual sender identity. This fixture measures replication. [RFC 7667 §3.7](https://www.rfc-editor.org/rfc/rfc7667.html#section-3.7) describes selective forwarding. [RFC 8868 §3](https://www.rfc-editor.org/rfc/rfc8868.html#section-3) separates rate, goodput, loss and delay. These batch times include sequential processing and do not measure network RTT, capacity, physical presentation or a sustained multi-sender call. A key switch in preconfigured contexts provides no evidence of member exclusion. Independent endpoints, enforced network isolation, reviewed session keying, sender limits, adverse links and physical A/V remain open under #80.

### Three isolated Linux network namespaces

The optional Linux [driver](../../deploy/controlled/media_relay_netns.sh) creates a sender namespace, a two-interface relay namespace and a receiver namespace. Each endpoint has a private /30 link to the relay. No interface is bridged to the host. The driver checks the absence of default routes, positive routes to the adjacent interfaces and an explicit network-unreachable result in both peer directions. It disables IPv4 forwarding inside the disposable relay namespace. The three [fixture processes](../../native/research/media_relay/isolated_test.cpp) run without root privileges. This checks the configured IP topology while the local kernel and test driver are trusted. The namespaces share a host and are not mutually distrustful machines.

The relay starts before the test pipe exists. A separate anonymous pipe provisions synthetic keys to the receiver outside the measured UDP path. No media or timing responses travel on this pipe. The sender, relay and receiver use fixed private source addresses and ports. The receiver process uses the [same checks](../../native/research/media_relay/fixture.hpp) on one socket per subscription. A separate context with only the first key must accept the first 25 frames and reject all 25 after the change. This checks key availability only. A real membership or removal protocol remains outside this test.

Each size has 50 unpaced batches. The sender times protection through the return of a test barrier after all receiver checks. The barrier is an unauthenticated one-byte test signal routed through the relay. The measurement includes the return path and differs from the loopback figures. After each tier a separate end marker must be next on all 49 sockets, including inactive sockets. The driver reconciles the three processes' media byte counts, copies and verified totals. Control signals are excluded from byte counts. All receivers are in a single process. Only one source publishes. The four counts describe socket replication and do not establish simultaneous conference capacity, optical latency, or physical network independence.

The Linux workflow builds `sealed-isolated-relay-test` under the same research flag, then runs `sudo bash deploy/controlled/media_relay_netns.sh "$PWD/build/native/sealed-isolated-relay-test"` on its disposable runner. Setup requires Linux network namespaces, iproute2, setpriv and the ability to create veth pairs. See `media-netns.log` in the matching Linux CI artifact. The driver removes only the namespaces it created.

### Paced Opus subscriptions

The Linux driver requires libopus. After the unpaced trial it runs fourteen five-second one-way voice schedules, then a separate five-second two-way exchange. The same private links, source checks and separate unprivileged processes apply. Each of 2, 6, 25 and 50 logical slots publishes a distinct synthetic tone every 20 ms. Each listens to the preceding four slots in a ring, or the only other slot at size two. All publishers share a process and one source socket. The receivers share a second endpoint process with distinct UDP sockets, call state per listener and Opus state per subscription. This is bounded selective forwarding. No physical peer count or all-to-all capacity follows.

Each [speaker](../../native/research/media_relay/voice.hpp) encodes 960 mono samples at 48 kHz with the existing 24 kbit/s target. The [driver](../../native/research/media_relay/isolated_test.cpp) uses the existing `CallParticipant` headers, key derivation and authenticated packet path. Fresh test material for two epochs and a common schedule origin travel on the endpoint pipe. The relay gets neither. After readiness the sender has no per-tick barrier. Tick 125 installs the second epoch without resetting the voice sequence. The checks cover sender, subscription, time, flags, epoch, sequence and SFrame counter, successful authentication and 960-sample decode, and some nonzero PCM per stream. They cannot establish speech quality, identify the physical speaker or qualify the key distribution mechanism.

**Paired publisher comparison.** At 2, 6 and 25 slots there is one serial run per loss condition. At 50 slots each condition runs twice in each mode. In the first pair run serial then parallel for clean traffic and parallel then serial for planned loss. Reverse this order in the second pair, starting with planned loss. Each trial has fresh keys and cold codec state. There is no warm-up exclusion. The [publisher](../../native/research/media_relay/publisher.hpp) keeps a single ordered socket writer. In parallel mode one persistent helper prepares the upper half of the slots while the caller prepares and sends the lower half. The caller sends the completed upper batch in order. Only one tick is in progress. Failure aborts the trial without retrying a partial tick. The helper joins before captured state is released.

Separate slots own separate [Opus encoder states](https://opus-codec.org/docs/opus_api-1.6/group__opus__encoder.html) and call objects. The [OpenSSL threading guidance](https://docs.openssl.org/3.5/man7/openssl-threads/) motivates keeping mutable operation state separate. The input key view is read-only. This arrangement tests one synthetic sender process with additional CPU capacity. It neither establishes an optimal thread count nor evaluates many independent devices.

In clean trials the relay forwards every copy. In loss trials the relay withholds one copy per subscription per 50 ticks, staggered by sender and destination, leaving epoch starts intact. The receiver knows that exact loss schedule and requests PLC once per omission. This deliberate simplification tests accounting and decoder continuity. It cannot assess network loss detection, jitter buffering, FEC recovery or speech intelligibility. Any unplanned gap, unexpected delivery before the end marker, wrong stream, failed decode or packet/byte discrepancy fails the run. The relay checks the header before routing. The receiver checks it again after authentication. All 50 sockets must see their end marker. A trial with missing measurements cannot count as a successful timing sample.

**Reading the artifact.** The Linux `media-netns.log` contains the original rows, a `voice` summary for each role and condition, and `voice_trace` rows of 250 millisecond values each for sender dispatch, sender completion and receiver completion. The [validator](../../deploy/controlled/verify_voice.awk) checks all 42 summaries and 42 traces against the expected order, counts, paired byte totals, rotation tick, elapsed time, nearest ranks and late counts. Tick zero is the first value. Both endpoint processes use the same Linux host monotonic clock. Time starts at the scheduled release, including wake lag, encoding and encryption. Sender time ends after the last send. Receiver time ends after every selected copy has been decoded or deliberately concealed. Both endpoints wait for the release time, even when the first receiver action is concealment. Report nearest-rank p50 and p95, maximum, tick 125, completion later than the next 20 ms deadline and dispatch more than a whole tick late. The historical field `late_wakes` counts late dispatches, including carryover from prior work. Subtract the same tick's dispatch from sender completion to isolate elapsed publishing work. Compare 50-slot runs within loss condition and pair. Show all 250 ticks as well as first-second misses, including misses already late on send. Distinguish late completions from loss. No timing samples are discarded. A delayed sender can catch up in bursts. Performance is diagnostic and does not control the integrity verdict.

For each five seconds of source audio, multiply `opus_bytes` by 8 and divide by 5 and the slot count for the mean encoded bits/s per publisher. Multiply the relay UDP payload byte totals by 8 and divide by 5 for the corresponding offered and forwarded payload rates. Include the media headers and SFrame overhead in these latter figures. Exclude control, IP, UDP and link headers. Report elapsed time separately, especially if work exceeds the schedule. This measures offered load and batch completion on one machine. Acoustic delay, video contention, hardware clocks, multi-host behavior, admission, member removal and the production gate remain open.

Build the executables with research media and libopus enabled. On a supported Unix host, run the socket-free controls and optional larger virtual matrix with the following commands. The serial `--matrix` work time includes epoch setup in tick zero with no pacing. The separate `--publishers` comparison uses 50 slots and both orders. It includes packet preparation, ordered buffer copies and sender rotation, excluding initial setup and observer verification. It checks exact compressed bytes after authentication with fresh keys per arm, along with headers and counters. Default CTest checks a five-slot split plus failure, retry and ordering controls. These are elapsed times without sockets, playout or decoding in the publisher comparison. Use the namespace command above to exercise paced UDP on a disposable Linux runner.

```sh
cmake --build build/native --target sealed-relay-voice-test
ctest --test-dir build/native -R '^research-media-relay-voice$' --no-tests=error -V
build/native/sealed-relay-voice-test --matrix
build/native/sealed-relay-voice-test --publishers
```

**Measurement references.** [RFC 6716 §2.1.4](https://www.rfc-editor.org/rfc/rfc6716.html#section-2.1.4) discusses the Opus packet duration tradeoff. [RFC 7679 §3.7](https://www.rfc-editor.org/rfc/rfc7679.html#section-3.7) distinguishes clock and host timing errors. The [10 December 2026 W3C statistics draft](https://www.w3.org/TR/2026/CRD-webrtc-stats-20261210/) distinguishes processing, buffering and concealment. We use these distinctions without asserting RTP or WebRTC interoperability. [Valin et al. §IV-C](https://jmvalin.ca/papers/valin_dred_journal.pdf) and the [IETF test battery draft §§2.1.3–4](https://datatracker.ietf.org/doc/draft-ietf-mlcodec-test-battery/00/) motivate separate tests with real loss traces, overlapping speech and playout buffering. The [BabelFish preprint](https://arxiv.org/abs/2612.30159) studies multimodal model serving over WAN. Its audio/video contention question is relevant to later shared-link tests. Its model cadence and results do not validate this Opus workload.

### Paired results from PR #169

[The 28 rows](../../native/bench/v2-12-opus-pairs-169.csv) cover [candidate Linux](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50947648210/job/157278999995) and [main Linux](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50950262307/job/157287614607). The file SHA-256 is `673ca55aa31cf7088cca286e72ecff66439b39b6550f950411ba4d97319c2a24`. For each run check `media-netns.log` with `awk -f deploy/controlled/verify_voice.awk`. Match by slots, loss, workers and pair. Use rank 238 of 250 for p95. Compute publishing work by subtracting dispatch from the matching send time before sorting. Count a late batch once per role if completion exceeds 20 ms. Count overlap at the same tick, the first 50 ticks and longest consecutive receiver run separately.

| 50 slots, 1,000 ticks per mode | Serial receiver p95 by trial | Two workers, same measure | Serial misses | Two-worker misses |
|---|---|---|---|---|
| Candidate | 48.84–77.04 ms | 14.17–14.94 ms | 188, including 185 in first second | 0 |
| Main | 15.99–17.59 ms | 10.07–10.81 ms | 0 | 0 |

The last send was late on all 188 missed batches. The paired reduction in p95 repeated, while missed deadlines varied between jobs. All selected byte totals matched within pairs. Each job decoded 458,370 packets and concealed 4,630 planned omissions. The comparison changes CPU parallelism. No general capacity or worst-case bound follows. The [separate Mac timings and gate limits](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80#issuecomment-7934134933) remain distinct.

### Two-way voice across namespaces

The [Linux driver](../../deploy/controlled/media_relay_netns.sh) retains the private links, disabled IP forwarding and route checks. In the final phase both endpoints send and receive. Each has a different sender slot, a separate socket on its own link, an independent Opus encoder and decoder, and separate transmit and receive call objects. The [relay](../../native/research/media_relay/isolated_test.cpp) polls both links, checks source addresses, ports and visible headers, and forwards in order per direction. It sees routing metadata. It receives no endpoint test keys. The direct provisioning pipe and shared host remain trusted.

1. After the one-way markers drain, the first endpoint provides fresh test secrets through the pipe. The other returns a readiness byte through the relay. The first sends a common schedule origin through the pipe.
2. Each [peer](../../native/research/media_relay/duplex.hpp) publishes 250 tones at 20 ms intervals independently of inbound delivery. The receiver expects the opposite slot and checks authenticated headers, sequence, counter and decode. At tick 125 both directions rotate without resetting sequence. A separate context with only the first epoch must accept 125 packets and reject the next 125. The [receive path](../../native/src/media_call.cpp) checks epoch before decryption. Both endpoint processes already have both secrets. This exercises stale epoch handling. It does not demonstrate removal or protect against a compromised endpoint.
3. A missing or unexpected packet, failed transmission, mismatched tail marker or invalid count fails the run. On receiver failure the sender is asked to stop and joined. A sender error may surface after the receive timeout. The [validator](../../deploy/controlled/verify_duplex.awk) matches the two sources by one-based wire slot and requires equal byte totals at send, forwarding and receive. `duplex` sender and receiver rows each retain 250 durations in ms from scheduled release. The receiver records completion just after authenticated decode, before the stale-context check. Subsequent ticks include any backlog. The two timestamps are independent observations on the same host. Their difference is not network transit time.

The socket-free CTest uses fixed-size in-memory channels without real-time pacing. It covers simultaneous sends, missing input, invalid configuration and propagation of a failed send. The namespace test uses real UDP. Neither measures speaker-to-ear latency, physical isolation, independently operated endpoints or sustained calls. The one-way matrix still governs the 6, 25 and 50 slot results. Reviewed key management, sender limits, churn, enforced product routing, adverse links and external review remain open under [#80](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80). [RFC 9605 §7.3](https://www.rfc-editor.org/rfc/rfc9605.html#section-7.3) leaves key management to the application.

### Audio clock control for the separate Mac test

The [first Mac run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/50934510937/job/157234922691) on this branch (`7e45ce8`) reported 30,000 playout callbacks and 29,990 simulated ring admissions in 600.19065 s. Four playout overruns meant four wakes with more than one tick due. The ten declined writes are separate. The old fixture rounded down the elapsed samples on each callback. No callback timing trace was retained to assign the exact cause of those ten declines.

In a deterministic control with 30,000 intervals alternating 20.01 and 19.99 ms, every pair spans exactly 1,920 samples at 48 kHz. Per-interval truncation requests 960 + 959. Over ten minutes this lost 15,000 requested reads and led to 11 declined writes in the six-frame ring. Rounding the cumulative sample position requested all 28,800,000 reads and declined none. Both local Release and ASan/UBSan controls agreed. The [test sink](../../native/tests/simulated_audio_sink.hpp) uses the difference between consecutive cumulative positions. Empty time is consumed immediately. The [regression](../../native/tests/media_playout_test.cpp) also requires an actual burst to overflow, refusal with only 959 samples free, and admission at exactly 960.

The [Mac fixture](../../native/tests/media_quality_acceptance_test.cpp) records declined writes separately and reconciles all attempts after stopping the worker. The production ring, playout worker, encryption, deadlines and acceptance floors are unchanged. This simulation cannot measure a device underrun or acoustic playback. Keep the original results separate from subsequent runs.

### Historical receipt counts (`native/bench/v2-12-media-relay-macos-arm64.csv`)

Only the first receiver decrypted and checked length in this historical run. Other counts reflect receipt of media-tagged datagrams. The old test could succeed despite missing deliveries. Preserve these timing samples for provenance only. The new batch times include every receiver's verification.

Measured on Apple M1 (macOS 15.5 arm64, Release, OpenSSL 3.6.2), 50 synthetic 1,200-byte encrypted SFrame payloads per run over real `127.0.0.1` UDP sockets through the key-less SFU process (synthetic ephemeral keys; **not** WAN/cellular or real audio/video codecs):

| Participants | Frames sent | Frame bytes | Fan-out deliveries | Wall time (ms) | Per-frame p50 (ms) | Per-frame p95 (ms) | Drop % |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 50 | 1200 | 50 | 10.09 | 0.131 | 0.504 | 0.00% |
| 6 | 50 | 1200 | 250 | 7.54 | 0.136 | 0.261 | 0.00% |
| 25 | 50 | 1200 | 1200 | 7.83 | 0.154 | 0.171 | 0.00% |
| 50 | 50 | 1200 | 2450 | 20.30 | 0.356 | 0.777 | 0.00% |

## Distinctions (mandatory honesty)

| Layer | Status |
|---|---|
| SFrame `0x0005` primitive encrypt/decrypt + RFC 9605 vectors | Verified (`research-media-sframe`) |
| Bidirectional byte-for-byte interop with maintained `cisco/sframe` (`6a37f061`) + `MLSContext` | Verified locally (Release + ASan/UBSan, optional `-DSEALED_CISCO_SFRAME_DIR`) |
| Loopback fault injection and authenticated replication | Research fixture only. See the two CTests above and their revision-specific results. |
| Real audio/video and network transport | P0 has a separate [Mac media path](../v3/VIDEO_EVIDENCE_2026-12-21.md). The batch trial uses synthetic bytes and the paced fixture uses Opus tones. |
| PQ session- or MLS-derived `base_key` (non-synthetic call keying) | **Blocked on Gates D and G** |
| WAN/lossy-network multi-party calls and mobile battery/thermal impact | **Unmeasured / open** |
| Individual sender authentication beyond shared media secrets | RFC 9605 limit acknowledged; unresolved for release |

SFrame alone does not establish individual sender authentication against other holders of media secrets. No classical DTLS-SRTP-only path is advertised as PQ.

Keep [V2-12](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) open. It inherits the [retired COR-47 obligations](../LEGACY_RETIREMENT.md).
