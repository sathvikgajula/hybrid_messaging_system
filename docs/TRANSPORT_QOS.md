# Private transport and contention

**P0 preview policy, 2026-12-21.** These traffic classes describe delivery goals. The product has no common scheduler that enforces fairness across UDP, H2, H3 and radio. P0, P1 and P2 name endpoint profiles. They do not rank packets.

| Traffic | Mechanism in this tree | Evidence still needed |
|---|---|---|
| Veto, alerts, receipts | `mesh_reliable.hpp` schedules sparse control messages, with 155 payload bytes per 192-byte radio fragment. Local priority cannot reserve air time. | Authenticated delivery through outages, regional limits, interference and real battery cost |
| Voice | 20 ms mono Opus, authenticated feedback, independent codec locks, one shared nonblocking send at a time, eight-slot sequence window | Acoustic latency, echo, device changes and starvation under real competing traffic |
| Video | Apple H.264 or JPEG. Up to 1,150 clear bytes per fragment before the 17-byte header, SFrame and link overhead. Pacing applies above four fragments. | Path MTU discovery, encoder queue, actual loss and display deadlines |
| Signaling and messages | D2b preview, authenticated mailbox paths, durable pending wires, separate H2/H3 tests | Partition recovery, SPKI churn, quotas and receipt delay at load |
| Bulk | Encrypted 3-of-5 shards tolerate two missing shards. Recover from persisted authenticated state. | Progress under media contention, per-node bandwidth, interrupted multi-host 4 GiB run |

AIMD requests 200–2,000 kbps and 15/20/30 fps from observed audio loss and jitter. A bitrate request is neither a reservation nor a video-delivery measurement. Fragment size alone does not implement [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899.html). See [media acceptance](MEDIA_QUALITY_ACCEPTANCE.md).

## Controlled shared-link experiment

`media-capacity-replay` compares three **test-only** schedulers on identical arrivals. Every 4 s the bottleneck changes, in order, from 10 Mbps to 500 kbps to 250 kbps to 5 Mbps. No reset between segments. Each millisecond serves the corresponding bit budget, finishing the current packet before selecting the next one. Queue limits exclude one in-service packet. All policies drop excess arrivals. The original controls use 64 KiB FIFO and a split queue reserving 4/28/32 KiB for voice/video/bulk in strict priority order.

The trace uses actual SFrame sizes for 48 kHz Opus tones and 3,750-byte dummy video frames at 30 Hz, adding 28 IPv4/UDP bytes per datagram. Bulk offers one synthetic 1,000-byte packet every millisecond. Simultaneous arrivals enter in voice/video/bulk order. Results are attributed to the arrival segment through drain. Percentiles include delivered packets only. Misses include drops plus service delay over 100 ms, a test budget within a larger mouth-to-ear budget. A timely video frame requires every fragment to finish within 250 ms. This isolates scheduling, excluding device, propagation, decoding, transport feedback, retransmission and cross-traffic effects. Neither arm simulates the complete client or TCP.

| Capacity | Voice misses of 200, FIFO / split | Voice p95 ms, FIFO / split | Timely video of 120, FIFO / split | Delivered bulk kB, FIFO / split |
|---|---:|---:|---:|---:|
| 10 Mbps | 0 / 0 | 3 / 1 | 120 / 120 | 4,000 / 4,000 |
| 500 kbps | 199 / 0 | 1,950 / 21 | 1 / 5 | 287 / 32 |
| 250 kbps | 200 / 0 | 2,122 / 41 | 0 / 0 | 103 / 0 |
| 5 Mbps | 200 / 0 | 105 / 2 | 0 / 119 | 2,378 / 1,967 |

[Original data](../native/bench/2026-12-21/capacity.csv) · [test](../native/tests/media_capacity_test.cpp). The table above assigns bytes to the segment in which they **arrived**. All 32 kB credited to the split queue at 500 kbps actually finished after capacity recovered.

### Bulk completion gaps and video recovery · 29 December 2026

The third arm keeps the split budgets and gives voice first choice. After 60 ms without a bulk completion, the next free opportunity after voice goes to one waiting bulk packet. Only one video frame can be pending. The scheduler drops new frames while that frame is waiting or transmitting and expires queued fragments at 250 ms. A frame taking more than 125 ms triggers a pause. After 250 ms it probes with a new frame. Normal admission resumes when a probe finishes in at most 83 ms. The scheduler observes the simulated queue and completion times. It has no advance knowledge of link capacity.

| Link | Bulk kB finished in interval, FIFO / split / adaptive | Longest gap in interval (ms), same order | Adaptive voice p95 (ms) | Adaptive timely pictures of 120 |
|---|---:|---:|---:|---:|
| 10 Mbps | 4,000 / 4,000 / 4,000 | 5 / 5 / 5 | 1 | 120 |
| 500 kbps | 230 / 0 / 83 | 83 / 4,000 / 89 | 20 | 36 |
| 250 kbps | 105 / 0 / 65 | 75 / 4,000 / 139 | 38 | 8 |
| 5 Mbps | 2,371 / 1,967 / 2,024 | 5 / 56 / 9 | 2 | 112 |

Each 4 s window excludes its start and includes its end. Count gaps to both boundaries and exclude the final drain. The longest continuous interval between bulk completions across windows was 83 ms for FIFO, 8,056 ms for strict priority and 139 ms for the third arm. FIFO missed 599 of 800 voice deadlines. Both split policies missed zero. The third arm peaked at 36,273 queued bytes. Recovery cost seven timely pictures compared with strict priority. Eight timely pictures over four seconds at the lowest rate cannot support a normal live call.

The regression requires the starvation control, full drain, a 64 KiB queue ceiling, zero adaptive voice misses, bulk completions every segment, at most 160 ms between them across boundaries, at least one timely picture per segment, 120 initially and at least 108 in recovery. A separate stalled-sender check covers expiry and probing. These are engineering thresholds on one synthetic trace. The dummy frames have no codec prediction dependencies. The model drops bulk packets without retransmission or flow control. Real applications must measure authenticated file progress, receipt latency, audio and distinct presented frames on a shared bottleneck before selecting a product policy.

The [12 rows](../native/bench/2026-12-29/capacity.csv) repeat exactly across three separate Release processes and one ASan/UBSan run on macOS 15.5 arm64, Apple Clang 17, Opus 1.6.1. The deterministic arrivals use no random seed. Fresh fixture keys affect ciphertext, while only sizes enter the simulation. The original eight rows match the historical CSV in the first 15 fields. All elapsed times are virtual. There is no warmup, host timing estimate or physical network measurement.

Reproduce with `SEALED_RESEARCH_MEDIA=ON` and Opus in the selected build.

```sh
cmake --build build/v3-work --target sealed-media-capacity-test
ctest --test-dir build/v3-work --no-tests=error --output-on-failure -R '^media-capacity-replay$'
build/v3-work/sealed-media-capacity-test
```

## Link choices

[RFC 8835 §4.1](https://www.rfc-editor.org/rfc/rfc8835.html#section-4.1) motivates measuring byte allocation under shared congestion. [Meng et al., NSDI 2026](https://www.usenix.org/conference/nsdi26/presentation/meng) motivate accounting for encoder adaptation delay. The replay measures completed bytes and pictures while the encoder is simulated. [nghttp2 priority updates](https://nghttp2.org/documentation/nghttp2_submit_priority_update.html) and [nghttp3 client stream priorities](https://nghttp2.org/nghttp3/nghttp3_conn_set_client_stream_priority.html) do not establish fairness across a separate UDP audio flow. Keep the policy experimental until simultaneous real transfers and calls are measured.

- Owner-controlled wired or local wireless links can carry live calls subject to measurement. Loopback or pinned direct LAN preview reveals peer addresses. The production gate requires a separately reviewed relay-only path, selected subscriptions, membership rekey and no content keys on the forwarding node.
- A low-rate lawful radio carries sparse control. Intermittent contact permits bounded asynchronous delivery until expiry. A partition cannot guarantee timely recovery alerts or live media.
- Specialized RF, optical and quantum links remain research. No public fallback, discovery, push, DNS or time dependency is authorized. Recheck the entire lifecycle with WAN disconnected and traffic observation before claiming deployment independence.
