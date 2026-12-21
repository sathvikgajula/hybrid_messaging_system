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

`media-capacity-replay` compares two **test-only** schedulers on identical arrivals. Every 4 s the bottleneck changes, in order, from 10 Mbps to 500 kbps to 250 kbps to 5 Mbps. No reset between segments. Each millisecond serves the corresponding bit budget, finishing the current packet before selecting the next one. Queue limits exclude one in-service packet. Both policies drop excess arrivals. The first queue accepts 64 KiB FIFO. The second reserves 4/28/32 KiB for voice/video/bulk and chooses them in that order.

The trace uses actual SFrame sizes for 48 kHz Opus tones and 3,750-byte dummy video frames at 30 Hz, adding 28 IPv4/UDP bytes per datagram. Bulk offers one synthetic 1,000-byte packet every millisecond. Simultaneous arrivals enter in voice/video/bulk order. Results are attributed to the arrival segment through drain. Percentiles include delivered packets only. Misses include drops plus service delay over 100 ms, a test budget within a larger mouth-to-ear budget. A timely video frame requires every fragment to finish within 250 ms. This isolates scheduling, excluding device, propagation, decoding, transport feedback, retransmission and cross-traffic effects. Neither arm simulates the complete client or TCP.

| Capacity | Voice misses of 200, FIFO / split | Voice p95 ms, FIFO / split | Timely video of 120, FIFO / split | Delivered bulk kB, FIFO / split |
|---|---:|---:|---:|---:|
| 10 Mbps | 0 / 0 | 3 / 1 | 120 / 120 | 4,000 / 4,000 |
| 500 kbps | 199 / 0 | 1,950 / 21 | 1 / 5 | 287 / 32 |
| 250 kbps | 200 / 0 | 2,122 / 41 | 0 / 0 | 103 / 0 |
| 5 Mbps | 200 / 0 | 105 / 2 | 0 / 119 | 2,378 / 1,967 |

[Data](../native/bench/2026-12-21/capacity.csv) · [test](../native/tests/media_capacity_test.cpp). The split queue kept voice timely in this trace but starved bulk on the slowest segment. Reject it as a production policy. Evaluate a rate cap with reserved transaction progress, video suspension below viable capacity and explicit recovery hysteresis against real GCC/SCReAM and the existing controller on the same links. Separate transport sockets still share airtime.

## Link choices

- Owner-controlled wired or local wireless links can carry live calls subject to measurement. Loopback or pinned direct LAN preview reveals peer addresses. The production gate requires a separately reviewed relay-only path, selected subscriptions, membership rekey and no content keys on the forwarding node.
- A low-rate lawful radio carries sparse control. Intermittent contact permits bounded asynchronous delivery until expiry. A partition cannot guarantee timely recovery alerts or live media.
- Specialized RF, optical and quantum links remain research. No public fallback, discovery, push, DNS or time dependency is authorized. Recheck the entire lifecycle with WAN disconnected and traffic observation before claiming deployment independence.
