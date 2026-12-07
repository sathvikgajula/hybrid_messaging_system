# COR-16/17 application benchmark results

**Harness:** `scripts/app_bench_cor16.py`  
**Evidence JSON:** `docs/evidence/app_bench_cor16_latest.json`  
**Hardware:** macOS 15.5 arm64, Python 3.12.0, `cryptography==51.0.0`  
**Method:** real local `server.run_relay()` process + HTTP (+ `ws://` loopback). Production rate limits retained (register 8/h, IP send 90/min with one 61s pace, pair 40/min). Independent PQ identities, encrypted keyfile persist samples, authenticated `/inbox/ack`.

## Metric honesty

| Metric | Measures | Does not claim |
|---|---|---|
| `direct_online` e2e | seal + `/send` + `/inbox` + open + `/inbox/ack` | Multi-host WAN latency |
| `offline` | Durable queue then drain/open/ack | Client crash mid-drain (see recovery hooks) |
| `group_fanout_N` | Pairwise seal+/send wall | Full membership/epoch protocol |
| `outbox_persist` | Warm keyfile persist vs entry count | GUI outbox state machine |
| `xftp_*` | create+put-all+get-all | 100MiB / 1GiB / **4GiB** (not run) |
| `ws` e2e | `ws://` send + HTTP inbox/open/ack | **WSS** / hybrid TLS (COR-15) |
| network bytes | Harness-observed HTTP/WS bodies | TCP/TLS framing |
| relay peak RSS | `ps` RSS KB ~4 Hz | Allocator fragmentation over days |

p99 is reported only when `n ≥ 20`; otherwise omitted.

## Latest measured run

Commit recorded in JSON at run time (see evidence file). Sample sizes as below; **error rate 0** on all messaging/XFTP/WS workloads in this run.

| Workload | n | Result | Errors |
|---|---|---|---|
| Direct online e2e | 30 | mean 7.37 ms, p50 6.97, p95 10.01, p99 12.29 | 0 |
| Offline send accept | 20 | mean 2.70 ms, p50 2.52, p95 4.14 | 0 |
| Offline drain | 20 msgs | 11.3 ms wall (~1768 msg/s local) | 0 |
| Group fan-out 2 | 15 | mean 14.60 ms, p50 9.37, p95 34.89 (no p99) | 0 |
| Group fan-out 4 | 10 | mean 19.78 ms, p50 19.68, p95 24.94 (no p99) | 0 |
| Outbox persist 1→64 | 5 each | warm mean 0.98 → 3.86 ms | — |
| XFTP 4MiB+1 | 3 | mean wall 133.1 ms (~24–35 MiB/s) | 0 |
| XFTP 10 MiB | 3 | mean wall 218.2 ms (~45–47 MiB/s) | 0 |
| WS online e2e | 15 | mean 8.42 ms, p50 8.46, p95 10.02 (no p99) | 0 |
| Relay peak RSS | — | 71888 KB | — |
| App payload bytes | — | ~97.2 MiB observed | — |

## Recovery hooks (COR-04/10 scaffold)

- `scripts/cor04_10_recovery_hooks.py` — real relay: durable ack after keyfile reload; outbox replay; group fan-out replay from encrypted outbox.
- `tests/test_cor16_recovery_hooks.py` — TestClient equivalents (no `client_gui.py` / `server.py` rewrites).

## Still open for #49 / #50

- Larger XFTP classes (100MiB, 1GiB, **4GiB**) and resume/throughput capacity under COR-11.
- WSS / hybrid-TLS application path (COR-15).
- Multi-host / sustained soak, p99 with larger n, and optimization follow-ups (COR-17).
- Deeper COR-04/10 GUI lifecycle ownership remains on COR-11 / foundations branches.
