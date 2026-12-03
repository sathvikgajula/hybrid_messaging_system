# Integration checkpoint smoke bench

**Hardware:** macOS 15.5 arm64, Python 3.12.0  
**Method:** `scripts/smoke_bench_checkpoint.py` — real local uvicorn + SQLite + HTTP, production rate limits on (`SEALED_TESTING` unset).

## Metric honesty

| Sample key | What it measures | What it is not |
|---|---|---|
| `dm_relay_accept_ms` | HTTP `/send` durable relay acceptance | Recipient decrypt / end-to-end delivery |
| `inbox_first_page` | One authenticated inbox page | Multi-page drain (pair rate-limits block quick 50+ fill) |
| `concurrent_relay_accept` | Concurrent `/send` accepts | Client-side ingest |
| `group_fanout_two_recipients_ms` | Two pairwise sealed submissions | Full membership protocol |
| `xftp_create_ms` | Transfer slot creation | File-transfer throughput |
| `xftp_small_transfer_ms` | One min-size chunk put+get+open | Max-size / resume capacity (COR-11/16) |
| `keyfile_persist_cold_ms` | Persist including cold PBKDF2 (200k) | Warm-path messaging cost |
| `keyfile_persist_warm_ms` | Persist with cached session key | Cold unlock cost |

## Latest local run (pre-push working tree)

| Metric | n | Result |
|---|---|---|
| DM relay accept | 12 | mean 2.94 ms, p50 2.82 (no p99) |
| Inbox first page | 1 | 200, 12 msgs, 2.64 ms, `has_more=false` |
| Concurrent relay accept | 8 | 8/8 ok, mean 8.07 ms |
| Group fan-out (2 recipients) | 1 | 7.26 ms |
| XFTP create | 1 | 200 in 3.46 ms |
| XFTP small transfer | 1 | put/get 200, 256 KiB, 5.36 ms, open ok |
| Keyfile persist cold | 3 | mean 212.35 ms |
| Keyfile persist warm | 5 | mean 0.80 ms |

Full capacity characterization remains COR-16/17.
