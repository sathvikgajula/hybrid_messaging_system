# Integration checkpoint smoke bench

**Commit:** `3c0e825`  
**Hardware:** macOS 15.5 arm64, Python 3.12.0  
**Method:** `scripts/smoke_bench_checkpoint.py` — real local uvicorn + SQLite + HTTP, production rate limits on (`SEALED_TESTING` unset).

## Results (`3c0e825`)

| Metric | n | Result |
|---|---|---|
| DM `/send` durable accept latency | 12 | mean 2.37 ms, p50 2.29 ms, min 2.11, max 2.90 (no p99 claimed) |
| Inbox first page | 1 | 200, 12 messages |
| Concurrent sends (4 workers) | 8 | 8/8 ok, mean 6.45 ms |
| Group pairwise fan-out (2 recipients) | 1 | 6.13 ms |
| XFTP create | 1 | 200 in 3.41 ms |
| Keyfile persist (PBKDF2 session cold) | 5 | mean 201.21 ms |

Full capacity characterization remains COR-16/17.
