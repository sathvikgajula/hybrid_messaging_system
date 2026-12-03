# Integration checkpoint smoke bench

**Commit:** recorded at run time in JSON below (re-run after final commit).  
**Hardware:** macOS 15.5 arm64, Python 3.12.0  
**Method:** `scripts/smoke_bench_checkpoint.py` — real local uvicorn + SQLite + HTTP, production rate limits on (`SEALED_TESTING` unset).

## Results (pre-final-commit run on working tree)

| Metric | n | Result |
|---|---|---|
| DM `/send` durable accept latency | 12 | mean 2.61 ms, p50 2.52 ms, min 2.09, max 3.39 (no p99 claimed) |
| Inbox first page | 1 | 200, 12 messages |
| Concurrent sends (4 workers) | 8 | 8/8 ok, mean 8.01 ms |
| Group pairwise fan-out (2 recipients) | 1 | 6.81 ms |
| XFTP create | 1 | 200 in 3.78 ms |
| Keyfile persist (PBKDF2 session cold) | 5 | mean 201.73 ms |

Re-run after the final candidate commit and paste updated JSON into the PR if numbers change materially.

Full capacity characterization remains COR-16/17.
