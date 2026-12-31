# Development transactional mailbox node (V2-08)

## Preview expiry and deletion

The controlled P0 daemon creates a new private data directory and publishes a node-bound `unix-time-v1` marker after both stores exist. An existing directory must have that marker, the original node ID and the required mailbox and shard files. Older fixture-clock stores and incomplete initializations require operator review. The marker assumes trusted local storage. See the [setup instructions](../../deploy/controlled/README.md#quickstart-controlled-localprivate-cluster).

The daemon samples Unix time for each request under the shared HTTP/2 and HTTP/3 lock. A backward step blocks requests until time catches up within that process. Restarts rely on the host clock. Mailbox and shard grants last at most 30 days. Desktop preview puts and fetches request a 60-second token apiece. Each RPC has a 10-second budget shared by connection, exchange and reconnect. Mailbox objects retain their own 14-day default lifetime.

Access checks enforce expiry even when the node is idle between requests. Mailbox grant issuance triggers a sweep at most once per Unix second. Shard issuance prunes expired shard grants. There is no background erasure deadline. A committed removal hides the object and its receipt immediately. The slot and bytes stay charged until unlink or confirmed absence, directory sync and the accounting transaction succeed. Later sweeps and exclusive restart retry pending deletions. Incomplete writes keep their reservation until exclusive recovery can clean them up. Operator object and byte totals describe committed records only.

`controlled-mailbox-startup` and `controlled-mailbox-lifetime` cover legacy refusal, identity, limits, time and slot reuse. `mailbox-harness` and `mailbox-restarts` exercise blocked deletion, concurrent handles and subprocess crashes. `controlled-network-services` exercises stalled RPCs and expiry across live connections and restart. These synthetic checks leave multi-host soak, cross-store consistency and independent review open.

### Duplicate suppression and expiry

`mailbox-harness` advances a synthetic clock on a local `Node` with space for one object. The original 60-second grant expires well before the default 14-day retention deadline. A second grant spans that deadline and allows one new PUT and two reads.

| Point in the test | Expected result |
|---|---|
| One second before expiry | An identical PUT returns every field of the original receipt. The deadline stays fixed and the second grant keeps its admission budget. GET returns the original bytes. |
| At expiry, before collection | GET and the identical PUT fail. Receipt lookup returns no record. The committed totals still include the expired object. |
| After a failed unlink and restart | Committed totals drop to zero. The object ID remains unavailable and another object cannot claim the reserved capacity. |
| After cleanup and reopening | The same ID and bytes can be admitted again using the unspent budget. A new receipt records the second admission and a new deadline. |
| After another restart | An identical PUT returns the second receipt even with no admission budget left. GET succeeds. Two admissions, two retries and two reads have left one stored object. |

The collection counter includes one expired grant and one removed object. The original signature still verifies after removal. It proves historical acceptance only. A client cannot infer current availability, recipient acknowledgement or permanent duplicate suppression from that signature. The test controls sweep timing directly and makes no claim about HTTP scheduling or physical erasure.

```sh
cmake --build build/v3-work --target sealed-mailbox-test
ctest --test-dir build/v3-work --no-tests=error --output-on-failure -R '^mailbox-harness$'
```

## Lost upload replies

Two different interruptions exercise a committed upload whose caller never gets a receipt.

- `mailbox-restarts` stops the writer at `mailbox-after-commit`, immediately after the storage transaction and before the call returns. Reopening shows one admission. Retrying later with the spent grant returns every field of the original signed receipt unchanged. Another object cannot take the single reserved slot. A separate budget check retries with a fresh grant, then explicitly removes the synthetic object. Only the fresh grant can admit replacement bytes into the vacant slot.
- `controlled-mailbox-lost-reply-h2` and `controlled-mailbox-lost-reply-h3` run on loopback with a private temporary store and synthetic certificates. A test process invokes the regular handler, saves its successful encoded PUT reply outside the store, and exits before returning it to the transport. The client must report a transport failure and the child must exit at the selected point. The ordinary mailbox daemon reopens the same data and keys. Each connection checks the requested protocol and certificate pin.

The test checks the stored receipt **before retry** against the withheld bytes and the original verification key, object, grant commitment and payload digest. An identical PUT with a fresh 60-second grant must recover the same receipt. A one-byte change in the occupied slot must fail as an object conflict. Only one payload file may exist, with no staged copy, before reopening and after shutdown.

| Observation | Stored objects | Accepted PUTs | Retries | Rejections | GETs |
|---|---:|---:|---:|---:|---:|
| Reopened, receipt checked | 1 | 1 | 0 | 0 | 0 |
| Exact retry | 1 | 1 | 1 | 0 | 0 |
| Conflicting PUT refused | 1 | 1 | 1 | 1 | 0 |
| Original bytes read | 1 | 1 | 1 | 1 | 1 |

From the repository root with a POSIX test build, SQLCipher and both HTTP libraries enabled, run the following commands. Substitute the configured build directory if needed.

```sh
cmake --build build/v3-work --target sealed-mailbox-fixture sealed-mailbox-restarts-test sealed-services-e2e-test
ctest --test-dir build/v3-work --output-on-failure --no-tests=error -R '^(mailbox-restarts|controlled-mailbox-lost-reply-h[23])$'
```

All three tests passed on macOS arm64 on 29 December 2026. Confirm that CTest lists both protocols. HTTP/3 is conditional on build support. The new tests simulate process exit on one host. They establish receipt continuity and one admission for the tested retries while the object exists. They cannot establish power-loss durability, independent-host recovery, recipient acknowledgement or delivery exactly once after deletion or expiry.

### Client recovery after a lost reply

The four `cross-client-lost-reply` cases use a fresh pair of synthetic vaults. The CLI creates an encrypted message. The desktop recovers that exact wire at sequence zero. The test server commits the upload and exits before returning its signed response. The sender must retain the original queue entry. A separate client checks the reopened daemon's identity, receipt, object and counters before recovery and after each operation.

| Sender action after the interruption | Accepted PUTs | Retries | Objects | Successful reads | Incoming history rows |
|---|---:|---:|---:|---:|---:|
| Retry the same encrypted message | 1 | 1 | 1 | 2 | 1 |
| Cancel locally and restore a stale queue file | 1 | 0 | 1 | 2 | 1 |

**Cancellation stops a local retry. It cannot recall an upload that already committed.** The cancellation test repeats the command, restores the original file to simulate an interrupted unlink and verifies the retired vault record before the desktop reopens. Recovery clears the file without another upload. Both histories show unconfirmed delivery until acknowledgement. The [local status](../adr/0011-preview-boundaries.md#local-queue-status-and-acknowledgement) remains `cancelled` after a late acknowledgement, while the retry case shows `not_queued`. The tests check the actual outbox and relay counters separately.

Each read uses a fresh grant for the same slot. The mobile ABI receives the first copy and returns one acknowledgement. After restart the second copy must leave both output buffers untouched with zero returned lengths and one history row. The ABI groups several errors together, so the test also reopens the vault and requires the core to raise `ReplayError`. Importing the same acknowledgement twice through the CLI leaves one acknowledged message with its original identifier and no queued send.

HTTP/2 uses the desktop bridge's network retry command. HTTP/3 uses the same bound outbox with an explicitly selected HTTP/3 client. The desktop bridge itself selects HTTP/2. The read client passes the fetched bytes to the mobile ABI on the host. This setup does not exercise a phone's network stack, independent hosts, expiry or deletion.

With the POSIX build described above, run both protocols and both outcomes.

```sh
cmake --build build/v3-work --target sealed-offline-retry-fixture
ctest --test-dir build/v3-work --output-on-failure --no-tests=error -R '^cross-client-lost-reply-'
```

All four cases passed on macOS arm64 on 29 December 2026 as part of a 16-test run covering mailbox storage, restart, lifetime, startup, RPC, network services and cross-client recovery. A build without HTTP/3 runs only the two HTTP/2 cases.

## Storage model

Development-only opaque mailboxes with **explicitly provisioned** ML-DSA-65 node identities, **transactional SQLite WAL** metadata (`mailbox.db`), and **resource-scoped** expiring capabilities. This is not anonymous permissionless admission, Outfox/OHTTP privacy routing, key transparency, or a public network.

**Authorization & non-secret verifiers.** Each capability binds to exactly one `ResourceId` (object namespace) with independent `put`, `get`, `remove`, and `receipt` scopes. `Node::issue` returns the 256-bit bearer token once and stores **only its SHA-256 commitment** in `mailbox.db` — raw bearer tokens are never persisted in SQLite, WAL, filenames, receipts, or logs. Capabilities can be revoked immediately by commitment (`Node::revoke`). Foreign-node capabilities, revoked/expired tokens, and wrong-scope operations fail closed.

**Receipts.** Durable receipts store the capability commitment (never the bearer token), local HMAC-SHA256 `auth_tag`, and an **ML-DSA-65 `node_signature`** remotely verifiable offline via `verify_receipt(receipt, node_verify_key)`. Receipt lookup and exact-byte retry verify on-disk ciphertext integrity before returning success (never return a fake success receipt for a missing or corrupt object).

**Transactional durability, schema v2 O(1) counters & lock minimization.** All capability budgets, revocations, object states (`staged` / `committed` / `deleting`), quotas, and operator counters live in transactional SQLite WAL (`PRAGMA synchronous=FULL`, `BEGIN IMMEDIATE`, `SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW`, `PRAGMA max_page_count=524288` = 2 GiB safety ceiling). Schema v2 (auto-migrating v1 DBs on reopen) maintains `active_objects`, `active_bytes`, `committed_objects`, `committed_bytes`, and `capability_count` transactionally in `node_meta` (reconciled from ground truth on `recover_exclusive()`), eliminating O(N) full scans across 3,309-byte ML-DSA-65 receipt rows on `put()`, `issue()`, and `visibility()`. `get()`, `receipt()`, and exact-byte `put()` retries run ciphertext disk I/O and SHA-256 verification outside SQLite write locks while preserving linearizable `BEGIN IMMEDIATE` budget/revocation commits. Exact-byte retries are authenticated and recovered **before** new-admission budget checks, so retries after the final put/byte budget succeed without double-charging. Startup reconciliation uses non-blocking exclusive `flock` (`LOCK_EX | LOCK_NB` -> reconcile -> downgrade to `LOCK_SH`), ensuring crash recovery cleans up orphaned staged/deleting rows and files while never touching another live writer's in-flight files. Retention TTL defaults to 14 days (max 30 days); `gc_expired()` reclaims both expired capabilities and expired objects.

**Capacity & multi-process concurrency profile (`sealed-mailbox-capacity-bench`).**

**Measurement correction · 29 December 2026.** The historical mixed rows below used mean PUT latency in the p50 column, the slowest worker's p95 in the p95 column and elapsed wall time divided by total operations in the mean column. Do not compare those columns as pooled percentiles. The [new measurement](../../native/bench/2026-12-29/README.md) pools actual operation latencies, rejects incomplete results, keeps throughput on the wall clock and optionally saves each operation with `--mixed-csv`. The caller owns the parent of each benchmark workspace. Cleanup is limited to the newly created child.

**Expiry and contact duration.** [RFC 9171 §5.5](https://www.rfc-editor.org/rfc/rfc9171.html#section-5.5) and [RFC 7252 §4.5](https://www.rfc-editor.org/rfc/rfc7252.html#section-4.5) give useful precedents for expiring stored work and bounding duplicate state. [Le, Computer Communications 249 (2026)](https://www.sciencedirect.com/science/article/abs/pii/S0140366426000228) motivates measuring the remaining contact interval, capacity and remaining lifetime together. These are comparison points. No Bundle Protocol or CoAP interoperation is claimed. The local test explicitly permits a new admission after purge. A revoked controlled grant cannot be used, but retains its quota slot through restart until expiry collection. Anonymous spending across operators remains separate.
Host: Apple M1, macOS 15.5 arm64, Apple Clang 17 Release, SQLCipher 4.21.0 WAL. Raw CSV: [`native/bench/v2-08-mailbox-capacity-macos-arm64.csv`](../../native/bench/v2-08-mailbox-capacity-macos-arm64.csv).

| Scale / Workload | Before (schema v1 O(N) scan) | After (schema v2 O(1) + lock-minimized) | Change |
|---|---:|---:|---:|
| `visibility()` @ 10k objects (`46.8 MiB` DB) | 82.06 ms p50 (11.2 ops/s) | **0.006 ms p50** (152,236 ops/s) | **~13,600x faster** |
| `issue()` @ 10k objects | 0.338 ms p50 (2,215 ops/s) | **0.064 ms p50** (13,212 ops/s) | **5.96x faster** |
| `put_new()` @ 10k objects | 3.162 ms p50 (276.6 ops/s) | **0.966 ms p50** (853.8 ops/s) | **3.09x faster** |
| `put_new()` / `visibility()` @ **50k objects** (`232.7 MiB` DB, 10.14 MiB RSS) | Exceeded v1 256 MiB page cap (~245 MiB) & O(N) stalled | **1.167 ms / 0.007 ms p50** (651 / 131,963 ops/s) | Flat O(1) to 50k |
| 8-process mixed (`put`+`get`+`receipt`, 5k base, 16 KiB objs, 0 errors) | `put_mean=15.55 ms`, `p95=12.23 ms`, `1,058.7 ops/s` | **`put_mean=4.51 ms`**, **`p95=5.67 ms`**, **`2,442.4 ops/s`** | **3.45x lower put latency, 2.31x throughput** |

Per-object SQLite footprint is ~4.77 KiB/object (dominated by the 3,309-byte ML-DSA-65 `node_signature`), putting a practical single-SQLite-node ceiling near ~400k objects under the 2 GiB `max_page_count` bound before horizontal sharding across nodes is required.

**What the CTests verify.**
- `mailbox-harness`: final-budget exact retry (`put_budget=1, byte_budget=wire.size()`), disk scan verifying zero persisted bearer tokens, remote ML-DSA-65 receipt verification + tamper rejection, corrupt/missing object detection on retry and receipt lookup, commitment revocation, expiry, 14/30-day TTL & GC, quotas, oversized rejection, orphan reclaim.
- `mailbox-restarts` (subprocess crash & concurrency): process kill (`_Exit(71)`) at `mailbox-after-stage-db`, `mailbox-after-stage-file`, `mailbox-after-publish-file`, and `mailbox-after-delete-mark`; 4-process concurrent `get` race (no budget double-spend); 4-process concurrent `put` race under `max_objects=1`; cross-process revocation.
- `controlled-network-services` (10-process loopback integration): runs `1 × sealed-authority-node` + `4 × sealed-witness-node` + `5 × sealed-mailbox-node` over real `127.0.0.1` pure-PQ HTTP/2 and HTTP/3 with mandatory SPKI pins, transactional mailbox PUT/retry/GET + offline ML-DSA receipts, bounded (`<= 1 MiB`) chunked encrypted RS shard storage (`ShardStore` with commitment-only capabilities, exact-byte retry & conflict refusal, and ML-DSA `SLSR1` shard receipts), real `SIGTERM` restarts of authority/witness/mailbox, and 3-of-5 recovery with 2 storage nodes killed.
- `controlled-network-soak-smoke`: executes the multi-process `sealed-network-4gib-soak` harness at 4 MiB with real `SIGKILL` interruption + resume on uploader & downloader child processes, concurrent ordinary mailbox RPCs, and 2-of-5 daemon loss recovery.

**Outstanding.** Multi-hop privacy relays, authentic routing, distributed multi-node quota consistency, WAN/public-network scaling, and permissionless anonymous admission remain separate gates. Keep [V2-08](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76), [COR-37](https://github.com/sathvikgajula/hybrid_messaging_system/issues/37), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open.
