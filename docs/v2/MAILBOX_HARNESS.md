# Development mailbox/relay harness (V2-08)

Development-only opaque mailboxes with **explicitly provisioned** node identities and **resource-scoped** expiring capabilities. This is not anonymous admission, Outfox/OHTTP privacy routing, key transparency, or a public network.

**Authorization.** Each capability binds to exactly one `ResourceId` (object namespace). Put, get, remove and receipt lookup are independently scoped. A valid read capability cannot retrieve or inspect an unrelated object merely because its id is known. Foreign-node capabilities and wrong-scope operations fail closed. Receipt lookup requires an authorized `receipt` or `get` scope for that resource — there is no unauthenticated receipt API.

**Secrets.** Durable receipts store a SHA-256 **capability commitment**, never the raw bearer token, and carry an **HMAC-SHA256 auth tag** under a node-local receipt key. Capability files are named by commitment (`caps/<sha256(token)>.cap`), not the bearer. Operator visibility exposes only node id, object/byte counts and put/get/reject/retry/gc counters — never plaintext or capability secrets. Budgets reload from disk before each authorize.

**Durability.** Objects stage then publish; receipts authenticate publication. Exact-byte retries are idempotent, counted, and **do not** consume another put/byte admission budget. Conflicting bytes for the same object are denied. Store/object/capability quotas deny without discarding other durable objects. Delete drops the receipt before the object file; reopen reclaims unpublished objects and orphan receipts. `gc_expired()` removes expired capability records.

**What the harness verifies.** Cross-resource denial, foreign issuer refusal, read-cannot-delete, authorized receipt, expiry, reopen with surviving budgets, quota preservation of peer objects, oversized rejection before write, retry-without-budget-burn, commitment-named caps, GC, orphan reclaim. `mailbox-harness` CTest; no sockets.

**Outstanding.** Fully atomic multi-file transactions under all power-loss schedules, multi-hop privacy relays, authentic routing, distributed quota consistency, pure-PQ TLS between mailbox processes, and permissionless admission remain separate gates. Keep [V2-08](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76), [COR-37](https://github.com/sathvikgajula/hybrid_messaging_system/issues/37), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open.
