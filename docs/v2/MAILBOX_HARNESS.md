# Development mailbox/relay harness (V2-08)

Development-only opaque mailboxes with **explicitly provisioned** node identities and **resource-scoped** expiring capabilities. This is not anonymous admission, Outfox/OHTTP privacy routing, key transparency, or a public network.

**Authorization.** Each capability binds to exactly one `ResourceId` (object namespace). Put, get, remove and receipt lookup are independently scoped. A valid read capability cannot retrieve or inspect an unrelated object merely because its id is known. Foreign-node capabilities and wrong-scope operations fail closed. Receipt lookup requires an authorized `receipt` or `get` scope for that resource — there is no unauthenticated receipt API.

**Secrets.** Durable receipts store a SHA-256 **capability commitment**, never the raw bearer token. Operator visibility exposes only node id, object/byte counts and put/get/reject/retry counters — never plaintext or capability secrets. Capability records (including remaining budgets) persist under a separate `caps/` store so restart does not silently reset budgets.

**Durability.** Object bytes are written before receipt metadata (recoverable publication order). Exact-byte retries are idempotent and counted; conflicting bytes for the same object are denied. Store/object quotas and per-capability byte/put/get budgets deny without discarding other durable objects. Delete fails closed if the object file remains.

**What the harness verifies.** Cross-resource denial, foreign issuer refusal, read-cannot-delete, authorized receipt, expiry, reopen with surviving budgets, quota preservation of peer objects, oversized rejection before write. `mailbox-harness` CTest; no sockets.

**Outstanding.** Power-loss atomicity across filesystem+metadata as one transaction, multi-hop privacy relays, authentic routing, distributed quota consistency, pure-PQ TLS between mailbox processes, and permissionless admission remain separate gates. Keep [V2-08](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76), [COR-37](https://github.com/sathvikgajula/hybrid_messaging_system/issues/37), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open.
