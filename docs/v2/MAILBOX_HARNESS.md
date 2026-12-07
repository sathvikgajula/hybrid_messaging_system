# Development mailbox/relay harness (V2-08)

Development-only opaque mailboxes with **explicitly provisioned** node identities and random scoped expiring capabilities. This is not anonymous admission, Outfox/OHTTP privacy routing, key transparency, or a public network.

**What the harness verifies.** Two independently provisioned filesystem-backed nodes refuse each other's capabilities. A put persists exact framed ciphertext and a durable receipt (object id, capability token, SHA-256 digest, size, virtual time) before success. Exact-byte retries are idempotent and counted; conflicting bytes for the same object are denied. Get returns identical bytes after reopen. Capability expiry and foreign issuers fail closed. Store/object quotas and per-capability byte/put/get budgets deny without discarding other durable objects. Operator visibility exposes only node id, object/byte counts and put/get/reject/retry counters — never plaintext or capability secrets.

**Run:** `ctest -R mailbox-harness --output-on-failure` in a configured native build. No sockets are opened.

**Outstanding.** Multi-hop privacy relays, authentic routing, distributed quota consistency, crash/`_Exit` harness parity with the vault fixture, pure-PQ TLS between mailbox processes, and permissionless admission remain separate gates. Keep [V2-08](https://github.com/sathvikgajula/hybrid_messaging_system/issues/76), [COR-37](https://github.com/sathvikgajula/hybrid_messaging_system/issues/37), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open.
