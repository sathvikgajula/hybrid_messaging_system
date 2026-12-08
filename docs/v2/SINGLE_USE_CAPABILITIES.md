# Single-Use Capability Architecture & Rollback Boundaries (V2.1 P09)

This document consolidates Sealed's single-use authorization mechanisms across untrusted storage nodes (`sealed-mailbox`) and client identity vaults (`sealed-client` / `sealed-vault`), defining exact transactional invariants, verified tests, and explicit cryptographic boundaries against offline state cloning.

## 1. Mailbox Single-Use Capabilities (`sealed-mailbox`)

Untrusted mailbox nodes authorize opaque ciphertext storage and retrieval using **commitment-only capabilities** backed by transactional SQLite WAL (schema v2) and OS `flock` cross-process serialization (`native/src/mailbox.cpp`, `native/include/sealed/mailbox.hpp`):

1. **Zero bearer persistence:** `Node::issue(...)` generates a 256-bit random `CapToken`, returns it once to the caller, and persists **only** `SHA-256(token)` (`capability_commitment`) in SQLite. A compromise of disk storage or backups cannot mint or extract unused bearer tokens.
2. **Resource- and scope-bound single-use budgets:** Each capability binds an exact 16-byte `ResourceId` (object namespace), explicit scope bitmask (`put`, `get`, `remove`, `receipt`), expiry timestamp (`expires_at`), `byte_budget`, `put_budget`, and `get_budget`.
3. **Atomic single-use consumption (`BEGIN IMMEDIATE`):**
   - A `get_budget = 1` capability is decremented atomically inside a serialized transaction; under concurrent multi-thread or multi-process races, **at most one** caller receives the object and all competing callers fail closed with `mailbox::Denied`.
   - A `put_budget = 1` capability accepts the initial write, persists an immutable ciphertext file + ML-DSA-65 signed receipt (`SLSR1`), and decrements `put_budget` to `0`.
4. **Idempotent exact retry vs competing claim refusal:**
   - Retrying `put` with the **exact same** `(object_id, SHA-256(wire))` recovers the existing durable `SLSR1` receipt without double-spending budget, supporting crash/network-retry resilience.
   - Submitting any different ciphertext bytes for the same `object_id` or attempting to reuse the exhausted capability for any other `object_id` fails closed with `mailbox::Denied`.
5. **Revocation & expiry:** `Node::revoke(SHA-256(token))` invalidates a capability immediately without requiring the bearer token. Expired capabilities fail closed and are removed by `Node::gc_expired()`.

## 2. Client One-Time Enrollment & Rotation Requests (`sealed-client`)

Account root authorities enforce single-authorization idempotent consumption on Proof-of-Possession enrollment (`SLRQ1`) and device key-rotation (`SLRT1`) requests inside the encrypted SQLCipher v6 vault (`native/src/client.cpp`, `native/src/vault.cpp`):

1. **Unique `request_id` journal + crash-safe exact idempotency:** Every approved `SLRQ1` or `SLRT1` `request_id` is committed atomically in the encrypted `link_request_approvals` table inside `active.db` alongside the exact committed `SLCR1` credential bytes. Retrying the exact same `(request_id, device_id, device_vk)` recovers the byte-for-byte identical committed `SLCR1` (zero re-signing, crash-safe if disk export failed), whereas any competing device key, tampered credential, mismatched pending device, or expired request fails closed.
2. **Pending-link binding:** `complete_device_link` binds the `SLCR1` credential strictly to the pending device's own `request_id`, `device_id`, and `device_vk`; a different pending device attempting to consume that `SLCR1` fails closed.
3. **One-time prekeys (future Gate D / Gate G boundary):** When Gate D or Gate G is authorized for activation, one-time prekeys (`OPK` / MLS `KeyPackage` init keys) MUST follow the exact same SQLCipher transactional delete-before-decrypt invariant (verified already for MLS `KeyPackage` private init keys in `DurableMlsDevice`).

## 3. Explicit Offline Snapshot-Rollback Boundary

Software-only single-use enforcement **cannot** prevent an adversary with offline read/write access to raw disk snapshots from cloning the database file prior to consumption, executing one operation, restoring the old snapshot, and executing a second operation (see Goldwasser–Kalai–Rothblum impossibility of pure-software one-time programs, analyzed further in V2.1 P13).

Sealed addresses this boundary explicitly and honestly rather than claiming impossible pure-software one-time guarantees:

| Threat Model | Mechanism | Guarantee |
|---|---|---|
| Concurrent multi-thread / multi-process races | SQLite `BEGIN IMMEDIATE` + OS `flock` | **Enforced** (`single-use-capabilities`, `mailbox-restarts`) |
| Process crash / power loss mid-consumption | WAL atomic commit + `fsync` + atomic rename | **Enforced** (`vault-restarts`, `mailbox-restarts`) |
| Network drop after `put` commit | Exact `(object_id, wire_digest)` idempotent receipt recovery | **Enforced** without budget double-spend |
| Bearer token theft from mailbox disk/logs | Commitment-only `SHA-256(token)` storage | **Enforced** (raw token never on disk) |
| Offline disk-image snapshot rollback on a single compromised host | Short TTLs + server-enforced mailbox quotas + 3-of-4 Byzantine witness checkpoints for global directory state + hardware monotonic counters / Secure Enclave / StrongBox (platform-dependent) | **Partial / hardware-dependent**; pure-software snapshot cloning on a compromised endpoint is NOT prevented without external state or hardware monotonic counters |

## 4. Verification Evidence (`single-use-capabilities` CTest)

Executed on Linux (Release + Debug ASan/UBSan + Python-free CI) and macOS (`native/tests/single_use_capabilities_test.cpp`):
- Single-use `put_budget=1` acceptance, ML-DSA-65 `SLSR1` verification, exact-byte retry idempotency, competing-payload refusal, cross-object refusal, and persistence across `Node::reopen()`.
- Single-use `get_budget=1` exact-once delivery, 8-thread concurrent race (asserting strictly `1` winner and `7` `Denied` losers), and exhausted refusal across `Node::reopen()`.
- Commitment-only revocation, expiry + `gc_expired()`, and on-disk scan proving zero raw bearer token leakage.
- Client `SLRQ1` single-use approval replay refusal across vault close/reopen.

Related issues: #76, #72, #37. Acceptance remains outstanding.
