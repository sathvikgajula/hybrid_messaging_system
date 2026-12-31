# ADR 0011 · Keep one security core and measure each media boundary

**Decided 2026-12-21 for the private P0 candidate.** This narrows the scope and performance interpretation of [ADR 0010](0010-real-time-media-transport.md). All admission decisions, cryptographic profiles and release gates stand. The two regressions below were reproducible without changing a cipher, session or storage schema.

## Context and decision

Voice packets and control reports shared a playout sequence even though a report has no audio duration. The old UI could advance a frame cursor without an available canvas and count a repeated image. The [replay and frontend evidence](../MEDIA_QUALITY_ACCEPTANCE.md) justify fixing these boundaries. Replacing the entire core would not by itself address either error.

| Alternative | Security and operating costs | Decision and evidence needed |
|---|---|---|
| A · keep C++23, enforce narrower boundaries | Preserves provider calls, durable transactions, device integrations and regression oracles. Native memory handling, decoder exposure, shared process and callback lifetimes remain trusted. | Use now. Fix the sender sequence, playout, timestamps, binary framing and package linkage together. Isolate the highest-risk decoder path next. |
| B · Rust control plane and isolated native adapters | A checked parser can reduce memory-unsafe code. The bridge, buffer ownership, callbacks, media framework and native provider still require review. A helper process adds copies, scheduling and failure states. | Prototype a bounded parser/decoded-surface channel in isolation before replacing any authority. Require the same test corpus, authenticated context, restart semantics and resource measurements. |
| C · fresh reference implementation | Could improve specification correspondence. A second authoritative core would duplicate migration, ratchet, credential and mobile behavior. | Reserve for a demonstrable specification gap. Require read-only differential vectors, reversible history migration and independent review before switching. |

Only A ran here. No speed, energy, portability or safety ranking was measured for B or C. Version inputs are [hashed](../../native/bench/2026-12-21/build-inputs.sha256). Compare candidates on the same hardware and provider, initial and ordinary 1 KiB D2b, the 64-row voice trace, shared bottleneck, 720p30 presentation, interrupted shard transfer, identical rejects, cold start, CPU, p95 delay, peak memory, energy and build size. Reject any candidate that restores an active ratchet on import, weakens suite or endpoint requirements, or cannot bound failure and recovery.

## Authority and exposure

- CLI and desktop dispatch through native client, messaging, vault and service code. Rust registers `sealed_invoke` and `sealed_poll_video_frame`. The latter crosses an unsafe pointer boundary, copies output and frees it. The C++ slot checks the profile token under `media_slot_mu`. The general command still multiplexes operations. Two exported commands do not imply two capabilities. Audit command authorization, C-string ownership, profile change and teardown before release.
- The local Tauri main window has an empty permission list. Native title changes remain in Rust. While unlocked, a DOM window focus event reads only `media_permissions_status`. It cannot request permission, start capture or replace the vault state. The application commands above remain available. CSP restricts network connections, retains inline style and allows data images. Static UI and native code share a trust boundary. Treat even authenticated remote data as hostile. Never execute message instructions, preview remote links automatically, send plaintext to an external AI service, or approve linking or recovery from media content.
- The UI receives transient images. The host and UI must ship together. `SFRG` has an explicit little-endian length in its three reserved bytes for JPEG. Reject invalid lengths, duplicate directions, unsupported types, stale sequence and trailing junk. The 720p RGBA copy alone is 3,686,400 bytes. At 30 Hz this is 110,592,000 bytes/s per full-frame copy, an arithmetic budget before additional copies. Compare a native surface before expanding frame size.
- Native H.264 decoding and browser JPEG decode still reach platform decoders. A future restricted process must have no vault, keys, network, general file access or signing commands. Accept only bounded data for the current session, cap memory and time, revoke the surface on stop or profile switch, fail visibly on worker loss and test restart and hot-unplug. No claim of decoder containment yet.
- Android JNI and iOS Swift route through the mobile ABI. Existing builds cannot establish device security. P1 is a separate Linux terminal. P2 requires evidence beyond the process, kernel, GPU, compositor, audio and display. The first missing component terminates assurance.

## Conversation history after recovery

Conversation views show the most recent local commits for a peer, ordered from oldest to newest within that window. A delayed message appears at the end when it arrives, even if its sender index or timestamp is earlier. The CLI, mobile API and Qt use a default of 200 rows. The desktop bridge defaults to 250 and React requests 500. The contact preview examines the most recent 25. React follows a new last message when the reader is near the bottom. Higher limits can retrieve older rows from the vault. No history is deleted by a display limit.

Display reads omit the stored encrypted wire. Neither displayed history nor inspection of retained wires authorizes a retry. Only the separate dispatch and cancellation records govern mailbox recovery.

## Unreadable desktop outbox

The preview checks the queue in both directions. Every active encrypted vault binding needs a file with the recorded recipient, sequence and wire digest. A missing directory counts as empty only when no binding requires a file. A missing or substituted file pauses the whole queue before recovery, delivery, retry, cancellation or a new desktop send. Preserve the original files for review. Restoring the exact file allows another complete scan. The client does not infer delivery, invent another slot or regenerate an uncertain submission. Retired and cancelled records require no file.

The vault adds a partial index for queued entries on open, including existing schema 11 stores. The check walks those entries in queue order. A delayed receipt staging call reuses a recorded sequence without writing another file, including after delivery or cancellation. The sender checks delivery state again before each upload so an acknowledgement received during an earlier upload can stop a later retry. This cannot withdraw a request already in flight.

The desktop preview uses the same locked queue reader for listing, cancellation and dispatch. It checks the complete set of records before routing the first wire. The limits remain 256 entries, 64 per peer and 16 MiB in total. A failed read, an unsafe path or a mismatch between a filename and the decoded peer and sequence pauses dispatch for all contacts. No record is automatically repaired or discarded. The preview still uses the SPWO1 corruption checksum. It cannot authenticate local edits.

Settings shows **Status unavailable** when the queue cannot be loaded. It hides cancellation targets and disables manual retries in Settings and Conversations. **Reload queue** only reads current status. The next successful complete native read permits background delivery to resume. While the queue is unreadable, mailbox polling stops before consuming incoming messages that may need an acknowledgement. This can delay unrelated conversations. Once the whole queue is readable, a relay or identity error for one contact still allows other contacts to proceed.

An empty queue or a local cancellation cannot establish delivery. A send can report its own relay acceptance. History shows unconfirmed delivery until a specific acknowledgement is recorded. The queue lock coordinates cooperating processes. It does not make the vault, local files and remote mailbox one transaction. Cross-store recovery remains a separate acceptance requirement.

## Local queue status and acknowledgement

The CLI and desktop conversation views answer two questions about each outgoing message. Is there a local retry pending? Has the recipient acknowledged the message? The CLI prints `out [unconfirmed] [local=queued]` for a verified queued message. A late acknowledgement after cancellation changes the same row to `out [acked] [local=cancelled]`. Incoming history keeps `in [received]` even when an outgoing receipt is pending.

The desktop bridge keeps `messages_list.status` for acknowledgement and adds `local_status` only to outgoing rows. The CLI uses the same local values. Acknowledgement and local status can change independently.

The first completed local decision stands. If cancellation commits first, a later ACK still confirms receipt. If the PUT completed or an ACK retired the entry first, Cancel can remove its stale file without changing history. The bridge reports `cancelled: false` with `already_retired: true` when it finds a matching terminal record. A failed unlink adds `cleanup_pending: true` without reversing a committed decision. A missing file alone cannot confirm a previous decision. The vault checks the peer, ciphertext digest and any recorded slot in the same write transaction, including retired bindings. A mismatch blocks removal.

| Local value | Meaning |
|---|---|
| `pending` | The vault retains a message for handoff to the outbox. |
| `queued` | The vault binding and the encrypted file match for this recipient and slot. |
| `held` | The queued file matches, but delivery for the recipient is paused for review. |
| `cancelled` | The vault recorded a local cancellation. A copy already committed to a relay may still arrive. |
| `not_queued` | No active retry remains for this record. This also covers external handoff. |
| `unknown` | A readable history row lacks a matching dispatch record, as can happen after an upgrade. |
| `unavailable` | The client cannot verify the whole queue. History and durable cancellations remain visible. |

History reads join the existing dispatch row by message and peer, omit encrypted wires from the history query and validate the queue separately under its lock. They never stage, retry or cancel a message. The display uses the current vault schema. Mobile ABI output and the network protocol are unchanged.

## Offline retry across clients

Opening an older preview vault upgrades the two local stores to schema 12. [Superseded receive windows](../v3/D2B_PROTOCOL_SPEC.md#53-simultaneous-initiation-tie-breaker) start empty on upgrade and remain outside history backups. Use the updated client thereafter. The history-only backup format stays at version 1. The upgrade preserves older messages without inferring pending work from an unconfirmed status. A readable queue file without a matching encrypted record holds that recipient for review. Other verified queues can drain. A malformed queue or conflicting binding still pauses the entire queue.

The active SQLCipher vault records new mailbox handoffs in the same transaction as the message and session. Desktop mailbox receives retain the exact pending ACK until the queue takes custody. Mobile exports and the explicit Qt spool stay outside automatic mailbox recovery. The CLI file handoff remains eligible. An index selects batches of eight pending rows per peer independently of display history. A full queue leaves the remaining rows pending. A fresh desktop send cannot overtake them.

Both desktops check the full queue under its writer lock. Only one exact match of peer and encrypted bytes can reuse an existing sequence. A missing cursor cannot lower the next slot below prior encrypted bindings. Recovery writes the cursor and message dispatch ID before marking the handoff queued. ACKs use their own bindings without consuming message ID slots. Multiple matches, an incomplete dispatch record or a failed metadata repair pause delivery.

Cancellation commits a terminal decision before removing the file. A successful PUT retires its binding before local removal. A verified ACK matches the outgoing direction, peer, session, epoch and message index. A later flush removes stale terminal files without submitting them or counting them as newly delivered. Cancellation stops future local retries. It cannot recall a PUT that reached the relay. Losing the response to a PUT can still cause an exact retry of the same mailbox object. Rolling back the encrypted vault is outside these guarantees.

The desktop keeps up to 2,048 dispatch IDs. When full, it checks the IDs against outgoing vault rows with verified acknowledgements and cleared wire bytes. Only those IDs can be removed. Unknown IDs and unacknowledged messages, including local cancellations, retain their slots. If no slot is available, a new desktop send stops before advancing the session. Queued messages with dispatch records can still drain. The capacity test fills the record with one pending ID and 2,047 unknown IDs, verifies admission refusal, then acknowledges the pending message and checks that only its slot is reused.

`cross-client-offline-retry` starts with a mobile prekey and one CLI send. `cross-client-staged-retry` also covers the gap after writing the queue file but before writing the sequence and dispatch ID. Both exit the sender process after a real SQLite mailbox commit and before removing the queued file. A fresh process retries the original bytes at the same object ID. The relay records one acceptance and one retry. History remains unconfirmed until the mobile ACK arrives. Replaying the delivery after mobile restart yields no output, and processing the same ACK twice leaves one acknowledged message.

`cross-client-backlog-retry` stages 252 real encrypted messages across four process restarts, cancels sequence 250, restores stale files and checks the other 251 submissions by sequence and bytes. It also tests a duplicate binding, a missing cursor, dispatch ledger loss and a recipient hold.

`cross-client-receipt-retry` interrupts ACK staging, recovers the original bytes and slot, and checks two orderings. An ACK during an earlier recipient’s upload keeps the acknowledged entry out of the next PUT. An ACK during the entry’s own PUT allows that upload to finish cleanup exactly once. A fresh CLI process must show both messages as acknowledged with no local retry.

### Receiving across a missing mailbox slot

Both clients start with the prior per-peer input cursor until the first verified mailbox receive commits. The encrypted vault then owns progress. A missing object may be delayed, cancelled or expired. Absence alone never changes the durable cursor. When a later wire verifies for the expected peer, the vault commits its slot, any missing earlier slots and the session, message or acknowledgement changes together. A stale writer aborts. A late delivery removes only its own gap. Older call offers and acceptances cannot start a live call.

The bridge allows at most 16 object fetches per peer per poll and Qt allows eight. An idle peer without gaps gets one extra lookup every four polls. With gaps, the receiver also revisits one older slot every four polls. Probe distances rotate up to 64 slots. At 256 outstanding gaps the receiver stops opening new gaps while still checking recorded gaps and the next sequential slot. The limits on skipped message keys remain unchanged. A missing initial session or required key transition can still prevent delivery.

The backlog test withholds slot 249, omits cancelled slot 250 and receives slot 251. After restart the receiver accepts 249 once, retains 250 as missing and ignores a stale file cursor. These tests use one host and local callbacks. Independent device behavior and recovery of permanently lost data remain outside the evidence. Production gates remain closed.

## Dependencies and rollback

The local CycloneDX 1.5 generator identified six product entries (OpenSSL 3.5.10, SQLCipher 4.21.0, nghttp2 1.69.0, nghttp3 1.15.0, optional Qt and Tink-CC 2.4.0). This list mixes optional dependencies and misses parts of the delivered desktop. The package contained libcrypto, libssl, libopus, libnghttp2 and libnghttp3. The desktop Cargo lockfile contains 378 package stanzas and the UI lockfile 303 non-root entries. Those counts include development, conditional and transitive dependencies. They do not count reachable modules. Require artifact-level SBOMs, license/patent and vulnerability checks, provenance and a verified offline update path.

The package now rebuilds the UI, tracks native library changes in Cargo, uses locked offline Cargo and marks the source revision dirty when applicable. The fallback icon conversion verifies an ICNS result. Ad hoc codesigning checks package integrity locally. It provides no publisher guarantee. Roll back host and frontend as a pair on disposable profiles. End the old call, start a fresh session and retain replay and update floors. No key migration, private export, downgraded credential acceptance or old session restoration is part of rollback.
