# Open COR obligations and V2 successors

The original milestone remains authoritative for V1 acceptance. Reviewed open issue bodies and comments on 2026-12-07. The right column is a successor test or gate, **not** a waiver. V2 work does not close these issues.

| COR issue | V1 evidence and outstanding acceptance | V2 work package and evidence required |
|---|---|---|
| [37](https://github.com/sathvikgajula/hybrid_messaging_system/issues/37) delivery | Durable accept, replay and ack exist; pending ops across client/group lifecycle incomplete | 02: atomic state/outbox; verified inbox/handoff before ACK, identical retry after crash. 08: mailbox durable receipt + exact retry harness (dev-only) — see [MAILBOX_HARNESS](MAILBOX_HARNESS.md) |
| [38](https://github.com/sathvikgajula/hybrid_messaging_system/issues/38) rotation | Authenticated rotation, outbox preservation and historical keys tested; broader contact/GUI acceptance open | 04: independently verified device linking, revocation, conflict and recovery |
| [39](https://github.com/sathvikgajula/hybrid_messaging_system/issues/39) migration | Single-account live migration tested; multi-device/recovery not accepted | 10/14: authorized offline history import, no ratchet export or implicit identity continuity |
| [40](https://github.com/sathvikgajula/hybrid_messaging_system/issues/40) clients | Live CLI-to-CLI verified; cross-client parity and soak open | 10: actual CLI/desktop round trips through shared core |
| [42](https://github.com/sathvikgajula/hybrid_messaging_system/issues/42) storage | Encrypted keyfile and warm saves tested; partials plaintext, backup/platform access open | 02/09/11: encrypted pages/WAL, separate vaults, encrypted partials, restore policy |
| [43](https://github.com/sathvikgajula/hybrid_messaging_system/issues/43) groups | Pairwise epochs and partial retry; scale incomplete | 06: gate G; device membership, forks, offline recovery and 32–1000 leaf measurements |
| [44](https://github.com/sathvikgajula/hybrid_messaging_system/issues/44) files | Padded/restart/no-clobber verified through small classes; full 4 GiB interrupted transfer **not verified** | 09: exercise every byte, recover any three valid shards, check digest and resource amplification |
| [45](https://github.com/sathvikgajula/hybrid_messaging_system/issues/45) FS | Static envelope; evaluation only | 05: gate D, authenticated deniable initiation and erasure; no substitute envelope |
| [46](https://github.com/sathvikgajula/hybrid_messaging_system/issues/46) PCS | No operational healing ratchet | 05: reviewed fresh contributions, recovery and measured healing under loss/one-way traffic |
| [47](https://github.com/sathvikgajula/hybrid_messaging_system/issues/47) media | PQ signaling, classical media; API probes only | 12: relay-only SFU, authenticated call keys, membership rekey, actual network evidence |
| [48](https://github.com/sathvikgajula/hybrid_messaging_system/issues/48) transport | Hybrid HTTPS/WSS staging only; not production/default everywhere | 07: native memory-BIO evidence for MLKEM768 + mldsa65 + h2 + fail-closed downgrade/rotation/0-RTT; HTTP/3 loopback still outstanding — see [TRANSPORT_GATE](TRANSPORT_GATE.md) |
| [49](https://github.com/sathvikgajula/hybrid_messaging_system/issues/49) workload budgets | Loopback application harness; larger classes/soak missing | 14: end-to-end workloads, metadata, samples, errors and budgets |
| [50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) capacity | Local RSS/outbox growth; concurrent sustained capacity unknown | 08: mailbox store/object quotas in harness; 14: WAN/loss, queues, CPU, RSS, fsync, bandwidth, measured bottlenecks |
| [51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) review | Adversarial unit coverage; independent review incomplete | 03/08/14: bounded parser tests, mailbox deny paths, state models, fault/sanitizer runs, independent review |
| [52](https://github.com/sathvikgajula/hybrid_messaging_system/issues/52) packaging | Notes, not a verified platform matrix | 11/14: cross-platform installs, SBOM, provenance and verified update/rollback policy |
| [53](https://github.com/sathvikgajula/hybrid_messaging_system/issues/53) release | No complete acceptance or sign-off | 14: evidence for all security, privacy, license, capacity and platform claims |
