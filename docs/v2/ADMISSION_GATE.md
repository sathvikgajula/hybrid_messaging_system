# Controlled network and permissionless admission (V2-13)

## Controlled development network (this package)

`sealed-network` publishes **independently authorized** ML-DSA-65 node descriptors: every `NodeDescriptor` carries BOTH a node proof-of-possession signature (`node_signature`) AND an independent Directory Authority issuer signature (`authority_signature`) binding `id`, `operator_id`, `network_profile`, monotonic `revision`, `roles`, validity window, and quotas. Self-signed descriptors without a valid independent authority signature — or where node key equals authority key — are rejected. Directory state persists in a single atomic `fsync`'d `directory.state` snapshot (`SLDR2`) rather than loose per-node files. Strict exact-length wire decoders cover descriptors, checkpoints (`SLCP3`), witness endorsements (`SLWE1`), trust transitions (`SLTT1`), and equivocation proofs (`SLEQ1`) — all fuzzed by `sealed-network-fuzz`.

Directory freshness and consistency use **hash-chained, epoch-bound** authority-signed `DirectoryCheckpoint` snapshots (`sequence`, `epoch`, `authority_key_id`, `witness_set_digest`, `prev_checkpoint_digest`, `state_digest`) verified by a **Byzantine-fault-tolerant witness quorum** (`WitnessQuorum::for_byzantine_tolerance`, requiring `n >= 3f + 1` and `k = floor((n + f) / 2) + 1`, i.e., **3-of-4** for `f = 1` so `|Q1 ∩ Q2| >= 2 > 1` prevents split-view with 1 colluding witness while tolerating 1 offline witness; 2-of-3 explicitly reports `tolerated_byzantine_faults() == 0`). Persistent `WitnessNode` instances store `0600` ML-DSA-65 keys and atomic `fsync`'d `witness.state` logs BEFORE returning endorsements, enforcing contiguous hash-chain progression, idempotent exact retries, and rollback/gap/equivocation refusal with durable `EquivocationEvidence`. Persistent `CheckpointTracker::open_or_create` enforces monotonic hash-chain verification across client restarts, supports contiguous multi-step `accept_chain`, cross-client `compare_checkpoint` gossip detection, and explicit dual-authority + outgoing-quorum-endorsed `TrustTransition` for authority key rotation and witness-set updates (with automatic re-authorization of active descriptors and unbroken hash chains across epochs).

`AdmissionPolicy.permissionless` remains **false**; anonymous admission is refused. The `controlled-e2e-mailbox-rpc` CTest exercises the full controlled vertical slice: durable 3-of-4 Byzantine witness checkpoint + independent authority descriptor verification -> real `127.0.0.1` UDP pure-PQ QUIC + HTTP/3 (`nghttp3`) and TCP pure-PQ TLS + HTTP/2 (`nghttp2`) -> transactional SQLite mailbox put, final-budget exact retry, offline ML-DSA-65 receipt verification, and get. This is controlled multi-operator development infrastructure, **not** a public permissionless network or activated messaging mode.

## Protocol candidates (evaluation, not activation)

| Candidate | Role | Status |
|---|---|---|
| Outfox PQ layered mixnet | Multi-hop privacy for messaging | Research/compatibility gate — no maintained Sealed integration; do not invent a layered packet format |
| OHTTP (RFC 9458) | Privacy-separated requests | Compatible transport candidate only with pure-PQ HPKE; exact PQ HPKE stack still conditional |
| MASQUE CONNECT-UDP (RFC 9298) + HTTP/3 | Tunneling | Transport candidate; not automatic anonymity |
| PQ blind signatures / PQ-RLN | Permissionless admission / Sybil resistance | **Blocked** — no reviewed production-ready construction authorized for Sealed; classical Groth16 is not a PQ claim |

## Release blocker

Public permissionless release still requires reviewed PQ-compatible anonymous authorization, issuer/admission trust, Sybil resistance, distributed double-spend/quota consistency, bootstrap/revocation and economics. Until then, keep development networks provisioned and capability-scoped ([MAILBOX_HARNESS](MAILBOX_HARNESS.md)).

Keep [V2-13](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open until applicable acceptance is met. Do not misrepresent this harness as permissionless infrastructure.
