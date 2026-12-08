# Controlled network, privacy routing, and permissionless admission (V2-13)

## 1. Controlled development network (verified local & loopback infrastructure)

`sealed-network` publishes **independently authorized** ML-DSA-65 node descriptors: every `NodeDescriptor` carries BOTH a node proof-of-possession signature (`node_signature`) AND an independent Directory Authority issuer signature (`authority_signature`) binding `id`, `operator_id`, `network_profile`, monotonic `revision`, `roles`, validity window, and quotas. Self-signed descriptors without a valid independent authority signature — or where node key equals authority key — are rejected. Directory state persists in a single atomic `fsync`'d `directory.state` snapshot (`SLDR2`). Strict exact-length wire decoders cover descriptors, checkpoints (`SLCP3`), witness endorsements (`SLWE1`), trust transitions (`SLTT1`), and equivocation proofs (`SLEQ1`) — all fuzzed by `sealed-network-fuzz`.

Directory freshness and consistency use **hash-chained, epoch-bound** authority-signed `DirectoryCheckpoint` snapshots verified by a **Byzantine-fault-tolerant witness quorum** (`WitnessQuorum::for_byzantine_tolerance`, **3-of-4** for `f = 1`, proving `|Q1 ∩ Q2| >= 2 > 1` against 1 colluding witness while tolerating 1 offline witness; 2-of-3 explicitly reports `tolerated_byzantine_faults() == 0`). Persistent `WitnessNode` instances store `0600` ML-DSA-65 keys and atomic `fsync`'d `witness.state` logs before returning endorsements, enforcing contiguous hash-chain progression, idempotent exact retries, and rollback/gap/equivocation refusal with durable `EquivocationEvidence`. Persistent `CheckpointTracker::open_or_create` enforces monotonic hash-chain verification across client restarts, supports contiguous multi-step `accept_chain`, cross-client `compare_checkpoint` gossip detection, and explicit dual-authority + outgoing-quorum-endorsed `TrustTransition` for authority key rotation and witness-set updates.

`AdmissionPolicy.permissionless` remains **`false`**; anonymous admission is refused. The `controlled-e2e-mailbox-rpc` and `controlled-network-services` CTests exercise the full controlled vertical slice across standalone loopback daemons (`sealed-authority-node`, `sealed-witness-node`, `sealed-mailbox-node`) over real `127.0.0.1` UDP pure-PQ HTTP/3 (`nghttp3`) and TCP pure-PQ HTTP/2 (`nghttp2`) with mandatory SPKI pins. This is controlled multi-operator development infrastructure, **not** a public permissionless network or activated messaging mode.

## 2. Privacy routing candidate evaluation (research, not activation)

Sealed will **not** invent a custom layered mixnet packet format for production. Below is the evaluated status of maintained upstream privacy-routing candidates against Sealed's pure-PQ requirement:

| Candidate | Standard / Maintainers | License | Privacy / Trust Model | Pure-PQ Compatibility & Integration Gap |
|---|---|---|---|---|
| **OHTTP** | [RFC 9458](https://www.rfc-editor.org/rfc/rfc9458.html) + `draft-ietf-hpke-pq` (`ML-KEM-768` KEM `0x0041` + `HKDF-SHA-384` + `AES-256-GCM`); refs: `martinthomson/ohttp`, `cloudflare/ohttp-go` | MIT / Apache-2.0 / BSD-3-Clause | Single-hop request/response IP separation between **non-colluding** Oblivious Relay Resource and Oblivious Gateway Resource. Does **not** defeat global passive timing correlation. | **Conditional:** RFC 9458 depends on RFC 9180 HPKE (classical X25519/P-256). Pure-PQ HPKE (`draft-ietf-hpke-pq`) is not yet finalized/shipped across maintained C/C++ OHTTP stacks; classical HPKE cannot be advertised as pure-PQ. Strongest near-term fit for mailbox RPCs once pure-PQ HPKE stabilizes. |
| **MASQUE CONNECT-UDP / CONNECT-IP** | [RFC 9298](https://www.rfc-editor.org/rfc/rfc9298.html) / [RFC 9484](https://www.rfc-editor.org/rfc/rfc9484.html) over HTTP/3 (`nghttp3` + OpenSSL QUIC) | MIT (`nghttp3`) / Apache-2.0 (`openssl`) | Single-hop proxy tunnel separating client IP from target mailbox/SFU when proxy is operated by a distinct operator. Low latency (suitable for interactive SFU media). | **Compatible transport candidate** with Sealed's existing `sealed-http3` pure-PQ QUIC stack, but provides single-hop IP hiding only — **not** multi-hop anonymity or timing-correlation resistance. |
| **Outfox PQ layered mixnet** | Rial & Piotrowska (Outfox PQ Sphinx replacement); `nymtech/nym` | Apache-2.0 (Rust) | Multi-hop (typically 3-hop) layered encryption + fixed-size packets + Poisson mixing/cover traffic against local and partially global traffic analysis. | **Research gate:** Replaces classical Diffie-Hellman Sphinx blinding with lattice KEM encapsulation per hop, eliminating classical group assumptions, but maintained code (`nymtech/nym`) is tightly coupled to Nym's Rust mixnet topology/economics; no standalone audited C++ pure-PQ Outfox library exists. |
| **PQ blind signatures / PQ-RLN** | Academic / draft PQ anonymous credentials & rate-limiting nullifiers | N/A (no finalized NIST/IETF standard) | Unlinkable per-epoch quota authorization and Sybil/DoS resistance without operator-issued identities. | **BLOCKED:** Classical RSA blind signatures (RFC 9474), classical Privacy Pass (RFC 9576/9578), and Groth16 RLN are **not** post-quantum. No reviewed, standardized, audited pure-PQ blind-signature or PQ-RLN library is authorized for Sealed. |

## 3. Isolated operator-diversity and pure-PQ multi-hop overhead measurements (`research-privacy-routing-overhead`)

`native/research/privacy_routing/privacy_routing_bench.cpp` (CTest `research-privacy-routing-overhead`, Release + Debug ASan/UBSan) verifies two feasibility properties without defining a production wire protocol:

1. **Operator-diversity / anti-collusion route selection over `sealed-network`**:
   - Verifies every candidate `NodeDescriptor` offline against its independent Directory Authority `ML-DSA-65` key (`verify_descriptor_offline`), rejects forged/self-signed and expired descriptors, confirms `AdmissionPolicy.permissionless == false`, and **fails closed** (returns no route) when fewer than `H` pairwise-distinct `operator_id`s are available even if one operator supplies multiple relay nodes.
2. **Pure-PQ `ML-KEM-768` + `HKDF-SHA-384` + `AES-256-GCM` layered wrap/peel & cover-traffic amplification (`native/bench/v2-13-privacy-routing-macos-arm64.csv`)**:
   - Measured on Apple M1 (macOS 15.5 arm64, Release, OpenSSL 3.6.2), 200 samples per point after 5 untimed warmups. Each hop adds **`1,104 B`** (`1,088 B` ML-KEM-768 ciphertext + `16 B` AES-256-GCM tag).

| Hops | Fixed cell (B) | Crypto overhead (B) | Wire size (B) | Wire expansion | Wrap p50 (µs) | Wrap p95 (µs) | Peel total p50 (µs) | Amp @ 10% cover | Amp @ 25% cover | Amp @ 50% cover |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1,024 | 1,104 | 2,128 | 2.08x | 38.96 | 41.96 | 39.54 | 2.31x | 2.77x | 4.16x |
| 1 | 4,096 | 1,104 | 5,200 | 1.27x | 39.58 | 43.92 | 40.29 | 1.41x | 1.69x | 2.54x |
| 1 | 16,384 | 1,104 | 17,488 | 1.07x | 43.33 | 48.42 | 44.83 | 1.19x | 1.42x | 2.14x |
| 2 | 1,024 | 2,208 | 3,232 | 3.16x | 80.13 | 85.42 | 81.63 | 3.51x | 4.21x | 6.31x |
| 2 | 4,096 | 2,208 | 6,304 | 1.54x | 81.67 | 104.71 | 83.42 | 1.71x | 2.05x | 3.08x |
| 2 | 16,384 | 2,208 | 18,592 | 1.14x | 86.08 | 93.38 | 88.83 | 1.26x | 1.51x | 2.27x |
| 3 | 1,024 | 3,312 | 4,336 | 4.23x | 117.33 | 126.63 | 119.33 | 4.71x | 5.65x | 8.47x |
| 3 | 4,096 | 3,312 | 7,408 | 1.81x | 120.25 | 130.67 | 122.92 | 2.01x | 2.41x | 3.62x |
| 3 | 16,384 | 3,312 | 19,696 | 1.20x | 126.13 | 141.33 | 130.42 | 1.34x | 1.60x | 2.40x |

**Empirical architectural takeaways:**
- Pure-PQ layered **CPU cost is small** (~40 µs/hop wrap or peel; ~120 µs total for 3 hops) — cryptography is not the latency bottleneck.
- **Bandwidth expansion dominates at small cell sizes:** 3-hop `ML-KEM-768` overhead (`3,312 B`) produces `4.23x` expansion (`8.47x` with 50% cover traffic) at `1 KiB` cells, dropping to `1.81x` (`3.62x` with 50% cover) at `4 KiB` cells and `1.20x` (`2.40x` with 50% cover) at `16 KiB` cells. Future pure-PQ privacy routing should therefore avoid sub-4 KiB cells for multi-hop envelopes and use single-hop pure-PQ OHTTP/MASQUE separation for latency-sensitive/large-body flows unless cover-traffic budgets explicitly cover 3-hop amplification.

## 4. Release blockers (mandatory honesty)

Public permissionless release remains **BLOCKED** pending:
1. Reviewed, standardized **pure-PQ anonymous admission / rate-limiting** (PQ blind signatures or PQ-RLN) with independent cryptographic review.
2. Distributed **double-spend / epoch nullifier consistency** across independent mailbox operators without creating a linkable central oracle.
3. **Issuer admission trust, Sybil resistance, revocation, and abuse economics** under adversarial open membership.
4. Maintained **pure-PQ OHTTP (`draft-ietf-hpke-pq`)** or reviewed **Outfox** implementation — never a homegrown mixnet packet format.

Until these prerequisites are met, keep networks provisioned and capability-scoped ([MAILBOX_HARNESS](MAILBOX_HARNESS.md)).

Keep [V2-13](https://github.com/sathvikgajula/hybrid_messaging_system/issues/81), [COR-50](https://github.com/sathvikgajula/hybrid_messaging_system/issues/50) and [COR-51](https://github.com/sathvikgajula/hybrid_messaging_system/issues/51) open until applicable acceptance is met. Do not misrepresent this harness as permissionless infrastructure.
