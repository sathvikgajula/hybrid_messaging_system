# V2-04 identity and directory

## Read-only controlled directory

The [offline operator procedure](../../deploy/controlled/README.md#offline-issuance-and-read-only-directory) separates the authority signing key from the TLS listener. The operator tool takes an exclusive local lock, checks the provisioned witness digest, requires an authenticated predecessor pin for renewal and creates a new public export. Provisioning, publication, revocation and signing stay local. The reader has no mutation RPCs, runtime write option, automatic setup of missing keys or automatic renewal. The mailbox-only preview starts independently.

Only a trusted operator ID and checkpoint digest supplied outside the public export can select the snapshot. Before binding, the reader checks the public file set, checkpoint signature, issuer and witness bindings, local time, descriptor signatures and canonical signed state including revocations. Acceptance by a client still requires an independently trusted quorum and its own chain checks. Descriptor membership does not grant access. Check role and validity when authorizing a node.

| Condition | Required result |
|---|---|
| Missing, unsigned, inconsistent, unpinned or expired snapshot | Refuse startup before binding |
| Non-GET request or GET with a body reaching the handler | Return 403 before parsing any directory payload |
| Current snapshot | Serve only health, information, checkpoint and descriptor GETs |
| Live server outside the checkpoint interval | Return 503 for directory data. Health reports process liveness only |
| New offline issuance | Keep serving the original snapshot until expiry or an explicit reader restart with new inputs |
| Interrupted export | Recover the historical digest locally. Re-export only while current, or renew explicitly |

The native tests pair valid snapshots with isolated changes to the key, signature, witness binding, descriptor or revocation. Each restoration must load successfully. `controlled-directory-offline` checks concurrent renewal and pre-TLS refusal, `controlled-directory-freshness` checks live expiry and `controlled-network-services` exercises the installed daemon design over pinned H2 and, when compiled, H3. These tests adapt the [evidence and negative-control practices](https://github.com/anthropics/crypto-notes/blob/a9d52cd52f439085d5bcb306a8c318cd258878e9/tools/README.md) to C++ and CTest. No third-party proof or timing result applies to these binaries. No new cryptographic implementation or Python dependency is included.

Separate processes do not enforce filesystem isolation under the same account. Keep the offline state on a distinct host or restrict access by OS identity. Client trust, independent host operation, rollback-resistant time and recovery across expired gaps remain open.

## Controlled directory checkpoint freshness

The controlled directory caps each signed checkpoint at **300 seconds**. The authority samples its host clock on each issuance. Each witness checks its own host clock, including on a retry after restart. The verifier also checks the lifetime and local time. A checkpoint is valid from issuance up to, but excluding, expiry. Witness operator descriptors likewise expire at `not_after`. These hosts need trustworthy, aligned clocks. No public time service is required. An authority whose clock is behind its persisted issuance time refuses to advance.

Upgrade the controlled client, authority and witnesses together. The authority no longer accepts `--clock`. The witness request takes exactly one `SLCP3` checkpoint, without a timestamp prefix. Older requests and checkpoints with lifetimes over 300 seconds fail. The checkpoint encoding, keys, endorsement threshold and recovery veto are unchanged. No automatic renewal service is enabled.

| Event | Expected outcome |
|---|---|
| Two of four witnesses respond | Keep the existing anchor. Three distinct endorsements are required. |
| The last accepted checkpoint expires | Keep its digest for continuity. A stored `latest()` is historical. Verify current evidence before relying on it. |
| Missing successors are supplied in order while each is current | Advance atomically after verifying every step. An invalid suffix cannot commit a valid prefix. |
| A missing intermediate has expired | Refuse the chain, even with a fresh tip. The authority RPC exposes only its latest checkpoint. The local test supplies the complete chain. Automatic recovery after a long partition remains open. |
| A historical pair appears inconsistent | Require both authority signatures before recording conflict evidence. Compatible pairs need no signature work for this comparison. Admission still verifies the incoming authority signature and witness quorum. |

Run `controlled-directory-freshness` for the RPC handlers without sockets, `controlled-network` for partitions, expiry and conflicting views, and `identity-recovery-freshness` for descriptor bounds. The separate `controlled-network-services` test uses loopback daemons and terminates a witness with `SIGKILL` after a successful response. It requires an identical endorsement after restart. This checks process restart after commit. Mid-write power loss, clock rollback, restored disks, independent operator clocks and global newest-state detection require separate evidence.

### Cost of five-minute renewals

The [benchmark](../../native/bench/directory_renewal.cpp) uses one local process, an empty directory, three active witnesses out of four and one durable tracker. The simulated shift spans eight hours. The test issues at time zero and every 80% of the lifetime. This test cadence leaves 60 seconds of margin with a five-minute lifetime. It is a measurement choice. The code executes real signing, verification and snapshot writes without waiting between rounds.

| Variant | Rounds incl. first | CPU seconds | Elapsed seconds | p95 ms per round | Evidence bytes | Cumulative snapshot bytes |
|---|---:|---:|---:|---:|---:|---:|
| Historical 600 s, every 480 s | 60 | 1.970 | 2.033 | 59.54 | 812,640 | 28,298,040 |
| 300 s before optimizing history checks | 120 | 7.413 | 7.524 | 115.91 | 1,625,280 | 107,082,480 |
| 300 s after optimizing history checks | 120 | 0.543 | 0.590 | 7.12 | 1,625,280 | 107,082,480 |

[Raw samples](../../native/bench/2026-12-22/directory-renewal-macos-arm64.csv) cover four runs per variant on macOS 15.5 arm64, Apple Clang 17.0.0, Release and OpenSSL 3.5.10. CPU and elapsed times are medians of the four per-run sums. The p95 is nearest rank across all rounds in the variant. Timing excludes setup, reporting and the final reopen check. Each evidence bundle contains one serialized checkpoint and three endorsements. Snapshot bytes sum the sizes of five replaced state files per round. The final set occupies 885,342 or 1,726,782 bytes respectively. Neither measure includes transport overhead, retries, physical disk amplification or device energy. Histories grow throughout these trials and stay below the 1,024-entry bound.

Build with `-DSEALED_BENCHMARK=ON` and run `sealed-directory-renewal-bench <scratch-parent> 300`. The current library rejects 600. All three measurements used the same benchmark object. The `base` control linked the [900d2ea network source](https://github.com/sathvikgajula/hybrid_messaging_system/blob/900d2ea15dc6d6b79a7a070fe4c73b58b73d7870/native/src/network.cpp). The `prior` control used the five-minute source with only `WitnessQuorum::detect_equivocation` restored from that commit (network.cpp Git blob `a72e58fc1aecfe675937e01137aa6ce509b5c428`). The `new` variant used the optimized implementation. The CSV records execution order.

This work covers #72 on the controlled network. Peer-visible authorized replacement, reviewed credential and recovery semantics, and interoperable transparency across independent hosts remain open. Production and strict hardware gates are unchanged.

## Peer key continuity in the P0 preview

The [client](../../native/src/client.cpp) treats an observed device ID and root as a local pin. A matching label or a key supplied by a mailbox does not prove who controls the device. Verification requires a separate comparison. The software cannot establish whether the user actually made that comparison.

| Observation or action | Durable effect in the [vault](../../native/src/vault.cpp) |
|---|---|
| First pin | Save the account, root and contact in one transaction. Drop any prior label-only mark. |
| Same key and account | Preserve the label, trust and any conflict. A removed contact reappears unverified. |
| Different key or account for the same device | Keep the original root. Clear local verification and commit a warning before reporting the error. |
| Remove, recreate or edit the contact | The pin and conflict survive. A generic local mark cannot verify a pinned peer. |
| Confirm the original number | Require the displayed conflict state to match and compare all 60 digits, ignoring ASCII spaces only. Mark the existing contact and clear the warning together. |
| Legitimate replacement | No automatic rotation. If the numbers differ, leave the warning in place. |

The schema 8 migration runs when opening older preview databases, before the schema 9 history change below. Version 7 could carry a verification mark across replacement, so the upgrade preserves pins and resets marks on pinned contacts. It cannot reconstruct the key originally seen before a past overwrite. Older clients reject the new version. The migration fixture uses synthetic data. No live migration is approved.

The guard applies when a root is presented to the pin path. There is no continuous directory monitor. An unresolved conflict prevents new D2b sends even on an existing session. The storage transaction checks again before changing session state. The [desktop mailbox](../../native/include/sealed/preview_transport.hpp) retains queued wires, including queued acknowledgments, in peer order while other peers can drain. This check cannot recall a transmission already started. Authenticated receives, raw acknowledgment output from the direct API and the separate opt-in Qt spool acknowledgment path are outside that hold. No production gate changes.

Use `safety-number` to display the original number and `peer-confirm` to enter the peer's number on standard input. Qt takes the full entry. React requires explicit comparison and, for a conflict, entry of all digits. Android and Swift expose comparison for existing pins. Mobile provisioning of an initial authenticated key, approval of a replacement, independent review, directory consistency and freshness during partitions still need evidence.

### Reproduction

Run CTest for `vault-restarts`, `direct-messaging-client-e2e`, `cli-passphrase-smoke`, `desktop-ui-behavior`, `desktop-bridge-security` and `blackout-independence-acceptance`. The last two require loopback. The restart fixture interrupts first pin, conflict recording and confirmation before commit. It also checks migration and send rejection inside storage. The blackout test reopens a mixed-peer queue and checks bytes, order, progress and a second empty flush. React tests exercise the conflict dialog. Swift smoke checks the two numbers and confirmation across two synthetic vaults.

[Raw storage samples](../../native/bench/2026-12-21/peer-pin-macos-arm64.csv) were collected on macOS 15.5 arm64 in a Release build. Create a new synthetic directory with `sealed-vault-fixture init <new-path>`, then run `sealed-vault-fixture bench-peer <same-path>` once. Each iteration uses a fresh device ID in a growing database. After 10 warmups, the next 100 samples yielded the following nearest-rank times in microseconds.

| Operation | p50 | p95 |
|---|---:|---:|
| Pin and create contact | 253.708 | 1485.208 |
| Observe same root | 15.250 | 173.542 |
| Record conflict and report error | 82.958 | 470.000 |
| Mark and clear conflict | 123.833 | 763.708 |

The benchmark uses fixed synthetic blobs. Timings include storage calls only, excluding key derivation, number computation, human interaction and network delivery. A single run cannot establish a throughput target or a regression relative to schema 7.

## History import and local trust

The P0 [client](../../native/src/client.cpp) checks the archive layout, unwraps the backup key and verifies the file digest before calling the [vault](../../native/src/vault.cpp). The snapshot contains the portable history table. It excludes device keys, contact pins, verification state, ratchets, queued operations, D2b preview messages and local import receipts. Import preserves the destination's own sessions and pending messages. A separate backup of those items is outside the scope of this feature.

| Step | Durable state and restart behavior |
|---|---|
| Authenticate | Reject wrong credentials, an invalid role, an unknown backup version or an incomplete snapshot before changing contact trust. |
| Record intent | In one active database transaction, check the import ID and digest, record pending work and clear local verification. Existing key conflicts survive. A later failure can leave verification cleared. A new explicit comparison after this transaction is a separate user action. |
| Apply history | A single history database transaction checks row sizes and equality of duplicate operations, inserts missing rows and saves a receipt with the import ID, source digest and inserted count. An interruption before commit rolls back rows and receipt together. |
| Resume pending work | Reset verification on retry, validate shared rows and reuse the saved count, even when zero rows are new on this attempt. A mismatched receipt or missing recorded data fails the pending import. |
| Finalize | Copy the receipt count to the active journal. Concurrent finalizers must agree. |
| Retry a completed import | Match the archive digest to the active journal. Check any receipt against that digest and the journal's insertion count. Look up every archived operation in local history and compare its stream, wire hash and payload. Return zero new rows only on success. A missing or changed row causes an error. Neither result changes history, pending sends or subsequent verification. |

For a completed import without a receipt, the vault checks every row and requires the recorded insertion count to fall between zero and the archive size inclusive. Some rows may already have existed at the first import, so the exact insertion count cannot be reconstructed independently. A missing receipt is indistinguishable from one that predates schema 9. The retry leaves it absent. Additional local rows are allowed. This check runs on an explicit retry and cannot detect a consistent rollback of both stores.

Schema 9 adds the receipt table only to the destination history store and advances both local database versions. The archive stays at version 1. Older builds reject the new vault version. The preview upgrade cannot recover counts lost before receipts existed. For a pending legacy import, only new inserts after upgrade are counted. Previously completed journal entries retain their original counts. The tests use synthetic vaults. There is no approval for live migration or downgrade.

The [restart suite](../../native/tests/vault_restarts_test.cpp) checks faults before the history commit and after each durable phase, a three-process race, archive version and malformed-row failures, receipt conflict, snapshot exclusion and schema 8 recovery. The [client test](../../native/tests/client_test.cpp) verifies a queued D2b wire byte for byte, reopens the destination, re-verifies a peer, replays the archive, reopens again and delivers and acknowledges the original wire. The [CLI](../../native/tests/cli_smoke.sh) distinguishes an empty first import from a completed replay. Qt refreshes contacts after a failure and warns about incomplete work. The local Qt smoke does not drive every modal dialog.

Completed retry tests also roll back only the closed history store, change a receipt digest or count, remove a row that was already present, and change the final payload of a receipt-free 252-row archive. After the original history is restored, the same client can retry and deliver its pending wire. Qt refreshes the selected conversation's verification display along with the contact list. The mobile API clears its optional row count on failure.

[Completed retry measurements](../../native/bench/2026-12-27/completed-import-macos-arm64.csv) on macOS 15.5 arm64, Release, gave medians of 6.291 ms for one row and 6.414 ms for 252 rows. Initialize two synthetic sources with [the fixture](../../native/tests/vault_fixture.cpp), using `receive` and `finish` for one and `seed-many-history` for the other. Back each up, import into separate fresh destinations and warm up with one completed retry per destination. Alternate which destination runs first for 20 paired trials. Time each `import-report` process with a monotonic clock and require `0,1`. Check both original counts afterward. This measures startup, SQLCipher reopen and row comparison with small synthetic records. It excludes archive creation, password processing and client authentication. The [earlier measurements](../../native/bench/2026-12-22/import-macos-arm64.csv) predate completed retry verification and use a different setup.

The CLI file exchange in `sealed_demo.sh --interop` does not test live delivery among CLI, desktop and mobile. Cross-client soak, independent cross-store review, Windows packaging and Gates D and G remain open for #78.

## Isolated credential experiment

The experiment answers a narrow question: can a pinned, independently generated ML-DSA-65 account root certify and revoke a separate ML-DSA-65 device key using an existing signed-object format? Yes, using OpenSSL's [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881) X.509 certificate/CRL APIs and RFC 5280 path validation. This is not a selection of PKIX as the Sealed credential format.

`native/research/device_credentials.cpp` generates synthetic 256-bit account and device labels and unrelated keys, checks account/device binding, purpose, validity and direct path to the *explicit* root (no system CA store). It exercises DER round trip, modified signature, impostor root with identical account name, missing/forged/expired revocation list, CA-as-device, wrong role, revocation of the previous serial and certification of a new key. The synthetic TLS client EKU and names are **not** an application credential profile. No automatic root trust on first contact. The fixture never exports keys or active state and is not built with `BUILD_TESTING=OFF`.

The old signed, unexpired CRL **still validates the old device** when replayed instead of the newer CRL. Verifying a signature or checking an expiry time does not establish newest state. A private authenticated invitation can bootstrap a specific root; an optional public handle is not an immutable account ID or recovery authority. Do not silently accept a replacement root or transfer verification across an unsigned V1 mapping. A recovery authority must be separate from both ordinary device keys and the active account signing key. No recovery format, recovery delegation, device export, hardware assumption, identifier normalization or public handle service is implemented in this experiment.

**Alternative:** [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964) registers ML-DSA-65 for COSE (`-49`); RFC 9052 Sign1 is a candidate envelope, not a credential policy. Both RFC 9881 and RFC 9964 use an empty ML-DSA context. Use the exact upstream signed structure/API; do not pass it through Sealed's nonempty-context application signer or reinterpret the application CBOR subset as COSE. Exact claim binding, purpose separation, critical extensions, chain depth, validity/epoch rules, interop, size bounds and license-reviewed implementations require evaluation before choosing either format.

## What the transparency evidence establishes

- [IETF architecture -13](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-architecture-13) distinguishes monitoring, non-collusion and out-of-band comparison. The [protocol -06](https://datatracker.ietf.org/doc/html/draft-ietf-keytrans-protocol-06) specifies P-256/ECDSA and Ed25519 suites with elliptic-curve VRFs. Neither suite is acceptable for the pure-PQ profile. Do not substitute ML-DSA inside either suite.
- [OPTIKS](https://www.usenix.org/system/files/usenixsecurity24-len.pdf) evaluates private label derivation with an elliptic-curve VRF. The inspected [oZKS C++ revision](https://github.com/microsoft/oZKS/tree/c47e5c0cb5a8f0d11785b3d2a48f63a9605b2e77) uses P-256 for its VRF and describes distributed-service examples, not evidence of independent operators. An unkeyed hash of a discoverable handle would admit dictionary lookup, not privately replace a VRF.
- [Parakeet](https://doi.org/10.14722/ndss.2023.24545) separates verifiable dictionary commitments from their consistent distribution. Its published implementation uses elliptic-curve signatures. [Signal's server revision](https://github.com/signalapp/key-transparency-server/tree/836eac7b4b358e9f6fe4c88c50f5f70327d1c131) is a useful modified-draft reference, not a pure-PQ implementation; it is AGPL-3.0. No sources from these projects are linked or redistributed by the experiment.
- `native/research/witness_model.cpp` enumerates intersecting witness sets: with four fixed, authenticated, independent witnesses, at most one equivocator and honest durable non-double-signing at the same sequence, three signatures cannot certify two conflicting views at that sequence; two signatures can. A 2+2 partition loses availability. Two colluding witnesses break the three-signature argument. **This is not a witness protocol or proof implementation.** It does not show inclusion, consistency between sequences, latest checkpoint, resistance to rollback, authenticated bootstrap, private lookup or a real operator threshold.

**Open gate:** select a reviewed complete credential/recovery profile and a PQ-compatible witnessed directory (or obtain an explicit architecture decision); demonstrate independent proof verification, freshness, non-equivocation across epochs, key distribution and rotation of witnesses, first-contact limitations, partitions and recovery. No tested candidate above meets all of these conditions. Keep [V2-04](https://github.com/sathvikgajula/hybrid_messaging_system/issues/72) and original COR acceptance open. Continue independent protocol evaluations rather than activating this fixture.

## V2.1 P04 additions (offline FIPS 205 recovery, handle hygiene, safety numbers & witness diversity)

Implemented and verified in `sealed-crypto`, `sealed-recovery`, and `sealed-network` (`identity-recovery-freshness` CTest, 27 assertions across Linux, macOS, and Windows):
- **Stateless FIPS 205 `SLH-DSA-SHAKE-192s` offline recovery authority** (`RecoverySigningKey` / `RecoveryVerificationKey`, 96 B sk, 48 B pk, 16,224 B signature, mandatory context binding — strictly distinct types from online `ML-DSA-65` account root and device keys).
- **Dual-signed `RecoveryAnchor` (`SLRA1`) and `RootRecoveryTransition` (`SLRR1`)** requiring BOTH offline `SLH-DSA-SHAKE-192s` recovery signature AND incoming `ML-DSA-65` root PoP, monotonic `recovery_epoch`, exact `prev_root_digest` binding, and validity window checks (`PeerIdentityPin::apply_recovery` blocks unverified root replacement and stale epoch replay without mutating pinned state).
- **Anti-confusable handle normalization (`normalize_handle`)** enforcing strict lowercase ASCII `[a-z0-9._-]` (3..32 chars) and failing closed on non-ASCII homoglyphs (e.g. Cyrillic `а`), zero-width/bidi/control characters, leading/trailing punctuation, and consecutive dots.
- **Deterministic symmetric 60-digit safety numbers (`compute_safety_number`)** over sorted `(account_id, root_vk)` commitments.
- **Byzantine witness operator-diversity verification (`WitnessQuorum::verify_operator_diversity`)** rejecting any 3-of-4 quorum whose witnesses do not map to 4 verified, unexpired `Role::witness` descriptors across pairwise distinct `operator_id`s.

Private PQ directory lookup (replacing classical EC-VRFs in OPTIKS/keytrans) and independent cryptographic review remain open.
