# Sealed V3 — D2b Pure-PQ Direct-Session Protocol Specification

**Protocol Identifier:** `sealed.v3.d2b.v1`  
**Owner Direction Status:** **OWNER-SELECTED DEVELOPMENT & VERIFICATION DIRECTION** (Gate D — Option **D2b**).  
**Production Activation Status:** **UNREVIEWED / GATED** — this specification and its reference implementation in `sealed-direct-session` operate strictly under development-candidate isolation until independent external cryptographic/systems review completes and production release is explicitly authorized.

---

## 1. Security Properties & Explicit Scope Boundary

Candidate **D2b** targets properties **P1–P7** against an **active quantum adversary** at handshake and transport time, while explicitly scoping out **P8** per Owner decision:

| Property | Status in D2b | Mechanism |
|---|---|---|
| **P1** Pure-PQ mutual authentication | **REQUIRED** | Initiator authenticates via `ML-DSA-65` over full `SLD2I` transcript bound to `SLCR1`; Responder authenticates its prekey bundle via `ML-DSA-65` (`SLPK1`) and provides fresh key confirmation via `HMAC-SHA-384` over `(transcript, ct_pcs, pkB_next)` in its first reply (`SLD2M` epoch 1). Zero classical asymmetric primitives. |
| **P2** Pure-PQ confidentiality | **REQUIRED** | IND-CCA2 `ML-KEM-768` (FIPS 203) + `HKDF-SHA-384` + `AES-256-GCM` (128-bit authentication tag). No plaintext release before AEAD tag verification. |
| **P3** Asynchronous first contact | **REQUIRED** | Initiator encrypts and sends Message 0 (`SLD2I`) while responder is offline, using verified signed prekey (`SPK`) + single-use one-time prekey (`OPK`). **Fail-closed:** zero silent fallback when OPK is missing or exhausted. |
| **P4** Forward Secrecy (FS) | **REQUIRED** | Transactional single-use OPK erasure on accept, per-message symmetric `HKDF-SHA-384` chain advancement with immediate message-key erasure (`OPENSSL_cleanse`), and bounded skipped-key eviction. |
| **P5** Post-Compromise Security (PCS) | **REQUIRED** | The ratchet mixes fresh `ML-KEM-768` contributions into `rk_e` on directional turns. The target is healing after one uncompromised bidirectional turn (`ek_A → ct_pcs → pkB_next → ct_next`). The symbolic scenario in §6 covers a specific compromise and recovery schedule. General healing bounds and implementation correspondence remain review items. There is no wall-clock guarantee. |
| **P6** Symmetric-only ordinary DM auth | **REQUIRED** | **Zero** `ML-DSA-65` (or any public-key) signatures appear on ordinary DM messages (`SLD2M`) or delivery ACKs (`SLD2A`). Ordinary DMs are authenticated exclusively via `AES-256-GCM` with symmetric ratchet keys. |
| **P7** Ordinary-DM authorship non-transferability | **REQUIRED** | The design uses symmetric message authentication and requires that receipts, logs and notifications carry no transferable proof of ordinary message authorship. Independent review must assess the complete transcript, compromise timing and implementation. The symbolic checks in §6 do not establish this property. |
| **P8** Handshake-participation deniability | **EXPLICITLY SCOPED OUT** | `SLD2I` carries `sig_init = ML-DSA-65.Sign(skA, ...)` over a transcript naming responder `device_id_B` and `slcr1_digest_B`. Therefore, the initial setup message proves to a third party that Alice's device initiated a session with Bob's device. It does **not** prove the authorship or contents of any subsequent ordinary DM. |

---

## 2. Cryptographic Primitives & Exact Sizes

All operations run exclusively through Sealed's typed OpenSSL 3.5+ native provider (`sealed-crypto`):

- **KEM:** `ML-KEM-768` (FIPS 203): `pk = 1184 B`, `sk = 2400 B`, `ct = 1088 B`, `ss = 32 B`. Implicit rejection preserved verbatim; never fabricate an error oracle.
- **Signature (setup & prekeys only):** `ML-DSA-65` (FIPS 204): `pk = 1952 B`, `sk = 4032 B`, `sig = 3309 B`. Mandatory explicit FIPS 204 context string on every sign/verify call.
- **AEAD:** `AES-256-GCM`: `key = 32 B`, `nonce = 12 B`, `tag = 16 B`.
- **KDF / MAC / Hash:** `HKDF-SHA-384`, `HMAC-SHA-384` (48 B), `SHA-384` (48 B), `SHA-256` (32 B).
- **Encoding:** Canonical deterministic big-endian binary framing (`sealed-codec` bounds, zero trailing bytes, strict exact-length checks before any cryptographic verification).

---

## 3. Domain Separation Constants (Normative)

Every signature context and KDF/MAC label is strictly disjoint:

| Role | Exact ASCII Constant |
|---|---|
| Prekey bundle ML-DSA-65 context | `"sealed.v3.d2b.prekey.v1"` |
| Session init ML-DSA-65 context | `"sealed.v3.d2b.init.v1"` |
| Session ID hash prefix | `"sealed.v3.d2b.sid.v1"` |
| Initial root key `rk_0` HKDF info prefix | `"sealed.v3.d2b.rk0.v1"` |
| Key confirmation key `kc_key` HKDF info | `"sealed.v3.d2b.kc.v1"` |
| Initial A→B chain key `ck_a0` HKDF info | `"sealed.v3.d2b.ck0.a2b.v1"` |
| Initial B→A chain key `ck_b0` HKDF info | `"sealed.v3.d2b.ck0.b2a.v1"` |
| PCS epoch root ratchet HKDF info prefix | `"sealed.v3.d2b.rk.step.v1"` |
| PCS epoch directional chain HKDF info prefix | `"sealed.v3.d2b.ck.step.v1"` |
| Chain-key step HMAC input | ASCII `sealed.v3.d2b.ck.next.v1` followed by `u64(epoch)` and `u64(msg_index)` |
| Message-key HMAC input | ASCII `sealed.v3.d2b.mk.v1` followed by `u64(epoch)` and `u64(msg_index)`. Keep the first 32 bytes of the result. |
| Deterministic AEAD nonce derivation info | `"sealed.v3.d2b.nonce.v1"` |
| Delivery ACK key derivation info | `"sealed.v3.d2b.ack.key.v1"` |
| Delivery ACK MAC prefix | `"sealed.v3.d2b.ack.mac.v1"` |
| AEAD associated-data prefix (init DM0) | `"sealed.v3.d2b.aad.init.v1"` |
| AEAD associated-data prefix (ordinary DM) | `"sealed.v3.d2b.aad.dm.v1"` |

---

## 4. Wire Formats (Canonical Big-Endian Binary, Exact Bounds)

All multi-byte integers are unsigned big-endian (`u16`, `u32`, `u64`). Every decoder enforces strict maximum lengths and rejects trailing bytes **before** invoking any cryptographic operation.

### 4.1 Signed Prekey Bundle (`SLPK1`)
Published by Responder Bob's device to the directory/mailbox prekey store:
```
magic[5]         = "SLPK1"
version[1]       = 0x01
suite_id[2]      = 0x0301   (ML-KEM-768 + ML-DSA-65 + AES-256-GCM + SHA-384)
device_id[32]    = Bob's DeviceId (SHA-256 bound to SLCR1)
slcr1_len[2]     = byte length of Bob's SLCR1 device credential (<= 16384 B)
slcr1_bytes[..]  = Bob's verified SLCR1 credential wire
spk_id[8]        = u64 signed prekey identifier (nonzero)
spk_pk[1184]     = ML-KEM-768 signed prekey public key
opk_id[8]        = u64 one-time prekey identifier (nonzero; REQUIRED — zero refused)
opk_pk[1184]     = ML-KEM-768 one-time prekey public key
not_before[8]    = u64 Unix seconds
not_after[8]     = u64 Unix seconds (must satisfy not_before < not_after)
sig[3309]        = ML-DSA-65.Sign(skB, ctx="sealed.v3.d2b.prekey.v1", body[0..before sig])
```
**Fail-closed rules:**
- Initiator MUST verify `slcr1_bytes` against pinned peer `root_vk_B` and revocation list, verify `device_id == slcr1.device_id`, verify `not_before <= now < not_after`, verify `opk_id != 0`, and verify `sig` under `slcr1.device_vk`.
- Missing, expired, revoked, or OPK-less bundles are **hard errors** (zero silent fallback).

### 4.2 Session Establishment & Message 0 (`SLD2I`)
Sent by Initiator Alice to offline Responder Bob (0-RTT):
```
magic[5]          = "SLD2I"
version[1]        = 0x01
suite_id[2]       = 0x0301
init_device_id[32]= Alice's DeviceId
resp_device_id[32]= Bob's DeviceId
slcr1_len[2]      = byte length of Alice's SLCR1 credential (<= 16384 B)
slcr1_bytes[..]   = Alice's SLCR1 credential wire
resp_slcr1_sha[48]= SHA-384(Bob's SLCR1 wire)
spk_id[8]         = Bob's spk_id
opk_id[8]         = Bob's opk_id
ct_spk[1088]      = ML-KEM-768 ciphertext to Bob's spk_pk
ct_opk[1088]      = ML-KEM-768 ciphertext to Bob's opk_pk
ek_init_pk[1184]  = Alice's fresh ephemeral ML-KEM-768 ratchet public key
init_time[8]      = u64 Unix seconds
sig_init[3309]    = ML-DSA-65.Sign(skA, ctx="sealed.v3.d2b.init.v1", init_header[0..before sig_init])
dm0_ct_len[4]     = u32 byte length of AES-256-GCM ciphertext+tag (16 <= len <= 1048576 + 16)
dm0_ct[..]        = AES-256-GCM(mk_0, nonce_0, aad_init, plaintext_0)
```

**Key derivation for Message 0:**
1. `transcript_hash = SHA-384(init_header[0..before sig_init])` (binds version, suite, both device IDs, both `SLCR1` credentials, `spk_id`, `opk_id`, `ct_spk`, `ct_opk`, `ek_init_pk`, `init_time`).
2. `session_id = SHA-256("sealed.v3.d2b.sid.v1" || transcript_hash)` (32 bytes).
3. `rk_0 = HKDF-SHA-384(ikm = ss_spk || ss_opk, salt = 0^48, info = "sealed.v3.d2b.rk0.v1" || transcript_hash, len = 48)`.
4. `kc_key = HKDF-SHA-384(ikm = rk_0, salt = 0^48, info = "sealed.v3.d2b.kc.v1" || session_id, len = 48)`.
5. `ack_key = HKDF-SHA-384(ikm = rk_0, salt = 0^48, info = "sealed.v3.d2b.ack.key.v1" || session_id, len = 48)`.
6. `ck_a0 = HKDF-SHA-384(ikm = rk_0, salt = 0^48, info = "sealed.v3.d2b.ck0.a2b.v1" || session_id, len = 48)`.
7. `ck_b0 = HKDF-SHA-384(ikm = rk_0, salt = 0^48, info = "sealed.v3.d2b.ck0.b2a.v1" || session_id, len = 48)`.
8. Message 0 uses `ck_a0` at `(epoch = 0, msg_index = 0)`:
   - `mk_0 = HMAC-SHA-384(ck_a0, "sealed.v3.d2b.mk.v1" || u64_be(0) || u64_be(0))[0..32]`
   - `nonce_0 = HKDF-SHA-384(ikm = mk_0, salt = session_id, info = "sealed.v3.d2b.nonce.v1" || u64_be(0) || u64_be(0) || dir_byte, len = 12)`
   - `ck_a0_next = HMAC-SHA-384(ck_a0, "sealed.v3.d2b.ck.next.v1" || u64_be(0) || u64_be(0))`
   - `aad_init = "sealed.v3.d2b.aad.init.v1" || session_id || transcript_hash`
   - Erase `ss_spk`, `ss_opk`, `mk_0`, `ck_a0` immediately after persisting `{session_state, outbox_wire}` atomically in SQLCipher!

**Authentication timing honesty:**
- Upon verifying `SLD2I`, Responder Bob has **immediate 0-RTT pure-PQ authentication** of Initiator Alice (`sig_init` under `slcr1_A`), plus immediate decryption of Message 0.
- Initiator Alice already verified Bob's signed prekey bundle (`SLPK1`) before sending `SLD2I`, guaranteeing that only Bob's device can decapsulate `(ct_spk, ct_opk)`. However, Alice achieves **fresh liveness & key confirmation** of Bob's live participation only when Alice verifies Bob's `kc_mac` on Bob's first reply (`SLD2M` with `FLAG_KEY_CONFIRM`).

### 4.3 Ordinary & PCS-Ratchet Direct Message (`SLD2M`) — ZERO Public Signatures
Used for **all** messages after `SLD2I` (including Bob's first reply carrying `kc_mac` and PCS Epoch 1, and every subsequent DM in either direction):
```
magic[5]          = "SLD2M"
version[1]        = 0x01
suite_id[2]       = 0x0301
flags[1]          = bit 0: FLAG_KEM_RATCHET (carries ct_pcs + next_kem_pk)
                    bit 1: FLAG_KEY_CONFIRM (carries 48-byte kc_mac on responder's first reply)
                    bits 2..7: MUST be 0 (reserved; non-zero rejected)
session_id[32]    = 32-byte session identifier
sender_dir[1]     = 0x00 (Initiator -> Responder) or 0x01 (Responder -> Initiator)
epoch[8]          = u64 ratchet epoch (monotonic per KEM step)
prev_chain_len[8] = u64 count of messages sent in previous send epoch
msg_index[8]      = u64 monotonic message index within current send chain
[if FLAG_KEM_RATCHET]:
  ct_pcs[1088]    = ML-KEM-768 ciphertext to peer's latest advertised ratchet public key
  next_kem_pk[1184]= Sender's fresh ML-KEM-768 ratchet public key for peer's next reply
[if FLAG_KEY_CONFIRM]:
  kc_mac[48]      = HMAC-SHA-384(kc_key, transcript_hash || ct_pcs || next_kem_pk)
ct_len[4]         = u32 byte length of AES-256-GCM ciphertext+tag (16 <= len <= 1048576 + 16)
ct[..]            = AES-256-GCM(mk, nonce, aad_dm, plaintext)
```

**PCS KEM Ratchet Rule (Continuous Pure-PQ Healing):**
- Whenever a party sends a message after having received a peer's newer `peer_kem_pk` (i.e., `needs_kem_ratchet == true`, which is ALWAYS true for Bob's first reply and on every directional conversation turn):
  1. Generate fresh `(my_next_sk, my_next_pk) = ML-KEM-768.KeyGen()`.
  2. `(ct_pcs, ss_pcs) = ML-KEM-768.Encap(peer_kem_pk)`.
  3. Advance `epoch = current_epoch + 1`, set `prev_chain_len = previous_send_count`, reset `send_msg_index = 0`.
  4. `rk_new = HKDF-SHA-384(ikm = rk_old || ss_pcs, salt = session_id, info = "sealed.v3.d2b.rk.step.v1" || u64_be(epoch) || sender_dir || SHA-384(ct_pcs || my_next_pk), len = 48)`.
  5. `send_ck = HKDF-SHA-384(ikm = rk_new, salt = session_id, info = "sealed.v3.d2b.ck.step.v1" || u64_be(epoch) || sender_dir, len = 48)`.
  6. If responder is sending its very first reply (`epoch == 1`, `sender_dir == 0x01`, `!kc_sent`): set `FLAG_KEY_CONFIRM` and compute `kc_mac = HMAC-SHA-384(kc_key, transcript_hash || ct_pcs || my_next_pk)`. Erase `kc_key` once confirmed/completed.
  7. Retain `my_prev_kem_sk` ONLY until peer advances to a higher epoch using `my_next_pk`, then erase old KEM secret keys (`OPENSSL_cleanse`).
  8. Erase `rk_old` and `ss_pcs` immediately after atomic persistence.
- Subsequent messages in the **same direction** before the peer replies carry `flags = 0x00` (only `66 B` header + `4 B` length + `16 B` tag = `86 B` total wire overhead, zero signatures, zero KEM overhead!) and advance the symmetric `send_ck` chain cleanly.
- `aad_dm = "sealed.v3.d2b.aad.dm.v1" || header_bytes[0..before ct_len]` — binds EVERY header field (`magic`, `version`, `suite_id`, `flags`, `session_id`, `sender_dir`, `epoch`, `prev_chain_len`, `msg_index`, optional `ct_pcs`/`next_kem_pk`/`kc_mac`) into the AEAD tag!

### 4.4 Symmetric Delivery Acknowledgement (`SLD2A`) — ZERO Public Signatures
```
magic[5]         = "SLD2A"
version[1]       = 0x01
session_id[32]   = 32-byte session identifier
acked_dir[1]     = direction of acknowledged message (0x00 or 0x01)
acked_epoch[8]   = u64 epoch of acknowledged message
acked_index[8]   = u64 msg_index of acknowledged message
ack_mac[48]      = HMAC-SHA-384(ack_key, "sealed.v3.d2b.ack.mac.v1" || session_id || acked_dir || acked_epoch || acked_index)
```
Total size: `103 B`. Because `ack_key` is symmetric, ACKs provide authenticated delivery confirmation between endpoints while emitting **zero** third-party-verifiable proof.

---

## 5. Stateful Bounds, Edge Cases & Failure Modes

### 5.1 Transactional OPK Consumption & Prekey Exhaustion
- The responder authenticates and decrypts Message 0 in memory. It MUST commit consumption of `opk_id`, the new session and the decrypted inbox handoff together in one SQLCipher `BEGIN IMMEDIATE` transaction. The preview checks the prior prekey state and session revision inside that transaction.
- Exact duplicate delivery of the same `SLD2I` (identical `session_id` / `transcript_hash`) is idempotent and does not re-deliver duplicate plaintext.
- A competing `SLD2I` referencing an already-consumed `opk_id` is **hard-rejected** (anti-replay and OPK-race protection).
- If no unused OPK is available when initiating, initiation fails closed (`ErrOpkExhausted`); clients hold the unsent intent and retry once new OPKs are published.

### 5.2 Out-of-Order Delivery, Replay & Bounded Skipped Keys (DoS Hardening)
- Hard caps enforced before any KDF work:
  - `kMaxSkipPerChain = 256`: if `msg_index > recv_index + 256` (or `prev_chain_len > old_recv_index + 256`), reject immediately without looping!
  - `kMaxSkippedKeysPerSession = 1024`: total retained skipped `(epoch, dir, msg_index) -> mk` entries across the session never exceed 1,024; oldest entries are evicted and cleansed (`OPENSSL_cleanse`) on overflow.
  - `kMaxEpochJump = 64`: reject malicious huge epoch jumps before decapsulation.
  - `kMaxPlaintextBytes = 1 MiB` (`1,048,576 B`) for direct messages (bulk attachments MUST use `sealed-streaming-files` + authenticated file pointer inside a DM).
- **Replay protection:** Any `(epoch, dir, msg_index)` whose `msg_index < recv_index` and is NOT present in the skipped-key map (already consumed or evicted) is rejected deterministically, even across process restarts (because `recv_index` and consumed skipped keys are persisted transactionally in SQLCipher).
- **Atomic decrypt-before-commit:** A message's ratchet/skipped-key state is updated ONLY if AEAD authentication succeeds. Malformed/tampered ciphertexts leave session state 100% unmodified and never trigger automatic session resets.

### 5.3 Simultaneous Initiation Tie-Breaker
If Alice and Bob both initiate offline to each other before receiving each other's `SLD2I`, two valid `session_id`s exist concurrently (`sid_AB` initiated by Alice, `sid_BA` initiated by Bob):
- **Deterministic canonical tie-breaker:** Compare `(device_id_A, device_id_B)` lexicographically (32-byte unsigned memcmp). The device with the **lexicographically smaller `device_id`** is the canonical initiator; its initiated session becomes the **primary active session** for future sends.
- The non-canonical session MUST still deliver its in-flight `SLD2I` Message 0. The protocol calls for marking it `SUPERSEDED`, draining already-in-flight replies and sending new messages only on the primary session.

**P0 schema 12 · local candidate.** The lower initiating device ID wins. [Core](../../native/src/client.cpp) stores exactly one send-capable session. At the crossing it stages the validated Message 0, consumed prekeys, optional mailbox cursor and receipt, winning revision and a separate receive-only record in the same [SQLCipher transaction](../../native/src/vault.cpp). The receipt carries the incoming session ID even when that session lost. The network wire format is unchanged.

[Freezing](../../native/src/direct_session.cpp) first keeps up to 16 of the most recently cached skipped keys. Spare slots are filled from the authenticated current receive chain in increasing index order. An initiator still awaiting its first authenticated KEM response gets no future keys. The frozen serialized state contains no root, send or receive chain key, private KEM seed, peer ratchet public key or key-confirmation key. It does retain a symmetric receipt key. Only an exact (peer, session, receive direction, epoch, index) match can consume a frozen message key. No new KEM turn, outbound encryption, automatic reset or live desktop call transition is permitted. Refuse an unseen first response. Never re-encrypt it on the winning session.

The [vault](../../native/include/sealed/vault.hpp) reserves at most one 2,048-byte state blob per peer and 64 across the vault. New crossings at capacity roll back. A replacement setup retires the previous window. Limits are 32 committed message/receipt events and 300 seconds from creation, exclusive, with no renewal. Revision compare-and-swap, history insertion, pending receipt and inbox progress commit together. Receipt acceptance checks the active binding or consumes a matching retired revision in that transaction. Repeat retired receipts, stale writers and mismatched bindings cannot advance the mailbox. Revocation and peer identity conflict delete the window. The preview checks the local clock on reopen and retired lookup. A time before the stored observation invalidates that record. These are access bounds. An idle encrypted database may still contain stale rows until collection. Local clocks, storage rollback, residual pages and backups require external controls.

The owner selected immediate root and KEM erasure over recovery of an unseen turn. The finite receive keys and receipt key are sensitive until retired. The window cannot establish that a delayed wire was sent before the tie. Its size and expiry are provisional engineering bounds requiring independent review. [Tests](../../native/tests/client_test.cpp), [crash fixtures](../../native/tests/vault_restarts_test.cpp) and [model verdicts](../../native/bench/2026-12-30/models.txt) cover specific transitions. No computational FS or PCS equivalence, secure physical erasure or automatic recovery across arbitrary offline intervals is claimed.

### 5.4 Crash Recovery & Persistence Ordering
1. **Outbound send.** Commit the updated session, exact wire bytes, message record and dispatch intent together before transmission. The preview mailbox queue is separate. Only eligible mailbox intents may be recovered, and retries reuse the persisted bytes. A local cancellation suppresses retries. It cannot recall a copy already stored by a mailbox. Local dispatch state and peer acknowledgement are distinct.
2. **Inbound receive.** Verify the message in memory. Commit the updated session, prekeys for setup and inbox record together. In preview mailbox mode this transaction also retains the exact pending receipt and records any supplied mailbox slot progress. Hand the acknowledgement to the caller only after commit.

### 5.5 Honest Security Limitations (Erasure & Rollback)
- In-memory secrets are cleared with `OPENSSL_cleanse`, and SQLCipher runs with `PRAGMA secure_delete = ON`.
- **Platform reality:** Application-level zeroization does **not** defeat SSD flash wear-leveling, OS swap/hibernation files, VM/filesystem snapshots, or screenshots/copies retained by the recipient.
- **Storage rollback.** Restoring an old filesystem snapshot of `active.db` can roll back `send_msg_index` (risking AEAD nonce/key reuse if the restored client sends again on the same epoch) or resurrect a consumed OPK. Protection against rollback of the entire local store remains a platform dependency.
- **History import.** The [portable history archive](../v2/IDENTITY_GATE.md) excludes source device keys, ratchets, pending sends and D2b preview messages. Import preserves existing destination sessions and pending messages. A fresh destination must establish its own identity and sessions.

---

## 6. Formal Verification Status

The [ProVerif harness](../../native/tools/verify_proverif.sh) checks 18 expected results across four D2b models, including reachability. The [execution log](FORMAL_VERIFICATION_LOG.md) records a specific CI run.

| Model | Expected results | Scope |
|---|---:|---|
| `gate_d_d2b.pv` | 8 | DM0 and DM1 secrecy, authentication and key confirmation |
| `gate_d_d2b_fs.pv` | 4 | Forward secrecy after a modeled later compromise |
| `gate_d_d2b_pcs.pv` | 4 | Exposure of epoch 0 and recovery in the modeled subsequent turn |
| `gate_d_d2b_kci.pv` | 2 | Initiator authentication with modeled responder key exposure |

The [Tamarin harness](../../native/tools/verify_tamarin.sh) covers recovery, preview and veto models. It does not run `gate_d_d2b.spthy`. No D2b Tamarin result is claimed here.

Symbolic results depend on idealized primitives and the events and schedules modeled. They do not establish computational security, side-channel resistance, implementation equivalence or memory safety. Independent cryptographic and systems review remains mandatory before production Gate D can open.
