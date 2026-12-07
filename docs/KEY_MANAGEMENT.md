# Key management

## Current

| Key | Location | Protection | Lifetime |
|---|---|---|---|
| RSA identity (sign+encrypt) | `~/.sealed_messenger/*.key.json` | PBKDF2 + AES-GCM | Long-term until re-register |
| ElGamal/Rabin | Same (if generated) | Same | Educational |
| Per-message AES | Ephemeral RAM | Wrapped to LT pub | Per message |
| XFTP file key | Inside E2EE offer + chat state | E2EE + keyfile | File TTL 48 h on relay |
| Blob key | Keyfile state | Keyfile | Long-term |
| TURN creds | Issued by relay | HMAC-SHA1 time-limited | 6 h |

## Target (PQ)

- Separate **ML-DSA** identity signing key from **ML-KEM** encapsulation key.
- Signed identity bundles with suite/version/key IDs.
- Full fingerprint internally; QR / safety-number UX.
- Authenticated rotation; no silent TOFU overwrite.
- Unlocking keeps the derived key in process memory for warm saves. Python cannot
  guarantee zeroization of immutable values or interpreter copies. At-rest
  encryption does not protect an unlocked or compromised client.
- XFTP download recovery writes decrypted partial data in a per-account private
  directory; unlike the transfer credentials in the encrypted keyfile, partials
  are permission-protected, not passphrase-encrypted. A verified user export is
  also plaintext. Include retained partials and backups in the storage review.

## Authenticated PQ rotation (COR-05)

Operational path: `pq_rotate.py` + `POST /identity/rotate-pq` (see ADR 0008).

- **Scope:** `both` (new SIG+KEM), `sig` (new ML-DSA, keep KEM), or `kem` (new ML-KEM, keep SIG). Always mints a new `key_id`. Relay enforces which public components must change vs remain.
- **Authorization:** old ML-DSA signs the rotation transcript; new bundle is self-signed.
- **Versions:** relay `identity_version` increments; WS sessions for the prior version are invalidated.
- **Client durability:** `state.pending_rotation` holds serialized new secrets before the relay accepts; failed persist clears in-memory pending; retries reuse validated pending only; finalize only after locally derived remote fingerprint matches. Account-generation guards refuse finalize into a switched session.
- **Outbox / XFTP:** unresolved sealed ops and unpublished XFTP uploads are marked `blocked_identity` (not deleted). Accepted-but-unfinalized ops remain finalizable locally.
- **Contact trust:** peers with pinned TOFU fingerprints see a mismatch and must `confirm_key` the reviewed bundle — never silent overwrite.
- **Lost-key limit:** without the ML-DSA secret (and without a prior pending rotation blob), the username cannot be rotated or reclaimed through the protocol. Passphrase unlocks local keyfiles only; the relay stores no recovery factor.

### Historical-message / key-version limits

`sealed-pq-v1` envelopes do **not** carry `key_id` or `identity_version`. Open uses the recipient KEM secret + the sender signing public from the current directory lookup.

| Scenario | Policy |
|---|---|
| Recipient rotates KEM / both | Prior KEM secret retained in `state.historical_pq_open` for `MESSAGE_MAX_AGE` so offline queued ciphertext sealed to the old public can still open. Retention is **not** forward secrecy. |
| Sender rotates SIG / both | Undelivered envelopes verified against the *new* directory key fail signature checks. Drain inbox / accept loss before rotating SIG. Already-authenticated local history is unaffected. |
| Compromise-driven rotate | Old ML-DSA secrets are **not** retained after finalize. |
| Expired historical KEM | Pruned after `MESSAGE_MAX_AGE`; remaining queued ciphertext for that public becomes unopenable. |

## Recovery

Passphrase is the recovery factor today. No server-side account recovery. Compromised passphrase ⇒ full impersonation + decrypt of stored classical envelopes.
