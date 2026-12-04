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
- Document Python secret zeroization limits (immutable `bytes`/`str`).

## Authenticated PQ rotation (COR-05)

Operational path: `pq_rotate.py` + `POST /identity/rotate-pq` (see ADR 0008).

- **Scope:** `both` (new SIG+KEM), `sig` (new ML-DSA, keep KEM), or `kem` (new ML-KEM, keep SIG). Always mints a new `key_id`.
- **Authorization:** old ML-DSA signs the rotation transcript; new bundle is self-signed.
- **Versions:** relay `identity_version` increments; WS sessions for the prior version are invalidated.
- **Client durability:** `state.pending_rotation` holds serialized new secrets before the relay accepts; retries reuse the same keys; finalize only after locally derived remote fingerprint matches.
- **Contact trust:** peers with pinned TOFU fingerprints see a mismatch and must `confirm_key` the reviewed bundle — never silent overwrite.
- **Lost-key limit:** without the ML-DSA secret (and without a prior pending rotation blob), the username cannot be rotated or reclaimed through the protocol. Passphrase unlocks local keyfiles only; the relay stores no recovery factor.

## Recovery

Passphrase is the recovery factor today. No server-side account recovery. Compromised passphrase ⇒ full impersonation + decrypt of stored classical envelopes.
