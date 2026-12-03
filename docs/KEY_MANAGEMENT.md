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

## Recovery

Passphrase is the recovery factor today. No server-side account recovery. Compromised passphrase ⇒ full impersonation + decrypt of stored classical envelopes.
