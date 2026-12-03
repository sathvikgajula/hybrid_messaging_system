# Cryptographic protocol specification (draft)

**Status:** Draft — target architecture; current wire protocol remains classical hybrid (`scheme` ∈ {rsa, elgamal, rabin}).  
**Access date:** 2026-12-03

## Current wire protocol (as implemented)

- Envelope fields: `ciphertext`, `aes_key_enc`, `scheme`, `timestamp`, `nonce`, `signature`, `sender`, `recipient`
- Transcript: canonical JSON with sorted keys over those fields (excluding `signature`)
- Signature: RSA PKCS#1 v1.5 over SHA-256 of transcript
- Auth (inbox/ICE/XFTP/WS): `f"{username}|{timestamp}|{nonce}"` — **to be domain-separated**
- No protocol version field today

## Target PQ envelope (M04 — not yet implemented)

### Suite allowlist

| Suite ID | KEM | SIG | AEAD | KDF |
|---|---|---|---|---|
| `sealed-pq-v1` | ML-KEM-768 | ML-DSA-65 | AES-256-GCM | HKDF-SHA-384 |

Reject unknown suites. Authenticate suite ID inside signed transcript / AAD. No silent negotiation of weaker suites.

### Conceptual send flow

1. Authenticate recipient ML-KEM public key (signed identity bundle).
2. Encapsulate → `(kem_ct, shared_secret)`.
3. `key = HKDF(shared_secret, info=context)` where context binds version, suite, sender, recipient, message type.
4. AES-256-GCM encrypt with 96-bit unique nonce; bind metadata in AAD.
5. ML-DSA sign defined transcript.
6. Serialize versioned envelope.

### Receive flow

Parse/limit → version/suite allowlist → resolve keys → signature + replay checks → decapsulate → derive → decrypt → release plaintext only after all checks.

### Domain separation labels (planned)

`identity-bundle`, `chat-message`, `auth/<endpoint>`, `key-rotation`, `prekey`, `session`, `ratchet`, `group`, `file-offer`, `file-key`, `voice-signal`, `media-key`, `local-storage`.

### Implicit rejection

ML-KEM decapsulation of invalid same-length ciphertexts may yield a pseudorandom shared secret; authentication must fail via AEAD/signature, not distinguishable oracles.

## Classical educational schemes

ElGamal/Rabin remain available only under explicit educational/local modes after M01-03. Not for production networked messaging.
