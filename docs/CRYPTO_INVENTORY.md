# Cryptographic inventory (verified from source)

**Baseline commit:** `adfcd9e`  
**Inventory date:** 2026-12-03  
**Primary libraries:** PyCryptodome 3.22.0 (verified installed); `cryptography` 46.0.3 present but unused by app code.

## Application-layer operations

| Location | Algorithm | Parameters | Purpose | Quantum notes | Proposed replacement |
|---|---|---|---|---|---|
| `rsa_utils.generate_rsa_keys` | RSA keygen | Default 2048; floor 1024 | Identity + wrap + sign | Shor | ML-DSA-65 identity; ML-KEM-768 encap key |
| `rsa_utils.rsa_encrypt/decrypt` | RSA-OAEP | **SHA-256** explicit (`PQC-M01-04`) | Wrap AES-256 key | Shor | ML-KEM-768 + HKDF |
| `rsa_utils.sign/verify` | RSA PKCS#1 v1.5 + SHA-256 | Same RSA key | Envelope, identity, auth | Shor | ML-DSA-65 |
| `elgamal_utils.*` | Schnorr-group ElGamal | Default **512-bit** `p` | AES key wrap (CLI/tests) | Broken classically | Educational isolation only |
| `rabin_utils.*` | Textbook Rabin | 512-bit primes → ~1024-bit `n`; raw `m²` | AES key wrap (CLI/tests) | Short-message square leak | Educational isolation only |
| `aes_utils.*` | AES-256-GCM | Random **16-byte** nonce; 16-byte tag | Message body / local blobs | Symmetric | Keep; prefer 96-bit nonce in new protocol |
| `protocol.xftp_*` | AES-256-GCM | Nonce = SHA256(key\|xftp\|index)[:16] | Large-file chunks | Symmetric | Keep with stronger binding |
| `protocol.hybrid_*` | Hybrid encrypt-then-sign | Per-message AES; LT wrap | DM / group fan-out / signaling | No FS | Versioned PQ envelope (M04) + later ratchet (M10) |
| `protocol.public_fingerprint` | SHA-256 full hex | **256-bit** stored; UI abbreviates via `format_fingerprint_display` | TOFU safety number | Classical hash only | Prefer SHA-384/SHA3-384 in PQ identity era |
| `protocol.inbox_auth_*` | RSA signature | `sealed-auth-v1\|purpose\|user\|ts\|nonce` | Inbox/ICE/XFTP/WS auth | Classical RSA still | ML-DSA + same domain separation |
| `keyfile.*` | PBKDF2-HMAC-SHA256 + AES-GCM | 200k iters; salt/nonce 16 B | Local key+state store | Offline passphrase attack | Harden KDF; atomic write |
| `server._turn_credentials` | HMAC-SHA1 | Coturn time-limited | TURN REST creds | Protocol-standard | Keep for coturn interop |
| `xftp` tokens | `os.urandom` + SHA-256 store | 16/32-byte secrets | Capability tokens | N/A | Keep; bind to PQ offers |

## Indirect / platform cryptography

| Area | Mechanism | Notes |
|---|---|---|
| Relay TLS | Caddy → HTTPS/WSS | Classical cert auth; PQ hybrid TLS not verified in deploy stack |
| Client HTTP | `requests` / `websocket-client` | OS/WebPKI trust; no pinning |
| Voice media | Browser WebRTC DTLS-SRTP | Classical; signaling is app-E2EE |
| Coturn | `--no-tls --no-dtls` in compose | Media security relies on DTLS-SRTP in browser |
| GUI SDP check | Requires `a=fingerprint:sha-256` | Application policy only |

## Key ownership and lifetime

- **Long-term RSA** generated on device; private key in passphrase-encrypted keyfile; public keys + identity signature on relay.
- **Per-message AES-256** ephemeral; wrapped to recipient LT public key — **no forward secrecy**.
- **XFTP file key** random per upload; distributed inside E2EE chat offer.
- **Local blob key** in keyfile state for small-file ciphertext at rest.
- GUI path: `generate_user_keys(rsa_only=True)` and `FRIEND_SCHEME="rsa"` — ElGamal/Rabin not used for friend messaging.

## Randomness

- PyCryptodome `get_random_bytes` / `Crypto.Random.random.randint` for keys, nonces, ElGamal exponents.
- `os.urandom` for XFTP secrets.

## Test coverage (crypto-related)

- Roundtrips RSA/ElGamal/Rabin hybrid; tamper tests; identity binding; XFTP seal; keyfile encrypt; Hypothesis fuzz on AES/RSA/ElGamal/Rabin.
- Gaps: OAEP hash assertion; auth cross-endpoint replay; Rabin short-message leak regression; keyfile atomicity; fingerprint width; FS/PQ.
