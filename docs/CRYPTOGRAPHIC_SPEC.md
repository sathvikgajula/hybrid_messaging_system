# Cryptographic protocol specification

**Status:** `sealed-pq-v1` envelope + PQ identity + PQ relay auth implemented (M04–M05-02).  
**Operational default:** New GUI/CLI accounts mint `sealed-pq-v1` only. Classical signup/register/messaging require separate educational allows (`SEALED_ALLOW_CLASSICAL_SIGNUP` / `_REGISTER` / `_MESSAGING`); `SEALED_DEFAULT_SUITE=rsa` alone does not authorize RSA. Mixed classical↔PQ peers fail closed. Classical↔classical send is rejected unless educational messaging is explicitly enabled.  
**Access date for standards:** 2026-12-03

## Suite allowlist

| Suite ID | KEM | SIG | AEAD | KDF |
|---|---|---|---|---|
| `sealed-pq-v1` | ML-KEM-768 | ML-DSA-65 | AES-256-GCM (96-bit nonce, 128-bit tag) | HKDF-SHA-384 |

Unknown suites and versions are rejected. Suite IDs are authenticated inside the signed transcript and AEAD AAD.

## Classical operational path (current production)

- Envelope fields: `ciphertext`, `aes_key_enc`, `scheme`, `timestamp`, `nonce`, `signature`, `sender`, `recipient`
- Scheme allowlist on relay/GUI: `rsa` only
- RSA-OAEP SHA-256 wrap; RSA PKCS#1 v1.5 signatures
- Auth: `sealed-auth-v1|<purpose>|username|timestamp|nonce`

## PQ envelope `sealed-pq-v1` (M04)

### Fields (JSON object)

| Field | Type | Description |
|---|---|---|
| `v` | int | Protocol version; must be `1` |
| `suite` | str | Must be `sealed-pq-v1` |
| `sender` | str | Normalized username |
| `recipient` | str | Normalized username |
| `timestamp` | int | Unix seconds |
| `msg_nonce` | str | 32 hex chars (16 bytes) replay id |
| `kem_ct` | str | Base64 raw ML-KEM-768 ciphertext (1088 bytes) |
| `aes_nonce` | str | Base64 12-byte AES-GCM nonce |
| `ciphertext` | str | Base64 AES-GCM ciphertext\|\|tag |
| `signature` | str | Base64 ML-DSA-65 signature (3309 bytes) |

Reject unknown critical fields. No duplicate keys (use strict JSON load).

### Key schedule

1. `shared_secret, kem_ct = Encapsulate(recipient_mlkem_pk)`  
   (**Order:** shared secret first per pyca API.)
2. `info = "sealed|sealed-pq-v1|v1|chat-message|<sender>|<recipient>"` (UTF-8)
3. `key = HKDF-SHA-384(ikm=shared_secret, salt=None, info=info, L=32)`
4. `aes_nonce ← 12 random bytes` (unique per key; new key each message)
5. `aad = UTF-8 canonical metadata string` (see below)
6. `ct = AESGCM.encrypt(key, aes_nonce, plaintext, aad)`
7. Sign transcript with sender ML-DSA-65 and context `b"chat-message"`

### AAD / transcript

AAD (bytes):

```text
sealed-pq-v1|v1|<sender>|<recipient>|<timestamp>|<msg_nonce>|<sha256(kem_ct) hex>
```

Signed transcript (bytes), ML-DSA context `chat-message`:

```text
sealed-pq-v1|v1|<sender>|<recipient>|<timestamp>|<msg_nonce>|<b64(kem_ct)>|<b64(aes_nonce)>|<b64(ciphertext)>
```

### Freshness policies (COR-03)

| Operation | Window | Constant |
|---|---|---|
| Relay auth (inbox / ICE / XFTP / WS) | ±300s | `AUTH_WINDOW_SECONDS` |
| Message *submission* to relay (`verify_send_envelope`) | ±300s | `AUTH_WINDOW_SECONDS` |
| Recipient *open* of queued chat envelopes | creation age ≤ 7 days; future skew ≤ 300s | `MESSAGE_MAX_AGE_SECONDS`, `MESSAGE_CLOCK_SKEW_SECONDS` |

A message accepted into durable storage must remain openable for the retention window even if the recipient is offline longer than the auth window. Relay-supplied timestamps are not cryptographic evidence of sender authenticity; the signed envelope `timestamp` is.

### Receive order

1. Parse JSON with duplicate-key rejection; enforce field set and size limits  
2. Reject bad `v` / `suite` (exact `int`, not bool-coerced)  
3. Normalize usernames; check recipient  
4. Verify ML-DSA signature (fail closed)  
5. Apply **durable** freshness (`MESSAGE_MAX_AGE_SECONDS` / clock skew) — not the short auth window  
6. Decapsulate (implicit rejection possible)  
7. Derive key; AEAD decrypt with AAD  
8. Release plaintext only after AEAD success  

### Downgrade resistance

- PQ peers must not accept classical envelopes once policy requires PQ (enforcement in M06/M07).  
- This module never silently falls back to RSA.  
- Classical and PQ envelopes use distinct field shapes (`scheme` vs `suite`).

### Domain separation contexts (ML-DSA `context`)

| Purpose | Context bytes |
|---|---|
| Chat / file inner payloads | `chat-message` |
| Identity bundle | `identity-bundle` |
| Relay auth (PQ) | `auth/<purpose>` where purpose ∈ {inbox, inbox-ack, ice, xftp-create, ws} |

## PQ identity bundles (`pq_identity.py`, M05)

Signing key and KEM key are generated independently.

### Bundle fields

| Field | Type | Description |
|---|---|---|
| `v` | int | `1` |
| `suite` | str | `sealed-pq-v1` |
| `username` | str | Normalized username |
| `sig_public` | str | Base64 ML-DSA-65 public (1952 bytes) |
| `kem_public` | str | Base64 ML-KEM-768 public (1184 bytes) |
| `key_id` | str | 16 hex chars |
| `signature` | str | Base64 ML-DSA-65 signature over canonical transcript |

Transcript JSON (sorted keys) excludes `signature`; signed with context `identity-bundle`.

Fingerprint: full SHA-256 hex over `{v,suite,key_id,sig_public,kem_public}`.

Self-signature proves key possession only — TOFU / out-of-band verification still required for first contact.

### Authenticated PQ→PQ rotation (`pq_rotate.py`, COR-05 / ADR 0008)

Classical→PQ migration (`/identity/migrate-pq`) does **not** cover later PQ rotations.

| Field | Description |
|---|---|
| Endpoint | `POST /identity/rotate-pq` |
| Authorizer | Currently registered ML-DSA-65 secret |
| ML-DSA context | `identity-rotate` |
| Transcript prefix | `sealed-rotate-pq-v1` |
| Bound values | username, timestamp, nonce, old `key_id`, `expected_identity_version`, scope (`both`\|`sig`\|`kem`), new fingerprint |
| New bundle | Self-signed `identity-bundle`; new `key_id` always |
| Relay version | `identity_version` increments on conditional replace |
| Fail closed | Reject unsigned / foreign / stale / replayed / scope-mismatched replacements; no classical auth for PQ accounts |
| Scope enforcement | Relay checks new vs old `sig_public` / `kem_public` / `key_id` against declared scope |
| Ingress | Raw-body `strict_json_loads` (duplicate-key rejection) then Pydantic validate |
| Contacts | Fingerprint changes ⇒ TOFU mismatch; explicit re-confirm required |
| Lost ML-DSA | No authenticated rotation or username reclaim; out-of-band disable only |
| Idempotent `already` | Same registered `key_id`+fingerprint ⇒ public no-op (no mutate; does not prove a fresh authenticated transition) |

Client durable state: `pending_rotation` in the keyfile (persist new secrets before POST; failed persist is not durable; exact retry; finalize only when remote fingerprint matches pending target).

Historical open: envelopes lack key-version fields. Recipient KEM rotation retains prior KEM secrets for `MESSAGE_MAX_AGE` under `historical_pq_open`. Sender SIG rotation makes undelivered directory-verified messages fail; local authenticated history remains.

## PQ relay authentication (`pq_auth.py`, M05-02 / #15)

Distinct from classical `sealed-auth-v1` (RSA). Suite is selected by the **stored identity** on the relay — never by client assertion alone.

### Auth payload fields

| Field | Type | Description |
|---|---|---|
| `username` | str | Normalized |
| `timestamp` | int | Unix seconds |
| `nonce` | str | 16–128 hex chars |
| `signature` | str | Base64 ML-DSA-65 signature |
| `purpose` | str | Client hint only; relay binds purpose by endpoint |
| `suite` | str | `sealed-pq-v1` |
| `auth` | str | `sealed-pq-auth-v1` |

### Transcript / context

```text
sealed-pq-auth-v1|sealed-pq-v1|<purpose>|<username>|<timestamp>|<nonce>
```

ML-DSA context: `auth/<purpose>`.

### Fail-closed rules

- PQ identity → must authenticate with ML-DSA (`pq_auth`); classical RSA auth rejected.
- Classical RSA identity → must authenticate with `sealed-auth-v1`; PQ auth rejected.
- PQ sender → must send `sealed-pq-v1` envelopes (`pq_envelope.verify_send_envelope`); classical envelopes rejected.
- Classical sender → cannot send `sealed-pq-v1` envelopes.
- Relay verifies ML-DSA on send without decapsulating (untrusted relay).

### GUI activation (M07 / `pq_client.py`)

- New signups always mint PQ unless `SEALED_ALLOW_CLASSICAL_SIGNUP=1` (educational).
- Ordinary send requires PQ keys; classical messaging needs `SEALED_EDUCATIONAL_RELAY=1` and `SEALED_ALLOW_CLASSICAL_MESSAGING=1` on an isolated educational relay.
- Keyfiles store PQ seeds as base64; classical keyfiles unlock for migrate / historical open.
- Send/receive/auth select suite from local + peer identity — no UI algorithm picker.
- Cross-suite DM attempts return an explicit suite-mismatch error; classical↔classical send returns migrate-required under production policy.

### Attachments / XFTP file-key distribution (M09)

- Small in-chat files and XFTP **offers** (including the 32-byte file AES key, `get_secret`, and chunk metadata) are packed as inner plaintext and sealed with the same outer suite as chat (`sealed-pq-v1` or classical RSA hybrid).
- Chunk bytes on the relay remain opaque AES-GCM under that file key; the relay never sees the key.
- There is no separate classical wrap of the XFTP key for PQ peers — confidentiality is entirely from the outer PQ envelope. Suite mismatch still fails closed.

## Educational classical schemes

ElGamal/Rabin remain in `protocol.py` / `*_utils.py` for local education only; rejected on networked paths.
