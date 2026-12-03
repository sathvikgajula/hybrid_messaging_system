# Architecture (verified)

## Components

```
Client device
├── ui/ (HTML/CSS/JS pywebview) — display, file pickers, WebRTC audio mesh
└── Python (client_gui.py, protocol.py, keyfile.py, netconfig.py)
        │ HTTPS/WSS
        ▼
Relay (server.py + database.py SQLite + xftp.py)
        │
Caddy TLS (deploy/)  +  optional coturn STUN/TURN
```

## Trust boundaries

| Component | Trust |
|---|---|
| Python client | Trusted endpoint; holds private keys; performs all crypto |
| WebView JS | Untrusted for crypto; no private keys as protocol objects; no direct relay I/O |
| Relay | Untrusted for confidentiality/integrity of plaintext; verifies signatures; stores ciphertext |
| TURN | May forward DTLS ciphertext; must not receive media keys |
| Local keyfile / blobs | Device + passphrase trust |

## What the relay can observe

Usernames, public key material, identity signatures, sender/recipient pairs, timestamps, envelope sizes, connection timing, online presence, XFTP opaque chunk traffic and quotas, authenticated ICE credential issuance. **Not** private keys, plaintext messages, unwrapped AES/file keys, or decrypted media (by design).

Group membership is client-side; fan-out of N 1:1 envelopes can still leak cardinality via traffic analysis.

## Message construction (current classical)

1. Random AES-256 key → AES-GCM encrypt inner JSON.
2. Wrap AES key with recipient scheme (GUI: RSA-OAEP).
3. RSA-PKCS1v1.5 sign canonical transcript (encrypt-then-sign).
4. Relay verifies signature + freshness/nonce before queueing.

## Limits (from `protocol.py` / `server.py` / `xftp.py`)

| Limit | Value |
|---|---|
| Text | 16 KiB |
| In-chat file | 32 MiB |
| XFTP | 4 GiB, TTL 48 h, 8 GiB/user, 16 GiB store |
| Group members | ≤32 |
| Call mesh | ≤6 |
| Auth window | 300 s |
| Auth signature (b64) | ≤8192 (admits ML-DSA-65 ≈4412) |
| Identity bundle JSON | ≤32768 (measured PQ ≈8.7 KiB) |
| Envelope JSON | `protocol.MAX_ENVELOPE_BYTES` (~62 MiB; file path) |

## Data-flow index

Detailed sequences for registration, lookup, DM, inbox, groups, attachments, XFTP, WS auth, voice, keyfile, and recovery are recorded in the M00 audit (session notes) and summarized in `THREAT_MODEL.md` (verify against code when conflicting).
