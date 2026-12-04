# Compatibility

## Current clients

- Protocol has **no version field**. Mixed classical clients assume RSA/ElGamal/Rabin schemes and RSA identity signatures.
- GUI friends builds bake `https://saled-max.duckdns.org` via `sealed.example.json`.
- Platforms claimed: Windows exe / macOS (Intel or Apple Silicon via Rosetta) / Linux glibc 2.35+ via PyInstaller (`sealed.spec`). Packaging not re-verified this session (PyInstaller absent locally).

## Planned breaks

| Change | Impact |
|---|---|
| Auth domain separation (`PQC-M01-01`) | Old `user|ts|nonce` signatures rejected; clients must upgrade together with relay |
| OAEP SHA-256 | Old RSA-wrapped envelopes undecryptable |
| Full fingerprint storage | TOFU records need migration/re-verify |
| PQ suite | Old classical clients cannot open PQ envelopes; fail closed with upgrade message |
| PQ relay auth (`PQC-M05-02`) | PQ accounts must use ML-DSA auth; RSA auth cannot authorize PQ identities (and vice versa) |
| GUI/CLI PQ cutover (`COR-08` / #41) | New accounts always mint `sealed-pq-v1`; classical signup/register/messaging require separate educational allows (`SEALED_ALLOW_CLASSICAL_SIGNUP` / `_REGISTER` / `_MESSAGING`); mixed PQ↔classical DMs fail closed; classical↔classical send rejected by default |
| Voice media (M11) | Signaling follows chat suite; DTLS-SRTP media is not claimed PQ |
| Packaging (M15) | Friends builds need `cryptography` native wheels with ML-KEM/ML-DSA |

## Educational classical

Retain ElGamal/Rabin for local/CLI education after isolation; not for networked friend path.
