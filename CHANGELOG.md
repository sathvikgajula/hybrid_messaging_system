# Changelog

## Unreleased

### Added

- PQC migration planning documentation under `docs/` and `AGENTS.md`.
- `SECURITY.md` private reporting guidance.
- Local migration backlog with stable IDs (`docs/BACKLOG.md`).

### Security

- Audit of classical cryptography at `adfcd9e` recorded in `docs/SECURITY_AUDIT.md` (sanitized).
- Keyfiles are written atomically (`tempfile` + `fsync` + `os.replace`); KDF iteration counts are bounded before PBKDF2 runs (`PQC-M01-02`).
- Relay authentication signatures are purpose-bound (`sealed-auth-v1|<purpose>|...`) so inbox/ICE/XFTP/WS auths are not interchangeable (`PQC-M01-01`). **Breaking:** old clients cannot authenticate to a new relay.
- Networked relay and GUI accept only operational scheme `rsa`; ElGamal/Rabin remain for local educational use (`PQC-M01-03`).
- RSA-OAEP key wrap now uses SHA-256 explicitly instead of PyCryptodome’s SHA-1 default (`PQC-M01-04`). **Breaking:** envelopes wrapped before this change will not decrypt.
- Identity fingerprints are stored as full SHA-256 digests; the UI still shows a short safety number (`PQC-M01-05`). Legacy short TOFU records are upgraded on match.
- Python dependencies pinned; classical microbenchmark harness records environment metadata (`PQC-M01-06`).
- Selected pyca `cryptography==51.0.0` for ML-KEM/ML-DSA (ADR 0003); optional `requirements-pqc.txt` (`PQC-M02-01`).
- Added `crypto_backend` package (ML-KEM-768, ML-DSA-65, AES-256-GCM, HKDF-SHA-384) behind suite allowlist `sealed-pq-v1` — not yet enabled for networked messaging (`PQC-M03-01` / #9).
- Added `pq_envelope.py` implementing versioned `sealed-pq-v1` seal/open with downgrade-resistant suite checks (`PQC-M04-01` / #12). GUI/relay default remains classical RSA until M05–M07 wire identity and activation.
- Added `pq_identity.py` for independent ML-DSA / ML-KEM identity keys and signed bundles (`PQC-M05-01` / #14).
- Added `pq_auth.py` and dual-path relay register/keys/auth/send/WS so PQ identities authenticate with ML-DSA (`sealed-pq-auth-v1`, context `auth/<purpose>`) and send only `sealed-pq-v1` envelopes; classical RSA path unchanged; no cross-suite silent downgrade (`PQC-M05-02` / #15).
- Relay request bounds sized for PQ material: auth signature ≤8192 b64 chars, identity bundle JSON ≤32 KiB, WS auth length checks (`PQC-M06-01`).
- GUI/CLI activation via `pq_client.py`: new accounts default to `sealed-pq-v1`, keyfile round-trip for PQ seeds, suite-bound send/receive/auth with fail-closed mismatch (`PQC-M07-01`).
- PQ performance harness `benchmark_pq.py` with fan-out N=32 budget gates (`PQC-M08-01` / #18).
- Documented and tested XFTP/file-key confidentiality via outer `sealed-pq-v1` envelope (`PQC-M09-01` / #19).
- ADR 0005: FS/PCS design spike — no novel ratchet; future suite-gated work only (`PQC-M10-01` / #20).
- ADR 0006: voice signaling PQ via envelopes; media stays DTLS-SRTP; SFrame deferred (`PQC-M11-01` / #24).
- ADR 0007: hybrid TLS guidance for Caddy; no unauthorized infra change (`PQC-M12-01` / #25).
- Expanded PQ adversarial tests (`tests/test_pq_adversarial.py`) (`PQC-M13-01` / #26).
- Migration runbook + packaging smoke checklist for PQ-default accounts (`PQC-M15-01` / #28).
