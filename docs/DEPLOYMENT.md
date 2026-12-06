# Deployment

## Local

```bash
pip install -r requirements.txt
python3 main.py server   # relay
python3 main.py          # GUI → http://127.0.0.1:8000
```

## Hosted (this project’s Mac/VM pattern)

- `deploy/run-relay.sh`, `deploy/run-caddy.sh`, `deploy/run-host-app.sh`
- `deploy/docker-compose.yml` — relay + Caddy + coturn
- Secrets in `deploy/.env` (**gitignored**); template `deploy/env.example`
- Public clients require HTTPS/WSS (`netconfig.py`)
- Set reverse-proxy HTTP body limits to at least `server.MAX_JSON_REQUEST_BYTES` (~59 MiB) for `/send` (and chunk wire size for XFTP PUT). App-level 413 caps exist after ASGI handoff; they do not replace proxy early rejection (see `docs/ARCHITECTURE.md`).

## PQC notes

- Upgrading OpenSSL on the Mac does not automatically enable PQ hybrid TLS in Caddy/Go stacks — verify negotiated groups separately (see ADR 0007 / M12).
- Prefer documenting negotiated TLS groups after any Caddy upgrade; application `sealed-pq-v1` remains mandatory regardless of transport hybrid KEMs.
- Local inventory (`scripts/tls_hybrid_probe.py`, 2026-12-03): Python `ssl` reported OpenSSL **3.0.11**; `cryptography` backend OpenSSL **4.1.1**; system `openssl` CLI was **LibreSSL 3.3.6** without `list -groups` / hybrid ML-KEM groups. **Application client negotiation of X25519MLKEM768 is not verified.** Hybrid PQ KEM ≠ PQ certificate authentication.
- Native PQ libs must ship with PyInstaller builds (M15 / migration runbook).
- Voice **media** remains DTLS-SRTP (classical); only signaling rides PQ envelopes (ADR 0006).

## Do not

Deploy production migrations, revoke live keys, or change live infra without explicit authorization.
