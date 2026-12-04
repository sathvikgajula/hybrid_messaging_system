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

## PQC notes

- Upgrading OpenSSL on the Mac does not automatically enable PQ hybrid TLS in Caddy/Go stacks — verify negotiated groups separately (see ADR 0007 / COR-15).
- Prefer documenting negotiated TLS groups after any Caddy upgrade; application `sealed-pq-v1` remains mandatory regardless of transport hybrid KEMs.
- Staging harness: `scripts/run_tls_staging_harness.sh` + `deploy/tls-staging/` (local test CA; verify ON). Status: `docs/COR15_TLS_STATUS.md`.
- Inventory (`scripts/tls_hybrid_probe.py`, 2026-12-04): Python `ssl` OpenSSL **3.0.11** (no app hybrid); `cryptography` backend OpenSSL **4.1.1**; system CLI **LibreSSL 3.3.6** (no hybrid groups); Homebrew OpenSSL **3.6.2** lists `X25519MLKEM768`. Staging Caddy↔OpenSSL≥3.5 hybrid negotiation **verified**; **application client negotiation still not verified.** Hybrid PQ KEM ≠ PQ certificate authentication.
- Native PQ libs must ship with PyInstaller builds (M15 / migration runbook).
- Voice **media** remains DTLS-SRTP (classical); only signaling rides PQ envelopes (ADR 0006).

## Do not

Deploy production migrations, revoke live keys, or change live infra without explicit authorization.
