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

- Upgrading OpenSSL on the Mac does not automatically enable PQ hybrid TLS in Caddy/Go stacks — verify negotiated groups separately (see ADR 0007 / COR-15).
- Prefer documenting negotiated TLS groups after any Caddy upgrade; application `sealed-pq-v1` remains mandatory regardless of transport hybrid KEMs.
- Staging harness: `scripts/run_tls_staging_harness.sh` + `deploy/tls-staging/` (loopback bind; local test CA; verify ON; PID-scoped Caddy stop). Status: `docs/COR15_TLS_STATUS.md`.
- App TLS interpreter: `scripts/ensure_cor15_app_python.sh` → gitignored `.venv-cor15-app` from Homebrew `python@3.14` (stdlib `ssl` OpenSSL **3.6.2**). Do not replace system Python.
- Inventory (`scripts/tls_hybrid_probe.py`): stock Python `ssl` OpenSSL **3.0.11** (classical); COR-15 app venv OpenSSL **3.6.2** (hybrid HTTPS/WSS evidenced in staging harness); Homebrew OpenSSL **3.6.2** lists `X25519MLKEM768`. Hybrid PQ KEM ≠ PQ certificate authentication. Server-side `websockets` is required for uvicorn `/ws`.
- Native PQ libs must ship with PyInstaller builds (M15 / migration runbook).
- Voice **media** remains DTLS-SRTP (classical); only signaling rides PQ envelopes (ADR 0006).

## Do not

Deploy production migrations, revoke live keys, or change live infra without explicit authorization.
