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

- Upgrading OpenSSL on the Mac does not automatically enable PQ hybrid TLS in Caddy/Go stacks — verify negotiated groups separately (see ADR 0007 / M12).
- Prefer documenting negotiated TLS groups after any Caddy upgrade; application `sealed-pq-v1` remains mandatory regardless of transport hybrid KEMs.
- Native PQ libs must ship with PyInstaller builds (M15 / migration runbook).
- Voice **media** remains DTLS-SRTP (classical); only signaling rides PQ envelopes (ADR 0006).

## Do not

Deploy production migrations, revoke live keys, or change live infra without explicit authorization.
