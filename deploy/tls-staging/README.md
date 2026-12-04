# COR-15 hybrid TLS staging

Isolated local staging for **X25519MLKEM768** negotiation against Caddy.
Does **not** change production `deploy/Caddyfile` or system OpenSSL/Python.

## Quick start

From the repo root (worktree or checkout):

```bash
./scripts/run_tls_staging_harness.sh
```

Optional inventory only:

```bash
python3 scripts/tls_hybrid_probe.py
# Prefer .venv-pqc for cryptography backend reporting:
.venv-pqc/bin/python scripts/tls_hybrid_probe.py
```

## What the harness does

1. Locates Homebrew OpenSSL ≥ 3.5 (does not modify `/usr/bin/openssl` or system Python).
2. Generates a **local test CA** + `localhost` leaf under `deploy/tls-staging/.generated/` (gitignored).
3. Runs **host Caddy** (`caddy`) with `curves x25519mlkem768 x25519` and certificate verification enabled for clients.
4. Probes with OpenSSL `s_client` (`-groups X25519MLKEM768`) and records the negotiated TLS 1.3 group.
5. Optionally probes stock Python `ssl` (expected classical or fail — not hybrid on OpenSSL 3.0.x).

Certificate verification stays **ON**. The harness never sets `verify=False`.

## Prerequisites (this Mac profile)

| Component | Expected |
|---|---|
| Caddy | Host binary ≥ 2.10 with Go hybrid curves (`x25519mlkem768`) |
| OpenSSL CLI | Homebrew `openssl@3.5` / `openssl@3.6` (has `X25519MLKEM768`) |
| Docker | Optional; not required when host Caddy is available |

## Artifacts

- Generated material: `deploy/tls-staging/.generated/` (CA, leaf, Caddyfile copy, JSON report)
- Status write-up: [`docs/COR15_TLS_STATUS.md`](../../docs/COR15_TLS_STATUS.md)

## Production note

Do **not** promote this staging Caddyfile to live ingress without owner authorization.
Application E2EE (`sealed-pq-v1`) remains mandatory regardless of transport hybrid KEMs.
