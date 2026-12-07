# COR-15 hybrid TLS staging

Isolated local staging for **X25519MLKEM768** negotiation against Caddy, with an
isolated Sealed relay reverse-proxied on loopback. Does **not** change production
`deploy/Caddyfile` or system OpenSSL/Python.

## Quick start

From the repo root (this worktree):

```bash
./scripts/ensure_cor15_app_python.sh   # Homebrew python@3.14 → .venv-cor15-app
./scripts/run_tls_staging_harness.sh
```

Optional inventory only:

```bash
python3 scripts/tls_hybrid_probe.py
```

## What the harness does

1. Locates Homebrew OpenSSL ≥ 3.5 (does not modify `/usr/bin/openssl` or system Python).
2. Ensures a PQ-capable **application** Python (`scripts/ensure_cor15_app_python.sh`) whose **stdlib `ssl`** links OpenSSL ≥ 3.5.
3. Generates a **local test CA** (with CA `keyUsage`) + `localhost` leaf under `deploy/tls-staging/.generated/` (gitignored).
4. Starts an isolated Sealed relay (`SEALED_EDUCATIONAL_RELAY=1`, `SEALED_EDU_ROOT=.generated/edu`, bind `127.0.0.1`).
5. Runs **host Caddy** with `bind 127.0.0.1`, `curves x25519mlkem768 x25519`, reverse-proxy to the relay.
6. Probes with OpenSSL `s_client` using `-verify_hostname` + `-verify_return_error` (requires successful exit) and records the negotiated TLS 1.3 group.
7. Exercises app HTTPS/WSS paths (register, keys, send, inbox, ack, live WS, reconnect, XFTP) with `CERT_REQUIRED`; hybrid evidence via `OPENSSL_CONF Groups=X25519MLKEM768`.
8. Distinguishes **hybrid-preferred** vs **hybrid-required** Caddy curves; verifies required rejects classical X25519-only peers.
9. Records TLS version/group/cipher/cert sigalg, handshake latency/bytes vs classical control, and tears down **only harness PIDs** (never global `caddy stop`).

Certificate verification stays **ON**. The harness never sets `verify=False`.
Edu DB/XFTP under `.generated/edu` is wiped each run.

## Prerequisites (this Mac profile)

| Component | Expected |
|---|---|
| Caddy | Host binary ≥ 2.10 with Go hybrid curves (`x25519mlkem768`) |
| OpenSSL CLI | Homebrew `openssl@3.5` / `openssl@3.6` (has `X25519MLKEM768`) |
| App Python | Homebrew `python@3.14` (or 3.13/3.12) linked to OpenSSL ≥ 3.5 → `.venv-cor15-app` |
| Docker | Optional; not required when host Caddy is available |

## Artifacts

- Generated material: `deploy/tls-staging/.generated/` (CA, leaf, Caddyfile copy, JSON report, edu DB/XFTP)
- App venv (gitignored): `.venv-cor15-app/`
- Status write-up: [`docs/COR15_TLS_STATUS.md`](../../docs/COR15_TLS_STATUS.md)

## Production note

Do **not** promote this staging Caddyfile to live ingress without owner authorization.
Application E2EE (`sealed-pq-v1`) remains mandatory regardless of transport hybrid KEMs.
Stock python.org interpreters with OpenSSL 3.0.x remain classical on the TLS hop.
