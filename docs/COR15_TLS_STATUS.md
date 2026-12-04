# COR-15 / #48 — Hybrid TLS status

**Date:** 2026-12-04  
**Branch:** `pqc/cor-15-hybrid-tls`  
**Harness:** `scripts/run_tls_staging_harness.sh`  
**Inventory:** `scripts/tls_hybrid_probe.py`

## Versions (this machine)

| Component | Version / path | Hybrid `X25519MLKEM768` |
|---|---|---|
| Python `ssl` (interpreter) | OpenSSL **3.0.11** | **No** (app client path) |
| `cryptography` backend (`.venv-pqc`) | OpenSSL **4.1.1** | Library crypto only — **not** the stdlib TLS stack |
| System `openssl` CLI | `/usr/bin/openssl` **LibreSSL 3.3.6** | Lists TLS groups; **no** ML-KEM hybrids |
| Homebrew OpenSSL | `/opt/homebrew/opt/openssl@3.5` → **3.6.2** | **Yes** (`list -tls-groups`) |
| Caddy | **v2.11.4** (`/opt/homebrew/bin/caddy`, Go 1.26.x) | Binary includes hybrid curve IDs; staging config uses `curves x25519mlkem768 x25519` |
| Docker | **Not installed** | N/A (optional; host Caddy used) |

System Python/OpenSSL were **not** modified globally.

## Verified

1. **Staging hybrid negotiation** between host Caddy and Homebrew OpenSSL ≥3.5:
   - Negotiated TLS 1.3 group: **`X25519MLKEM768`**
   - Certificate verification: **ON** against a **local test CA** (`Verify return code: 0`)
   - Forced `-groups X25519MLKEM768` and default OpenSSL preference both selected hybrid
2. HTTP `200` to staging responder with CA-backed `curl` (does **not** by itself prove hybrid KE on macOS Secure Transport).

Evidence artifact (local, gitignored): `deploy/tls-staging/.generated/harness-report.json` after running the harness.

## Not verified / blockers

1. **Sealed application client TLS** (Python `ssl` / GUI-relay HTTPS path) does **not** negotiate `X25519MLKEM768` on this interpreter (OpenSSL 3.0.11). Connecting with verify ON succeeds classically via Caddy’s `x25519` fallback when offered.
2. **Docker-based** isolated OpenSSL/Caddy runtime was **not** exercised (`docker` absent). Host Caddy + Homebrew OpenSSL substituted; no system-wide OpenSSL upgrade was performed.
3. Production `deploy/Caddyfile` was **not** changed (no live ingress promotion).
4. Hybrid KE ≠ PQ certificate authentication; leaf/CA remain classical ECDSA in staging.

## How to re-run

```bash
./scripts/run_tls_staging_harness.sh
# inventory only:
python3 scripts/tls_hybrid_probe.py
# with PQ venv for cryptography reporting:
../hybrid_messaging_system/.venv-pqc/bin/python scripts/tls_hybrid_probe.py
```

Optional: `OPENSSL_BIN=/path/to/openssl-3.5+ COR15_TLS_PORT=18443 ./scripts/run_tls_staging_harness.sh`

## Honest status label

**Implemented + Tested (staging harness)** — **not Complete**.  
Application negotiation of hybrid TLS remains **unverified**; COR-15/#48 stays open pending an app/client TLS stack that can negotiate `X25519MLKEM768` (or an explicit owner decision on transport scope).
