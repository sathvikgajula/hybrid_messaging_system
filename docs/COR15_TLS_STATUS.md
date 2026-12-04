# COR-15 / #48 — Hybrid TLS status

**Date:** 2026-12-04  
**Branch:** `pqc/cor-15-hybrid-tls`  
**Harness:** `scripts/run_tls_staging_harness.sh`  
**App interpreter helper:** `scripts/ensure_cor15_app_python.sh`  
**App HTTPS/WSS probe:** `scripts/cor15_relay_https_probe.py`  
**Inventory:** `scripts/tls_hybrid_probe.py`

## Versions (this machine)

| Component | Version / path | Hybrid `X25519MLKEM768` |
|---|---|---|
| **App Python** (`.venv-cor15-app` ← Homebrew `python@3.14`) | OpenSSL **3.6.2** | **Yes** (stdlib `ssl`) |
| Stock python.org / `.venv-pqc` interpreter | OpenSSL **3.0.11** | **No** (classical only) |
| `cryptography` backend | OpenSSL **4.x** (wheel) | Library crypto only — **not** the stdlib TLS stack |
| System `openssl` CLI | `/usr/bin/openssl` **LibreSSL 3.3.6** | No ML-KEM hybrids |
| Homebrew OpenSSL | `/opt/homebrew/opt/openssl@3.5` → **3.6.2** | **Yes** |
| Caddy | **v2.11.4** | Staging preferred `x25519mlkem768 x25519`; required `x25519mlkem768` |
| Docker | **Not installed** | Optional (host Caddy used) |

System Python/OpenSSL were **not** modified globally. App TLS uses a dedicated Homebrew-linked interpreter / gitignored `.venv-cor15-app`.

## Profiles

| Profile | Staging config | Verified behavior |
|---|---|---|
| **hybrid-capable** | OpenSSL ≥3.5 / COR-15 app interpreter lists `X25519MLKEM768` | Yes |
| **hybrid-preferred** | Caddy `curves x25519mlkem768 x25519` | Hybrid negotiated by default; classical `X25519` still accepted |
| **hybrid-required** | Caddy `curves x25519mlkem768` only | Hybrid OK; classical `X25519`-only **rejected** (OpenSSL + app `Groups=X25519`); **no silent downgrade** |

## Verified (staging)

1. **Caddy ↔ Homebrew OpenSSL ≥3.5**
   - Negotiated TLS 1.3 group: **`X25519MLKEM768`**
   - Probes use `-verify_hostname` + `-verify_return_error` and **require exit 0**
   - Local test CA verification: **ON** (`Verify return code: 0`)
   - Caddy **binds `127.0.0.1` only**; cleanup is **PID/process-group scoped** (no global `caddy stop`)
   - Edu DB/XFTP root wiped each harness run
2. **Isolated Sealed relay** under `SEALED_EDU_ROOT` (synthetic accounts, dedicated DB + XFTP), reverse-proxied by staging Caddy
3. **App interpreter paths** (`.venv-cor15-app`, OpenSSL 3.6.2) over **HTTPS + WSS** with `CERT_REQUIRED` + `check_hostname`:
   - register, identity lookup (`/keys`), send, inbox, ack
   - WebSocket live delivery + reconnect
   - XFTP create / upload / download
   - Hybrid evidence: `OPENSSL_CONF Groups=X25519MLKEM768` so each handshake success **requires** hybrid KE (Python `ssl` has no public negotiated-group API)
   - Never `verify=False`
4. **Transport report fields (separate):** TLS 1.3, group `X25519MLKEM768`, cipher `TLS_AES_128_GCM_SHA256`, cert sigalg `ecdsa-with-SHA256`, chain+hostname verify OK, classical ECDSA cert assumptions documented, app-layer ML-DSA auth via `sealed-pq-v1` / `pq_auth`
5. **Measurements (preferred profile, openssl s_client wall-clock / handshake bytes):** hybrid ~38 ms, read/written ≈1918/1475; classical X25519 control ~29 ms, ≈830/297. App WSS establish ~3 ms (loopback).

Evidence artifact (local, gitignored): `deploy/tls-staging/.generated/harness-report.json`.

## Not verified / remaining gaps (blocks #48 Complete)

1. **Default GUI/CLI launch** on stock python.org 3.12 (OpenSSL 3.0.11) still cannot negotiate hybrid — operators must use the COR-15 app interpreter (or equivalent OpenSSL ≥3.5 build).
2. **Docker-based** packaging was not exercised (`docker` absent).
3. Production `deploy/Caddyfile` was **not** changed (no live ingress promotion).
4. Hybrid KE ≠ PQ certificate authentication; leaf/CA remain classical ECDSA in staging.

## How to re-run

```bash
# Create/reuse .venv-cor15-app from Homebrew python@3.14 (OpenSSL ≥3.5):
./scripts/ensure_cor15_app_python.sh

# Full staging harness (Caddy + relay + OpenSSL + app HTTPS/WSS + profiles):
./scripts/run_tls_staging_harness.sh

# Inventory only:
python3 scripts/tls_hybrid_probe.py
```

Optional env: `OPENSSL_BIN=…` `COR15_TLS_PORT=18443` `COR15_RELAY_PORT=18080` `COR15_APP_PYTHON=…`

## Honest status label

**Implemented + Tested (staging + app interpreter HTTPS/WSS + profiles)** — **not Complete** for production cutover.  
Staging hybrid negotiation, hybrid-required rejection, and dedicated app-interpreter real app paths are evidenced; default stock-Python client path and production Caddy remain open. COR-15/#48 stays open until operator scope decides production ingress + default client runtime.
