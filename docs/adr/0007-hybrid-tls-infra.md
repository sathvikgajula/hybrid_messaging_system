# ADR 0007: Hybrid TLS for relay ingress (M12)

## Status

Accepted (ops documentation — **no production deploy changes authorized**)

## Context

Application E2EE (ML-KEM/ML-DSA) protects message contents against an untrusted relay. Transport TLS still matters for metadata protection in transit to the relay and for authenticating the relay endpoint to clients. Sealed’s hosted pattern uses **Caddy** (`deploy/Caddyfile*`) terminating HTTPS/WSS.

Hybrid KEMs such as **X25519MLKEM768** (where supported by client TLS stacks and the reverse proxy) reduce harvest-now-decrypt-later risk on the transport hop.

## Decision

1. Prefer enabling a **standardized hybrid TLS group** on Caddy/Go when the installed Caddy + client OS stacks advertise it; verify with `openssl s_client` / browser telemetry — do not assume Mac OpenSSL upgrades alone enable Caddy hybrid groups.
2. Document current gap: verify negotiated groups separately per release (see `docs/DEPLOYMENT.md`).
3. Do **not** weaken or replace application `sealed-pq-v1` because TLS hybrid is present (defense in depth, different trust boundaries).
4. No live infra change in this repo milestone without explicit owner authorization (`AGENTS.md`).

## Consequences

- Operators must check Caddy release notes and client support matrices before claiming hybrid TLS.
- Clients pinning old TLS stacks may still negotiate classical ECDHE only — application E2EE remains mandatory.
- COR-15 staging evidence lives in `docs/COR15_TLS_STATUS.md` and `scripts/run_tls_staging_harness.sh`. Dedicated app interpreter (`.venv-cor15-app` / Homebrew python@3.14) negotiates hybrid on real HTTPS/WSS app paths; hybrid-required rejects classical KE; stock python.org OpenSSL 3.0.x clients remain classical.
