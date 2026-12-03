# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Default branch:** `main` (verified via `origin/HEAD` → `origin/main`)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M01 — Existing security remediation and baseline measurement**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M01-04` |
| Title | RSA-OAEP SHA-256 |
| Status | completing locally; push OK; **`gh` API auth still invalid for issues/PRs** |
| Branch | `pqc/issue-m01-04-oaep-sha256` |
| PR | none yet |

## Blockers

1. **GitHub CLI authentication invalid** for GraphQL/REST via `gh` (`token in keyring is invalid`). **Git push over HTTPS works.** Run `gh auth login -h github.com` to create issues/milestones/PRs/merge via CLI.
2. **Docker** not installed on this host.
3. **PyInstaller** not on PATH (packaging verification deferred).
4. Installed `cryptography==46.0.3` lacks wheel ML-KEM/ML-DSA; PyPI latest verified **51.0.0** (PQC in wheels since 48.0.0). Upgrade evaluation tracked under M02.

## Completed (local)

- `PQC-M00-01` audit docs (`612fb5a`)
- `PQC-M01-02` atomic keyfile (`fc5fd0b`)
- `PQC-M01-01` auth domain separation (`0b2f7b9`)
- `PQC-M01-03` fail-closed educational schemes (`5c671c8`)
- `PQC-M01-04` RSA-OAEP SHA-256 (this branch)

## Open / ready next

1. `PQC-M01-05` — Full fingerprint storage; truncated display only.
2. `PQC-M01-06` — Pin dependencies; reproducible classical performance baseline.
3. `PQC-M02-01` — ADR + upgrade `cryptography` for ML-KEM/ML-DSA evaluation.

## Dependency graph (summary)

```
M00 audit ─┬─► M01 remediations + baselines ─► M02 library selection ─► M03 primitives
           │                                      └──────────────────────► M04 protocol
           └─► docs/CI continuously
M03+M04 ─► M05 identity ─► M06 relay/DB ─► M07 GUI/CLI
M04+M05 ─► M08 groups; M09 XFTP; M10 FS/PCS; M11 voice; M12 TLS
All ─► M13 verification; M14 performance; M15 release readiness
```

## Pending decisions (escalate to human)

- Re-auth `gh` and authorize merging remediations to `main` (breaking: auth transcripts, OAEP hash).
- Authorize production deployment / live data migration (explicitly out of scope until asked).
- Confirm whether live DuckDNS friends builds should be frozen until coordinated client+relay upgrade.

## Latest verified tests

```
python3 -m pytest tests/test_protocol.py::TestRsaOaep tests/test_fuzz.py -q
# 7 passed (OAEP SHA-256 negative + fuzz); full suite was 52 passed before this commit
```

## Latest benchmarks

Not yet re-run under controlled harness. Existing `benchmark.py` uses ElGamal/Rabin **1024-bit** params, not the 512-bit defaults — do not treat its output as the operational baseline. Tracked in `PQC-M01-06`.

## Remaining security risks (sanitized)

- Classical identity/encryption dual-use RSA; no forward secrecy.
- Truncated safety numbers; TOFU first-contact MITM.
- Classical TLS/DTLS-SRTP only.
- Unpinned dependencies.
- PKCS#1 v1.5 signatures remain.

## Exact next action

1. Human: `gh auth login -h github.com`; review/merge stacked branches into `main`.
2. Agent: commit/push `PQC-M01-04`, then implement `PQC-M01-05` fingerprints.
