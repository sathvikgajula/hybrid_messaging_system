# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Default branch:** `main` (verified via `origin/HEAD` → `origin/main`)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M00 — Repository audit and migration planning** (local complete)  
Next stage after backlog sync: **M01 — Existing security remediation and baseline measurement**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M00-01` |
| Title | Repository audit, inventory, and persistent planning docs |
| Status | Locally completed; **GitHub issue creation blocked** |
| Branch | (docs on working tree; first impl branch pending) |
| PR | none |

## Blockers

1. **GitHub CLI authentication invalid** (`gh auth status`: token in keyring invalid for `sathvikgajula`). Remote issue/milestone/label/PR/create/close operations are blocked until `gh auth login -h github.com` succeeds.
2. **Docker** not installed on this host.
3. **PyInstaller** not on PATH (packaging verification deferred).
4. Installed `cryptography==46.0.3` lacks wheel ML-KEM/ML-DSA; PyPI latest verified **51.0.0** (PQC in wheels since 48.0.0). Upgrade evaluation tracked under M02.

## Completed (local)

- Phase 0 preflight (repo match, env, CI workflows present).
- Full source crypto inventory and architecture reconstruction (code-verified).
- Hypothesis verification for known classical weaknesses (see `docs/SECURITY_AUDIT.md`, details in `private/`).
- Persistent docs created under `docs/` + `AGENTS.md`.
- Local backlog with stable IDs (`docs/BACKLOG.md`).
- Regression suite: **48 passed** (`tests/test_protocol.py`, `tests/test_fuzz.py`) on Python 3.12.0 / arm64 Darwin, ~66s.

## Open / ready next

1. `PQC-M01-01` — Domain-separate signed auth transcripts (inbox/ICE/XFTP/WS).
2. `PQC-M01-02` — Atomic keyfile writes + iteration bounds validation.
3. `PQC-M01-03` — Fail-closed operational path: reject Rabin/ElGamal for networked GUI/server send; isolate educational schemes.
4. `PQC-M01-04` — RSA-OAEP SHA-256 + document classical compatibility break.
5. `PQC-M01-05` — Full fingerprint storage; truncated display only.
6. `PQC-M01-06` — Pin dependencies and extend classical performance baseline.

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

- Authorize breaking classical protocol changes for remediations (OAEP hash, auth transcript format, fingerprint format) that invalidate old clients/messages.
- Authorize production deployment / live data migration (explicitly out of scope until asked).
- GitHub re-authentication.

## Latest verified tests

```
python3 -m pytest tests/test_protocol.py tests/test_fuzz.py -q
# 48 passed in 66.00s (2026-12-03, CPython 3.12.0, Darwin arm64)
```

## Latest benchmarks

Not yet re-run under controlled harness. Existing `benchmark.py` uses ElGamal/Rabin **1024-bit** params, not the 512-bit defaults — do not treat its output as the operational baseline. Tracked in `PQC-M01-06`.

## Remaining security risks (sanitized)

- Classical identity/encryption dual-use RSA; no forward secrecy.
- Educational Rabin/ElGamal insecure at current parameters if enabled.
- Auth signature cross-endpoint reuse within 300s window.
- Truncated safety numbers; TOFU first-contact MITM.
- Classical TLS/DTLS-SRTP only.
- Unpinned dependencies.

## Exact next action

1. Human: run `gh auth login -h github.com` so milestones/issues/PRs can sync.
2. Agent (continuing now): implement `PQC-M01-01` on branch `pqc/issue-m01-01-auth-domain-separation` after freezing docs, **or** if breaking-change authorization is unclear, implement `PQC-M01-02` (atomic keyfile — non-breaking) first.

**Decision for autonomy:** Proceed with **PQC-M01-02** (atomic keyfile) immediately as non-breaking; then **PQC-M01-01** (auth domain separation — coordinated client/server breaking change for auth only, not message envelopes).
