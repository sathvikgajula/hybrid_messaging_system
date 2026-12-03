# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Integration tip branch:** `pqc/issue-m02-01-library-eval` (includes M00–M02)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M02 complete locally → next M03 crypto abstraction**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M02-01` |
| Title | PQ library selection (`cryptography` 51) |
| Status | completing / pushing |
| Branch | `pqc/issue-m02-01-library-eval` |
| PR | **blocked** — `gh` GraphQL Forbidden; open manually |

## Blocker (human action required)

```bash
gh auth login -h github.com
```

Then open:

https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-m02-01-library-eval

`git push` already works. Issue/milestone/PR creation via `gh` does not until re-auth.

Do **not** redeploy friends builds until client+relay upgrade is coordinated (breaking auth + OAEP).

## Completed locally (in tip branch)

- M00 audit docs
- M01-01 auth domain separation
- M01-02 atomic keyfile
- M01-03 fail-closed educational schemes
- M01-04 OAEP SHA-256
- M01-05 full fingerprints
- M01-06 pinned deps + classical baseline
- M02-01 `cryptography==51.0.0` ADR + `requirements-pqc.txt`

## Exact next action

1. Human: re-auth `gh`, create PR from tip branch, review/merge.
2. Agent: implement `PQC-M03-01` crypto backend abstraction using verified `mlkem`/`mldsa` APIs (encapsulate returns **shared_secret, ciphertext**).

## Library notes

See `docs/adr/0003-pqc-library-cryptography.md`.
