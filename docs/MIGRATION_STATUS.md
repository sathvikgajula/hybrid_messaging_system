# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Default branch:** `main`  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M03 crypto backend abstraction (in progress)**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M03-01` |
| GitHub | https://github.com/sathvikgajula/hybrid_messaging_system/issues/9 |
| Branch | `pqc/issue-9-crypto-backend` |
| Status | implementing / PR pending |

## Open PRs

| PR | Branch | Purpose |
|---|---|---|
| [#10](https://github.com/sathvikgajula/hybrid_messaging_system/pull/10) | `pqc/issue-m02-01-library-eval` | M00–M02 integration (closes #1–#8) |
| (upcoming) | `pqc/issue-9-crypto-backend` | M03 backend → stacks on #10 |

## Completed issues (awaiting #10 merge)

#1–#8 mapped to PQC-M00-01 … PQC-M02-01.

## Exact next action

1. Finish M03 commit/push/PR (closes #9 when merged).
2. Wait for CI on #10; merge when green + authorized.
3. Then M04 versioned PQ envelope protocol.

## Notes

- Production messaging still classical RSA path (hardened).
- `crypto_backend` must stay inactive for GUI/relay until M04.
