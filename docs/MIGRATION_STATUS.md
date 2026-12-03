# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**main tip:** `b82ad80` (PR #10 merged)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M03 — Cryptographic primitives and backend abstraction**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M03-01` |
| GitHub | https://github.com/sathvikgajula/hybrid_messaging_system/issues/9 |
| Branch | `pqc/issue-9-crypto-backend` |
| PR | https://github.com/sathvikgajula/hybrid_messaging_system/pull/11 |
| Status | in review / CI |

## Completed

| Issue | Result |
|---|---|
| #1–#8 | Merged in PR #10; milestones M00–M02 closed |
| Labels | Migration labels created |
| Milestones | M00–M15 created; M00–M02 closed |

## Exact next action

1. Land PR #11 when CI green.
2. Begin `PQC-M04-01` versioned PQ envelope protocol (new issue).

## Notes

- Production messaging still classical RSA (hardened).
- `crypto_backend` inactive for GUI/relay until M04.
