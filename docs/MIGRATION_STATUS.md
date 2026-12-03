# Migration status

**Last updated:** 2026-12-03  
**main tip:** `8be5bad` (PR #11 merged)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M04 — Versioned PQ messaging protocol**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M04-01` |
| GitHub | https://github.com/sathvikgajula/hybrid_messaging_system/issues/12 |
| Branch | `pqc/issue-12-pq-envelope` |
| PR | https://github.com/sathvikgajula/hybrid_messaging_system/pull/13 |
| Status | in review / CI |

## Merged

- PR #10 — M00–M02 (closes #1–#8)
- PR #11 — M03 crypto_backend (closes #9)

## Exact next action

1. Land PR #13 when CI green.
2. M05 identity bundles with separate ML-DSA / ML-KEM keys.
3. Then wire relay/GUI activation without downgrade.

## Notes

- Production messaging still classical RSA (hardened).
- `pq_envelope.seal/open_envelope` ready for M05+ integration; not GUI default.
