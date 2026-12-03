# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Default branch:** `main`  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M01 nearly complete locally → next M02 library selection**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M01-06` |
| Title | Pin dependencies + classical baseline harness |
| Status | completing / pushing |
| Branch | `pqc/issue-m01-06-pin-deps-baseline` |
| PR | blocked (`gh` Forbidden) — open manually after auth |

## Blockers

1. **`gh auth` invalid** for issues/PRs/milestones. **`git push` works.** Fix: `gh auth login -h github.com`.
2. No Docker / PyInstaller on this host.
3. Need human review before merging breaking remediations to `main` / redeploying friends builds.

## Pushed branches (stack tip for integration)

Prefer integrating **`pqc/issue-m01-06-pin-deps-baseline`** (will contain all M00–M01 commits) once pushed:

| Branch | Contents |
|---|---|
| `pqc/issue-m00-01-audit-docs` | Planning docs |
| `pqc/issue-m01-02-atomic-keyfile` | Atomic keyfile |
| `pqc/issue-m01-01-auth-domain-separation` | Auth domain separation |
| `pqc/issue-m01-03-fail-closed-schemes` | RSA-only operational |
| `pqc/issue-m01-04-oaep-sha256` | OAEP SHA-256 |
| `pqc/issue-m01-05-full-fingerprints` | Full fingerprints |
| `pqc/issue-m01-06-pin-deps-baseline` | Pins + benchmark harness |

Manual PR URL pattern:  
https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-m01-06-pin-deps-baseline

## Open / ready next

1. `PQC-M02-01` — ADR: upgrade/evaluate `cryptography` ≥48 (latest 51.0.0) for ML-KEM/ML-DSA.
2. `PQC-M03-01` — Crypto backend abstraction after library selection.
3. Human: re-auth `gh`, create milestones/labels/issues from `docs/BACKLOG.md`, merge after CI.

## Breaking changes already in stack

- Auth transcripts purpose-bound (`sealed-auth-v1|...`) — clients+relay must upgrade together.
- RSA-OAEP SHA-256 — old envelopes will not decrypt.
- Educational schemes rejected on relay/GUI.
- Fingerprints stored full-length (legacy short TOFU auto-upgrades when matching).

## Exact next action

1. Finish commit/push of `PQC-M01-06`.
2. Start `PQC-M02-01` library evaluation **or** pause for human `gh` login + merge.
