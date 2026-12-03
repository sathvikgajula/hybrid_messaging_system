# Migration status

**Last updated:** 2026-12-03  
**Baseline commit:** `adfcd9e347729049d2989b9b95193d587b8a9b5d`  
**Default branch:** `main`  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M01 — Existing security remediation and baseline measurement**

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M01-05` |
| Title | Full fingerprint storage |
| Status | completing locally |
| Branch | `pqc/issue-m01-05-full-fingerprints` |
| PR | blocked (`gh` GraphQL Forbidden) — branches are pushed |

## Blockers

1. **`gh` API auth invalid** — cannot create issues/milestones/PRs via CLI. **`git push` works.** Re-auth: `gh auth login -h github.com`.
2. Docker / PyInstaller unavailable on this host.
3. `cryptography` installed 46.0.3; need ≥48 (latest 51.0.0) for wheel ML-KEM/ML-DSA (M02).

## Local branch stack (pushed)

| Branch | Tip (approx) | Content |
|---|---|---|
| `pqc/issue-m00-01-audit-docs` | `612fb5a` | Docs / AGENTS |
| `pqc/issue-m01-02-atomic-keyfile` | `fc5fd0b` | Atomic keyfile |
| `pqc/issue-m01-01-auth-domain-separation` | `0b2f7b9` | Auth purpose binding |
| `pqc/issue-m01-03-fail-closed-schemes` | `5c671c8` | RSA-only operational |
| `pqc/issue-m01-04-oaep-sha256` | `052a70d` | OAEP SHA-256 |
| `pqc/issue-m01-05-full-fingerprints` | (this) | Full fingerprints |

## Open / ready next

1. `PQC-M01-06` — Pin dependencies; classical performance baseline harness.
2. `PQC-M02-01` — Library ADR + `cryptography` upgrade evaluation.
3. Human merge of stacked remediations after `gh` re-auth / PR review.

## Exact next action

1. Human: `gh auth login -h github.com`; open PR from `pqc/issue-m01-05-full-fingerprints` (includes prior commits) into `main`.
2. Agent: finish commit/push for M01-05, then start `PQC-M01-06`.

## Latest tests

Fingerprint unit tests green; full suite should be run after commit.
