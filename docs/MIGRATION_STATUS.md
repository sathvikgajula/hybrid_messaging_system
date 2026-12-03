# Migration status

**Last updated:** 2026-12-03  
**Main:** `78e7797` (unchanged; corrective stack not merged)  
**Working branch:** `pqc/premerge-harden-54-57` (descendant of `0c240e9` / `f528967`)  
**Open PRs (do not merge yet):** [#54](https://github.com/sathvikgajula/hybrid_messaging_system/pull/54)–[#57](https://github.com/sathvikgajula/hybrid_messaging_system/pull/57). Harden branch supersedes `SEALED_TESTING` and post-`f528967` review findings.  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI:** Prefer `env -u GH_TOKEN` + unsandboxed shell; if keyring invalid, continue local push and queue PR/issue sync.

## Completion taxonomy (mandatory)

| Status | Meaning |
|---|---|
| Designed | Architecture/spec/ADR exists |
| Implemented | Operational code exists |
| Integrated | Application uses the implementation |
| Tested | Relevant tests executed successfully |
| Benchmarked | Relevant workloads measured |
| Verified | Acceptance criteria supported by evidence |
| Blocked | Unresolved dependency prevents completion |
| Deferred | Owner explicitly approved postponement |
| **Complete** | All applicable acceptance criteria satisfied |

An ADR is not an implementation. A merged PR / closed issue is not proof that milestone objectives are met.

## Honest reassessment of M00–M15

Prior docs marked M00–M15 “complete.” Reality:

| Milestone | Honest status | Evidence / gap |
|---|---|---|
| M00–M02 | **Complete** (audit, classical remediations, library ADR) | PR #10 |
| M03–M05 | **Complete** (crypto backend, envelope, identities, PQ auth) | PR #11/#13/#16/#17 |
| M06–M07 | **Mostly complete** (bounds, GUI PQ default) | CLI still classical (`client_app.py`) → COR-07 |
| M08 groups | **Partial** | Pairwise fan-out exists; security/scalability incomplete → COR-10 |
| M09 XFTP | **Partial** | PQ file-key in envelope tested; full transfer/security incomplete → COR-11 |
| M10 FS/PCS | **Designed only** | ADR/spike; not in message path → COR-12/#13 |
| M11 voice media | **Partial** | PQ signaling; **no** PQ media → COR-14 |
| M12 hybrid TLS | **Designed only** | ADR 0007; not verified deployed → COR-15 |
| M13 security verify | **Partial** | Adversarial unit tests; fuzz/review incomplete → COR-18 |
| M14 performance | **Partial** | Microbenchmarks only; no E2E app harness → COR-16/#17 |
| M15 release | **Partial** | Docs/runbook; account migration + packaging incomplete → COR-06/#19/#20 |

**Do not claim “migration complete” or production-ready PQ while COR-12–15, COR-06–08, and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | in_progress | This status + traceability (PR #54) |
| COR-01 | #34 | in_progress | Strict JSON + type checks; HTTP/WS ingress |
| COR-02 | #35 | in_progress | Relay rejects PQ↔classical send mismatch |
| COR-03 | #36 | in_progress | Separate `MESSAGE_MAX_AGE` from `AUTH_WINDOW` |
| COR-04 | #37 | in_progress | Store-before-WS + atomic accept + status-gated ack + inbox page (harden) |
| COR-05 | #38 | in_progress | `confirm_key` pins reviewed bundle (no re-fetch) |
| COR-06 | #39 | in_progress | Persist-pending PQ keys before remote migrate (GUI/CLI harden) |
| COR-07 | #40 | in_progress | Networked CLI uses `pq_client`; ack gating aligned |
| COR-08 | #41 | pending | Env override still exists; owner cutover after migrate soak |
| COR-09 | #42 | in_progress | Session-cached PBKDF2 for routine `_persist` |
| COR-10 | #43 | in_progress | Epoch + durable pending membership fan-out / retry |
| COR-11 | #44 | in_progress | AAD + client ciphertext retain + `xftp_suite` v2 + 429 retry |
| COR-12–13 | #45–#46 | blocked/design | No reviewed session impl integrated |
| COR-14 | #47 | blocked/design | No PQ media path |
| COR-15 | #48 | designed | Staging/prod activation pending |
| COR-16–20 | #49–#53 | pending | E2E benches, hardening, release |

## Pre-merge harden (branch `pqc/premerge-harden-54-57`)

Base: `0c240e9` → `f528967` → current tip. Full pytest: **161 passed**, production rate limiting on (no `SEALED_TESTING`).

### Findings disposition

| Finding | Status |
|---|---|
| Mixed-window rate cleanup | **Corrected** — per-bucket window; monotonic clock; timestamp cap |
| Weak source-string ack tests | **Corrected** — behavioral ingest/auth/XFTP/migrate tests |
| CLI overwrite pending migrate keys | **Corrected** — `pq_migrate.ensure_pending` reuse |
| GUI already-PQ without remote check | **Corrected** — verify via `/keys` fingerprint |
| Inbox fetchall then byte trim | **Corrected** — cursor `fetch_messages_page` + accurate `has_more` |
| Client pagination | **Corrected** — GUI `drain_inbox`; CLI page loop |
| Seen-before-auth / reject poisons seen | **Corrected** — sender-scoped `seen` vs `rejected` |
| Unbound auth request params | **Corrected** — `sealed-*-auth-v2` binds after_id/ids/xftp |
| Global replay scope / non-idempotent retry | **Corrected** — scoped nonce + identical retry returns same id |
| Queue never expires | **Corrected** — `created_at` + `expire_messages` |
| Classical WS after migrate | **Corrected** — identity_version + invalidate |
| Group fan-out / reinvite | **Partial** — per-recipient persist + reinvite; multi-client e2e open |
| XFTP buffer drop before put ack | **Corrected** — retain buffer; reseal instrumented test |
| COR-08 / COR-12–20 / COR-16 E2E | **Still incomplete** |

**Tests:** `.venv-pqc/bin/python -m pytest tests/ -q --tb=line` → 161 passed.

## Requirements traceability (summary)

See [`docs/REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md).

## Exact next action

1. Push harden tip; open/update cumulative PR when `gh` works; **do not merge** without owner auth.
2. Multi-client group e2e + real-process COR-16 harness.
3. COR-08 / COR-12–20 after authorized integration.

## Agent note

Do not merge without owner authorization. Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid.
