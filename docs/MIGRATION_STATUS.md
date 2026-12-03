# Migration status

**Last updated:** 2026-12-03  
**Main:** `78e7797` (unchanged; corrective stack not merged)  
**Working branch:** `pqc/premerge-harden-54-57` (based on cumulative tip `0c240e9`)  
**Open PRs (do not merge yet):** [#54](https://github.com/sathvikgajula/hybrid_messaging_system/pull/54)–[#57](https://github.com/sathvikgajula/hybrid_messaging_system/pull/57). Pre-merge harden supersedes the `SEALED_TESTING` CI bypass in #57 tip.  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI blocker:** `gh auth` keyring token invalid in this environment — local engineering continues; PR/issue sync queued.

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

Base tip reviewed: `0c240e9` (PRs #54–#57 cumulative). Local full pytest: **158 passed** with production rate limiting enabled (no `SEALED_TESTING`).

### Findings disposition (this session)

| Finding | Status |
|---|---|
| `SEALED_TESTING` rate-limit bypass | **Corrected** — removed; fixture `reset_rate_limits`; real 429 tests |
| Limiter memory / cleanup | **Corrected** — expire-on-touch; fail-closed at `MAX_RATE_KEYS`; single-worker documented |
| WS skip durable store | **Corrected** — always `accept_message` then push with `id` |
| Ack after failed ingest | **Corrected** — `_ingest` statuses; ack only ok/duplicate/reject |
| Replay before accept / eviction | **Corrected** — atomic accept; fail-closed capacity; TTL=`MESSAGE_MAX_AGE` |
| Unbounded inbox fetch | **Corrected** — count+byte page + `after_id` |
| Migrate lockout ordering | **Corrected** — pending PQ keys persisted before `/identity/migrate-pq`; conditional server replace |
| XFTP nonce reuse on retry | **Corrected** — retain pending ciphertext; abort on plaintext change |
| XFTP format version | **Corrected** — authenticated `xftp_suite=sealed-xftp-v2` |
| Group partial fan-out | **Partially corrected** — durable pending op + retry API; multi-client e2e still incomplete |
| COR-08 classical cutover | **Still incomplete** |
| COR-12–20 | **Still incomplete / blocked as before** |
| Trusted-proxy / multi-worker shared limiter | Documented (`SEALED_TRUST_PROXY`; process-local limiter) — not a cluster design |

### Local microbench (TestClient, this machine)

- `/send` mean ≈ 3.1 ms (n=25 after warmup)
- `/inbox` ≈ 3.0 ms for 30 queued msgs
- 100 replay claims ≈ 62 ms

These are not E2E scalability evidence (COR-16).

**Tests:** `.venv-pqc/bin/python -m pytest tests/ -q --tb=line` → 158 passed.

## Requirements traceability (summary)

See [`docs/REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md).

## Exact next action

1. Restore `gh` auth; push `pqc/premerge-harden-54-57`; attach harden commits to the corrective stack (prefer updating cumulative #57 or one integration PR — do not merge #54–#57 as previously green).
2. Multi-client group + crash-injection coverage; XFTP max-size/rate interaction under real limits.
3. Owner merge authorization only after harden lands and pre-merge report acceptance.
4. Then COR-08 / COR-12–20 per roadmap.

## Agent note

`gh auth` currently fails (invalid keyring token). Prefer `required_permissions: ["all"]` and `env -u GH_TOKEN` when credentials are restored. Do not merge without owner authorization.
