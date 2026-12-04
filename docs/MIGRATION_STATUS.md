# Migration status

**Last updated:** 2026-12-04  
**Main (verified):** `6b364f5` (PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65) atomic XFTP progress / rebind / group-child auth)  
**Foundations branch:** `pqc/cor-foundations-acceptance` @ `db32c3e` (from main `6b364f5`) — COR-00/01/02/03/06/07/09 verification + strict-ingress fixes  
**Other active:** `pqc/cor-11-upload-relay-publication` (XFTP; separate workstream)  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI:** Prefer `env -u GH_TOKEN` + unsandboxed shell.  

## Foundations acceptance evidence (this branch)

Command:

```bash
.venv-pqc/bin/python -m pytest \
  tests/test_cor_offline_and_suite.py \
  tests/test_cor_migrate_pq.py \
  tests/test_cor_migrate_recover.py \
  tests/test_cor_cli_pq.py \
  tests/test_cor_persist_session.py \
  tests/test_cor_08_pq_cutover.py -q
```

Result: **43 passed** (6 subtests), recorded against worktree checkout of this branch.

Concrete fix on this branch: WS malformed/duplicate-key frames now `close(1008)` instead of hanging; `/register`, `/identity/migrate-pq`, `/inbox`, `/inbox/ack` use `strict_json_loads` like `/send`.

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

An ADR / experimental harness / green CI / closed issue alone is **not** Complete.

## Honest reassessment of M00–M15

| Milestone | Honest status | Evidence / gap |
|---|---|---|
| M00–M02 | **Complete** | PR #10 |
| M03–M05 | **Complete** | PR #11/#13/#16/#17 |
| M06–M07 | **Mostly complete** | COR-07/08 verified on foundations branch; CLI live-uvicorn soak still open |
| M08 groups | **Partial** | Epochs + membership pending; content fan-out durability expanding → COR-10 |
| M09 XFTP | **Partial** | v2 AAD; persistent restart-resume incomplete → COR-11 |
| M10 FS/PCS | **Designed + feasibility** | Not operational → COR-12/#13 (AGPL + review blockers) |
| M11 voice media | **Partial** | PQ signaling; DTLS-SRTP media → COR-14 |
| M12 hybrid TLS | **Inventory only** | App negotiation unverified → COR-15 |
| M13–M15 | **Partial** | COR-18–20 |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | **Verified** (closure-ready) | Taxonomy + traceability refreshed on foundations branch; GitHub issue sync still manual |
| COR-01 | #34 | **Verified** (closure-ready w/ residual) | Strict JSON on send/register/migrate/inbox/ack + WS close; XFTP `/xftp/create` still pydantic |
| COR-02 | #35 | **Complete** (closure-ready) | Relay suite ∩ identity policy + cutover tests |
| COR-03 | #36 | **Complete** (closure-ready) | Durable open window + inbox TTL purge tested; `created_at=0` stamp is operator path |
| COR-04 | #37 | in_progress | Outbox finalize lifecycle + GUI retry/cancel; blob-key stability |
| COR-05 | #38 | in_progress | PQ rotation lifecycle / confirm UX incomplete |
| COR-06 | #39 | **Verified** (closure-ready w/ soak gap) | Migrate API + pending-key restart reuse evidenced; production soak open |
| COR-07 | #40 | **Verified** (closure-ready w/ soak gap) | CLI shared `pq_client` roundtrip + no classical keygen default; live CLI soak open |
| COR-08 | #41 | **Complete** | PR #59 dual-flag; PR #64 edu roots |
| COR-09 | #42 | **Verified** (closure-ready w/ bench gap) | Warm session persist + smoke bench notes; state-growth benches pending |
| COR-10 | #43 | in_progress | Persist-before-fan-out + membership revalidation on retry |
| COR-11 | #44 | in_progress | Separate workstream branch |
| COR-12–13 | #45–#46 | blocked/design | #45 reopened; licensing + review blockers remain |
| COR-14 | #47 | blocked/design | No PQ media |
| COR-15 | #48 | designed | Reprobe 2026-12-04: py ssl OpenSSL 3.0.11; cryptography OpenSSL 4.1.1; CLI LibreSSL 3.3.6; no X25519MLKEM768 in CLI listing; app negotiation still unverified |
| COR-16–20 | #49–#53 | pending | E2E benches, capacity, release |

## Exact next action

1. Merge foundations branch when reviewed; close #35/#36 (and optionally #33/#34/#39/#40/#42 after owner accepts residuals).
2. COR-11 transfer-scale benches + relay crash-injection matrix; frontend download resume UX (other stream).
3. COR-15: isolated OpenSSL≥3.5 / Caddy staging with verified X25519MLKEM768 application paths.
4. Owner: license file + AGPL decision (`docs/LICENSING_DECISION_PACKAGE.md`); refresh `gh` token if API write fails.

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46. Do **not** auto-close COR issues from this stream without owner confirmation.
