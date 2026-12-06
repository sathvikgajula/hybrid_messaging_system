# Migration status

**Last updated:** 2026-12-06  
**Main (verified):** `6b364f5` (PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65))  
**Consolidation branch:** `pqc/consolidation` @ `273e89f` (`273e89f7ce374037c33c4ba41a2256aeaf0d8905`) — pushed; PR/merge blocked on `gh auth login`

**Source tips being integrated:**

| Stream | Branch | Tip |
|---|---|---|
| XFTP / COR-11 | `pqc/cor-11-upload-relay-publication` | `07d667d` |
| Foundations | `pqc/cor-foundations-acceptance` | `67e1bb1` (`24ec0aa` evidence) |
| Rotation | `pqc/cor-05-pq-rotation` | `e111897` (`65816d5` impl) |
| Hybrid TLS | `pqc/cor-15-hybrid-tls` | `ad7594c` |
| Media | `pqc/cor-14-media-capability` | `e1fc5fb` |
| Benchmarks | `pqc/cor-16-17-app-benchmarks` | `7c9897e` |

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**Blocker:** `gh` keyring token invalid — cannot open/merge PRs or close issues via API until `gh auth login -h github.com`.

## Foundations acceptance evidence (integrated)

```bash
.venv-pqc/bin/python -m pytest \
  tests/test_cor_offline_and_suite.py \
  tests/test_cor_migrate_pq.py \
  tests/test_cor_migrate_recover.py \
  tests/test_cor_cli_pq.py \
  tests/test_cor_cli_live_relay.py \
  tests/test_cor_persist_session.py \
  tests/test_cor_08_pq_cutover.py -q
```

Prior foundations result: **49 passed** (6 subtests). Re-run required on the combined consolidation tree.

Concrete foundations work retained:

- `/xftp/create` and `/ice` use `strict_json_loads`.
- App-layer JSON body stream cap (`MAX_JSON_REQUEST_BYTES`) documented honestly (not proxy/ASGI pre-buffer prevention).
- Live uvicorn + `client_app.py` subprocess tests (`tests/test_cor_cli_live_relay.py`).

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
| M06–M07 | **Mostly complete** | COR-07 live CLI process evidenced; long production soak / GUI interop still open |
| M08 groups | **Partial** | Epochs + membership pending; content fan-out durability expanding → COR-10 |
| M09 XFTP | **Partial** | COR-11 has resume/crash/padded recovery; max-size still open → #44 |
| M10 FS/PCS | **Designed + feasibility** | Not operational → COR-12/#13 (AGPL + review blockers) |
| M11 voice media | **Partial** | PQ signaling; DTLS-SRTP media; COR-14 capability harness @ `e1fc5fb` (not PQ media) |
| M12 hybrid TLS | **Staging + app HTTPS/WSS** | `ad7594c`: hybrid preferred/required via `.venv-cor15-app`; stock GUI OpenSSL 3.0.11 → #48 |
| M13–M15 | **Partial** | COR-16 harness started; COR-18–20 open |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | Verified (closure-ready) | Foundations; GH sync pending auth |
| COR-01 | #34 | **Complete** (closure-ready) | Strict JSON including `/xftp/create` + `/ice`; GH close pending |
| COR-02 | #35 | **Complete** (closure-ready) | Close when consolidation merges + auth |
| COR-03 | #36 | **Complete** (closure-ready) | Close when consolidation merges + auth |
| COR-04 | #37 | in_progress | Outbox/cancel + recovery hooks |
| COR-05 | #38 | Implemented+Tested | Rotation scope/history/persist/UX; keep #38 open |
| COR-06 | #39 | Verified | Live CLI migrate; soak residual |
| COR-07 | #40 | Verified | Live CLI register/send/inbox; soak residual |
| COR-08 | #41 | **Complete** | Preserve |
| COR-09 | #42 | Verified | Warm persist; growth benches → COR-17 |
| COR-10 | #43 | in_progress | Group durability / scale |
| COR-11 | #44 | Implemented+Tested (partial) | Crash/padded/10MiB; max-size + CI open |
| COR-12–13 | #45–#46 | blocked/design | Licensing + independent review |
| COR-14 | #47 | in_progress (not Complete) | Capability harness; no PQ media |
| COR-15 | #48 | Implemented+Tested (partial) | HTTPS/WSS hybrid; stock client + prod Caddy open |
| COR-16 | #49 | Benchmarked (partial) | App bench ≤10MiB; larger sizes open |
| COR-17 | #50 | in_progress | Outbox persist growth; capacity pending |
| COR-18–20 | #51–#53 | pending | Adversarial, packaging, final gate |

## Exact next action

1. Finish `pqc/consolidation` merges + combined-tree verification; push and open one integration PR.
2. Owner: `gh auth login -h github.com` → merge consolidation to main, close #34–#36 when evidenced on main.
3. Keep #44/#38/#48/#47/#49/#45/#46 open until remaining acceptance complete.
4. Owner: license/AGPL decision for COR-12/13.

## Agent note

**Sequential single-workspace mode:** one primary directory, one active task, no parallel worktrees/agents. See `AGENTS.md`.

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46.
