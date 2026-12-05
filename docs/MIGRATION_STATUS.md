# Migration status

**Last updated:** 2026-12-05  
**Main (verified):** `a85e72e` (PR [#64](https://github.com/sathvikgajula/hybrid_messaging_system/pull/64) educational path isolation)  
**Active branch:** `pqc/cor-11-xftp-atomic-progress`  
**Prior:** PR [#63](https://github.com/sathvikgajula/hybrid_messaging_system/pull/63) blob/outbox/XFTP; PR [#64](https://github.com/sathvikgajula/hybrid_messaging_system/pull/64) edu roots  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI:** Prefer `env -u GH_TOKEN` + unsandboxed shell.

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
| M06–M07 | **Mostly complete** | COR-07/08 on main; CLI soak / parity still open |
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
| COR-00 | #33 | in_progress | Status/traceability refresh |
| COR-01–03 | #34–#36 | in_progress | Acceptance evidence still expanding |
| COR-04 | #37 | in_progress | Outbox finalize lifecycle + GUI retry/cancel; blob-key stability |
| COR-05–07 | #38–#40 | in_progress | PQ rotation lifecycle / CLI parity incomplete |
| COR-08 | #41 | **Complete** / hardening | PR #59 dual-flag; PR #63+ `SEALED_EDU_ROOT` resolved-path isolation |
| COR-09 | #42 | in_progress | Warm persist; state-growth benches pending |
| COR-10 | #43 | in_progress | Persist-before-fan-out + membership revalidation on retry |
| COR-11 | #44 | in_progress | Atomic chunk commit + completed manifest + streaming rebind; download resume still open |
| COR-12–13 | #45–#46 | blocked/design | #45 reopened; licensing + review blockers remain |
| COR-14 | #47 | blocked/design | No PQ media |
| COR-15 | #48 | designed | TLS probe inventory; negotiation unverified |
| COR-16 | #49 | Implemented+Benchmarked (partial) | Branch `pqc/cor-16-17-app-benchmarks`: real relay harness `scripts/app_bench_cor16.py`; evidence `docs/APP_BENCH_COR16.md` + `docs/evidence/app_bench_cor16_latest.json` (online n=30, offline n=20, fan-out 2/4, ws:// n=15, XFTP 4MiB+1 + 10MiB); **not** Complete — 100MiB–4GiB / WSS / multi-host open |
| COR-17 | #50 | Implemented+Benchmarked (partial) | Outbox warm-persist growth 1→64 in same harness; peak RSS + payload-byte counters recorded; capacity/optimization/soak still open |
| COR-18–20 | #51–#53 | pending | Adversarial, packaging, final gate |

## Exact next action

1. Land atomic XFTP progress / manifest / streaming-rebind / group-child auth branch → CI → merge.
2. COR-11 download-side persistent resume + transfer-scale benches.
3. COR-15 isolated PQ-capable Python TLS + actual hybrid handshake evidence.
4. Owner: license file + AGPL decision (`docs/LICENSING_DECISION_PACKAGE.md`).

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46.
