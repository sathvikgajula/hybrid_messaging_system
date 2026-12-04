# Migration status

**Last updated:** 2026-12-04  
**Main (verified):** `6b364f5` (PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65))  
**Integration candidate (A):** `pqc/cor-11-upload-relay-publication` @ `271b5cf` (process-crash + padded final + 10MiB local) — https://github.com/sathvikgajula/hybrid_messaging_system/pull/new/pqc/cor-11-upload-relay-publication  
**Parallel candidates (not yet merged to main):**  
- B foundations: `pqc/cor-foundations-acceptance` @ `67e1bb1` (`24ec0aa` evidence)  
- COR-05 rotation: `pqc/cor-05-pq-rotation` @ `e111897` (`65816d5` impl)  
- D TLS: `pqc/cor-15-hybrid-tls` @ `ad7594c` (HTTPS/WSS + hybrid-required profile)  
- E media: `pqc/cor-14-media-capability` @ `e1fc5fb` (capability harness; no PQ media)  
- F benches: `pqc/cor-16-17-app-benchmarks` @ `b2d050a` (app bench + COR-04/10 hooks)  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**Blocker:** `gh` keyring token invalid — cannot open/merge PRs or close issues via API until `gh auth login -h github.com`.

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
| M09 XFTP | **Partial** | COR-11 candidate has resume/crash/padded recovery; max-size still open → #44 |
| M10 FS/PCS | **Designed + feasibility** | Not operational → COR-12/#13 (AGPL + review blockers) |
| M11 voice media | **Partial** | PQ signaling; DTLS-SRTP media; COR-14 capability harness @ `e1fc5fb` (not PQ media) |
| M12 hybrid TLS | **Staging + app HTTPS/WSS** | `ad7594c`: hybrid preferred/required via `.venv-cor15-app`; stock GUI OpenSSL 3.0.11 → #48 |
| M13–M15 | **Partial** | COR-16 harness started; COR-18–20 open |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | Verified (closure-ready) | Foundations; GH sync pending auth |
| COR-01 | #34 | **Complete** (closure-ready) | Foundations `24ec0aa`: `/xftp/create` + `/ice` on strict JSON; GH close pending |
| COR-02 | #35 | **Complete** (closure-ready) | Foundations — close when merged + auth |
| COR-03 | #36 | **Complete** (closure-ready) | Foundations — close when merged + auth |
| COR-04 | #37 | in_progress | COR-11 cancel/outbox + bench `cor04_10_recovery_hooks` |
| COR-05 | #38 | Implemented+Tested | `65816d5`/`e111897`: scope/history/persist/UX; keep #38 open |
| COR-06 | #39 | Verified | Foundations live CLI migrate; soak residual |
| COR-07 | #40 | Verified | Foundations live CLI register/send/inbox; soak residual |
| COR-08 | #41 | **Complete** | Preserve |
| COR-09 | #42 | Verified | Foundations; growth benches → COR-17 |
| COR-10 | #43 | in_progress | Group durability / scale; recovery hooks scaffolded |
| COR-11 | #44 | Implemented+Tested (partial) | `271b5cf`: crash/padded/10MiB; max-size + CI/PR open |
| COR-12–13 | #45–#46 | blocked/design | Licensing + independent review |
| COR-14 | #47 | in_progress (not Complete) | `e1fc5fb` capability harness; no PQ media |
| COR-15 | #48 | Implemented+Tested (partial) | `ad7594c` HTTPS/WSS hybrid; stock client + prod Caddy open |
| COR-16 | #49 | Benchmarked (partial) | `b2d050a` app bench ≤10MiB; 100MiB–4GiB / clean fan-out refresh open |
| COR-17 | #50 | in_progress | Outbox persist growth samples; capacity pending |
| COR-18–20 | #51–#53 | pending | Adversarial, packaging, final gate |

## Exact next action

1. Owner: `gh auth login -h github.com`, then open PRs COR-11 → foundations → COR-05 → COR-15 (+ follow-ons); close #34–#36 when merged.
2. Candidate CI via workflow_dispatch/PR on exact heads (`271b5cf`, `67e1bb1`, `e111897`, `ad7594c`, `b2d050a`, `e1fc5fb`).
3. Keep #44/#38/#48/#47/#49 open until remaining acceptance items complete.
4. Owner: license/AGPL decision for COR-12/13.

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46.
