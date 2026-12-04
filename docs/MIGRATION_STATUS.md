# Migration status

**Last updated:** 2026-12-04  
**Main (verified):** `6b364f5` (PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65))  
**Integration candidate (A):** `pqc/cor-11-upload-relay-publication` @ `a1957e5` (process-crash + padded final + 10MiB local) — https://github.com/sathvikgajula/hybrid_messaging_system/pull/new/pqc/cor-11-upload-relay-publication  
**Parallel candidates (not yet merged to main):**  
- B foundations: `pqc/cor-foundations-acceptance` @ `67e1bb1`  
- D TLS: `pqc/cor-15-hybrid-tls` @ `ad7594c` (full HTTPS/WSS staging paths)  
- COR-05 rotation: `pqc/cor-05-pq-rotation` @ `e111897`  
- E media: `pqc/cor-14-media-capability` @ `e1fc5fb` (Chrome encoded-transform probes; no PQ media)  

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
| M09 XFTP | **Partial** | v2 AAD; persistent restart-resume incomplete → COR-11 |
| M10 FS/PCS | **Designed + feasibility** | Not operational → COR-12/#13 (AGPL + review blockers) |
| M11 voice media | **Partial** | PQ signaling; DTLS-SRTP media; COR-14 capability harness @ `e1fc5fb` (not PQ media) |
| M12 hybrid TLS | **Staging + isolated app venv** | `a7c2a52`: Caddy loopback + `.venv-cor15-app` (OpenSSL 3.6.2) hybrid HTTPS register/send; stock GUI still OpenSSL 3.0.11 → COR-15 |
| M13–M15 | **Partial** | COR-18–20 |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | Verified (closure-ready) | Foundations branch evidence; GitHub sync pending auth |
| COR-01 | #34 | Verified | Foundations: strict JSON on more ingress; `/xftp/create` still pydantic |
| COR-02 | #35 | **Complete** (closure-ready) | Foundations branch — close when merged + auth |
| COR-03 | #36 | **Complete** (closure-ready) | Foundations branch — close when merged + auth |
| COR-04 | #37 | in_progress | Outbox finalize / ambiguous cancel semantics on COR-11 branch |
| COR-05 | #38 | Implemented+Tested | `e111897`: scope/persistence/history/UX slice; keep #38 open until full acceptance |
| COR-06 | #39 | Verified | Foundations; production soak residual |
| COR-07 | #40 | Verified | Foundations; live CLI/GUI soak residual |
| COR-08 | #41 | **Complete** | Preserve; edu init ordering on COR-11 candidate |
| COR-09 | #42 | Verified | Foundations; state-growth benches → COR-17 |
| COR-10 | #43 | in_progress | Group durability / scale |
| COR-11 | #44 | Implemented+Tested (partial) | Process-crash recovery + padded final commit + 10MiB local (~1.1s up / ~0.2s down); max-size/1GiB + PR/CI still open |
| COR-12–13 | #45–#46 | blocked/design | Licensing + independent review |
| COR-14 | #47 | in_progress (not Complete) | `e1fc5fb`: Chrome headless RTC/encoded-transform pass; WKWebView manual; DTLS-SRTP classical; no SFrame/PQ media |
| COR-15 | #48 | Implemented+Tested (partial) | `ad7594c`: staging + app HTTPS/WSS paths; stock packaged client TLS + prod Caddy still open |
| COR-16–20 | #49–#53 | pending | E2E benches, capacity, release |

## Exact next action

1. Owner: `gh auth login -h github.com`, then open PRs (COR-11 → foundations → COR-05 → COR-15) and close #35/#36 when foundations lands.
2. Merge COR-11 candidate after CI; keep #44 open for max-size/1GiB + full app-path benches.
3. COR-15: adopt `.venv-cor15-app` (or equivalent) as supported client TLS runtime; WSS + prod ingress still open (`./scripts/run_tls_staging_harness.sh`).
4. Owner: license/AGPL decision for COR-12/13.

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46.
