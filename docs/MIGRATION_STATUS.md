# Migration status

**Last updated:** 2026-12-04  
**Main (verified):** `6b364f5` (PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65) atomic XFTP progress / rebind / group-child auth)  
**Active branch (this worktree):** `pqc/cor-15-hybrid-tls` — hybrid TLS staging harness  
**Also in flight:** `pqc/cor-11-upload-relay-publication` (XFTP / download resume)  
**Prior:** PR [#63](https://github.com/sathvikgajula/hybrid_messaging_system/pull/63) blob/outbox/XFTP; PR [#64](https://github.com/sathvikgajula/hybrid_messaging_system/pull/64) edu roots; PR [#65](https://github.com/sathvikgajula/hybrid_messaging_system/pull/65) atomic commits  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI:** Prefer `env -u GH_TOKEN` + unsandboxed shell.  
**Blocker:** `gh` keyring token invalid (cannot open PR via API).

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
| M12 hybrid TLS | **Staging + app HTTPS/WSS paths** | Caddy↔OpenSSL≥3.5 + `.venv-cor15-app` hybrid preferred/required profiles + real app paths (register→XFTP/WSS); stock py3.12 classical → COR-15 |
| M13–M15 | **Partial** | COR-18–20 |

**Do not claim migration complete or production-ready PQ while COR-12–15 and COR-16–20 remain unmet.**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | in_progress | Status/traceability refresh |
| COR-01–03 | #34–#36 | in_progress | Acceptance evidence still expanding |
| COR-04 | #37 | in_progress | Outbox finalize lifecycle + GUI retry/cancel; blob-key stability |
| COR-05–07 | #38–#40 | in_progress | PQ rotation lifecycle / CLI parity incomplete |
| COR-08 | #41 | **Complete** / hardening | PR #59 dual-flag; PR #64 edu roots; lazy DB init + validate-before-mutate (branch) |
| COR-09 | #42 | in_progress | Warm persist; state-growth benches pending |
| COR-10 | #43 | in_progress | Persist-before-fan-out + membership revalidation on retry |
| COR-11 | #44 | in_progress | Persist-after-accept recovery, restore validation, group pub preserve, relay orphan immutability, rebind bounds; durable download resume + exclusive partials (branch); scale benches still open |
| COR-12–13 | #45–#46 | blocked/design | #45 reopened; licensing + review blockers remain |
| COR-14 | #47 | blocked/design | No PQ media |
| COR-15 | #48 | implemented/tested (staging HTTPS/WSS + profiles); **not Complete** | Loopback Caddy reverse-proxies isolated edu relay; preferred (`x25519mlkem768 x25519`) + required (`x25519mlkem768` only, classical rejected). App `.venv-cor15-app` exercises register/keys/send/inbox/ack/WSS live+reconnect/XFTP with hybrid-forced `OPENSSL_CONF`; cert verify ON. Transport report: TLS1.3 / X25519MLKEM768 / AES-GCM / ecdsa-with-SHA256 / classical certs + app ML-DSA. Blockers for Complete: stock GUI OpenSSL 3.0.11; Docker optional absent; prod Caddyfile unchanged. See `docs/COR15_TLS_STATUS.md`. |
| COR-16–20 | #49–#53 | pending | E2E benches, capacity, release |

## Exact next action

1. Open/merge PR for `pqc/cor-11-upload-relay-publication` (gh auth currently invalid).
2. COR-11 transfer-scale benches + relay crash-injection matrix; frontend download resume UX.
3. COR-15 follow-up (#48 not Complete): owner decision on default GUI/CLI → COR-15 app interpreter (or OpenSSL ≥3.5); optional Docker packaging; production Caddy hybrid-preferred/required promotion only with owner auth. See `docs/COR15_TLS_STATUS.md`.
4. Owner: license file + AGPL decision (`docs/LICENSING_DECISION_PACKAGE.md`); refresh `gh` token.

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid. Avoid auto-closing keywords on research PRs for #45/#46.
