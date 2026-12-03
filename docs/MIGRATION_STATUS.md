# Migration status

**Last updated:** 2026-12-03  
**Main:** `b7ff9c8` (merge PR #30)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M00–M15 roadmap complete** at the shipped operational-doc/test level for this repository (PR #10–#17, #21–#23, #29, #30; issues #24–#28 closed).

## Merged on main

PR #10–#17 (through M07), #21–#23 (M08–M10 + docs), #29 (opened #24–#28), **#30** (M11–M15 closeout: ADRs 0006/0007, `test_pq_adversarial.py`, runbook, benchmark/compatibility notes).

## Out of scope / not implemented (honest)

- **Forward secrecy / PCS ratchet** — design spike only (M10); not in message path.
- **SFrame / PQ media encryption** — ADR 0006 documents signaling; no PQ media layer.
- **Live hybrid TLS deploy** — ADR 0007 documents Caddy/options; repo does not ship enabled hybrid TLS in production configs.

## Exact next action

No open PQC migration milestones in `docs/BACKLOG.md`. Follow-ups are product/ops (enable hybrid TLS in deploy, implement FS/PCS or SFrame only with explicit authorization and new ADRs).

## Agent note

Parent Cursor Shell is sandboxed for `api.github.com`. Use `required_permissions: ["all"]` with `unset GH_TOKEN`, or a subagent that does, for `gh`.