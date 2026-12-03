# Migration status

**Last updated:** 2026-12-03  
**main tip:** `ae71e2b` (PR #22)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M11+** (voice/media, TLS, verification, packaging).

## Merged on main

PR #10–#17 (through M07), **#21** (opened #18–#20), **#22** (M08–M10: `benchmark_pq.py` fan-out gates, sealed-pq-v1 XFTP offer tests, ADR 0005 FS/PCS).

## Exact next action

1. Pick next backlog item from M11+ in `docs/BACKLOG.md` / `docs/PQC_MIGRATION.md`.
2. Work on `pqc/issue-<id>-slug` branch; open PR when ready.

## Agent note

Parent Cursor Shell is sandboxed for `api.github.com`. Use `required_permissions: ["all"]` with `unset GH_TOKEN`, or a subagent that does, for `gh`.