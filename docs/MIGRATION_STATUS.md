# Migration status

**Last updated:** 2026-12-03  
**main tip:** `ae71e2b` (PR #22)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M11+** (voice/media, TLS, verification, packaging).

## Merged on main

PR #10–#17 (through M07), **#21** (opened #18–#20), **#22** (M08–M10: `benchmark_pq.py` fan-out gates, sealed-pq-v1 XFTP offer tests, ADR 0005 FS/PCS).

## Open issues (M11–M15)

| ID | GitHub |
|---|---|
| PQC-M11-01 | [#24](https://github.com/sathvikgajula/hybrid_messaging_system/issues/24) |
| PQC-M12-01 | [#25](https://github.com/sathvikgajula/hybrid_messaging_system/issues/25) |
| PQC-M13-01 | [#26](https://github.com/sathvikgajula/hybrid_messaging_system/issues/26) |
| PQC-M14-01 | [#27](https://github.com/sathvikgajula/hybrid_messaging_system/issues/27) |
| PQC-M15-01 | [#28](https://github.com/sathvikgajula/hybrid_messaging_system/issues/28) |

## Exact next action

1. Pick next **ready** backlog item from M11+ in `docs/BACKLOG.md` (e.g. #24 voice/media docs).
2. Work on `pqc/issue-<id>-slug` branch; open PR when ready.

## Agent note

Parent Cursor Shell is sandboxed for `api.github.com`. Use `required_permissions: ["all"]` with `unset GH_TOKEN`, or a subagent that does, for `gh`.