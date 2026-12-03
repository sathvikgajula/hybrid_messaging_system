# Migration status

**Last updated:** 2026-12-03  
**Working branch:** `pqc/issue-24-m11-m15-closeout` @ `89792d0`  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M11–M15 closeout** — ADRs 0006/0007, adversarial tests, performance notes, migration runbook/packaging (closes #24–#28 when PR lands).

## Merged on main

PR #10–#17 (through M07), #21–#23 (M08–M10 + docs), #29 (opened #24–#28).

## Exact next action

1. Open/merge PR for `pqc/issue-24-m11-m15-closeout` closing #24–#28.
2. After merge: roadmap M00–M15 complete at shipped-doc/test level; FS/PCS and SFrame remain **not implemented** (ADRs only).

## Agent note

Parent Cursor Shell is sandboxed for `api.github.com`. Use `required_permissions: ["all"]` with `unset GH_TOKEN`, or a subagent that does, for `gh`.
