# Consolidation inventory (2026-12-06)

## Combined candidate

- Branch: `pqc/consolidation`
- Tip: `f764616` (docs after `273e89f` verified suite)
- Previous main: `6b364f5608bff374cdbfbb99c5b69199435a4bc5`
- Remote: pushed to `origin/pqc/consolidation`
- PR: blocked — `gh` keyring token invalid (`gh auth login -h github.com`)
- Open PR URL (create after auth): https://github.com/sathvikgajula/hybrid_messaging_system/pull/new/pqc/consolidation

## Integrated verification

```bash
.venv-pqc/bin/python -m pytest tests/ -q --tb=line
```

Result on `273e89f`: **293 passed**, 2 warnings, **6 subtests passed** (~108s).  
`node --check ui/app.js`: OK.

Combined-tree correction: live CLI tests updated for menu Exit=`5` after Rotate option.

## Active stream dispositions

| Branch | Tip | Disposition |
|---|---|---|
| `pqc/cor-11-upload-relay-publication` | `07d667d` | Merged into consolidation (base) |
| `pqc/cor-foundations-acceptance` | `67e1bb1` | Merged; kept capped strict JSON over rotation’s uncapped body read |
| `pqc/cor-05-pq-rotation` | `e111897` | Merged; outbox preserve retained |
| `pqc/cor-15-hybrid-tls` | `ad7594c` | Merged (staging/scripts; no prod deploy keys) |
| `pqc/cor-14-media-capability` | `e1fc5fb` | Merged (capability harness only) |
| `pqc/cor-16-17-app-benchmarks` | `7c9897e` | Merged (harness + evidence JSON) |

## Historical `pqc/*` branches

Most tips are **ancestors of main** (already squash/merged historically) or **ancestors of consolidation**.  
Exception noted: `pqc/issue-43-group-membership-epoch` tip `ff27ede` is a CI retrigger commit; membership feature content already on main via later PRs. Safe to delete **after** consolidation reaches main.

## Worktrees (not removed yet)

Removal deferred until consolidation is on remote `main` (owner auth blocker). Current registered worktrees remain under the parent course directory.

## Cleanup blockers

1. Owner: `gh auth login -h github.com`
2. Open PR for `pqc/consolidation` → CI → merge to main
3. Then: remove extra worktrees, delete obsolete local/remote `pqc/*` branches, close closure-ready issues with evidence

## Final gate status (updated)

- Tip: `0323c69` (`0323c69c70bc5ae1886016e923f7c84391156ab1`)
- Suite on this tip: see latest pytest run (expected 293+ passed after httpx test hygiene).
- Remaining starlette/anyio BlockingPortal warning: upstream TestClient typing alias; not a Sealed security defect.
- **Blocked on owner:** `gh auth login -h github.com` (CLI keyring + embedded GH_TOKEN invalid; API Forbidden).
- Primary dir `hybrid_messaging_system` remains filesystem-locked for agent writes (reset/sync deferred); foundations WT holds clean consolidation checkout.
- Do not delete worktrees/branches until consolidation is on remote main.
