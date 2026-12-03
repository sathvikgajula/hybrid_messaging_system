# Migration status

**Last updated:** 2026-12-03  
**main tip (local):** `b65d2ad` (PR #16 / M05-01 merged)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M07 — GUI / CLI PQ activation** (stacked on M05-02 + M06 local branches)

## Active branches (pushed unless noted)

| Branch | Tip | Purpose | PR |
|---|---|---|---|
| `pqc/issue-15-pq-relay-auth` | `ca7e21c` | M05-02 PQ relay auth (#15) | **Blocked** — open manually: https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-15-pq-relay-auth?expand=1 |
| `pqc/issue-m06-relay-bounds` | `4bc0389` | M06-01 wire-size caps | Stacked on #15; open after #15 or as stacked PR |
| `pqc/issue-m07-gui-pq-activation` | (this work) | M07-01 GUI PQ default | Stacked on M06 |

## Merged on main

- PR #10 (M00–M02), #11 (M03), #13 (M04), #16 (M05-01)

## Exact next action

1. **Unblock GitHub API** (`gh auth login` + agent `full_network`/`all`) or open PRs manually from compare links.
2. Land #15 → M06 → M07 in order (or one stacked PR from M07 tip onto main).
3. Remaining roadmap: M08 groups fan-out measure, M09 XFTP PQ, M10 FS/PCS, M11–M15.

## Blockers

- Agent sandbox CONNECT to `api.github.com` → 403 (git push to `github.com` works).
- `gh` keyring token invalid; git credential PAT pushes only.
- Computer Use for browser PR creation Auto-review–gated as out of workflow scope.

## Local evidence (M07)

- `pq_client.py` — serialize/auth/seal/open; cross-suite refuse
- `client_gui.py` — PQ signup default, dual auth/send/ingest
- Tests: `tests/test_pq_client.py`
