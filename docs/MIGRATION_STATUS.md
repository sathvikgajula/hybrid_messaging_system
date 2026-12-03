# Migration status

**Last updated:** 2026-12-03  
**main tip:** `b65d2ad` (PR #16 / M05-01)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Verdict

Core PQ path through **M07** is implemented and **pushed** on stacked branches. Further safe progress is **blocked** on opening/landing GitHub PRs: the agent sandbox denies `api.github.com` (CONNECT 403), so `gh pr create` / issue sync cannot run. `git push` to `github.com` works.

## Stacked branches (open these as PRs)

| Order | Branch | Tip | Closes / covers |
|---|---|---|---|
| 1 | `pqc/issue-15-pq-relay-auth` | `ca7e21c` | #15 M05-02 PQ relay auth |
| 2 | `pqc/issue-m06-relay-bounds` | `4bc0389` | M06-01 DoS wire bounds |
| 3 | `pqc/issue-m07-gui-pq-activation` | `43e3f0e` | M07-01 GUI PQ default + fan-out microbench notes |

**Preferred:** one PR from `pqc/issue-m07-gui-pq-activation` → `main` (includes #15+#06+#07), or three sequential PRs.

Compare links:

- https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-15-pq-relay-auth?expand=1
- https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-m06-relay-bounds?expand=1
- https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-m07-gui-pq-activation?expand=1

## Merged on main

PR #10, #11, #13, #16 (through M05-01).

## Remaining after PRs land

M08 formalize fan-out gates · M09 XFTP PQ · M10 FS/PCS · M11–M15 (voice, TLS, verification, perf, release).

## Unblock checklist

1. `gh auth login -h github.com` (keyring token currently invalid for API).
2. Grant agent shell `full_network` / `all` (sandbox currently strips elevated network).
3. Open/merge PRs; confirm CI green; do not bypass reviews.
