# Migration status

**Last updated:** 2026-12-03  
**main tip (local):** `b65d2ad` (PR #16 / M05-01 merged)  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M06 — Relay / API / DB** (DoS bounds for PQ wire sizes), after completing M05-02 locally.

## Active branches

| Branch | Purpose | Remote | PR |
|---|---|---|---|
| `pqc/issue-15-pq-relay-auth` @ `ca7e21c` | M05-02 PQ relay auth (#15) | **pushed** | **Blocked** — agent sandbox proxies deny `api.github.com` / `gh`; open manually: https://github.com/sathvikgajula/hybrid_messaging_system/compare/main...pqc/issue-15-pq-relay-auth?expand=1 |
| `pqc/issue-m06-relay-bounds` (from #15 tip) | M06-01 wire-size caps | not pushed yet | depends on #15 landing or stacked PR |

## Merged (verified on main)

- PR #10 — M00–M02 remediations (closes #1–#8)
- PR #11 — M03 crypto_backend (closes #9)
- PR #13 — M04 sealed-pq-v1 envelope (closes #12)
- PR #16 — M05-01 PQ identity bundles (closes #14)

## Exact next action

1. **Human/approval:** open PR for `pqc/issue-15-pq-relay-auth` (compare link above) or grant sandbox `full_network`/`all` so `gh pr create` can reach `api.github.com`. Also refresh `gh auth login` if keyring token stays invalid.
2. Land #15 when CI green.
3. Push/open PR for `pqc/issue-m06-relay-bounds` (auth signature ≤8192, identity JSON ≤32KiB, WS checks).
4. Then M07 GUI PQ activation (no silent downgrade).

## Local evidence

### #15 / M05-02 (`ca7e21c`)

- `pq_auth.py`, dual-path `server.py`, `verify_send_envelope`, tests `test_pq_auth` + `test_pq_relay`
- Classical `TestServerAuth` still passes

### M06-01 (this branch)

- Measured: PQ auth sig b64 ≈4412; bundle JSON ≈8.7 KiB; text envelope ≈6.1 KiB
- Caps: `MAX_AUTH_SIGNATURE_B64=8192`, `MAX_PUBLIC_KEYS_JSON=32768`; WS auth length checks
- Tests: `tests/test_relay_bounds.py`

## Blockers

- **GitHub API from agent shell:** CONNECT tunnel to `api.github.com` → 403 (sandbox allowlist). `git push`/`ls-remote` to `github.com` works.
- **`gh` keyring token:** reported invalid; git credential PAT still pushes.
- **Computer Use / Accessibility:** needed for GUI PR creation; not enabled.
