# Migration status

**Last updated:** 2026-12-03  
**main tip (local):** `b65d2ad` (PR #16 / M05-01 merged)  
**Working branch:** `pqc/issue-15-pq-relay-auth`  
**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`

## Current stage

**M05 — Identity & trust** (M05-02 PQ relay auth in progress)

## Current issue

| Field | Value |
|---|---|
| ID | `PQC-M05-02` |
| GitHub | https://github.com/sathvikgajula/hybrid_messaging_system/issues/15 |
| Branch | `pqc/issue-15-pq-relay-auth` |
| PR | *blocked — `gh` token invalid; local implementation complete, awaiting auth to open PR* |
| Status | local complete / remote sync blocked |

## Merged (verified on main)

- PR #10 — M00–M02 remediations (closes #1–#8)
- PR #11 — M03 crypto_backend (closes #9)
- PR #13 — M04 sealed-pq-v1 envelope (closes #12)
- PR #16 — M05-01 PQ identity bundles (closes #14)

## Exact next action

1. Re-authenticate `gh` (`gh auth login -h github.com`) — current keyring token is invalid.
2. Push `pqc/issue-15-pq-relay-auth`, open PR closing #15, wait for CI green + review.
3. Then M06 relay/DoS bounds for larger PQ material and/or M07 GUI PQ activation (no silent downgrade).

## Local evidence for #15 (this branch)

- `pq_auth.py` — ML-DSA purpose-bound auth (`sealed-pq-auth-v1`, context `auth/<purpose>`)
- `server.py` — dual-path register/keys/auth/send/WS; suite selected by stored identity
- `pq_envelope.verify_send_envelope` — relay-side ML-DSA without decapsulation
- Tests: `tests/test_pq_auth.py` (6), `tests/test_pq_relay.py` (7); classical `TestServerAuth` (10) still pass
- CI workflow runs the new modules

## Notes

- Production **GUI** messaging still classical RSA (hardened) until M07.
- Relay now accepts PQ registrations and PQ envelopes when identity is PQ.
- Do not claim full PQ operational messenger until GUI + packaging activation land.
- **GitHub blocker:** `gh auth status` reports invalid keyring/`GH_TOKEN` (2026-12-03). Git `ls-remote` to origin still works.
