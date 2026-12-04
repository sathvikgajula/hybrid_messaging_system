# Migration status

**Last updated:** 2026-12-03  
**Main:** `e5e9d78` (PR [#59](https://github.com/sathvikgajula/hybrid_messaging_system/pull/59) COR-08 merged; issue [#41](https://github.com/sathvikgajula/hybrid_messaging_system/issues/41) closed)  
**Active branch:** `pqc/cor-12-session-eval`  
**Prior integrate tip:** PR [#58](https://github.com/sathvikgajula/hybrid_messaging_system/pull/58) / `90ee85b`  

**Remote:** `https://github.com/sathvikgajula/hybrid_messaging_system.git`  
**Corrective milestone:** [Corrective PQ migration (COR)](https://github.com/sathvikgajula/hybrid_messaging_system/milestone/17) (#33–#53)  
**GitHub CLI:** Prefer `env -u GH_TOKEN` + unsandboxed shell; if keyring invalid, continue local push and queue PR/issue sync.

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

An ADR is not an implementation. A merged PR / closed issue is not proof that milestone objectives are met.

## Honest reassessment of M00–M15

Prior docs marked M00–M15 “complete.” Reality:

| Milestone | Honest status | Evidence / gap |
|---|---|---|
| M00–M02 | **Complete** (audit, classical remediations, library ADR) | PR #10 |
| M03–M05 | **Complete** (crypto backend, envelope, identities, PQ auth) | PR #11/#13/#16/#17 |
| M06–M07 | **Mostly complete** (bounds, GUI/CLI PQ) | COR-07 CLI PQ path integrated; COR-08 cutover on PR #59 |
| M08 groups | **Partial** | Pairwise fan-out exists; security/scalability incomplete → COR-10 |
| M09 XFTP | **Partial** | PQ file-key in envelope tested; full transfer/security incomplete → COR-11 |
| M10 FS/PCS | **Designed only** | ADR/spike; not in message path → COR-12/#13 |
| M11 voice media | **Partial** | PQ signaling; **no** PQ media → COR-14 |
| M12 hybrid TLS | **Designed only** | ADR 0007; not verified deployed → COR-15 |
| M13 security verify | **Partial** | Adversarial unit tests; fuzz/review incomplete → COR-18 |
| M14 performance | **Partial** | Microbenchmarks only; no E2E app harness → COR-16/#17 |
| M15 release | **Partial** | Docs/runbook; account migration + packaging incomplete → COR-06/#19/#20 |

**Do not claim “migration complete” or production-ready PQ while COR-12–15 and COR-16–20 remain unmet (COR-08 complete on main).**

## Corrective work (COR → GitHub)

| COR | Issue | Status | Notes |
|---|---|---|---|
| COR-00 | #33 | in_progress | This status + traceability (PR #54) |
| COR-01 | #34 | in_progress | Strict JSON + type checks; HTTP/WS ingress |
| COR-02 | #35 | in_progress | Relay rejects PQ↔classical send mismatch |
| COR-03 | #36 | in_progress | Separate `MESSAGE_MAX_AGE` from `AUTH_WINDOW` |
| COR-04 | #37 | in_progress | Store-before-WS + atomic accept + status-gated ack + inbox page (harden) |
| COR-05 | #38 | in_progress | `confirm_key` pins reviewed bundle (no re-fetch) |
| COR-06 | #39 | in_progress | Persist-pending PQ keys before remote migrate (GUI/CLI harden) |
| COR-07 | #40 | in_progress | Networked CLI uses `pq_client`; ack gating aligned |
| COR-08 | #41 | **Complete** | Merged PR #59 (`e5e9d78`); messaging cutover + tests + CI |
| COR-09 | #42 | in_progress | Session-cached PBKDF2 for routine `_persist` |
| COR-10 | #43 | in_progress | Epoch + durable pending membership fan-out / retry |
| COR-11 | #44 | in_progress | AAD + client ciphertext retain + `xftp_suite` v2 + 429 retry |
| COR-12–13 | #45–#46 | designed + feasibility | Eval in `docs/SESSION_LIBRARY_EVAL.md`; isolated harness; **not** operational |
| COR-14 | #47 | blocked/design | No PQ media path |
| COR-15 | #48 | designed | Staging/prod activation pending |
| COR-16–20 | #49–#53 | pending | E2E benches, hardening, release |

## Integration checkpoint (branch `pqc/premerge-harden-54-57`)

Base: `ad6e472` + P0/P1 corrections below. Full pytest: **179 passed**. Smoke: [`docs/SMOKE_BENCH_CHECKPOINT.md`](SMOKE_BENCH_CHECKPOINT.md).

### Checkpoint findings disposition

| Finding | Status |
|---|---|
| Relay-supplied fingerprint trusted (CLI/migrate) | **Corrected** — `validate_relay_identity_response`; local derivation only |
| Reject-cache poisoning / seen-before-auth | **Corrected** — content-digest rejects; seen only after open |
| `_send_envelope` treated local WS send as accept | **Corrected** — HTTP `/send` durable accept |
| Overlapping inbox drains / account switch | **Corrected** — single-flight lock + `_session_gen` |
| WS auth checked only before `receive` | **Corrected** — recheck after frame + before deliver |
| Global rate timestamp cap on new buckets only | **Corrected** — running total on every insert |
| Idempotent retry blocked at replay/inbox saturation | **Corrected** — lookup prior accept first |
| `fetch_messages(consume=True)` wiped inbox | **Corrected** — deletes returned page ids only |
| Legacy `created_at=0` silent expiry | **Policy** — never expire; optional `stamp_unknown_created_at` |
| Stale reinvite cleared `left` | **Corrected** — require newer membership epoch |
| Group XFTP missing epoch bind | **Corrected** |
| XFTP push retry after exhausted put | **Corrected** — safe abort; fresh transfer required |
| Persist fail left chat mutated / duplicate on redelivery | **Corrected** — snapshot rollback before ack |
| HTTP send regenerated envelope after lost response | **Corrected** — sealed `pending_outbox` / op_key retry |
| Group restart without real keyfile | **Corrected** — encrypted reload + retry test |
| Smoke metric overclaim | **Corrected** — honest labels + warm persist sample |
| COR-08 / COR-12–20 | **Still open** (mandatory for final acceptance) |
| COR-10 scale / COR-11 restart-resume / COR-16 full benches | **Still open** (nonblocking for this integrate) |

**Tests (COR-08 follow-up, local):** `.venv-pqc/bin/python -m pytest tests/ -q --tb=line` → **200 passed**.

### COR-08 cutover (PR #59 follow-up)

| Control | Production default | Educational override |
|---|---|---|
| New account suite | `sealed-pq-v1` | `SEALED_ALLOW_CLASSICAL_SIGNUP=1` (+ optional `SEALED_DEFAULT_SUITE=rsa`) |
| HTTP `/register` classical | rejected | `SEALED_ALLOW_CLASSICAL_REGISTER=1` |
| Classical↔classical send (HTTP/WS) | **403 migrate-required** | `SEALED_ALLOW_CLASSICAL_MESSAGING=1` (isolated educational relay only) |
| Mixed-suite send | rejected (COR-02) | n/a |
| Classical migrate / inbox / historical open | allowed | n/a |

Signup/register allows do **not** authorize ordinary messaging. Deploy scripts (`deploy/run-relay.sh`, compose) do not set classical allows.

### Pending outbox limitations (track under COR-04 / COR-10 / COR-16/17)

- Persist-fail before network submit still needs durable-before-transmit audit.
- FIFO eviction of unresolved ops is unacceptable; prefer bounded admission + explicit cancel/recover.
- Manual retry must reuse the original accepted/ambiguous operation id.
- Group fan-out partial failure + pending envelopes across migrate/key rotation.
- Whole-state snapshot / encrypted persistence cost under growth (bench with COR-16).

## Requirements traceability (summary)

See [`docs/REQUIREMENTS_TRACEABILITY.md`](REQUIREMENTS_TRACEABILITY.md).

## Exact next action

1. Verify main CI green after COR-08 merge `e5e9d78`.
2. Owner decision: AGPL acceptability + expert review path for SPQR/Triple Ratchet composition (COR-12/13 remain open).
3. Continue COR-10/11/14–20 with scoped PRs (do not block on session library).

## Agent note

Use unsandboxed `env -u GH_TOKEN gh …` when keyring credentials are valid.
