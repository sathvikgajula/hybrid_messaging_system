# Local backlog (stable IDs)

Milestone 17 is the live issue inventory. See `MIGRATION_STATUS.md` for acceptance boundaries.

Status values: `pending` | `ready` | `in_progress` | `in_review` | `blocked` | `completed`

## Corrective COR (GitHub milestone #17)

Historical M00–M15 rows below remain for audit trail. **Active work is COR-00–COR-20** → issues **#33–#53**. M10–M15 “completed” entries mean design/docs/partial code only where noted in `docs/MIGRATION_STATUS.md` — not full acceptance.

| ID | GH | Title | Status | Deps |
|---|---|---|---|---|
| COR-00 | #33 | Correct migration status / acceptance taxonomy | verified (status, criteria and milestone reconciliation) | — |
| COR-01 | #34 | Strict protocol parsing / serialization | verified (strict ingress and envelope validation) | COR-00 |
| COR-02 | #35 | Relay suite + identity policy | verified (combined suite) | COR-01 |
| COR-03 | #36 | Offline delivery / freshness separation | verified (combined suite) | COR-01 |
| COR-04 | #37 | Durable replay + delivery acks | partial (restart and ack coverage) | COR-03 |
| COR-05 | #38 | Identity verification + authenticated PQ rotation | in_progress (Implemented+Tested on consolidation; not Complete) | COR-02 |
| COR-06 | #39 | Classical→PQ account migration | partial (single-account migration verified; multi-device/recovery open) | COR-05 |
| COR-07 | #40 | Networked CLI PQ | verified (network CLI); GUI parity/soak not claimed | COR-02, COR-06 |
| COR-08 | #41 | Eliminate operational classical fallback | **complete** (PR #59) | COR-06, COR-07 |
| COR-09 | #42 | Encrypted local persistence performance | partial (encrypted keyfile and growth costs tested; partial-file/backup access review open) | — |
| COR-10 | #43 | Group messaging security + scale | partial (pairwise fan-out and epochs) | COR-02, COR-04 |
| COR-11 | #44 | Attachments / XFTP completeness | partial (4 GiB recovery unverified) | COR-04 |
| COR-12 | #45 | PQ session / forward secrecy | designed + feasibility (`SESSION_LIBRARY_EVAL`) | COR-04 |
| COR-13 | #46 | Post-compromise security / ratchet | designed + feasibility (blocked on reviewed stack) | COR-12 |
| COR-14 | #47 | PQ voice media | capability research only | COR-12 |
| COR-15 | #48 | Hybrid PQ TLS verification | in_progress (staging HTTPS/WSS+profiles verified; stock GUI/prod open) | — |
| COR-16 | #49 | End-to-end application benchmarks | partial (local harness and results) | COR-01+ |
| COR-17 | #50 | Profiling / capacity / optimization | partial (local growth and RSS samples) | COR-16 |
| COR-18 | #51 | Security verification / fuzz / review | pending | COR-01–05 |
| COR-19 | #52 | Packaging / cross-platform / migration | pending | COR-06 |
| COR-20 | #53 | Final acceptance / release readiness | pending | all |

## M00

| ID | Title | Status | Deps |
|---|---|---|---|
| PQC-M00-01 | Repo audit, inventory, persistent planning docs | completed (local) | — |

## M01

| ID | Title | Status | Deps |
|---|---|---|---|
| PQC-M01-01 | Domain-separate auth transcripts (inbox/ICE/XFTP/WS) | completed (local) | M00 |
| PQC-M01-02 | Atomic keyfile writes + KDF parameter validation | completed (local) | M00 |
| PQC-M01-03 | Fail-closed: block ElGamal/Rabin on networked operational paths | completed (local) | M00 |
| PQC-M01-04 | RSA-OAEP SHA-256 (versioned classical hardening) | completed (local) | M00 |
| PQC-M01-05 | Store full fingerprints; truncate only for display | completed (local) | M00 |
| PQC-M01-06 | Pin dependencies; reproducible classical performance baseline | completed (local) | M00 |

## M02–M03 (seed)

| ID | Title | Status | Deps |
|---|---|---|---|
| PQC-M02-01 | ADR: select PQ library (`cryptography` ≥48 evaluation) | completed (local) | M01-06 |
| PQC-M03-01 | Introduce crypto backend abstraction (KEM/SIG/AEAD/KDF/suites) | completed (#9, PR #11) | M02-01 |

## M04+

| ID | Title | Status | Deps |
|---|---|---|---|
| PQC-M04-01 | Versioned sealed-pq-v1 message envelope | completed (#12, PR #13) | M03 |
| PQC-M05-01 | PQ identity bundles (separate SIG/KEM) | completed (#14, PR #16) | M04 |
| PQC-M05-02 | PQ domain-separated relay auth (ML-DSA) | completed (#15 closed, PR #17) | M05-01 |
| PQC-M06-01 | Relay/API DoS bounds for PQ key/envelope sizes | completed (PR #17) | M05-02 |
| PQC-M07-01 | GUI/CLI PQ suite activation (no algo picker downgrade) | completed (PR #17) | M05-02 |
| PQC-M08-01 | Formalize PQ group pairwise fan-out performance gates | completed (#18 closed, PR #22) | M07 |
| PQC-M09-01 | XFTP / attachment PQ file-key distribution | completed (#19 closed, PR #22) | M07 |
| PQC-M10-01 | Forward secrecy / PCS design spike | completed (#20 closed, PR #22) | M07 |

## M11–M15

| ID | Title | Status | Deps |
|---|---|---|---|
| PQC-M11-01 | Voice/media: PQ signaling path + SFrame evaluation (no false PQ media claims) | completed (#24 closed, PR #30) | M07, M10 |
| PQC-M12-01 | TLS/infra: hybrid TLS options for Caddy/deploy (X25519MLKEM768 where available) | completed (#25 closed, PR #30) | M06 |
| PQC-M13-01 | Security verification: PQ envelope/auth adversarial + known-answer tests expansion | completed (#26 closed, PR #30) | M04, M05, M06 |
| PQC-M14-01 | Performance: PQ harness results vs budgets; optimize follow-ups (no param weakening) | completed (#27 closed, PR #30) | M08 |
| PQC-M15-01 | Compatibility & release: migration runbook + packaging for PQ default accounts | completed (#28 closed, PR #30) | M05, M07, M14 |

### Issue template fields (for GitHub sync)

Each issue must include: Objective, Verified current state, Proposed implementation, Affected components, Dependencies, Standards, Threat model, Performance implications, Tasks, Required tests, Acceptance criteria, Migration/rollback, Completion evidence, Status.
