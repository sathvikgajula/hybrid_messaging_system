# Local backlog (stable IDs)

Sync to GitHub issues when `gh auth` works. Search before creating duplicates.

Status values: `pending` | `ready` | `in_progress` | `in_review` | `blocked` | `completed`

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
