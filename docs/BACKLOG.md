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
| PQC-M05-02 | PQ domain-separated relay auth (ML-DSA) | branch pushed (`pqc/issue-15-pq-relay-auth`); PR open blocked (sandbox denies `api.github.com`) | M05-01 |
| PQC-M06-01 | Relay/API DoS bounds for PQ key/envelope sizes | local complete (`pqc/issue-m06-relay-bounds` pushed) | M05-02 |
| PQC-M07-01 | GUI/CLI PQ suite activation (no algo picker downgrade) | local complete (`pqc/issue-m07-gui-pq-activation` pushed) | M05-02 |
| PQC-M08-01 | Group pairwise fan-out measure (PQ) | seed numbers in BENCHMARK_RESULTS; GH issue TBD | M07 |
| PQC-M09-01 | XFTP / attachment PQ file-key distribution | pending | M07 |
| PQC-M10-01 | Forward secrecy / PCS design spike | pending | M07 |

### Issue template fields (for GitHub sync)

Each issue must include: Objective, Verified current state, Proposed implementation, Affected components, Dependencies, Standards, Threat model, Performance implications, Tasks, Required tests, Acceptance criteria, Migration/rollback, Completion evidence, Status.
