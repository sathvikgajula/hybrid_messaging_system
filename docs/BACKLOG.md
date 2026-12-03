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
| PQC-M03-01 | Introduce crypto backend abstraction (KEM/SIG/AEAD/KDF/suites) | in_progress (#9) | M02-01 |

## M04+ 

Additional issues created after M02/M03 land; do not speculate dozens of empty issues yet.

### Issue template fields (for GitHub sync)

Each issue must include: Objective, Verified current state, Proposed implementation, Affected components, Dependencies, Standards, Threat model, Performance implications, Tasks, Required tests, Acceptance criteria, Migration/rollback, Completion evidence, Status.
