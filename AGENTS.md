# AGENTS.md — Sealed PQC migration instructions

Authoritative persistent instructions for humans and AI agents working on this repository.

## Mission

Migrate Sealed from classical asymmetric cryptography to finalized NIST post-quantum standards (ML-KEM / ML-DSA), while remediating verified classical weaknesses, preserving E2EE guarantees against an untrusted relay, and measuring performance honestly.

## Source of truth

1. **Checked-out source code and verified runtime behavior** override README, threat model prose, and prior analysis.
2. Migration status: [`docs/MIGRATION_STATUS.md`](docs/MIGRATION_STATUS.md)
3. Roadmap: [`docs/PQC_MIGRATION.md`](docs/PQC_MIGRATION.md)
4. Crypto inventory: [`docs/CRYPTO_INVENTORY.md`](docs/CRYPTO_INVENTORY.md)
5. Architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
6. Protocol target: [`docs/CRYPTOGRAPHIC_SPEC.md`](docs/CRYPTOGRAPHIC_SPEC.md)
7. Local issue backlog (until GitHub sync): [`docs/BACKLOG.md`](docs/BACKLOG.md)
8. ADRs: [`docs/adr/`](docs/adr/)

Sensitive exploit details belong under gitignored `private/` (never commit). Public docs stay sanitized.

## Hard rules

- Fail closed. No silent fallback to RSA/ElGamal/Rabin/plaintext/unsigned/unauthenticated paths for operational messaging once PQ suites are enabled.
- Do not implement lattice math or novel crypto constructions for operational use.
- Do not invent files, APIs, benchmark numbers, issue numbers, or security claims.
- Do not weaken parameters for performance without explicit authorization and a written analysis.
- Do not deploy to production, revoke live keys, or migrate live user data without explicit authorization.
- Do not bypass branch protection, required CI, or required reviews.
- Do not force-push shared branches or rewrite published history.
- Preserve the educational classical baseline only in isolated, non-production paths.
- Prefer reviewed libraries: evaluate `cryptography` (pyca) ≥ 48.0.0 for ML-KEM/ML-DSA on wheels with OpenSSL ≥ 3.5; treat liboqs as experimental unless upstream guidance changes.
- Prefer ML-KEM-768 + ML-DSA-65 for the initial operational profile unless measured evidence justifies otherwise.

## GitHub blocker

If `gh auth status` fails, continue local analysis, docs, branches, commits, and tests. Record remote sync as blocked in `docs/MIGRATION_STATUS.md`. Never claim issues/PRs were created or merged without verification.

## Execution loop

1. Read this file and `docs/MIGRATION_STATUS.md`.
2. Reconcile GitHub state when authenticated.
3. Take the next dependency-ready backlog item.
4. Work on an isolated branch `pqc/issue-<id>-slug`.
5. Implement → test → document → commit → PR when possible → merge when authorized.
6. Update status and continue.

## Baseline commit

`adfcd9e347729049d2989b9b95193d587b8a9b5d` (`main` at migration start).

Local uncommitted `README.md` edits existed at start — do not discard without authorization.
