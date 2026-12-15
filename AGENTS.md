# AGENTS.md — Sealed PQC migration instructions

Authoritative persistent instructions for humans and AI agents working on this repository.

## Canonical Architectural Vision (Photon-to-Eye — Mandatory Continuity)

Before making architectural or scope decisions, read [`docs/PHOTON_TO_EYE_MASTER_SPEC.md`](docs/PHOTON_TO_EYE_MASTER_SPEC.md) and [`docs/PROJECT_MEMORY.md`](docs/PROJECT_MEMORY.md). The five Photon-to-Eye architectural axioms (Zero Local Persistence in `P2`, Zero Public Internet/ISP Reliance, Post-Quantum & Long-Lasting Security, Sybil-Proof IRL Trust Graph & Coercion Resistance including covert anamorphic duress `B5` and 7-day veto, and the Photon-to-Eye Physical Boundary) are permanent owner requirements. Keep deployment profiles strictly separated (`P0` ordinary encrypted-vault preview, `P1` volatile Linux terminal, `P2` strict hardware-attested Photon-to-Eye, and isolated `RES` research under `native/research/`). Never silently downgrade profiles, never remove research tracks merely because `P0` does not depend on them, and never make speculative research a mandatory dependency of `P0`.

## Active work: native V2 / V3

Start at [V2.1 state audit](docs/v2/V2_1_STATE_AUDIT.md), [V2 status and work packages](docs/v2/STATUS.md), [architecture](docs/v2/ARCHITECTURE.md), [threat model](docs/v2/THREAT_MODEL.md), [decisions](docs/v2/DECISIONS.md) and [traceability](docs/v2/TRACEABILITY.md). These govern active native work under `native/`. Legacy V1 Python was archived at immutable Git tag `archive/v1-python-baseline` (`2aed3d5170a63a21445666f528d7fee2fc51d50c`) and retired from active `main` in V2.1 P01 ([PYTHON_RETIREMENT_PARITY.md](docs/v2/PYTHON_RETIREMENT_PARITY.md)). Do not reintroduce Python into active runtime, build, test, or CI paths, and do not restart V1 migration or implement V2 wire fallback.

Work sequentially in this checkout. Select the next dependency-ready V2 package, verify its exact candidate and merged main CI, and remove only its integrated branch. A primitive, synthetic harness, draft suite or green CI does not authorize messaging activation, public networking, deployment, licensing changes or live migration. Do not invent a session protocol when a review gate is blocked.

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

## Completion honesty (corrective)

- Taxonomy: Designed / Implemented / Integrated / Tested / Benchmarked / Verified / Blocked / Deferred / **Complete** — see `docs/MIGRATION_STATUS.md`.
- An ADR, utility module, unit test, microbenchmark, green CI run, merged PR, or closed issue alone does **not** make a requirement Complete.
- Do not mark required features Deferred without explicit owner authorization.
- Do not declare “migration complete” while open COR issues (#33–#53) for mandatory gaps remain unmet.
- Prefer implementation + evidence over additional roadmaps. Keep `docs/MIGRATION_STATUS.md` and `docs/REQUIREMENTS_TRACEABILITY.md` synchronized with checkout reality.

## Development strategy (mandatory)

Work sequentially in **one** primary project directory (`hybrid_messaging_system`):

- One active Cursor agent for implementation.
- One active engineering task at a time.
- One authoritative `main` branch after verified integration.
- **Do not** create additional git worktrees for parallel COR streams.
- **Do not** launch autonomous parallel agents against separate checkouts.
- **Do not** accumulate unmerged development branches.

A short-lived branch inside the primary workspace may be used only for the normal PR/CI workflow. Integrate and delete it before starting the next implementation task.

## Corrective backlog

GitHub milestone **Corrective PQ migration (COR)** (#33–#53). Priority: A correctness/security (COR-00–05) → B operational migration (COR-06–11) → C advanced PQ (COR-12–15) → D verification (COR-16–20). Continue autonomously through safely actionable work; record genuine blockers only. Sequential execution does **not** waive verification.

## GitHub access

If sandboxed `gh auth status` fails, compare a command-specific approved local check with `env -u GH_TOKEN -u GITHUB_TOKEN gh api user --jq .login` and check `gh repo view` permissions. Do not expose tokens or infer invalid credentials from a sandbox denial. Continue local engineering if API access is temporarily unavailable; never fabricate issue/PR results.

## Execution loop

1. Read this file and `docs/MIGRATION_STATUS.md` (do not restart audits/roadmaps).
2. Reconcile GitHub state when authenticated; if `gh` auth fails, continue local work.
3. Take the next dependency-ready COR item only after prior verified work is integrated (or explicitly blocked).
4. Acceptance-first: map states/transitions/failure boundaries before editing stateful paths.
5. Implement → behavioral + crash/restart tests → full relevant suite (`.venv-pqc`) → commit → PR → merge when authorized.
6. After merge: delete the short-lived branch locally and remotely; update issue status with evidence.
7. Close issues only with integrated acceptance evidence on `main`. Never use closing keywords on incomplete work (#45/#46).
8. Continue autonomously through dependency-ready work; genuine blockers (license/AGPL/review/deploy) stay explicit and must not stop unrelated sequential engineering.

## Baseline commit

`adfcd9e347729049d2989b9b95193d587b8a9b5d` (`main` at migration start).

Local uncommitted `README.md` edits existed at start — do not discard without authorization.
