# Test strategy

## Existing

- `tests/test_protocol.py` — protocol, server, GUI helpers, XFTP, calls, groups
- `tests/test_fuzz.py` — Hypothesis property tests for classical primitives
- `tests/test_pq_*.py` / `test_relay_bounds.py` / `test_pq_adversarial.py` — PQ envelope, identity, auth, relay, XFTP offer, adversarial negatives
- `benchmark_pq.py` — PQ seal/open/fan-out gates vs `PERFORMANCE_BUDGETS.md`
- CI: `.github/workflows/test.yml` — Python 3.12, listed modules
- Packaging: `.github/workflows/package.yml` — workflow_dispatch / `v*` tags

## Required throughout migration

1. Official / upstream vectors for ML-KEM/ML-DSA where available (NIST ACVP material).
2. Negative tests: mutated ct/tag/nonce/AAD/suite/version/keys.
3. Protocol tests: replay, downgrade, cross-endpoint auth reuse, identity substitution.
4. Application regressions: DM, offline, groups, files, voice signaling paths.
5. Fuzz envelope/key/bundle/keyfile parsers with bounded resources.
6. Benchmarks with recorded environment metadata (`docs/BENCHMARK_RESULTS.md`).

## Rules

- Missing test ≠ passing test.
- Do not disable security checks to green CI.
- Skipped security-critical tests block related security claims.
