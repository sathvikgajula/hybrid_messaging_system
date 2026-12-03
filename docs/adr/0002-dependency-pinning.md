# ADR 0002: Pin Python dependencies

## Status

Accepted (2026-12-03)

## Context

`requirements.txt` previously listed unpinned packages (S-15), so installs were not reproducible across machines or time.

## Decision

Pin exact versions verified installed on the migration audit host (CPython 3.12.0, Darwin arm64) for the packages already required by the application and tests.

PQ library (`cryptography` ≥ 48 / evaluate 51.0.0) is **not** added here; that is `PQC-M02-01` after API verification.

## Consequences

- Reproducible CI/local installs for classical stack.
- Dependabot/manual bumps needed for security advisories.
- PyWebView and FastAPI pins may need OS-specific testing on Windows/Linux packaging jobs.
