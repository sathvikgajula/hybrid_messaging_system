# ADR 0001: PQC migration approach

## Status

Accepted (planning)

## Context

Sealed uses classical RSA (and educational ElGamal/Rabin) for application E2EE against an untrusted relay. NIST FIPS 203/204/205 are final. The networked GUI path is RSA-only today.

## Decision

1. Audit and remediate verified classical weaknesses before/while introducing PQ primitives.
2. Prefer pyca `cryptography` with ML-KEM/ML-DSA once upgraded to a release that exposes them on shipped wheels (≥48.0.0; evaluate current latest).
3. Introduce versioned suites and fail-closed negotiation.
4. Keep ElGamal/Rabin as isolated educational code, not operational messaging.
5. Treat forward secrecy / PCS as a dedicated milestone (M10) using reviewed constructions.

## Consequences

- Breaking changes for auth, wrapping, and identity formats will be required.
- Dependency and packaging complexity increases (native backends).
- Performance budgets must separate unavoidable PQ overhead from implementation waste.
