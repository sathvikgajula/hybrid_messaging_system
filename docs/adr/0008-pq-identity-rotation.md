# ADR 0008: Authenticated PQ identity rotation (COR-05)

## Status

Accepted (Implemented / Tested / Integrated — not Complete; contact notify soak and broader GUI acceptance remain for #38).

## Context

`sealed-pq-v1` identities bind a long-term **ML-DSA-65** signing key and an independent **ML-KEM-768** encapsulation key in a self-signed bundle. Classical→PQ migration (COR-06) authorizes a one-time suite change with the prior RSA key; it does **not** cover later PQ→PQ rotation.

Unauthenticated replacement of a registered PQ bundle would enable relay-assisted identity substitution. Silent TOFU overwrite on contacts would hide that attack.

## Decision

1. **Authenticated transition.** A successful PQ rotation requires the **currently registered** ML-DSA secret to sign a domain-separated rotation transcript that binds:
   - normalized username
   - fresh timestamp + nonce (same freshness window as relay auth)
   - current `key_id` and relay `identity_version`
   - rotation `scope` ∈ {`both`, `sig`, `kem`}
   - SHA-256 fingerprint of the **new** self-signed identity bundle
2. **New bundle self-signature.** The replacement bundle must verify under `identity-bundle` with the **new** signing public key (for `kem`-only scope the signing key is unchanged; the bundle is still re-signed and gets a new `key_id`).
3. **Key versions.** Relay `identity_version` increments atomically on conditional replace (`replace_user_keys_if`). Clients and WebSocket sessions treat a version bump as an identity change; authenticated WS sessions bound to the prior version are invalidated.
4. **Fail closed.** No unsigned `/register` overwrite, no classical auth for PQ accounts, no silent classical downgrade. Stale (wrong `identity_version` / `key_id`), replayed nonces, and foreign ML-DSA signatures are rejected.
5. **Contact re-verification.** Rotation changes the public fingerprint. Peers with a pinned TOFU fingerprint must surface a mismatch and require explicit `confirm_key` — never silent overwrite.
6. **Durable client pending state.** Clients persist the new private keys under `pending_rotation` **before** the relay call, reuse the exact pending keys on retry, and finalize only when the remotely registered fingerprint matches the pending target (local derivation; never trust a relay-supplied fingerprint alone).
7. **Lost-key limits.** If the ML-DSA secret is lost or compromised without a prior pending rotation, **authenticated** rotation is impossible. There is no server-side recovery passphrase and no unauthenticated re-claim of the username. Operators may only delete/disable the account out of band; a new username must be registered. Compromised signing key ⇒ attacker can rotate until contacts notice; expedite rotation only while the legitimate holder still controls the key.

## Consequences

- New relay endpoint `POST /identity/rotate-pq` and client module `pq_rotate.py`.
- Relay enforces rotation scope on public components; strict JSON ingress rejects duplicate fields.
- Outbox/group/XFTP unresolved ops are blocked (not deleted) across finalize; prior KEM secrets may be retained briefly for offline open (not FS).
- Minimal GUI/CLI rotate + retry UX exists; push notifications to contacts and full soak remain open for #38.
- COR-06 migrate path remains classical→PQ only.
