# Migration runbook

## Development upgrades

1. Backup `~/.sealed_messenger/` and relay `messenger.db` / XFTP dir before testing migrations.
2. Never overwrite the only valid keyfile copy; write temp → fsync → replace.
3. Verify unlock + decrypt of sample messages before deleting pre-migration files.
4. Interrupted migration must be safely re-runnable.

## PQ account default (M07+)

- New GUI signups mint **`sealed-pq-v1`** identities unless `SEALED_DEFAULT_SUITE=rsa`.
- Classical keyfiles continue to unlock; they cannot message PQ accounts (fail closed).
- Relays at/after PR #17 accept dual registration; suite is selected by **stored identity**.

### Operator checklist before enabling PQ defaults for friends builds

1. Relay deployed from a commit ≥ PR #17 merge (`ae71e2b` lineage or later).
2. Clients rebuilt/packaged with `cryptography≥48` wheels (pinned `51.0.0` in `requirements.txt`).
3. Users warned that classical↔PQ DMs will error until both upgrade.
4. Confirm CI `build-and-test` green on the release tag.

## Packaging (M15)

- PyInstaller builds must ship OpenSSL/backends that expose ML-KEM/ML-DSA (same as ADR 0003).
- Smoke-test after package: create PQ account, register, send 1 KiB DM, open inbox.
- Do not strip `cryptography` native libs from the bundle.

## Rollback

- After PQ-only enforcement, rollback to classical messaging may be **unacceptable**; document point of no return per release.
- Auth transcript domain separation requires coordinated client+server rollback.
- FS/PCS (ADR 0005) is **not** shipped — no ratchet state to migrate yet.

## Production

Forbidden without explicit owner authorization.
