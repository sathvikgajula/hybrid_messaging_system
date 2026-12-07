# Migration runbook

## Development upgrades

1. Backup `~/.sealed_messenger/` and relay `messenger.db` / XFTP dir before testing migrations.
2. Never overwrite the only valid keyfile copy; write temp → fsync → replace.
3. Verify unlock + decrypt of sample messages before deleting pre-migration files.
4. Interrupted migration must be safely re-runnable.

## PQ-required operational cutover (COR-08)

- New GUI/CLI signups mint **`sealed-pq-v1` only**.
- `SEALED_DEFAULT_SUITE=rsa` alone does **not** enable classical signup or messaging.
- Educational overrides (never set on production relays):
  - `SEALED_ALLOW_CLASSICAL_SIGNUP=1` — local classical key minting
  - `SEALED_ALLOW_CLASSICAL_REGISTER=1` — HTTP `/register` of classical RSA
  - `SEALED_EDUCATIONAL_RELAY=1` **and** `SEALED_ALLOW_CLASSICAL_MESSAGING=1` — classical↔classical send (isolated educational relay with separate `SEALED_DB` / data dir)
- Classical keyfiles unlock for **migrate-to-PQ** and **historical open**; ordinary send is rejected with migrate-required (client + relay).
- Inbox auth / migrate endpoints remain available for classical accounts under PQ-required policy.

For an existing RSA account, unlock its encrypted keyfile, select **Migrate to PQ**,
and confirm `MIGRATE`. Keep the same keyfile if the response is lost: retry uses the
pending PQ keys and checks the registered bundle before finalizing. Re-verify the
new fingerprint with contacts out of band. Restoring an old local RSA backup does
not reverse an accepted relay transition; do not enable classical messaging as rollback.

### Operator checklist (friends / staging)

1. Relay deployed from a commit that includes COR-08 messaging cutover (PR #59 lineage).
2. Clients rebuilt/packaged with `cryptography≥48` wheels (pinned `51.0.0` in `requirements.txt`).
3. Confirm none of the three `SEALED_ALLOW_CLASSICAL_*` variables are set in production `deploy/.env`.
4. Existing RSA users must migrate before they can send; warn contacts to re-verify PQ fingerprints.
5. Confirm CI `build-and-test` green on the release tag.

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
