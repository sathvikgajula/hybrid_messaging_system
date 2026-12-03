# Migration runbook

## Development upgrades

1. Backup `~/.sealed_messenger/` and relay `messenger.db` / XFTP dir before testing migrations.
2. Never overwrite the only valid keyfile copy; write temp → fsync → replace.
3. Verify unlock + decrypt of sample messages before deleting pre-migration files.
4. Interrupted migration must be safely re-runnable.

## Rollback

- After PQ-only enforcement, rollback to classical messaging may be **unacceptable**; document point of no return per release.
- Auth transcript domain separation requires coordinated client+server rollback.

## Production

Forbidden without explicit owner authorization.
