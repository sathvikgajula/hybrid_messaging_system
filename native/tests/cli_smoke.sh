#!/usr/bin/env bash
# Exercises sealed-cli passphrase create/open/status/lock/unlock/contacts/backup/import
# via stdin (never argv) using production Argon2id parameters (no FAST_KDF).
set -euo pipefail
cli="${1:?sealed-cli path}"
root="${2:?harness root}"
rm -rf "$root"
mkdir -p "$root"

pass='smoke-pass-production-kdf'
bpass='backup-recovery-pass-99'
peer='4444444444444444444444444444444444444444444444444444444444444444'

printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" create 'cli-smoke' >/dev/null
test ! -e "$root/acct/account.bin"
test ! -e "$root/acct/contacts"
test ! -e "$root/acct/keys/active.key"

printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" open | grep -q 'opened unlocked=yes'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" status | grep -q 'direct=unavailable'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" lock | grep -q 'locked'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" unlock | grep -q 'unlocked'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contact-add "$peer" 'bob-cli' local | grep -q 'contact-stored'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -q 'trust=local label=bob-cli'

printf '%s\n%s\n' "$pass" "$bpass" | "$cli" --passphrase-stdin "$root/acct" history-backup "$root/backup" | grep -q 'history-backup-ok'
test -f "$root/backup/history-backup.db"
test -f "$root/backup/backup.wrap"
test ! -e "$root/backup/backup.key"

printf '%s\n%s\n' "$pass" "$bpass" | "$cli" --passphrase-stdin "$root/acct" history-import "$root/backup" | grep -q 'fresh-trust=yes'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -q 'trust=unverified label=bob-cli'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" history-search '' | grep -q 'history-matches='

printf '%s\n' 'linked-pass-production-kdf' | "$cli" --passphrase-stdin "$root/linked-acct" link-request "$root/device.slrq1" 'tablet-cli' 600 | grep -q 'link-request-created pending=yes'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" link-approve "$root/device.slrq1" "$root/device.slcr1" | grep -q 'link-approved'
printf '%s\n' 'linked-pass-production-kdf' | "$cli" --passphrase-stdin "$root/linked-acct" link-complete "$root/device.slcr1" | grep -q 'root_authority=no'
test ! -e "$root/linked-acct/linked-from.offer"
printf '%s\n' 'linked-pass-production-kdf' | "$cli" --passphrase-stdin "$root/linked-acct" device-rotate-request "$root/rot.slrt1" 600 | grep -q 'device-rotate-requested'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" device-rotate-approve "$root/rot.slrt1" "$root/rot.slcr1" | grep -q 'device-rotate-approved'
printf '%s\n' 'linked-pass-production-kdf' | "$cli" --passphrase-stdin "$root/linked-acct" device-rotate-complete "$root/rot.slcr1" | grep -q 'device-rotate-completed'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" device-rotate | grep -q 'device-rotated'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" devices | grep -q 'status=revoked'

echo 'cli-smoke-ok'
