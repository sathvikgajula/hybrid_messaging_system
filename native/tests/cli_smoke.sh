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

printf '%s\n%s\n' "$pass" "$bpass" | "$cli" --passphrase-stdin "$root/acct" history-import "$root/backup" | grep -q 'replay=no trust=reset sessions-imported=0 existing-sessions=preserved'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -q 'trust=unverified label=bob-cli'
printf '%s\n%s\n' "$pass" "$bpass" | "$cli" --passphrase-stdin "$root/acct" history-import "$root/backup" | grep -q 'rows=0 replay=yes trust=unchanged sessions-imported=0 existing-sessions=preserved'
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

# Encrypted privacy settings & controlled-dev network endpoint config (persisted in SQLCipher active.db)
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" settings-set 21 10 1 1 | grep -q 'settings-updated'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" settings-get | grep -q 'retention_days=21 auto_lock_minutes=10 hide_previews=1 no_clobber=1'
spki='0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" net-set mailbox 18443 18444 /tmp/dev-ca.pem "$spki" | grep -q 'net-endpoint-saved'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" net-list | grep -q 'mailbox h2=18443 h3=18444'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" net-remove mailbox | grep -q 'net-endpoint-removed'

# Streaming encrypted file seal / drop 2 shards / repair / open / NoClobber refusal / --overwrite
dd if=/dev/zero bs=1024 count=64 of="$root/sample.bin" 2>/dev/null
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" file-seal "$root/sample.bin" "$root/fobj" "$root/fkey.hex" | grep -q 'file-sealed bytes=65536'
rm -f "$root/fobj/shards/shard-0.bin" "$root/fobj/shards/shard-3.bin"
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" file-repair "$root/fobj/shards" "$root/fobj/manifest.bin" "$root/fkey.hex" | grep -q 'file-repaired'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" file-open "$root/fobj/shards" "$root/fobj/manifest.bin" "$root/fkey.hex" "$root/out.bin" | grep -q 'file-opened bytes=65536'
cmp -s "$root/sample.bin" "$root/out.bin"
if printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" file-open "$root/fobj/shards" "$root/fobj/manifest.bin" "$root/fkey.hex" "$root/out.bin" 2>/dev/null; then
  echo 'FAIL: NoClobber did not reject existing destination' >&2
  exit 1
fi
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" file-open "$root/fobj/shards" "$root/fobj/manifest.bin" "$root/fkey.hex" "$root/out.bin" --overwrite | grep -q 'file-opened bytes=65536'

# Anti-confusable handle normalization (ASCII accepted, Cyrillic homoglyph rejected fail-closed)
"$cli" "$root/acct" handle-check 'Alice_01.Dev' | grep -q 'handle-ok canonical=alice_01.dev'
if "$cli" "$root/acct" handle-check "$(printf '\xd0\xb0lice')" 2>/dev/null; then
  echo 'FAIL: handle-check accepted Cyrillic homoglyph' >&2
  exit 1
fi

# End-to-end two-vault CLI-to-CLI encrypted D2b direct messaging (dev candidate)
pass_bob='bob-cli-pass-production-kdf'
printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" create 'bob-cli' >/dev/null
alice_dev="$(printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" identity-export "$root/alice.vk" | sed -n 's/.*device=\([0-9a-f]\{64\}\).*/\1/p')"
bob_dev="$(printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" identity-export "$root/bob.vk" | sed -n 's/.*device=\([0-9a-f]\{64\}\).*/\1/p')"
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" peer-pin "$bob_dev" "$root/bob.vk" 'Bob' | grep -q 'peer-pinned'
printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" peer-pin "$alice_dev" "$root/alice.vk" 'Alice' | grep -q 'peer-pinned'
sn_a="$(printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" safety-number "$bob_dev")"
sn_b="$(printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" safety-number "$alice_dev")"
test "$sn_a" = "$sn_b"
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -Fq "${bob_dev:0:8}... trust=unverified label=Bob"
if printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" peer-pin "$bob_dev" "$root/alice.vk" 'Changed'; then
  echo "Unexpected root replacement" >&2
  exit 1
fi
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -Fq "${bob_dev:0:8}... trust=key_changed label=Bob"
if printf '%s\n' "$pass" '12345' | "$cli" --passphrase-stdin "$root/acct" peer-confirm "$bob_dev"; then
  echo "Incomplete peer comparison accepted" >&2
  exit 1
fi
printf '%s\n' "$pass" "$sn_b" | "$cli" --passphrase-stdin "$root/acct" peer-confirm "$bob_dev" | grep -q 'peer-confirmed'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" contacts | grep -Fq "${bob_dev:0:8}... trust=local label=Bob"
printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" prekey-export "$root/bob.slpk1" | grep -q 'prekey-exported'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" dm-send "$bob_dev" "$root/dm0.bin" 'hello-bob-cli-v3' "$root/bob.slpk1" | grep -q 'dm-sent epoch=0 index=0 init=yes'
printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" dm-recv "$root/dm0.bin" "$root/ack0.bin" | grep -q 'text=hello-bob-cli-v3'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" dm-recv "$root/ack0.bin" | grep -q 'dm-ack'
printf '%s\n' "$pass_bob" | "$cli" --passphrase-stdin "$root/bob" dm-send "$alice_dev" "$root/reply1.bin" 'hello-alice-pcs-epoch1' | grep -q 'dm-sent epoch=1 index=0 init=no'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" dm-recv "$root/reply1.bin" "$root/ack1.bin" | grep -q 'text=hello-alice-pcs-epoch1'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" dm-history "$bob_dev" | grep -Fq 'out [acked] [local=not_queued] e=0 i=0 hello-bob-cli-v3'
printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/acct" dm-sessions | grep -q 'confirmed=yes'

echo 'cli-smoke-ok'
