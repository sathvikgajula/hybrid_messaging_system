#!/usr/bin/env bash
# Exercises sealed-cli passphrase create/status/lock/unlock without fabricated messaging.
set -euo pipefail
cli="${1:?sealed-cli path}"
root="${2:?harness root}"
rm -rf "$root"
mkdir -p "$root"
export SEALED_PLATFORM_FAST_KDF=1
"$cli" "$root/acct" create-passphrase 'smoke-pass' 'cli-smoke' >/dev/null
"$cli" "$root/acct" open-passphrase 'smoke-pass' | grep -q 'opened-passphrase unlocked=yes'
"$cli" "$root/acct" status 'smoke-pass' | grep -q 'direct='
"$cli" "$root/acct" lock 'smoke-pass' | grep -q 'locked'
"$cli" "$root/acct" unlock 'smoke-pass' | grep -q 'unlocked'
echo 'cli-smoke-ok'
