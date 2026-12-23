#!/usr/bin/env bash
set -euo pipefail
umask 077
issuer="$1"
server="$2"
work="$(mktemp -d "${TMPDIR:-/tmp}/sealed-offline.XXXXXXXX")"
trap 'rm -rf "$work"' EXIT
op="$(printf '%064d' 1)"
quorum="$(printf '%064d' 2)"
other="$(printf '%064d' 3)"
private="$work/operator"
refuse() {
  local status=0
  "$@" >"$work/out" 2>"$work/err" || status=$?
  if [[ "$status" != "${expected_status:-1}" ]]; then
    echo "unexpected exit code $status" >&2
    cat "$work/err" >&2
    exit 1
  fi
}

# Synthetic pins only. No witness endorsements or sockets are needed for this test.
refuse "$issuer" init "$private" "$work" "$op" "$quorum"
test ! -e "$private"
pin="$("$issuer" init "$private" "$work/one" "$op" "$quorum")"
[[ "$pin" =~ ^[0-9a-f]{64}$ ]]
test -s "$private/authority/authority.key"
test -s "$work/one/authority.pub"
test -s "$work/one/directory.state"
test "$(ls -A "$work/one" | wc -l)" -eq 2
refuse "$issuer" init "$private" "$work/new" "$op" "$quorum"
refuse "$issuer" renew "$private" "$work/new" "$op" "$other" "$pin"
refuse "$issuer" renew "$private" "$work/new" "$op" "$quorum" "$other"
refuse "$issuer" renew "$private" "$work/one" "$op" "$quorum" "$pin"
test ! -e "$work/new"
[[ "$("$issuer" export "$private" "$work/copy" "$op" "$quorum")" == "$pin" ]]
cmp "$work/one/directory.state" "$work/copy/directory.state"
# Two operators trying to renew the same predecessor must not create two children.
"$issuer" renew "$private" "$work/a" "$op" "$quorum" "$pin" >"$work/pin-a" 2>"$work/log-a" &
a=$!
"$issuer" renew "$private" "$work/b" "$op" "$quorum" "$pin" >"$work/pin-b" 2>"$work/log-b" &
b=$!
count=0
if wait "$a"; then count=$((count+1)); else test "$?" -eq 1; fi
if wait "$b"; then count=$((count+1)); else test "$?" -eq 1; fi
test "$count" -eq 1
next="$(cat "$work/pin-a" "$work/pin-b")"
[[ "$next" =~ ^[0-9a-f]{64}$ && "$next" != "$pin" ]]
[[ "$("$issuer" anchor "$private" "$op" "$quorum")" == "$next" ]]
refuse "$issuer" anchor "$private" "$op" "$other"
[[ "$("$issuer" export "$private" "$work/two" "$op" "$quorum")" == "$next" ]]
refuse "$issuer" renew "$private" "$work/new" "$op" "$quorum" "$pin"

# Rejection must happen before TLS setup. No missing state may be bootstrapped on the server.
serve=( "$server" --operator-hex "$op" --cert "$work/unused" --key "$work/unused" )
refuse "${serve[@]}" --data-dir "$work/missing" --checkpoint-hex "$pin"
grep -q 'expected a public snapshot directory' "$work/err"
test ! -e "$work/missing"
refuse "${serve[@]}" --data-dir "$private/authority" --checkpoint-hex "$next"
grep -q 'unexpected snapshot file' "$work/err"
refuse "${serve[@]}" --data-dir "$work/one" --checkpoint-hex "$next"
grep -q 'unverified or stale' "$work/err"
expected_status=64 refuse "${serve[@]}" --data-dir "$work/two"
grep -q 'missing required arguments' "$work/err"
# SLDR2 with no descriptors or revocations ends in the signature and two u32 counts.
# Keep the checkpoint body and pin unchanged while invalidating only its signature.
state="$private/authority/directory.state"
offset=$(( $(wc -c <"$state") - 9 ))
original="$(od -An -tu1 -j "$offset" -N 1 "$state")"
printf "\\$(printf '%03o' "$((original ^ 1))")" | dd of="$state" bs=1 seek="$offset" conv=notrunc 2>/dev/null
refuse "$issuer" anchor "$private" "$op" "$quorum"
grep -q 'unauthenticated directory checkpoint' "$work/err"
refuse "$issuer" renew "$private" "$work/new" "$op" "$quorum" "$next"
test ! -e "$work/new"
echo "offline issuer and public snapshot handoff passed"
