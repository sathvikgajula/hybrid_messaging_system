#!/usr/bin/env bash
# Validate all three stores before changing PKI, touching pid files or reusing listeners.
# The daemon independently checks its own store before opening it.
set -euo pipefail
state="${1:?cluster state directory required}"
mode="${2:-start}"
refuse() {
  echo "FAIL: $1. Preserve the cluster for review and use a fresh preview home and ports." >&2
  exit 1
}
regular() { [[ -f "$1" && ! -L "$1" ]]; }
directory() { [[ -d "$1" && ! -L "$1" ]]; }

[[ ! -L "$state" && ! -L "$state/pki" ]] || refuse "linked cluster or PKI"
count=0
for i in 1 2 3; do
  root="$state/mailbox-$i"
  if [[ ! -e "$root" && ! -L "$root" ]]; then
    continue
  fi
  [[ "$mode" != --fresh ]] || refuse "mailbox-$i already exists"
  count=$((count+1))
  for d in "$root" "$root/mailbox" "$root/mailbox/objects" "$root/mailbox/staging" \
           "$root/shardstore" "$root/shardstore/shards" "$state/pki/mailbox-$i"; do
    directory "$d" || refuse "missing or linked mailbox-$i directory"
  done
  marker="$root/unix-time-v1"
  id="$state/pki/mailbox-$i/node.id"
  for f in "$marker" "$id" "$state/pki/ca.crt" "$root/mailbox/mailbox.db" \
           "$root/mailbox/receipt.key" "$root/mailbox/node.key" "$root/mailbox/.lock" \
           "$root/shardstore/shard.key" "$root/shardstore/shard.pub" "$root/shardstore/shard_caps.bin"; do
    regular "$f" || refuse "legacy or incomplete mailbox-$i"
  done
  [[ "$(wc -c <"$marker")" -eq 32 && "$(wc -c <"$id")" -le 66 ]] || refuse "invalid mailbox-$i marker or ID"
  hex="$(od -An -v -tx1 "$marker" | tr -d '[:space:]')"
  [[ "$hex" == "$(tr -d '\r\n' <"$id" | tr 'A-F' 'a-f')" ]] || refuse "mailbox-$i identity mismatch"
  if [[ "$mode" == --require-ready ]]; then
    pf="$state/pids/mailbox-$i.pid"
    regular "$pf" || refuse "missing mailbox-$i pid"
    pid="$(cat "$pf")"
    [[ "$pid" =~ ^[1-9][0-9]*$ ]] && kill -0 "$pid" 2>/dev/null || refuse "mailbox-$i is not running"
  fi
done
if [[ "$count" -ne 3 && ( "$count" -ne 0 || "$mode" == --require-ready ) ]]; then
  refuse "missing mailbox directories"
fi
