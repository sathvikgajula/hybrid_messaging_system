#!/usr/bin/env bash
set -euo pipefail
umask 077
bin="$1"
deploy="$(cd "$(dirname "$0")/../../deploy" && pwd)"
check="$deploy/controlled/check_mailbox_roots.sh"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/sealed-mailbox.XXXXXXXX")"
trap 'rm -rf "$tmp"' EXIT
export SEALED_PREVIEW_HOME="$tmp/home"
state="$tmp/home/cluster"
export SEALED_PREVIEW_CLUSTER="$state"
refuse() {
  if "$@" >"$tmp/log" 2>&1; then
    echo "unexpected startup success" >&2
    exit 1
  fi
  grep -q 'Preserve the cluster for review' "$tmp/log"
}

id="$(printf 'AB%.0s' {1..32})"
args=(--cert "$tmp/test.crt" --key "$tmp/test.key" --node-id-hex "$id")
rc=0
"$bin" "${args[@]}" --data-dir "$tmp/new" --clock 1000 2>"$tmp/log" || rc=$?
[[ "$rc" -eq 64 && ! -e "$tmp/new" ]]
bash "$check" "$state" --fresh
mkdir -p "$state/mailbox-1" "$state/pids"
printf 'fixture\n' >"$state/pids/mailbox-1.pid"
rc=0
"$bin" "${args[@]}" --data-dir "$state/mailbox-1" 2>"$tmp/log" || rc=$?
[[ "$rc" -eq 1 && -z "$(ls -A "$state/mailbox-1")" ]]
grep -q 'legacy or incomplete' "$tmp/log"
refuse bash "$deploy/controlled/provision_cluster.sh" "$state" /usr/bin/false
refuse bash "$deploy/preview/sealed_demo.sh" --restart
refuse bash "$deploy/preview/sealed_demo.sh" --interop "$tmp/work"
[[ ! -e "$tmp/work" && ! -e "$state/pki" && -f "$state/pids/mailbox-1.pid" ]]

# File-layout fixtures only. Native reopen and key checks run in the lifetime test.
for i in 1 2 3; do
  r="$state/mailbox-$i"
  mkdir -p "$r/mailbox/objects" "$r/mailbox/staging" "$r/shardstore/shards" "$state/pki/mailbox-$i"
  touch "$state/pki/ca.crt" "$r/mailbox/"{mailbox.db,receipt.key,node.key,.lock} \
    "$r/shardstore/"{shard.key,shard.pub,shard_caps.bin}
  printf '\253%.0s' {1..32} >"$r/unix-time-v1"
  printf '%s\r\n' "$id" >"$state/pki/mailbox-$i/node.id"
  printf '%s\n' "$$" >"$state/pids/mailbox-$i.pid"
done
bash "$check" "$state" --require-ready
refuse bash "$check" "$state" --fresh
mv "$state/mailbox-2" "$state/saved"
refuse bash "$check" "$state"
mv "$state/saved" "$state/mailbox-2"
rm "$state/pids/mailbox-3.pid"
refuse bash "$check" "$state" --require-ready
rm "$state/mailbox-2/shardstore/shard.key"
refuse bash "$check" "$state"
touch "$state/mailbox-2/shardstore/shard.key"
rm "$state/pki/ca.crt"
refuse bash "$check" "$state"
echo 'ok mailbox startup, legacy refusal and cluster preflight'
