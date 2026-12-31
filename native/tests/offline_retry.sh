#!/usr/bin/env bash
# Each client invocation is a fresh process. Only --lost-reply uses loopback.
set -euo pipefail
umask 077
cli="$1"
fixture="$2"
root="$(mktemp -d "${TMPDIR:-/tmp}/sealed-retry.XXXXXXXX")"
root="$(cd "$root" && pwd -P)"
relay_pid=""
reap_relay() {
  local i code=0
  for ((i=0; i<100; ++i)); do
    kill -0 "$relay_pid" 2>/dev/null || break
    sleep 0.05
  done
  if kill -0 "$relay_pid" 2>/dev/null; then
    echo 'Synthetic mailbox did not stop within five seconds' >&2
    kill -KILL "$relay_pid" 2>/dev/null || true
  fi
  wait "$relay_pid" || code=$?
  relay_pid=""
  return "$code"
}
cleanup() {
  if [[ -n "$relay_pid" ]]; then
    kill "$relay_pid" 2>/dev/null || true
    reap_relay || true
  fi
  rm -rf "$root"
}
trap cleanup EXIT
unset SEALED_PREVIEW_HOME SEALED_PREVIEW_MODE SEALED_LAN_IP SEALED_TEST_CRASH_AT
mkdir "$root/preview"
pass='synthetic-offline-retry-only'
cli_as() {
  local who="$1"
  shift
  printf '%s\n' "$pass" | "$cli" --passphrase-stdin "$root/$who" "$@"
}
device() {
  cli_as "$1" identity-export "$root/$1.vk" | sed -n 's/.*device=\([0-9a-f]\{64\}\).*/\1/p'
}
phase() {
  printf '%s\n' "$pass" | "$fixture" "$1" "$root" "$alice" "$bob"
}
expect_line() {
  local expected="$1" actual
  shift
  actual="$(cli_as "$@")"
  if [[ "$actual" != "$expected" ]]; then
    echo "Unexpected $2 result for $1" >&2
    exit 1
  fi
}
cli_as alice create Alice >/dev/null
cli_as bob create Bob >/dev/null
alice="$(device alice)"
bob="$(device bob)"
[[ ${#alice} == 64 && ${#bob} == 64 && "$alice" != "$bob" ]] || exit 1
cli_as alice peer-pin "$bob" "$root/bob.vk" Bob >/dev/null
cli_as bob peer-pin "$alice" "$root/alice.vk" Alice >/dev/null
phase bundle
sent="$(cli_as alice dm-send "$bob" "$root/cli.wire" offline-retry "$root/prekey")"
size="$(wc -c <"$root/cli.wire" | tr -d '[:space:]')"
test "$sent" = "dm-sent epoch=0 index=0 init=yes bytes=$size"
test ! -e "$root/alice/preview-outbox"
expect_line 'out [unconfirmed] [local=pending] e=0 i=0 offline-retry' alice dm-history "$bob"
test ! -e "$root/alice/preview-outbox"
local_status=not_queued
suffix=""
if [[ "${3:-}" == "--receipt" ]]; then
  phase receipt-stage
  phase receipt-bind
  mv "$root/bob/preview-outbox" "$root/saved-receipts"
  phase receipt-missing
  test ! -e "$root/bob/preview-outbox"
  mv "$root/saved-receipts" "$root/bob/preview-outbox"
  phase receipt-recover
  phase receipt-drained
  test "$(cat "$root/bob/preview-seq/$alice.out")" = 8
  test ! -e "$root/bob/preview-seq/dispatched_msg_ids.txt"
  phase ack-during-flush
  expect_line "dm-ack peer=${bob:0:8}... epoch=0 index=0" alice dm-recv "$root/ack"
  expect_line 'out [acked] [local=not_queued] e=0 i=0 offline-retry' alice dm-history "$bob"
  phase ack-during-put
  expect_line 'out [acked] [local=not_queued] e=0 i=0 offline-retry
out [acked] [local=not_queued] e=0 i=1 ack-during-put' alice dm-history "$bob"
  exit 0
fi
if [[ "${3:-}" == "--backlog" ]]; then
  phase seed
  for start in 0 64 128 192; do
    phase "batch-$start"
  done
  test "$(cat "$root/alice/preview-seq/$bob.out")" = 252
  rm "$root/alice/preview-seq/dispatched_msg_ids.txt"
  phase drained
  test "$(cat "$root/alice/preview-seq/$bob.out")" = 252
  test ! -e "$root/delivered-250"
  phase inbox-ahead
  phase inbox-late
  phase inbox-reopened
  phase mobile-window
  cli_as bob dm-history "$alice" > "$root/recent"
  awk 'NR == 1 && $NF != "backlog-51" { exit 1 }
       NR == 199 && $NF != "backlog-251" { exit 1 }
       NR == 200 && $NF != "backlog-249" { exit 1 }
       $NF == "backlog-250" { exit 1 }
       END { if (NR != 200) exit 1 }' "$root/recent"
  exit 0
fi
if [[ "${3:-}" == "--staged" ]]; then
  # Reproduce the durable state between enqueue and the sequence/dispatch writes.
  phase stage
  mkdir -p "$root/alice/preview-seq"
  record="$root/alice/preview-seq/dispatched_msg_ids.txt"
  printf 'partial' >"$record"
  phase damaged
  test "$(cat "$record")" = partial
  rm "$record"
fi
if [[ "${3:-}" == "--lost-reply" ]]; then
  proto="$4"
  outcome="$5"
  [[ "$proto" == h2 || "$proto" == h3 ]]
  [[ "$outcome" == retry || "$outcome" == cancel ]]
  start_relay() {
    local ports="$1" i
    shift
    "$@" --port-file "$ports" &
    relay_pid=$!
    for ((i=0; i<200; ++i)); do
      if [[ -s "$ports" ]]; then return; fi
      kill -0 "$relay_pid" || return 1
      sleep 0.05
    done
    echo 'Timed out waiting for synthetic mailbox' >&2
    return 1
  }
  phase relay-setup
  start_relay "$root/initial.ports" "$6" --stop-before-reply "$root"
  phase "lost-$proto"
  code=0
  reap_relay || code=$?
  test "$code" -eq 71
  test "$(cat "$root/alice/preview-seq/$bob.out")" = 1
  expect_line 'out [unconfirmed] [local=queued] e=0 i=0 offline-retry' alice dm-history "$bob"
  if [[ "$outcome" == cancel ]]; then
    phase cancel
    local_status=cancelled
    suffix="-cancelled"
    expect_line 'out [unconfirmed] [local=cancelled] e=0 i=0 offline-retry' alice dm-history "$bob"
  fi
  start_relay "$root/reopened.ports" "$7" --data-dir "$root/data" --cert "$root/leaf.crt" \
    --key "$root/leaf.key" --node-id-hex "$(cat "$root/relay-id")"
  phase "resume-$outcome-$proto"
else
  # The sender exits after a successful local PUT, before local removal.
  code=0
  phase crash || code=$?
  test "$code" -eq 73
  test "$(cat "$root/alice/preview-seq/$bob.out")" = 1
  if [[ "${3:-}" == "--staged" ]]; then
    mv "$root/alice/preview-outbox/"*.wire "$root/interrupted"
    phase missing
    expect_line 'out [unconfirmed] [local=unavailable] e=0 i=0 offline-retry' alice dm-history "$bob"
    mv "$root/interrupted" "$root/alice/preview-outbox/$bob-00000000000000000000.wire"
  fi
  phase retry
fi
phase "unconfirmed$suffix"
if [[ "${3:-}" == "--staged" ]]; then
  # One real unresolved ID and 2,047 unknown IDs. None has evidence of an ACK.
  printf '%032x\n' {1..2047} >>"$record"
  phase full
fi
expect_line "out [unconfirmed] [local=$local_status] e=0 i=0 offline-retry" alice dm-history "$bob"
phase receive
if [[ "${3:-}" == "--lost-reply" ]]; then
  phase "refetch-$outcome-$proto"
  kill "$relay_pid"
  reap_relay
fi
phase replay
expect_line 'in [received] e=0 i=0 offline-retry' bob dm-history "$alice"
for attempt in 1 2; do
  expect_line "dm-ack peer=${bob:0:8}... epoch=0 index=0" alice dm-recv "$root/ack"
  expect_line "out [acked] [local=$local_status] e=0 i=0 offline-retry" alice dm-history "$bob"
done
phase "confirmed$suffix"
test "$(cat "$root/alice/preview-seq/$bob.out")" = 1
if [[ "${3:-}" == "--staged" ]]; then
  # Only the first message now has evidence of an ACK. Reuse its slot.
  phase space
  test "$(cat "$root/alice/preview-seq/$bob.out")" = 2
fi
echo 'ok CLI, desktop bridge and mobile API agree after retry and duplicate ACK'
