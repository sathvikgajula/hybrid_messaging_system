#!/usr/bin/env bash
# Deterministic test of the host readiness policy. Never starts adb.
set -euo pipefail
source "$(dirname "$0")/android_radio.sh"
calls=$(mktemp)
trap 'rm -f "$calls"' EXIT
sleep() { SECONDS=$((SECONDS + $1)); }
device() {
  [[ "$*" == "shell svc data disable" ]] || return 40
  printf 'x' >> "$calls"
  case "$scenario" in
    late) if [[ $(cat "$calls") == xx ]]; then return 0; fi;;
    denied) echo "Permission denied" >&2; return 20;;
    unrelated) echo "cmd: Can't find service: wifi" >&2; return 20;;
    adb) echo "cmd: Can't find service: phone" >&2; return 1;;
    never) ;;
    *) return 42;;
  esac
  printf "cmd: Can't find service: phone\\r\\n" >&2
  return 20
}
for scenario in late denied unrelated adb never; do
  : > "$calls"
  result=0
  disable_trial_radio data phone >/dev/null 2>&1 || result=$?
  count=$(wc -c < "$calls")
  case "$scenario" in
    late) (( count == 2 && result == 0 )) || exit 1;;
    denied|unrelated) (( count == 1 && result == 20 )) || exit 1;;
    adb) (( count == 1 && result == 1 )) || exit 1;;
    never) (( count > 1 && count <= 46 && result == 20 )) || exit 1;;
  esac
  echo "PASS offline radio control $scenario"
done
