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

device() {
  case "$*" in
    'shell cmd connectivity airplane-mode enable')
      printf 'e' >> "$calls"
      if [[ $scenario == denied ]]; then return 20; fi
      if [[ $scenario == unexpected ]]; then echo 'not available'; fi
      ;;
    'shell cmd connectivity airplane-mode')
      printf 'q' >> "$calls"
      case "$scenario" in
        ready) printf 'enabled\r\n' ;;
        slow) if [[ $(cat "$calls") == eq ]]; then echo disabled; else echo enabled; fi ;;
        unchanged) echo disabled ;;
        malformed) echo unknown ;;
        dropped) return 1 ;;
        *) return 42 ;;
      esac
      ;;
    *) return 41 ;;
  esac
}
for scenario in ready slow unchanged malformed dropped denied unexpected; do
  : >"$calls"
  result=0
  enable_trial_airplane_mode >/dev/null 2>&1 || result=$?
  case "$scenario" in
    ready) [[ $result == 0 && $(cat "$calls") == eq ]] ;;
    slow) [[ $result == 0 && $(cat "$calls") == eqq ]] ;;
    unchanged) [[ $result == 1 && $(cat "$calls") =~ ^eq{2,16}$ ]] ;;
    malformed|dropped) [[ $result == 1 && $(cat "$calls") == eq ]] ;;
    denied|unexpected) [[ $result == 1 && $(cat "$calls") == e ]] ;;
  esac
  echo "PASS emulator airplane mode $scenario"
done
scenario=ready
require_trial_airplane_mode
scenario=unchanged
if require_trial_airplane_mode; then exit 1; fi
echo 'PASS refuse subsequent loss of airplane mode'
