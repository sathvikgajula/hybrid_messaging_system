#!/usr/bin/env bash
# The standalone entry point runs the file model only. token_fixture.sh
# sources the same transaction checks inside its private swtpm namespace.
set -euo pipefail
umask 077
restart_check() {
  local mode=$1 before after fault rc active obsolete
  local -a cmd=(java -cp . CustodyRestart "$mode")
  before=$("${cmd[@]}" init)
  [[ $before =~ ^[1-9][0-9]*\ [0-9a-f]{64}$ ]]
  cycle_anchor initial
  after=$("${cmd[@]}" read)
  [[ $after == "$before" ]]
  for fault in created synced prepared advanced retired; do
    active=slot$(( ${before%% *} % 2 ))
    cp "$active" previous
    rc=0
    "${cmd[@]}" advance "$fault" || rc=$?
    [[ $rc == 86 ]]
    cycle_anchor "$fault"
    after=$("${cmd[@]}" read)
    [[ $after =~ ^[1-9][0-9]*\ [0-9a-f]{64}$ ]]
    if [[ $fault == advanced || $fault == retired ]]; then
      [[ ${after%% *} == "$(( ${before%% *} + 1 ))" && ${after#* } != "${before#* }" ]]
    else
      [[ $after == "$before" ]]
    fi
    active=slot$(( ${after%% *} % 2 ))
    obsolete=slot$(( 1 - ${after%% *} % 2 ))
    [[ -f $active && ! -e $obsolete && ! -e staging ]]
    before=$after
  done
  # An uninterrupted update must still work after the five interrupted ones.
  after=$("${cmd[@]}" advance)
  [[ $after =~ ^[1-9][0-9]*\ [0-9a-f]{64}$ ]]
  [[ ${after%% *} == "$(( ${before%% *} + 1 ))" && ${after#* } != "${before#* }" ]]
  cycle_anchor final
  before=$("${cmd[@]}" read)
  [[ $after == "$before" ]]
  active=slot$(( ${after%% *} % 2 ))
  mv "$active" original
  for fault in missing stale short wrong; do
    case "$fault" in
      missing) ;;
      stale) cp previous "$active" ;;
      short) head -c 99 original >"$active" ;;
      wrong) { head -c 8 original; tail -c +9 previous; } >"$active" ;;
    esac
    rc=0
    "${cmd[@]}" read >result 2>refusal || rc=$?
    [[ $rc == 1 && ! -s result ]]
    grep -q 'custody transaction refused' refusal
    rm -f -- "$active"
  done
  mv original "$active"
  after=$("${cmd[@]}" read)
  [[ $after == "$before" ]]
  "${cmd[@]}" finish
  [[ ! -e slot0 && ! -e slot1 && ! -e staging ]]
  echo "PASS custody $mode, five interrupted updates, seven restarts, four refusals"
}
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  [[ $# == 0 ]] || exit 64
  src=$(cd "$(dirname "$0")" && pwd)
  dir=$(mktemp -d)
  trap 'rm -rf -- "$dir"' EXIT
  cd "$dir"
  export CUSTODY_FILE_MODEL="$src/model_anchor.sh"
  printf '71\n' >model.counter
  java -m jdk.compiler/com.sun.tools.javac.Main -d . "$src/CustodyRestart.java"
  checkpoints=()
  cycle_anchor() { checkpoints+=("$1"); } # Model commands are already fresh processes.
  restart_check model
  [[ ${checkpoints[*]} == 'initial created synced prepared advanced retired final' ]]
  [[ $(cat model.counter) == 74 ]]
  if compgen -G 'model.key-*' >/dev/null; then exit 1; fi
  echo "PASS file model cleared, no TPM or PKCS#11 evidence"
fi
