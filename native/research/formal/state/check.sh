#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cp "$root"/*.tla "$work/"
cd "$work"
check(){
  local model=$1 invariant=$2
  printf 'INIT Init\nNEXT Next\nINVARIANT %s\n' "$invariant" >model.cfg
  local code=0
  java -XX:+UseParallelGC -cp "$TLA_JAR" tlc2.TLC -workers 1 -config model.cfg "$model" >log 2>&1 || code=$?
  if [[ $invariant == Safe ]]; then
    if [[ $code != 0 ]] || ! grep -Fq 'Model checking completed. No error has been found.' log; then
      cat log; exit 1
    fi
    grep -F 'distinct states found' log | tail -1
    "$APALACHE" check --init=Init --next=Next --inv=Safe --length=12 "$model.tla"
  elif [[ $code == 0 ]] || ! grep -Fq "Invariant $invariant is violated" log; then
    cat log; exit 1
  fi
  echo "PASS $model $invariant"
}
check Outbox Safe
check Outbox NoRetryCompletion
check Outbox NoAmbiguousHold
check Veto Safe
check Veto NoRebootApply
check Veto NoLateVeto
check Outbox NoOfflineReceipt
check Veto NoThirdVeto
check Veto NoSecondBootVeto
check Outbox NoReceiverRecovery
check Epochs Safe
check Epochs NoEviction
check Epochs NoFenceGap
check Epochs NoRetirement
