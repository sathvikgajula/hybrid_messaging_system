#!/usr/bin/env bash
set -euo pipefail

# Zero-Python reproducible ProVerif verification harness for Sealed V3 D2b.
# Executes all four D2b symbolic models and strictly asserts EVERY expected
# security property (true) and EVERY non-vacuity reachability check (false).

if ! command -v proverif >/dev/null 2>&1; then
  echo "FAIL: proverif binary not found on PATH" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FORMAL_DIR="$(cd "$SCRIPT_DIR/../research/formal" && pwd)"

echo "=== ProVerif version ==="
proverif -help | head -n 3 || true

run_and_check() {
  local model="$1"
  shift
  local path="$FORMAL_DIR/$model"
  local log_file
  log_file="$(mktemp)"
  trap 'rm -f "$log_file"' RETURN

  echo ""
  echo "=== Executing ProVerif on $model ==="
  proverif "$path" | tee "$log_file"

  local summary
  summary="$(grep -E '^RESULT ' "$log_file" || true)"
  if [[ -z "$summary" ]]; then
    echo "FAIL: no RESULT lines emitted for $model" >&2
    exit 1
  fi

  local expected
  for expected in "$@"; do
    if ! grep -Fq "$expected" "$log_file"; then
      echo "FAIL ($model): expected exact result substring not found: $expected" >&2
      echo "Actual RESULT lines:" >&2
      echo "$summary" >&2
      exit 1
    fi
  done

  local actual_count expected_count
  actual_count="$(grep -cE '^RESULT ' "$log_file")"
  expected_count="$#"
  if [[ "$actual_count" -ne "$expected_count" ]]; then
    echo "FAIL ($model): expected $expected_count RESULT lines, got $actual_count" >&2
    echo "$summary" >&2
    exit 1
  fi
  echo "PASS: $model ($actual_count/$expected_count assertions verified)"
}

# 1. Core D2b model: 3 reachability checks (false) + 2 secrecy (true) + 3 injective auth (true)
run_and_check "gate_d_d2b.pv" \
  "RESULT not event(BobRecvDM0(a,b,m)) is false." \
  "RESULT not event(AliceConfirmed(a,b,rk)) is false." \
  "RESULT not event(BobRecvDM1(a,b,m)) is false." \
  "RESULT not attacker(dm0_secret[]) is true." \
  "RESULT not attacker(dm1_secret[]) is true." \
  "RESULT inj-event(BobAcceptInit(a,b,spk,opk,rk)) ==> inj-event(AliceInit(a,b,spk,opk,rk)) is true." \
  "RESULT inj-event(AliceConfirmed(a,b,rk)) ==> inj-event(BobConfirm(a,b,rk)) is true." \
  "RESULT inj-event(BobRecvDM1(a,b,m)) ==> inj-event(AliceSendDM1(a,b,m)) is true."

# 2. Forward Secrecy model (phase-1 leak of skA, skB, spkB_sk): 2 reachability (false) + 2 FS secrecy (true)
run_and_check "gate_d_d2b_fs.pv" \
  "RESULT not event(BobRecvDM0(a,b,m)) is false." \
  "RESULT not event(BobRecvDM1(a,b,m)) is false." \
  "RESULT not attacker_p1(dm0_secret[]) is true." \
  "RESULT not attacker_p1(dm1_secret[]) is true."

# 3. PCS Healing model (explicit rk0 leak -> passive healing turn -> active DM1):
#    reachability (false), dm0 compromised (false), dm1 healed (true), dm1 auth healed (true)
run_and_check "gate_d_d2b_pcs.pv" \
  "RESULT not event(BobRecvDM1(a,b,m)) is false." \
  "RESULT not attacker(dm0_secret[]) is false." \
  "RESULT not attacker(dm1_secret[]) is true." \
  "RESULT inj-event(BobRecvDM1(a,b,m)) ==> inj-event(AliceSendDM1(a,b,m)) is true."

# 4. KCI Resistance model (full responder leak skB, spkB_sk, opkB_sk):
#    reachability (false) + injective initiator auth holds (true)
run_and_check "gate_d_d2b_kci.pv" \
  "RESULT not event(BobAcceptInit(a,b,spk,opk,rk)) is false." \
  "RESULT inj-event(BobAcceptInit(a,b,spk,opk,rk)) ==> inj-event(AliceInit(a,b,spk,opk,rk)) is true."

echo ""
echo "ALL 18 PROVERIF FORMAL ASSERTIONS ACROSS 4 D2b MODELS PASSED."
