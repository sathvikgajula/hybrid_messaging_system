#!/usr/bin/env bash
set -euo pipefail

# Zero-Python reproducible ProVerif verification harness for Sealed V3.
# Executes all D2b, guarded recovery, weakened negative-control, and committee
# epoch-separation symbolic models, failing on tool errors, unknown results,
# missing queries, or unexpected verdicts. Never uses a blanket grep for "true".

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
  if ! proverif "$path" >"$log_file" 2>&1; then
    cat "$log_file" >&2
    echo "FAIL: proverif exited non-zero on $model" >&2
    exit 1
  fi
  cat "$log_file"

  if grep -Eq 'cannot be proved|Error:' "$log_file"; then
    echo "FAIL ($model): ProVerif emitted an unknown/unproved result or syntax error" >&2
    exit 1
  fi

  local summary
  summary="$(grep -E '^RESULT ' "$log_file" || true)"
  if [[ -z "$summary" ]]; then
    echo "FAIL: no RESULT lines emitted for $model" >&2
    exit 1
  fi

  local expected
  for expected in "$@"; do
    if ! grep -Fqx "$expected" "$log_file"; then
      echo "FAIL ($model): expected exact RESULT line not found: $expected" >&2
      echo "Actual RESULT lines:" >&2
      echo "$summary" >&2
      exit 1
    fi
    if [[ "$expected" == "RESULT not event("*")"*" is false." ]]; then
      if ! grep -B1 -Fx "$expected" "$log_file" | grep -Fq "A trace has been found."; then
        echo "FAIL ($model): existential witness lacked 'A trace has been found.' before: $expected" >&2
        exit 1
      fi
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
run_and_check "gate_d_d2b_pcs.pv" \
  "RESULT not event(BobRecvDM1(a,b,m)) is false." \
  "RESULT not attacker(dm0_secret[]) is false." \
  "RESULT not attacker(dm1_secret[]) is true." \
  "RESULT inj-event(BobRecvDM1(a,b,m)) ==> inj-event(AliceSendDM1(a,b,m)) is true."

# 4. KCI Resistance model (full responder leak skB, spkB_sk, opkB_sk):
run_and_check "gate_d_d2b_kci.pv" \
  "RESULT not event(BobAcceptInit(a,b,spk,opk,rk)) is false." \
  "RESULT inj-event(BobAcceptInit(a,b,spk,opk,rk)) ==> inj-event(AliceInit(a,b,spk,opk,rk)) is true."

# 5. Guarded Recovery model (2 simultaneous attempts, canonical AttemptId, recovery authority,
#    anchor + 2 distinct enrolled guardians, explicit opt_sig veto handling):
#    2 reachability witnesses (false + verified trace) + 3 safety properties (true)
run_and_check "guarded_recovery_veto.pv" \
  "RESULT not event(RecoveryApplied(aid_8,r)) is false." \
  "RESULT not event(VetoCommitted(aid_8)) is false." \
  "RESULT inj-event(RecoveryApplied(make_attempt_id(ver,oldR,newR,pol,ros,ep_2,ch,anc,exp),newR)) ==> event(RecoveryAuthSigned(oldR,newR,ep_2)) && inj-event(AnchorApproved(make_attempt_id(ver,oldR,newR,pol,ros,ep_2,ch,anc,exp))) is true." \
  "RESULT event(RecoveryApplied(aid_8,newR)) ==> event(AnchorApproved(aid_8)) && event(GuardianApproved(g1,aid_8)) && event(GuardianApproved(g2,aid_8)) && g1 ≠ g2 is true." \
  "RESULT event(VetoCommitted(aid_8)) ==> event(VetoIssued(aid_8)) is true."

# 6. Negative-control weakened recovery fixture (omits gA <> gB):
#    MUST lose the distinct-guardians safety property (evaluates to FALSE)
run_and_check "guarded_recovery_veto_weak.pv" \
  "RESULT event(RecoveryApplied(aid_3,newR)) ==> event(AnchorApproved(aid_3)) && event(GuardianApproved(g1,aid_3)) && event(GuardianApproved(g2,aid_3)) && g1 ≠ g2 is false."

# 7. Committee epoch separation & share confidentiality model:
#    1 reachability witness (false + verified trace) + 2 safety properties (true)
run_and_check "committee_epoch_separation.pv" \
  "RESULT not event(SuccessorAccepted(ep_1,s_2)) is false." \
  "RESULT not attacker(share_e1[]) is true." \
  "RESULT inj-event(SuccessorAccepted(ep_1,s_2)) ==> inj-event(SourceSent(ep_1,s_2)) is true."

echo ""
run_and_check "superseded_receive.pv" \
  "RESULT inj-event(Drained(p_1,s_1,e_1,i_1,m_1)) ==> inj-event(Issued(p_1,s_1,e_1,i_1,m_1)) is true." \
  "RESULT event(Drained(p_1,s_1,e_1,i_1,m_1)) ==> event(Reopened(s_1)) is true." \
  "RESULT not event(Delivered) is false."

run_and_check "epoch_exposure.pv" \
  "RESULT not attacker(past[]) is true." \
  "RESULT not attacker(retained[]) is false." \
  "RESULT not attacker(healed[]) is true." \
  "RESULT not attacker(compromised[]) is false." \
  "RESULT not event(Visible(x)) is false."
run_and_check "ordinary_authorship.pv" "RESULT Observational equivalence is true."

run_and_check "sparse_turn.pv" \
  "RESULT inj-event(Applied(s,e,m)) ==> inj-event(Staged(s,e,m)) is true." \
  "RESULT inj-event(Confirmed(s,e,m)) ==> inj-event(Applied(s,e,m)) is true." \
  "RESULT not attacker(payload[]) is true." \
  "RESULT not event(Confirmed(s,e,m)) is false." \
  "RESULT not event(RepliedAgain) is false."

# The two experiments must agree on the public algebra.
cmp <(sed '/^$/,$d' "$FORMAL_DIR/admission_swap.pv") \
    <(sed '/^(\* Independent reachability/,$d' "$FORMAL_DIR/admission_spend.pv")
run_and_check "admission_swap.pv" "RESULT Observational equivalence is true."
run_and_check "admission_spend.pv" \
  "RESULT inj-event(Accepted(e_1,r_1,n)) ==> inj-event(Issued(e_1,r_1,n)) is true." \
  "RESULT event(Accepted(e_1,r_1,n)) ==> event(Issued(e_1,r_1,n)) is true." \
  "RESULT not event(Both) is false." \
  "RESULT not event(Recovered) is false." \
  "RESULT not event(ReplayRejected) is false."

echo "ALL 47 PROVERIF FORMAL ASSERTIONS ACROSS 13 SEALED V3 MODELS PASSED."
