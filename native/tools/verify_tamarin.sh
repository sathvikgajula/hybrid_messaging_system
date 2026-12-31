#!/usr/bin/env bash
# Zero-Python Tamarin 1.12.0 + Maude 3.5.1 + arithmetic bounds verification runner
# for Sealed V3 (P0.3 + P1 PreviewBoundary + negative controls).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TAM_DIR="$(cd "$SCRIPT_DIR/../research/formal/tamarin" && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

# 1. Exhaustive finite arithmetic & framing bounds check (bounds.cpp == bounds.csv)
"${CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -Werror -pedantic "$TAM_DIR/bounds.cpp" -o "$OUT/bounds"
"$OUT/bounds" >"$OUT/bounds.csv"
diff -u "$TAM_DIR/bounds.csv" "$OUT/bounds.csv"
echo "PASS: bounds.cpp exhaustive finite checks match bounds.csv"

if [[ "${1:-}" == "--arithmetic-only" ]]; then
  exit 0
fi

command -v maude >/dev/null 2>&1 || { echo "FAIL: maude not on PATH" >&2; exit 1; }
command -v tamarin-prover >/dev/null 2>&1 || { echo "FAIL: tamarin-prover not on PATH" >&2; exit 1; }
tamarin-prover --version +RTS -N1 -RTS

run_tamarin_model() {
  local model="$1"
  local prove_arg="$2"
  local expected_bad="$3"
  shift 3
  local queries=("$@")
  local log="$OUT/$model.log"

  local spthy_path="$TAM_DIR/$model.spthy"
  if [[ ! -f "$spthy_path" && -f "$SCRIPT_DIR/../research/$model.spthy" ]]; then
    spthy_path="$SCRIPT_DIR/../research/$model.spthy"
  fi
  if command -v timeout >/dev/null 2>&1; then
    timeout 150s tamarin-prover "$spthy_path" "$prove_arg" \
      --derivcheck-timeout=60 --stop-on-trace=SEQDFS --quit-on-warning +RTS -N2 -M1050m -RTS >"$log" 2>&1 || {
        tail -30 "$log" >&2
        echo "FAIL: tamarin-prover failed on $model" >&2
        exit 1
      }
  else
    tamarin-prover "$spthy_path" "$prove_arg" \
      --derivcheck-timeout=60 --stop-on-trace=SEQDFS --quit-on-warning +RTS -N2 -M1050m -RTS >"$log" 2>&1 || {
        tail -30 "$log" >&2
        echo "FAIL: tamarin-prover failed on $model" >&2
        exit 1
      }
  fi

  grep -Fq 'All wellformedness checks were successful.' "$log" || {
    echo "FAIL ($model): wellformedness check failed" >&2
    exit 1
  }
  sed -n '/^summary of summaries:/,$p' "$log" >"$OUT/summary"
  local q verdict
  for q in "${queries[@]}"; do
    verdict="verified"
    if [[ "$q" == "$expected_bad" ]]; then verdict="falsified - found trace"; fi
    if [[ "$(grep -Ec "^  $q [(](all-traces|exists-trace)[)]: $verdict [(][0-9]+ steps?[)]" "$OUT/summary")" -ne 1 ]]; then
      cat "$OUT/summary" >&2
      echo "FAIL ($model): unexpected verdict for $q (expected $verdict)" >&2
      exit 1
    fi
  done
  if [[ "$model" != "NegativeStaleCopy" ]]; then
    local total_found
    total_found="$(grep -Ec '^  [[:alnum:]_]+ [(](all-traces|exists-trace)[)]:' "$OUT/summary")"
    if [[ "$total_found" -ne "${#queries[@]}" ]]; then
      cat "$OUT/summary" >&2
      echo "FAIL ($model): expected ${#queries[@]} lemmas, found $total_found" >&2
      exit 1
    fi
  fi
  echo "PASS: $model (${#queries[@]} lemmas checked; expected falsification: $expected_bad)"
}

MAIN_Q=(executable_legal_recovery executable_veto_commit mutual_exclusion_veto_apply no_repeated_apply veto_ordered_before_apply_blocks recovery_requires_full_quorum)
UI_Q=(preview_then_success preview_without_effect confirmed_and_verified_first at_most_one_effect_per_id no_sibling_commit retired_parent_cannot_commit)
ACCT_Q=(executable_legal_recovery executable_veto_commit single_apply_per_account_parent mutual_exclusion_veto_apply veto_received_blocks_apply receipt_and_clock_before_apply recovery_requires_full_quorum)
CHECKER_Q=(veto_reachable apply_reachable only_authorized_veto veto_excludes_apply one_veto withheld_veto_does_not_prevent_apply)

run_tamarin_model "RecoveryObserved" "--prove" "none" "${MAIN_Q[@]}"
run_tamarin_model "RecoveryRelaxed" "--prove" "none" "${MAIN_Q[@]}" two_reboots_before_success
run_tamarin_model "RecoveryAccountHead" "--prove" "none" "${ACCT_Q[@]}"
run_tamarin_model "PreviewBoundary" "--prove" "none" "${UI_Q[@]}"
run_tamarin_model "NegativePreviewBoundary" "--prove" "confirmed_and_verified_first" "${UI_Q[@]}"
run_tamarin_model "NegativeStaleCopy" "--prove=mutual_exclusion_veto_apply" "mutual_exclusion_veto_apply" mutual_exclusion_veto_apply
run_tamarin_model "CheckerVeto" "--prove" "none" "${CHECKER_Q[@]}"

run_tamarin_model "SupersededReceive" "--prove" "none" restart_and_commit restart_and_expire \
  issued_context one_delivery expiry_excludes_delivery committed_receipt_only

run_tamarin_model "EpochWindow" "--prove" "none" durable_delivery retirement stale_candidate stale_cannot_commit durable_once \
  no_revival two_steps interrupted_write_never_commits receipt_has_commit
run_tamarin_model "QuotaSpend" "--prove" "none" usable within_issued_budget at_most_once revoked_is_final
run_tamarin_model "NegativeQuotaCopy" "--prove" "at_most_once" at_most_once

echo "ALL 11 TAMARIN FORMAL MODELS (59 LEMMAS: 56 VERIFIED + 3 EXPECTED NEGATIVE CONTROLS) VERIFIED."
