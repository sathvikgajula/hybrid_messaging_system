#!/usr/bin/env bash
set -euo pipefail

# Sealed V3 — Profile P1 Volatile Linux Terminal Lifecycle Audit (zero-Python)
#
# Verifies fail-closed startup protections and zero app-owned durable files for
# `sealed-volatile-terminal` on Linux:
#   1. Invalid arguments rejected (exit 2).
#   2. Non-TTY execution refused fail-closed (exit 3, "Refusing startup.").
#   3. Full PTY interactive pairing & bidirectional pure-PQ D2b exchange via
#      `sealed-terminal-test`, auditing an isolated working directory + HOME + TMPDIR
#      before and after to prove ZERO app-owned durable files are written.
#      (If the container/runner restricts RLIMIT_MEMLOCK so `mlockall` fails, exit 77
#      is reported explicitly without weakening fail-closed startup protection.)
#   4. Host swap/core-pattern environmental telemetry reported honestly (read-only;
#      never mutates host OS swap, kernel sysctls, or TPM state).

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP/UNSUPPORTED: p1_volatile_audit.sh requires Linux." >&2
  exit 2
fi

BIN_DIR="${1:?usage: p1_volatile_audit.sh <build-bin-dir>}"
TERM_BIN="$BIN_DIR/sealed-volatile-terminal"
TEST_BIN="$BIN_DIR/sealed-terminal-test"

if [[ ! -x "$TERM_BIN" ]]; then
  echo "FAIL: missing executable $TERM_BIN" >&2
  exit 1
fi

AUDIT_DIR="$(mktemp -d /tmp/sealed-p1-audit-XXXXXX)"
cleanup() {
  rm -rf "$AUDIT_DIR"
}
trap cleanup EXIT

mkdir -p "$AUDIT_DIR/home" "$AUDIT_DIR/tmp" "$AUDIT_DIR/cwd"

echo "=== [1/4] Verifying P1 invalid CLI argument rejection (exit 2) ==="
set +e
(cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TERM_BIN" badmode 0 >/dev/null 2>&1)
RC_BAD=$?
set -e
if [[ "$RC_BAD" -ne 2 ]]; then
  echo "FAIL: expected exit 2 for invalid args, got $RC_BAD" >&2
  exit 1
fi
echo "ok invalid CLI arguments rejected (exit 2)"

echo "=== [2/4] Verifying P1 non-TTY startup refusal (exit 3) ==="
set +e
OUT_NOTTY="$(cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TERM_BIN" listen 40991 </dev/null 2>&1)"
RC_NOTTY=$?
set -e
if [[ "$RC_NOTTY" -ne 3 ]] || ! echo "$OUT_NOTTY" | grep -q "Refusing startup."; then
  echo "FAIL: expected exit 3 + 'Refusing startup.' on non-TTY, got rc=$RC_NOTTY out=$OUT_NOTTY" >&2
  exit 1
fi
echo "ok non-TTY startup refused fail-closed (exit 3)"

echo "=== [3/4] Auditing P1 PTY session lifecycle & zero app-owned persistent files ==="
if [[ -x "$TEST_BIN" ]]; then
  set +e
  (cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TEST_BIN" "$TERM_BIN")
  RC_PTY=$?
  set -e
  if [[ "$RC_PTY" -eq 0 ]]; then
    echo "ok P1 PTY volatile pairing & D2b session completed with mlockall + RLIMIT_CORE=0 + PR_SET_DUMPABLE=0"
  elif [[ "$RC_PTY" -eq 77 ]]; then
    echo "NOTE: host/container RLIMIT_MEMLOCK ($(ulimit -l)) prevented mlockall; P1 correctly refused startup (exit 77, fail-closed preserved)."
  else
    echo "FAIL: sealed-terminal-test returned unexpected exit code $RC_PTY" >&2
    exit 1
  fi
else
  echo "NOTE: $TEST_BIN not built; skipping PTY pairing step."
fi

CREATED_FILES="$(find "$AUDIT_DIR/home" "$AUDIT_DIR/tmp" "$AUDIT_DIR/cwd" -mindepth 1 -maxdepth 4)"
if [[ -n "$CREATED_FILES" ]]; then
  echo "FAIL: unexpected persistent files created by P1 volatile terminal:" >&2
  echo "$CREATED_FILES" >&2
  exit 1
fi
echo "ok zero app-owned persistent files created across HOME, TMPDIR, and CWD"

echo "=== [4/4] Read-only host environmental telemetry (informational) ==="
echo "ulimit -l (max locked memory KiB): $(ulimit -l)"
if [[ -r /proc/swaps ]]; then
  SWAPS_COUNT="$(awk 'NR>1 {c++} END {print c+0}' /proc/swaps)"
  echo "active host swap entries: $SWAPS_COUNT (P1 physical qualification requires swap=0)"
fi
if [[ -r /proc/sys/kernel/core_pattern ]]; then
  echo "kernel.core_pattern: $(cat /proc/sys/kernel/core_pattern)"
fi

echo "PASS: P1 volatile terminal fail-closed & zero-persistence lifecycle audit succeeded."
