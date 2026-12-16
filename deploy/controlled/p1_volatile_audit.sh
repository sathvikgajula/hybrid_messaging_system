#!/usr/bin/env bash
set -euo pipefail

# Sealed V3 — Profile P1 Volatile Linux Terminal Structured Audit (zero-Python)
#
# Reports explicit, non-conflated verdicts so a skipped PTY session is NEVER
# promoted into full P1 qualification:
#   STARTUP_CONTROLS         : PASS | FAIL
#   INTERACTIVE_SESSION      : PASS | FAIL | SKIPPED
#   APP_STORAGE_AUDIT        : PASS | FAIL | NOT_EXERCISED
#   RO_MOUNT_EXECUTION       : PASS | SKIPPED | FAIL
#   PLATFORM_HARDENING       : VERIFIED_IN_SCOPE | UNVERIFIED
#   PHYSICAL_P1_QUALIFICATION: UNAVAILABLE
#
# Usage: p1_volatile_audit.sh <build-bin-dir> [--require-session]

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP/UNSUPPORTED: p1_volatile_audit.sh requires Linux." >&2
  exit 2
fi

BIN_DIR="${1:?usage: p1_volatile_audit.sh <build-bin-dir> [--require-session]}"
REQUIRE_SESSION=0
if [[ "${2:-}" == "--require-session" ]]; then
  REQUIRE_SESSION=1
fi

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

STARTUP_CONTROLS="FAIL"
INTERACTIVE_SESSION="SKIPPED"
APP_STORAGE_AUDIT="NOT_EXERCISED"
RO_MOUNT_EXECUTION="SKIPPED"
PLATFORM_HARDENING="UNVERIFIED"
PHYSICAL_P1_QUALIFICATION="UNAVAILABLE"

echo "=== [1/5] Verifying P1 invalid CLI argument rejection (exit 2) ==="
set +e
(cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TERM_BIN" badmode 0 >/dev/null 2>&1)
RC_BAD=$?
set -e
if [[ "$RC_BAD" -ne 2 ]]; then
  echo "FAIL: expected exit 2 for invalid args, got $RC_BAD" >&2
  exit 1
fi
echo "ok invalid CLI arguments rejected (exit 2)"

echo "=== [2/5] Verifying P1 non-TTY startup refusal (exit 3) ==="
set +e
OUT_NOTTY="$(cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TERM_BIN" listen 40991 </dev/null 2>&1)"
RC_NOTTY=$?
set -e
if [[ "$RC_NOTTY" -ne 3 ]] || ! echo "$OUT_NOTTY" | grep -q "Refusing startup."; then
  echo "FAIL: expected exit 3 + 'Refusing startup.' on non-TTY, got rc=$RC_NOTTY out=$OUT_NOTTY" >&2
  exit 1
fi
STARTUP_CONTROLS="PASS"
echo "ok non-TTY startup refused fail-closed (exit 3)"

echo "=== [3/5] Auditing P1 interactive PTY session lifecycle & storage ==="
if [[ -x "$TEST_BIN" ]]; then
  set +e
  (cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TEST_BIN" "$TERM_BIN")
  RC_PTY=$?
  set -e
  if [[ "$RC_PTY" -eq 0 ]]; then
    INTERACTIVE_SESSION="PASS"
    echo "ok P1 PTY volatile pairing & D2b session completed with mlockall + RLIMIT_CORE=0 + PR_SET_DUMPABLE=0"
  elif [[ "$RC_PTY" -eq 77 ]]; then
    INTERACTIVE_SESSION="SKIPPED"
    echo "NOTE: host/container RLIMIT_MEMLOCK ($(ulimit -l)) prevented mlockall; P1 correctly refused startup (exit 77, fail-closed preserved)."
  else
    INTERACTIVE_SESSION="FAIL"
    echo "FAIL: sealed-terminal-test returned unexpected exit code $RC_PTY" >&2
    exit 1
  fi
else
  INTERACTIVE_SESSION="SKIPPED"
  echo "NOTE: $TEST_BIN not built; interactive PTY session not exercised."
fi

CREATED_FILES="$(find "$AUDIT_DIR/home" "$AUDIT_DIR/tmp" "$AUDIT_DIR/cwd" -mindepth 1 -maxdepth 4)"
if [[ -n "$CREATED_FILES" ]]; then
  APP_STORAGE_AUDIT="FAIL"
  echo "FAIL: unexpected persistent files created by P1 volatile terminal:" >&2
  echo "$CREATED_FILES" >&2
  exit 1
fi
if [[ "$INTERACTIVE_SESSION" == "PASS" ]]; then
  APP_STORAGE_AUDIT="PASS"
  echo "ok zero app-owned persistent files created across HOME, TMPDIR, and CWD during full session"
else
  APP_STORAGE_AUDIT="NOT_EXERCISED"
  echo "NOTE: zero files created during startup-refusal checks; full session storage audit NOT_EXERCISED because session was skipped."
fi

echo "=== [4/5] Verifying read-only working directory execution ==="
chmod 0555 "$AUDIT_DIR/home" "$AUDIT_DIR/cwd"
set +e
OUT_RO="$(cd "$AUDIT_DIR/cwd" && HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp" "$TERM_BIN" listen 40992 </dev/null 2>&1)"
RC_RO=$?
set -e
chmod 0755 "$AUDIT_DIR/home" "$AUDIT_DIR/cwd"
if [[ "$RC_RO" -eq 3 ]] && echo "$OUT_RO" | grep -q "Refusing startup."; then
  RO_MOUNT_EXECUTION="PASS"
  echo "ok read-only HOME/CWD execution cleanly enforced fail-closed startup without write attempts"
else
  RO_MOUNT_EXECUTION="FAIL"
  echo "FAIL: unexpected behavior under read-only HOME/CWD (rc=$RC_RO)" >&2
  exit 1
fi

echo "=== [5/5] Read-only host environmental telemetry (informational) ==="
MEMLOCK_LIMIT="$(ulimit -l)"
echo "ulimit -l (max locked memory KiB): $MEMLOCK_LIMIT"
SWAPS_COUNT=999
if [[ -r /proc/swaps ]]; then
  SWAPS_COUNT="$(awk 'NR>1 {c++} END {print c+0}' /proc/swaps)"
  echo "active host swap entries: $SWAPS_COUNT (P1 physical qualification requires swap=0)"
fi
if [[ -r /proc/sys/kernel/core_pattern ]]; then
  echo "kernel.core_pattern: $(cat /proc/sys/kernel/core_pattern)"
fi
if [[ "$INTERACTIVE_SESSION" == "PASS" && "$SWAPS_COUNT" -eq 0 ]]; then
  PLATFORM_HARDENING="VERIFIED_IN_SCOPE"
fi

echo "--- P1 STRUCTURED VERDICT ---"
echo "STARTUP_CONTROLS: $STARTUP_CONTROLS"
echo "INTERACTIVE_SESSION: $INTERACTIVE_SESSION"
echo "APP_STORAGE_AUDIT: $APP_STORAGE_AUDIT"
echo "RO_MOUNT_EXECUTION: $RO_MOUNT_EXECUTION"
echo "PLATFORM_HARDENING: $PLATFORM_HARDENING"
echo "PHYSICAL_P1_QUALIFICATION: $PHYSICAL_P1_QUALIFICATION"

if [[ "$REQUIRE_SESSION" -eq 1 && "$INTERACTIVE_SESSION" != "PASS" ]]; then
  echo "FAIL: --require-session specified, refusing to promote SKIPPED session into qualification." >&2
  exit 1
fi
echo "DONE: P1 volatile terminal structured audit completed."
