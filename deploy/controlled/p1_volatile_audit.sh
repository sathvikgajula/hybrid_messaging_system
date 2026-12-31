#!/usr/bin/env bash
# Linux P1 terminal audit. A skipped PTY session supplies no storage evidence.
set -euo pipefail
umask 077
unset CDPATH

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP/UNSUPPORTED: p1_volatile_audit.sh requires Linux." >&2
  exit 2
fi
if (( $# < 1 || $# > 2 )) || [[ -z "$1" || "$1" == -* ]] ||
   { (( $# == 2 )) && [[ "$2" != --require-session ]]; }; then
  echo "Usage: p1_volatile_audit.sh <build-bin-dir> [--require-session]" >&2
  exit 2
fi

# Resolve before entering the isolated working directory.
BIN_DIR="$(cd -- "$1" && pwd -P)"
TERM_BIN="$BIN_DIR/sealed-volatile-terminal"
TEST_BIN="$BIN_DIR/sealed-terminal-test"
if [[ ! -f "$TERM_BIN" || ! -x "$TERM_BIN" ]]; then
  echo "FAIL: missing executable sealed-volatile-terminal" >&2
  exit 1
fi

STARTUP_CONTROLS=FAIL
INTERACTIVE_SESSION=SKIPPED
APP_STORAGE_AUDIT=NOT_EXERCISED
MODE_0555_STARTUP=SKIPPED
AUDIT_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sealed-p1-audit.XXXXXXXX")"
AUDIT_DIR="$(cd -- "$AUDIT_DIR" && pwd -P)"
cleanup() {
  echo "--- P1 STRUCTURED VERDICT ---"
  echo "STARTUP_CONTROLS: $STARTUP_CONTROLS"
  echo "INTERACTIVE_SESSION: $INTERACTIVE_SESSION"
  echo "APP_STORAGE_AUDIT: $APP_STORAGE_AUDIT"
  echo "MODE_0555_STARTUP: $MODE_0555_STARTUP"
  echo "RO_MOUNT_EXECUTION: NOT_EXERCISED"
  echo "PLATFORM_HARDENING: UNVERIFIED"
  echo "PHYSICAL_P1_QUALIFICATION: UNAVAILABLE"
  rm -rf -- "$AUDIT_DIR"
}
trap cleanup EXIT
mkdir "$AUDIT_DIR/home" "$AUDIT_DIR/tmp" "$AUDIT_DIR/cwd"

isolated() (
  cd "$AUDIT_DIR/cwd" || exit 1
  export HOME="$AUDIT_DIR/home" TMPDIR="$AUDIT_DIR/tmp"
  "$@"
)

check_refusal() {
  local output rc=0
  output="$(isolated "$TERM_BIN" listen "$1" </dev/null 2>&1)" || rc=$?
  if [[ "$rc" != 3 || "$output" != *"Refusing startup."* ]]; then
    echo "FAIL: expected non-TTY startup refusal (exit 3), got $rc" >&2
    return 1
  fi
}

# Count any remaining entry, including hidden files and subdirectories.
# No claim about transient writes, open descriptors or other locations.
check_residue() {
  local entries
  if ! entries="$(find "$AUDIT_DIR/home" "$AUDIT_DIR/tmp" "$AUDIT_DIR/cwd" -mindepth 1 -prune -print)" ||
     [[ -n "$entries" ]]; then
    APP_STORAGE_AUDIT=FAIL
    echo "FAIL: cannot confirm empty HOME, TMPDIR and CWD" >&2
    return 1
  fi
}

rc=0
isolated "$TERM_BIN" badmode 0 >/dev/null 2>&1 || rc=$?
if [[ "$rc" != 2 ]]; then
  echo "FAIL: expected invalid argument rejection (exit 2), got $rc" >&2
  exit 1
fi
check_refusal 40991
STARTUP_CONTROLS=PASS
check_residue

if [[ -f "$TEST_BIN" && -x "$TEST_BIN" ]]; then
  rc=0
  result="$(isolated "$TEST_BIN" "$TERM_BIN" 2>&1)" || rc=$?
  if [[ "$rc" == 0 && "$result" == 'volatile-terminal-ok' ]]; then
    INTERACTIVE_SESSION=PASS
  elif [[ "$rc" == 77 ]]; then
    echo "NOTE: startup protection unavailable, pairing skipped."
  else
    INTERACTIVE_SESSION=FAIL
    echo "FAIL: PTY session lacked a clean completion marker (exit $rc)" >&2
    exit 1
  fi
else
  echo "NOTE: sealed-terminal-test unavailable, pairing skipped."
fi
check_residue

# Directory permissions alone cannot verify execution on a read-only mount.
MODE_0555_STARTUP=FAIL
chmod 0555 "$AUDIT_DIR/home" "$AUDIT_DIR/cwd"
check_refusal 40992
chmod 0700 "$AUDIT_DIR/home" "$AUDIT_DIR/cwd"
MODE_0555_STARTUP=PASS
check_residue
if [[ "$INTERACTIVE_SESSION" == PASS ]]; then
  APP_STORAGE_AUDIT=PASS
fi

echo "Locked memory limit (KiB): $(ulimit -l)"
if [[ -r /proc/swaps ]]; then
  awk 'NR>1 {c++} END {print "Active swap entries:", c+0}' /proc/swaps
fi
if [[ "${2:-}" == --require-session && "$INTERACTIVE_SESSION" != PASS ]]; then
  echo "FAIL: --require-session needs successful PTY pairing." >&2
  exit 1
fi
