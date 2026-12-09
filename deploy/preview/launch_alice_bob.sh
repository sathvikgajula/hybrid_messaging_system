#!/usr/bin/env bash
# Sealed V3 private preview: two desktop vaults for Alice/Bob.
# Prefer deploy/preview/run_preview_stack.sh (mailbox cluster + spool disabled).
# Production Gate D remains closed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
DESKTOP="$BIN/sealed-desktop"
CLI="$BIN/sealed-cli"
PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-accounts}"
ALICE="$PREVIEW_HOME/alice"
BOB="$PREVIEW_HOME/bob"
PASS="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"

if [[ ! -x "$DESKTOP" ]]; then
  echo "FAIL: missing $DESKTOP — build sealed-desktop first." >&2
  exit 1
fi

mkdir -p "$PREVIEW_HOME"

ensure_account() {
  local vault="$1" label="$2"
  if [[ -f "$vault/keys/wrapped.bin" ]]; then
    return 0
  fi
  if [[ -e "$vault" ]]; then
    rmdir "$vault" 2>/dev/null || true
  fi
  if [[ ! -x "$CLI" ]]; then
    echo "Creating $label via GUI on first launch (CLI unavailable)."
    return 0
  fi
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" create "$label" >/dev/null
  echo "Created development vault: $label ($vault)"
}

ensure_account "$ALICE" "Alice"
ensure_account "$BOB" "Bob"

cat <<EOF
=== Sealed V3 Private Preview ===
Unaudited development build. Production Gate D remains closed.

Vaults:
  Alice: $ALICE
  Bob:   $BOB
Passphrase (development only): $PASS

Use run_preview_stack.sh for the mailbox cluster. With SEALED_PREVIEW_ALLOW_SPOOL=0,
Publish Identity / Send / Call use PQ mailbox HTTP/2 only.
EOF

export SEALED_PREVIEW_ALLOW_SPOOL="${SEALED_PREVIEW_ALLOW_SPOOL:-0}"
export SEALED_PREVIEW_TRANSPORT="${SEALED_PREVIEW_TRANSPORT:-mailbox}"
echo
echo "Launching Alice and Bob desktop windows..."
"$DESKTOP" "$ALICE" &
alice_pid=$!
"$DESKTOP" "$BOB" &
bob_pid=$!
echo "Alice pid=$alice_pid  Bob pid=$bob_pid"
echo "Enter the development passphrase in each unlock dialog."
wait
