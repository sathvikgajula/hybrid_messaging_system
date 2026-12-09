#!/usr/bin/env bash
# Sealed V3 private preview: two independent desktop vaults + shared local D2b spool.
# Production Gate D remains closed. This uses development-candidate D2b APIs only.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
DESKTOP="$BIN/sealed-desktop"
CLI="$BIN/sealed-cli"
PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-accounts}"
SPOOL="$PREVIEW_HOME/sealed-preview-spool"
ALICE="$PREVIEW_HOME/alice"
BOB="$PREVIEW_HOME/bob"
PASS="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"

if [[ ! -x "$DESKTOP" ]]; then
  echo "FAIL: missing $DESKTOP — build sealed-desktop first." >&2
  exit 1
fi

mkdir -p "$SPOOL" "$ALICE" "$BOB"

ensure_account() {
  local vault="$1" label="$2"
  if [[ -f "$vault/keys/wrapped.bin" ]]; then
    return 0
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

alice_id=""
bob_id=""
if [[ -x "$CLI" && -f "$ALICE/keys/wrapped.bin" ]]; then
  alice_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" identity-export "$PREVIEW_HOME/alice.vk" 2>/dev/null | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p' | head -1)"
  bob_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" identity-export "$PREVIEW_HOME/bob.vk" 2>/dev/null | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p' | head -1)"
fi

cat <<EOF
=== Sealed V3 Private Preview ===
Unaudited development build. Production Gate D remains closed.

Vaults:
  Alice: $ALICE
  Bob:   $BOB
Shared preview spool:
  $SPOOL

Passphrase (development only): $PASS

EOF

if [[ -n "$alice_id" && -n "$bob_id" ]]; then
  cat <<EOF
Device IDs (paste into Direct Messages peer field):
  Alice device: $alice_id
  Bob device:   $bob_id

Suggested flow:
  1. In each window open tab "Direct Messages (Dev)".
  2. Click "Publish Prekey to Spool" on BOTH Alice and Bob.
  3. Alice: paste Bob's device ID into Peer field → type message → Send.
  4. Bob: paste Alice's device ID → wait ~1s for inbound → reply.
EOF
else
  cat <<EOF
On first GUI unlock/create, use the same development passphrase above.
After both accounts exist, re-run this script to print device IDs,
or copy Device IDs from each window header (Account / Device lines).
EOF
fi

export SEALED_PREVIEW_SPOOL="$SPOOL"
echo
echo "Launching Alice and Bob desktop windows..."
"$DESKTOP" "$ALICE" &
alice_pid=$!
"$DESKTOP" "$BOB" &
bob_pid=$!
echo "Alice pid=$alice_pid  Bob pid=$bob_pid"
echo "Enter the development passphrase in each unlock dialog."
wait
