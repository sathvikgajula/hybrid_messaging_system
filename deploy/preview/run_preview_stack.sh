#!/usr/bin/env bash
# Sealed V3 private preview stack: controlled PQ cluster + Alice/Bob vaults + desktop.
# Production Gate D remains closed. Loopback-only; not a public deployment.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
# Stable owner-testing home (persists across restarts). Prior preview-live/ is preserved untouched.
PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-owner}"
CLUSTER="${SEALED_PREVIEW_CLUSTER:-$PREVIEW_HOME/cluster}"
SPOOL="$PREVIEW_HOME/sealed-preview-spool"
ALICE="$PREVIEW_HOME/alice"
BOB="$PREVIEW_HOME/bob"
PASS="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"
BASE_PORT="${SEALED_PREVIEW_BASE_PORT:-19440}"
CLI="$BIN/sealed-cli"
PKG_APP="$ROOT/build/preview-package/Sealed-V3-Preview.app/Contents/MacOS/Sealed-V3-Preview"
if [[ -x "$PKG_APP" ]]; then
  DESKTOP="$PKG_APP"
elif [[ -x "$BIN/sealed-desktop" ]]; then
  DESKTOP="$BIN/sealed-desktop"
else
  echo "FAIL: missing sealed-desktop / Sealed-V3-Preview.app" >&2
  exit 1
fi

if [[ "${1:-}" == "--stop" ]]; then
  bash "$ROOT/deploy/controlled/run_local_cluster.sh" --stop "$CLUSTER" || true
  pkill -f "Sealed-V3-Preview.*$PREVIEW_HOME" 2>/dev/null || true
  pkill -f "sealed-desktop.*$PREVIEW_HOME" 2>/dev/null || true
  echo "Preview stack stopped (account data preserved in $PREVIEW_HOME)."
  exit 0
fi

for need in sealed-cli sealed-mailbox-node sealed-authority-node; do
  [[ -x "$BIN/$need" ]] || { echo "FAIL: missing $BIN/$need" >&2; exit 1; }
done

mkdir -p "$PREVIEW_HOME" "$SPOOL"
# Do not pre-create vault roots — sealed-cli create requires exclusive mkdir.

if [[ ! -f "$CLUSTER/pki/ca.crt" ]]; then
  bash "$ROOT/deploy/controlled/provision_cluster.sh" "$CLUSTER"
fi

# Stop prior preview desktops for these vaults so CLI can open them, then restart cluster.
pkill -f "Sealed-V3-Preview.*$PREVIEW_HOME" 2>/dev/null || true
pkill -f "sealed-desktop.*$PREVIEW_HOME" 2>/dev/null || true
sleep 0.5
bash "$ROOT/deploy/controlled/run_local_cluster.sh" --stop "$CLUSTER" >/dev/null 2>&1 || true
bash "$ROOT/deploy/controlled/run_local_cluster.sh" "$BIN" "$CLUSTER" "$BASE_PORT"

MB_PORT=$((BASE_PORT + 20))
MB_PIN="$(tr -d '\n' <"$CLUSTER/pki/mailbox-1/spki.pin")"
CA="$CLUSTER/pki/ca.crt"

ensure_account() {
  local vault="$1" label="$2"
  if [[ ! -f "$vault/keys/wrapped.bin" ]]; then
    if [[ -e "$vault" ]]; then
      rmdir "$vault" 2>/dev/null || true
    fi
    printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" create "$label" >/dev/null
  else
    # Verify passphrase unwraps without regenerating the account.
    if ! printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" status >/dev/null 2>&1; then
      echo "FAIL: cannot unlock existing vault $vault with SEALED_PREVIEW_PASS." >&2
      echo "Account data was preserved. Fix the passphrase or set SEALED_PREVIEW_HOME to a new directory." >&2
      exit 1
    fi
  fi
}
ensure_account "$ALICE" "Alice"
ensure_account "$BOB" "Bob"

alice_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" identity-export "$PREVIEW_HOME/alice.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"
bob_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" identity-export "$PREVIEW_HOME/bob.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"

for vault in "$ALICE" "$BOB"; do
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" net-set mailbox "$MB_PORT" 0 "$CA" "$MB_PIN" >/dev/null
done
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" peer-pin "$bob_id" "$PREVIEW_HOME/bob.vk" Bob >/dev/null
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" peer-pin "$alice_id" "$PREVIEW_HOME/alice.vk" Alice >/dev/null
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" contact-add "$bob_id" Bob local >/dev/null || true
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" contact-add "$alice_id" Alice local >/dev/null || true

cat >"$PREVIEW_HOME/preview.env" <<EOF
SEALED_PREVIEW_SPOOL=$SPOOL
SEALED_PREVIEW_CLUSTER=$CLUSTER
SEALED_PREVIEW_MAILBOX_PORT=$MB_PORT
SEALED_PREVIEW_TRANSPORT=mailbox
SEALED_PREVIEW_ALLOW_SPOOL=0
SEALED_PREVIEW_PASS=$PASS
EOF

cat <<EOF
=== Sealed V3 Preview Stack Ready ===
Desktop:  $DESKTOP
Cluster:  $CLUSTER  (mailbox h2=$MB_PORT)
Alice:    $ALICE
Bob:      $BOB
Pass:     $PASS
Alice ID: $alice_id
Bob ID:   $bob_id
Spool:    DISABLED (mailbox-only)

Opening Alice and Bob (auto-unlock with development passphrase).
Stop later with: bash deploy/preview/run_preview_stack.sh --stop
EOF

export SEALED_PREVIEW_SPOOL="$SPOOL"
export SEALED_PREVIEW_TRANSPORT=mailbox
export SEALED_PREVIEW_ALLOW_SPOOL=0
# Separate stdin pipes — shared stdin would race and cause wrong/empty passphrase → GCM auth fail.
printf '%s\n' "$PASS" | "$DESKTOP" --passphrase-stdin "$ALICE" >"$PREVIEW_HOME/alice-app.log" 2>&1 &
printf '%s\n' "$PASS" | "$DESKTOP" --passphrase-stdin "$BOB" >"$PREVIEW_HOME/bob-app.log" 2>&1 &
wait
