#!/usr/bin/env bash
# Sealed V3 private preview stack: controlled PQ cluster + Alice/Bob vaults + desktop.
# Production Gate D remains closed. Loopback-only; not a public deployment.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-live}"
CLUSTER="${SEALED_PREVIEW_CLUSTER:-$PREVIEW_HOME/cluster}"
SPOOL="$PREVIEW_HOME/sealed-preview-spool"
ALICE="$PREVIEW_HOME/alice"
BOB="$PREVIEW_HOME/bob"
PASS="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"
BASE_PORT="${SEALED_PREVIEW_BASE_PORT:-19440}"
DESKTOP="$BIN/sealed-desktop"
CLI="$BIN/sealed-cli"

if [[ "${1:-}" == "--stop" ]]; then
  bash "$ROOT/deploy/controlled/run_local_cluster.sh" --stop "$CLUSTER" || true
  pkill -f "sealed-desktop.*$PREVIEW_HOME" 2>/dev/null || true
  echo "Preview stack stopped."
  exit 0
fi

for need in sealed-desktop sealed-cli sealed-mailbox-node sealed-authority-node sealed-witness-node; do
  [[ -x "$BIN/$need" ]] || { echo "FAIL: missing $BIN/$need" >&2; exit 1; }
done

mkdir -p "$PREVIEW_HOME" "$SPOOL"
# Do not pre-create vault roots — sealed-cli create requires exclusive mkdir.

if [[ ! -f "$CLUSTER/pki/ca.crt" ]]; then
  bash "$ROOT/deploy/controlled/provision_cluster.sh" "$CLUSTER"
fi

# Restart cluster cleanly.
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
  fi
}
ensure_account "$ALICE" "Alice"
ensure_account "$BOB" "Bob"

alice_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" identity-export "$PREVIEW_HOME/alice.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"
bob_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" identity-export "$PREVIEW_HOME/bob.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"

# Configure mailbox endpoint + cross-pin identities as local-verified contacts.
for vault in "$ALICE" "$BOB"; do
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" net-set mailbox "$MB_PORT" 0 "$CA" "$MB_PIN" >/dev/null
done
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" peer-pin "$bob_id" "$PREVIEW_HOME/bob.vk" Bob >/dev/null
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" peer-pin "$alice_id" "$PREVIEW_HOME/alice.vk" Alice >/dev/null
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" contact-add "$bob_id" Bob local >/dev/null || true
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" contact-add "$alice_id" Alice local >/dev/null || true

# Publish prekeys into mailbox-1 via a tiny CLI helper using sealed-cli file + desktop will also publish.
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" prekey-export "$PREVIEW_HOME/alice.slpk1" >/dev/null
printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" prekey-export "$PREVIEW_HOME/bob.slpk1" >/dev/null

# Spool copies are intentionally not used for delivery (ALLOW_SPOOL=0).
# Identity/prekeys are published from the desktop Publish Identity action over the mailbox.

cat >"$PREVIEW_HOME/preview.env" <<EOF
SEALED_PREVIEW_SPOOL=$SPOOL
SEALED_PREVIEW_CLUSTER=$CLUSTER
SEALED_PREVIEW_MAILBOX_PORT=$MB_PORT
SEALED_PREVIEW_TRANSPORT=mailbox
SEALED_PREVIEW_ALLOW_SPOOL=0
EOF

cat <<EOF
=== Sealed V3 Preview Stack Ready ===
Cluster:  $CLUSTER  (mailbox h2=$MB_PORT)
Alice:    $ALICE
Bob:      $BOB
Pass:     $PASS
Alice ID: $alice_id
Bob ID:   $bob_id
Spool:    DISABLED (mailbox-only; SEALED_PREVIEW_ALLOW_SPOOL=0)

Opening two desktop windows. Publish Identity on each, then Send / Audio Call / Video Call.
EOF

export SEALED_PREVIEW_SPOOL="$SPOOL"
export SEALED_PREVIEW_TRANSPORT=mailbox
export SEALED_PREVIEW_ALLOW_SPOOL=0
"$DESKTOP" "$ALICE" &
"$DESKTOP" "$BOB" &
wait
