#!/usr/bin/env bash
# Sealed private preview stack: controlled loopback PQ mailbox cluster + Sealed.app launcher.
# Production Gate D remains closed. Loopback-only; not a public deployment.
#
# Usage:
#   bash deploy/preview/run_preview_stack.sh                # Start cluster + open Sealed (personal account)
#   bash deploy/preview/run_preview_stack.sh --alice-bob    # Start cluster + open Alice & Bob demo accounts
#   bash deploy/preview/run_preview_stack.sh --cluster-only # Start/verify loopback PQ mailbox cluster only
#   bash deploy/preview/run_preview_stack.sh --stop         # Stop owned preview apps & cluster (preserves data)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-owner}"
CLUSTER="${SEALED_PREVIEW_CLUSTER:-$PREVIEW_HOME/cluster}"
ALICE="$PREVIEW_HOME/alice"
BOB="$PREVIEW_HOME/bob"
PERSONAL="${SEALED_PERSONAL_ACCOUNT:-$PREVIEW_HOME/personal}"
PASS="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"
BASE_PORT="${SEALED_PREVIEW_BASE_PORT:-19440}"
MB_PORT=$((BASE_PORT + 20))
CLI="$BIN/sealed-cli"

PKG_APP="$ROOT/build/preview-package/Sealed.app/Contents/MacOS/Sealed"
if [[ -x "$PKG_APP" ]]; then
  DESKTOP="$PKG_APP"
elif [[ -x "$BIN/sealed-desktop" ]]; then
  DESKTOP="$BIN/sealed-desktop"
else
  echo "FAIL: missing Sealed.app or $BIN/sealed-desktop" >&2
  exit 1
fi

MODE="personal"
case "${1:-}" in
  --stop) MODE="stop" ;;
  --alice-bob) MODE="alice-bob" ;;
  --cluster-only) MODE="cluster-only" ;;
  ""|--personal) MODE="personal" ;;
  *)
    echo "Usage: $0 [--personal | --alice-bob | --cluster-only | --stop]" >&2
    exit 1
    ;;
esac

stop_owned_apps() {
  if [[ -d "$PREVIEW_HOME/app-pids" ]]; then
    for pf in "$PREVIEW_HOME/app-pids"/*.pid; do
      [[ -e "$pf" ]] || continue
      local pid
      pid="$(tr -d '\n' <"$pf" 2>/dev/null || true)"
      if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
      fi
      rm -f "$pf"
    done
  fi
}

if [[ "$MODE" == "stop" ]]; then
  stop_owned_apps
  bash "$ROOT/deploy/controlled/run_local_cluster.sh" --mailboxes-only --stop "$CLUSTER" || true
  echo "Preview stack stopped (all account data preserved in $PREVIEW_HOME)."
  exit 0
fi

for need in sealed-cli sealed-mailbox-node; do
  [[ -x "$BIN/$need" ]] || { echo "FAIL: missing $BIN/$need" >&2; exit 1; }
done

bash "$ROOT/deploy/controlled/check_mailbox_roots.sh" "$CLUSTER"
mkdir -p "$PREVIEW_HOME/app-pids" "$PREVIEW_HOME/username-index"

if [[ ! -f "$CLUSTER/pki/ca.crt" ]]; then
  bash "$ROOT/deploy/controlled/provision_cluster.sh" --mailboxes-only "$CLUSTER"
fi

cluster_healthy() {
  command -v nc >/dev/null 2>&1 && nc -z 127.0.0.1 "$MB_PORT" >/dev/null 2>&1
}

if ! cluster_healthy; then
  bash "$ROOT/deploy/controlled/run_local_cluster.sh" --mailboxes-only --stop "$CLUSTER" >/dev/null 2>&1 || true
  bash "$ROOT/deploy/controlled/run_local_cluster.sh" --mailboxes-only "$BIN" "$CLUSTER" "$BASE_PORT"
  ready=0
  for _ in $(seq 1 50); do
    if cluster_healthy; then
      ready=1
      break
    fi
    sleep 0.1
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "FAIL: mailbox port 127.0.0.1:$MB_PORT did not become ready. See $CLUSTER/logs/." >&2
    exit 1
  fi
fi

bash "$ROOT/deploy/controlled/check_mailbox_roots.sh" "$CLUSTER" --require-ready
MB_PIN="$(tr -d '\n' <"$CLUSTER/pki/mailbox-1/spki.pin")"
CA="$CLUSTER/pki/ca.crt"

# Non-secret preview environment configuration (auto-read by Sealed.app for every new account).
cat >"$PREVIEW_HOME/preview.env" <<EOF
SEALED_PREVIEW_HOME=$PREVIEW_HOME
SEALED_PREVIEW_CLUSTER=$CLUSTER
SEALED_PREVIEW_MAILBOX_PORT=$MB_PORT
SEALED_PREVIEW_TRANSPORT=mailbox
SEALED_PREVIEW_ALLOW_SPOOL=0
EOF

export SEALED_PREVIEW_HOME="$PREVIEW_HOME"
export SEALED_PREVIEW_CLUSTER="$CLUSTER"
export SEALED_PREVIEW_MAILBOX_PORT="$MB_PORT"
export SEALED_PREVIEW_TRANSPORT=mailbox
export SEALED_PREVIEW_ALLOW_SPOOL=0

if [[ "$MODE" == "cluster-only" ]]; then
  cat <<EOF
=== Sealed Private Preview Cluster Ready ===
Cluster:  $CLUSTER (loopback mailbox HTTP/2 on 127.0.0.1:$MB_PORT)
Preview:  $PREVIEW_HOME
Stop:     bash deploy/preview/run_preview_stack.sh --stop
EOF
  exit 0
fi

if [[ "$MODE" == "personal" ]]; then
  cat <<EOF
=== Sealed Private Preview Ready ===
App:      $DESKTOP
Account:  $PERSONAL
Cluster:  127.0.0.1:$MB_PORT (pure-PQ HTTP/2 mailbox)
Stop:     bash deploy/preview/run_preview_stack.sh --stop
EOF
  "$DESKTOP" "$PERSONAL" >"$PREVIEW_HOME/personal-app.log" 2>&1 &
  app_pid=$!
  echo "$app_pid" >"$PREVIEW_HOME/app-pids/personal.pid"
  echo "Launched Sealed (pid=$app_pid)."
  exit 0
fi

# Demo mode: Alice & Bob side-by-side (preserves existing vaults whether passphrase or Keychain wrapped).
stop_owned_apps
sleep 0.3

ensure_demo_account() {
  local vault="$1" label="$2"
  if [[ ! -f "$vault/keys/wrapped.bin" ]]; then
    if [[ -e "$vault" ]]; then
      rmdir "$vault" 2>/dev/null || true
    fi
    printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" create "$label" >/dev/null
    return 0
  fi
  local marker=""
  if [[ -f "$vault/keys/protection.txt" ]]; then
    marker="$(tr -d '\r\n' <"$vault/keys/protection.txt")"
  fi
  if [[ "$marker" == "keychain-wrap-v2" ]]; then
    return 0
  fi
  if ! printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" status >/dev/null 2>&1; then
    echo "FAIL: cannot unlock existing demo vault $vault." >&2
    echo "Account data was preserved. Set SEALED_PREVIEW_PASS or SEALED_PREVIEW_HOME." >&2
    exit 1
  fi
}

ensure_demo_account "$ALICE" "Alice"
ensure_demo_account "$BOB" "Bob"

alice_marker="$(tr -d '\r\n' <"$ALICE/keys/protection.txt" 2>/dev/null || true)"
bob_marker="$(tr -d '\r\n' <"$BOB/keys/protection.txt" 2>/dev/null || true)"

if [[ "$alice_marker" != "keychain-wrap-v2" && "$bob_marker" != "keychain-wrap-v2" ]]; then
  alice_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" identity-export "$PREVIEW_HOME/alice.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"
  bob_id="$(printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" identity-export "$PREVIEW_HOME/bob.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"
  for vault in "$ALICE" "$BOB"; do
    printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$vault" net-set mailbox "$MB_PORT" 0 "$CA" "$MB_PIN" >/dev/null
  done
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" peer-pin "$bob_id" "$PREVIEW_HOME/bob.vk" Bob >/dev/null
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" peer-pin "$alice_id" "$PREVIEW_HOME/alice.vk" Alice >/dev/null
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$ALICE" contact-add "$bob_id" Bob unverified >/dev/null || true
  printf '%s\n' "$PASS" | "$CLI" --passphrase-stdin "$BOB" contact-add "$alice_id" Alice unverified >/dev/null || true
fi

cat <<EOF
=== Sealed Private Preview (Alice & Bob Demo) ===
App:      $DESKTOP
Cluster:  127.0.0.1:$MB_PORT (pure-PQ HTTP/2 mailbox)
Alice:    $ALICE
Bob:      $BOB
Stop:     bash deploy/preview/run_preview_stack.sh --stop
EOF

launch_demo() {
  local name="$1" vault="$2" marker="$3"
  local app_bundle="$ROOT/build/preview-package/Sealed.app"
  if [[ "$(uname -s)" == "Darwin" && -d "$app_bundle" && "$DESKTOP" == "$PKG_APP" ]]; then
    # Launch via macOS LaunchServices (open -n -a) so TCC attributes Camera & Microphone
    # authorization directly to dev.sealed.preview instead of the invoking terminal/IDE.
    if [[ "$marker" == "keychain-wrap-v2" ]]; then
      open -n -a "$app_bundle" --args --preview-home "$PREVIEW_HOME" "$vault"
    else
      local pf="$PREVIEW_HOME/.pass-${name}-$$"
      (umask 077 && printf '%s\n' "$PASS" >"$pf")
      open -n -a "$app_bundle" --args --passphrase-file "$pf" --preview-home "$PREVIEW_HOME" "$vault"
    fi
    sleep 0.6
    local pid
    pid="$(pgrep -nf "Sealed.app/Contents/MacOS/Sealed.*${vault}" 2>/dev/null || true)"
    [[ -n "$pid" ]] && echo "$pid" >"$PREVIEW_HOME/app-pids/${name}.pid"
  else
    if [[ "$marker" == "keychain-wrap-v2" ]]; then
      "$DESKTOP" "$vault" >"$PREVIEW_HOME/${name}-app.log" 2>&1 &
    else
      printf '%s\n' "$PASS" | "$DESKTOP" --passphrase-stdin "$vault" >"$PREVIEW_HOME/${name}-app.log" 2>&1 &
    fi
    echo "$!" >"$PREVIEW_HOME/app-pids/${name}.pid"
  fi
}

launch_demo alice "$ALICE" "$alice_marker"
launch_demo bob "$BOB" "$bob_marker"
echo "Launched Alice and Bob windows."
