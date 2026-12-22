#!/usr/bin/env bash
# Sealed V3 — Zero-Python Local Demo Launcher (Apple Silicon & POSIX)
#
# Reuses deploy/preview/run_preview_stack.sh, deploy/preview/package_macos_preview.sh,
# and deploy/controlled/run_local_cluster.sh to run the complete self-hosted stack,
# isolated synthetic Alice & Bob accounts, native Sealed.app, optional SwiftUI SealedApp,
# service health verification, and local encrypted CLI message and file tests.
#
# Usage:
#   bash deploy/preview/sealed_demo.sh [--start | --alice-bob] [--with-swiftui]
#   bash deploy/preview/sealed_demo.sh --personal
#   bash deploy/preview/sealed_demo.sh --status
#   bash deploy/preview/sealed_demo.sh --interop [output-dir]
#   bash deploy/preview/sealed_demo.sh --restart
#   bash deploy/preview/sealed_demo.sh --stop
#
# Production Gates D and G remain CLOSED. Synthetic isolated profiles only.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# Auto-detect the freshest local Release build directory if SEALED_BIN_DIR is unset.
if [[ -z "${SEALED_BIN_DIR:-}" ]]; then
  for cand in "$ROOT/build/v3-work" "$ROOT/build/native-v3" "$ROOT/build/native"; do
    if [[ -x "$cand/sealed-cli" && -x "$cand/sealed-mailbox-node" ]]; then
      SEALED_BIN_DIR="$cand"
      break
    fi
  done
fi
BIN="${SEALED_BIN_DIR:-$ROOT/build/v3-work}"
export SEALED_BIN_DIR="$BIN"

PREVIEW_HOME="${SEALED_PREVIEW_HOME:-$ROOT/build/preview-owner}"
CLUSTER="${SEALED_PREVIEW_CLUSTER:-$PREVIEW_HOME/cluster}"
BASE_PORT="${SEALED_PREVIEW_BASE_PORT:-19440}"
MB_PORT=$((BASE_PORT + 20))
AUTH_PORT="$BASE_PORT"
export SEALED_PREVIEW_HOME="$PREVIEW_HOME"
export SEALED_PREVIEW_CLUSTER="$CLUSTER"
export SEALED_PREVIEW_BASE_PORT="$BASE_PORT"

CLI="$BIN/sealed-cli"
MODE="alice-bob"
WITH_SWIFTUI=0
INTEROP_OUT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --start|--alice-bob) MODE="alice-bob"; shift ;;
    --personal) MODE="personal"; shift ;;
    --status) MODE="status"; shift ;;
    --interop)
      MODE="interop"
      shift
      if [[ $# -gt 0 && "${1:0:2}" != "--" ]]; then
        INTEROP_OUT="$1"
        shift
      fi
      ;;
    --restart) MODE="restart"; shift ;;
    --stop) MODE="stop"; shift ;;
    --with-swiftui) WITH_SWIFTUI=1; shift ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

check_pid_file() {
  local label="$1" pf="$2"
  if [[ -f "$pf" ]]; then
    local pid
    pid="$(tr -d '\r\n ' <"$pf" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      printf "  [UP]   %-22s pid=%s\n" "$label" "$pid"
      return 0
    fi
  fi
  printf "  [DOWN] %-22s\n" "$label"
  return 1
}

show_status() {
  echo "=== Sealed Local Demo Service & App Health ==="
  echo "Build bin dir : $BIN"
  echo "Preview home  : $PREVIEW_HOME"
  echo "Cluster dir   : $CLUSTER"
  echo "Authority H2  : 127.0.0.1:$AUTH_PORT"
  echo "Mailbox-1 H2  : 127.0.0.1:$MB_PORT"
  echo ""
  echo "Processes:"
  check_pid_file "authority-1" "$CLUSTER/pids/authority-1.pid" || true
  for i in 1 2 3; do
    check_pid_file "mailbox-$i" "$CLUSTER/pids/mailbox-$i.pid" || true
  done
  check_pid_file "sealed-desktop-alice" "$PREVIEW_HOME/app-pids/alice.pid" || true
  check_pid_file "sealed-desktop-bob" "$PREVIEW_HOME/app-pids/bob.pid" || true
  check_pid_file "sealed-desktop-pers" "$PREVIEW_HOME/app-pids/personal.pid" || true
  check_pid_file "sealed-swiftui" "$PREVIEW_HOME/app-pids/swiftui.pid" || true

  echo ""
  echo "Pure-PQ TLS 1.3 + HTTP/2 Endpoint Probes:"
  local pass="${SEALED_PREVIEW_PASS:-preview-passphrase-change-me}"
  if [[ -x "$CLI" && -f "$PREVIEW_HOME/alice/keys/wrapped.bin" ]]; then
    if printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$PREVIEW_HOME/alice" net-health mailbox 2>&1 | sed 's/^/  /'; then
      :
    else
      echo "  mailbox net-health unavailable (vault locked or cluster stopped)"
    fi
  elif command -v nc >/dev/null 2>&1 && nc -z 127.0.0.1 "$MB_PORT" >/dev/null 2>&1; then
    echo "  TCP 127.0.0.1:$MB_PORT listening (initialize demo accounts for full SPKI-pinned pure-PQ H2 health check)"
  else
    echo "  Cluster not listening on 127.0.0.1:$MB_PORT"
  fi
}

run_interop() {
  local work="${INTEROP_OUT:-$PREVIEW_HOME/interop-run}"
  mkdir -p "$work"
  # Ensure cluster is running first.
  bash "$ROOT/deploy/preview/run_preview_stack.sh" --cluster-only >/dev/null

  local ca="$CLUSTER/pki/ca.crt"
  local mb_pin
  mb_pin="$(tr -d '\r\n' <"$CLUSTER/pki/mailbox-1/spki.pin")"
  local pass="interop-demo-passphrase"

  echo "=== Sealed CLI file exchange and local mailbox health ==="
  echo "Live Pure-PQ Mailbox : 127.0.0.1:$MB_PORT (SPKI pin ${mb_pin:0:16}...)"
  echo "Work dir             : $work"

  rm -rf "$work/cli-alice" "$work/cli-bob" "$work/wires" "$work/file-test"
  mkdir -p "$work/wires" "$work/file-test"

  echo "[1/5] Creating isolated CLI Alice & CLI Bob SQLCipher vaults (Argon2id SLWK v2)..."
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" create "CLI-Alice" >/dev/null
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" create "CLI-Bob" >/dev/null

  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" net-set mailbox "$MB_PORT" 0 "$ca" "$mb_pin" >/dev/null
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" net-set mailbox "$MB_PORT" 0 "$ca" "$mb_pin" >/dev/null

  echo "[2/5] Verifying live pure-PQ TLS 1.3 (MLKEM768 + mldsa65) HTTP/2 mailbox health..."
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" net-health mailbox

  echo "[3/5] Exchanging ML-DSA-65 identities, verifying 60-digit safety number, and running D2b E2EE..."
  local alice_id bob_id
  alice_id="$(printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" identity-export "$work/wires/alice.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"
  bob_id="$(printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" identity-export "$work/wires/bob.vk" | sed -n 's/.*device=\([0-9a-fA-F]\{64\}\).*/\1/p')"

  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" peer-pin "$bob_id" "$work/wires/bob.vk" "CLI-Bob" >/dev/null
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" peer-pin "$alice_id" "$work/wires/alice.vk" "CLI-Alice" >/dev/null

  local sn_a sn_b
  sn_a="$(printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" safety-number "$bob_id")"
  sn_b="$(printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" safety-number "$alice_id")"
  echo "  Alice safety-number: $sn_a"
  echo "  Bob   safety-number: $sn_b"
  if [[ "$sn_a" != "$sn_b" ]]; then
    echo "FAIL: safety numbers did not match!" >&2
    exit 1
  fi

  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" prekey-export "$work/wires/bob.slpk1" >/dev/null
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" dm-send "$bob_id" "$work/wires/m1.wire" "Hello Bob over ML-KEM-768 D2b!" "$work/wires/bob.slpk1"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" dm-recv "$work/wires/m1.wire" "$work/wires/m1.ack"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" dm-recv "$work/wires/m1.ack"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" dm-send "$alice_id" "$work/wires/m2.wire" "Confirmed Alice — PQ ratchet & SLD2A ACK verified!"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" dm-recv "$work/wires/m2.wire" "$work/wires/m2.ack"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" dm-recv "$work/wires/m2.ack"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" dm-history "$bob_id"
  local pair_uri
  pair_uri="$(printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" pair-uri-export cli-alice)"
  echo "  Alice QR pairing URI : $pair_uri"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" pair-uri-verify "$pair_uri"

  echo "[4/5] Verifying 3-of-5 Reed-Solomon encrypted attachment seal, 2-shard loss, repair, and open..."
  printf 'Sealed V3 cross-platform encrypted attachment payload\n' > "$work/file-test/plain.txt"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-alice" file-seal "$work/file-test/plain.txt" "$work/file-test/obj" "$work/file-test/obj.key"
  rm -f "$work/file-test/obj/shards/shard-0.bin" "$work/file-test/obj/shards/shard-3.bin"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" file-repair "$work/file-test/obj/shards" "$work/file-test/obj/manifest.bin" "$work/file-test/obj.key"
  printf '%s\n' "$pass" | "$CLI" --passphrase-stdin "$work/cli-bob" file-open "$work/file-test/obj/shards" "$work/file-test/obj/manifest.bin" "$work/file-test/obj.key" "$work/file-test/recovered.txt"
  cmp -s "$work/file-test/plain.txt" "$work/file-test/recovered.txt"
  echo "  ok byte-exact attachment recovery after 2-shard loss"

  echo "[5/5] Checking separate Swift Mobile C ABI D2b smoke (if built)..."
  local swift_smoke="$ROOT/native/mobile/ios/.build/debug/SealedMobileSmoke"
  if [[ -x "$swift_smoke" ]]; then
    rm -rf "$work/swift-smoke"
    mkdir -p "$work/swift-smoke"
    "$swift_smoke" "$work/swift-smoke"
  else
    echo "  SKIP: $swift_smoke not built yet (build via swift build --package-path native/mobile/ios)"
  fi

  echo "PASS: Two CLI vaults exchanged local files and checked mailbox health. Live cross-client delivery remains untested."
}

launch_swiftui_if_requested() {
  if [[ "$WITH_SWIFTUI" -ne 1 ]]; then
    return 0
  fi
  local swift_app="$ROOT/native/mobile/ios/.build/debug/SealedApp"
  if [[ -x "$swift_app" ]]; then
    "$swift_app" >"$PREVIEW_HOME/swiftui-app.log" 2>&1 &
    echo "$!" >"$PREVIEW_HOME/app-pids/swiftui.pid"
    echo "Launched native SwiftUI SealedApp (pid=$!)."
  else
    echo "NOTE: SwiftUI SealedApp binary not found at $swift_app (skipping)."
  fi
}

case "$MODE" in
  stop)
    bash "$ROOT/deploy/preview/run_preview_stack.sh" --stop
    if [[ -f "$PREVIEW_HOME/app-pids/swiftui.pid" ]]; then
      spid="$(tr -d '\r\n ' <"$PREVIEW_HOME/app-pids/swiftui.pid" 2>/dev/null || true)"
      [[ -n "$spid" ]] && kill -TERM "$spid" 2>/dev/null || true
      rm -f "$PREVIEW_HOME/app-pids/swiftui.pid"
    fi
    ;;
  status)
    show_status
    ;;
  interop)
    run_interop
    ;;
  restart)
    bash "$0" --stop
    sleep 0.5
    if [[ "$WITH_SWIFTUI" -eq 1 ]]; then
      bash "$0" --alice-bob --with-swiftui
    else
      bash "$0" --alice-bob
    fi
    ;;
  personal)
    bash "$ROOT/deploy/preview/run_preview_stack.sh" --personal
    launch_swiftui_if_requested
    show_status
    ;;
  alice-bob)
    bash "$ROOT/deploy/preview/run_preview_stack.sh" --alice-bob
    launch_swiftui_if_requested
    sleep 1
    show_status
    ;;
esac
