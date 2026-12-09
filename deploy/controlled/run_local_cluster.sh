#!/usr/bin/env bash
set -euo pipefail

# Starts or gracefully stops a controlled local/private Sealed V3 multi-daemon cluster:
#   1 Authority + 4 Byzantine Witnesses + 3 Mailbox nodes (all loopback 127.0.0.1).

if [[ "${1:-}" == "--stop" ]]; then
  STATE_DIR="${2:?usage: run_local_cluster.sh --stop <cluster-state-dir>}"
  if [[ -d "$STATE_DIR/pids" ]]; then
    for pf in "$STATE_DIR/pids"/*.pid; do
      [[ -e "$pf" ]] || continue
      pid="$(cat "$pf")"
      if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" || true
      fi
      rm -f "$pf"
    done
  fi
  echo "Controlled cluster stopped cleanly."
  exit 0
fi

BIN_DIR="${1:?usage: run_local_cluster.sh <build-bin-dir> <cluster-state-dir> [base-port]}"
STATE_DIR="${2:?usage: run_local_cluster.sh <build-bin-dir> <cluster-state-dir> [base-port]}"
BASE_PORT="${3:-19440}"

for bin in sealed-authority-node sealed-witness-node sealed-mailbox-node; do
  if [[ ! -x "$BIN_DIR/$bin" ]]; then
    echo "FAIL: missing executable $BIN_DIR/$bin" >&2
    exit 1
  fi
done

mkdir -p "$STATE_DIR/logs" "$STATE_DIR/pids"

# Ensure each node has a stable 32-byte hex id (required by mailbox/authority).
ensure_node_id() {
  local path="$1"
  if [[ ! -f "$path" ]]; then
    openssl rand -hex 32 >"$path"
  fi
  local id
  id="$(tr -d '\n' <"$path")"
  if [[ ${#id} -ne 64 ]]; then
    echo "FAIL: node id in $path must be 64 hex chars" >&2
    exit 1
  fi
  printf '%s' "$id"
}

AUTH_ID="$(ensure_node_id "$STATE_DIR/pki/authority/node.id")"
AUTH_H2=$BASE_PORT
AUTH_H3=$((BASE_PORT + 100))
"$BIN_DIR/sealed-authority-node" \
  --data-dir "$STATE_DIR/authority" \
  --cert "$STATE_DIR/pki/authority/node.crt" \
  --key "$STATE_DIR/pki/authority/node.key" \
  --operator-hex "$AUTH_ID" \
  --h2-port "$AUTH_H2" \
  --h3-port "$AUTH_H3" \
  >"$STATE_DIR/logs/authority.log" 2>&1 &
echo $! >"$STATE_DIR/pids/authority.pid"
echo "started authority pid=$! h2=$AUTH_H2 h3=$AUTH_H3"

for i in 1 2 3 4; do
  wh2=$((BASE_PORT + 10 + i))
  wh3=$((BASE_PORT + 110 + i))
  "$BIN_DIR/sealed-witness-node" \
    --data-dir "$STATE_DIR/witness-$i" \
    --cert "$STATE_DIR/pki/witness-$i/node.crt" \
    --key "$STATE_DIR/pki/witness-$i/node.key" \
    --h2-port "$wh2" \
    --h3-port "$wh3" \
    >"$STATE_DIR/logs/witness-$i.log" 2>&1 &
  echo $! >"$STATE_DIR/pids/witness-$i.pid"
  echo "started witness-$i pid=$! h2=$wh2 h3=$wh3"
done

for i in 1 2 3; do
  port=$((BASE_PORT + i - 1 + 20))
  h3=$((BASE_PORT + i - 1 + 120))
  mid="$(ensure_node_id "$STATE_DIR/pki/mailbox-$i/node.id")"
  "$BIN_DIR/sealed-mailbox-node" \
    --data-dir "$STATE_DIR/mailbox-$i" \
    --cert "$STATE_DIR/pki/mailbox-$i/node.crt" \
    --key "$STATE_DIR/pki/mailbox-$i/node.key" \
    --node-id-hex "$mid" \
    --h2-port "$port" \
    --h3-port "$h3" \
    >"$STATE_DIR/logs/mailbox-$i.log" 2>&1 &
  echo $! >"$STATE_DIR/pids/mailbox-$i.pid"
  echo "started mailbox-$i pid=$! h2=$port h3=$h3 node-id=${mid:0:16}..."
done

sleep 1
alive=0
for pf in "$STATE_DIR/pids"/*.pid; do
  pid="$(cat "$pf")"
  if kill -0 "$pid" 2>/dev/null; then
    alive=$((alive + 1))
  else
    echo "WARN: process for $pf exited early; see $STATE_DIR/logs/" >&2
  fi
done
echo "Controlled cluster started ($alive processes alive; pids in $STATE_DIR/pids; stop with --stop $STATE_DIR)."
