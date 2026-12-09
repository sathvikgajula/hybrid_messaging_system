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

# Launch 3 Mailbox nodes on BASE_PORT+0..2 (pure-PQ H2 loopback)
for i in 1 2 3; do
  port=$((BASE_PORT + i - 1))
  "$BIN_DIR/sealed-mailbox-node" \
    --data-dir "$STATE_DIR/mailbox-$i" \
    --cert "$STATE_DIR/pki/mailbox-$i/node.crt" \
    --key "$STATE_DIR/pki/mailbox-$i/node.key" \
    --h2-port "$port" \
    >"$STATE_DIR/logs/mailbox-$i.log" 2>&1 &
  echo $! > "$STATE_DIR/pids/mailbox-$i.pid"
  echo "started mailbox-$i pid=$! port=$port"
done

echo "Controlled cluster started (pids in $STATE_DIR/pids; stop with --stop $STATE_DIR)."
