#!/usr/bin/env bash
set -euo pipefail

# Starts or gracefully stops a controlled local/private Sealed V3 multi-daemon cluster.
# Default preview mode starts mailboxes (required for networked D2b). Authority starts when
# its data dir can be created fresh. Witnesses require pre-provisioned witness.key state
# (see services_e2e); they are skipped until that exists so mailbox messaging is not blocked.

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

for bin in sealed-mailbox-node; do
  if [[ ! -x "$BIN_DIR/$bin" ]]; then
    echo "FAIL: missing executable $BIN_DIR/$bin" >&2
    exit 1
  fi
done

mkdir -p "$STATE_DIR/logs" "$STATE_DIR/pids"

ensure_node_id() {
  local path="$1"
  mkdir -p "$(dirname "$path")"
  local RAND_BIN=openssl
  if [[ -x /opt/homebrew/opt/openssl@3/bin/openssl ]]; then
    RAND_BIN=/opt/homebrew/opt/openssl@3/bin/openssl
  fi
  if [[ ! -f "$path" ]]; then
    "$RAND_BIN" rand -hex 32 >"$path"
  fi
  local id
  id="$(tr -d '\n' <"$path")"
  if [[ ${#id} -ne 64 ]]; then
    echo "FAIL: node id in $path must be 64 hex chars" >&2
    exit 1
  fi
  printf '%s' "$id"
}

start_daemon() {
  local name="$1"
  shift
  # Double-fork + setsid via POSIX Perl (zero Python) so daemons detach cleanly from the launcher PGID.
  local log="$STATE_DIR/logs/$name.log"
  local pidfile="$STATE_DIR/pids/$name.pid"
  : >"$log"
  rm -f "$pidfile"
  if command -v perl >/dev/null 2>&1; then
    perl -MPOSIX=setsid -e '
      my ($log, $pidfile, @cmd) = @ARGV;
      my $pid = fork();
      die "fork failed: $!" unless defined $pid;
      if ($pid != 0) {
        for (1..50) { last if -e $pidfile; select(undef, undef, undef, 0.02); }
        exit 0;
      }
      setsid() or die "setsid failed: $!";
      my $pid2 = fork();
      die "fork2 failed: $!" unless defined $pid2;
      exit 0 if $pid2 != 0;
      open(my $pf, ">", $pidfile) or die "pidfile: $!";
      print $pf "$$\n";
      close($pf);
      open(STDIN, "<", "/dev/null");
      open(STDOUT, ">>", $log) or die "log: $!";
      open(STDERR, ">&STDOUT");
      exec(@cmd) or die "exec failed: $!";
    ' "$log" "$pidfile" "$@" || true
  fi
  local pid
  pid="$(tr -d '\n' <"$pidfile" 2>/dev/null || true)"
  if [[ -z "$pid" ]] || ! kill -0 "$pid" 2>/dev/null; then
    nohup "$@" </dev/null >"$log" 2>&1 &
    pid=$!
    disown "$pid" 2>/dev/null || true
    echo "$pid" >"$pidfile"
  fi
  echo "started $name pid=$pid"
}

# Authority: Directory::create requires the data dir to not exist yet.
if [[ -x "$BIN_DIR/sealed-authority-node" && -f "$STATE_DIR/pki/authority/node.crt" ]]; then
  if [[ -d "$STATE_DIR/authority" && ! -f "$STATE_DIR/authority/operator.id" ]]; then
    rmdir "$STATE_DIR/authority" 2>/dev/null || true
  fi
  AUTH_ID="$(ensure_node_id "$STATE_DIR/pki/authority/node.id")"
  AUTH_H2=$BASE_PORT
  AUTH_H3=$((BASE_PORT + 100))
  start_daemon authority \
    "$BIN_DIR/sealed-authority-node" \
    --data-dir "$STATE_DIR/authority" \
    --cert "$STATE_DIR/pki/authority/node.crt" \
    --key "$STATE_DIR/pki/authority/node.key" \
    --operator-hex "$AUTH_ID" \
    --h2-port "$AUTH_H2" \
    --h3-port "$AUTH_H3"
  echo "  authority h2=$AUTH_H2 h3=$AUTH_H3"
fi

# Witnesses: only if already initialized (witness.key present).
if [[ -x "$BIN_DIR/sealed-witness-node" ]]; then
  for i in 1 2 3 4; do
    if [[ -f "$STATE_DIR/witness-$i/witness.key" ]]; then
      wh2=$((BASE_PORT + 10 + i))
      wh3=$((BASE_PORT + 110 + i))
      start_daemon "witness-$i" \
        "$BIN_DIR/sealed-witness-node" \
        --data-dir "$STATE_DIR/witness-$i" \
        --cert "$STATE_DIR/pki/witness-$i/node.crt" \
        --key "$STATE_DIR/pki/witness-$i/node.key" \
        --h2-port "$wh2" \
        --h3-port "$wh3"
      echo "  witness-$i h2=$wh2 h3=$wh3"
    else
      echo "skip witness-$i (no witness.key; mailbox preview does not require witnesses)"
    fi
  done
fi

for i in 1 2 3; do
  port=$((BASE_PORT + i - 1 + 20))
  h3=$((BASE_PORT + i - 1 + 120))
  mid="$(ensure_node_id "$STATE_DIR/pki/mailbox-$i/node.id")"
  # Mailbox Node::provision also needs a fresh root on first boot.
  if [[ -d "$STATE_DIR/mailbox-$i" && ! -f "$STATE_DIR/mailbox-$i/mailbox.db" ]]; then
    rmdir "$STATE_DIR/mailbox-$i" 2>/dev/null || true
  fi
  start_daemon "mailbox-$i" \
    "$BIN_DIR/sealed-mailbox-node" \
    --data-dir "$STATE_DIR/mailbox-$i" \
    --cert "$STATE_DIR/pki/mailbox-$i/node.crt" \
    --key "$STATE_DIR/pki/mailbox-$i/node.key" \
    --node-id-hex "$mid" \
    --h2-port "$port" \
    --h3-port "$h3"
  echo "  mailbox-$i h2=$port h3=$h3 node-id=${mid:0:16}..."
done

sleep 1
alive=0
for pf in "$STATE_DIR/pids"/*.pid; do
  [[ -e "$pf" ]] || continue
  pid="$(cat "$pf")"
  if kill -0 "$pid" 2>/dev/null; then
    alive=$((alive + 1))
  else
    echo "WARN: process for $pf exited early; see $STATE_DIR/logs/" >&2
  fi
done
if [[ "$alive" -lt 1 ]]; then
  echo "FAIL: no cluster processes remained alive" >&2
  exit 1
fi
echo "Controlled cluster started ($alive processes alive; pids in $STATE_DIR/pids; stop with --stop $STATE_DIR)."
