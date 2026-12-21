#!/usr/bin/env bash
# Disposable Linux network namespaces for the research fixture only.
set -euo pipefail
export LC_ALL=C
binary=${1:?pass the absolute path to sealed-isolated-relay-test}
[[ $(uname -s) == Linux && $EUID == 0 && ${SUDO_UID:-0} -ne 0 && -x "$binary" ]]
for tool in ip setpriv timeout sysctl; do command -v "$tool" >/dev/null; done

a="sm-a-$$"
b="sm-b-$$"
r="sm-r-$$"
log=$(mktemp)
pid=
created=()
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  for ns in "${created[@]}"; do ip netns del "$ns"; done
  rm -f "$log"
}
trap cleanup EXIT

for ns in "$a" "$b" "$r"; do
  ip netns add "$ns"
  created+=("$ns")
  ip -n "$ns" link set lo up
done
# Create both ends inside disposable namespaces. No host-side bridge or NAT.
ip -n "$a" link add sm-a type veth peer name sm-u netns "$r"
ip -n "$b" link add sm-b type veth peer name sm-d netns "$r"
for entry in "$a sm-a 10.213.40.2" "$r sm-u 10.213.40.1" "$b sm-b 10.213.41.2" "$r sm-d 10.213.41.1"; do
  read -r ns dev addr <<<"$entry"
  ip -n "$ns" addr add "$addr/30" dev "$dev"
  ip -n "$ns" link set "$dev" up
done
ip netns exec "$r" sysctl -qw net.ipv4.ip_forward=0
[[ $(ip netns exec "$r" sysctl -n net.ipv4.ip_forward) == 0 ]]
for ns in "$a" "$b" "$r"; do
  routes=$(ip -n "$ns" route show)
  echo "$routes"
  [[ -n "$routes" && "$routes" != *default* ]]
  ipv6_default=$(ip -n "$ns" -6 route show default)
  [[ -z "$ipv6_default" ]]
done
ip -n "$a" route get 10.213.40.1
ip -n "$b" route get 10.213.41.1
unreachable() {
  local reason
  if reason=$(ip -n "$1" route get "$2" 2>&1); then
    echo "unexpected direct endpoint route" >&2
    exit 1
  fi
  [[ "$reason" == *"Network is unreachable"* ]]
}
unreachable "$a" 10.213.41.2
unreachable "$b" 10.213.40.2
echo "no default routes, no direct IPv4 peer routes, relay forwarding disabled"

# Only namespace setup requires privilege. The test programs run as the caller.
run_in() {
  local ns=$1
  shift
  ip netns exec "$ns" setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" \
    --clear-groups --no-new-privs timeout 20 "$@"
}
run_in "$r" "$binary" relay >"$log" &
pid=$!
for ((i=0; i<100; ++i)); do
  if grep -qx relay-ready "$log"; then break; fi
  sleep 0.02
done
grep -qx relay-ready "$log"
# FD 3 carries fresh test material between endpoints only. Neither stdout log
# nor the independently launched relay gets the write end of this pipe.
run_in "$a" bash -c 'exec "$1" send 3>&1 1>&2' _ "$binary" |
  run_in "$b" bash -c 'exec "$1" receive 3<&0 </dev/null' _ "$binary"
wait "$pid"
pid=
echo "isolated-relay-ok"
