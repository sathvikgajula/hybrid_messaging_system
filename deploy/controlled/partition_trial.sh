#!/usr/bin/env bash
# Independent of the existing H2/H3 loopback/netem acceptance report.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(uname -s) == Linux && $# == 1 && ${SUDO_UID:-0} != 0 ]]
as_user=(setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs --)
bin=$1
a="sqa$$" b="sqb$$"
dir=$(mktemp -d /tmp/sealed-partition.XXXXXXXX)
chmod 0711 "$dir"
created=()
pid=''
cleanup(){
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  for ns in "${created[@]}";do ip netns del "$ns" || true;done
  for node in a b; do
    if mountpoint -q "$dir/$node"; then umount "$dir/$node"; fi
  done
  rm -rf -- "$dir"
}
trap cleanup EXIT
for node in a b; do
  mkdir "$dir/$node"
  mount -t tmpfs -o noswap,nodev,nosuid,noexec,size=256m,mode=700,uid="$SUDO_UID",gid="$SUDO_GID" tmpfs "$dir/$node"
  ip netns add "${!node}"
  created+=("${!node}")
  ip -n "${!node}" link set lo up
done
ip link add "$a" netns "$a" type veth peer name "$b" netns "$b"
ip -n "$a" addr add 10.208.0.1/30 dev "$a"
ip -n "$b" addr add 10.208.0.2/30 dev "$b"
for name in "$a" "$b"; do
  ip -n "$name" link set "$name" up
  test -z "$(ip -n "$name" route show default)"
  test -z "$(ip -n "$name" -6 route show default)"
done
fixture="$bin/sealed-blackout-acceptance-test"
"${as_user[@]}" "$fixture" --gen-pki "$dir/b/pki"
"${as_user[@]}" cp "$dir/b/pki"/{ca,mailbox}.crt "$dir/a"
start(){
  rm -f "$dir/b/port"
  ip netns exec "$b" "${as_user[@]}" "$bin/sealed-mailbox-node" --data-dir "$dir/b/store" \
    --cert "$dir/b/pki/mailbox.crt" --key "$dir/b/pki/mailbox.key" \
    --node-id-hex "$(printf 'a%.0s' {1..64})" --bind 10.208.0.2 \
    --h2-port 18443 --port-file "$dir/b/port" > "$dir/b/log" 2>&1 &
  pid=$!
  for _ in {1..150}; do
    if [[ -s $dir/b/port ]]; then return 0; fi
    kill -0 "$pid"
    sleep .05
  done
  return 1
}
exchange(){
  ip netns exec "$a" "${as_user[@]}" "$fixture" --remote-cross-ns 10.208.0.2 18443 \
    "$dir/a/ca.crt" "$dir/a/mailbox.crt" "$dir/a/clients" "$1" "$dir/a/receipt"
}
start
exchange record
ip netns exec "$a" tc qdisc replace dev "$a" root netem loss 100%
if ip netns exec "$a" ping -c 2 -W 1 10.208.0.2; then exit 1; fi
drops(){
  ip netns exec "$a" tc -s qdisc show dev "$a" | sed -nE 's/.*dropped ([0-9]+),.*/\1/p'
}
before=$(drops)
exchange partition
after=$(drops)
[[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ && $after -gt $before ]]
echo "RPC interval queue drops: $((after-before))"
ip netns exec "$a" tc -s qdisc show dev "$a" | tee "$dir/a/partition.txt"
grep -Eq 'dropped [1-9][0-9]*' "$dir/a/partition.txt"
kill -KILL "$pid"
rc=0;wait "$pid" || rc=$?
pid=''
test "$rc" = 137
start
ip netns exec "$a" tc qdisc replace dev "$a" root netem delay 12ms 3ms
exchange recover
rc=0;grep -raFq CROSS_NS_VETH_PURE_PQ "$dir/b/store" || rc=$?
test "$rc" = 1
echo 'OK private H2, D2b and ACK before and after partition + abrupt server restart, distinct volatile data mounts'
