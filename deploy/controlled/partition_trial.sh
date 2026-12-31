#!/usr/bin/env bash
# Independent of the existing H2/H3 loopback/netem acceptance report.
set -euo pipefail
umask 077
[[ $EUID == 0 && $(uname -s) == Linux && $# == 1 && ${SUDO_UID:-0} != 0 ]] || exit 64
as_user=(setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --clear-groups --no-new-privs --)
bin=$1
source deploy/controlled/volatile_root.sh
a="sqa$$" b="sqb$$"
dir=$(mktemp -d /tmp/sealed-partition.XXXXXXXX)
chmod 0711 "$dir"
created=()
pid=''
cleanup(){
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  for ns in "${created[@]}";do ip netns del "$ns" || true;done
  for node in a b; do
    if mountpoint -q "$dir/root-$node"; then umount -R "$dir/root-$node"; fi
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
# After issuance neither network node needs the fixture authority secret.
"${as_user[@]}" rm -- "$dir/b/pki"/ca.{key,crt}
[[ ! -e "$dir/b/pki/ca.key" ]] || exit 64
make_trial_root "$dir/root-a" "$dir/a" "$SUDO_UID" "$SUDO_GID" no "$fixture"
make_trial_root "$dir/root-b" "$dir/b" "$SUDO_UID" "$SUDO_GID" no "$bin/sealed-mailbox-node"
[[ $(stat -c %d "$dir/root-a") != "$(stat -c %d "$dir/root-b")" ]] || exit 64
trial_command "$dir/root-a" "$SUDO_UID" "$SUDO_GID"
client=("${enter[@]}")
trial_command "$dir/root-b" "$SUDO_UID" "$SUDO_GID"
server=("${enter[@]}")
echo 'Distinct read-only tmpfs roots, independent noexec scratch and private IP namespaces'
start(){
  rm -f "$dir/b/port"
  ip netns exec "$b" "${server[@]}" /run/sealed-mailbox-node --data-dir /work/store \
    --cert /work/pki/mailbox.crt --key /work/pki/mailbox.key \
    --node-id-hex "$(printf 'a%.0s' {1..64})" --bind 10.208.0.2 \
    --h2-port 18443 --port-file /work/port > "$dir/b/log" 2>&1 &
  pid=$!
  for _ in {1..150}; do
    if [[ -s $dir/b/port ]]; then return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep .05
  done
  tail -8 "$dir/b/log" >&2
  return 1
}
exchange(){
  ip netns exec "$a" "${client[@]}" /run/sealed-blackout-acceptance-test --remote-cross-ns 10.208.0.2 18443 \
    /work/ca.crt /work/mailbox.crt /work/clients "$1" /work/receipt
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
[[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ && $after -gt $before ]] || exit 64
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
