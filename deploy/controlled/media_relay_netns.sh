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
log=$(mktemp -d)
pid=
created=()
cleanup() {
  if [[ -n "$pid" ]]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  for ns in "${created[@]}"; do ip netns del "$ns"; done
  rm -f "$log/relay" "$log/receiver" "$log/sender"
  rmdir "$log"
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
    --clear-groups --no-new-privs timeout 100 "$@"
}
run_in "$r" "$binary" relay >"$log/relay" &
pid=$!
for ((i=0; i<100; ++i)); do
  if grep -qx relay-ready "$log/relay"; then break; fi
  sleep 0.02
done
grep -qx relay-ready "$log/relay"
# FD 3 carries test keys and a schedule origin between endpoints. Neither stdout log
# nor the independently launched relay gets the write end of this pipe.
if ! run_in "$a" bash -c 'exec "$1" send 3>&1 1>&2' _ "$binary" 2>"$log/sender" |
    run_in "$b" bash -c 'exec "$1" receive 3<&0 </dev/null' _ "$binary" >"$log/receiver"; then
  cat "$log/sender" >&2
  exit 1
fi
wait "$pid"
pid=
cat "$log/sender" "$log/relay" "$log/receiver"
awk '
  /^namespace / {
    for (i=3; i<=NF; ++i) {
      split($i, field, "=")
      if (i==3) n=field[2]
      value[n,$2,field[1]]=field[2]
    }
    if (++seen[n,$2]!=1) exit 1
    ++rows
  }
  END {
    split("2 6 25 50", tiers, " ")
    if (rows!=12) exit 1
    for (i in tiers) {
      n=tiers[i]
      sent=value[n,"sender","udp_bytes"]+0
      if (sent<=60000 || value[n,"relay","udp_in_bytes"]!=sent ||
          value[n,"relay","udp_out_bytes"]!=sent*(n-1) ||
          value[n,"receiver","udp_bytes"]!=sent*(n-1) ||
          value[n,"relay","copies"]!=50*(n-1) ||
          value[n,"receiver","verified"]!=50*(n-1) ||
          value[n,"receiver","first_key_only_rejected"]!=25) exit 1
    }
  }' "$log/sender" "$log/relay" "$log/receiver"
echo "isolated-relay-ok"
# Two five-second voice schedules per tier. Count every dropped copy and
# byte separately. A late completion is reported, never erased or retried.
awk '
  /^voice / {
    split($3,a,"="); split($4,b,"=")
    id=a[2] "/" b[2]
    if (++seen[id,$2] != 1) exit 1
    if (($2=="sender" && NF!=14) || ($2=="receiver" && NF!=13) ||
        ($2=="relay" && NF!=9)) exit 1
    ++rows
    for (i=5; i<=NF; ++i) {
      split($i, kv, "=")
      if (kv[2] !~ /^[0-9]+([.][0-9]+)?$/ || ((id,$2,kv[1]) in val)) exit 1
      val[id,$2,kv[1]]=kv[2]+0
    }
  }
  /^voice_trace / {
    split($3,a,"="); split($4,b,"=")
    id=a[2] "/" b[2]
    if (++traces[id,$2] != 1 || $5!="ms" || NF!=255) exit 1
    for (i=6; i<=NF; ++i) if ($i !~ /^[0-9]+[.][0-9]+$/) exit 1
  }
  END {
    if (rows!=24) exit 1
    split("2 6 25 50", tiers, " ")
    for (i in tiers) for (loss=0; loss<=2; loss+=2) {
      n=tiers[i]+0
      id=n "/" loss
      fan=(n==2 ? 1 : 4)
      offered=250*n*fan
      drops=offered*loss/100
      bytes=val[id,"sender","udp_bytes"]
      out=val[id,"relay","udp_out_bytes"]
      erased=val[id,"relay","dropped_bytes"]
      if (val[id,"sender","frames"]!=250*n ||
          val[id,"sender","opus_bytes"]<=0 || val[id,"sender","opus_bytes"]>=bytes ||
          val[id,"relay","udp_in_bytes"]!=bytes || out<=0 ||
          out+erased!=bytes*fan || (erased>0)!=(drops>0) ||
          val[id,"relay","copies"]!=offered-drops || val[id,"relay","dropped"]!=drops ||
          val[id,"receiver","decoded"]!=offered-drops || val[id,"receiver","plc"]!=drops ||
          val[id,"receiver","udp_bytes"]!=out) exit 1
      if (!((id,"sender","late_wakes") in val) || val[id,"sender","late_wakes"]>250 ||
          !((id,"relay","dropped") in val) || !((id,"relay","dropped_bytes") in val) ||
          !((id,"receiver","plc") in val)) exit 1
      for (r=0; r<2; ++r) {
        role=(r==0 ? "sender" : "receiver")
        if (traces[id,role]!=1 || val[id,role,"rotate_ms"]<=0 || val[id,role,"elapsed_ms"]<4980 ||
            val[id,role,"p50_ms"]<=0 || val[id,role,"p95_ms"]<val[id,role,"p50_ms"] ||
            val[id,role,"max_ms"]<val[id,role,"p95_ms"] ||
            !((id,role,"late_ticks") in val) || val[id,role,"late_ticks"]>250) exit 1
      }
    }
  }' "$log/sender" "$log/relay" "$log/receiver"
echo "isolated-voice-ok"
