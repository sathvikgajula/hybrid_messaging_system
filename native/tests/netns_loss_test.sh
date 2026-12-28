#!/usr/bin/env bash
# Exercise reporting and argument selection without privileges or traffic.
# Stop at the start of the separate veth test. Only CI runs real namespaces.
set -euo pipefail
script="${1:?expected path to netns_blackout_check.sh}"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export PATH="$root:$PATH"
for tool in tc ss sealed-blackout-acceptance-test sealed-mailbox-node sealed-services-e2e-test \
            sealed-authority-node sealed-witness-node; do
  ln -s /bin/false "$root/$tool"
done
cat >"$root/ip" <<'STUB'
#!/usr/bin/env bash
set -eu
case "$*" in
  "netns add sealed-lan-a-"*) exit 73 ;;
  *"ip -brief link show up") echo 'lo UP' ;;
  *"tc qdisc add "*) [[ $scenario != unavailable ]] ;;
  *"tc -s qdisc show dev lo")
    handle=8001
    loss=2
    drops=9
    if [[ -f $trace ]]; then
      drops=14
      case "$scenario" in
        unchanged) drops=9 ;;
        reset) drops=1 ;;
        replaced) handle=8002 ;;
        malformed) drops=unknown ;;
        wrong-loss) loss=12 ;;
      esac
    fi
    echo "qdisc netem $handle: root refcnt 2 limit 1000 delay 25ms  10ms loss $loss% reorder 5% 50% gap 1"
    echo " Sent 20000 bytes 41 pkt (dropped $drops, overlimits 0 requeues 0)"
    ;;
  *"/sealed-services-e2e-test "*) echo "${!#}" >"$trace" ;;
  *" ss -tunap"|*"ip route show"|*"ip link set lo up"|*"tc qdisc del "*|*"netns del "*|\
  "netns add sealed-blackout-"*|*"/sealed-blackout-acceptance-test "*) ;;
  *) echo "unexpected command $*" >&2; exit 99 ;;
esac
STUB
chmod +x "$root/ip"

check() {
  local expected=$2 marker=$3 status=0
  export scenario="$1" trace="$root/trace"
  shift 3
  rm -f "$trace"
  bash "$script" "$@" "$root" "$root/work" >"$root/log" 2>&1 || status=$?
  if [[ $status != "$expected" ]] || ! grep -Fq -- "$marker" "$root/log"; then
    cat "$root/log" >&2
    echo "unexpected outcome for $scenario ($status)" >&2
    exit 1
  fi
}
check unavailable 73 'UNSUPPORTED:'
[[ $(<"$trace") == "$root/sealed-mailbox-node" ]]
check unavailable 1 'UNSUPPORTED:' --require-loss
[[ ! -f $trace ]]
check unchanged 1 'No packet drops' --require-loss
check reset 1 'counter reset' --require-loss
check replaced 1 'queue changed' --require-loss
check malformed 1 'missing loopback drop counter' --require-loss
check wrong-loss 1 'required 2%' --require-loss
check observed 73 'services_loopback_drops=5' --require-loss
[[ $(<"$trace") == --netem ]]
echo "netns loss reporting tests passed"
