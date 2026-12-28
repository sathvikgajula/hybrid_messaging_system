#!/usr/bin/env bash
set -euo pipefail

# Sealed V3 — Linux Isolated Network-Namespace Blackout Qualification Harness (Phase 3)
#
# Executes the native blackout acceptance and controlled multi-daemon suites inside a
# freshly created Linux network namespace (`ip netns`) with:
#   - ZERO public network interfaces (loopback `lo` + optional private veth only)
#   - ZERO default route (`ip route` empty outside loopback)
#   - ZERO external DNS / STUN / TURN / APNs / FCM reachability
#   - `tc netem` on loopback only. CI requires the default loss profile and observed drops.
#   - Live socket & route audit (`ip -brief link`, `ip route`, `ss -tunap`) verifying
#     zero unintended external connections
#
# Scope note: Linux host/VM qualification ONLY (requires root/CAP_NET_ADMIN for `ip netns`).
# Does NOT substitute for physical two-host LAN/radio bench validation.

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "SKIP/UNSUPPORTED: netns_blackout_check.sh requires Linux with iproute2 (ip netns + tc)." >&2
  exit 2
fi

require_loss=0
if [[ ${1:-} == --require-loss ]]; then
  require_loss=1
  shift
fi
BIN_DIR="${1:?usage: netns_blackout_check.sh [--require-loss] <build-bin-dir> [work-dir] [netem-args]}"
WORK_DIR="${2:-/tmp/sealed-netns-blackout-$$}"
NETEM_ARGS="${3:-delay 25ms 10ms loss 2% reorder 5% 50%}"

for cmd in ip tc ss; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "FAIL: required Linux tool '$cmd' not found (install iproute2)" >&2
    exit 1
  fi
done

for bin in sealed-blackout-acceptance-test sealed-mailbox-node sealed-services-e2e-test sealed-authority-node sealed-witness-node; do
  if [[ ! -x "$BIN_DIR/$bin" ]]; then
    echo "FAIL: missing executable $BIN_DIR/$bin" >&2
    exit 1
  fi
done

NS="sealed-blackout-$$"
NS_A="sealed-lan-a-$$"
NS_B="sealed-lan-b-$$"
MB_VETH_PID=""
cleanup() {
  if [[ -n "$MB_VETH_PID" ]]; then
    kill "$MB_VETH_PID" 2>/dev/null || true
    wait "$MB_VETH_PID" 2>/dev/null || true
  fi
  ip netns exec "$NS" tc qdisc del dev lo root 2>/dev/null || true
  ip netns del "$NS" 2>/dev/null || true
  ip netns del "$NS_A" 2>/dev/null || true
  ip netns del "$NS_B" 2>/dev/null || true
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR"
ip netns add "$NS"
ip netns exec "$NS" ip link set lo up

echo "=== [1/5] Verifying strict zero-egress network namespace '$NS' ==="
UP_LINKS="$(ip netns exec "$NS" ip -brief link show up)"
echo "$UP_LINKS"
if echo "$UP_LINKS" | grep -vq '^lo[[:space:]]'; then
  echo "FAIL: non-loopback UP interface detected in isolated namespace" >&2
  exit 1
fi

ROUTES="$(ip netns exec "$NS" ip route show)"
if [[ -n "$ROUTES" ]]; then
  echo "FAIL: unexpected route in isolated namespace: $ROUTES" >&2
  exit 1
fi
echo "ok zero non-loopback interfaces and zero external routes confirmed"

echo "=== [2/5] Applying tc netem impairment on loopback ($NETEM_ARGS) ==="
read -r -a netem_args <<<"$NETEM_ARGS"
services_args=()
loss_status=unsupported
if ip netns exec "$NS" tc qdisc add dev lo root netem "${netem_args[@]}"; then
  services_args=(--netem)
else
  echo "UNSUPPORTED: loopback netem setup failed. No packet-loss coverage."
  if (( require_loss )); then exit 1; fi
fi

# Read kernel state instead of treating requested parameters as evidence.
read_netem() {
  local report header stats
  report="$(ip netns exec "$NS" env LC_ALL=C tc -s qdisc show dev lo)"
  printf '%s\n' "$report"
  { read -r header; read -r stats; } <<<"$report"
  if [[ ! $header =~ ^qdisc[[:space:]]+netem[[:space:]]+([^[:space:]]+)[[:space:]]+root([[:space:]]|$) ]]; then
    echo "FAIL: cannot verify the loopback root netem queue" >&2
    exit 1
  fi
  handle="${BASH_REMATCH[1]}"
  if (( require_loss )) && [[ ! $header =~ [[:space:]]loss[[:space:]]+2([.]0+)?%([[:space:]]|$) ]]; then
    echo "FAIL: required 2% loopback loss is absent" >&2
    exit 1
  fi
  if [[ ! $stats =~ dropped[[:space:]]+([0-9]+), ]]; then
    echo "FAIL: missing loopback drop counter" >&2
    exit 1
  fi
  dropped="${BASH_REMATCH[1]}"
}

echo "=== [3/5] Running blackout-independence-acceptance inside air-gapped netns ==="
ip netns exec "$NS" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  "$BIN_DIR/sealed-blackout-acceptance-test" \
  "$WORK_DIR/blackout-run" \
  "$BIN_DIR/sealed-mailbox-node"

echo "=== [4/5] Running 10-daemon controlled-network-services inside air-gapped netns ==="
if (( ${#services_args[@]} )); then
  read_netem
  before_handle="$handle"
  before_drops="$dropped"
fi
ip netns exec "$NS" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  "$BIN_DIR/sealed-services-e2e-test" \
  "$WORK_DIR/services-run" \
  "$BIN_DIR/sealed-authority-node" \
  "$BIN_DIR/sealed-witness-node" \
  "$BIN_DIR/sealed-mailbox-node" "${services_args[@]}"

if (( ${#services_args[@]} )); then
  read_netem
  if [[ $handle != "$before_handle" ]] || (( dropped < before_drops )); then
    echo "FAIL: loopback netem queue changed or counter reset" >&2
    exit 1
  fi
  echo "services_loopback_drops=$((dropped - before_drops))"
  if (( dropped > before_drops )); then
    loss_status=observed
  else
    loss_status=unobserved
    echo "No packet drops observed during the services test."
    if (( require_loss )); then exit 1; fi
  fi
fi

SOCKS="$(ip netns exec "$NS" ss -tunap || true)"
echo "Post-test namespace sockets:"
echo "$SOCKS"
if echo "$SOCKS" | grep -vE '^(Netid|tcp|udp)[[:space:]]+.*(127\.0\.0\.1|::1|\*)|^Netid|^$' | grep -q .; then
  echo "FAIL: unexpected non-loopback socket observed in isolated namespace" >&2
  exit 1
fi

echo "=== [5/5] Verifying two-namespace private veth LAN with REAL pure-PQ TLS 1.3 + D2b app exchange ==="
ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "veth-a-$$" type veth peer name "veth-b-$$"
ip link set "veth-a-$$" netns "$NS_A"
ip link set "veth-b-$$" netns "$NS_B"
ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_A" ip addr add 10.200.0.1/24 dev "veth-a-$$"
ip netns exec "$NS_B" ip addr add 10.200.0.2/24 dev "veth-b-$$"
ip netns exec "$NS_A" ip link set "veth-a-$$" up
ip netns exec "$NS_B" ip link set "veth-b-$$" up
if ip netns exec "$NS_A" ip route show default | grep -q .; then
  echo "FAIL: default route present in private veth namespace A" >&2
  exit 1
fi
if ip netns exec "$NS_B" ip route show default | grep -q .; then
  echo "FAIL: default route present in private veth namespace B" >&2
  exit 1
fi
ip netns exec "$NS_A" ping -c 1 -W 2 10.200.0.2 >/dev/null
if ip netns exec "$NS_A" ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1; then
  echo "FAIL: unexpected external egress from private veth namespace A" >&2
  exit 1
fi

# Generate offline ML-DSA-65 PKI for the isolated relay namespace
CROSS_PKI="$WORK_DIR/cross-ns-pki"
CROSS_MB_DATA="$WORK_DIR/cross-ns-mailbox"
CROSS_PORTS="$WORK_DIR/cross-ns-mailbox.ports"
CROSS_NODE_ID="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
"$BIN_DIR/sealed-blackout-acceptance-test" --gen-pki "$CROSS_PKI"

# Negative control: mailbox MUST refuse public IP bind fail-closed
if ip netns exec "$NS_B" "$BIN_DIR/sealed-mailbox-node" \
    --data-dir "$CROSS_MB_DATA-bad" \
    --cert "$CROSS_PKI/mailbox.crt" --key "$CROSS_PKI/mailbox.key" \
    --node-id-hex "$CROSS_NODE_ID" --bind 1.1.1.1 --h2-port 18449 >/dev/null 2>&1; then
  echo "FAIL: sealed-mailbox-node unexpectedly accepted public IP bind 1.1.1.1" >&2
  exit 1
fi
echo "ok fail-closed refusal of public IPv4 bind (1.1.1.1) verified"

# Launch real pure-PQ sealed-mailbox-node inside NS_B bound strictly to 10.200.0.2
ip netns exec "$NS_B" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  "$BIN_DIR/sealed-mailbox-node" \
  --data-dir "$CROSS_MB_DATA" \
  --cert "$CROSS_PKI/mailbox.crt" --key "$CROSS_PKI/mailbox.key" \
  --node-id-hex "$CROSS_NODE_ID" \
  --bind 10.200.0.2 --h2-port 18443 --port-file "$CROSS_PORTS" \
  >"$WORK_DIR/cross-ns-mb.log" 2>&1 &
MB_VETH_PID=$!

for _ in $(seq 1 100); do
  [[ -s "$CROSS_PORTS" ]] && break
  sleep 0.05
done
if [[ ! -s "$CROSS_PORTS" ]]; then
  echo "FAIL: cross-namespace sealed-mailbox-node did not write port file" >&2
  cat "$WORK_DIR/cross-ns-mb.log" >&2 || true
  exit 1
fi

# Execute real pure-PQ TLS 1.3 (MLKEM768 + mldsa65) + D2b encrypted message & SLD2A ACK from NS_A -> NS_B
ip netns exec "$NS_A" env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY \
  "$BIN_DIR/sealed-blackout-acceptance-test" --remote-cross-ns \
  10.200.0.2 18443 "$CROSS_PKI/ca.crt" "$CROSS_PKI/mailbox.crt" "$WORK_DIR/cross-ns-clients"

# Confirm ZERO plaintext leaked onto remote mailbox storage in NS_B
if grep -rn "CROSS_NS_VETH_PURE_PQ" "$CROSS_MB_DATA" >/dev/null 2>&1; then
  echo "FAIL: plaintext leaked into cross-namespace mailbox storage" >&2
  exit 1
fi
echo "ok two-namespace private veth LAN (10.200.0.1 <-> 10.200.0.2) real pure-PQ D2b exchange verified with zero external egress and zero relay plaintext"

echo "PASS: isolated Linux services and two-namespace private exchange. loopback_drops=$loss_status veth_netem=off"
