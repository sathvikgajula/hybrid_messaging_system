#!/usr/bin/env bash
# The offline image runs a fresh, isolated test pass on each invocation.
set -euo pipefail
umask 077
[[ $# == 0 && "$PWD" == /src && $EUID == 10001 && ! -e /var/run/docker.sock ]]
[[ $(ls /sys/class/net) == lo && -z $(ip route show default) ]]
[[ $(awk '/^CapEff:/{print $2}' /proc/self/status) == 0000000000000000 ]]
[[ $(awk '/^NoNewPrivs:/{print $2}' /proc/self/status) == 1 ]]
mkdir /work/results
cd /src
bash native/tools/audit_verify.sh
node native/research/formal/composition/check.mjs
node native/research/pq_zk_admission/accounting/check.mjs
bash native/research/custody/restart_test.sh
ctest --test-dir /work/native --show-only=json-v1 >/work/results/inventory.json
# The network and terminal decision tests execute throwaway shell fixtures.
# Keep /tmp noexec and confine those helpers to the worker's private build disk.
scratch=$(mktemp -d /work/ctest.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
TMPDIR="$scratch" ctest --test-dir /work/native --output-on-failure --no-tests=error --timeout 240 \
    --output-junit /work/results/results.xml
echo 'Sealed offline checks completed'
