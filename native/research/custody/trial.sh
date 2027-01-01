#!/usr/bin/env bash
# Disposable Linux software tokens only, isolated network, no host TPM.
set -euo pipefail
umask 077
[[ $(uname -s) == Linux && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]] || exit 64
if [[ ${1:-} != --fixture ]]; then
  [[ $# == 0 && $EUID != 0 && ${GITHUB_ACTIONS:-} == true ]] || exit 64
  exec sudo unshare --net --mount --propagation private --fork -- bash "$0" --fixture \
    "$(id -u)" "$(id -g)" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
fi
[[ $# == 5 && $EUID == 0 && $2 =~ ^[1-9][0-9]*$ && $3 =~ ^[1-9][0-9]*$ ]] || exit 64
[[ $(readlink /proc/self/ns/net) != "$4" && $(readlink /proc/self/ns/mnt) != "$5" ]] || exit 64
[[ $(findmnt -no PROPAGATION --target /tmp) == private ]] || exit 64
# The packaged Ubuntu swtpm profile grants locking under /tmp. Use a fresh
# mount in this namespace, never a persistent token directory on the runner.
prior=$(stat -c %d /tmp)
mount -t tmpfs -o size=192m,nosuid,nodev,noswap,mode=1777 tmpfs /tmp
[[ $(stat -f -c %T /tmp) == tmpfs && $(stat -c %d /tmp) != "$prior" ]] || exit 64
ip link set lo up
[[ $(ip -o link | wc -l) == 1 ]] || exit 64
src=$(cd "$(dirname "$0")" && pwd)
# Each trial provisions its own empty software devices once. Every trial must
# finish. Never reinitialize or retry after a login or restart failure.
for boundary in initial created synced prepared advanced retired final; do
  setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs -- \
    env -i PATH=/usr/bin:/bin SEALED_TEST_TOKEN=isolated bash "$src/token_fixture.sh" "$boundary"
done
echo 'PASS all seven independent software TPM interruption points'
