#!/usr/bin/env bash
# Disposable Linux software tokens only, isolated network, no host TPM.
set -euo pipefail
umask 077
[[ $(uname -s) == Linux && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]]
if [[ ${1:-} != --fixture ]]; then
  [[ $EUID != 0 && ${GITHUB_ACTIONS:-} == true ]]
  exec sudo unshare --net --fork -- bash "$0" --fixture "$(id -u)" "$(id -g)" "$(readlink /proc/self/ns/net)"
fi
[[ $(readlink /proc/self/ns/net) != "$4" && $2 != 0 ]]
ip link set lo up
[[ $(ip -o link | wc -l) == 1 ]]
src=$(cd "$(dirname "$0")" && pwd)
exec setpriv --reuid="$2" --regid="$3" --clear-groups --no-new-privs -- \
  env -i PATH=/usr/bin:/bin SEALED_TEST_TOKEN=isolated bash "$src/token_fixture.sh"
