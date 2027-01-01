#!/usr/bin/env bash
# Hosted Linux CI only. Keep CTest, the audit and the PTY unprivileged.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_OS:-} == Linux && $EUID != 0 ]] || exit 64
[[ $# == 1 ]] || exit 64
case "$1" in
  build/product|build/native) command=(ctest --test-dir "$1" -C Release --output-on-failure --no-tests=error) ;;
  build/san) command=(ctest --test-dir "$1" --output-on-failure --no-tests=error) ;;
  p1-audit)
    set -- build/native
    command=(bash deploy/controlled/p1_volatile_audit.sh "$PWD/$1" --require-session)
    ;;
  *) exit 64 ;;
esac
grep -qx 'SEALED_REQUIRE_P1_SESSION:BOOL=ON' "$1/CMakeCache.txt"
# Bound the resource change to this wrapper and its children. Never change
# the runner service, global limits or the terminal's memory-locking policy.
echo "Initial locked-memory allowance (KiB) $(ulimit -l)"
sudo -n /usr/bin/prlimit --pid "$$" --memlock=67108864:67108864
[[ $(ulimit -l) == 65536 ]]
exec "${command[@]}"
