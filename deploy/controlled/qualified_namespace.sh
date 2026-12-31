#!/usr/bin/env bash
# Synthetic CI only. Run as the original unprivileged runner. No global
# network, swap, memlock, coredump or mount settings are changed.
set -euo pipefail
umask 077
if [[ ${1:-} != --private ]]; then
  [[ $(uname -s) == Linux && $EUID != 0 && $# == 1 ]] || exit 64
  exec sudo unshare --mount --net --propagation private --fork -- \
    bash "$0" --private "$(id -u)" "$(id -g)" "$(cd "$1" && pwd -P)" \
    "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
fi
[[ $EUID == 0 && $2 =~ ^[1-9][0-9]*$ && $3 =~ ^[0-9]+$ ]] || exit 64
[[ $(readlink /proc/self/ns/net) != "$5" && $(readlink /proc/self/ns/mnt) != "$6" ]] || exit 64
uid=$2 gid=$3 bin=$4
source deploy/controlled/volatile_root.sh
ip link set lo up
[[ $(ip -o link | wc -l) == 1 && -z $(ip route show default) && -z $(ip -6 route show default) ]] || exit 64
ulimit -c 0
# Copy just the two P1 programs onto a fresh read-only executable mount.
base=$(mktemp -d /tmp/sealed-p1-ns.XXXXXXXX)
trap 'cd /; umount -R "$base" 2>/dev/null || true; rmdir "$base"' EXIT
mount -t tmpfs -o size=160m,noswap,nosuid,nodev,mode=755 tmpfs "$base"
install -d -m 0755 "$base/run"
mkdir "$base/work"
mount -t tmpfs -o size=32m,noswap,nosuid,nodev,noexec,mode=700,uid="$uid",gid="$gid" tmpfs "$base/work"
install -m 0555 "$bin"/sealed-{volatile-terminal,terminal-test} "$base/run/"
install -m 0444 deploy/controlled/p1_volatile_audit.sh "$base/run/"
make_trial_root "$base/session" "$base/work" "$uid" "$gid" yes "$bin"/sealed-{volatile-terminal,terminal-test}
trial_command "$base/session" "$uid" "$gid"
mount -o remount,ro,nosuid,nodev,noswap "$base"
findmnt -n -o OPTIONS --target "$base/run" | grep -Eq '(^|,)ro(,|$)'
cd "$base/run"
for epoch in 1 2; do
  prlimit --memlock=268435456:268435456 --core=0:0 -- \
    setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs -- \
    env -i PATH=/usr/bin:/bin HOME="$base/work" TMPDIR="$base/work" \
    bash ./p1_volatile_audit.sh "$base/run" --require-session
  test -z "$(find "$base/work" -mindepth 1 -print -quit)"
  echo "OK fresh P1 process set $epoch, isolated loopback, read-only executable mount, empty volatile scratch"
done
echo 'RO_MOUNT_PTY_SESSIONS: PASS (2)'
result=$(prlimit --memlock=268435456:268435456 --core=0:0 -- \
  "${enter[@]}" /run/sealed-terminal-test /run/sealed-volatile-terminal)
[[ $result == volatile-terminal-ok ]] || exit 64
test -z "$(find "$base/work" -mindepth 1 -print -quit)"
echo 'PRIVATE_ROOT_PTY: PASS (fresh devpts and empty scratch)'
cd /
