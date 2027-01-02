#!/bin/busybox sh
# Guest PID 1. Never run this script on a host.
[ "$$" = 1 ] || exit 64
set -eu
export PATH=/bin LD_LIBRARY_PATH=/lib
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
trap 'echo GUEST_FAILED; poweroff -f' EXIT
umask 077
ulimit -c 0
mount -t proc proc /proc
mount -t sysfs sysfs /sys
echo "BOOT_ID=$(cat /proc/sys/kernel/random/boot_id)"
insmod /virtio_blk.ko
for i in $(seq 1 50); do
  [ ! -b /dev/vda ] || break
  sleep 0.1
done
mount -t ext4 -o nodev,nosuid,noexec /dev/vda /state
cd /state
export SOFTHSM2_CONF=/etc/softhsm2.conf SEALED_TEST_TOKEN=isolated
export SEALED_TRIAL_PROVIDER=/bin/provider SEALED_DISPOSABLE_VM=two-boots
export FIXTURE_PIN="$(cat /etc/fixture)"
case "$phase" in
  prepare)
    mkdir tokens
    softhsm2-util --module /lib/libsofthsm2.so --init-token --free --label sealedTrial \
      --so-pin "$(head -c 24 /proc/sys/kernel/random/uuid)" --pin "$FIXTURE_PIN"
    interop --cold-guest /bin/admin prepare
    ;;
  resume)
    # A wrong external digest must fail before the token is touched.
    rc=0
    case "$anchor" in
      0*) stale="1${anchor#?}" ;;
      *) stale="0${anchor#?}" ;;
    esac
    SEALED_ANCHOR="$stale" interop --cold-guest /bin/admin resume || rc=$?
    [ "$rc" = 72 ]
    echo STALE_ANCHOR_REFUSED
    SEALED_ANCHOR="$anchor" interop --cold-guest /bin/admin resume
    provider empty </dev/null
    echo TOKEN_EMPTY
    ;;
  *) exit 64 ;;
esac
cd /
sync
umount /state
echo "SEALED_BOOT_OK=$phase"
trap - EXIT
poweroff -f
