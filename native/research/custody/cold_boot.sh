#!/usr/bin/env bash
# Synthetic RES only. Build a disposable, NIC-free guest from trusted local
# binaries. No host directory, hardware token or live account is attached.
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 2 && $EUID != 0 && $(uname -sm) == "Linux x86_64" ]] || exit 64
: "${COLD_KERNEL:?matching Linux bzImage required}" "${COLD_BLOCK:?matching uncompressed virtio_blk.ko required}"
: "${SOFTHSM_MODULE:?}" "${SOFTHSM_INCLUDE:?}"
interop=$(realpath "$1")
adapter=$(realpath "$2")
kernel=$(realpath "$COLD_KERNEL")
block=$(realpath "$COLD_BLOCK")
src=$(cd "$(dirname "$0")" && pwd)
[[ -x $interop && -x $adapter && -f $kernel && -f $block && -f $SOFTHSM_MODULE ]]
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
root="$d/fs"
mkdir -p "$root"/{bin,lib,lib64,tmp,dev,proc,sys,state,etc}
cp "$(command -v busybox)" "$root/bin/busybox"
cp "$block" "$root/virtio_blk.ko"
cp "$interop" "$root/bin/interop"
cp "$adapter" "$root/bin/admin"
cp "$(command -v softhsm2-util)" "$root/bin/softhsm2-util"
cp "$SOFTHSM_MODULE" "$root/lib/libsofthsm2.so"
"${CXX:-c++}" -std=c++20 -O2 -Wall -Wextra -Werror -I"$SOFTHSM_INCLUDE" \
  "$src/provider.cpp" "$SOFTHSM_MODULE" -o "$root/bin/provider"
# Only trusted binaries from the test build and the host distribution.
for file in "$interop" "$adapter" "$root/bin/provider" "$SOFTHSM_MODULE" "$root/bin/softhsm2-util"; do
  LD_LIBRARY_PATH="$root/lib:${LD_LIBRARY_PATH:-}" ldd "$file" >libs
  if grep 'not found' libs; then exit 1; fi
  while read -r lib; do
    [[ "$lib" == "$root/lib/"* ]] || cp -L "$lib" "$root/lib/"
  done < <(awk '$2=="=>" && $3~/^\// {print $3}' libs)
done
cp -L /lib64/ld-linux-x86-64.so.2 "$root/lib64/"
# Disposable test PIN on ephemeral boot media, separate from the persistent
# guest filesystem. Never print, commit or upload either image.
openssl rand -hex 12 > "$root/etc/fixture"
echo 'directories.tokendir = /state/tokens' >"$root/etc/softhsm2.conf"
cp "$src/cold_init.sh" "$root/init"
chmod 700 "$root/init"
(cd "$root" && find . -print0 | cpio -0 -o -H newc --owner=0:0 --quiet | gzip -1) >initrd
truncate -s 64M guest.ext4
mkfs.ext4 -q -F guest.ext4
boot() {
  local phase=$1 anchor=$2
  local -a extra=()
  if [[ -n ${COLD_FIRMWARE:-} ]]; then
    extra=(-L "$COLD_FIRMWARE" -bios "${COLD_BIOS:?}")
  fi
  timeout 240 qemu-system-x86_64 -nodefaults -machine pc,accel=tcg -cpu max -m 768 -smp 2 \
    -no-reboot -display none -monitor none -serial stdio -nic none "${extra[@]}" \
    -kernel "$kernel" -initrd initrd \
    -append "quiet panic=1 console=ttyS0 rdinit=/init phase=$phase anchor=$anchor" \
    -drive file=guest.ext4,format=raw,if=virtio,cache=writeback \
    </dev/null >"$phase.log" 2>&1 || { tail -12 "$phase.log"; exit 1; }
  tr -d '\r' < "$phase.log" > "$phase.txt"
  grep -qx "SEALED_BOOT_OK=$phase" "$phase.txt" || { tail -12 "$phase.txt"; exit 1; }
}
boot prepare none
anchor=$(sed -n 's/^SEALED_ANCHOR=//p' prepare.txt)
[[ "$anchor" =~ ^[a-f0-9]{64}$ ]]
boot resume "$anchor"
first=$(sed -n 's/^BOOT_ID=//p' prepare.txt)
last=$(sed -n 's/^BOOT_ID=//p' resume.txt)
[[ $first =~ ^[a-f0-9-]{36}$ && $last =~ ^[a-f0-9-]{36}$ && $first != "$last" ]]
grep -qx "STALE_ANCHOR_REFUSED" resume.txt
grep -qx "SEALED_RESUMED=0021 epoch=2 prior=2 fresh=2 replays_refused=3" resume.txt
grep -qx "TOKEN_EMPTY" resume.txt
echo "PASS boots=2 boot_ids_distinct=true suite=0021 epoch=2 prior=2 fresh=2 replays_refused=3 stale_anchor=refused token=empty"
