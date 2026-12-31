#!/usr/bin/env bash
# Source only inside the disposable CI mount namespace. Nobody executes a
# project binary as root. Never import a host home, /etc, /proc or /sys.
make_trial_root() {
  local jail=$1 data=$2 uid=$3 gid=$4 tty=$5
  shift 5
  [[ $EUID == 0 && $uid -gt 0 && $gid -gt 0 && $jail == /tmp/sealed-* ]] || exit 64
  local exe deps lib
  mkdir "$jail"
  mount -t tmpfs -o size=192m,noswap,nosuid,nodev,mode=755 tmpfs "$jail"
  install -d -m 0755 "$jail/run" "$jail/work" "$jail/dev"
  for exe in "$@"; do
    [[ -f $exe && ! -L $exe && ${exe##*/} == sealed-* ]] || exit 64
    install -m 0555 "$exe" "$jail/run/"
    deps=$(setpriv --reuid="$uid" --regid="$gid" --clear-groups --no-new-privs -- \
        env -i PATH=/usr/bin:/bin LC_ALL=C ldd "$exe")
    [[ -n $deps && $deps != *"not found"* ]] || exit 64
    while IFS= read -r lib; do
      [[ $lib =~ ^/(usr/)?lib(64)?/[-a-zA-Z0-9._/+]+$ && $lib != *..* && $lib == *.so* ]] || exit 64
      install -D -m 0555 "$lib" "$jail$lib"
    done < <(awk '$2=="=>" && $3~/^\//{print $3} $1~/^\//{print $1}' <<<"$deps" | sort -u)
  done
  find "$jail" -type d -exec chmod 0755 {} +
  ln -s work "$jail/tmp"
  for device in null urandom; do
    touch "$jail/dev/$device"
    mount --bind "/dev/$device" "$jail/dev/$device"
  done
  if [[ $tty == yes ]]; then
    mkdir -m 0755 "$jail/dev/pts"
    mount -t devpts -o newinstance,nosuid,noexec,ptmxmode=0666,mode=0620,max=8 devpts "$jail/dev/pts"
    ln -s pts/ptmx "$jail/dev/ptmx"
  fi
  mount --bind "$data" "$jail/work"
  mount -o remount,ro,noswap,nosuid,nodev "$jail"
  findmnt -n -o OPTIONS --target "$jail/run" | grep -Eq '(^|,)ro(,|$)'
  [[ $(stat -c %d "$jail") != "$(stat -c %d "$data")" ]] || exit 64
}
trial_command() {
  # Preserve the server PID for the SIGKILL/restart test.
  local jail=$1 uid=$2 gid=$3
  enter=(setpriv --clear-groups --no-new-privs -- env -i PATH=/run HOME=/work TMPDIR=/work LC_ALL=C TZ=UTC
    "$(command -v chroot)" --userspec="+$uid:+$gid" --groups="+$gid" "$jail")
}
