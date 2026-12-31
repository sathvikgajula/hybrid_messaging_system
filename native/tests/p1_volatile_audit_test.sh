#!/usr/bin/env bash
# Exercise the audit's decisions using shell fixtures only. No real terminals,
# keys, networking, mount changes or Linux qualification evidence.
set -euo pipefail
umask 077
unset CDPATH
audit="$(cd -- "$(dirname -- "$1")" && pwd -P)/$(basename -- "$1")"
scratch="$(mktemp -d "${TMPDIR:-/tmp}/sealed-p1-fixture.XXXXXXXX")"
scratch="$(cd -- "$scratch" && pwd -P)"
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir "test binaries" tools tmp
# Simulate only the host identification for the child process. Never publish
# simulated verdicts as hardware, platform or application results.
cat >tools/uname <<'STUB'
#!/usr/bin/env bash
[[ "$1" == -s ]] || exit 1
echo "$FIXTURE_KERNEL"
STUB
cat >"test binaries/sealed-volatile-terminal" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  badmode) exit 2 ;;
  listen)
    if [[ "$FIXTURE" == startup ]]; then exit 0; fi
    if [[ "$FIXTURE" == residue && "$2" == 40992 ]]; then touch "$TMPDIR/residue"; fi
    echo 'Refusing startup. Synthetic fixture.'
    exit 3 ;;
  *) exit 1 ;;
esac
STUB
cat >"test binaries/sealed-terminal-test" <<'STUB'
#!/usr/bin/env bash
[[ -x "$1" && "$1" == /* ]] || exit 1
case "$FIXTURE" in
  skip) exit 77 ;;
  failed) exit 1 ;;
  empty) exit 0 ;;
  extra) echo 'unexpected output' ;;
  marker_failure) echo volatile-terminal-ok; exit 1 ;;
  home) touch "$HOME/private-state" ;;
  cwd) mkdir -p .hidden/nested ;;
  tmp) touch "$TMPDIR/stray" ;;
esac
echo volatile-terminal-ok
STUB
chmod +x tools/uname "test binaries/"*
calls=0
exercise() {
  local expected="$1" mode="$2" code=0
  shift 2
  PATH="$scratch/tools:$PATH" TMPDIR="$scratch/tmp" FIXTURE="$mode" \
    FIXTURE_KERNEL="${kernel:-Linux}" bash "$audit" "$@" >result 2>&1 || code=$?
  if [[ "$code" != "$expected" ]]; then
    echo "P1 synthetic case $mode expected exit $expected and received $code" >&2
    exit 1
  fi
  calls=$((calls + 1))
}
expect() {
  if [[ "$(grep -Fxc -- "$1" result || true)" != 1 ]]; then
    echo "P1 synthetic case $calls missing or duplicate expected field $1" >&2
    exit 1
  fi
}
bin='test binaries'
exercise 0 ok "$bin" --require-session
expect 'STARTUP_CONTROLS: PASS'
expect 'INTERACTIVE_SESSION: PASS'
expect 'APP_STORAGE_AUDIT: PASS'
expect 'MODE_0555_STARTUP: PASS'
expect 'RO_MOUNT_EXECUTION: NOT_EXERCISED'
expect 'PLATFORM_HARDENING: UNVERIFIED'
expect 'PHYSICAL_P1_QUALIFICATION: UNAVAILABLE'
kernel=Darwin exercise 2 unsupported "$bin"
! grep -q 'STARTUP_CONTROLS: PASS' result || exit 1
exercise 2 no_args
exercise 2 no_bin --require-session
exercise 2 typo "$bin" --require-sesion
exercise 2 extra_arg "$bin" --require-session extra
exercise 2 empty_opt "$bin" ''
exercise 1 startup "$bin"
expect 'STARTUP_CONTROLS: FAIL'
exercise 0 skip "$bin"
expect 'INTERACTIVE_SESSION: SKIPPED'
expect 'APP_STORAGE_AUDIT: NOT_EXERCISED'
exercise 1 skip "$bin" --require-session
expect 'INTERACTIVE_SESSION: SKIPPED'
for mode in empty extra failed marker_failure; do
  exercise 1 "$mode" "$bin"
  expect 'INTERACTIVE_SESSION: FAIL'
  expect 'APP_STORAGE_AUDIT: NOT_EXERCISED'
done
for mode in home cwd tmp residue; do
  exercise 1 "$mode" "$bin" --require-session
  expect 'APP_STORAGE_AUDIT: FAIL'
done
mv "$bin/sealed-terminal-test" "$bin/absent"
exercise 0 missing "$scratch/$bin"
expect 'INTERACTIVE_SESSION: SKIPPED'
expect 'APP_STORAGE_AUDIT: NOT_EXERCISED'
exercise 1 missing "$scratch/$bin" --require-session
expect 'INTERACTIVE_SESSION: SKIPPED'
echo "P1 audit script decisions passed $calls synthetic cases. No Linux session was exercised."
