#!/usr/bin/env bash
set -euo pipefail
umask 077
soak=${1:?missing soak executable}
parent=$(mktemp -d "${2:?missing build path}/soak-parent.XXXXXX")
trap 'rm -rf "$parent"' EXIT
mkdir "$parent/keep"
printf '%s\n' "preserve me" > "$parent/keep/sentinel"

check_parent() {
  grep -Fxq 'preserve me' "$parent/keep/sentinel"
  local leftovers
  leftovers=$(find "$parent" -name 'sealed-soak-*' -print)
  test -z "$leftovers"
}

for size in 0 -1 1MiB 4294967297 18446744073709551616; do
  if "$soak" --work-dir "$parent" --bytes "$size"; then
    echo "invalid size accepted" >&2
    exit 1
  else
    test "$?" -eq 1
  fi
  check_parent
done
if "$soak" --work-dir "$parent" --bytes 4194304 --tink-helper "$parent/missing"; then
  echo "missing helper silently accepted" >&2
  exit 1
else
  test "$?" -eq 1
fi
check_parent
result=$("$soak" --work-dir "$parent" --bytes 4194305)
grep -Fxq 'file-soak-ok bytes=4194305' <<<"$result"
grep -Fq 'recovered_bytes=4194305 sha256_match=true' <<<"$result"
check_parent
echo 'soak-workspace-ok'
