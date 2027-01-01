#!/usr/bin/env bash
# Public byte markers only. This tests journal and helper I/O, never cryptography.
set -euo pipefail
[[ -f model.counter && ! -e /dev/tpm0 && ! -e /dev/tpmrm0 ]] || exit 64
case "${1:-}" in
  read)
    n=$(cat model.counter)
    [[ $n =~ ^[1-9][0-9]?$ ]]
    printf '%b' "\0\0\0\0\0\0\0$(printf '\\%03o' "$n")"
    exit ;;
  increment)
    n=$(cat model.counter)
    [[ $n =~ ^[1-9][0-9]?$ ]]
    echo "$((n+1))" >model.new
    mv model.new model.counter
    exit ;;
esac
word() { dd iflag=fullblock status=none bs=32 count=1 | od -An -v -tx1 | tr -d ' \n'; }
id=$(word)
[[ ${#id} == 64 ]]
case "$1" in
  create) set -C; : >"model.key-$id" ;;
  retire-if-present) rm -f -- "model.key-$id" ;;
  mint|open)
    [[ -f model.key-$id ]]
    aad=$(word)
    [[ ${#aad} == 64 ]]
    marker(){ printf '%s' "$id$aad" | openssl dgst -sha512 -binary | head -c 60; }
    if [[ $1 == mint ]]; then marker
    else
      cmp -s - <(marker)
      marker | openssl dgst -sha256 -binary
    fi ;;
  *) exit 64 ;;
esac
