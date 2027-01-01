#!/usr/bin/env bash
set -euo pipefail
umask 077
ulimit -c 0
[[ $# == 1 ]] || { echo 'expected absolute provider prefix or --public-model' >&2; exit 64; }
here=$(cd "$(dirname "$0")" && pwd -P)
native=$(cd "$here/../../.." && pwd -P)
# Explicitly separate the portable control from the real macOS test.
if [[ "$1" == --public-model ]]; then
    args=(-DSEALED_PUBLIC_MODEL -lcrypto)
    mode=public-model
else
    [[ $(uname -s) == Darwin && "$1" == /* && -f "$1/lib/libcrypto.a" && -f "$1/include/openssl/evp.h" ]] ||
        { echo 'macOS and the built static OpenSSL provider are required' >&2; exit 64; }
    args=(-Wno-deprecated-declarations "-I$1/include" "$1/lib/libcrypto.a" -framework Security -framework CoreFoundation)
    mode=keychain
fi
dir=$(mktemp -d /tmp/sealed-kc-XXXXXXXX)
trap 'rm -rf -- "$dir"' EXIT
c++ -std=c++20 -Wall -Wextra -Werror -I"$native/include" "$here/worker.cpp" "$native/src/crypto.cpp" "${args[@]}" -o "$dir/worker"
(cd "$dir" && node "$here/trial.mjs" "$mode")
rm -rf -- "$dir"
[[ ! -e "$dir" ]]
trap - EXIT
printf 'PASS %s fixture cleanup\n' "$mode"
