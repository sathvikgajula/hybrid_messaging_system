#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
node --test research/bundles/*.test.mjs
flags=()
if [[ -n ${OPENSSL_ROOT_DIR:-} ]]; then
  for lib in "$OPENSSL_ROOT_DIR/lib64" "$OPENSSL_ROOT_DIR/lib"; do
    if [[ -d "$lib" ]]; then flags+=("-L$lib" "-Wl,-rpath,$lib"); fi
  done
  flags+=("-I$OPENSSL_ROOT_DIR/include")
fi
"${CXX:-c++}" -std=c++23 -O1 -Iinclude "${flags[@]}" research/bundles/peer.cpp \
  src/direct_session.cpp src/crypto.cpp -lcrypto -pthread -o "$work/peer"
node research/bundles/roundtrip.mjs "$work/peer"
