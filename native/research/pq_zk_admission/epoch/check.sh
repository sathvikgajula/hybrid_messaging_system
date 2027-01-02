#!/usr/bin/env bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export SEALED_EPOCH_PROOF="$work/epoch-proof"
"${CXX:-c++}" -std=c++23 -O3 -Wall -Wextra -Werror "$here/proof.cpp" -lcrypto -o "$SEALED_EPOCH_PROOF"
node --test "$here/epoch.test.mjs"
