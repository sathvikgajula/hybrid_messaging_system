#!/usr/bin/env bash
# Standalone RES test, never build into the default product.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$here"
node verify_trace.mjs avc.trace >"$tmp/report"
cmp summary.json "$tmp/report"
case "${1:-}" in
  win-cross)
    "${CXX:-x86_64-w64-mingw32-g++}" -std=c++20 -Wall -Wextra -Werror -D_WIN32_WINNT=0x0A00 \
      composition_test.cpp -o "$tmp/composition.exe" -ldcomp -ldxgi -ld3d11 -luser32 -luuid
    echo 'PASS Windows composition cross-link only'
    ;;
  linux)
    [[ $# == 3 && $(uname -s) == Linux ]] || exit 64
    pkg-config --atleast-version=1.24 gstreamer-wayland-1.0
    flags=$(pkg-config --libs --cflags gstreamer-{app,wayland,video}-1.0)
    read -r -a gst <<< "$flags"
    "${CXX:-c++}" -std=c++23 -O2 -Wall -Wextra -Werror -DGST_USE_UNSTABLE_API \
      -DSEALED_HAVE_OPUS=1 -DSEALED_OPUS_DRED=1 -I../../include -I"$3/include" \
      loopback.cpp -L"$2" -L"$3/lib" -lsealed-media-call -lsealed-media \
      -lsealed-crypto -lopus -lcrypto "${gst[@]}" -pthread -o "$tmp/control"
    timeout 25s "$tmp/control"
    ;;
  *) echo "usage: bash check.sh win-cross | linux ABS_NATIVE_BUILD ABS_OPUS_PREFIX" >&2; exit 64 ;;
esac
