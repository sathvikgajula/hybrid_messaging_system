#!/usr/bin/env bash
# RES Linux only. Use an existing native research build and a local, verified
# ngtcp2 source release. Never install anything into the desktop host.
set -euo pipefail
[[ $# == 4 && $(uname -s) == Linux ]] || exit 64
archive=$(realpath "$1")
reference=$(realpath "$4")
native=$(realpath "$2")
opus=$(realpath "$3")
cd "$(dirname "$0")/../../.."
echo "efca0b48921a3228f09d902680779654e3b0f96d8bd171f3d38107936d6067b4  $archive" | sha256sum -c -
# EricssonResearch/scream eef9e3672347a2f8bcdbfe2015cf42f4a20fe825
echo "2d51757f6a0441fbe1efb5402d44c0cdaf0d1cb96f93abf38b0adb90fa41d074  $reference" | sha256sum -c -
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tar -xf "$archive" -C "$tmp"
mkdir "$tmp/scream"
tar -xf "$reference" --strip-components=1 -C "$tmp/scream"
echo "64e0d353aaa4e5e1e36969366a2358dc299dc4d41d0f212d01187b5b73b144de  $tmp/scream/LICENSE" | sha256sum -c -
src="$tmp/scream/code"
cmake -S "$tmp/ngtcp2-1.27.1" -B "$tmp/build" -DCMAKE_BUILD_TYPE=Release \
  -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \
  -DENABLE_OPENSSL=ON -DBUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib \
  -DCMAKE_INSTALL_PREFIX="$tmp/prefix"
cmake --build "$tmp/build" --parallel 3
cmake --install "$tmp/build"
"${CXX:-c++}" -std=c++23 -O2 -Wall -Wextra -I "$tmp/prefix/include" -I native/include \
  -I "$opus/include" -DSEALED_HAVE_OPUS=1 -DSEALED_OPUS_DRED=1 \
  -I "$src" native/research/media_relay/datagram.cpp -o "$tmp/loopback" \
  "$src"/{ScreamTx,ScreamRx,ScreamV2Tx,ScreamV2TxStream}.cpp \
  -L"$tmp/prefix/lib" -L"$native" -L"$opus/lib" -lngtcp2_crypto_ossl -lngtcp2 \
  -lsealed-transport -lsealed-media-call -lsealed-media -lsealed-crypto -lopus -lssl -lcrypto -pthread
for run in {1..30}; do
  "$tmp/loopback"
done
