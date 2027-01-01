#!/usr/bin/env bash
# This targeted build uses the same Apple implementation as the Release CTest.
set -euo pipefail
[[ $(uname -s) == Darwin && $# == 1 && $1 == /* ]] || exit 64
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cmake -S native -B "$dir" -DCMAKE_BUILD_TYPE=Debug \
  -DOPENSSL_USE_STATIC_LIBS=TRUE -DSEALED_RESEARCH_MEDIA=ON "-DSEALED_OPUS_PREFIX:PATH=$PWD/build/opus-install" \
  "-DOPENSSL_INCLUDE_DIR=$1/include" "-DOPENSSL_CRYPTO_LIBRARY=$1/lib/libcrypto.a" \
  "-DOPENSSL_SSL_LIBRARY=$1/lib/libssl.a" "-DSEALED_SQLCIPHER_DIR=$PWD/build/vault-dep" \
  '-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer' \
  '-DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined'
cmake --build "$dir" --target sealed-media-quality-test --parallel 3
ctest --test-dir "$dir" --no-tests=error --output-on-failure -R '^media-codec-only$'
