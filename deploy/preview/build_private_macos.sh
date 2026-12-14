#!/usr/bin/env bash
set -euo pipefail
[[ "$(uname -s)" == Darwin ]] || { echo "Requires macOS" >&2; exit 1; }
cd "$(dirname "$0")/../.."
qt="$(brew --prefix qt)"
ssl="$(brew --prefix openssl@3)"
export PATH="$ssl/bin:$qt/bin:$PATH"
export PKG_CONFIG_PATH="$(brew --prefix opus)/lib/pkgconfig:$(brew --prefix libnghttp2)/lib/pkgconfig:${PKG_CONFIG_PATH:-}"
pkg-config --exists opus libnghttp2 || { echo "Missing Opus or nghttp2" >&2; exit 1; }
mkdir -p build
archive=build/sqlcipher-4.21.0.tgz
if [[ ! -s "$archive" ]]; then
  curl --fail --location -o "$archive" https://api.github.com/repos/sqlcipher/sqlcipher/tarball/367f8d64f4252a7c1dd478a56ebe4b31c66b1867
fi
bash native/tools/sqlcipher_amalgamation.sh "$archive" build/vault-dep
bin="$PWD/build/native-v3"
cmake -S native -B "$bin" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$qt" \
  -DOPENSSL_ROOT_DIR="$ssl" -DSEALED_SQLCIPHER_DIR="$PWD/build/vault-dep" \
  -DSEALED_DESKTOP=ON -DSEALED_RESEARCH_MEDIA=ON -DSEALED_PRIVATE_LAN_REQUIRED=ON \
  -DSEALED_HTTP2=ON -DBUILD_TESTING=ON
cmake --build "$bin" --parallel 2
ctest --test-dir "$bin" --output-on-failure --no-tests=error \
  -R 'direct-session-e2e|direct-messaging-client-e2e|controlled-network-services|research-media-pq-call|research-media-sframe|preview-lan'
SEALED_BIN_DIR="$bin" bash deploy/preview/package_macos_preview.sh
