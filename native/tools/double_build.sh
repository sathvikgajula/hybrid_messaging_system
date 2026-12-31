#!/usr/bin/env bash
# Two independent build directories, identical pinned inputs, no signing identity.
set -euo pipefail
umask 022
export TZ=UTC LC_ALL=C ZERO_AR_DATE=1 SEALED_REQUIRE_SOURCE_DATE_EPOCH=1
: "${SOURCE_DATE_EPOCH:?supply the source commit timestamp}"
: "${OPENSSL_ROOT_DIR:?supply the pinned OpenSSL 3.5.10 prefix}"
: "${SEALED_SQLCIPHER_DIR:?supply the verified SQLCipher amalgamation}"
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ && $# == 1 && "$1" == /* && ! -e "$1" ]] || exit 2
root=$(cd "$(dirname "$0")/../.." && pwd -P)
out=$1
mkdir "$out"
args=()
if [[ $(uname -s) == Darwin ]]; then
  # On Apple Silicon the linker can permute fast Objective-C stubs even
  # under -reproducible. Use the compact form and still compare every byte.
  ldflags=-Wl,-reproducible
  if [[ $(uname -m) == arm64 ]]; then ldflags+=,-objc_stubs_small; fi
  args=("-DCMAKE_EXE_LINKER_FLAGS=$ldflags")
fi
for side in a b; do
  dir="$out/$side"
  cmake -S "$root/native" -B "$dir" -DCMAKE_BUILD_TYPE=Release "${args[@]}" \
    -DBUILD_TESTING=OFF -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR" -DOPENSSL_USE_STATIC_LIBS=TRUE \
    -DOPENSSL_INCLUDE_DIR="$OPENSSL_ROOT_DIR/include" \
    -DOPENSSL_CRYPTO_LIBRARY="$OPENSSL_ROOT_DIR/lib/libcrypto.a" \
    -DOPENSSL_SSL_LIBRARY="$OPENSSL_ROOT_DIR/lib/libssl.a" \
    -DSEALED_SQLCIPHER_DIR="$SEALED_SQLCIPHER_DIR" -DSEALED_DESKTOP=ON -DSEALED_PRIVATE_LAN_REQUIRED=ON \
    -DSEALED_HTTP2=ON -DSEALED_HTTP3=ON -DSEALED_RESEARCH_MEDIA=ON \
    -DCMAKE_INSTALL_PREFIX=/usr/local \
    "-DCMAKE_CXX_FLAGS=-ffile-prefix-map=\"$dir\"=/build -ffile-prefix-map=\"$root\"=/src"
  cmake --build "$dir" --parallel 3 --target sealed-provider-check sealed-cli sealed-mobile \
     sealed-desktop sealed-authority-node sealed-witness-node sealed-mailbox-node sealed-http3 sealed-quic \
     sealed-framing sealed-update-manifest sealed-sbom-gen
  bash "$root/native/tools/verify_packaging.sh" "$dir" "$dir/audit" Release
  dest="$out/stage-$side"
  cmake --install "$dir" --prefix "$dest" --config Release
  "$dir/sealed-sbom-gen" --repo-root "$root" --build-dir "$dir" --verify --output "$dest/native.cdx.json"
  ( cd "$dest"; find . -type f -exec shasum -a 256 {} + | sort ) > "$out/$side.sha256"
done
if ! cmp "$out/a.sha256" "$out/b.sha256" || ! diff -qr "$out/stage-a" "$out/stage-b"; then
  diff -u "$out/a.sha256" "$out/b.sha256" || true
  if command -v diffoscope >/dev/null; then
    diffoscope --text "$out/differences.txt" "$out/stage-a" "$out/stage-b" || true
  fi
  exit 1
fi
if command -v diffoscope >/dev/null; then
  diffoscope --exclude-directory-metadata=yes "$out/stage-a" "$out/stage-b"
  echo 'diffoscope comparison passed'
else
  echo 'diffoscope unavailable, exact byte comparison only'
fi
echo "Identical installed bytes including CycloneDX. Same host, two build roots."
