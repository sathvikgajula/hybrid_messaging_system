#!/usr/bin/env bash
# Run from the repository root on an arm64 Mac with the native Release libraries built.
set -euo pipefail
umask 077
lib=$(cd "${1:?native Release build directory required}" && pwd)
openssl=$(cd "${2:?OpenSSL library directory required}" && pwd)
mkdir -p build
d=$(mktemp -d "$(pwd -P)/build/sealed-mobile-smoke.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
system_parent=$(mktemp -d "${TMPDIR:-/tmp}/sealed-host-parent.XXXXXXXX")
trap 'rm -rf "$d" "$system_parent"' EXIT
mob="$PWD/native/mobile"
mkdir -p "$d"/{out,home,temp,cache,fixtures}
export HOME="$d/home" TMPDIR="$d/temp" CFFIXED_USER_HOME="$d/home" CLANG_MODULE_CACHE_PATH="$d/cache"
build_swift_target() {
  swiftc -module-cache-path "$d/cache" -package-name SealedMobile -parse-as-library -swift-version 5 -target arm64-apple-macosx15.0 -I "$mob/ios/CSealedMobile" -Xcc "-I$mob/include" "$@"
}
build_swift_target -module-name SealedMobile -whole-module-optimization -emit-module -emit-module-path "$d/out/SealedMobile.swiftmodule" -emit-object -o "$d/out/SealedMobile.o" "$mob"/ios/SealedMobile/*.swift
for name in SealedApp SealedMobileSmoke; do
build_swift_target -module-name "$name" -I "$d/out" -o "$d/out/$name" "$mob"/ios/"$name"/*.swift "$d/out/SealedMobile.o" -L "$lib" -L "$openssl" -lsealed-mobile -lsealed-client -lsealed-direct-session -lsealed-vault -lsealed-platform -lsealed-recovery -lsealed-streaming-files -lsealed-crypto -lsealed-sqlcipher -lcrypto -lc++ -framework Security -framework CoreFoundation
done
"$d/out/SealedMobileSmoke" "$d/fixtures"
"$d/out/SealedMobileSmoke" "$system_parent"
test -z "$(ls -A "$system_parent")"
