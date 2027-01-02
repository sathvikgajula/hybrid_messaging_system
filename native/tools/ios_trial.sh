#!/usr/bin/env bash
# No personal simulator or provisioning profile. Create one disposable instance.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$(uname -m)" == arm64 ]] || exit 64
root=$PWD
d=$(mktemp -d "$RUNNER_TEMP/sealed-ios.XXXXXXXX")
udid=''
cleanup(){
  if [[ -n "$udid" ]]; then
    xcrun simctl shutdown "$udid" || true
    xcrun simctl delete "$udid"
  fi
  rm -rf "$d"
}
trap cleanup EXIT
(
  cd build/ios-sim-provider
  export IPHONEOS_DEPLOYMENT_TARGET=16.0
  perl Configure iossimulator-arm64-xcrun no-shared no-tests no-docs
  make -j3 build_generated
  make -j3 libcrypto.a libssl.a
)
prefix="$root/build/ios-sim-provider"
# Compile the separate hardware-only adapter against the device SDK.
# No device execution, signing or change to the iOS 16 product target.
xcrun --sdk iphoneos clang++ -std=c++23 -fobjc-arc -fblocks \
  -target arm64-apple-ios17.4 -isysroot "$(xcrun --sdk iphoneos --show-sdk-path)" \
  -I "$root/native/include" -I "$prefix/include" \
  -c native/research/gpu_planes/ios_plane.mm -o "$d/ios-plane.o"
cmake -S native -B "$d/libs" -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT=iphonesimulator \
  -DCMAKE_MACOSX_BUNDLE=OFF \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=16.0 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DSEALED_MACOS_KEYCHAIN=OFF \
  -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF -DSEALED_RESEARCH_MEDIA=OFF \
  -DOPENSSL_INCLUDE_DIR="$prefix/include" -DOPENSSL_CRYPTO_LIBRARY="$prefix/libcrypto.a" \
  -DOPENSSL_SSL_LIBRARY="$prefix/libssl.a" -DSEALED_SQLCIPHER_DIR="$root/build/vault-dep"
cmake --build "$d/libs" --parallel 3 --target sealed-mobile
ios="$root/native/mobile/ios"
manifest="$ios/SealedMobile/PrivacyInfo.xcprivacy"
plutil -lint "$manifest"
check_reason(){
  local path=":NSPrivacyAccessedAPITypes:$1"
  [[ $(/usr/libexec/PlistBuddy -c "Print $path:NSPrivacyAccessedAPIType" "$manifest") == "NSPrivacyAccessedAPICategory$2" ]]
  [[ $(/usr/libexec/PlistBuddy -c "Print $path:NSPrivacyAccessedAPITypeReasons:0" "$manifest") == "$3" ]]
}
check_reason 0 UserDefaults CA92.1
check_reason 1 FileTimestamp C617.1
(cd "$ios" && swift package dump-package | grep -F 'PrivacyInfo.xcprivacy')
swift_target(){
  xcrun --sdk iphonesimulator swiftc -sdk "$(xcrun --sdk iphonesimulator --show-sdk-path)" \
    -target arm64-apple-ios16.0-simulator -swift-version 5 -package-name SealedMobile \
    -parse-as-library -I "$ios/CSealedMobile" -Xcc "-I$root/native/mobile/include" "$@"
}
swift_target -module-name SealedMobile -whole-module-optimization -emit-module \
  -emit-module-path "$d/SealedMobile.swiftmodule" -emit-object -o "$d/SealedMobile.o" "$ios"/SealedMobile/*.swift
swift_target -module-name SealedMobileSmoke -I "$d" -o "$d/smoke" "$ios"/SealedMobileSmoke/*.swift \
  "$d/SealedMobile.o" -L "$d/libs" -L "$prefix" -lsealed-mobile -lsealed-client -lsealed-direct-session \
  -lsealed-vault -lsealed-platform -lsealed-recovery -lsealed-streaming-files -lsealed-crypto \
  -lsealed-sqlcipher -lcrypto -lc++ -framework Security -framework CoreFoundation
runtime=$(xcrun simctl list runtimes -j | jq -er '[.runtimes[]|select(.isAvailable and (.identifier|contains(".iOS-")))]|sort_by(.version|split(".")|map(tonumber))|last.identifier')
udid=$(xcrun simctl create SealedTrial com.apple.CoreSimulator.SimDeviceType.iPhone-16 "$runtime")
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b
mkdir "$d/trial"
xcrun simctl spawn "$udid" "$d/smoke" "$d/trial" | tee "$d/results"
grep -Fxq swift-mobile-smoke-ok "$d/results"
test -z "$(ls -A "$d/trial")"
