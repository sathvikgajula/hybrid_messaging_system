#!/usr/bin/env bash
# RES only. No entitlement, OS permission prompt, discovery or radio traffic.
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-}" in
  android)
    sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
    jar="$sdk/platforms/android-35/android.jar"
    if [[ -z "$sdk" || ! -f "$jar" ]]; then
      echo "Android SDK Platform 35 is required" >&2
      exit 1
    fi
    classes="$(mktemp -d)"
    trap 'rm -rf "$classes"' EXIT
    javac --release 17 -Xlint:all -Werror -cp "$jar" -d "$classes" \
      AwareSubscriber.java AwareSubscriberTest.java
    java -cp "$classes:$jar" sealed.research.aware.AwareSubscriberTest
    echo "PASS Android API 35 publisher/subscriber compile, marker and UDP checks"
    ;;
  ios)
    sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
    version="$(xcrun --sdk iphoneos --show-sdk-version)"
    if (( ${version%%.*} < 26 )); then
      echo "iOS SDK 26 or later is required" >&2
      exit 1
    fi
    xcrun --sdk iphoneos swiftc -target arm64-apple-ios26.0 -sdk "$sdk" \
      -swift-version 6 -typecheck PairedSubscriber.swift
    echo "PASS iOS publisher/subscriber typecheck on SDK $version"
    ;;
  *)
    echo "usage: bash check.sh android|ios" >&2
    exit 2
    ;;
esac
