#!/usr/bin/env bash
# Build a private Sealed V3 Preview .app (+ zip) for Apple Silicon using local binaries.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
OUT="${SEALED_PREVIEW_OUT:-$ROOT/build/preview-package}"
APP_NAME="Sealed-V3-Preview"
APP="$OUT/$APP_NAME.app"
REV="$(git -C "$ROOT" rev-parse HEAD)"
MACDEPLOYQT="${MACDEPLOYQT:-$(command -v macdeployqt)}"

if [[ ! -x "$BIN/sealed-desktop" ]]; then
  echo "FAIL: missing $BIN/sealed-desktop" >&2
  exit 1
fi
if [[ -z "$MACDEPLOYQT" || ! -x "$MACDEPLOYQT" ]]; then
  echo "FAIL: macdeployqt not found" >&2
  exit 1
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks" "$APP/Contents/Helpers"

cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Sealed V3 Preview</string>
  <key>CFBundleDisplayName</key><string>Sealed V3 Preview</string>
  <key>CFBundleIdentifier</key><string>dev.sealed.v3.preview</string>
  <key>CFBundleVersion</key><string>${REV:0:12}</string>
  <key>CFBundleShortVersionString</key><string>3.0.0-preview</string>
  <key>CFBundleExecutable</key><string>Sealed-V3-Preview</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>Sealed preview may use the microphone for future call evaluation.</string>
  <key>NSCameraUsageDescription</key><string>Sealed preview may use the camera for future call evaluation.</string>
</dict>
</plist>
EOF

cp "$BIN/sealed-desktop" "$APP/Contents/MacOS/Sealed-V3-Preview"
chmod +x "$APP/Contents/MacOS/Sealed-V3-Preview"

# Bundle CLI + controlled launch helpers for the private preview workflow.
cp "$BIN/sealed-cli" "$APP/Contents/Helpers/sealed-cli"
chmod +x "$APP/Contents/Helpers/sealed-cli"
cp "$ROOT/deploy/preview/launch_alice_bob.sh" "$APP/Contents/Resources/launch_alice_bob.sh"
chmod +x "$APP/Contents/Resources/launch_alice_bob.sh"

"$MACDEPLOYQT" "$APP" -verbose=1

# macdeployqt sometimes omits QtDBus; QtGui needs it on macOS.
QT_LIB="$(dirname "$(dirname "$MACDEPLOYQT")")/lib"
if [[ ! -d "$QT_LIB/QtDBus.framework" ]]; then
  QT_LIB="/opt/homebrew/opt/qtbase/lib"
fi
if [[ -d "$QT_LIB/QtDBus.framework" && ! -d "$APP/Contents/Frameworks/QtDBus.framework" ]]; then
  cp -R "$QT_LIB/QtDBus.framework" "$APP/Contents/Frameworks/"
fi
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true

# Copy Homebrew OpenSSL / nghttp deps macdeployqt does not relocate.
copy_dylib() {
  local src="$1"
  local base
  base="$(basename "$src")"
  if [[ -f "$src" && ! -f "$APP/Contents/Frameworks/$base" ]]; then
    cp "$src" "$APP/Contents/Frameworks/$base"
    chmod u+w "$APP/Contents/Frameworks/$base"
  fi
}

# Resolve linked Homebrew libs from the executable.
while IFS= read -r lib; do
  case "$lib" in
    /opt/homebrew/*|/usr/local/*)
      copy_dylib "$lib"
      ;;
  esac
done < <(otool -L "$APP/Contents/MacOS/Sealed-V3-Preview" | awk 'NR>1 {print $1}')

# Relink non-Qt Homebrew dylibs into @executable_path/../Frameworks
for lib in libssl.3.dylib libcrypto.3.dylib libnghttp2.14.dylib libnghttp3.9.dylib; do
  if [[ -f "$APP/Contents/Frameworks/$lib" ]]; then
    install_name_tool -change "/opt/homebrew/opt/openssl@3/lib/$lib" "@executable_path/../Frameworks/$lib" \
      "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true
    install_name_tool -change "/opt/homebrew/opt/libnghttp2/lib/$lib" "@executable_path/../Frameworks/$lib" \
      "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true
    install_name_tool -change "/opt/homebrew/opt/libnghttp3/lib/$lib" "@executable_path/../Frameworks/$lib" \
      "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true
    install_name_tool -id "@executable_path/../Frameworks/$lib" "$APP/Contents/Frameworks/$lib" 2>/dev/null || true
  fi
done

# Fix nested OpenSSL references inside copied dylibs.
if [[ -f "$APP/Contents/Frameworks/libssl.3.dylib" && -f "$APP/Contents/Frameworks/libcrypto.3.dylib" ]]; then
  install_name_tool -change "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib" \
    "@executable_path/../Frameworks/libcrypto.3.dylib" \
    "$APP/Contents/Frameworks/libssl.3.dylib" 2>/dev/null || true
fi

# Ad-hoc sign so Gatekeeper can launch a local unsigned preview on Apple Silicon.
codesign --force --deep --sign - "$APP" >/dev/null

ZIP="$OUT/${APP_NAME}-macOS-arm64.zip"
rm -f "$ZIP"
(
  cd "$OUT"
  ditto -c -k --sequesterRsrc --keepParent "$APP_NAME.app" "$(basename "$ZIP")"
)

SIZE="$(du -h "$APP" | awk '{print $1}')"
ZIP_SIZE="$(du -h "$ZIP" | awk '{print $1}')"
SHA="$(shasum -a 256 "$ZIP" | awk '{print $1}')"
ARCH="$(file "$APP/Contents/MacOS/Sealed-V3-Preview" | sed 's/.*: //')"

cat >"$OUT/CHECKSUMS.txt" <<EOF
artifact=$(basename "$ZIP")
sha256=$SHA
app_path=$APP
zip_path=$ZIP
revision=$REV
arch=$ARCH
build=Release-local-preview
note=Unaudited private development preview. Not notarized. Production Gate D closed.
EOF

cat <<EOF
Packaged:
  App:  $APP ($SIZE)
  Zip:  $ZIP ($ZIP_SIZE)
  SHA256: $SHA
  Rev:  $REV
  Arch: $ARCH
EOF
