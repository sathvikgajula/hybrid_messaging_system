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
  <key>NSMicrophoneUsageDescription</key><string>Sealed preview uses the microphone for encrypted audio calls.</string>
  <key>NSCameraUsageDescription</key><string>Sealed preview uses the camera for encrypted video calls.</string>
</dict>
</plist>
EOF

cp "$BIN/sealed-desktop" "$APP/Contents/MacOS/Sealed-V3-Preview"
chmod +x "$APP/Contents/MacOS/Sealed-V3-Preview"
# Drop Homebrew Qt rpaths baked in at link time so the .app only uses bundled Frameworks.
while IFS= read -r rpath; do
  case "$rpath" in
    /opt/homebrew/*|/usr/local/*)
      install_name_tool -delete_rpath "$rpath" "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true
      ;;
  esac
done < <(otool -l "$APP/Contents/MacOS/Sealed-V3-Preview" | awk '/cmd LC_RPATH/{getline; getline; sub(/^ *path /,""); sub(/ \(offset .*/,""); print}')
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/Sealed-V3-Preview" 2>/dev/null || true

# Bundle CLI + controlled launch helpers for the private preview workflow.
cp "$BIN/sealed-cli" "$APP/Contents/Helpers/sealed-cli"
chmod +x "$APP/Contents/Helpers/sealed-cli"
cp "$ROOT/deploy/preview/launch_alice_bob.sh" "$APP/Contents/Resources/launch_alice_bob.sh"
chmod +x "$APP/Contents/Resources/launch_alice_bob.sh"

"$MACDEPLOYQT" "$APP" -verbose=1

# macdeployqt sometimes omits QtDBus; QtGui needs it on macOS.
# Homebrew may expose QtDBus.framework as a symlink into Cellar — use ditto on the real path.
QT_LIB="$(dirname "$(dirname "$MACDEPLOYQT")")/lib"
if [[ ! -e "$QT_LIB/QtDBus.framework" ]]; then
  QT_LIB="/opt/homebrew/opt/qtbase/lib"
fi
if [[ ! -e "$QT_LIB/QtDBus.framework" ]]; then
  QT_LIB="/opt/homebrew/opt/qt/lib"
fi
if [[ -e "$QT_LIB/QtDBus.framework" ]]; then
  rm -rf "$APP/Contents/Frameworks/QtDBus.framework"
  ditto "$(cd "$QT_LIB/QtDBus.framework" && pwd -P)" "$APP/Contents/Frameworks/QtDBus.framework"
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

# Resolve linked Homebrew libs from the executable + recursively from Frameworks.
collect_homebrew_deps() {
  local target="$1"
  while IFS= read -r lib; do
    case "$lib" in
      /opt/homebrew/*|/usr/local/*)
        copy_dylib "$lib"
        ;;
    esac
  done < <(otool -L "$target" 2>/dev/null | awk 'NR>1 {print $1}')
}

collect_homebrew_deps "$APP/Contents/MacOS/Sealed-V3-Preview"
# Two passes over Frameworks to pull transitive deps (brotli, etc.).
for _pass in 1 2 3; do
  for f in "$APP/Contents/Frameworks"/*.dylib; do
    [[ -f "$f" ]] || continue
    collect_homebrew_deps "$f"
  done
done

# Also grab common transitive libs macdeployqt leaves unresolved.
for extra in \
  /opt/homebrew/opt/brotli/lib/libbrotlicommon.1.dylib \
  /opt/homebrew/opt/brotli/lib/libbrotlidec.1.dylib \
  /opt/homebrew/opt/brotli/lib/libbrotlienc.1.dylib \
  /opt/homebrew/lib/libopus.0.dylib \
  /opt/homebrew/opt/opus/lib/libopus.0.dylib; do
  [[ -f "$extra" ]] && copy_dylib "$extra"
done

# Relink Homebrew dylibs into @executable_path/../Frameworks (binary + nested).
rewire_dylib_refs() {
  local target="$1"
  [[ -f "$target" ]] || return 0
  while IFS= read -r lib; do
    case "$lib" in
      /opt/homebrew/*|/usr/local/*)
        local base
        base="$(basename "$lib")"
        if [[ -f "$APP/Contents/Frameworks/$base" ]]; then
          install_name_tool -change "$lib" "@executable_path/../Frameworks/$base" "$target" 2>/dev/null || true
        fi
        ;;
      @rpath/lib*.dylib)
        local base="${lib#@rpath/}"
        if [[ -f "$APP/Contents/Frameworks/$base" ]]; then
          install_name_tool -change "$lib" "@executable_path/../Frameworks/$base" "$target" 2>/dev/null || true
        fi
        ;;
    esac
  done < <(otool -L "$target" 2>/dev/null | awk 'NR>1 {print $1}')
}

rewire_dylib_refs "$APP/Contents/MacOS/Sealed-V3-Preview"
for f in "$APP/Contents/Frameworks"/*.dylib; do
  [[ -f "$f" ]] || continue
  install_name_tool -id "@executable_path/../Frameworks/$(basename "$f")" "$f" 2>/dev/null || true
  rewire_dylib_refs "$f"
done

cp "$ROOT/deploy/preview/OWNER_LAUNCH.md" "$APP/Contents/Resources/OWNER_LAUNCH.md"
cp "$ROOT/deploy/preview/OWNER_LAUNCH.md" "$OUT/OWNER_LAUNCH.md"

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
