#!/usr/bin/env bash
# Build a private Sealed V3 Preview .app (+ zip) for Apple Silicon using local binaries.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${SEALED_BIN_DIR:-$ROOT/build/native-v3}"
OUT="${SEALED_PREVIEW_OUT:-$ROOT/build/preview-package}"
APP_NAME="${SEALED_APP_NAME:-Sealed}"
APP="$OUT/$APP_NAME.app"
if [[ -e "$ROOT/.git" ]]; then
  REV="$(git -C "$ROOT" rev-parse HEAD)"
  DIRTY="$(git -C "$ROOT" status --porcelain | wc -l | tr -d " ")"
else
  REV="$(shasum -a 256 "$BIN/sealed-desktop" | cut -d" " -f1)"
  DIRTY=1
fi
BUILD_ID="${REV}"
if [[ "$DIRTY" != "0" ]]; then
  BUILD_ID="${REV}-dirty"
fi
MACDEPLOYQT="${MACDEPLOYQT:-$(command -v macdeployqt)}"

# Prefer an explicit rebuild so packaging never attaches a new Git SHA to a stale binary.
if [[ "${SEALED_PACKAGE_SKIP_BUILD:-0}" != "1" ]]; then
  if [[ -f "$BIN/CMakeCache.txt" ]]; then
    cmake --build "$BIN" --target sealed-desktop -j "$(sysctl -n hw.ncpu 2>/dev/null || echo 4)"
  else
    echo "WARN: $BIN/CMakeCache.txt missing; packaging whatever sealed-desktop is present" >&2
  fi
fi

if [[ ! -x "$BIN/sealed-desktop" ]]; then
  echo "FAIL: missing $BIN/sealed-desktop" >&2
  exit 1
fi
if [[ -z "$MACDEPLOYQT" || ! -x "$MACDEPLOYQT" ]]; then
  echo "FAIL: macdeployqt not found" >&2
  exit 1
fi

# Provenance evidence: binary mtime vs presentation sources.
BIN_MTIME="$(stat -f '%m' "$BIN/sealed-desktop")"
NEWEST_SRC="$BIN_MTIME"
for src in \
  "$ROOT/native/apps/desktop_main.cpp" \
  "$ROOT/native/apps/preview_call.hpp" \
  "$ROOT/native/apps/messenger/"*.hpp; do
  [[ -f "$src" ]] || continue
  mt="$(stat -f '%m' "$src")"
  if [[ "$mt" -gt "$NEWEST_SRC" ]]; then
    NEWEST_SRC="$mt"
  fi
done
if [[ "$NEWEST_SRC" -gt "$BIN_MTIME" ]]; then
  echo "FAIL: sealed-desktop is older than presentation sources; rebuild before packaging" >&2
  exit 1
fi
BIN_SHA="$(shasum -a 256 "$BIN/sealed-desktop" | awk '{print $1}')"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$APP/Contents/Frameworks" "$APP/Contents/Helpers"

cat >"$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Sealed</string>
  <key>CFBundleDisplayName</key><string>Sealed</string>
  <key>CFBundleIdentifier</key><string>dev.sealed.preview</string>
  <key>CFBundleVersion</key><string>${BUILD_ID:0:24}</string>
  <key>CFBundleShortVersionString</key><string>3.0.0-preview</string>
  <key>CFBundleExecutable</key><string>Sealed</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSLocalNetworkUsageDescription</key><string>Sealed uses the private network for encrypted calls to paired devices.</string>
  <key>NSMicrophoneUsageDescription</key><string>Sealed preview uses the microphone for encrypted audio calls.</string>
  <key>NSCameraUsageDescription</key><string>Sealed preview uses the camera for encrypted video calls.</string>
  <key>NSCameraUseContinuityCameraDeviceType</key><true/>
</dict>
</plist>
EOF

cp "$BIN/sealed-desktop" "$APP/Contents/MacOS/Sealed"
chmod +x "$APP/Contents/MacOS/Sealed"
# Drop Homebrew Qt rpaths baked in at link time so the .app only uses bundled Frameworks.
while IFS= read -r rpath; do
  case "$rpath" in
    /opt/homebrew/*|/usr/local/*)
      install_name_tool -delete_rpath "$rpath" "$APP/Contents/MacOS/Sealed" 2>/dev/null || true
      ;;
  esac
done < <(otool -l "$APP/Contents/MacOS/Sealed" | awk '/cmd LC_RPATH/{getline; getline; sub(/^ *path /,""); sub(/ \(offset .*/,""); print}')
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/Sealed" 2>/dev/null || true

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
bundle_qtdbus() {
  local src="$1"
  [[ -e "$src" ]] || return 1
  rm -rf "$APP/Contents/Frameworks/QtDBus.framework"
  if ditto "$src" "$APP/Contents/Frameworks/QtDBus.framework" 2>/dev/null; then
    return 0
  fi
  # Prefer a previously packaged framework when Homebrew TCC blocks Cellar reads.
  return 1
}
if ! bundle_qtdbus "$QT_LIB/QtDBus.framework"; then
  if [[ -e "$QT_LIB/QtDBus.framework/Versions/A/QtDBus" ]]; then
    # Minimal binary-only bundle when full framework copy is blocked.
    mkdir -p "$APP/Contents/Frameworks/QtDBus.framework/Versions/A"
    cp "$QT_LIB/QtDBus.framework/Versions/A/QtDBus" \
      "$APP/Contents/Frameworks/QtDBus.framework/Versions/A/QtDBus"
    ln -sfn A "$APP/Contents/Frameworks/QtDBus.framework/Versions/Current"
    ln -sfn Versions/Current/QtDBus "$APP/Contents/Frameworks/QtDBus.framework/QtDBus"
  else
    echo "FAIL: unable to bundle QtDBus.framework" >&2
    exit 1
  fi
fi
install_name_tool -add_rpath "@executable_path/../Frameworks" "$APP/Contents/MacOS/Sealed" 2>/dev/null || true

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

collect_homebrew_deps "$APP/Contents/MacOS/Sealed"
collect_homebrew_deps "$APP/Contents/Helpers/sealed-cli"
# Passes over Frameworks to pull transitive deps (brotli, opus, etc.).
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

rewire_dylib_refs "$APP/Contents/MacOS/Sealed"
rewire_dylib_refs "$APP/Contents/Helpers/sealed-cli"
for f in "$APP/Contents/Frameworks"/*.dylib; do
  [[ -f "$f" ]] || continue
  install_name_tool -id "@executable_path/../Frameworks/$(basename "$f")" "$f" 2>/dev/null || true
  rewire_dylib_refs "$f"
done

# Fail if any bundled binary still links against external Homebrew/local dylibs.
for chk in "$APP/Contents/MacOS/Sealed" "$APP/Contents/Helpers/sealed-cli" "$APP/Contents/Frameworks"/*.dylib; do
  [[ -f "$chk" ]] || continue
  if otool -L "$chk" 2>/dev/null | awk 'NR>1 {print $1}' | grep -E '^(/opt/homebrew/|/usr/local/)' >/dev/null; then
    echo "FAIL: unresolved Homebrew/local dylib reference in $chk:" >&2
    otool -L "$chk" >&2
    exit 1
  fi
done

cp "$ROOT/deploy/preview/OWNER_LAUNCH.md" "$APP/Contents/Resources/OWNER_LAUNCH.md"
cp "$ROOT/deploy/preview/OWNER_LAUNCH.md" "$OUT/OWNER_LAUNCH.md"
cp "$ROOT/deploy/preview/Open-Sealed-Preview.command" "$OUT/Open-Sealed-Preview.command"
chmod +x "$OUT/Open-Sealed-Preview.command"

cat >"$APP/Contents/Resources/BUILD_IDENTITY.txt" <<EOF
revision=$REV
build_id=$BUILD_ID
dirty_files=$DIRTY
binary_sha256=$BIN_SHA
packaged_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

# Inside-out ad-hoc signing (nested plugins/dylibs -> frameworks -> helpers -> .app)
# followed by strict bundle verification (plist usage keys, multimedia plugin, codesign).
SIGN_IDENTITY="${SEALED_CODESIGN_IDENTITY:--}"
find "$APP/Contents/PlugIns" -type f -name '*.dylib' -exec codesign --force --sign "$SIGN_IDENTITY" {} \; 2>/dev/null || true
find "$APP/Contents/Frameworks" -maxdepth 1 -type f -name '*.dylib' -exec codesign --force --sign "$SIGN_IDENTITY" {} \; 2>/dev/null || true
find "$APP/Contents/Frameworks" -maxdepth 1 -type d -name '*.framework' -exec codesign --force --sign "$SIGN_IDENTITY" {} \; 2>/dev/null || true
codesign --force --sign "$SIGN_IDENTITY" "$APP/Contents/Helpers/sealed-cli" >/dev/null
codesign --force --sign "$SIGN_IDENTITY" "$APP/Contents/MacOS/Sealed" >/dev/null
codesign --force --deep --sign "$SIGN_IDENTITY" "$APP" >/dev/null

# Automated macOS packaging & media-permission audit (fail closed on missing keys/plugins/signature).
plutil -lint "$APP/Contents/Info.plist" >/dev/null
for pkey in CFBundleIdentifier NSMicrophoneUsageDescription NSCameraUsageDescription NSCameraUseContinuityCameraDeviceType; do
  /usr/libexec/PlistBuddy -c "Print :$pkey" "$APP/Contents/Info.plist" >/dev/null || {
    echo "FAIL: missing required Info.plist key $pkey" >&2
    exit 1
  }
done
[[ -f "$APP/Contents/PlugIns/multimedia/libdarwinmediaplugin.dylib" ]] || {
  echo "FAIL: missing Qt multimedia plugin libdarwinmediaplugin.dylib in bundle" >&2
  exit 1
}
codesign --verify --deep --strict "$APP" >/dev/null || {
  echo "FAIL: codesign --verify --deep --strict failed on $APP" >&2
  exit 1
}

ZIP="$OUT/${APP_NAME}-macOS-arm64-Preview.zip"
rm -f "$ZIP"
(
  cd "$OUT"
  ditto -c -k --sequesterRsrc --keepParent "$APP_NAME.app" "$(basename "$ZIP")"
)

DMG="$OUT/${APP_NAME}-macOS-arm64-Preview.dmg"
rm -f "$DMG"
if command -v hdiutil >/dev/null 2>&1; then
  DMG_STAGE="$OUT/.dmg-stage"
  rm -rf "$DMG_STAGE"
  mkdir -p "$DMG_STAGE"
  cp -a "$APP" "$DMG_STAGE/$APP_NAME.app"
  ln -s /Applications "$DMG_STAGE/Applications"
  hdiutil create -volname "Sealed Preview" -srcfolder "$DMG_STAGE" -ov -format UDZO "$DMG" >/dev/null || rm -f "$DMG"
  rm -rf "$DMG_STAGE"
fi

SIZE="$(du -h "$APP" | awk '{print $1}')"
ZIP_SIZE="$(du -h "$ZIP" | awk '{print $1}')"
SHA="$(shasum -a 256 "$ZIP" | awk '{print $1}')"
DMG_SHA=""
if [[ -f "$DMG" ]]; then
  DMG_SHA="$(shasum -a 256 "$DMG" | awk '{print $1}')"
fi
ARCH="$(file "$APP/Contents/MacOS/Sealed" | sed 's/.*: //')"

cat >"$OUT/CHECKSUMS.txt" <<EOF
artifact=$(basename "$ZIP")
sha256=$SHA
${DMG_SHA:+dmg=$(basename "$DMG")
dmg_sha256=$DMG_SHA
}app_path=$APP
zip_path=$ZIP
revision=$REV
build_id=$BUILD_ID
dirty_files=$DIRTY
binary_sha256=$BIN_SHA
binary_mtime_unix=$BIN_MTIME
arch=$ARCH
signing=ad-hoc
build=Release-local-preview
note=Unaudited private development preview. Not notarized. Production Gate D closed.
EOF

cat <<EOF
Packaged:
  App:  $APP ($SIZE)
  Zip:  $ZIP ($ZIP_SIZE)
  SHA256: $SHA
  Rev:  $REV
  Build: $BUILD_ID
  Binary SHA256: $BIN_SHA
  Arch: $ARCH
EOF
