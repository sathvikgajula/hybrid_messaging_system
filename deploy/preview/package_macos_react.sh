#!/usr/bin/env bash
set -euo pipefail

# Packages the hardened React 19 + Tauri 2 + C++23 in-process macOS arm64 Sealed.app bundle.
# Preserves dev.sealed.preview bundle ID, AVFoundation/TCC Info.plist keys, zero /opt/homebrew
# runtime dependencies, inside-out ad-hoc code signing, and automated bundle audit.

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN_DIR="${SEALED_BIN_DIR:-$ROOT/build/v3-work}"
OUT_DIR="${SEALED_PACKAGE_OUT:-$ROOT/build/preview-package}"
REACT_DIR="$ROOT/native/apps/react-ui"
TAURI_DIR="$ROOT/native/apps/desktop-tauri"
APP_BUNDLE="$OUT_DIR/Sealed.app"
ZIP_PATH="$OUT_DIR/Sealed-macOS-arm64-Preview.zip"

mkdir -p "$OUT_DIR"

# 1. Ship the frontend and its matching binary IPC reader together.
echo "Building React 19 static frontend..."
(cd "$REACT_DIR" && npm run build)

# 2. Ensure C++23 static core & sealed-cli exist
cmake --build "$BIN_DIR" --target sealed-desktop-bridge sealed-cli -j 2

# 3. Build hardened Tauri 2 native host (in-process C++23 bridge, zero optional Tauri plugins)
echo "Building Tauri 2 native host..."
(
  cd "$TAURI_DIR"
  export SEALED_NATIVE_LIB_DIR="$BIN_DIR"
  # Match the codec used to compile the bridge, including offline builds.
  opus_prefix=$(sed -n 's/^SEALED_OPUS_PREFIX:PATH=//p' "$BIN_DIR/CMakeCache.txt")
  if [[ -n "$opus_prefix" ]]; then
    [[ "$opus_prefix" = /* && -f "$opus_prefix/lib/libopus.a" ]]
    if [[ -n "${SEALED_OPUS_LIB_DIR:-}" && "$SEALED_OPUS_LIB_DIR" != "$opus_prefix/lib" ]]; then
      echo "Opus archive does not match the native build" >&2
      exit 1
    fi
    export SEALED_OPUS_LIB_DIR="$opus_prefix/lib"
  elif [[ -n "${SEALED_OPUS_LIB_DIR:-}" ]]; then
    echo "Configure the native build with SEALED_OPUS_PREFIX first" >&2
    exit 1
  fi
  cargo build --release --locked --offline -j 2
)

TAURI_BIN="$TAURI_DIR/target/release/sealed-desktop-tauri"
CLI_BIN="$BIN_DIR/sealed-cli"
test -x "$TAURI_BIN"
test -x "$CLI_BIN"

# 4. Assemble clean Sealed.app bundle
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" \
         "$APP_BUNDLE/Contents/Frameworks" \
         "$APP_BUNDLE/Contents/Helpers" \
         "$APP_BUNDLE/Contents/Resources"

cp "$TAURI_BIN" "$APP_BUNDLE/Contents/MacOS/Sealed"
cp "$CLI_BIN" "$APP_BUNDLE/Contents/Helpers/sealed-cli"
chmod +x "$APP_BUNDLE/Contents/MacOS/Sealed" "$APP_BUNDLE/Contents/Helpers/sealed-cli"

# Build macOS .icns icon from 512x512 PNG via native sips + iconutil (zero Python)
ICON_PNG="$TAURI_DIR/icons/icon.png"
if [[ -f "$ICON_PNG" ]] && command -v sips >/dev/null 2>&1 && command -v iconutil >/dev/null 2>&1; then
  ICONSET="$OUT_DIR/.tmp-iconset/Sealed.iconset"
  rm -rf "$OUT_DIR/.tmp-iconset"
  mkdir -p "$ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$ICON_PNG" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    if (( sz2 <= 512 )); then
      sips -z "$sz2" "$sz2" "$ICON_PNG" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
    fi
  done
  APP_ICON="$APP_BUNDLE/Contents/Resources/AppIcon.icns"
  if ! iconutil -c icns "$ICONSET" -o "$APP_ICON"; then
    echo "iconutil failed. Using sips to package the source PNG as ICNS." >&2
    sips -s format icns "$ICON_PNG" --out "$APP_ICON" >/dev/null
  fi
  sips -g format "$APP_ICON" | grep -q 'format: icns'
  rm -rf "$OUT_DIR/.tmp-iconset"
fi

# 5. Bundle non-system dylibs (patched repo-local OpenSSL 3.5.10 or Homebrew OpenSSL, nghttp2, nghttp3, opus)
# inside Contents/Frameworks and rewrite install names so ZERO external paths remain at runtime!
bundle_dylibs_for() {
  local target="$1"
  local rel_fw="$2"
  local deps
  deps="$(otool -L "$target" | awk 'NR>1 {print $1}' | grep -E '^/(opt/homebrew/|tmp/|Users/)' || true)"
  for dep in $deps; do
    local base
    base="$(basename "$dep")"
    local dest="$APP_BUNDLE/Contents/Frameworks/$base"
    if [[ ! -f "$dest" ]]; then
      cp -L "$dep" "$dest"
      chmod 755 "$dest"
      install_name_tool -id "@rpath/$base" "$dest"
      # Recursively rewrite any non-system deps of this dylib (e.g. libssl -> libcrypto)
      local subdeps
      subdeps="$(otool -L "$dest" | awk 'NR>1 {print $1}' | grep -E '^/(opt/homebrew/|tmp/|Users/)' || true)"
      for sub in $subdeps; do
        local subbase
        subbase="$(basename "$sub")"
        if [[ ! -f "$APP_BUNDLE/Contents/Frameworks/$subbase" ]]; then
          cp -L "$sub" "$APP_BUNDLE/Contents/Frameworks/$subbase"
          chmod 755 "$APP_BUNDLE/Contents/Frameworks/$subbase"
          install_name_tool -id "@rpath/$subbase" "$APP_BUNDLE/Contents/Frameworks/$subbase"
        fi
        install_name_tool -change "$sub" "@loader_path/$subbase" "$dest"
      done
    fi
    install_name_tool -change "$dep" "${rel_fw}/$base" "$target"
  done
}

bundle_dylibs_for "$APP_BUNDLE/Contents/MacOS/Sealed" "@executable_path/../Frameworks"
bundle_dylibs_for "$APP_BUNDLE/Contents/Helpers/sealed-cli" "@executable_path/../Frameworks"

# 6. Write authoritative Info.plist (preserves dev.sealed.preview & AVFoundation TCC keys)
GIT_REV="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
if changes="$(git -C "$ROOT" status --porcelain --untracked-files=normal 2>/dev/null)"; then
  if [[ -n "$changes" ]]; then GIT_REV="$GIT_REV-dirty"; fi
else
  GIT_REV=unknown
fi
cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Sealed</string>
  <key>CFBundleExecutable</key>
  <string>Sealed</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>dev.sealed.preview</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Sealed</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>3.0.0-alpha.1</string>
  <key>CFBundleVersion</key>
  <string>3.0.0</string>
  <key>SealedSourceRevision</key>
  <string>${GIT_REV}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>NSLocalNetworkUsageDescription</key>
  <string>Sealed uses the private network for encrypted calls to paired devices.</string>
  <key>NSMicrophoneUsageDescription</key>
  <string>Sealed preview uses the microphone for encrypted audio calls and opt-in local audio checks.</string>
  <key>NSCameraUsageDescription</key>
  <string>Sealed preview uses the camera for encrypted video calls and opt-in local camera preview.</string>
  <key>NSCameraUseContinuityCameraDeviceType</key>
  <true/>
</dict>
</plist>
EOF

# 7. Inside-out code signing (Frameworks -> Helpers -> Main Binary -> App Bundle)
for fw in "$APP_BUNDLE/Contents/Frameworks/"*.dylib; do
  [[ -f "$fw" ]] && codesign --force --sign - "$fw"
done
codesign --force --sign - "$APP_BUNDLE/Contents/Helpers/sealed-cli"
codesign --force --sign - "$APP_BUNDLE/Contents/MacOS/Sealed"
codesign --force --sign - "$APP_BUNDLE"

# 8. Automated Bundle Audit (fail closed on any violation!)
plutil -lint "$APP_BUNDLE/Contents/Info.plist" >/dev/null
for key in CFBundleIdentifier NSLocalNetworkUsageDescription NSMicrophoneUsageDescription NSCameraUsageDescription NSCameraUseContinuityCameraDeviceType; do
  /usr/libexec/PlistBuddy -c "Print :$key" "$APP_BUNDLE/Contents/Info.plist" >/dev/null
done
if otool -L "$APP_BUNDLE/Contents/MacOS/Sealed" "$APP_BUNDLE/Contents/Helpers/sealed-cli" "$APP_BUNDLE/Contents/Frameworks/"*.dylib | awk '/^[[:space:]]+/ {print $1}' | grep -qE '^/(opt/homebrew/|tmp/|Users/)'; then
  echo "FAIL: external non-system dylib reference leaked into Sealed.app bundle!" >&2
  otool -L "$APP_BUNDLE/Contents/MacOS/Sealed" "$APP_BUNDLE/Contents/Helpers/sealed-cli" "$APP_BUNDLE/Contents/Frameworks/"*.dylib
  exit 1
fi
codesign --verify --deep --strict "$APP_BUNDLE"

# 9. Create portable ZIP archive + SHA-256
rm -f "$ZIP_PATH"
ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$ZIP_PATH"

APP_SIZE="$(du -sh "$APP_BUNDLE" | awk '{print $1}')"
ZIP_SIZE="$(du -sh "$ZIP_PATH" | awk '{print $1}')"
ZIP_SHA="$(shasum -a 256 "$ZIP_PATH" | awk '{print $1}')"
BIN_SHA="$(shasum -a 256 "$APP_BUNDLE/Contents/MacOS/Sealed" | awk '{print $1}')"

echo "=== Packaged Sealed V3 (React 19 + Tauri 2 + In-Process C++23) ==="
echo "  App:           $APP_BUNDLE ($APP_SIZE)"
echo "  Zip:           $ZIP_PATH ($ZIP_SIZE)"
echo "  Zip SHA-256:   $ZIP_SHA"
echo "  Bin SHA-256:   $BIN_SHA"
echo "  Bundle ID:     dev.sealed.preview (codesign --verify --deep --strict PASS)"
echo "  Rev:           $GIT_REV"
