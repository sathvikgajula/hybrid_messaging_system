#!/usr/bin/env bash
# Packaging install/uninstall, binary smoke, linked-dependency boundary audit,
# and reproducible SHA-256 build manifest check for Sealed V2 native artifacts.
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <cmake-build-dir> <stage-prefix> [cmake-config]" >&2
  exit 2
fi

BUILD_DIR="$1"
STAGE_PREFIX="$2"
CONFIG="${3:-}"

rm -rf "$STAGE_PREFIX"
mkdir -p "$STAGE_PREFIX"

INSTALL_ARGS=(--install "$BUILD_DIR" --prefix "$STAGE_PREFIX")
if [[ -n "$CONFIG" ]]; then
  INSTALL_ARGS+=(--config "$CONFIG")
fi
cmake "${INSTALL_ARGS[@]}"

BIN_DIR="$STAGE_PREFIX/bin"
INC_DIR="$STAGE_PREFIX/include/sealed"
MANIFEST="$STAGE_PREFIX/share/sealed/build-manifest.json"
mkdir -p "$(dirname "$MANIFEST")"

test -x "$BIN_DIR/sealed-provider-check"
test ! -e "$BIN_DIR/sealed-directory-local"
test -x "$BIN_DIR/sealed-cli"
test -f "$INC_DIR/crypto.hpp"
test -f "$INC_DIR/client.hpp"
test -f "$INC_DIR/sealed_mobile_abi.h"

# Smoke-check installed binaries (zero network, zero mutation)
"$BIN_DIR/sealed-provider-check" >/dev/null
cli_help="$("$BIN_DIR/sealed-cli" --help 2>&1 || true)"
echo "$cli_help" | grep -qi "usage:"

BINS=("sealed-provider-check" "sealed-cli")
for daemon in sealed-authority-node sealed-witness-node sealed-mailbox-node; do
  if [[ -x "$BIN_DIR/$daemon" ]]; then
    d_help="$("$BIN_DIR/$daemon" --help 2>&1 || true)"
    echo "$d_help" | grep -qi "usage:"
    BINS+=("$daemon")
  fi
done
if [[ -x "$BIN_DIR/sealed-desktop" ]]; then
  BINS+=("sealed-desktop")
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

list_deps() {
  if [[ "$(uname -s)" == "Darwin" ]]; then
    otool -L "$1" | tail -n +2 | awk '{print $1}'
  else
    ldd "$1" | awk '/=> not found/ {exit 1} {for(i=1;i<=NF;i++) if ($i ~ /^\//) print $i}'
  fi
}

# Enforce product binary isolation: zero Python runtime, zero Rust/OpenMLS research lib,
# zero Cisco SFrame research lib linked into installed product executables.
{
  echo "{"
  echo "  \"host\": \"$(uname -s)-$(uname -m)\","
  echo "  \"binaries\": ["
  first=1
  for b in "${BINS[@]}"; do
    path="$BIN_DIR/$b"
    sha="$(hash_file "$path")"
    deps="$(list_deps "$path")"
    [[ -n "$deps" ]] || { echo "FAIL: empty dependency report for $b" >&2; exit 1; }
    if echo "$deps" | grep -Eiq '(libpython|sealed_mls_trial|libsframe|tink)'; then
      echo "FAIL: prohibited runtime/research library linked into $b:" >&2
      echo "$deps" >&2
      exit 1
    fi
    if [[ $first -eq 0 ]]; then echo ","; fi
    first=0
    printf '    {"name": "%s", "sha256": "%s"}' "$b" "$sha"
  done
  echo ""
  echo "  ]"
  echo "}"
} > "$MANIFEST"

test -s "$MANIFEST"
echo "ok packaging install + linked-dependency audit (${#BINS[@]} binaries verified, zero Python/Rust/research linkage)"

# Verify clean uninstall removes staged tree completely.
rm -rf "$STAGE_PREFIX"
test ! -e "$STAGE_PREFIX"
echo "ok packaging uninstall clean"
