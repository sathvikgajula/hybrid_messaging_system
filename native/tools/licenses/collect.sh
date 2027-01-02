#!/usr/bin/env bash
# A new, private destination outside the checkout is required.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../../.."
[[ $# == 2 && $1 == /* && ! -e $1 && $2 =~ ^[A-Za-z0-9_-]+$ ]] || exit 64
out=$1
target=$2
[[ $(realpath -m "$out")/ != "$PWD/"* ]] || exit 64
mkdir -m 700 "$out"
ui="$out/ui"
mkdir "$ui"
cp native/apps/react-ui/{package.json,package-lock.json} "$ui"
(cd "$ui" && npm ci --include=dev --ignore-scripts --no-audit --no-fund)
manifest=native/apps/desktop-tauri/Cargo.toml
cargo tree --manifest-path "$manifest" --locked --target "$target" --edges normal,build >"$out/tree.txt"
if grep -Eq '(debug_tree|mls-rs) v' "$out/tree.txt"; then
  echo 'Research MLS dependency in the desktop build' >&2
  exit 1
fi
cargo about generate --manifest-path "$manifest" --config native/tools/licenses/about.toml \
  --locked --target "$target" --format json --output-file "$out/about.json"
node native/tools/licenses/notices.mjs "$PWD" "$ui" "$out/about.json" "$out/notices.json" "$target"
