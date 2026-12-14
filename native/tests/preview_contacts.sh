#!/usr/bin/env bash
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
tool="$(cd "$(dirname "$0")/../.." && pwd)/deploy/preview/private_lan.sh"
export SEALED_PREVIEW_HOME="$dir/alice"
mkdir -p "$dir/alice/username-index"
printf '%064d\n' 1 > "$dir/alice/username-index/alice"
openssl rand 1952 > "$dir/alice/alice.vk"
bash "$tool" export alice "$dir/card"
export SEALED_PREVIEW_HOME="$dir/bob"
refuse() { if bash "$tool" "$@" <<< verified; then exit 1; fi; }
refuse import "$dir/card" 8.8.8.8
refuse import "$dir/card" 192.168.1.999
bash "$tool" import "$dir/card" 192.168.1.7 <<< verified
refuse import "$dir/card" 192.168.1.8
cmp "$dir/alice/alice.vk" "$dir/bob/lan-keys/"*
test "$(cat "$dir/bob/lan-peers/"*)" = 192.168.1.7
refuse export ../alice "$dir/invalid"
echo 'PASS local contact provisioning and overwrite refusal'
