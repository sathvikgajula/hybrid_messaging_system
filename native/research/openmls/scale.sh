#!/usr/bin/env bash
# Run from an authenticated checkout in a disposable Linux test environment.
set -euo pipefail
cd "$(dirname "$0")/interop"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo tree --locked -i debug_tree -e features
cargo build --locked --release
binary="$CARGO_TARGET_DIR/release/sealed-mls-interop"
"$binary"
"$binary" --isolated
printf '%s\n' 'members,key_package_bytes,add_bytes,welcome_bytes,update_bytes,key_package_us,add_us,join_us,validate_exchange_us,update_us'
for size in 32 100 500 1000; do
  /usr/bin/time -f "members=$size peak_rss_kib=%M elapsed_s=%e" "$binary" --scale "$size"
done
