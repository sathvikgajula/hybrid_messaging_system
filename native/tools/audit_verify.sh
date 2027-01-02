#!/usr/bin/env bash
# Read-only checks against recorded evidence. Temporary SQLite tests use synthetic inputs.
set -euo pipefail
cd "$(dirname "$0")/../.."
d=native/bench/2026-12-31-qualification
old=native/bench/2026-12-31-integration
(cd "$d" && shasum -a 256 -c SHA256SUMS)
(cd "$old" && shasum -a 256 -c SHA256SUMS)
node "$old/verify.mjs"
node "$d/verify.mjs"
node native/bench/2027-01-01-field/verify-voice.mjs
node native/research/custody/summarize.mjs "$d/paired.csv"
bash native/tools/android_radio_test.sh
node --test "$d/verify.test.mjs" "$old/verify.test.mjs" native/research/pq_zk_admission/quota.test.mjs native/tools/verify_inventory.test.mjs
echo 'Recorded measurements and local controls passed. No release or hardware qualification.'
