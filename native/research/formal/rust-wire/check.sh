#!/usr/bin/env bash
# Standalone checks against the RES parser imported from the interop crate.
# Tools are installed by the qualification runner, outside the product graph.
set -euo pipefail
cd "$(dirname "$0")"
export PROPTEST_CASES=1024 PROPTEST_RNG_SEED=197
cargo test --lib --locked --features properties
cargo +nightly-2026-12-15 miri test --lib --locked
log="$(mktemp)"
trap 'rm -f -- "$log"' EXIT
CARGO_NET_OFFLINE=true cargo kani --lib --output-format terse 2>&1 | tee "$log"
# A renamed or accidentally disconnected proof must fail too.
grep -Fq 'Checking harness proofs::every_frame_header...' "$log"
grep -Fq 'Checking harness proofs::snapshot_prefixes_up_to_32...' "$log"
grep -Fq 'Checking harness proofs::sparse_bounds...' "$log"
grep -Fq 'Checking harness proofs::sparse_tail_roundtrip...' "$log"
grep -Fq '4 successfully verified harnesses, 0 failures, 4 total' "$log"
