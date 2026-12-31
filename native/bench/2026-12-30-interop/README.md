# MLS process tests and CI evidence · 30 December 2026

This is an isolated local research build on one macOS 15.5 arm64 machine. It extends the [earlier measurements](../2026-12-30/README.md). Nothing here authorizes deployment or changes the release profile. The CLI, daemon, vault and GitHub workflow are unchanged from local checkpoint e514e35f322e5f6309142727075ee200cab0bfa5.

## What the tests establish

[Local f45e36f6b2660298c1821b0995225a4579f9f4ec](../../research/openmls/interop/src/isolated.rs) starts distinct OpenMLS and mls-rs processes from one binary. Only bounded MLS messages cross the pipes. Each direction withholds ciphertext from epochs 1 and 2 until epoch 4. Both peers reload their pending epoch-3 commitments from separate in-memory stores before the fixture selects a winner. Each winning order must leave one active branch. The loser is refused for the wrong epoch. Both peers accept epoch 2 once, refuse its replay after another reload, reject epoch 1 as outside the two-epoch window and continue exchanging messages.

A third process joins at epoch 5. The original reference peer is removed at epoch 6. The survivor rotates its leaf at epoch 7. A fresh process bearing the removed peer's synthetic label uses a different signing key and receives an explicit Add at epoch 8. The original worker cannot read either epoch 6 or epoch 8. The two later joiners cannot read pre-join traffic. No identity continuity is inferred from a label.

[Local f0f3b52bf0fd6b7b75205cc36267e16036803700](../../research/openmls/interop/src/adapter.rs) drives the [Sealed test executable](../../research/openmls/interop_adapter_test.cpp) and the existing encrypted OpenMLS adapter. The reference engine generates its own signing pair. The private supervisor provisions synthetic roots and supplies a fresh test storage key over stdin to each C++ child. No secret is passed on the command line. The adapter checks the signed SLCR1 and SLML1 chain. The reference engine treats the binding as a BasicCredential. Verification of Sealed policy is one-sided.

Each C++ call is a separate process. A non-admin membership change must fail without modifying the committed file or creating a pending write. A forced exit before rename leaves the epoch-1 ciphertext byte-identical and one pending file. Reopening discards the pending write. Retrying the identical valid update and forcing exit after sync leaves epoch 2. A duplicate update cannot publish again. Late traffic, replay refusal, expiry, continued traffic and exclusion after removal are checked across subsequent reopens. A test-only exit code of 71 is required at both interruption points. Three negative cases intentionally produce ABI rejection diagnostics.

These are process exits on a functioning file system. Neither a power cut nor rollback of an entire disk was tested. The reference client retains its provider in memory. The ordering decision is supplied by the test. The library versions are pinned development revisions of a proposed suite. No compromised secrets were used. The tests establish functional leaf rotation only. They do not establish post-compromise security, secure hardware erasure, independent administration, consensus or production interoperability.

## Results

[Release](tests.txt) passed six cases in 1.69 s. Both C++ adapter tests passed with ASan and UBSan in 2.81 s. Rust dependencies were built in Release mode without sanitizer instrumentation. Both Rust framing tests passed. Format and Clippy checks passed with warnings treated as errors. No application code or deployment settings changed. Earlier native and formal suite runs retain their original scope.

[Twenty alternating pairs](timing.csv) include startup, provider setup, local IPC, semantic checks and cleanup. Elapsed time is wall time on the same Mac. The median is the mean of the two central values and p95 is the 19th of 20 sorted values. These distinct workloads are unsuitable for a speedup claim.

| Per-sample workload | Total schedules | Minimum ms | Median ms | p95 ms | Maximum ms |
|---|---:|---:|---:|---:|---:|
| Both supplied orders, each to epoch 8 | 40 | 232.597 | 238.2145 | 242.226 | 246.953 |
| One encrypted adapter lifecycle to epoch 5 | 20 | 280.707 | 285.356 | 312.862 | 315.242 |

## Reproduction

Use a private scratch directory with the same prepared build inputs as the preceding [qualification](../2026-12-30/README.md). Set OPENSSL_PREFIX, SQLCIPHER_SRC and a populated offline Cargo cache. Run from the repository root with Bash on macOS. Use a new directory for each build.

```bash
set -euo pipefail
umask 077
mkdir -p build
out=$(mktemp -d "$PWD/build/process.XXXXXXXX")
b=native/bench/2026-12-30-interop
export CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$out/cargo" CARGO_BUILD_JOBS=2
common=(-DSEALED_RESEARCH_MLS=ON -DSEALED_RESEARCH_MLS_INTEROP=ON -DBUILD_TESTING=ON
        -Dinterop_target="$CARGO_TARGET_DIR" -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX"
        -DSEALED_SQLCIPHER_DIR="$SQLCIPHER_SRC" -DSEALED_DESKTOP=OFF
        -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF)
(cd native/research/openmls/interop
 cargo fmt --check
 cargo clippy --offline --locked --release --all-targets -- -D warnings
 cargo test --offline --locked --release)
cmake -S native -B "$out/r" -DCMAKE_BUILD_TYPE=Release "${common[@]}"
cmake --build "$out/r" -j2 --target sealed-mls-trial sealed-mls-durable-test
ctest --test-dir "$out/r" -R '^research-mls-' --no-tests=error --output-on-failure
cmake -S native -B "$out/s" -DCMAKE_BUILD_TYPE=RelWithDebInfo "${common[@]}" \
  -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
cmake --build "$out/s" -j2 --target sealed-mls-durable-test
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir "$out/s" -R '^research-mls-(durable-adapter|cross-engine-restarts)$' \
  --no-tests=error --output-on-failure
node "$b/measure.mjs" "$CARGO_TARGET_DIR/release/sealed-mls-interop" \
  "$out/r/sealed-mls-interop-adapter-test" > "$out/new.csv"
(cd "$b" && shasum -a 256 -c SHA256SUMS)
node "$b/verify.mjs"
```

## Checking another GitHub run

[verify-run.mjs](verify-run.mjs) requires externally pinned coordinates and the original private inputs described in the [earlier verifier](../2026-12-30/README.md). Add the GitHub run metadata as run.json. The jobs.json response must include **all** attempts and pages, with total_count matching the complete array. Use the original job ID for each producer log. The verifier trusts the authenticity and completeness of the retrieved metadata. It checks both repository IDs, workflow, event, ref, attempt, checkout, parentage for PRs, all seven successful jobs and selected mandatory steps. It matches copied successes to the unique earlier execution by timestamps, runner, name, SHA and step list. The retained ZIP, manifest, producer reports, native service hashes, impairment log and exact H2/H3 checks are mandatory for the five transport profiles. Any missing producer or unexpected result fails the check.

Only the three transport-producing archives are validated here. Unretained binaries and raw logs, independent rebuilds, current protected-branch status, review decisions and signatures require separate evidence. The verifier cannot authorize or perform a merge. The [24 provenance controls and 6 transport tests](controls.txt) passed. For the retained main run the result matched all five published rows byte for byte. Keep source archives, transcripts, temporary files and test keys private.

```bash
sha=608e6c60a49221e8ecba9e50f4aecdf1bfb34c12
node "$b/jobs.test.mjs" "$DIR"
node --test native/tests/transport_evidence_test.mjs
node "$b/verify-run.mjs" "$DIR" 52481163591 1 "$sha" main "$sha" - > "$out/main.json"
cmp "$out/main.json" native/bench/2026-12-30/main190-reports.json
# Supply a PR's expected coordinates independently of its retrieved artifacts.
node "$b/verify-run.mjs" "$DIR" "$RUN" "$ATTEMPT" "$HEAD_SHA" "$BRANCH" "$MERGE_SHA" "$BASE_SHA"
```

### PR 191 remains incomplete

[Attempt 11](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52490548306/job/163729918380) started at 02:33:04 UTC on 31 December and was cancelled at 02:48:04 UTC, still 30 December in New York. The [complete runner history](runner.csv) has 11 cancellations before assignment, each lasting 900 or 901 seconds. The fresh annotation again identifies hosted macOS ARM64 capacity. The six other checks carry forward the exact execution times, runner IDs and steps from attempt 1. The 77 job records cover every attempt. The strict verifier rejected the cancelled macOS job and emitted no success summary. Its four previously verified Linux reports remain partial evidence only. Ruleset 30774755 is active and unchanged. No replacement platform, synthetic success or manual override was used.
