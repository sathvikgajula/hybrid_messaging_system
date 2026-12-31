# Staged CI and reciprocal MLS recovery · 30 December 2026

## Scope and revision boundary

The [review archive](../../../docs/v3/COMPLETION_LEDGER.md) ends at local 4670473fbb72ca57b502050043db7bc074f0652e. Its ZIP SHA-256 is `ed37ff3d7e479c8d817387b0519c2f748506b79809b85151b6df94bd1327a67b`. The extracted archive passed 602 checksum entries. All 561 source paths matched Git blob IDs and executable flags. The archived ledger, manifest and bundle refer to the frozen series. This document describes subsequent changes.

The real [PR commit](https://github.com/sathvikgajula/hybrid_messaging_system/commit/302bb0c16e6882e5187b275135c4aee1e27dbf15) adds seven lines of scheduling and comments to test.yml. Its parent is 7b9087302530665f2b22a49f6775e02de93486b0. GitHub test merge 8e4255f29bf414e68b6b1619572d5a1e5e88beee has parents 608e6c60a49221e8ecba9e50f4aecdf1bfb34c12 and 302bb0c16e6882e5187b275135c4aee1e27dbf15. The merge and PR head share tree 34f0e31f942d8a7ecbb628e1dae272b64f8b9fed.

Local 9faa8c8c04866113803865fd60ddc22e7253522f applies the identical scheduling change to the later Android policy already in the local series. [Projection](projection.txt) gives the local source ID and resulting tree after replaying each patch in order on GitHub's new merge tree. A second index applied only the scheduling delta to each original tree. All 33 pairs matched. The 21st ends at tree 8f97698fe77447cbb421d7d0d2f2b852bfe251a3. The 33rd ends at bfcb6d1520016127672bc4953113ce41fe6e5016. Git commit IDs will differ with real ancestry. Verify the actual merged main and compare its tree before using this projection.

## Why the jobs were staged

The initial run 52490548306 requested seven jobs, two on macOS. The iOS runner finished at 09:30:59 UTC on 29 December. The native job remained unassigned another 476 seconds. The second attempt began 14 seconds after the last original job finished. For attempts 2–11 the other six assignments were carried forward from the first attempt. Each [native cancellation](../2026-12-30-interop/runner.csv) had an explicit acquisition failure, ARM64 capacity annotation, no worker and no steps. The 45-minute execution budget was never consumed. Fail-fast is disabled. The workflow has no superseding concurrency groups. A PR branch push does not independently trigger a push build. The separate package workflow is manual only.

GitHub lists [standard limits](https://docs.github.com/en/actions/reference/limits) of at least 20 concurrent jobs and five macOS jobs on personal plans. [Public standard hosted compute](https://docs.github.com/en/actions/concepts/billing-and-usage) does not consume a paid-minute allocation. This workflow alone was below both limits. Other repositories' simultaneous use and the internal scheduler are not visible here. The evidence identifies hosted ARM64 acquisition failure and excludes the initial seven jobs as a necessary cause. The capacity warning alone would not be sufficient evidence.

[macOS 14 retired](https://blog.github.com/changelog/2026-10-01-github-actions-macos-14-runner-image-retirement/). The [published runner list](https://github.com/actions/runner-images) maps macos-latest to macOS 26 ARM64. Neither changes the required macOS 15 contract. The workflow retains macos-15, three matrix entries, all seven check names, timeouts, steps, runner architectures, artifact names and GITHUB_JOB bindings. Parsing both old and updated workflow pairs showed equality after removing only the two new needs and if entries. The proof job precedes iOS. All four standalone jobs precede the native matrix. Ordinary prerequisite failure still permits diagnostics through the GitHub [status condition](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions#cancelled). Skipped or cancelled checks are never counted as successes in the offline verifier. Staging prevents intra-run ARM64 overlap. It cannot reserve a GitHub worker.

[Run 52899962549](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52899962549) began with the three Linux jobs. ProVerif finished at 04:16:22 UTC on 31 December. iOS started at 04:16:24 and finished at 04:18:09. The native matrix was created at 04:22:04 after the product build completed. This is 235 seconds after the iOS job ended. These UTC times fall on 30 December in New York.

[GitHub timestamps](schedule.csv) confirm all seven requests followed the intended order in attempt 1. [Thirteen synthetic controls](schedule-controls.txt) include early requests, a cancelled worker, duplicate and incomplete evidence, and a changed image. Despite the staging, [job 163774507014](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52899962549/job/163774507014) ended at 04:37:05 UTC after 901 seconds with no runner and no steps. GitHub explicitly recorded failed acquisition and a separate ARM64 capacity notice. Six other jobs passed. The strict run verifier rejected the attempt without a success summary. The [Linux-only inventory](linux-inventory.json) compares four retained reports with the two original jobs, archive digests, native manifest and impairment log. There were 61 recorded drops, with H2 recovery in 161.421402 ms and H3 in 188.227791 ms. That inventory cannot qualify a PR.

An isolated [targeted retry](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52899962549/job/163782648984) was created at 04:42:19 UTC after all other jobs completed. It acquired a macOS 15 runner at 04:42:22. See the [per-attempt record](acquisition.csv). GitHub's started time on an unallocated job records queue time. Only a nonzero runner with actual steps demonstrates execution.

Attempt 2 completed the macOS step sequence at 04:56:46 UTC. The original six successful jobs were carried forward unchanged. [Five transport reports](pr191-staged.json) passed the unchanged strict verifier. The Linux producers were from attempt 1 and the Mac producer from attempt 2. The final Mac H2 and H3 recovery times were 1.999958 and 8.632917 ms. GitHub reported seven successful required Actions checks, no reviews or pending review requests and a clean test merge. [#191](https://github.com/sathvikgajula/hybrid_messaging_system/pull/191) merged as [9fcacc6d10135dda0fb3943fcb926edec1f424aa](https://github.com/sathvikgajula/hybrid_messaging_system/commit/9fcacc6d10135dda0fb3943fcb926edec1f424aa). Its tree matched the PR test merge. The new push requires separate evidence.

## Reference implementation

Local e685ef152c7456b4809011a7da566a1ee567a994, tree 1315bbdac94666e47c78b8171d51fb9fce591006. The new test is opt-in under both MLS flags, BUILD_TESTING, the SQLCipher build and Unix. No shipped client or daemon links it. All earlier wire and restart trials remain. The Cargo lockfile adds direct references to already resolved ml-dsa 0.1.3 and sha2 0.11.3. No dependency version changed.

- The supervisor provides two trusted synthetic enrollment records over private pipes. [Rust](../../research/openmls/interop/src/adapter/binding.rs) checks the fixed primary-device fixture format, both ML-DSA-65 signature contexts, root and device ID derivation, validity window, role and leaf. An mls-rs identity provider admits only the two exact signing identities, denies external senders and refuses identity substitution. Controls include changed roots, roles, signatures, wrong keys, invalid time, trailing bytes and swapped signing keys. The fixture clock is 1050. This fixture is restricted to primary genesis credentials.
- The [Sealed adapter](../../research/openmls/durable_adapter.cpp) verifies the complete signed binding and leaf position before publishing incoming state under the supplied enrollment policy. A swapped roster mapping and a missing sender pin leave the encrypted file unchanged. The same valid input succeeds under the original policy. Existing unpinned research callers keep their existing trust rules.
- Each [reference worker](../../research/openmls/interop/src/adapter/reciprocal.rs) rechecks the pins and restored roster. Both peers run in separate processes. The worker accepts only the expected admin rotation or its own explicit removal. The test supplies the order of same-parent commits. A staged wire is recovered byte-for-byte. Pending state withholds sends and reads. A committed message two epochs late is accepted once. Three epochs late is rejected. An encrypted retirement marker contains no group, signer, pending wire or prior epochs.
- The [storage fixture](../../research/openmls/interop/src/adapter/snapshot.rs) uses the pinned AWS-LC provider for authenticated encryption, fresh nonces and a fresh wrapping key per publication. It binds the version, group, suite and enrollment. The sole snapshot has a 1 MiB cap. A cooperating exclusive writer syncs a private temporary file, renames it and syncs the parent. After an interruption a fresh worker authenticates the committed file under the two in-flight keys. Exactly one must authenticate. The pending file never chooses a winner. The supervisor drops the other zeroizing buffer. The selected result is independently compared with the injected fault boundary.
- Tests include writer contention, tampering, truncation, old ciphertext replacement, before-rename exits, an after-rename exit before directory sync, post-sync exits, interrupted concurrent rotation, consumption and removal. The reference case uses new processes for every operation. The separate C++ test also exercises non-admin membership refusal.

**Limits.** This measures worker crash recovery with a live trusted supervisor. Wrapping keys stay in memory. A supervisor or whole-host restart cannot unlock the fixture. No hardware-backed rollback protection, filesystem power-loss guarantee or physical erasure proof is claimed. The test withholds output until publication. A process exit after durable consumption can lose a delivery notification. The test then requires replay refusal. It does not provide a transactional UI inbox or outbox. A two-epoch receive window necessarily retains sensitive older material. Unconditional forward secrecy, healing after compromise, independent Byzantine ordering and end-user deployment remain outside this evidence.

## Measured results

[CTest cases](ctest.csv) cover 190 invocations with 188 passes, two skips and zero failures. Both native builds skipped the VideoToolbox codec case and reported unavailable Keychain and hardware video subchecks. ASan and UBSan instrument C++ in the designated builds. Rust and prebuilt dependencies are outside that instrumentation.

| Build | Passed | Skipped | Wall seconds |
|---|---:|---:|---:|
| Native Release, Qt, HTTP/2 and HTTP/3 | 88 | 1 | 89.28 |
| Native ASan and UBSan, HTTP/2 and HTTP/3 | 86 | 1 | 140.49 |
| MLS research Release | 7 | 0 | 3.04 |
| MLS research with C++ ASan and UBSan | 7 | 0 | 7.68 |

[Twenty fresh supervisors](timing.csv) each reached retirement at epoch 5. Median 1158.9665 ms, nearest-rank p95 1228.558 ms, range 1134.421–1258.416 ms. The measurement includes provisioning, all worker launches, credential checks, fault injection, sync and cleanup. These are local lifecycle times on macOS arm64 and cannot predict network latency.

[Provenance controls](controls.txt) passed 24 job tests, 6 transport tests and 2 framing tests. Rustfmt and Clippy with warnings denied passed. Rechecking main run 52481163591 reproduced the five retained rows exactly. The old PR attempt 11 was rejected and emitted no success summary. Keep original logs, ZIPs and synthetic identities private.

## Abrupt worker termination

The preceding measurements belong to e685ef152c7456b4809011a7da566a1ee567a994. Local 85fea46651eb1fe9486b8e730292269f9efc4507 (tree 16d345a2407c43f9958b175d7d1d9e467daf56c3) changes only the two research Rust modules for snapshot handling and the reciprocal trial. On a separate test pipe the child signals that it reached the requested write boundary. The supervisor then kills only that child and requires signal 9 and zero output bytes. A new worker resolves the committed ciphertext and syncs the parent directory before the old wrapping key can be dropped. The observed publication must match the fault boundary. No sleep determines when the parent intervenes.

The [final MLS runs](termination.csv) passed 7/7 Release in 3.21 s and 7/7 with the C++ sanitizers in 6.52 s. Both framing tests, formatting and Clippy with warnings denied passed. The non-MLS native build inputs are unchanged. [Another 20 independent groups](termination-timing.csv) passed all 60 forced terminations. Each group survived one interruption after syncing the temporary file, one after rename and one after directory sync. An interrupted send emitted no ciphertext. The next send succeeded at the peer. Each group ultimately retired. Median 1339.812 ms, p95 1393.255 ms, range 1287.034–1518.647 ms per lifecycle. These timings include extra work compared to the preceding 20 samples.

## Reproduction

Use the [native build commands](../2026-12-29/README.md) and [previous process build commands](../2026-12-30-interop/README.md) with the prepared inputs and private scratch directory. In the two research configurations run all seven MLS cases as follows. The same three original wire modes remain available. The schedule check takes the same independently pinned coordinates and original private input layout as the [run verifier](../2026-12-30-interop/verify-run.mjs). A schedule check does not certify a successful run.

```bash
set -euo pipefail
b=native/bench/2026-12-30-reciprocal
(cd "$b" && shasum -a 256 -c SHA256SUMS)
node "$b/verify.mjs"
for build in "$out/r" "$out/s"; do
  cmake --build "$build" -j2 --target sealed-mls-trial sealed-mls-durable-test
  ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    ctest --test-dir "$build" --no-tests=error --output-on-failure -R '^research-mls-'
done
node "$b/measure.mjs" "$CARGO_TARGET_DIR/release/sealed-mls-interop" \
  "$out/r/sealed-mls-interop-adapter-test" > "$out/reciprocal.csv"
args=("$DIR" "$RUN" "$ATTEMPT" "$HEAD_SHA" "$BRANCH" "$CHECKOUT_SHA" "$BASE_OR_DASH")
node --test "$b/schedule.test.mjs"
node "$b/schedule.mjs" "${args[@]}"
# Save the GitHub check-run annotation array for each unassigned Mac job
# as DIR/RUN/JOB.annotations.json. Only the following inventory is run-specific.
node "$b/acquisition.mjs" "${args[@]}"
node "$b/linux-inventory.mjs" "$DIR"
node native/bench/2026-12-30-interop/verify-run.mjs "${args[@]}"
```
