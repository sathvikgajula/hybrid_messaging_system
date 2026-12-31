# Local qualification record · 30 December 2026

Synthetic fixtures on a single macOS 15.5 arm64 host. Dates in the [runner table](runner.csv) use UTC. Attempt 10 completed on 30 December in New York. No real accounts, independent network hosts, public deployment, release credentials or production profile were used.

## What was checked

The [commit manifest](commits.txt) gives full local object and tree IDs through the last implementation change. Its first line is a synthetic root with the same tree as the GitHub pull request. Lines 2–22 are the original 21 changes. Lines 23–26 cover the new native implementation, models, MLS snapshots and interop test. These IDs belong to the local verification repository. Never merge its unrelated root into protected history. After #191 and its resulting push pass, replay the saved series onto the verified base. A change to the base requires reconciliation. Record the new real commit IDs, test merge and CI evidence separately.

| Suite | Outcome | Scope |
|---|---|---|
| Native Release | 88 passed, 1 skipped, 0 failed in 85.54 s | Qt enabled, H2/H3 enabled |
| Native RelWithDebInfo | 86 passed, 1 skipped, 0 failed in 125.25 s | ASan + UBSan, Qt off, H2/H3 enabled |
| Research MLS Release | 4 passed in 1.21 s | Exact suite, fork, independent engine and durable adapter |
| Research C++ MLS adapter | 1 passed in 2.15 s | ASan + UBSan on C++, release Rust libraries |
| ProVerif 2.05 | 30 expected results in 8 models | Includes reachability and existing negative controls |
| Tamarin 1.12.0 | 43 verified lemmas, 2 expected falsifications in 8 models | Finite bounds matched, no unexpected verdict |
| React | 25 tests passed and TypeScript build check passed | Synthetic preview, no packaged macOS UI or device evidence |

[CTest cases](ctest.csv) include both native suites and the two opt-in runs. Native profiles exercised the same direct-session and vault changes. The isolated MLS build and its test-only fault instrumentation are disabled there. The functional tests cover short output, changed ciphertext, two reopened clients, late receipts, cursor gaps, the 16-key limit, 32-event retirement, 64-peer capacity, 300-second expiry, backward time, revocation, stale writers and process interruption before setup, before and after message publication, before receipt commit and during schema upgrade. These constraints are provisional. The group results include interrupted publication, fork quarantine and verified replacement. See [MLS output](MLS.txt) and [symbolic results](models.txt). The ProVerif abstraction tests context binding after reopen. Tamarin assumes ideal authentication and a linear slot. Neither proves physical deletion, implementation equivalence, availability or computational FS/PCS.

The skipped test in both native runs was media-codec-only. VideoToolbox was unavailable. The media quality and platform-vault cases also reported unavailable VideoToolbox and macOS Keychain subchecks. Hardware qualification remains open. Apple Clang 17.0.0, existing OpenSSL 3.5.10 and SQLCipher 4.21.0 build inputs, Rust 1.96.1 and Node 25.9.0 were used. Native C++ sanitizer flags do not instrument external prebuilt libraries.

## Independent MLS workload

[Twenty fresh processes](interop.csv) each ran the four combinations of creator and same-parent winning commit using two distinct engines. All 80 synthetic two-member lifecycles reached epoch 5. Process wall time including startup for **four lifecycles** had median 80.7375 ms, nearest-rank p95 84.751 ms and observed range 76.501–92.427 ms. Host load, scheduling and caches were uncontrolled. These measurements cannot predict network latency or large-group performance.

OpenMLS d8f4c85cd43e8ee62723e4ba1d28ec618dd90562 and the experimental mls-rs fork 877b2acfd2b4ea2234baa70e3e522768ca403d56 are pinned in a separate Cargo lockfile. That contributor implementation uses AWS-LC. This experiment only establishes agreement for the exercised wire paths. The suite is proposed in [IETF draft -09](https://datatracker.ietf.org/doc/html/draft-ietf-mls-pq-ciphersuites-09). See [upstream issue 410](https://github.com/awslabs/mls-rs/issues/410) and [Gate G](../../../docs/v2/GROUP_GATE.md). No identifier translation, dependency upgrade of the existing OpenMLS target or change to the default product build was made.

## Reproduce locally

Use the [native Release and sanitizer configurations](../2026-12-29/README.md) with the same pinned dependencies. Set OPENSSL_PREFIX and SQLCIPHER_SRC to the prepared local directories. The isolated experiment needs the locked crates and Git revisions in the Cargo cache. Use a private scratch directory. These commands use no credentials or remote services.

```bash
set -euo pipefail
umask 077
b=native/bench/2026-12-30
(cd "$b" && shasum -a 256 -c SHA256SUMS)
node "$b/verify.mjs"
bash native/tools/verify_proverif.sh
bash native/tools/verify_tamarin.sh
(cd native/apps/react-ui && npm --offline test -- --maxWorkers=1 && ./node_modules/.bin/tsc -b)
mkdir -p build
out=$(mktemp -d "$PWD/build/mls-check.XXXXXXXX")
export CARGO_NET_OFFLINE=true
common=(-DSEALED_RESEARCH_MLS=ON -DSEALED_RESEARCH_MLS_INTEROP=ON -DBUILD_TESTING=ON
        -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" -DSEALED_SQLCIPHER_DIR="$SQLCIPHER_SRC"
        -DSEALED_DESKTOP=OFF -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF)
cmake -S native -B "$out/r" -DCMAKE_BUILD_TYPE=Release "${common[@]}"
cmake --build "$out/r" -j2 --target sealed-mls-trial sealed-mls-interop sealed-mls-durable-test
ctest --test-dir "$out/r" --no-tests=error -R '^research-mls-' --output-on-failure
node "$b/measure.mjs" "$out/r/interop-cargo/release/sealed-mls-interop" > "$out/new.csv"
cmake -S native -B "$out/s" -DCMAKE_BUILD_TYPE=RelWithDebInfo "${common[@]}" \
  -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
cmake --build "$out/s" -j2 --target sealed-mls-durable-test
ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  ctest --test-dir "$out/s" --no-tests=error -R '^research-mls-durable-adapter$' --output-on-failure
```

## GitHub evidence and limitations

The [main reports](main190-reports.json) describe push 52481163591 at #190. The [PR reports](pr191-reports.json) describe only the successful producers on the test merge for #191, run 52490548306. Each saved row records the original producing job and attempt. Rerun jobs copied earlier successes. Their newer job numbers do not make attempt 1 reports into fresh results. Every macOS native attempt has an annotation reporting failed hosted-runner acquisition and a macOS ARM64 capacity warning. The 45-minute execution budget was never reached. The trigger fired, matrix fail-fast was off, and the workflow has no concurrency cancellation rule. The separate iOS job does not satisfy the missing context. A runtime timeout increase would leave the external queue condition unchanged.

The offline [recheck](recheck.mjs) compared every retained report byte-for-byte with the corresponding logged JSON after deterministic pretty-printing, checked archive SHA-256 against GitHub metadata and internal manifests where present, recomputed challenge identifiers, enforced profile-specific files, artifact-linked native service hashes, runner architecture, repository, job, commit, attempt, exact H2/H3 order, identities, pins, deadlines and recovery. It replayed the retained Linux network-namespace log using the checked-in verifier and compared the impairment script with Git. Both runs used 2% loopback loss. The measured kernel deltas were 70 on main and 94 on #191. The separate private veth leg had no injected loss.

The original logs, ZIPs, nonces, synthetic pins, mailbox identities and test keys are excluded from this published record. CI does not retain all binaries, including the service test and sanitizer executables, or all raw CTest logs. Rechecking the retained subset depends on the GitHub metadata and runner. It is not an independent rebuild, release signature, complete provenance for #191 or evidence for any dependent candidate. The redacted verifier checks consistency only.

For reproduction with the original private inputs, DIR contains a bare integration.git with each GitHub commit and a directory per run. Each run directory contains jobs.json and artifacts.json from GitHub, the original numeric artifact ID.zip files and a numeric job ID.reports.json array of all verified-mailbox JSON records from that job's log in original order. Keep those inputs private. The PR command deliberately reports incomplete with exit 2 after verifying the available subset. Other mismatches are errors.

```bash
node "$b/recheck.mjs" "$DIR" 52481163591 608e6c60a49221e8ecba9e50f4aecdf1bfb34c12 \
  162355790844 162355790840 162355790977
node "$b/recheck.mjs" "$DIR" 52490548306 7090b3c40d9f5696df7af1f3719a3c8bc6d4c774 \
  162387315260 162387315938
```
