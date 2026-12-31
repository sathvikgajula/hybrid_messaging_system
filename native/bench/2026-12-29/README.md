# Controlled acceptance record · 29 December 2026

These measurements are for the [issue and profile ledger](../../../docs/v3/COMPLETION_LEDGER.md#acceptance-update--29-december-2026). Synthetic accounts and disposable storage on one macOS 15.5 arm64 host, Apple Clang 17.0.0, CMake 4.3.2, nghttp2 1.69.0, nghttp3 1.15.0, OpenSSL 3.5.10, SQLCipher 4.21.0 build input, Opus 1.6.1, Swift 6.1.2, Node 25.9.0. Hardware model and memory inventory could not be queried in this session. CPU frequency, host load and caches were uncontrolled. Each timing describes this host and workload only. No interval estimate, end-user latency, physical network or anonymity claim follows.

## Provenance

The primary checkout had read-only Git metadata at `5db8350be50fae01f7fc782d709c3f1573880d1a` and newer working files. It was neither reset nor used as the diff base. The isolated local root `de4a841` matches all 490 paths and the complete Git tree of [#191](https://github.com/sathvikgajula/hybrid_messaging_system/pull/191), including modes. It is a local snapshot with separate ancestry. [Commits and trees](commits.txt) cover that root through the Swift fixture correction. Apply the series as changes after checking the integrated base. Do not merge the local root into main. The code and test delta through the package was 56 files, 1,951 insertions and 426 deletions. The subsequent Swift smoke-only path correction, reproduction assets and documentation are separate.

| Preserved input | SHA-256 |
|---|---|
| `queue-status.KCBRT7Vu/local-status.patch` | `b181e20b5d0271e07abeccde2247f02722cb7c589b364ea54e5414e690097185` |
| `dispatch-probe.aZDtmxnY/stale-cancel.patch` | `a145cec47c3261bf817136e2e6044ba0820a513c40f7f90d9e50251286daccc6` |

[Remote evidence](ci-evidence.json) contains job IDs, producing attempts, artifact digests and expiration dates, binary hashes, timings and queue counters. It omits raw challenges, pins and identities. It is a redacted summary, unsuitable as primary input to the full CI report verifier. The [current run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52490548306) is blocked by the missing macOS result. Attempt 1 produced the successful Linux product (71 passed, one skipped), native (92 passed, one skipped) and sanitizer (86 passed) checks, Windows (39 passed), Android build, iOS compile and host checks, and ProVerif job across six successful jobs. Volatile terminal pairing did not run in those Linux suites. The [main run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/52481163591) is the earlier seven-job pass. No GitHub job covers these local changes.

## Regression results

| Configuration | Passed | Skipped | Unexpected failures | Observation |
|---|---:|---:|---:|---|
| Clean #191 Release | 85 | 1 | 0 | 163.45 s |
| Local Release at `3d0c570` | 88 | 1 | 0 | 96.79 s |
| Local RelWithDebInfo C++ ASan + UBSan at `3d0c570` | 86 | 1 | 0 | 136.66 s. Qt off. SQLCipher C flags were unchanged. |
| Offline OpenMLS | 3 | 0 | 0 | Exact suite, competing commits and durable adapter |
| Isolated comparison and contact discovery | 2 | 0 | 0 | Separate executables |
| React at `5fbf8e9` | 25 | 0 | 0 | TypeScript and Vite build passed |
| Swift arm64 host | 30 | 0 | 0 | [Smoke assertions](swift.txt) after a synchronous lock failure on the old implementation |
| Android policy | 29 | 0 | 0 | [Three accepted and 26 rejected fixtures](android.txt), plus source manifest. Changed APK inspection awaits CI. |

The [case log](tests.csv) separates the 17 focused native cases from the full suites. The earlier nine probes and four focused UI cases overlap those tests. Do not total them. Total elapsed times across builds are not a performance comparison. The single CTest skip in each main build was `media-codec-only`. Two additional subchecks inside passing cases printed skips. `platform-vaults` could not add a Keychain item. `media-quality-acceptance` could not create the VideoToolbox encoder. P1 audit decisions used 20 shell fixtures with no paired Linux terminal. The portable 4 MiB soak, local H2/H3 and synthetic relay runs do not requalify the historical 4 GiB or Linux network namespace results. The optional Tink helper was absent here.

**Stale cancellation control.** In an isolated copy of the status-only source, introduce the stale-file regression from the correction without its implementation. Run `ctest --test-dir "$r" -R '^cross-client-offline-retry$' --output-on-failure`. Before ACK it failed with `unconfirmed failed: stale cancellation changed a completed dispatch`. Isolating the second assertion produced `confirmed failed: stale cancellation changed a completed dispatch`. The corrected source passed both and retained the same durable decision across reopen. A repeated cancel does not manufacture a second transition. A missing file does not prove cancellation. Explicit cancellation rejects a recorded-slot mismatch. Background cleanup still suppresses matching retired ciphertext at an otherwise unused slot. Failed unlink and a failed follow-up read do not discard the original cancellation notice.

The four client lost-reply cases use CLI output, the desktop queue and a mobile ABI consumer with deterministic interruption after storage commit. For each protocol the retained object had one admission, one exact retry on retry or zero on cancellation, two authorized reads, one inbound history entry and one effective ACK. Local cancellation cannot recall a stored copy. At exact expiry the server stops serving the object. Blocked cleanup retains storage and slot reservations. A successful purge ends duplicate suppression. The same ciphertext can be admitted again after that boundary. This is a bounded idempotency guarantee. No mailbox daemon, cryptographic primitive, wire format or vault schema was changed.

**Desktop.** The original direct headless Chrome launch aborted. A loopback HTML fixture used the package's actual built JS and CSS, a synthetic bridge and axe-core 4.14.1 in a separate browser. With the inspector open at 900×600, two `scrollable-region-focusable` findings and overlapping identity/call controls were reproduced. The corrected matrix had zero automated violations, zero page overflow above 2 px and zero clipped status labels. The 24 cases cover five views plus the open inspector at 1280×800 in two themes, then conversations with inspector closed and open at 900×600, 1440×900 and 1920×1080 in both themes. The history tab stop, keyboard scrolling, visible contact and warning with changed key were checked directly. Two rule families needed manual interpretation. The closed Radix button refers to a dialog mounted when opened, confirmed via keyboard. Sampled message foreground/background pairs were 242,244,248 over 28,34,56 and 20,24,43 over 238,242,255 (14.28 and 15.71 contrast ratios). This does not certify WCAG conformance, VoiceOver, OS permission behavior or native presentation.

**Package.** The clean source archive at `5fbf8e91cd96ce19bc2ed41d30c3962e0ebfb1b8` produced an ad hoc arm64 app with that revision in Info.plist. The package dependency audit and `codesign --verify --deep --strict` passed. [Hashes](builds.sha256) include the local ZIP, arm64 executable, helper and browser assets. [CycloneDX](native.cdx.json) describes the configured native build with 296 entries and Opus profile `bridge-and-qt`. This inventory includes excluded components. It is not a complete bundle, Rust, npm or installer provenance attestation. The native `window_focus` test on the preceding status build timed out after macOS connection errors. Browser results cannot replace a passing WebView test. The initial Swift host smoke passed in project scratch but failed to create a synthetic account below the system temporary parent. Foundation converted even a physical `/private/var` URL back to `/var`, a symlink. The same CLI create operation succeeded at the physical path and refused the alias. The test harness now uses `realpath` on its own new directory. SQLCipher retains `SQLITE_OPEN_NOFOLLOW`. Both locations passed the identical 30 assertions after the fixture correction at `54c7cd001328939dbc5123c18b272fb474d6dbf9`. The SwiftUI build emits compatibility deprecation warnings. No user vault was opened.

**Formal and optional research.** [ProVerif 2.05 and Tamarin 1.12.0](models.txt) produced 27 positive assertions across seven ProVerif models, 37 successful lemmas and two expected counterexamples across seven Tamarin models, plus the finite bounds check. See [scope](../../../docs/v3/FORMAL_VERIFICATION_LOG.md). These are symbolic and finite results. The separate D2b Tamarin file was not part of that run. The [isolated Winterfell experiment](proof.csv) verified a 12,582-byte integrity proof and [six controlled rejection cases](admission.txt). It lacks formal zero-knowledge blinding. The [comparison](baselines.csv) includes cost estimates. [Discovery](discovery.csv) reports a functional single-server round trip only at 1,000 records. Larger arithmetic kernels do not demonstrate a complete private query. No research mechanism was activated.

## Measurements and tradeoffs

- [Directory](renewal.csv) used 120 virtual renewals four minutes apart over eight hours with three of four witnesses and a 300 s ceiling. The sum of timed work was 0.594 s elapsed and 0.549 CPU seconds, 1,625,280 evidence bytes and 1,726,782 snapshot bytes at the end. This measures synthetic local work. It does not start a renewal service.
- [D2b](direct.csv) ordinary 1 KiB encryption/decryption p50 was 7.79/9.25 µs and p95 was 8.42/9.83 µs across 800 operations each. The 200 initiations carried 15,256 bytes each. No UI or network latency is included.
- [System trial 1](system.csv) and [trial 2](repeated-system.csv) used fresh private storage. Each contains 20 fresh 4 KiB calls per protocol. H2 p95 was 2.892/2.782 ms and H3 was 3.169/2.534 ms using the tool's floor index `p × (n−1)`. Trial 2 warm vault stage/complete p95 rose from 360 to 723 µs at 1k versus 10k records. Five 16 MiB file seal/shard and reconstruct/open samples had trial 2 medians of 75.62 and 79.70 ms. Short local samples cannot measure reuse, tail reliability or WAN quality.
- Linux CI's 2% impairment observed the drop counter rise from 12 to 106. Recovery took H2 245.18 ms and H3 164.97 ms within 10 s. Normal loopback kept the 750 ms stall budget. The macOS runs did not reproduce Linux netem.
- [Mailbox](pooled.csv) and [all 2,080 mixed samples](mixed.csv) replace a reporting error. The old p50 was mean PUT, the old p95 was the maximum per-worker p95 and the old mean was wall time divided by operations. The new code rejects an incomplete worker. It uses the middle pair for even medians, nearest-rank p95 and actual operation mean. Throughput alone uses elapsed wall time including reopen, IPC and shutdown. Independent recomputation matched all three summaries. A sentinel and its parent survived both benchmark runs with no leftover workspace.

| Workers | Operations | Median ms | p95 ms | Mean ms | Ops/s |
|---:|---:|---:|---:|---:|---:|
| 1 | 160 | 0.1771 | 1.3240 | 0.3926 | 729.30 |
| 4 | 640 | 0.1728 | 3.5983 | 1.1099 | 1,525.84 |
| 8 | 1,280 | 0.1441 | 4.6736 | 1.6404 | 2,306.12 |

One run per level, no reported errors. Each starts with 5,000 × 1 KiB plus 80 preloaded 16 KiB objects per worker. Each worker does 40 PUT, 80 GET and 40 receipt operations. At eight workers PUT p95 reached 10.97 ms and a GET took 133.27 ms. Parent-only RSS and post-close WAL size cannot bound aggregate peak resources. Scale rows use 100 operations per kind near 1,000 entries, with summary statistics only. The first exploratory run under the old column definitions is excluded.

[Group timings](groups.csv) use fresh processes, one actual joining recipient and the pinned [isolated engine](../../../docs/v2/GROUP_GATE.md). Trial 1 overlapped other builds, trials 2 and 3 ran sequentially, and trial 4 used [child process accounting](resources.csv) while packaging was active. At 1,000 leaves, add/join/receive took 34.27, 17.43, 17.82 and 21.62 seconds respectively. Trial 4 used 21.10 user CPU seconds, 1.77 system seconds and 319,995,904 peak process bytes across the full trial. Sending one add plus one Welcome serially at 250 kbps would require at least 600.34 seconds before framing, replication, loss or retries. These artifacts need a separate bulk transfer budget.

[Loopback relay](relay.csv) uses 50 frames per size and logical receivers. [Virtual voice](matrix.txt) used 250 ticks, at most four subscriptions per slot and planned omissions. Decode plus concealment accounted for every expected delivery. Only the 50-slot rows exceeded 20 ms, once clean and six times with 2% omissions, with maxima of 25.45 and 69.46 ms. [Publisher tests](publishers.txt) at 50 slots used 12,500 packets per arm in 1/2 and 2/1 order. One-worker p95 was 13.09/13.07 ms versus 6.83/6.82 ms with two workers. No publisher-only tick exceeded 20 ms. This does not establish a paced end-to-end deadline.

[Playout](audio-matrix.csv) matched all 64 previous deterministic rows byte for byte, 400 slots each. [Feedback](audio-feedback.csv) accounted for 30,000 voice frames without authenticated sequence gaps. [Call costs](call.csv) use real Opus but only one sample per video operation. [Capacity](capacity.csv) reproduced byte for byte in the final native configurations. The adaptive test arm reduced the strict priority bulk gap from 8,056 to 139 ms without a voice miss on this one trace, at the cost of seven timely pictures in recovery. Only eight pictures finished on time in four seconds at 250 kbps. See [method and references](../../../docs/TRANSPORT_QOS.md). This is not an implemented production scheduler or a physical call.

## Reproduction

From the project root with the pinned dependencies already built and local caches populated, set `OPENSSL_PREFIX` to the OpenSSL 3.5.10 prefix, `SQLCIPHER_SRC` to the generated SQLCipher directory, and `QT_PREFIX` to the Qt 6 prefix. This example uses Bash and new build roots. Keep test output separate from every real account. Confirm both HTTP libraries, Qt for Release and Opus in CMake's summary. Missing targets invalidate the corresponding comparison.

```bash
set -euo pipefail
umask 077
n=native/bench/2026-12-29
node "$n/verify.mjs"
(cd "$n" && shasum -a 256 -c SHA256SUMS)
mkdir -p build
out=$(mktemp -d "$PWD/build/reproduce.XXXXXXXX")
r="$out/release"
s="$out/san"
common=(-DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" -DSEALED_SQLCIPHER_DIR="$SQLCIPHER_SRC"
        -DSEALED_HTTP2=ON -DSEALED_HTTP3=ON -DSEALED_RESEARCH_MEDIA=ON
        -DSEALED_BENCHMARK=ON -DBUILD_TESTING=ON)
cmake -S native -B "$r" "${common[@]}" -DCMAKE_BUILD_TYPE=Release \
  -DSEALED_DESKTOP=ON -DCMAKE_PREFIX_PATH="$QT_PREFIX"
cmake -S native -B "$s" "${common[@]}" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DSEALED_DESKTOP=OFF -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=address,undefined \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer"
for b in "$r" "$s"; do
  cmake --build "$b" -j 3
  ctest --test-dir "$b" -N
  ASAN_OPTIONS=halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
    ctest --test-dir "$b" --no-tests=error --output-on-failure -j 2
  "$b/sealed-media-capacity-test" | cmp - "$n/capacity.csv"
done
"$r/sealed-directory-renewal-bench" "$out/renewals" 300 > "$out/renewal.csv"
"$r/sealed-direct-session-bench" --samples 200 --csv "$out/direct.csv"
"$r/sealed-system-bench" "$out/system" > "$out/system.csv"
"$r/sealed-mailbox-capacity-bench" --work-dir "$out/store" --sample-ops 100 \
  --max-count 1000 --label macos-arm64 --csv "$out/pooled.csv" --mixed-csv "$out/mixed.csv"
"$r/sealed-relay-voice-test" --matrix > "$out/matrix.txt"
"$r/sealed-relay-voice-test" --publishers > "$out/publishers.txt"
"$r/sealed-media-playout-test" > "$out/playout.txt"
"$r/sealed-media-call-test" --csv "$out/call.csv"
bash "$n/swift-host.sh" "$r" "$OPENSSL_PREFIX/lib"
java native/tools/CheckAndroidManifest.java --self-test native/mobile/android/app/src/main/AndroidManifest.xml
(cd native/apps/react-ui && npm run build && npm test)
SEALED_BIN_DIR="$r" SEALED_OPENSSL_LIB_DIR="$OPENSSL_PREFIX/lib" SEALED_PACKAGE_OUT="$out/app" \
  bash deploy/preview/package_macos_react.sh
codesign --verify --deep --strict "$out/app/Sealed.app"
```

For the browser fixture start `node native/bench/2026-12-29/ui/serve.mjs` after the React build. Open its printed loopback address in a browser. It serves only the compiled fixture and test assets for up to five minutes. Require 24 completed rows, inspect all incomplete axe results and verify that Tab from the open inspector control reaches history. In a window with overflow use Page Down and check focus and scroll movement. Select the synthetic changed-key contact and verify the warning, comparison control and send hold. The fixture adds axe only to its in-memory HTML. The package contains the unmodified frontend build.

With ProVerif, Tamarin and Maude on PATH and an offline locked Rust dependency cache, continue in the same shell.

```bash
bash native/tools/verify_proverif.sh
bash native/tools/verify_tamarin.sh
export CARGO_NET_OFFLINE=true
cmake -S native -B "$out/mls" -DCMAKE_BUILD_TYPE=Release -DSEALED_RESEARCH_MLS=ON \
  -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" -DSEALED_SQLCIPHER_DIR="$SQLCIPHER_SRC" \
  -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build "$out/mls" --target sealed-mls-trial sealed-mls-durable-test -j 3
ctest --test-dir "$out/mls" --no-tests=error -R '^research-mls-' --output-on-failure
clang++ -std=c++20 -Wall -Wextra -Werror "$n/measure_mls.cpp" -o "$out/measure-mls"
"$out/measure-mls" "$out/mls/sealed-mls-trial" >"$out/trials.csv" 2>"$out/resources.csv"
cmake -S native -B "$out/res" -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR="$OPENSSL_PREFIX" \
  -DSEALED_RESEARCH_STARK=ON -DSEALED_RESEARCH_DISCOVERY=ON -DSEALED_HTTP2=OFF -DSEALED_HTTP3=OFF
cmake --build "$out/res" --target sealed-stark-baseline-compare sealed-discovery-bench -j 3
ctest --test-dir "$out/res" --no-tests=error -R '^research-(stark-vs-baseline|contact-discovery-eval)$'
"$out/res/sealed-stark-baseline-compare" --iters 50 --csv "$out/baselines.csv"
"$out/res/sealed-discovery-bench" --csv "$out/discovery.csv"
CARGO_TARGET_DIR="$out/proof" cargo run --manifest-path native/research/pq_zk_admission/Cargo.toml \
  --offline --locked --release -- --iters 20 --csv "$out/proof.csv"
```

The C++ and Rust executables use fresh synthetic keys. No seed is pinned for key creation. Deterministic replay applies to specified simulation schedules and counts, not to secrets or host timings. The archived checksums detect changes against the recorded files. They are unsigned and cannot attest origin or replace CI, device tests or independent review.
