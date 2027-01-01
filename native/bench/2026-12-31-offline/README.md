# Controlled evaluation at a7b5e7e

All eleven [issues](../../../docs/v3/ACCEPTANCE_REGISTER.md) were open when reviewed. The base was a7b5e7e94d6e93c29c024f2d6201a6d9dfe8c0d1, Git tree a96140520d6be77e1c501bad8e4499e7e640d29b. The source inventory covered all 647 tracked blobs, 7,823,265 bytes, all 93 directory entries and two workflows. [Directory table](base-directories.tsv) reports 79 directories containing files directly, including the root. The counts mark paths with tests and build scripts and occurrences of explicit TODO, FIXME, NOT_IMPLEMENTED, UNIMPLEMENTED, SKIP_RETURN_CODE, NOT_EXERCISED, UNAVAILABLE and NOT_STARTED tokens. They are a navigation aid. They cannot establish semantic completeness or the absence of defects.

## What ran locally

The [Linux measurements](volatile/README.md) cover the required P1 terminal session, 20 script checks, 25 successful native executions, 13 synthetic attestation boundaries, delivery and voice capacity. The 50-slot Opus fixture was over its 20 ms target on 249 of 250 clean ticks in the repeat. It measures aggregate CPU work on one host. Do not treat its relay delivery totals as latency acceptance.

The [epoch model](../../research/formal/composition/README.md) yielded 35 unsatisfiable safety obligations and eight satisfiable reachability controls. The [admission model](../../research/pq_zk_admission/accounting/README.md) yielded 13 obligations and nine positive witnesses. It exercised SQLite alongside 24 assignments and 192 ideal redemption decisions. Both used Z3 4.13.3. The Tamarin arithmetic comparison also passed. No general cryptographic composition, timing or computational anonymity result follows.

The [journal](../../research/custody/RESTART.md) file model passed five writer interruptions, seven restart checks and four refusals under Java 21. The [Apple public model](../../research/custody/apple/README.md) passed three terminated writers, stale and future record refusal and current record reopen. Both local models use nonsecret synthetic markers. They are separate from the token and Keychain jobs.

On Debian 13 x86-64, GCC 14.2, OpenSSL 3.5.10 and Node 24.24.0, reproduce the software encoder check from the repository root with

```bash
mkdir -p build/check
g++ -std=c++23 -O2 -DNDEBUG -Inative/include native/tests/software_codec.cpp \
    native/src/{crypto,media,media_call}.cpp -lcrypto -pthread -o build/check/codec-release
node native/tests/software_codec.mjs build/check/codec-release /usr/bin/ffmpeg
```

Both Release and the address/undefined-only diagnostic returned 90 decoded source IDs, 90 reordered frames, 1,266 packets and three key epochs. The software fixture requires actual FFmpeg with libx264. It does not replace the Apple VideoToolbox requirement. The initial sanitizer build with -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -no-pie completed its packet checks then failed at LeakSanitizer teardown. An empty control reproduced the environment failure. The diagnostic repeated the same binary with ASAN_OPTIONS=detect_leaks=0. Keep the original failure and full CI settings. No Mac codec or native mobile result is inferred here.

Run the following from the source root for offline controls

```bash
bash native/tools/audit_verify.sh
node --test native/tests/transport_evidence_test.mjs native/bench/2026-12-30-reciprocal/schedule.test.mjs native/tools/offline/*.test.mjs
node native/research/formal/composition/check.mjs
node native/research/pq_zk_admission/accounting/check.mjs
bash native/research/custody/restart_test.sh
bash native/research/custody/apple/test.sh --public-model
```

The source checks passed 38 and 35 tests respectively. The historical producer tests require a separate argument. An initial combined invocation omitted this argument. Supplying the GitHub run, job and artifact JSON for run 52481163591 under its numeric subdirectory to `node native/bench/2026-12-30-interop/jobs.test.mjs DIRECTORY` passed 24 controls. Historical fixtures do not authorize a merge.

## First hosted diagnostic

[Run 53064786592](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53064786592) tested head `81b16c9b84f4654c77f372cda5f8e7782f8e0ad1`. The offline build compiled and CTest reported 87 successes out of 89. The two failures were netns-loss-reporting and p1-audit-verdicts. Both create executable shell fixtures in temporary storage. The real volatile-terminal case passed. The diagnostic log did not record mount options. The new worker keeps /tmp explicitly non-executable and uses a private directory under /work for CTest scratch. Both decision suites passed with a private local build directory. CMake also reported no libsodium, omitting one optional case. The revised toolchain supplies it and the host now requires exactly 90 named cases. The initial run gives no integration approval.

In that same diagnostic, Linux Release registered 97 cases with 96 passes and one volatile-terminal skip. The product run registered 75 with 74 passes and the same skip. All 90 sanitizer cases passed. The macOS VideoToolbox case passed in Release and separately with both sanitizers, and the private file Keychain passed three interrupted writers. Linux reported TPM lockout during repeated abrupt restarts after the partition trial. See the [restart evidence boundary](../../research/custody/RESTART.md) for the separate seven-trial design and unresolved cumulative power-loss case. The local file model passed again with the ordered checkpoint assertions. The revised offline registry matches all 90 Linux sanitizer case names. The updated local grader and configuration suite passed 18 tests.

The diagnostic's CTest percentage excluded skipped cases. A local child with a 64 KiB locked-memory limit returned 77, while the same PTY executable with the local 8 MiB limit paired successfully. Hosted Linux profiles require the PTY session and give the unprivileged CTest process a bounded 64 MiB allowance. The offline worker receives the same allowance from Docker. Losing startup protection still stops the application and now fails those CTest runs. The separate isolated read-only mount and private-root sessions remain mandatory. No global limit or application behavior changes.

## Second hosted diagnostic

[Run 53068403176](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53068403176) tested head `ab6f13abbb34a5f60ab4e2394eb1fbbd4c7e628d`, test merge `f9d17cb3e724bbefe3b52c270c1327920a798ab1`. All seven jobs succeeded. Independent validation covered the schedule, six artifact digests, the five producer reports with 68 observed drops, the archived checkout digest and all 90 offline cases. The seven distinct software TPM cut points passed. Linux Release still skipped the hosted PTY case in the product and native jobs. The 41-case Windows run skipped media-capacity-replay because Opus was unavailable.

The revised Windows job verifies the [Opus 1.5.2 source](https://github.com/xiph/opus/tree/ddbe48383984d56acd9e1ab6a090c54ca6b735a6), tag and COPYING file, then builds the static research dependency. Its CMake configuration must identify version 1.5.2 and a research-only profile. An enabled codec must run capacity replay. This does not qualify physical calls or imply a distribution decision. The original optional behavior for unprovisioned local CMake builds remains distinct from the hosted checks.

## Android offline precondition

In [run 53072216376](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53072216376/job/164342107987), both radio commands reported success. The disposable Android 35 emulator still reported an active default network after the 15-second deadline. The instrumentation rejected the run at line 30 before the synthetic vault exercise. The failure does not identify the transport. Keep this result separate from a successful run.

The revised driver asks only the fresh disposable emulator to enter airplane mode and requires affirmative readback before and after one instrumentation invocation. Wi-Fi and data disablement are still mandatory. The test checks both the OS setting and the absence of an active network before key use, vault creation, reopening and completion. These observations are sampled. They cannot certify a physical radio or continuous isolation. The shipping manifest and user device settings remain untouched. The Linux driver tests cover late and missing service responses, denial, status changes and malformed output. Run `bash native/tools/android_radio_test.sh` without a device.

## Scope of the remaining work

| Issues | Evidence still required |
|---|---|
| 72, 75, 76 | Independently operated witnesses, clocks, TLS rotation and transport, private relays and storage with reconciliation under separate failures |
| 73, 74 | Library refinement, general reviewed FS/PCS composition, secrecy after real deletion, final MLS suite and membership review, durable supervisor integration and group scaling |
| 77, 78 | Independent transfer and repair, approved key distribution, packaged clients, accessibility and fresh trust after offline restore |
| 79, 80 | Mobile hardware custody and background behavior, real device presentation and relay-only calls at 2/6/25/50, sender limits and SFrame rekey review |
| 81 | Reviewed PQ blind issuance, computational unlinkability and operator diversity. The [classical comparator](../../research/pq_zk_admission/classical_comparison/README.md) is excluded. |
| 82 | Complete license and distribution review, real upgrade and rollback rehearsal, independent audits, signed artifacts and explicit owner approval |

The [offline environment](../../../.oss-scanner/README.md) is a Linux profile. Docker, CMake, Apple SDKs, swtpm and PKCS#11 modules were unavailable on this local host. Require separate runner evidence. The third-party notice review remains private. Additional source texts for 25 outstanding entries are candidates, subject to matching exact distributed copies. The debug_tree 0.4.0 declaration has no verified package-specific notice. No first-party licensing change, public scanner enrollment, external audit, production service or signing is authorized.
