# Offline qualification trials · 31 December 2026

The [register](../../../docs/v3/ACCEPTANCE_REGISTER.md) retains the original and inherited requirements for all 11 open issues. [Audit procedure](../../../AUDIT_PACKET.md).

## Detached verification

Use `bash native/tools/audit_verify.sh` in a clean checkout to check the in-tree records. The [prior integration](../2026-12-31-integration/README.md) covers PRs #191–193. The new verifier checks the continuity of [#194](pr-194.json), [#195](pr-195.json), its [eight commits](replay.json) and [measurement summaries](measurements.json). The records include job and attempt IDs, runner platforms, staged scheduling, archive digests and the raw report hashes for four accepted runs. #194 used a single-parent integration. #195 has both parents.

For independent reproduction, authenticate the original Actions metadata and archives before using the [offline run verifier](../2026-12-30-interop/verify-run.mjs). A recorded digest is not a signature. Both #195 runs used seven original producers, a new netem observation, two read-only PTY sessions and one private-root session. The original macOS and Linux PR archives additionally contain the 18,000-row frame trace and interrupted-transfer records.

| Locally retained file for the merged tree | SHA-256 |
|---|---|
| Sealed-integrated-cac41d39ef01.zip | `0e0bdef34d77e7ce1ac6af7200db6acf330c31c6a06f13011b9fa7080d398e8d` |
| Sealed-Mac-arm64-local-stage-a2a17edae996.zip | `29894e9a58c7d5933953691c2bf60cb416313c5de471ad57844d6854efbf0e4e` |

The review packet contained 745 manifest entries. Its offline verifier recomputed the complete Git tree including file modes, 50 synthetic JSON reports across ten runs, and the summary from the included #195 trial data. Five isolated changed copies failed verification, one for each of the review coordinates, declaration count, impairment report, source and revision mapping. No acceptance evidence was edited. The untouched copy passed again. Reproducible archiving applies to the same enclosed materials. New scanner metadata and fresh benchmark runs can differ.

The host-specific Mac stage was built from a Git archive of the tested head. Both installs were normalized to executable mode 0755 under bin and 0644 elsewhere, with SOURCE_DATE_EPOCH=1798709039, UTC timestamps, sorted paths, and Info-ZIP with extra fields excluded. Both 20,936,008-byte archives matched. One extraction reproduced the [59 digests](installed.sha256). The six executables have no team identity, and require local Qt, Opus, nghttp2 and nghttp3 libraries. Do not use this stage as a signed or portable installer.

## Local execution

On macOS 15.5 ARM64, Apple clang 17.0.0, CMake 4.3.2 and Node 25.9.0, [local results](local.txt) cover 15 Release CTest cases, then five targeted checks with overlap. The malformed namespace mode also returned usage error 64. The Swift host smoke completed twice. The Keychain provider reported initial storage unavailable. Clock and media tests ran, with no VideoToolbox encoder available. The 15 Node cases include 12 historical provenance controls and three quota tests.

[Symbolic results](formal.txt) come from ProVerif 2.05 and Tamarin 1.12.0 with Maude 3.5.1. All 36 ProVerif verdicts matched, including intentional reachability. Of 59 Tamarin lemmas, 56 verified and three deliberately weakened controls produced their expected counterexamples. The finite arithmetic comparison also passed.

- The epoch disclosure model treats the honest contribution as private and authenticated. A retained key can decrypt its traffic. Erased traffic and the next healed key remain secret in this abstraction. The two-party packet equivalence assumes a shared key and identical message distribution. It excludes signed setup, MLS signatures and metadata.
- EpochWindow projects one receive slot selected after an arbitrary prefix. Staging may repeat or be abandoned. Publication consumes a live, version-matched slot, with use through age two and retirement on the third transition. Pending records in the model are handles. Atomic storage, effective deletion and non-rollback are premises. This is not a proof of general MLS, arbitrary group compromise, side-channel erasure or a refinement proof of either library.
- The SQLite experiment provisions up to 4,096 tickets per grant in a single authoritative store with transaction serialization. Eight processes competed for three credits. Independent copies invalidate the at-most-once argument. The test assumes unique authorized tickets, trusted time and a non-rewound database. It provides no blind issuance, anonymity or permissionless authority. [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578) specifies VOPRF and blind RSA issuance. Neither meets the pure-PQ activation requirement.

## Package and platform scope

Two new build roots produced the same [59 installed file hashes](installed.sha256) including six executables and the native CycloneDX inventory at epoch 1798709039. The first diagnostic comparison exposed a Qt executable difference and a changed SBOM input. A subsequent pair still differed in the Objective-C stubs. With the same object files, six links using -reproducible gave two binary digests. Using -reproducible,-objc_stubs_small gave one digest over 32 more links. A final pair of clean builds with the compact stubs matched. Local comparison used byte equality and SHA-256. Linux also requires the independent diffoscope comparator. Syft 1.58.0 read the staged files and lockfiles with network lookups disabled. A cache write was unavailable. The scan contained 296 native and 1,051 discovered rows with 1,253 undeclared licenses across these overlapping inventories. These include research and development inputs. Do not infer a shipping closure or distribution permission.

The workflow requests the following evidence. Check actual job records before counting a result.

- Linux runs two P1 PTY sessions, isolated software tokens, and H2 with a measured partition, an abrupt mailbox process exit and a delay after recovery. Compare a committed object before a fresh client exchange. These trials share a kernel and administrator. The separate H2/H3 impairment reports still require observed packet loss.
- The TPM2 PKCS#11 login, swtpm NV counter and SoftHSM AES handle are separate facilities in a disposable namespace. No product or MLS key enters this trial. Counter and record publication are not an atomic hardware transaction. The separate token-backed worker trial still requires its supervisor to remain alive. No software fixture proves a hardware root of trust.
- Android retains the ARM64 build and adds x86_64 instrumentation. The iOS simulator links the native library against an ARM64 simulator build. Requiring StrongBox on a physical profile must fail on unsupported hardware. Neither simulator proves lock-screen behavior, secure storage hardware, power use or zero persistence.
- The optional 600-second video run rejects any full second without a new polled frame including both edges. This synthetic regression threshold supplements the 24 fps and 150/250 ms median/p95 targets. Actual photon-to-eye latency needs external measurement.

These records concern synthetic fixtures. No activation, migration, signing, public admission or issue resolution is authorized by this run.

## Corrections after the first candidate

[Run 53036576771](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53036576771) tested head `e3297f4dfed2c3f8aea8a41db84cf1997d016acb` at `d6f24e355357bd8b39bb127aed87a56f662c0029`. The Linux product job passed 75 cases and diffoscope. The three failures below disqualify this run from integration regardless of other job results.

| Job | Observation | Correction to verify |
|---|---|---|
| 164225691861 | The iOS SDK defaulted executables to app bundles. Installation of a CLI target failed during configuration. | Disable the default bundle flag for the simulator library build only. Retain generic Xcode compilation and require a real simulator smoke exit. |
| 164225588083 | Both APKs built. Running sudo directly as the KVM group required interactive authentication. | On the ephemeral runner, use noninteractive privilege setup and drop to the original user with only the device group before executing the emulator. No permission changes to /dev/kvm. |
| 164228746295 | Windows treated the empty timestamp variable as absent. 40 of 41 passed. | Require the timestamp explicitly in both build comparison and tests. Reject absent as well as empty and malformed input. |

Local full-suite results on that initial code were 89 passes and one codec skip in 222.85 s for Release, 87 passes and the same skip in 286.55 s under ASan/UBSan. The corrected timestamp suite and install audit passed four of four. The [additional runs](additional.txt) separate the scope of subsequent work.

### Key custody

[Run instructions](../../research/custody/README.md). Both synthetic workers completed the reciprocal case using a disposable PKCS#11 module. Both stores retained their existing formats. The reference process rotates its key on each committed publication. Under the isolated token option, each worker gets a data key through a pipe. Only the token holds the wrapping key. The baseline fixture is separate. The supervisor still handles opaque capsules and must survive the run. Its ability to launch a worker remains trusted. The trial does not provide attested rollback resistance across supervisor or machine loss.

### Admission

The [classical interoperability comparator](../../research/pq_zk_admission/classical_comparison/README.md) exercised real blinded private issuance, finalization, redemption and a persistent spend ledger. It used 52 request bytes, 145 response bytes and 146 credential bytes. An offline install and run with eight credits and six separately timed positive redemptions appears in additional.txt. Times include local accounting and serialization. These single-run observations do not measure throughput on an exposed service. No operational path can select the comparator.

### Volatile Linux

The two PTY audits still run with mandatory session checks. Another session runs from a read-only tmpfs root with private devpts. The partition trial uses a separate read-only tmpfs root per side, distinct no-exec data mounts, a private veth pair, no default routes and unprivileged processes. No external service or user identity is provisioned. Results here cannot establish independent power, kernel, clock, administrator, operator or physical erasure boundaries.

## Reproduction and correction log

The first Linux job [164228746443](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53036576771/job/164228746443) also failed. The subprocess reported permission denied opening the swtpm NVRAM lock under /dev/shm. Ubuntu Noble’s packaged swtpm profile grants locking under /tmp. The corrected test mounts a new noswap tmpfs there in a private mount namespace and checks the active filesystem and device change. No AppArmor rules changed. The same job had already exercised the two PTY sessions, eight drops during the partitioned RPC, recovery of the original object before a fresh H2 exchange, and both 4 GiB transfers. The [Mac trial](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53036576771/job/164228746253) received 18,000 video frames and 30,000 audio units in each direction. There was one audio overrun. These are diagnostic observations only.

[Run 53039277938](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53039277938) used test merge `d6173b6c4024a3869562d0fa44e7ef407bace2d0`. The Android emulator, iOS simulator and Windows jobs passed. [Linux job 164238125506](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53039277938/job/164238125506) passed the private PTY root check and recovered the original encrypted object after nine RPC-interval drops and a forced restart with distinct read-only roots. The same swtpm lock error occurred under the old location. A successor must pass every required job and provenance check independently.

| PR #195 revision | Change |
|---|---|
| `270304da9225aaeb5361621a861c4ffa43f3021c` | Epochs, slot publication and admission accounting |
| `a9870fb1d9f1c20c0a8114683d3f7bd3542c67b4` | Volatile clients, partition, media |
| `dee00bcaeb21d8f225683dfa2977ab53afa54699` | Token and mobile fixtures |
| `240a9b97bccfa549e231aea1c23e7070a23d4b59` | Double build and inventories |
| `e3297f4dfed2c3f8aea8a41db84cf1997d016acb` | Acceptance register and first review instructions |
| `c6863c5240b631a24747e48b0825fd79502a0b0d` | Simulator, Windows, custody, partition roots, blinded issuance comparator |

### Local reproduction

[Guest and host excerpts](linux-guest.txt) record controlled experiments. QEMU x86-64 TCG ran Ubuntu 24.04 userspace and kernel 6.8.0-31 in RAM on the Mac with two virtual CPUs, no disk and no external NIC. The earlier main Linux artifact 18320292573 supplied the unchanged terminal (executable SHA-256 `cc3d7227aa72feb5df092ff2ef7b9961a322f4f5664ab2bfff624a7546ab48cf`). The PTY test was compiled in the guest. The inner terminal’s verdict omits the outer mount checks. The harness separately confirmed two isolated sessions and a private read-only root with its own devpts. No physical platform claim follows.

The first successful token primitive run used the packaged library path instead of dpkg discovery and a 96-byte round trip through the provider instead of the Java driver. It showed fresh and advanced NV values 1 and 2. A prior attempt could not locate the SoftHSM library at runtime. Both test helper links now name their trusted module directory in the runtime search path. The full native Mac rerun passed 89 Release cases in 196.99 s and 87 sanitizer cases in 310.51 s with one codec skip each. Both MLS suites passed all seven cases, with successful token-backed reciprocal worker recovery and empty-token checks in both builds.

The original Syft defaults reported placeholder SHA-1 values for six installed binaries. The updated scan selects all file metadata. The verifier checked the actual SHA-256 values of 58 installed files, six lockfiles and two mobile manifests in both SBOM formats, plus five source digests in the native SBOM. The 59th installed file is the separately verified native SBOM. Ten inventory controls, twelve provenance checks and three quota checks passed. Reported license gaps are unchanged.

A follow-up guest run used OpenJDK 17 with the same record driver precompiled for Java 17, the resolved TPM module path and a new private /tmp mount. It passed encryption, reopen after mismatched associated data, refusal after NV advancement and final key removal. A first attempt at this run exceeded the initramfs capacity and an intermediate version misread two stacked mounts. The final test verifies the active tmpfs and the changed device ID. The guest did not load the runner’s AppArmor policy. The hosted step still has to exercise that policy, dpkg discovery and javac.

## Follow-up measurements

### Emulator startup

[Android job 164242526057](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53041721943/job/164242526057) on revision `a1be7aaaeb5515d72d71123bd72c4c3a74868530`, test merge `01a1145db1edda3a52bdd48d3f80cfafdde4af08`, returned exit 20 with “Can't find service: phone” after the system boot property was set. No app instrumentation result was recorded. This disqualifies that run. The bounded readiness check repeats only the requested disable command on the exact service-missing exit and message. The service must become available and disabling it must succeed before installation. Instrumentation also requires a working connectivity manager and no active default network at entry and completion. Five local host controls covered delayed readiness, denied permission, a different service, adb failure and continued absence.

### Token worker cost

[Forty scenarios](paired.csv) followed one warmup per mode. Each pair alternated launch order. Each sample includes the entire two-worker reciprocal scenario, restarts and the test assertions. External slot creation, helper compilation and the pre/post empty-token checks were outside the timed interval. The Mac also handled other work during this sample. The measurements are indicative and do not predict message latency or a hardware provider’s timing.

| Synthetic workflow | Median ms | p95 ms | Maximum ms |
|---|---:|---:|---:|
| Original fixture | 2286.93 | 2712.94 | 2892.72 |
| Software token | 6967.17 | 9880.55 | 10383.71 |

The median of the 20 within-pair ratios was 3.235. Each run reached the intended retired epoch and left the disposable provider empty. The measured process boundary has substantial cost. Keep it isolated pending hardware measurements, authenticated persistence and review. To reproduce, follow the [custody instructions](../../research/custody/README.md) with the optional `--measure` argument. The CSV parser rejects missing scenarios, incorrect ordering, incorrect modes and nonpositive times.

### Declaration coverage

The scanner’s 1,347 overlapping rows had 1,253 missing declarations. The [separate reconciliation](../../../AUDIT_PACKET.md#reconcile-declarations-offline) found explicit declarations in 634 of 637 distinct Cargo manifests. Two offline runs produced [identical outputs](declarations.sha256). The extraction verified each registry checksum before reading Cargo.toml and used the two pinned commits for the Git packages. Five separate controls rejected missing and duplicate Cargo index rows, a different registry digest, a substituted license and an altered local manifest hash.

Of the 1,253 unclassified rows, 1,247 now have a matching package declaration. The remaining six rows refer to five project packages (one occurs in both lists): sealed-desktop-tauri, sealed-mls-interop, sealed-mls-trial, sealed-isolated-issuance and sealed-react-ui. No license or shipping authorization has been inferred. An upstream declaration is one input to a distribution review.

### Guard compatibility

The macOS Bash 3.2 shell continued after a false standalone double-bracket test despite errexit. In a negative option check this started a second disposable software-token run. That run does not count toward the timing series. All new fixture entry checks now exit explicitly on failed prerequisites. The eight disallowed invocations returned status 64, the ordinary reciprocal path passed, and the unknown timing option was rejected. The harness does not contact a personal token.
