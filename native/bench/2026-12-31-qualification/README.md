# Offline qualification trials · 31 December 2026

The [register](../../../docs/v3/ACCEPTANCE_REGISTER.md) retains the original and inherited requirements for all 11 open issues. [Audit procedure](../../../AUDIT_PACKET.md).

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
