# Offline qualification trials · 31 December 2026

The [register](../../../docs/v3/ACCEPTANCE_REGISTER.md) retains the original and inherited requirements for all 11 open issues. [Audit procedure](../../../AUDIT_PACKET.md).

## Local execution

On macOS 15.5 ARM64, Apple clang 17.0.0, CMake 4.3.2 and Node 25.9.0, [local results](local.txt) cover 15 Release CTest cases, then five targeted checks with overlap. The malformed namespace mode also returned usage error 64. The Swift host smoke completed twice. The Keychain provider reported initial storage unavailable. Clock and media tests ran, with no VideoToolbox encoder available. The 15 Node cases include 12 historical provenance controls and three quota tests.

[Symbolic results](formal.txt) come from ProVerif 2.05 and Tamarin 1.12.0 with Maude 3.5.1. All 36 ProVerif verdicts matched, including intentional reachability. Of 59 Tamarin lemmas, 56 verified and three deliberately weakened controls produced their expected counterexamples. The finite arithmetic comparison also passed.

- The epoch disclosure model treats the honest contribution as private and authenticated. A retained key can decrypt its traffic. Erased traffic and the next healed key remain secret in this abstraction. The two-party packet equivalence assumes a shared key and identical message distribution. It excludes signed setup, MLS signatures and metadata.
- EpochWindow projects one receive slot selected after an arbitrary prefix. Staging may repeat or be abandoned. Publication consumes a live, version-matched slot, with use through age two and retirement on the third transition. Pending records in the model are handles. Atomic storage, effective deletion and non-rollback are premises. This is not a proof of general MLS, arbitrary group compromise, side-channel erasure or a refinement proof of either library.
- The SQLite experiment provisions up to 4,096 tickets per grant in a single authoritative store with transaction serialization. Eight processes competed for three credits. Independent copies invalidate the at-most-once argument. The test assumes unique authorized tickets, trusted time and a non-rewound database. It provides no blind issuance, anonymity or permissionless authority. [RFC 9578](https://www.rfc-editor.org/rfc/rfc9578) specifies VOPRF and blind RSA issuance. Neither meets the pure-PQ activation requirement.

## Package and platform scope

Two new build roots produced the same [59 installed file hashes](installed.sha256) including six executables and the native CycloneDX inventory at epoch 1798709039. The first diagnostic comparison exposed a Qt executable difference and a changed SBOM input. The repeat used Apple's reproducible linker mode and matching inputs. Local comparison used byte equality and SHA-256. Linux also requires the independent diffoscope comparator. Syft 1.58.0 read the staged files and lockfiles with network lookups disabled. A cache write was unavailable. The scan contained 296 native and 1,037 discovered rows with 1,252 undeclared licenses across these overlapping inventories. These include research and development inputs. Do not infer a shipping closure or distribution permission.

The workflow requests the following evidence. Check actual job records before counting a result.

- Linux runs two P1 PTY sessions, isolated software tokens, and H2 with a measured partition, an abrupt mailbox process exit and a delay after recovery. Compare a committed object before a fresh client exchange. These trials share a kernel and administrator. The separate H2/H3 impairment reports still require observed packet loss.
- The TPM2 PKCS#11 login, swtpm NV counter and SoftHSM AES handle are separate facilities in a disposable namespace. No product or MLS key enters this trial. Counter and record publication are not an atomic hardware transaction. The reference worker still depends on its live supervisor. No software fixture proves a hardware root of trust.
- Android retains the ARM64 build and adds x86_64 instrumentation. The iOS simulator links the native library against an ARM64 simulator build. Requiring StrongBox on a physical profile must fail on unsupported hardware. Neither simulator proves lock-screen behavior, secure storage hardware, power use or zero persistence.
- The optional 600-second video run rejects any full second without a new polled frame including both edges. This synthetic regression threshold supplements the 24 fps and 150/250 ms median/p95 targets. Actual photon-to-eye latency needs external measurement.

These records concern synthetic fixtures. No activation, migration, signing, public admission or issue resolution is authorized by this run.
