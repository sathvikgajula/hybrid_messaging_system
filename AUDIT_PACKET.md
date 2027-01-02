# Independent verification packet

**2 January 2027 · After [PR #200](https://github.com/sathvikgajula/hybrid_messaging_system/pull/200).** [Measurements and limits](native/bench/2027-01-02-dispatch/README.md) separate 2,947 prior hosted ARM misses from 5,595 new Linux VM misses in 7,500 ticks each. Linux repaired 90 H.264 pictures and passed 30 QUIC loopbacks. Capacity sharing is simulated. ProVerif passed 47 symbolic checks, CryptoVerif 19 conditional queries, and three bounded state models passed safety checks. Ten Rust binding declarations now have historical reference texts. Distribution review remains open. Qt serves the optional P0 preview and tests. P1 uses a Linux terminal. Keep #72–#82 and all unmet gates open. Production requires physical trials, independent hosts, external reviews and local owner signing.

**2 January 2027 · After [PR #199](https://github.com/sathvikgajula/hybrid_messaging_system/pull/199).** [Measurements, commands and scope](native/bench/2027-01-02-assurance/README.md) cover the Linux deadline failure, Apple clock and callback changes, paced datagrams, simulated contacts, desktop holds, conditional D2b proofs, bounded checks and shared-root RES admission. The 2,957 earlier work misses were on Linux. Two hosted macOS duplex trials at f9c2616 admitted only 100 of 150 audio frames. The follow-up separates the clock and codec workers and preserves the 125-frame minimum. No owner Mac result is recorded. Mixed OpenMLS and mls-rs recovered across two clean, NIC-free QEMU boots with a controller-held digest. Three replay checks and a stale digest were refused. Android API 35 publisher and subscriber code compiled. Device interoperability and power-loss recovery remain open. Ten Apple dependency records still contain declarations only. Keep #72–#82 open and Production blocked pending full acceptance, independent hosts, physical trials, third-party reviews and local owner signing.

**1 January 2027 · macOS focus qualification.** [PR #198](https://github.com/sathvikgajula/hybrid_messaging_system/pull/198) passed all seven checks and [independent replay](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53227485493) before merging. On the [merged tree](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53227618543) the macOS WebView timed out waiting for initial focus and bootstrap on two hosts. A queued retry had no runner. That run cannot qualify main. The revised fixture waits for event-loop dispatch, keeps the helper initially unfocused and checks real key-window transitions with a status-only refresh. Require three consecutive launches, the same 15-second stage and 60-second process limits, and unchanged empty Tauri permissions. Release and device gates remain closed.

If GitHub cancels a prerequisite before assigning a runner, rerun that prerequisite with its dependent matrix. The [subsequent cancellation](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53220804118/job/164810770427) also occurred without a runner. The cause remains unknown. Native jobs now reject cancelled prerequisites before building. Ordinary test failures retain their diagnostic logs. No platform ZIP is uploaded until all four prerequisites pass. Replay still requires seven successful contexts, the complete attempt history and exactly six authenticated archives.

Use the latest successful seven-job run for the exact candidate. An earlier [iOS job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53216938927/job/164798479764) spent 15 minutes queued and was cancelled without a runner. A new revision of the same PR now cancels superseded CI work. The iOS prerequisite and the four-job barrier before the native matrix remain in place. Push and manual runs have distinct concurrency groups. Cancelled trials and incomplete archives never qualify.

**1 January 2027.** [Candidate checks and limitations](native/bench/2027-01-01-field/README.md) cover protected base 193d1cc, mixed MLS rosters, delivery and veto models, offline forwarding, desktop trust and media timing. The [four-worker hosted run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53214672859) finished 22,500 synthetic 50-slot ticks under 12 ms, including 7,500 paced ticks with no late finishes. The loaded eight-worker host missed deadlines. Field performance remains unverified. Production and issues #72–#82 remain blocked on the outstanding acceptance evidence.

The [first Linux transfer run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53209815886/job/164781334030) recovered 4 GiB locally and after interrupted loopback delivery. Both digests matched. All reported per-process memory values were below 32 MiB. The [iOS subscriber check](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53212312618/job/164783856096) passed with the scoped SDK. Physical trials and independent reviews remain open.

[Follow-up verification](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53211561523) covers five conditional CryptoVerif queries and bounded Kani, Miri and CBMC checks. [QUIC DATAGRAM trials](native/research/media_relay/DATAGRAM.md) exercised paced SFrame and ciphertext parity on loopback. The Metal path requires Apple qualification. The original iOS job selected an older SDK. Use Xcode 26.3 specifically for the isolated Aware subscriber. A passing isolated run does not replace any of the seven protected checks.

For this candidate require two network-disabled builds from the same archived source and pinned prepared image. Check both image IDs and both executable and static archive manifests against the version 2 receipt. Require exact file-by-file equality and all 90 worker cases. The external digest binds the repeat manifest embedded in the receipt. Require the platform origin record in each native and Android checksum list. Run the isolated qualification workflow separately. Generate private Apple desktop review inputs with `bash native/tools/licenses/collect.sh ABSOLUTE_NEW_PRIVATE_DIRECTORY aarch64-apple-darwin` using cargo-about 0.9.3. Retain output privately. Do not include notices, raw credential material or build caches in the review ZIP.


**31 December 2026 · Offline qualification.** [Scope and results](native/bench/2026-12-31-offline/README.md) cover base a7b5e7e and the new local controls. P0 remains a controlled preview. P1 and P2 require independent qualification. Production remains blocked.

For this revision run the [independent Linux grader](.oss-scanner/README.md) against an externally authenticated run, retain each missing result, then repeat the [proof and restart controls](native/bench/2026-12-31-offline/README.md). Keep the five transport reports and their independent verifier mandatory. The container excludes platform-specific and privileged jobs.

Status is controlled preview. Do not sign or deploy these materials. Begin with the [acceptance register](docs/v3/ACCEPTANCE_REGISTER.md), [completion ledger](docs/v3/COMPLETION_LEDGER.md) and [local measurements](native/bench/2026-12-31-qualification/README.md).

## Check a detached archive

The [read-only replay](.github/workflows/evidence.yml) runs outside the seven required checks. It has no approval or signing authority. For a trusted same-repository PR into main, first review the exact workflow, scripts and changes. After the seven checks finish, add one marker of the form `[replay-ci:RUN_ID]` with the numeric **Hybrid Messaging CI** run ID to the PR description. An edit initiates verification without a new build or an extra runner in the initial burst. A successful main push triggers its own replay through workflow_run. The upstream head must still be main. Neither trigger accepts a different pull request, head, checkout or tree.

Only the collection step uses the automatic read-only job token for the original logs, records and ZIPs. The verifier runs separately without that token, as an unprivileged user in a fresh network namespace. It checks the schedule, producer steps, full archive digests, payload manifests and original five transport reports. It checks actual CTest results including skips, mobile and custody markers, the source archive and the separate Linux receipt with a JDK. The receipt must cover all 90 cases. No downloaded executable runs. Review the original job IDs, run attempt, externally recorded receipt and exact SHA independently. A changed verifier, forged run records or compromised runner invalidates this trust model.

Each accepted run yields a separate unsigned source ZIP and SHA256SUMS. The inner ZIP is built twice with fixed timestamps, compared and reopened. It includes the source, selected redacted measurements, job identities, schedule, report hashes, artifact digests and offline verification script. It omits raw logs, binaries and restricted notice evidence. The job summary is a consistency record, not an independent audit. Full replay requires the original GitHub input archives and job logs. The earlier private Syft and notice packet below is a separate collection.

Authenticate its SHA-256 independently before extraction. Use a Unix filesystem that retains executable modes. Run `node verify.mjs` from the extracted archive root with Node 22.13 or newer. This checks integrity against the enclosed manifest and source tree without installing packages or accessing the network. A digest delivered with an archive cannot authenticate its author. Independently compare the commit and tree with GitHub and review each required job and report. A local candidate is never a merged release.

## Check a source checkout

Run `bash native/tools/audit_verify.sh` to validate the recorded measurements, the five recorded integrations through PR #195 and quota tests. The command also tests the inventory verifier against missing, duplicate and inconsistent file records. It uses only Node, a shell and shasum. To repeat proofs with the pinned external tools installed, run `bash native/tools/verify_proverif.sh` and `bash native/tools/verify_tamarin.sh`. Require exact verdicts, including the expected negative controls. Compare the actual implementation and assumptions independently.

For two builds, provision OpenSSL 3.5.10 at commit 938b2b47eb2a7c2d12fd0f23aa14b560249883ca and the SQLCipher amalgamation from 367f8d64f4252a7c1dd478a56ebe4b31c66b1867 following the pinned workflow. Supply the absolute OPENSSL_ROOT_DIR and SEALED_SQLCIPHER_DIR paths and Qt 6, Opus, nghttp2 and nghttp3. Use a fresh directory for each run. The comparator runs independently of the Python-free product build.

```sh
export SOURCE_DATE_EPOCH="$(git show -s --format=%ct HEAD)"
work="$(mktemp -d)"
bash native/tools/double_build.sh "$work/compare"
bash native/tools/audit_inventory.sh "$PWD" "$work/compare/stage-b" "$work/inventory"
(cd "$work/inventory" && shasum -a 256 -c SHA256SUMS)
```

Supply Syft 1.58.0 separately. Expected upstream archive SHA-256 values are `24818be31c9473ad791e80802412e0942da8a2747facb53432b0c3053a699053` for Darwin ARM64 and `8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8` for Linux x86_64. Scan only the staged payload and selected dependency manifests. The inventory checker requires exact SHA-256 coverage of the installed payload (excluding the separately verified native SBOM), six lockfiles and two mobile manifests in both exports. It compares the native metadata with all five source inputs. Directory placeholders do not count as file measurements. This check binds the reported file hashes, without certifying the scanner’s component identification or the licensing of any dependency. Generated scanner UUIDs and timestamps are evidence metadata outside the byte comparison. Resolve NOASSERTION, tooling and bundled third-party notices before distribution.

## Reconcile declarations offline

The original Syft output remains intact. The additional index binds the four Cargo lockfiles to 616 registry archives, 17 packages at pinned Git commits and four project crates. The declaration field records the literal upstream manifest entry. An absent or unrecognized entry stays unclassified. Obtain the pinned archives and Git repositories separately for independent reproduction. The scripts read manifests without running dependency code. Use absolute paths, a new output directory and a cache directory containing the .crate archives. Additional archive directories may follow it.

```sh
evidence="$PWD/native/bench/2026-12-31-qualification"
out="$(mktemp -d)"
node native/tools/licenses/index.mjs "$PWD" "$out" "$OPENMLS_GIT" "$MLS_RS_GIT" "$CRATE_CACHE"
node native/tools/licenses/validate.mjs "$PWD" "$out" "$work/inventory/licenses.tsv" --create
node native/tools/licenses/validate.mjs "$PWD" "$out" "$work/inventory/licenses.tsv" --verify
(cd "$out" && shasum -a 256 -c "$evidence/declarations.sha256")
```

Set `evidence` to the absolute path of `native/bench/2026-12-31-qualification` before comparing to this sample. The final comparison requires the same inventory inputs as this sample, including the local macOS stage at epoch 1798709039. The detached packet includes the index, joined TSV and coverage summary. Its verifier replays the join and checks the manifest hashes of local crates. Upstream manifest extraction requires the archives and Git objects. A matching declaration does not demonstrate which code is linked, applicable distribution terms or fulfillment of notice obligations. Do not infer a project-wide grant from a member crate.

## Independent exit checks

Repeat the private network and hardware plan in the ledger. Require the original Actions artifacts, successful real job steps on the candidate and merge, authenticated release/update metadata, restore and rollback results, external cryptographic and systems reviews, and explicit owner approval. Never collect live account files or private signing material in the packet. Record discrepancies by source SHA and affected criterion.
