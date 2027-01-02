# Field readiness checks, 1 January 2027

The starting [main tree](https://github.com/sathvikgajula/hybrid_messaging_system/commit/193d1cc05c9e15f9f0277f3e28244939534accdd) matched the extracted #197 review packet. The work below is candidate evidence. All eleven issue gates remain open.

## Media and constrained links

[Thirty paced runs](opus-active.txt) used GCC 14.2, OpenSSL 3.5.10 and the upstream 1.6.1 release with DRED and Deep PLC compiled. Run the isolated relay voice test with `--active-30`. Eight workers exercised 50 simulated slots at 24 kbit/s each for 250 ticks per run. Of 1,500,000 authenticated deliveries, the active mode decoded 825,000 and suspended 675,000. Full decode remains separately available. The Linux host also ran compilation. The 12 ms work target failed on 5,561 of 7,500 ticks, 2,924 took over 20 ms and 5,885 finished past their wall deadline. Maximum work time was 430.06 ms. This workload cannot establish speedup against a different host or an all-decode workload.

[Linux callback samples](linux-callback.csv) came from the synthetic normal-priority worker. Compile `native/research/media_relay/linux_callback.cpp` with C++23, pthread and the native include directory. FIFO could not be granted on this host and the explicit FIFO test returned 77. Capture and render each missed two 5 ms deadlines. No physical device was used. Hardware and codec setup remain separate. High-rate calls reserve protection bandwidth while lower-rate calls can have no transmitted DRED data.

Hosted Apple trials retain 30 separate synthetic capture, encode, protection, sender, assembly, decode and poll traces. Missing IDs remain counted. Sender service and assembly intervals can overlap. The endpoint is native polling. Display scanout, platform callback scheduling and a real relay-only field trial remain unqualified. The P0 preview retains its UDP transport. The isolated DATAGRAM trials below do not authorize switching profiles or enabling MoQ.

The sender's 100 ms expiry counts time already consumed by capture and encode. The scheduler test exercises 60,000 grants with an active bulk floor. Separate sockets still lack a common bottleneck arbiter. The radio contract denies unsupported traffic. Run `bash native/research/bundles/check.sh` to exercise an isolated BPv7 integrity-block subset and bounded persistent retry with synthetic native D2b messages. The sparse transport fragments existing authenticated wires. It does not change the KEM, define a Braid wire format or promote a new session. Wi-Fi Aware fixtures have no shipping entitlement, network permission or physical trial.

### Independent four-worker run

The [isolated hosted job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53214672859/job/164791264330) built [499e72d](https://github.com/sathvikgajula/hybrid_messaging_system/tree/499e72d503815c78d4465c2e5c225161fa1992e2) on Ubuntu 24.04 with GCC 13.3, OpenSSL 3.5.10 and Opus 1.6.1. Its [recipe](https://github.com/sathvikgajula/hybrid_messaging_system/blob/802c0f42cfc5e4296c10e32dea932710f354e902/.github/workflows/notice-review.yml) verifies the source, codec notices and compiled DRED and Deep PLC flags. The runner reported four hardware threads. The fixture chose four workers. This test measures codec, protection, delivery and mixing work in one process. It has no microphone, remote relay, jitter buffer or display.

Each row covers 30 runs of 250 ticks at 50 slots. Each percentile column is the median of 30 per-run nearest-rank percentiles, in milliseconds. Max is the largest individual tick. The two full-decode trials measure work without a wall-clock schedule.

| Input and mode | p50 | p90 | p95 | p99 | Max | ≥12 ms | >20 ms | Late |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| [Local, active, paced](opus-active.txt) | 16.366 | 32.104 | 43.907 | 81.117 | 430.060 | 5,561 | 2,924 | 5,885 |
| [Hosted, active, paced](hosted-active.txt) | 4.633 | 6.403 | 6.559 | 7.762 | 10.121 | 0 | 0 | 0 |
| [Hosted, full, clean](hosted-full.txt) | 5.182 | 7.083 | 7.200 | 7.705 | 10.176 | 0 | 0 | — |
| [Hosted, full, 2% omission](hosted-full.txt) | 6.457 | 8.152 | 8.422 | 8.912 | 10.615 | 0 | 0 | — |

Run `node native/bench/2027-01-01-field/verify-voice.mjs` to compare both hosted file digests with the job output, verify delivery counts and reproduce the table. The hosted full trials decoded 1,500,000 and 1,470,000 deliveries respectively, with 30,000 concealments in the omission trial. Only the 7,500 paced hosted ticks establish arrival relative to the 20 ms schedule. Worker count, compiler and host load differ between machines. The measurements do not isolate the effect of any single change or guarantee a field deadline.

## Verification and admission

The [two-engine run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53207889025) produced the [mixed roster measurements](mixed.csv). Reproduce on Linux with `bash native/research/openmls/scale.sh`. Each size used two active endpoints and distinct key packages for remaining roster positions. Peak memory covers one process. The 1,000-leaf add and serialization interval was 14.417 s. Whole-host restart, full fan-out, repeated tails and final IANA assignment remain open. The [upstream issue](https://github.com/awslabs/mls-rs/issues/423) concerns WebCrypto, separate from this pinned AWS-LC trial. Suite 0x0021 remains isolated.

[State checks](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53209325273) use TLC 1.8.0, Apalache 0.63.0 and CBMC 6.11.0. TLC exhausted 30 outbox and 43 veto states. Both depth-12 checks and four expected reachability witnesses passed. The delivery model assumes an atomic receiver record and one immutable wire, with at most two submissions. The veto model starts at the last required approval and receipt and samples the 604,799 and 604,800 second boundary. It requires evidence after reboot and assumes serialized delivery of a valid veto. In the implementation the root or enrolled device can veto. No new guardian authority is granted. CBMC checks the same header routine as the SFrame parser, lengths 0 through 34 and all configuration bytes. These checks leave general implementation refinement, D2b computational composition, power-loss, secure deletion and physical clock trust open.

The [Merkle experiment](../../research/pq_zk_admission/merkle/README.md) authenticated scopes and survived a restart with duplicate-spend refusal. Joining labeled requests to openings linked all eight tokens. A batch path cannot establish blind issuance. Permissionless admission, the classical comparator in product builds, and unreviewed pairing schemes remain disabled.

## Desktop and packaging

The P0 preview displays independently pinned checkpoint status, including expired or unavailable evidence. The mailbox does not attest to directory freshness. Unexpected peer changes hold outbound activity pending verification. SQLCipher restart and native bridge tests passed locally. A local Chromium run exercised 20 screenshots, four viewport checks and keyboard focus. Qt remains used by private LAN packaging, screenshots and behavior tests. Neither real phone hardware nor a signed installer was exercised.

The locked reverse tree places debug_tree 0.4.0 only in the research interop graph through mls-rs std. Removing std would also change other required features. The Apple desktop graph excludes it. The private desktop collector distinguishes missing files from review candidates. No license approval follows from a matching declaration or a generic SPDX text. Distribution, external credentials and owner signing remain blocked.

## Transport and presentation follow-up

The local OpenSSL 3.5.10 transport tests observed group 0x0201 and signature scheme 0x0905 in the TLS and QUIC handshakes. They checked both 1,184 and 1,088 byte key shares, the encoded ML-DSA public key, 3,309 byte CertificateVerify signature and empty ML-DSA context. Both paths require the expected SPKI and reject early data. These are same-library results. See [the TLS test](../../tests/transport_test.cpp).

[Thirty independent trials](datagram.txt) exercised [the bounded Linux harness](../../research/media_relay/DATAGRAM.md). Each process negotiated a fresh QUIC connection and sent six paced packets, with two deliberately omitted. Audio sequence 2 arrived past a gap. Ciphertext parity restored a missing synthetic video packet before its SFrame authentication. The reference receiver returned four feedback datagrams in each trial. The setup fixes pair membership and packet positions. It cannot demonstrate adaptive probe convergence, operation against a remote relay or a field latency target.

The macOS host accepts only normalized geometry for the connected preview call. A per-call holder binds the main window, profile and call ID. The renderer retains at most one submitted and one replaceable pending NV12 frame per plane. It measures remote reassembly to Metal presentation and local capture to presentation separately, using the first 1,024 observations per plane. It never subtracts times from different machines. Synthetic calls, JPEG and unsupported hosts keep the canvas route. The headless Metal probe tests composition only. No new Tauri window capability is requested. Thirty synthetic trace runs terminate at polling and cannot qualify the new display route.

## Computational and implementation checks

[The five isolated jobs](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53211561523) passed on 2851469. [CryptoVerif 2.13](../../research/formal/cryptoverif/README.md) proved two setup correspondences and three message-key secrecy queries using the PQ library. The extraction assumptions, credential reuse, active compromise during recovery, AEAD, erasure and implementation refinement remain open. The wire specification now records the actual chain labels.

[The shared MLS parser](../../research/formal/rust-wire/) passed two 1,024-case property suites, three Miri tests and two Kani harnesses. Kani covered every 32-bit length header and all snapshots up to 32 bytes. CBMC checked fixed-width record arithmetic and 3-of-5 shard sizing at three chunk sizes through 4 GiB. [The next qualification run](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53212180849) also includes the 2,048-ID admission and acknowledgement predicates. A staged native replay retained 2,047 unknown IDs and reused only the one confirmed position. Neither a bounds proof nor a passing fixture measures process RSS or proves whole-host crash recovery.

The first protected run used an iOS 18.5 SDK for the Aware check and failed. The corrected job scopes Xcode 26.3 to that single check. Device discovery, platform permission flows and cross-device UDP delivery remain unverified.

## Transfer and presentation follow-up

The [first PR Linux job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53209815886/job/164781334030) passed on test merge 38ae73d. The local 4 GiB repair took 139.38 seconds and the interrupted loopback transfer took 195.30 seconds. Both recovered 4,294,967,296 bytes and matched the original SHA-256. GNU time reported 14,080 and 18,124 KiB respectively. The largest daemon sample was 17.72 MiB. These are process measurements, with no aggregate memory guarantee for the whole service. The new grader checks each reported value against 32 MiB and records the digest of the transfer log in the replay receipt. A null transfer field means the soak was skipped.

The [scoped iOS check](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53212312618/job/164783856096) passed. The first macOS run exposed late size changes in the enlarged RTL message list. The corrected UI passed 30 local RTL visibility checks over two themes. The latest Linux browser pass captured 20 screenshots, with no detected Axe violations or remote requests. These checks use synthetic fixtures.

The native macOS preview keeps one drawing frame and one replaceable pending frame per plane. A new frame no longer cancels work already inside the 150 ms budget. Two seconds of continuous submissions without a real presentation disable native presentation for that call. The existing preview canvas can then resume. A gap of at least one second resets the counter. The host tests cover timer boundaries and the UI transition. They leave GPU stalls, window occlusion and physical presentation to verify on Apple hardware. The hosted link check now requires an explicit archive path and DRED symbol in the linker map and rejects a dynamic Opus dependency.

## Encoder startup

An [earlier macOS test](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53213512132/job/164793954397) reported a first-frame age of 144.803 ms. The sender correctly expired it. VideoToolbox reported hardware acceleration and declined the zero-delay setting. The native encoder now drains one black NV12 picture before enabling capture and requires a fresh keyframe for the first real image. No primer bytes enter SFrame. The 100 ms expiry, 90 source observations and receive-rate thresholds are unchanged. Inspect encoder-startup.csv, encoder-startup.json and frame-timing.json together. The first two give setup cost and elapsed time from encoder startup through the first observed native poll. Neither endpoint establishes physical scanout.

The [post-change macOS job](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53216938927/job/164804917441) completed 30 trials, verified the link map and captured 20 browser screenshots. Its [synthetic timing summaries](apple-poll.json) distinguish setup from continuous delivery. Median setup was 136.775 ms. Encoder start through first native poll was 205.357 ms at the median and 261.188 ms at p95. Among the 30 within-run medians, capture through native poll was 33.207 ms at the median and 33.394 ms at p95. These statistics do not measure a physical display or two independently hosted peers. The iOS job on that revision never received a runner. Its cancellation disqualifies the run as a combined receipt.

The [offline worker](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53216938927/job/164798424668) on that revision passed all 90 tests. Both prepared images produced the same 102-file manifest, SHA-256 `c65dfe69366aca63f0d4b2564167e27fad8ae0e973b24d7ceae99cec8301e4f4`. A second check against the job log and the downloaded grade artifact independently reproduced those counts and digests.
