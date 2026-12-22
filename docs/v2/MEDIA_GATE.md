# Media gate (V2-12) — SFrame interoperability and isolated SFU relay

Target: [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html) SFrame with cipher suite **`AES_256_GCM_SHA512_128` (`0x0005`)**, relay-only SFU forwarding (zero media decryption keys on the relay), and call keys derived from an authenticated pure-PQ session or MLS epoch. **Operational media calls remain blocked** until Gates D/G supply reviewed PQ key establishment and real media codecs/transport are integrated.

## Candidate maintained implementation

| Candidate | License / Crypto | Finding |
|---|---|---|
| [cisco/sframe](https://github.com/cisco/sframe) pinned at `6a37f061f4eda0c6594c91ecf99b5ff498c8c124` | **BSD-2-Clause** (with MIT `gsl-lite` only for C++17; C++23 uses `std::span`), **OpenSSL 3** backend (`-DCRYPTO=OPENSSL_3`, zero BoringSSL) | **Preferred maintained production candidate.** Supports RFC 9605 `CipherSuite::AES_GCM_256_SHA512` (`0x0005`) and RFC 10079 `sframe::MLSContext` epoch derivation (`add_epoch`, `purge_before`). Verified locally in C++23 against OpenSSL 3.6.2 (Release + Debug ASan/UBSan). |
| Binutils `libsframe` | GPL | Unrelated stack-frame format — not media SFrame. |
| Homegrown AEAD wrapping | — | Rejected as production media stack. |

## Verified isolated research artifacts (`-DSEALED_RESEARCH_MEDIA=ON`, `OFF` by default in product builds)

1. **Bidirectional `cisco/sframe` interoperability (`native/research/media_relay/cisco_sframe_interop_test.cpp`, optional `-DSEALED_CISCO_SFRAME_DIR=...`, CTest `research-media-cisco-sframe-interop`)**:
   - Built against pinned `cisco/sframe` `6a37f061f4eda0c6594c91ecf99b5ff498c8c124` on OpenSSL 3.6.2 (C++23 `std::span` ABI) under both Release and Debug ASan/UBSan.
   - Verified **exact byte-for-byte ciphertext equality** and bidirectional protect/unprotect between `sframe::Context(AES_GCM_256_SHA512)` and `sealed::media::Context` across compact (`KeyId = 3`) and multi-byte (`KeyId = 0x123456`) headers over 32 frames, plus tamper rejection.
   - Verified `sframe::MLSContext` epoch-1 derivation/protect/unprotect, epoch-2 advance, and `purge_before(2)` rejection of prior-epoch frames.
2. **Hardened `sealed::media` research harness (`research-media-sframe` CTest)**:
   - Cross-checked against independent Python RFC 9605 Section 4.4.2 derivation/framing.
   - Verified overflow-safe O(1)-jump replay window (near `UINT64_MAX`), per-key frame limits, sender ratchet, key cleansing, and bounded opaque SFU accounting.
3. **Loopback fixture** in [media_relay_test.cpp](../../native/research/media_relay/media_relay_test.cpp). The acceptance contract below supersedes the previous receipt counter.

### Receiver verification

The Unix fixture binds only IPv4 loopback. A separate relay process starts before generation of the test keys. Its input is a bound UDP socket. It forwards opaque datagrams only to joined source ports, with a maximum of 49 subscribers. Commands and statistics are local test controls. Port checks catch misrouting in the fixture. They do not authenticate a remote peer. No production code, user keys, new cryptographic construction, public address or signaling service participates.

- **Fault trial.** An independent receiver process gets its ephemeral fixture key through an anonymous pipe after the relay starts. The old key file and recursive cleanup of the caller's work directory are gone. The receiver checks two key IDs across 40 synthetic frames. The relay reverses pairs after dropping every tenth input. Two extra inputs test replay and altered data. The altered copy arrives before the original with the same counter. Expected totals are 42 in, 38 forwarded, 18 valid in each epoch, 2 distinct rejections and 4 missing source IDs (7, 17, 27, 37). Playout starts at known ID zero. The previous buffer initialized at the first arrival, ID one, and played only 35 frames. The new assertion requires all 36 in order.
- **Replication trial.** One sender and 1, 5, 24 or 49 separate receiver sockets share the driver process. Each receiver has its own SFrame context and replay state. Membership acknowledgements bracket the measured interval. The sender uses two fresh test keys for 25 frames each. Every receiver must verify the relay address and port, envelope, SFrame authentication, key ID, counter, payload equality and exact count. A missing datagram at the one-second receive timeout, extra delivery ahead of the leave acknowledgement, send error, wrong totals or child failure fails the run. Expected verified totals are 50, 250, 1,200 and 2,450. A failed run cannot count as a zero-loss sample.
- **Measurements.** Each of 50 unpaced batches starts before encryption and ends after the final receiver verifies the frame. The first socket rotates each batch. Report nearest-rank p50, p95 and maximum in milliseconds. Wall time includes generating the payloads. Byte totals include the one-byte fixture envelope and SFrame overhead, excluding IP, UDP headers and control messages. Each platform's Release job prints and archives five trials as `media-relay-1.csv` through `media-relay-5.csv`. Use only successful jobs for the matching revision. The Linux sanitizer run checks behavior separately.

Reproduce in a configured Unix build with `SEALED_RESEARCH_MEDIA=ON` and testing enabled.

```sh
cmake --build build/native --target sealed-media-relay-test
ctest --test-dir build/native -R '^research-media-(relay-verifier|sfu-relay)$' --no-tests=error -V
cat build/native/media-relay.csv
```

`research-media-relay-verifier` exercises the receiver checks without sockets. The full UDP test is separate and mandatory on supported CI hosts. CI also passes a populated directory via the old `--work-dir` option and checks that its sentinel survives. Only the explicit `--csv` file is written by the benchmark.

[RFC 9605 §§7.2–7.4](https://www.rfc-editor.org/rfc/rfc9605.html#section-7.2) distinguishes media integrity, sender authentication, key management and replay. A shared key cannot establish individual sender identity. This fixture measures replication. [RFC 7667 §3.7](https://www.rfc-editor.org/rfc/rfc7667.html#section-3.7) describes selective forwarding. [RFC 8868 §3](https://www.rfc-editor.org/rfc/rfc8868.html#section-3) separates rate, goodput, loss and delay. These batch times include sequential processing and do not measure network RTT, capacity, physical presentation or a sustained multi-sender call. A key switch in preconfigured contexts provides no evidence of member exclusion. Independent endpoints, enforced network isolation, reviewed session keying, sender limits, adverse links and physical A/V remain open under #80.

### Three isolated Linux network namespaces

The optional Linux [driver](../../deploy/controlled/media_relay_netns.sh) creates a sender namespace, a two-interface relay namespace and a receiver namespace. Each endpoint has a private /30 link to the relay. No interface is bridged to the host. The driver checks the absence of default routes, positive routes to the adjacent interfaces and an explicit network-unreachable result in both peer directions. It disables IPv4 forwarding inside the disposable relay namespace. The three [fixture processes](../../native/research/media_relay/isolated_test.cpp) run without root privileges. This checks the configured IP topology while the local kernel and test driver are trusted. The namespaces share a host and are not mutually distrustful machines.

The relay starts before the test pipe exists. A separate anonymous pipe provisions synthetic keys to the receiver outside the measured UDP path. No media or timing responses travel on this pipe. The sender, relay and receiver use fixed private source addresses and ports. The receiver process uses the [same checks](../../native/research/media_relay/fixture.hpp) on one socket per subscription. A separate context with only the first key must accept the first 25 frames and reject all 25 after the change. This checks key availability only. A real membership or removal protocol remains outside this test.

Each size has 50 unpaced batches. The sender times protection through the return of a test barrier after all receiver checks. The barrier is an unauthenticated one-byte test signal routed through the relay. The measurement includes the return path and differs from the loopback figures. After each tier a separate end marker must be next on all 49 sockets, including inactive sockets. The driver reconciles the three processes' media byte counts, copies and verified totals. Control signals are excluded from byte counts. All receivers are in a single process. Only one source publishes. The four counts describe socket replication and do not establish simultaneous conference capacity, optical latency, or physical network independence.

The Linux workflow builds `sealed-isolated-relay-test` under the same research flag, then runs `sudo bash deploy/controlled/media_relay_netns.sh "$PWD/build/native/sealed-isolated-relay-test"` on its disposable runner. Setup requires Linux network namespaces, iproute2, setpriv and the ability to create veth pairs. See `media-netns.log` in the matching Linux CI artifact. The driver removes only the namespaces it created.

### Historical receipt counts (`native/bench/v2-12-media-relay-macos-arm64.csv`)

Only the first receiver decrypted and checked length in this historical run. Other counts reflect receipt of media-tagged datagrams. The old test could succeed despite missing deliveries. Preserve these timing samples for provenance only. The new batch times include every receiver's verification.

Measured on Apple M1 (macOS 15.5 arm64, Release, OpenSSL 3.6.2), 50 synthetic 1,200-byte encrypted SFrame payloads per run over real `127.0.0.1` UDP sockets through the key-less SFU process (synthetic ephemeral keys; **not** WAN/cellular or real audio/video codecs):

| Participants | Frames sent | Frame bytes | Fan-out deliveries | Wall time (ms) | Per-frame p50 (ms) | Per-frame p95 (ms) | Drop % |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 2 | 50 | 1200 | 50 | 10.09 | 0.131 | 0.504 | 0.00% |
| 6 | 50 | 1200 | 250 | 7.54 | 0.136 | 0.261 | 0.00% |
| 25 | 50 | 1200 | 1200 | 7.83 | 0.154 | 0.171 | 0.00% |
| 50 | 50 | 1200 | 2450 | 20.30 | 0.356 | 0.777 | 0.00% |

## Distinctions (mandatory honesty)

| Layer | Status |
|---|---|
| SFrame `0x0005` primitive encrypt/decrypt + RFC 9605 vectors | Verified (`research-media-sframe`) |
| Bidirectional byte-for-byte interop with maintained `cisco/sframe` (`6a37f061`) + `MLSContext` | Verified locally (Release + ASan/UBSan, optional `-DSEALED_CISCO_SFRAME_DIR`) |
| Loopback fault injection and authenticated replication | Research fixture only. See the two CTests above and their revision-specific results. |
| Real audio/video and network transport | P0 has a separate [Mac media path](../v3/VIDEO_EVIDENCE_2026-12-21.md). This fixture uses synthetic bytes. |
| PQ session- or MLS-derived `base_key` (non-synthetic call keying) | **Blocked on Gates D and G** |
| WAN/lossy-network multi-party calls and mobile battery/thermal impact | **Unmeasured / open** |
| Individual sender authentication beyond shared media secrets | RFC 9605 limit acknowledged; unresolved for release |

SFrame alone does not establish individual sender authentication against other holders of media secrets. No classical DTLS-SRTP-only path is advertised as PQ.

Keep [V2-12](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) open. It inherits the [retired COR-47 obligations](../LEGACY_RETIREMENT.md).
