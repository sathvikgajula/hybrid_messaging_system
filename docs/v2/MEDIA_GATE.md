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
3. **Multi-process loopback encrypted SFU relay & fan-out benchmark (`native/research/media_relay/media_relay_test.cpp`, CTest `research-media-sfu-relay`)**:
   - Spawns an independent SFU OS process on `127.0.0.1` UDP holding **zero media keys** and an independent Receiver OS process running an ordered playout `JitterBuffer`.
   - Exercises call lifecycle (`JOIN -> ACTIVE -> REKEY_EPOCH (KeyId 1 -> 2) -> LEAVE`), simulated packet loss and out-of-order delivery, SFU per-participant queue/frame caps, tampered & replayed UDP datagram rejection across real OS sockets (`in=42, out=38, sfu_drops=4, rx_ok=36, auth_rej=2, ep1=18, ep2=18, jb_played=35, jb_lost=4`), and passes under Debug ASan/UBSan.

### Loopback multi-party fan-out measurements (`native/bench/v2-12-media-relay-macos-arm64.csv`)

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
| Multi-process loopback relay-only SFU (zero keys), `JitterBuffer`, rekey, loss/reorder/tamper/replay, 2/6/25/50 fan-out | Verified (`research-media-sfu-relay`, loopback synthetic frames only) |
| Real audio/video codecs (Opus/AV1/VP9), libwebrtc / RTP-over-QUIC / ICE/TURN transport | **Not integrated** |
| PQ session- or MLS-derived `base_key` (non-synthetic call keying) | **Blocked on Gates D and G** |
| WAN/lossy-network multi-party calls and mobile battery/thermal impact | **Unmeasured / open** |
| Individual sender authentication beyond shared media secrets | RFC 9605 limit acknowledged; unresolved for release |

SFrame alone does not establish individual sender authentication against other holders of media secrets. No classical DTLS-SRTP-only path is advertised as PQ.

Keep [V2-12](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) and [COR-47](https://github.com/sathvikgajula/hybrid_messaging_system/issues/47) open until applicable acceptance is met.
