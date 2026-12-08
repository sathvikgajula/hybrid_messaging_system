# Media gate (V2-12) — SFrame research harness

Target: [RFC 9605](https://www.rfc-editor.org/rfc/rfc9605.html) SFrame with cipher suite **`AES_256_GCM_SHA512_128` (0x0005)**, relay-only SFU forwarding, and call keys derived from an authenticated pure-PQ session or MLS epoch. Operational media activation remains blocked until gates D/G supply reviewed key establishment.

## Candidate maintained implementation

| Candidate | Finding |
|---|---|
| [cisco/sframe](https://github.com/cisco/sframe) | C++ RFC 9605 implementation; **BSD-2-Clause**; OpenSSL-backed; actively pushed (2026). Preferred pin for production media crypto once packaging, vectors and CI isolation are reviewed. |
| Binutils `libsframe` | Unrelated stack-frame format — not media SFrame. |
| Homegrown AEAD wrapping | Rejected as production media stack. |

This package ships an opt-in **research harness** (`SEALED_RESEARCH_MEDIA`, `OFF` by default in product builds) that implements RFC 9605 `AES_256_GCM_SHA512_128` (`0x0005`) derivation, compact header, encrypt/decrypt, ephemeral per-call/per-epoch counter limits, overflow-safe O(1)-jump receiver replay window, sender ratchet, key cleansing, and a frame- and byte-bounded opaque SFU forwarder on top of OpenSSL AES-256-GCM. Derivation and framing are cross-checked against an independent Python RFC 9605 Section 4.4.2 implementation in `research-media-sframe`. It is **not** a `cisco/sframe` pin and **not** an operational call media stack.

## Distinctions (mandatory honesty)

| Layer | Status in this package |
|---|---|
| SFrame primitive encrypt/decrypt with synthetic `base_key` | Exercised (`research-media-sframe` CTest) |
| Opaque ciphertext forwarding through untrusted SFU stub | Exercised |
| Codec / libwebrtc / RTP-over-QUIC path | Not integrated |
| PQ session- or MLS-derived `base_key` | Blocked on gates D/G |
| Real multi-party calls, bitrate/latency matrix at 2/6/25/50 | Outstanding |
| Individual sender authentication beyond shared media secrets | RFC limit acknowledged; unresolved for release |

SFrame alone does not establish individual sender authentication against other holders of media secrets. No classical DTLS-SRTP-only path is advertised as PQ.

Keep [V2-12](https://github.com/sathvikgajula/hybrid_messaging_system/issues/80) and [COR-47](https://github.com/sathvikgajula/hybrid_messaging_system/issues/47) open until applicable acceptance is met.
