# Sealed V3 — Transport QoS, Traffic Classes & Off-Grid Link Policy

## 1. Strict Traffic Classes & Bounded Fairness

| Priority Class | Traffic Type | Transport Path | Framing / MTU | Congestion & Fairness Rule |
|---|---|---|---|---|
| **P0 (Highest)** | Authenticated owner vetoes, signed security alerts, `RREC1` receipts | Meshtastic serial/BLE (`mesh_reliable.hpp`) or pure-PQ H2/H3 | `192 B` LoRa MTU (`155 B`/frag) or H2 stream | **Preempts all lower classes**; bounded retry queue; never blocked by video or bulk shards |
| **P1 (Real-Time Voice)** | 48 kHz Opus (`20 ms`) + encrypted receiver feedback (`kAudioFlagFeedback`) | Pinned private LAN / SFU UDP (`RFC 9605` SFrame `0x0005`) | `~80–130 B` / `20 ms` | Isolated `audio_tx_mu_`; **never blocked by video bursts**; `JitterBuffer` + LBRR FEC + PLC |
| **P2 (Interactive Video)** | VideoToolbox H.264 Annex-B (or JPEG fallback) | Pinned private LAN / SFU UDP (`RFC 9605` SFrame `0x0005`) | `<= 1150 B` payload (`17 B` header, RFC 8899 no-IP-frag) | Micro-paced fragment send (`<= 800 µs` spacing); `AimdRateController` (`200–2000 kbps`, `15–30 fps`) |
| **P3 (Messaging & Signaling)** | D2b text messages, `SCALL1` call setup/hangup, key updates | Pure-PQ TLS 1.3 (`MLKEM768`+`mldsa65`) over HTTP/2 (`nghttp2`) / HTTP/3 (`nghttp3`) | Streamed | Atomic SQLCipher `(ratchet, wire_blob)` persistence; SPKI-pinned |
| **P4 (Bulk & Background)** | Encrypted file transfers (`256 MiB`–`4 GiB`), 2-of-5 shards, PIR hints | Pure-PQ H2/H3 streams | `64 KiB`–`256 KiB` chunks | Bounded memory (`~7 MiB` RSS); yields CPU/bandwidth to P0–P2 |

## 2. Profile & Network Policy Invariants

- **Zero Public Internet Reliance:** No public STUN, TURN, DNS, or commercial push/relay fallback in `P0`/`P1`/`P2`.
- **Private Preview vs. Relay-Only Media Gate:** Direct pinned private LAN UDP (`preview_lan::route`) is restricted to isolated preview; multi-party / production Media Gate requires relay-only SFrame SFU holding **zero content keys**.
- **LoRa Radio Boundary:** Meshtastic control plane is strictly reserved for sparse P0 control/vetoes/receipts (never audio/video).
