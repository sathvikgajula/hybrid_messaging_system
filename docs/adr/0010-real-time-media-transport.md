# ADR 0010 — Real-Time Media, Transport QoS & Congestion Control Architecture

- **Status:** P0 private preview. [ADR 0011](0011-preview-boundaries.md) qualifies the measurements and deployment scope. P1 remains a separate Linux text terminal. Production Media is closed.
- **Date:** 2026-12-16
- **Commit Baseline:** `61bf391673e3d02621ae5e885b52904e874616a1`

## 1. Context & Measured Bottlenecks

Independent source audit and M1 baseline profiling (`media_native_mac.mm`, `call_session.hpp`, `preview_lan.hpp`, `CallsWorkspace.tsx`, `main.rs`, `sealed_desktop_bridge.cpp`) established why earlier video calls were laggy:
1. **320px JPEG + 2/3 Frame Skip:** `SealedCallCameraDelegate` dropped 2 of every 3 camera frames (`~10 fps`), converted BGRA→RGB via `CIContext`, and JPEG-encoded at `0.58` quality (`26.47 ms/frame` CPU on M1, `13,562 B/frame` at 320px), while inverting the X-axis on remote-bound frames.
2. **180 ms Base64/JSON Polling under Global Bridge Lock:** `CallsWorkspace.tsx` polled `call_poll_media` every `180 ms` (`~5.56 fps` max), acquiring `AppState::bridge` (`std::mutex`) and `bridge->mu` while encoding/copying Base64 strings inside JSON.
3. **Cross-Track Lock Contention & Unpaced Bursts:** `NativeCallSession` held a single `tx_mu_` across audio TX, video TX fragment bursts, and RX `decrypt_packet()`, and used a synthetic `video_ts_ms_ += 100` clock.
4. **Audio Callback & Jitter Handling:** `NativeCallHardware::start_audio` performed nearest-neighbor resampling and `std::vector::erase()` inside a mutex, `AVAudioSourceNode` locked `playout_mu` on the CoreAudio real-time thread, and `recv_loop` decoded Opus in arrival order without integrating `JitterBuffer` or `OpusCodec::decode_fec`/`decode_plc`.
5. **Brittle Frame Reassembly:** `JpegReceiver` dropped an entire frame on any out-of-order fragment.

## 2. Transport Selection Evaluation (Private LAN / Self-Hosted SFU)

| Option | Auth / PQ Posture | Dependency & Complexity | Datagram / Congestion | Decision |
|---|---|---|---|---|
| **A. Native POSIX UDP + RFC 9605 SFrame `0x0005` + AIMD/Pacing** | Private D2b preview signaling and SFrame keys. No MLS activation. | Zero new external media dependencies; small C++23 core | Bounded clear fragment `1150 B` before headers, micro-paced fragments, encrypted `kAudioFlagFeedback` AIMD (`200–2000 kbps`) | **Selected for P0 direct LAN preview only** |
| **B. `libwebrtc` / `libdatachannel`** | DTLS-SRTP / ICE defaults to classical ECDHE/ECDSA unless deeply patched | Hundreds of MBs / large C++ build surface | Built-in GCC / TWCC / NetEq | **Deferred** (retain NetEq/GCC semantics as comparative design reference) |
| **C. OpenSSL 3.5.10 QUIC DATAGRAM (RFC 9221)** | Pure-PQ TLS 1.3 (`MLKEM768` + `mldsa65`) | Verified in `/tmp/sealed-ossl-3510/include/openssl/ssl.h`: OpenSSL 3.5.10 exposes QUIC streams (`quic.hpp`), **not** RFC 9221 `SSL_write_dgram` | Requires `ngtcp2` or future OpenSSL | **Deferred** (use OpenSSL QUIC / HTTP/2 & HTTP/3 for reliable signaling, files, receipts, and vetoes) |

## 3. Architectural Decisions

1. **Hardware VideoToolbox H.264 (macOS) + Native NV12 Capture:** `VideoToolboxH264Encoder` & `VideoToolboxH264Decoder` (`vt_h264_mac.hpp`) encode native `1280×720` NV12 frames (`RealTime=true`, `AllowFrameReordering=false`, `MaxFrameDelayCount=0`, Annex-B `[SPS][PPS][IDR/Slice]`), retaining JPEG (`0x00`) as an explicit cross-platform fallback. Remote video is never selfie-mirrored; local PiP mirrors locally in CSS (`-scale-x-100`).
2. **Non-Blocking Binary IPC (`SFRG` via `tauri::ipc::Response`):** `sealed_bridge_poll_video_frame` reads the latest `std::weak_ptr<NativeCallSession>` slot under `media_slot_mu` without acquiring `bridge->mu` or `AppState::bridge`, delivering raw RGBA pixels to React `<canvas>` on a 33 ms single-flight polling target. The loop cannot guarantee presentation cadence.
3. **Lock-Free Audio Ring & Playout Clock:** `SpscAudioRing<16384>` removes mutexes from CoreAudio's RT render block; continuous-phase linear interpolation replaces nearest-neighbor resampling; `NativeCallSession` splits SFrame into independent `sframe_audio_` and `sframe_video_` contexts (`audio_tx_mu_`, `video_tx_mu_`, `audio_rx_mu_`, `video_rx_mu_`) and runs a dedicated `20 ms` playout thread integrating `JitterBuffer`, `OpusCodec::decode_fec`, and `OpusCodec::decode_plc`.
4. **Loss-Tolerant Reassembly, Micro-Pacing & Instant Local Teardown:** `LossTolerantFrameAssembler` handles reordered fragments using `kVideoFlagStartOfFrame` (`0x08`) + `kVideoFlagEndOfFrame` (`0x02`), `AimdRateController` adapts bitrate/FPS from encrypted receiver feedback, and `call_hangup`/`call_decline` tear down local capture, hardware, and keys **before** attempting network signaling.

## 4. Security Boundaries Preserved

- RFC 9605 SFrame `0x0005` (`AES_256_GCM_SHA512_128`) remains mandatory; SFU relays forward opaque ciphertexts only (zero content keys).
- Production `Gate Media`, `Gate D`, `Gate G`, `Permissionless`, and `P2` remain **CLOSED** pending independent external review and physical hardware qualification.
- Never claim `WKWebView` / `<canvas>` rendering is `P2`-safe; strict `P2` hardware scanout remains isolated.
