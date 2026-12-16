# Sealed V3 — Media Quality & Latency Acceptance Report

**Baseline Commit:** `61bf391673e3d02621ae5e885b52904e874616a1` · **Host:** Apple M1 (8 GiB RAM, macOS arm64, OpenSSL 3.5.10, Opus 1.6.1, Apple VideoToolbox) · **Scope:** Synthetic moving 720p NV12/BGRA + 48 kHz Opus on loopback & unit-tested loss/reorder/AIMD controls.

## 1. Measured Before vs. After (Same M1 Host, Release)

| Metric | Old Baseline (`320px CIContext JPEG + Base64 + 180 ms poll`) | Upgraded Pipeline (`VideoToolbox 720p30 H.264 + SFRG Binary IPC + Split Locks`) | Improvement |
|---|---|---|---|
| **Resolution** | `320×180` (0.058 MP) | `1280×720` (0.922 MP) | **16× pixels** |
| **Captured / Received FPS** | `10 fps` capture (`% 3` skip) / `5.56 fps` UI poll | **`29.42 fps`** end-to-end (`90/90` TX/RX, `82` binary RGBA updates in 3s) | **2.9×–5.3× FPS** |
| **Per-Frame Encode + Send Work** | `26.47 ms` JPEG encode + `0.43 ms` Base64/SFrame | **`1.81 ms` p50 / `3.23 ms` p95** (end-to-end frame loop) | **14.6× faster p50** |
| **On-Wire Video Bytes / Frame** | `13,562 B` (`320px` JPEG) | **`6,370.83 B`** (`720p` H.264 + SFrame) | **2.13× smaller wire** |
| **Audio Path** | Mutex `deque`, nearest-neighbor resample, arrival-order decode | Lock-free `SpscAudioRing<16384>`, continuous-phase linear resample, `20 ms` `JitterBuffer` + `decode_fec` + `decode_plc` | **Zero RT audio locks** |
| **IPC & Lock Contention** | `180 ms` JSON+Base64 under global `bridge->mu` & `AppState::bridge` | `33 ms` single-flight `tauri::ipc::Response` `SFRG` binary RGBA (zero `bridge->mu` lock) | **Zero Base64/JSON/lock stall** |
| **Decrypt Failures** | `0` | `0` (`90` video + `45` audio) | Preserved |

## 2. Exact Commands & Verification Status

- **Baseline Benchmark (`scratch/media_baseline/baseline_bench.mm`):**
  - `BASELINE_OLD_JPEG_320PX`: `cam_ticks=60 encoded=20 rx_frames=20 avg_jpeg_bytes=13562.35 avg_enc_ms=26.47`
  - `BASELINE_VIDEOTOOLBOX_720P30_NV12`: `frames=60 avg_h264_bytes=7141.27 total_ms=171.08 avg_frame_ms=2.85 max_fps=350.72`
- **Acceptance Suite (`./build/v3-work/sealed-media-quality-test`, CTest `media-quality-acceptance`):**
  - `bench vt_h264_720p30_sframe_loopback`: `tx_video=90 rx_video=90 binary_rgba_updates=82 rx_fps=29.42 tx_audio=45 rx_audio=45 bob_playout=45 work_p50_ms=1.81 work_p95_ms=3.23 avg_wire_bytes_per_video_frame=6370.83 decrypt_failures=0` — **PASS**
  - Opus `decode_fec` & `decode_plc` recovery — **PASS**
  - `LossTolerantFrameAssembler` out-of-order H.264 reassembly + incomplete-frame cleanup — **PASS**
  - `AimdRateController` (`5%` loss back-off to `15 fps` floor, clean recovery to `30 fps`) — **PASS**
  - `30`-cycle rapid `NativeCallSession` start/stop teardown + post-stop `poll_binary_frames` empty — **PASS**
- **Note on Physical Multi-Host & Consented Camera Calls:** Two-host physical LAN and live macOS camera/mic calls depend on separate physical hosts and interactive OS TCC consent; loopback/synthetic results are reported strictly as such.
