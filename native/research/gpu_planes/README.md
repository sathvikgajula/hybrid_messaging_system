# Native codec boundaries and live datagrams

These are uninstalled RES components. They request no Tauri permission and install no dependency in the application. A surface must come from native code. The two desktop adapters require an application-owned surface and capture producer. The product still lacks the corresponding Windows and Wayland hosts. Existing macOS and Android controls remain separate.

## Measured Linux path

The [trace](avc.trace) covers 30 independent TLS and QUIC connections on IPv4 loopback. Each run measured 30 low-entropy synthetic 320×240 frames at 30 fps with three IDRs, 27 inter pictures, no audio and no bulk. Both codecs were software OpenH264 through GStreamer 1.26.2. The clock starts on the raw source pad. The next three cumulative stamps in microseconds mark encoded sample pickup, authenticated decoder submission and decoded picture pickup. Output timestamps, black and white luma markers and duplicate rejection are checked. No surface presentation or camera is measured.

| Component, µs | Median | p90 | p95 | p99 | Maximum |
|---|---:|---:|---:|---:|---:|
| Capture to encoded | 728 | 2,703 | 5,748 | 47,082 | 70,808 |
| Protection, pacing, transport, feedback, repair and receiver | 1,665 | 4,767 | 20,491 | 27,395 | 73,545 |
| Decoder | 488 | 2,194 | 4,429 | 23,980 | 44,765 |
| Total | 3,107 | 16,639 | 28,452 | 70,106 | 115,021 |

The single-threaded prototype expired in trial five. An intermediate concurrent version passed 24/30 runs. One UDP timeout, two expired admissions and three delivery checks failed. In the recorded run decoder consumption is independent, pending compressed input uses the six-frame receive bound and spare-rate probing accounts for actual bytes including parity in the trailing sender window. Host load also varied. The 100 ms deadline is for sender handoff. Total time can exceed it.

Each picture fits one protected datagram. A fresh SCReAMv2 reference instance, the shared DRR/EDF scheduler and ngtcp2 gate each send. A scheduled erasure consumes a real QUIC send grant and the test suppresses the resulting packet before UDP. Every second picture needs the paired parity datagram for recovery. The sender uses the original capture cutoff and reserves probe headroom without raising the video source rate. One length field allows unequal protected sizes. Restored bytes are accepted only by SFrame. Across 1,350 grants, 450 suppressed packets were reconstructed, 900 pictures decoded and 900 duplicate deliveries refused. No 0-RTT or stream payload. The pair map, loss schedule and feedback correspondence are test coordinates. General loss, long sessions, encoder adaptation, coexisting traffic and independent endpoints remain open.

### Reproduction

Use the [pinned transport archives](../media_relay/DATAGRAM.md), the matching POSIX Release build, libopus 1.6.1, GStreamer 1.24+ development files for app, video and Wayland, and the OpenH264 and H.264 parser plugins. Run on a disposable test host. A nonzero exit invalidates the run.

```sh
set -eu
p=native/research/gpu_planes
bash "$p/check.sh" linux "$PWD/build/native" "$PWD/build/opus-install"
bash native/research/media_relay/datagram.sh "$NGTCP2_ARCHIVE" build/native build/opus-install "$SCREAM_ARCHIVE" --avc > run.log
grep -E '^(avc_us,|avc_datagrams=|software=OpenH264 )' run.log > run.trace
node "$p/verify_trace.mjs" run.trace
node "$p/verify_trace.mjs" "$p/avc.trace" | cmp - "$p/summary.json"
```

## Platform limits

* Linux accepts NV12 VA surfaces, requests hardware AVC with zero B-frames, and routes VA decode through DMA-BUF export to the borrowed Wayland surface. The test host had no DRM render node and did not register vah264enc. The Linux adapter compiled. Graph construction alone never counts as GPU execution.
* Windows uses D3D11 memory and a D3D-aware Media Foundation AVC encoder with zero B-frames. The D3D11 decoder and conversion feed a same-device BGRA texture into a DXGI flip chain and DirectComposition. This requires a GPU copy into the backbuffer. No raw CPU mapping is used by the adapter. The independent [composition unit](composition.hpp) cross-linked with MinGW-w64 GCC 14 via `CXX=x86_64-w64-mingw32-g++-posix bash native/research/gpu_planes/check.sh win-cross`. Windows GStreamer compilation, a live window and adapter affinity still need native testing.
* The iOS 17.4+ compilation target uses the Apple NV12 VideoToolbox path and requires hardware reports, low latency, no reordering and a Metal-compatible pixel buffer. The display callback uses drawable presentation time. The test host owns the layer. The iOS 16 application deployment minimum, permissions and mobile ABI stay unchanged. No device trial is claimed.
* The [Android test APK](../../mobile/android/app/src/androidTest/java/app/sealed/mobile/AvcSurfaceTrial.java) delivered six timestamped EGL/AVC/SurfaceTexture markers on the [API 35 emulator](https://github.com/sathvikgajula/hybrid_messaging_system/actions/runs/53341280281/job/165195270418). The encoder was c2.android.avc.encoder and the decoder c2.goldfish.h264.decoder. Goldfish's hardware label is a virtual-device capability.

No listed component establishes physical zero-copy parity, production transport readiness, an owner Mac deadline pass, licensing clearance or authority to remove Qt.
