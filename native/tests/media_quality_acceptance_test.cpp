// Sealed V3 — Synthetic codec, UDP, IPC and lifecycle acceptance
//
// Verifies:
//   1. Opus 48 kHz FEC requests and PLC output lengths.
//   2. LossTolerantFrameAssembler out-of-order fragment assembly + incomplete-frame cleanup.
//   3. AimdRateController bounded adaptation under >3% loss / >55 ms jitter and recovery.
//   4. NativeCallSession (macOS VideoToolbox 720p30 H.264 + Opus 48 kHz +
//      SFrame AES-256-GCM + paced UDP + SFRG binary RGBA IPC poll), measuring receiver FPS,
//      sender workload, distinct IPC updates and combined datagram bytes.
//   5. 100-cycle lifecycle teardown (post-stop binary frame checks).

#include "call_session.hpp"
#include "simulated_audio_sink.hpp"
#include "sealed/crypto.hpp"
#include "sealed/media_call.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <mutex>
#include <thread>
#include <vector>

#if defined(__APPLE__)
#include "vt_h264_mac.hpp"
#include "audio_tick_clock.hpp"
#include <CoreVideo/CoreVideo.h>
#endif

using Clock = std::chrono::steady_clock;
using namespace sealed::media_call;
using namespace sealed::bridge_call;

namespace {

void check(bool cond, const char* msg) {
  if (!cond) throw std::runtime_error(std::string("FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

#if defined(__APPLE__)
void wait_tick(const MediaDeadline& timer, Clock::time_point deadline) {
  if (timer.wait_until(deadline) != MediaDeadline::Result::due)
    throw std::runtime_error("media timer unavailable");
}

CVPixelBufferRef make_synthetic_nv12_720p(int idx, int bits = 8) {
  CVPixelBufferRef pb = nullptr;
  if (CVPixelBufferCreate(kCFAllocatorDefault, 1280, 720,
                          kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
                          nullptr, &pb) != kCVReturnSuccess || !pb) {
    return nullptr;
  }
  CVPixelBufferLockBaseAddress(pb, 0);
  auto* y_plane = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 0));
  const std::size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
  auto* uv_plane = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 1));
  const std::size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
  const int bar_x = (idx * 19) % 1120;
  for (int y = 0; y < 720; ++y) {
    auto* row = y_plane + y * y_stride;
    for (int x = 0; x < 1280; ++x) {
      const bool in_bar = (x >= bar_x && x < bar_x + 160 && y >= 160 && y < 560);
      row[x] = in_bar ? 215 : static_cast<std::uint8_t>(32 + ((x + y + idx * 5) & 0x7F));
    }
  }
  for (int y = 0; y < 360; ++y) {
    auto* row = uv_plane + y * uv_stride;
    for (int x = 0; x < 640; ++x) {
      row[x * 2 + 0] = static_cast<std::uint8_t>(100 + ((x + idx) & 0x3F));
      row[x * 2 + 1] = static_cast<std::uint8_t>(130 + ((y + idx) & 0x3F));
    }
  }
  // A high-contrast source ID survives lossy H.264. Sampling the decoded
  // blocks avoids inferring a capture index from a receiver-side counter.
  for (int y = 0; y < 32; ++y) {
    for (int x = 0; x < bits * 32; ++x)
      y_plane[y * y_stride + x] = (idx & (1 << (x / 32))) ? 230 : 20;
  }
  for (int y = 0; y < 16; ++y) std::memset(uv_plane + y * uv_stride, 128, bits * 32);
  CVPixelBufferUnlockBaseAddress(pb, 0);
  return pb;
}

unsigned source_id(const std::uint8_t* rgba, unsigned bits = 8) {
  unsigned id = 0;
  for (unsigned bit = 0; bit < bits; ++bit)
    if (rgba[4 * (16 * 1280 + 16 + 32 * bit) + 1] > 128) id |= 1U << bit;
  return id;
}

// Compare waits on the same host, outside the scored media window.
void wait_control() {
  (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
  MediaDeadline timer;
  for (bool precise : {false, true}) {
    std::array<double, 90> lag{};
    int no_wait = 0;
    const auto origin = Clock::now();
    for (int i = 1; i <= 90; ++i) {
      auto target = origin + std::chrono::microseconds(i * 1000000LL / 30);
      if (Clock::now() >= target) ++no_wait;
      else if (precise) wait_tick(timer, target);
      else std::this_thread::sleep_until(target);
      lag[i-1] = std::chrono::duration<double, std::milli>(Clock::now() - target).count();
    }
    std::sort(lag.begin(), lag.end());
    std::cout << "bench vt_h264_wait: kqueue=" << precise << " hz=30 slots=90 no_wait="
              << no_wait << " median_ms=" << lag[44] << " p95_ms=" << lag[85]
              << " max_ms=" << lag.back() << '\n';
  }
}

void clock_and_pixels() {
  using namespace std::chrono_literals;
  using namespace sealed::bridge_media;
  MediaDeadline timer;
  auto due = Clock::now() + 5ms;
  check(timer.wait_until(due) == MediaDeadline::Result::due && Clock::now() >= due,
        "media timer never returns due before deadline");
  timer.interrupt();
  check(timer.wait_until(Clock::now() + 1s) == MediaDeadline::Result::interrupted,
        "stop before timer blocks");
  auto waiter = std::async(std::launch::async, [&] { return timer.wait_until(Clock::now() + 2s); });
  std::this_thread::sleep_for(5ms);
  timer.interrupt();
  check(waiter.get() == MediaDeadline::Result::interrupted, "stop wakes timer");
  check(timer.wait_until(Clock::now() + 1ms) == MediaDeadline::Result::due, "timer rearm");

  DecodedRgbaFrame pixels;
  if (video_range_rgba(nullptr, pixels)) throw std::runtime_error("accepted null buffer");
  auto pb = make_synthetic_nv12_720p(17349, 16);
  if (!pb || CVPixelBufferLockBaseAddress(pb, 0) != kCVReturnSuccess)
    throw std::runtime_error("test pixel buffer unavailable");
  auto* y = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 0));
  auto* uv = static_cast<std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(pb, 1));
  auto sample = [&](CFStringRef matrix, int luma, int cb, int cr, int r, int g, int b) {
    CVBufferSetAttachment(pb, kCVImageBufferYCbCrMatrixKey, matrix, kCVAttachmentMode_ShouldPropagate);
    y[0] = static_cast<std::uint8_t>(luma);
    uv[0] = static_cast<std::uint8_t>(cb);
    uv[1] = static_cast<std::uint8_t>(cr);
    return video_range_rgba(pb, pixels) && pixels.width == 1280 && pixels.height == 720 &&
        source_id(pixels.rgba.data(), 16) == 17349 &&
        std::abs(pixels.rgba[0] - r) <= 3 && std::abs(pixels.rgba[1] - g) <= 3 &&
        std::abs(pixels.rgba[2] - b) <= 3 && pixels.rgba[3] == 255;
  };
  const bool ok = sample(kCVImageBufferYCbCrMatrix_ITU_R_709_2, 16, 128, 128, 0, 0, 0) &&
      sample(kCVImageBufferYCbCrMatrix_ITU_R_709_2, 235, 128, 128, 255, 255, 255) &&
      sample(kCVImageBufferYCbCrMatrix_ITU_R_709_2, 63, 102, 240, 255, 0, 0) &&
      sample(kCVImageBufferYCbCrMatrix_ITU_R_601_4, 41, 240, 110, 0, 0, 255);
  CVBufferSetAttachment(pb, kCVImageBufferYCbCrMatrixKey, CFSTR("unknown"), kCVAttachmentMode_ShouldPropagate);
  const bool refused = !video_range_rgba(pb, pixels);
  CVPixelBufferUnlockBaseAddress(pb, 0);
  CVPixelBufferRelease(pb);
  check(ok && refused, "420v levels, channel order, alpha, matrix and 16-bit source ID");
}

// Single-host in-memory codec benchmark. No worker sockets, IPC, UI or devices.
int codec_only() {
  using namespace sealed::bridge_media;
  VideoClock pts;
  for (int fps : {30, 15, 20, 30}) {
    auto start = pts.advance(fps);
    if (CMTimeCompare(pts.next, start) <= 0) throw std::runtime_error("non-monotonic PTS");
  }
  DeviceId a{1}, b{2};
  CallParticipant tx({1}, {2}, a, 1), rx({1}, {2}, b, 2);
  auto secret = sealed::crypto::random_secret(32);
  tx.install_local_epoch(1, secret.view());
  rx.install_peer_epoch(1, a, 1, secret.view());
  LossTolerantFrameAssembler assembler;
  std::array<Clock::time_point, 90> capture{};
  std::vector<double> elapsed;
  bool failed = false;
  // Preserve the RGBA baseline. Use a second decoder with no RGBA handler
  // to check the native NV12 path independently of the compatibility path.
  VideoToolboxH264Decoder direct;
  unsigned direct_ids=0;
  direct.set_pixel_callback([&](CVPixelBufferRef buffer) {
    if(!buffer || CVPixelBufferGetWidth(buffer)!=1280 || CVPixelBufferGetHeight(buffer)!=720 ||
       CVPixelBufferGetPixelFormatType(buffer)!=kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange ||
       CVPixelBufferGetPlaneCount(buffer)!=2 ||
       CVPixelBufferLockBaseAddress(buffer,kCVPixelBufferLock_ReadOnly)!=kCVReturnSuccess)
      return false;
    const auto* y=static_cast<const std::uint8_t*>(CVPixelBufferGetBaseAddressOfPlane(buffer,0));
    const auto stride=CVPixelBufferGetBytesPerRowOfPlane(buffer,0);
    unsigned id=0;
    const bool valid=y && stride>=1280;
    if(valid) for(unsigned bit=0;bit<8;++bit)
      if(y[16*stride+16+32*bit]>128)id|=1u<<bit;
    if(CVPixelBufferUnlockBaseAddress(buffer,kCVPixelBufferLock_ReadOnly)!=kCVReturnSuccess ||
       !valid || id!=direct_ids)return false;
    ++direct_ids;
    return true;
  });
  VideoToolboxH264Decoder decoder;
  decoder.set_callback([&](DecodedRgbaFrame&& frame) {
    if (frame.width != 1280 || frame.height != 720 ||
        source_id(frame.rgba.data()) != elapsed.size() || elapsed.size() >= capture.size()) {
      failed = true;
      return;
    }
    elapsed.push_back(std::chrono::duration<double, std::milli>(
        Clock::now() - capture[elapsed.size()]).count());
  });
  VideoToolboxH264Encoder encoder;
  if (!encoder.start(1280, 720, 30, 900000)) {
    throw std::runtime_error("required VideoToolbox H.264 encoder unavailable");
  }
  auto start = Clock::now();
  std::cout << "source_id,capture_to_rgba_ms,encrypted_video_bytes\n";
  for (unsigned i = 0; i < capture.size(); ++i) {
    std::this_thread::sleep_until(start + std::chrono::microseconds(i * 1000000 / 30));
    capture[i] = Clock::now();
    auto pb = make_synthetic_nv12_720p(i);
    if (!pb) throw std::runtime_error("NV12 unavailable");
    auto encoded_frame = encoder.encode(pb, 30);
    CVPixelBufferRelease(pb);
    if (!encoded_frame) throw std::runtime_error("encode failed");
    auto& encoded = *encoded_frame;
    std::uint64_t bytes = 0;
    for (auto& pkt : tx.encrypt_video_frame(encoded.annexb, i * 1000 / 30, encoded.is_keyframe,
                                           kVideoFlagCodecH264)) {
      bytes += pkt.wire.size();
      auto frag = rx.decrypt_video_packet(pkt.wire);
      if (!frag) throw std::runtime_error("video authentication failed");
      if (auto frame = assembler.push(*frag)) {
        if (!decoder.decode_annexb(frame->payload.data(), frame->payload.size()))
          throw std::runtime_error("decode failed");
        if(!direct.decode_annexb(frame->payload.data(),frame->payload.size()) || direct_ids!=i+1)
          throw std::runtime_error("direct NV12 source ID mismatch");
      }
    }
    if (failed || elapsed.size() != i + 1) throw std::runtime_error("decoded source ID mismatch");
    std::cout << i << ',' << elapsed.back() << ',' << bytes << '\n';

  }
  encoder.stop();
  direct.stop();
  decoder.stop();
  return 0;
}
#endif

}  // namespace

int main(int argc, char** argv) {
  try {
#if defined(__APPLE__)
    if (argc == 2 && std::string_view(argv[1]) == "--clock-pixels") {
      clock_and_pixels();
      wait_control();
      return 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--codec-only") return codec_only();
    const bool soak = argc == 2 && std::string_view(argv[1]) == "--soak";
    const bool trace_only = argc == 2 && std::string_view(argv[1]) == "--trace-only";
    if (argc != 1 && !soak && !trace_only) return 64;
#else
    if (argc != 1) return 64;
#endif
    // 1. Opus FEC + PLC verification
    if (OpusCodec::available()) {
      OpusCodec enc(28000);
      OpusCodec dec(28000);
      std::vector<sealed::crypto::Bytes> pkts;
      for (int f = 0; f < 6; ++f) {
        std::array<std::int16_t, 960> pcm{};
        for (std::size_t i = 0; i < 960; ++i) {
          const double t = static_cast<double>(f * 960 + i) / 48000.0;
          pcm[i] = static_cast<std::int16_t>(10000.0 * std::sin(2.0 * 3.1415926535 * 440.0 * t));
        }
        pkts.push_back(enc.encode_frame(pcm));
      }
      (void)dec.decode_frame(pkts[0]);
      (void)dec.decode_frame(pkts[1]);
      // Simulate packet 2 lost: recover via packet 3 in-band LBRR FEC, then decode packet 3
      const auto fec_pcm = dec.decode_fec(pkts[3]);
      check(fec_pcm.size() == 960, "Opus decode_fec outputs one frame (may be concealment)");
      const auto p3 = dec.decode_frame(pkts[3]);
      check(p3.size() == 960, "Opus decodes subsequent frame cleanly after FEC");
      const auto plc_pcm = dec.decode_plc();
      check(plc_pcm.size() == 960, "Opus decode_plc generates 960-sample concealment");
    }

    // 2. LossTolerantFrameAssembler out-of-order & incomplete-frame tests
    {
      LossTolerantFrameAssembler assem;
      CallParticipant::DecryptedMedia f0{}, f1{}, f2{};
      f0.header = {1, TrackKind::video, 1, 1, 10, 1000, kVideoFlagCodecH264 | kVideoFlagKeyframe | kVideoFlagStartOfFrame};
      f0.payload = {0x00, 0x00, 0x00, 0x01, 0x67};
      f1.header = {1, TrackKind::video, 1, 1, 11, 1000, kVideoFlagCodecH264};
      f1.payload = {0x00, 0x00, 0x00, 0x01, 0x65};
      f2.header = {1, TrackKind::video, 1, 1, 12, 1000, kVideoFlagCodecH264 | kVideoFlagEndOfFrame};
      f2.payload = {0x88, 0x84};
      // Deliver out of order: f2 -> f0 -> f1
      check(!assem.push(f2).has_value(), "assembler buffers EOF fragment waiting for earlier seq");
      check(!assem.push(f0).has_value(), "assembler buffers first fragment waiting for middle seq");
      auto done = assem.push(f1);
      check(done.has_value() && done->is_h264 && done->is_keyframe && done->payload.size() == 12,
            "LossTolerantFrameAssembler reassembles out-of-order H.264 fragments");
      check(assem.reordered_fragments() >= 1, "reordered fragment counter incremented");

      // Incomplete frame followed by newer timestamp -> drops incomplete cleanly without poisoning next
      CallParticipant::DecryptedMedia g0{};
      g0.header = {1, TrackKind::video, 1, 1, 13, 1033, kVideoFlagCodecH264};
      g0.payload = {0x01, 0x02};
      check(!assem.push(g0).has_value(), "incomplete frame buffered");
      CallParticipant::DecryptedMedia h0{};
      h0.header = {1, TrackKind::video, 1, 1, 15, 1066,
                   kVideoFlagCodecH264 | kVideoFlagStartOfFrame | kVideoFlagEndOfFrame};
      h0.payload = {0x00, 0x00, 0x00, 0x01, 0x41};
      auto done2 = assem.push(h0);
      check(done2.has_value() && assem.dropped_incomplete() == 1 && done2->payload.size() == 5,
            "new frame cleanly drops incomplete frame without poisoning next frame");
    }

    // 3. AimdRateController bounded adaptation
    {
      AimdRateController aimd;
      const int initial = aimd.target_bitrate_bps();
      aimd.on_feedback(50, 10);  // 5% loss -> multiplicative decrease
      check(aimd.target_bitrate_bps() < initial, "AIMD reduces bitrate on 5% packet loss");
      for (int i = 0; i < 10; ++i) aimd.on_feedback(80, 70);
      check(aimd.target_bitrate_bps() >= AimdRateController::kMinBitrateBps &&
                aimd.target_fps() == 15,
            "AIMD respects floor and lowers target FPS to 15 under severe loss");
      for (int i = 0; i < 40; ++i) aimd.on_feedback(0, 5);
      check(aimd.target_bitrate_bps() <= AimdRateController::kMaxBitrateBps &&
                aimd.target_fps() == 30,
            "AIMD recovers to 30 fps within bounded ceiling on clean link");
    }

    // 4. Full bidirectional NativeCallSession benchmark (macOS VideoToolbox 720p30 + Opus + SFRG binary IPC)
    CallId cid{}; cid[0] = 0x11;
    SessionId sid{}; sid[0] = 0x22;
    DeviceId dev_a{}; dev_a[0] = 0xA1;
    DeviceId dev_b{}; dev_b[0] = 0xB2;
    auto secret = sealed::crypto::random_secret(32);

    if (!OpusCodec::available()) {
#if defined(__APPLE__)
      if (soak || trace_only) return 77;
#endif
      try {
        NativeCallSession unavailable(dev_a, dev_b, cid, sid, 1, 2, secret.view(), true);
      } catch (const std::runtime_error& e) {
        check(std::string_view(e.what()).starts_with("MEDIA_UNAVAILABLE:"),
              "Opus required before opening a call socket");
        return 0;
      }
      throw std::runtime_error("call unexpectedly accepted without Opus");
    }

#if defined(__APPLE__)
    {
      sealed::media_test::CallActivity active_call;
      std::atomic<int> bob_playout_frames{0};
      std::atomic<int> bob_admitted{0};
      sealed::media_test::SimulatedAudioSink sink(Clock::now());
      std::atomic<bool> refresh{false};
      NativeCallSession alice(dev_a, dev_b, cid, sid, 1, 2, secret.view(), true);
      NativeCallSession bob(dev_b, dev_a, cid, sid, 2, 1, secret.view(), true);
      alice.connect_peer(bob.local_port());
      bob.connect_peer(alice.local_port());

      alice.set_rate_update_callback([&](int, int, bool need_keyframe) {
        if (need_keyframe) refresh.store(true);
      });
      bob.set_playout_callback([&](const PlayoutRing::Pcm& frame) {
        // Model a 48 kHz consumer between refills. No hardware or acoustic claim.
        if (sink.refill(Clock::now(), frame)) ++bob_admitted;
        bob_playout_frames.fetch_add(1);
      });

      sealed::bridge_media::VideoToolboxH264Encoder enc;
      const auto setup_start = Clock::now();
      const bool vt_ok = enc.start(1280, 720, 30, 900000);
      const auto setup_us = std::chrono::duration_cast<std::chrono::microseconds>(
          Clock::now() - setup_start).count();
      if (vt_ok) {
        const auto config = enc.configuration();
        std::cout << "bench vt_h264_configuration: hardware=" << config.hardware
                  << " realtime_status=" << config.realtime_status
                  << " reorder_status=" << config.reorder_status
                  << " profile_status=" << config.profile_status
                  << " delay_status=" << config.delay_status << '\n';
        std::array<std::int16_t, 960> pcm{};
        for (std::size_t i = 0; i < 960; ++i) {
          pcm[i] = static_cast<std::int16_t>(6000.0 * std::sin(2.0 * 3.14159265 * 440.0 * i / 48000.0));
        }
        const int seconds = soak ? 600 : 3;
        const int total_frames = seconds * 30;
        const int bits = soak ? 16 : 8;
        const int qos_status = pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
        int refreshes = 0, syncs = 0, skipped_polls = 0;
        std::uint32_t last_remote_seq = 0;
        int binary_rgba_updates = 0;
        std::vector<double> submit_ms, poll_ms, poll_call_ms, poll_late_ms;
        struct Stage {
          Clock::time_point capture{}, input{}, encoded{}, poll{};
          VideoSendTrace tx;
          VideoReceiveTrace rx;
        };
        std::vector<Stage> stages(total_frames);
        struct Observation { int id; VideoReceiveTrace rx; Clock::time_point polled; };
        std::vector<Observation> observations;
        observations.reserve(total_frames);
        std::vector<double> source_late_ms, wake_late_ms;
        int no_wait = 0;
        std::vector<double> encode_ms, service_ms, decode_ms, wait_ms, queue_ms;
        auto ms = [](auto d) { return std::chrono::duration<double, std::milli>(d).count(); };
        Clock::time_point last_update{};
        double max_gap = 0;
        int previous_id = -1;
        // Keep polling independent of source writes for the longer run.
        // Process the observations only after joining both workers.
        auto poll_once = [&](Clock::time_point deadline) {
          VideoReceiveTrace timings;
          const auto poll_start = Clock::now();
          auto packet = bob.poll_binary_frames(last_remote_seq, 0, &timings);
          const auto polled = Clock::now();
          const auto bin = packet.view();
          poll_call_ms.push_back(ms(polled - poll_start));
          poll_late_ms.push_back(std::max(0.0, ms(poll_start - deadline)));
          if (bin.empty()) return;
          if (bin.size() != 16 + 1280 * 720 * 4 || std::memcmp(bin.data(), "SFRG", 4) ||
              bin[4] != kBinaryFrameRemoteRgba)
            throw std::runtime_error("bad remote slot");
          std::uint32_t seq;
          std::uint16_t w, h;
          std::memcpy(&seq, bin.data() + 8, 4);
          std::memcpy(&w, bin.data() + 12, 2);
          std::memcpy(&h, bin.data() + 14, 2);
          const int id = static_cast<int>(source_id(bin.data() + 16, bits));
          if (seq <= last_remote_seq || w != 1280 || h != 720 ||
              id <= previous_id || id >= total_frames)
            throw std::runtime_error("non-increasing or invalid remote image");
          observations.push_back({id, timings, polled});
          previous_id = id;
          last_remote_seq = seq;
        };
        MediaDeadline video_timer, poll_timer;
        sealed::media_test::TickClock audio_timer(seconds * 50);
        std::int64_t worst_wake = 0, worst_handoff = 0;
        const auto run_t0 = Clock::now();
        auto deadline = [run_t0](int slot, int hz) {
          return run_t0 + std::chrono::microseconds(slot * 1000000LL / hz);
        };
        std::atomic<bool> abort_workers{false};
        std::future<void> receiver;
        if (soak) receiver = std::async(std::launch::async, [&] {
          (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
          for (int slot = 1; slot <= seconds * 60 && !abort_workers.load(); ++slot) {
            const auto due = deadline(slot, 60);
            wait_tick(poll_timer, due);
            poll_once(due);
            while (slot < seconds * 60 && deadline(slot + 1, 60) <= Clock::now()) {
              ++slot;
              ++skipped_polls;
            }
          }
        });
        auto audio = std::async(std::launch::async, [&] {
          (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
          for (int i = 0; i < seconds * 50 && !abort_workers.load(); ++i) {
            const auto wake = audio_timer.next(i);
            worst_wake = std::max(worst_wake, wake - static_cast<std::int64_t>(i) * 20000000);
            worst_handoff = std::max(worst_handoff, audio_timer.elapsed() - wake);
            alice.send_audio_pcm(pcm);
            bob.send_audio_pcm(pcm);
          }
        });
        struct AbortOnExit {
          std::atomic<bool>& flag;
          ~AbortOnExit() { flag.store(true); }
        } guard{abort_workers};
        for (int i = 0; i < total_frames; ++i) {
          auto frame_t0 = Clock::now();
          source_late_ms.push_back(ms(frame_t0 - deadline(i, 30)));
          auto& stage = stages[i];
          stage.capture = frame_t0;
          CVPixelBufferRef nv12 = make_synthetic_nv12_720p(i, bits);
          if (!nv12) throw std::runtime_error("failed to allocate 720p NV12 frame");
          if (refresh.exchange(false)) { enc.request_keyframe(); ++refreshes; }
          stage.input = Clock::now();
          auto frame = enc.encode(nv12, 30);
          stage.encoded = Clock::now();
          CVPixelBufferRelease(nv12);
          if (!frame) throw std::runtime_error("encoder produced no complete frame");
          if (i == 0 && !frame->is_keyframe) throw std::runtime_error("no startup keyframe");
          if (frame->is_keyframe) ++syncs;
          if (!alice.send_video_h264(frame->annexb, frame->is_keyframe, &stage.tx, stage.capture)) {
            const auto elapsed = ms(Clock::now() - stage.capture);
            throw std::runtime_error("video send failed at source ID " + std::to_string(i) +
                ", capture age " + std::to_string(elapsed) + " ms, expirations " +
                std::to_string(alice.telemetry(false).video_sender_expired));
          }
          if (stage.tx.encrypted < stage.encoded || stage.tx.sent < stage.tx.encrypted)
            throw std::runtime_error("missing send observation");
          encode_ms.push_back(ms(stage.encoded - stage.input));
          service_ms.push_back(ms(stage.tx.sent - stage.tx.encrypted));
          submit_ms.push_back(ms(stage.tx.sent - frame_t0));
          const auto target_next = deadline(i + 1, 30);
          if (Clock::now() < target_next) {
            wait_tick(video_timer, target_next);
            wake_late_ms.push_back(ms(Clock::now() - target_next));
          } else {
            ++no_wait;
          }
          if (!soak) poll_once(target_next);
        }
        if (receiver.valid()) receiver.get();
        audio.get();
        std::cout << "bench audio_clock: constraint=" << audio_timer.constrained()
                  << " max_wake_us=" << worst_wake/1000
                  << " max_handoff_us=" << worst_handoff/1000 << '\n';
        std::this_thread::sleep_for(std::chrono::milliseconds(80));
        const auto finish = Clock::now();
        const auto a_tel = alice.telemetry(false);
        const auto b_tel = bob.telemetry(false);
        for (const auto& [id, timings, polled] : observations) {
          auto& observed = stages[id];
          if (timings.assembled < observed.tx.encrypted ||
              timings.dequeued < timings.assembled || timings.published < timings.dequeued ||
              polled < timings.published)
            throw std::runtime_error("invalid same-host timing or source ID");
          observed.rx = timings;
          observed.poll = polled;
          if (binary_rgba_updates) max_gap = std::max(max_gap, ms(polled - last_update));
          last_update = polled;
          poll_ms.push_back(ms(polled - observed.capture));
          queue_ms.push_back(ms(timings.dequeued - timings.assembled));
          decode_ms.push_back(ms(timings.published - timings.dequeued));
          wait_ms.push_back(ms(polled - timings.published));
          ++binary_rgba_updates;
        }
        std::sort(poll_ms.begin(), poll_ms.end());
        check(!poll_ms.empty(), "decoded source IDs observed at IPC");
        const auto run_s = std::chrono::duration<double>(finish - run_t0).count();
        const auto tail = ms(finish - last_update);
        const auto first = ms(observations.front().polled - run_t0);
        std::cout << "encoder_startup_us," << setup_us << ','
                  << std::chrono::duration_cast<std::chrono::microseconds>(
                       observations.front().polled - setup_start).count() << '\n';
        const auto worst_gap = std::max({first, max_gap, tail});
        auto p95_ms = [](std::vector<double> samples) {
          std::sort(samples.begin(), samples.end());
          return samples.at((samples.size() * 95 + 99) / 100 - 1);
        };
        check(a_tel.tx_video_codec == "h264-vt" && b_tel.video_codec == "h264-vt" &&
                  b_tel.tx_video_codec == "pending", "one-way codec accounting");
        std::sort(submit_ms.begin(), submit_ms.end());
        const double p50 = submit_ms[(submit_ms.size() - 1) / 2];
        const double p95 = submit_ms[(submit_ms.size() * 95 + 99) / 100 - 1];
        const double rx_fps = static_cast<double>(b_tel.rx_video_frames) / run_s;

        std::cout << std::fixed << std::setprecision(2)
                  << "bench vt_h264_pipeline:"
                  << " duration_ms=" << run_s * 1000
                  << " independent_poll=" << soak
                  << " poll_hz=" << (soak ? 60 : 30)
                  << " polls=" << poll_call_ms.size()
                  << " skipped_poll_slots=" << skipped_polls
                  << " clock_failures=" << b_tel.playout_timer_failures + a_tel.playout_timer_failures
                  << " source_qos_status=" << qos_status
                  << " source_qos=" << static_cast<unsigned>(qos_class_self())
                  << " source_late_p95_ms=" << p95_ms(source_late_ms)
                  << " source_no_wait=" << no_wait
                  << " wake_late_p95_ms=" << (wake_late_ms.empty() ? -1 : p95_ms(wake_late_ms))
                  << " decoder_create_us=" << b_tel.decoder_create_us
                  << " decoder_hardware=" << b_tel.decoder_hardware
                  << " decoder_realtime_status=" << b_tel.decoder_realtime_status
                  << " keyframes=" << syncs << " refreshes=" << refreshes
                  << " peak=" << b_tel.video_peak << " peak_bytes=" << b_tel.video_peak_bytes
                  << " pending=" << b_tel.video_pending
                  << " evicted=" << b_tel.video_queue_drops - b_tel.video_sync_rejected
                  << " sync_rejected=" << b_tel.video_sync_rejected
                  << " reference_only=" << b_tel.video_reference_only
                  << " published=" << b_tel.video_published
                  << " overwritten=" << last_remote_seq - binary_rgba_updates
                  << " unread_tail=" << b_tel.video_published - last_remote_seq << '\n'
                  << "bench vt_h264_720p30_sframe_loopback:"
                  << " tx_video=" << a_tel.tx_video_frames
                  << " rx_video=" << b_tel.rx_video_frames
                  << " binary_rgba_updates=" << binary_rgba_updates
                  << " rx_fps=" << rx_fps
                  << " tx_audio=" << a_tel.tx_audio_frames
                  << " rx_audio=" << b_tel.rx_audio_frames
                  << " bob_playout=" << bob_playout_frames.load()
                  << " alice_rx_audio=" << a_tel.rx_audio_frames
                  << " bob_resets=" << b_tel.audio_resets
                  << " bob_overruns=" << b_tel.playout_overruns
                  << " bob_skipped=" << b_tel.playout_skipped
                  << " bob_ring_admitted=" << bob_admitted.load()
                  << " bob_ring_declined=" << sink.declined()
                  << " bob_plc=" << b_tel.audio_plc_frames
                  << " bob_fec=" << b_tel.audio_fec_frames
                  << " video_queue_drops=" << b_tel.video_queue_drops
                  << " video_decode_errors=" << b_tel.video_decode_errors
                  << " unique_ipc_fps=" << binary_rgba_updates / run_s
                  << " capture_to_poll_p50_ms=" << poll_ms[(poll_ms.size() - 1) / 2]
                  << " capture_to_poll_p95_ms=" << poll_ms[(poll_ms.size() * 95 + 99) / 100 - 1]
                  << " capture_to_poll_p99_ms=" << poll_ms[(poll_ms.size() * 99 + 99) / 100 - 1]
                  << " missing_poll_ids=" << total_frames - binary_rgba_updates
                  << " max_update_gap_ms=" << max_gap
                  << " full_interval_gap_ms=" << worst_gap
                  << " last_update_to_end_ms=" << tail
                  << " encode_p95_ms=" << p95_ms(encode_ms)
                  << " send_service_p95_ms=" << p95_ms(service_ms)
                  << " capture_to_send_p50_ms=" << p50
                  << " capture_to_send_p95_ms=" << p95
                  << " observed_queue_p95_ms=" << p95_ms(queue_ms)
                  << " observed_decode_p95_ms=" << p95_ms(decode_ms)
                  << " observed_publish_to_poll_p95_ms=" << p95_ms(wait_ms)
                  << " poll_call_p95_ms=" << p95_ms(poll_call_ms)
                  << " poll_schedule_lag_p95_ms=" << p95_ms(poll_late_ms)
                  << " combined_rx_bytes_per_video_frame="
                  << (b_tel.rx_video_frames ? double(b_tel.rx_bytes) / b_tel.rx_video_frames : 0.0)
                  << " decrypt_failures=" << b_tel.decrypt_failures << '\n';

        // Redacted, synthetic only. Missing poll observations stay blank.
        std::cout << "frame_trace,id,capture_us,input_us,encoded_us,encrypted_us,sent_us,"
                     "fragments,assembled_us,dequeued_us,published_us,polled_us\n";
        auto us = [run_t0](Clock::time_point t) {
          return std::chrono::duration_cast<std::chrono::microseconds>(t - run_t0).count();
        };
        for (int i = 0; i < total_frames; ++i) {
          const auto& v = stages[i];
          std::cout << "frame_trace," << i << ',' << us(v.capture) << ',' << us(v.input) << ','
                    << us(v.encoded) << ',' << us(v.tx.encrypted) << ',' << us(v.tx.sent) << ','
                    << v.tx.fragments << ',';
          if (v.poll != Clock::time_point{})
            std::cout << us(v.rx.assembled) << ',' << us(v.rx.dequeued) << ','
                      << us(v.rx.published) << ',' << us(v.poll);
          else
            std::cout << ",,,";
          std::cout << '\n';
        }
        check(a_tel.playout_timer_failures == 0 && b_tel.playout_timer_failures == 0 &&
                  a_tel.tx_video_frames == static_cast<unsigned>(total_frames) &&
                  b_tel.video_published >= last_remote_seq &&
                  b_tel.video_peak <= VideoDecodeQueue::startup_capacity &&
                  b_tel.video_peak_bytes <= VideoDecodeQueue::payload_limit &&
                  b_tel.video_published + b_tel.video_reference_only + b_tel.video_decode_errors +
                      b_tel.video_pending + b_tel.video_queue_drops <= b_tel.rx_video_frames,
              "bounded compressed queue and consistent delivery counters");
        if (soak) {
          // Count both edges as well as gaps between observations.
          // Native polling only. No inference about screen presentation.
          check(worst_gap < 1000.0, "no full second of native video starvation");
          check(binary_rgba_updates / run_s >= 24.0 &&
                    poll_ms[(poll_ms.size() - 1) / 2] <= 150 &&
                    poll_ms[(poll_ms.size() * 95 + 99) / 100 - 1] <= 250,
                "ten-minute native polling target (presentation remains unmeasured)");
          check(run_s >= 600 && b_tel.rx_video_frames >= 15000 && binary_rgba_updates >= 4000 &&
                    b_tel.rx_audio_frames >= 27000 && a_tel.rx_audio_frames >= 27000 &&
                    bob_playout_frames.load() >= 25000 && bob_admitted.load() >= 25000,
                "ten-minute loopback exceeds scaled smoke minimums");
        }
        check(b_tel.rx_video_frames >= 75 && rx_fps >= 24.0,
              "720p30 VideoToolbox H.264 + SFrame achieves >= 24 reassembled fps");
        check(a_tel.decrypt_failures == 0 && a_tel.rx_audio_frames >= 135 &&
                  b_tel.decrypt_failures == 0 && b_tel.rx_audio_frames >= 135 && bob_playout_frames.load() >= 125 &&
                  bob_admitted.load() >= 125,
              "48 kHz Opus SFrame jitter-buffer playout active with zero decrypt failures");
        check(binary_rgba_updates >= 20, "binary SFRG RGBA channel delivers >= 20 latest 720p frames");
        enc.stop();
      } else {
        throw std::runtime_error("required VideoToolbox loopback encoder unavailable");
      }
      alice.stop();
      bob.stop();
      check(bob_admitted.load() + sink.declined() == static_cast<std::uint64_t>(bob_playout_frames.load()),
            "every simulated ring write was admitted or declined");
      check(bob.poll_binary_frames(0, 0).empty(),
            "stop() clears all cached local/remote video frame buffers");
      if (trace_only) return 0;
    }
#endif

    // 5. 100-cycle rapid lifecycle teardown test (post-stop frame access)
    for (int c = 0; c < 100; ++c) {
      CallId lc{}; lc[0] = static_cast<Byte>(c + 1);
      auto cycle_secret = sealed::crypto::random_secret(32);
      NativeCallSession s1(dev_a, dev_b, lc, sid, 1, 2, cycle_secret.view(), true);
      NativeCallSession s2(dev_b, dev_a, lc, sid, 2, 1, cycle_secret.view(), true);
      s1.connect_peer(s2.local_port());
      s2.connect_peer(s1.local_port());
      std::array<std::int16_t, 960> pcm{};
      s1.send_audio_pcm(pcm);
      const std::array<Byte, 4> sample{0xff, 0xd8, 0xff, 0xd9};
      if (c == 0) {
        const std::array<Byte, 5> late{0, 0, 0, 1, 0x65};
        VideoSendTrace trace;
        const auto before = s1.telemetry(false);
        const auto sent = s1.send_video_h264(late, true, &trace, Clock::now() - std::chrono::seconds(1));
        const auto after = s1.telemetry(false);
        check(!sent && !trace.fragments && trace.encrypted == Clock::time_point{} &&
                  after.video_sender_expired == before.video_sender_expired + 1 &&
                  after.tx_video_frames == before.tx_video_frames,
              "expired capture dropped before encryption and UDP");
      }
      s1.send_video_jpeg(sample);
      if (c == 0) {
        const auto until = Clock::now() + std::chrono::seconds(1);
        while (s2.poll_binary_frames(0, 0).empty() && Clock::now() < until)
          std::this_thread::sleep_for(std::chrono::milliseconds(2));
        auto received = s2.poll_binary_frames(0, 0);
        auto remote = received.view();
        check(remote.size() == 20 && remote[4] == kBinaryFrameRemoteJpeg && remote[5] == 4 &&
                  std::equal(sample.begin(), sample.end(), remote.begin() + 16),
              "receiver publishes framed JPEG before teardown");
        const auto tx = s1.telemetry(true);
        const auto rx = s2.telemetry(true);
        check(tx.tx_video_codec == "jpeg" && rx.video_codec == "jpeg" &&
                  !tx.local_video_jpeg_b64.empty() &&
                  tx.local_video_jpeg_b64 == rx.remote_video_jpeg_b64 &&
                  s1.telemetry(false).local_video_jpeg_b64.empty() &&
                  s2.telemetry(false).remote_video_jpeg_b64.empty(), "opt-in JPEG snapshots");
      }
      auto local_packet = s1.poll_binary_frames(0, 0);
      auto preview = local_packet.view();
      if (preview.size() != 20 || preview[4] != kBinaryFrameLocalJpeg ||
          preview[5] != 4 || preview[6] || preview[7])
        throw std::runtime_error("SFRG JPEG framing");
      s1.set_camera_off(true);
      if (!s1.telemetry(true).local_video_jpeg_b64.empty())
        throw std::runtime_error("stale JPEG after camera off");
      if (!s1.poll_binary_frames(0, 0).empty())
        throw std::runtime_error("camera-off preview still available");
      s1.stop();
      s2.stop();
      if (!s1.poll_binary_frames(0, 0).empty() || !s2.poll_binary_frames(0, 0).empty())
        throw std::runtime_error("stale video after teardown");
    }
    check(true, "100-cycle rapid NativeCallSession lifecycle teardown clean");

    std::cout << "PASS: media-quality-acceptance\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
