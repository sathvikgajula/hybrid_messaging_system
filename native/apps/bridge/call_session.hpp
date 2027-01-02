#pragma once

// Sealed V3 — Real Native Bidirectional Encrypted Audio/Video Call Media Engine (Qt-Free)
//
// Upgraded Data & Transport Architecture (ADR 0010):
//   - RFC 9605 SFrame 0x0005 (`AES_256_GCM_SHA512_128`) with independent per-track contexts
//     (audio TX, video TX, audio RX, video RX — separate codec locks)
//   - Real `libopus 1.6+` 48 kHz mono 20 ms VoIP audio with JitterBuffer + in-band LBRR FEC + PLC
//     on a dedicated 20 ms playout clock
//   - Apple VideoToolbox H.264 Annex-B (requests 720p30 NV12, RealTime=true,
//     AllowFrameReordering=false) on macOS + LossTolerantFrameAssembler + JPEG fallback
//   - Bounded micro-paced video fragment sender + AIMD rate controller driven by authenticated
//     receiver loss/jitter feedback (`kAudioFlagFeedback`)
//   - Zero-Base64 latest-frame RGBA binary buffer for non-blocking Tauri `ipc::Response`

#include "sealed/call_signal.hpp"
#include "sealed/crypto.hpp"
#include "sealed/media_call.hpp"
#include "sealed/video_frame.hpp"
#include "sealed/playout_clock.hpp"
#include "sealed/media_deadline.hpp"
#include "sealed/link_budget.hpp"
#include "sealed/preview_lan.hpp"
#if defined(__APPLE__)
#include "vt_h264_mac.hpp"
#include <pthread/qos.h>
#endif
#include <condition_variable>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace sealed::bridge_call {

// Optional same-host benchmark observations. Never placed in media, IPC
// or persistent call history. Receiver stamps belong to the polled slot.
struct VideoSendTrace {
  std::chrono::steady_clock::time_point encrypted{}, sent{};
  std::size_t fragments = 0;
};

struct VideoReceiveTrace {
  std::chrono::steady_clock::time_point assembled{}, dequeued{}, published{};
};

struct CallMediaTelemetry {
  bool running = false;
  bool peer_connected = false;
  std::uint16_t local_udp_port = 0;
  std::uint16_t peer_udp_port = 0;
  std::uint64_t tx_audio_frames = 0;
  std::uint64_t rx_audio_frames = 0;
  std::uint64_t tx_video_frames = 0;
  std::uint64_t rx_video_frames = 0;
  std::uint64_t tx_bytes = 0;
  std::uint64_t rx_bytes = 0;
  std::uint64_t decrypt_failures = 0;
  std::uint64_t audio_resets = 0;
  std::uint64_t playout_skipped = 0;
  std::uint64_t playout_timer_failures = 0;
  std::uint64_t playout_overruns = 0;
  std::uint64_t video_queue_drops = 0, video_sync_rejected = 0;
  std::uint64_t video_sender_expired = 0;
  std::uint64_t video_reference_only = 0, video_published = 0;
  std::size_t video_pending = 0, video_peak = 0, video_peak_bytes = 0;
  std::int64_t decoder_create_us = 0;
  int decoder_hardware = -1, decoder_realtime_status = 0;
  std::uint64_t video_decode_errors = 0;
  std::uint64_t audio_plc_frames = 0;
  std::uint64_t audio_fec_frames = 0;
  std::uint64_t video_incomplete_drops = 0;
  std::uint64_t reordered_fragments = 0;
  std::uint32_t target_bitrate_bps = 900000;
  std::uint32_t target_fps = 30;
  std::uint32_t jitter_ms = 0;
  std::uint32_t loss_permille = 0;
  std::string video_codec = "pending";
  std::string tx_video_codec = "pending";
  double local_mic_rms = 0.0;
  std::string local_video_jpeg_b64;
  std::string remote_video_jpeg_b64;
  std::string last_error;
};

// Compact binary frame packet for non-blocking Tauri ipc::Response:
// Header [16 bytes LE]:
//   magic[4] = "SFRG"
//   kind[1]  = 1 (remote RGBA) | 2 (local RGBA) | 3 (remote JPEG) | 4 (local JPEG)
//   JPEG byte length[3] (little endian, zero for RGBA)
//   seq[4], width[2], height[2]  (followed by pixel/JPEG bytes)
inline constexpr std::uint8_t kBinaryFrameRemoteRgba = 1;
inline constexpr std::uint8_t kBinaryFrameLocalRgba = 2;
inline constexpr std::uint8_t kBinaryFrameRemoteJpeg = 3;
inline constexpr std::uint8_t kBinaryFrameLocalJpeg = 4;

// Match sealed_bridge_free_bytes. The bridge can transfer this allocation
// to its C caller without building and duplicating an intermediate vector.
struct BinaryFrames {
  std::unique_ptr<std::uint8_t[], decltype(&std::free)> bytes{nullptr, &std::free};
  std::size_t length = 0;
  bool empty() const noexcept { return !bytes; }
  std::span<const std::uint8_t> view() const & { return {bytes.get(), length}; }
  std::span<const std::uint8_t> view() const && = delete;
};

inline std::string base64_encode(sealed::crypto::View data) {
  static constexpr char kTab[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);
  std::size_t i = 0;
  while (i + 3 <= data.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                            (static_cast<std::uint32_t>(data[i + 1]) << 8) |
                            static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(kTab[(v >> 18) & 0x3f]);
    out.push_back(kTab[(v >> 12) & 0x3f]);
    out.push_back(kTab[(v >> 6) & 0x3f]);
    out.push_back(kTab[v & 0x3f]);
    i += 3;
  }
  if (i < data.size()) {
    const std::uint32_t b0 = data[i];
    const std::uint32_t b1 = (i + 1 < data.size()) ? data[i + 1] : 0;
    const std::uint32_t v = (b0 << 16) | (b1 << 8);
    out.push_back(kTab[(v >> 18) & 0x3f]);
    out.push_back(kTab[(v >> 12) & 0x3f]);
    out.push_back((i + 1 < data.size()) ? kTab[(v >> 6) & 0x3f] : '=');
    out.push_back('=');
  }
  return out;
}

class NativeCallSession {
 public:
  using PlayoutCallback = std::function<void(const std::array<std::int16_t, 960>&)>;
  using RateUpdateCallback = std::function<void(int bitrate_bps, int target_fps, bool need_keyframe)>;

  NativeCallSession(sealed::media_call::DeviceId local_dev,
                    sealed::media_call::DeviceId peer_dev,
                    sealed::media_call::CallId call_id,
                    sealed::media_call::SessionId session_id,
                    std::uint16_t local_slot,
                    std::uint16_t peer_slot,
                    sealed::crypto::View secret,
                    bool enable_video)
      : participant_(call_id, session_id, local_dev, local_slot),
        peer_slot_(peer_slot),
        video_enabled_(enable_video),
        start_time_(std::chrono::steady_clock::now()) {
    if (!sealed::media_call::OpusCodec::available())
      throw std::runtime_error("MEDIA_UNAVAILABLE: Native calls require Opus");
    opus_enc_ = std::make_unique<sealed::media_call::OpusCodec>(28000);
    // Preserve the 20 ms authenticated cadence, including short DTX packets.
#if defined(__APPLE__) && defined(__arm64__)
    opus_enc_->configure_voice_encoder(6, true);
#else
    opus_enc_->configure_voice_encoder(5, true);
#endif
    opus_dec_ = std::make_unique<sealed::media_call::OpusCodec>(28000);
    route_ = sealed::preview_lan::route(std::getenv("SEALED_LAN_IP"),
                                        std::getenv("SEALED_PREVIEW_HOME"), peer_dev);
    participant_.install_local_epoch(1, secret);
    participant_.install_peer_epoch(peer_slot_, peer_dev, 1, secret);

#if !defined(_WIN32)
    sock_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_fd_ < 0) {
      throw std::runtime_error("Failed to create UDP media socket");
    }
    int rcvbuf = 512 * 1024;
    int sndbuf = 512 * 1024;
    (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(route_.local);
    if (::bind(sock_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
      ::close(sock_fd_);
      sock_fd_ = -1;
      throw std::runtime_error("Failed to bind local UDP media socket");
    }
    socklen_t alen = sizeof(addr);
    if (::getsockname(sock_fd_, reinterpret_cast<struct sockaddr*>(&addr), &alen) == 0) {
      local_port_ = ntohs(addr.sin_port);
    }
    struct timeval tv {};
    tv.tv_sec = 0;
    tv.tv_usec = 25000;  // 25 ms recv timeout for responsive shutdown & feedback cadence
    (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
#if defined(__APPLE__)
    if (video_enabled_.load()) {
      vt_dec_ = std::make_unique<sealed::bridge_media::VideoToolboxH264Decoder>();
      vt_dec_->set_callback([this](sealed::bridge_media::DecodedRgbaFrame&& rgba) {
        std::lock_guard<std::mutex> lk(frame_mu_);
        remote_trace_ = decoding_trace_;
        remote_trace_.published = std::chrono::steady_clock::now();
        video_codec_name_ = "h264-vt";
        remote_rgba_ = std::move(rgba.rgba);
        remote_w_ = rgba.width;
        remote_h_ = rgba.height;
        remote_is_jpeg_ = false;
        ++remote_frame_seq_;
      });
    }
#endif
  }

  ~NativeCallSession() { stop(); }

  NativeCallSession(const NativeCallSession&) = delete;
  NativeCallSession& operator=(const NativeCallSession&) = delete;

  std::uint16_t local_port() const noexcept { return local_port_; }
  bool video_enabled() const noexcept { return video_enabled_.load(); }
  // Charge DRED to the video budget only while that budget is large enough.
  // The audio-only preview retains its original 28 kbit/s target.
  int voice_rate(int video_budget) const noexcept {
#if defined(SEALED_OPUS_DRED)
    if (video_enabled_.load() && video_budget >= 500000)
      return sealed::media_call::OpusCodec::dred_bps;
#else
    (void)video_budget;
#endif
    return 28000;
  }
  int target_bitrate_bps() const noexcept {
    const auto budget = target_bitrate_bps_.load();
    return budget - (voice_rate(budget) - 28000);
  }
  int target_fps() const noexcept { return target_fps_.load(); }
  void set_muted(bool m) noexcept { muted_.store(m); }
  void set_camera_off(bool off) noexcept {
    std::lock_guard<std::mutex> lk(frame_mu_);
    camera_off_.store(off);
    if (off) {
      local_rgba_.clear();
    }
  }

#if defined(__APPLE__)
  using NativePixels = std::function<bool(CVPixelBufferRef, std::chrono::steady_clock::time_point)>;

  // Install before the peer starts. The callback receives a borrowed NV12
  // buffer and a receiver-local timestamp. No peer wall clock enters this path.
  void set_native_pixels(NativePixels present) {
    if (!vt_dec_) return;
    vt_dec_->set_pixel_callback([this, present = std::move(present)](CVPixelBufferRef pixel) {
      std::chrono::steady_clock::time_point origin;
      {
        std::lock_guard lk(frame_mu_);
        origin = decoding_trace_.assembled;
      }
      if (!present(pixel, origin)) return false;
      std::lock_guard lk(frame_mu_);
      video_codec_name_ = "h264-vt";
      remote_rgba_.clear();
      return true;
    });
  }

  void discard_canvas_frames() {
    std::lock_guard lk(frame_mu_);
    local_rgba_.clear();
    remote_rgba_.clear();
  }
#endif

  void set_playout_callback(PlayoutCallback cb) {
    std::lock_guard<std::mutex> lk(playout_mu_);
    playout_cb_ = std::move(cb);
  }

  void set_rate_update_callback(RateUpdateCallback cb) {
    std::lock_guard<std::mutex> lk(rate_cb_mu_);
    rate_cb_ = std::move(cb);
  }

  void connect_peer(std::uint16_t peer_port) {
    if (peer_port == 0) return;
    peer_port_.store(peer_port);
    peer_ready_.store(true);
    bool expected = false;
    if (running_.compare_exchange_strong(expected, true)) {
#if defined(__APPLE__)
      if (vt_dec_) decode_thread_ = std::thread([this] { decode_loop(); });
#endif
      recv_thread_ = std::thread([this]() { recv_loop(); });
      playout_thread_ = std::thread([this]() { playout_loop(); });
    }
  }

  // Feed 960 mono 48 kHz int16 PCM samples (20 ms) from hardware mic OR synthetic generator.
  // Isolated to `audio_tx_mu_`: one shared nonblocking datagram write at a time.
  void send_audio_pcm(const std::array<std::int16_t, 960>& pcm) {
    if (!peer_ready_.load() || stopped_.load() || muted_.load()) return;
    double sum = 0.0;
    for (auto s : pcm) {
      const double f = static_cast<double>(s) / 32768.0;
      sum += f * f;
    }
    local_mic_rms_.store(std::min(1.0, std::sqrt(sum / 960.0) * 4.0));

    std::lock_guard<std::mutex> lk(audio_tx_mu_);
    if (stopped_.load() || muted_.load()) return;
    struct Wipe {
      sealed::media_call::OpusCodec::Scratch& bytes;
      ~Wipe() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
    } wipe{opus_scratch_};
    opus_enc_->set_bitrate(voice_rate(target_bitrate_bps_.load()));
    auto encoded = opus_enc_->encode_into(pcm, opus_scratch_);
    const std::uint32_t ts_ms = elapsed_ms();
    auto pkt = participant_.encrypt_audio_frame(encoded, ts_ms, 0);
    if (send_udp(pkt.wire)) {
      tx_audio_frames_.fetch_add(1);
      tx_bytes_.fetch_add(pkt.wire.size());
    }
  }

  // Feed a VideoToolbox H.264 Annex-B frame (<= 256 KiB).
  bool send_video_h264(sealed::crypto::View annexb, bool is_keyframe,
                       VideoSendTrace* trace = nullptr,
                       qos::Time captured = std::chrono::steady_clock::now()) {
    if (stopped_.load() || !video_enabled_.load() || camera_off_.load() || !peer_ready_.load()) {
      return false;
    }
    if (annexb.size() < 5 || annexb.size() > sealed::preview_call::kMaxVideoFrameBytes) {
      return false;
    }
    return send_video_payload_paced(annexb, is_keyframe, sealed::media_call::kVideoFlagCodecH264,
                                    captured, trace);
  }

  // Store local PiP RGBA preview (zero-Base64 binary slot).
  void update_local_rgba(const std::uint8_t* rgba, std::uint32_t w, std::uint32_t h) {
    if (!rgba || w == 0 || h == 0 || w > 1920 || h > 1080 || stopped_.load()) return;
    const std::size_t bytes = static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4;
    std::lock_guard<std::mutex> lk(frame_mu_);
    if (stopped_.load() || camera_off_.load()) return;
    local_rgba_.assign(rgba, rgba + bytes);
    local_w_ = w;
    local_h_ = h;
    local_is_jpeg_ = false;
    ++local_frame_seq_;
  }

  // Feed a bounded JPEG frame (<= 256 KiB) from legacy fallback OR synthetic frame generator.
  void send_video_jpeg(sealed::crypto::View jpeg_bytes,
                       qos::Time captured = std::chrono::steady_clock::now()) {
    if (stopped_.load() || !video_enabled_.load() || camera_off_.load()) return;
    if (jpeg_bytes.size() < 4 || jpeg_bytes.size() > sealed::preview_call::kMaxVideoFrameBytes) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(frame_mu_);
      if (stopped_.load() || camera_off_.load()) return;
      local_rgba_.assign(jpeg_bytes.begin(), jpeg_bytes.end());
      local_w_ = 0;
      local_h_ = 0;
      local_is_jpeg_ = true;
      ++local_frame_seq_;
    }
    if (!peer_ready_.load()) return;
    send_video_payload_paced(jpeg_bytes, true, 0, captured);
  }

  // Take one consistent snapshot under the frame lock.
  // Returns packed binary blob: [remote_header + pixels][local_header + pixels] (either or both
  // when seq > last_seen).
  BinaryFrames poll_binary_frames(std::uint32_t last_remote_seq,
                                 std::uint32_t last_local_seq,
                                 VideoReceiveTrace* trace = nullptr) const {
    BinaryFrames packet;
    std::lock_guard<std::mutex> lk(frame_mu_);
    if (stopped_.load()) return packet;
    const bool remote = remote_frame_seq_ > last_remote_seq && !remote_rgba_.empty();
    const bool local = !camera_off_.load() && local_frame_seq_ > last_local_seq && !local_rgba_.empty();
    // Both slots are bounded by 1920x1080x4 for RGBA or 256 KiB for JPEG.
    packet.length = (remote ? 16 + remote_rgba_.size() : 0) +
                    (local ? 16 + local_rgba_.size() : 0);
    if (!packet.length) return packet;
    packet.bytes.reset(static_cast<std::uint8_t*>(std::malloc(packet.length)));
    if (!packet.bytes) throw std::bad_alloc();
    auto* out = packet.bytes.get();
    std::size_t off = 0;
    auto append_chunk = [&](std::uint8_t kind, std::uint32_t seq, std::uint16_t w,
                            std::uint16_t h, const std::vector<std::uint8_t>& data) {
      out[off + 0] = 'S';
      out[off + 1] = 'F';
      out[off + 2] = 'R';
      out[off + 3] = 'G';
      out[off + 4] = kind;
      const auto jpeg_size = (kind == kBinaryFrameRemoteJpeg || kind == kBinaryFrameLocalJpeg)
                                 ? static_cast<std::uint32_t>(data.size()) : 0U;
      auto write_le = [&](unsigned pos, std::uint32_t value, unsigned n) {
        for (unsigned i = 0; i < n; ++i)
          out[off + pos + i] = static_cast<std::uint8_t>(value >> (8 * i));
      };
      write_le(5, jpeg_size, 3);
      write_le(8, seq, 4);
      write_le(12, w, 2);
      write_le(14, h, 2);
      std::memcpy(out + off + 16, data.data(), data.size());
      off += 16 + data.size();
    };
    if (remote) {
      if (trace) *trace = remote_trace_;
      append_chunk(remote_is_jpeg_ ? kBinaryFrameRemoteJpeg : kBinaryFrameRemoteRgba,
                   remote_frame_seq_, static_cast<std::uint16_t>(remote_w_),
                   static_cast<std::uint16_t>(remote_h_), remote_rgba_);
    }
    if (local) {
      append_chunk(local_is_jpeg_ ? kBinaryFrameLocalJpeg : kBinaryFrameLocalRgba,
                   local_frame_seq_, static_cast<std::uint16_t>(local_w_),
                   static_cast<std::uint16_t>(local_h_), local_rgba_);
    }
    return packet;
  }

  void stop() noexcept {
    if (stopped_.exchange(true)) return;
    peer_ready_.store(false);
    running_.store(false);
    audio_ready_.notify_one();
#if defined(__APPLE__)
    playout_deadline_.interrupt();
#endif
#if !defined(_WIN32)
    if (sock_fd_ >= 0) ::shutdown(sock_fd_, SHUT_RDWR);
#endif
    if (recv_thread_.joinable()) recv_thread_.join();
    if (playout_thread_.joinable()) playout_thread_.join();
#if !defined(_WIN32)
    {
      std::lock_guard<std::mutex> lk(send_mu_);
      if (sock_fd_ >= 0) ::close(sock_fd_);
      sock_fd_ = -1;
    }
#endif
#if defined(__APPLE__)
    {
      std::lock_guard<std::mutex> lk(decode_mu_);
      decode_queue_ = {};
    }
    decode_ready_.notify_one();
    if (decode_thread_.joinable()) decode_thread_.join();
    if (vt_dec_) vt_dec_->stop();
#endif
    {
      std::lock_guard<std::mutex> lk(playout_mu_);
      playout_cb_ = nullptr;
    }
    {
      std::lock_guard<std::mutex> lk(rate_cb_mu_);
      rate_cb_ = nullptr;
    }
    {
      std::lock_guard<std::mutex> lk_a(audio_tx_mu_);
      std::lock_guard<std::mutex> lk_v(video_tx_mu_);
      std::lock_guard<std::mutex> lk_ar(audio_rx_mu_);
      std::lock_guard<std::mutex> lk_vr(video_rx_mu_);
      participant_.end_call();
      opus_enc_.reset();
      opus_dec_.reset();
    }
    {
      std::lock_guard<std::mutex> lk(frame_mu_);
      local_rgba_.clear();
      remote_rgba_.clear();
    }
  }

  CallMediaTelemetry telemetry(bool include_legacy_b64 = true) const {
    CallMediaTelemetry t;
    t.running = running_.load();
    t.peer_connected = peer_ready_.load();
    t.local_udp_port = local_port_;
    t.peer_udp_port = peer_port_.load();
    t.tx_audio_frames = tx_audio_frames_.load();
    t.rx_audio_frames = rx_audio_frames_.load();
    t.tx_video_frames = tx_video_frames_.load();
    t.rx_video_frames = rx_video_frames_.load();
    t.tx_bytes = tx_bytes_.load();
    t.rx_bytes = rx_bytes_.load();
    t.decrypt_failures = decrypt_failures_.load();
    t.audio_resets = audio_resets_.load();
    t.playout_skipped = playout_skipped_.load();
    t.playout_timer_failures = playout_timer_failures_.load();
    t.playout_overruns = playout_overruns_.load();
#if defined(__APPLE__)
    {
      std::lock_guard lk(decode_mu_);
      t.video_queue_drops = decode_queue_.dropped();
      t.video_sync_rejected = decode_queue_.rejected();
      t.video_pending = decode_queue_.size();
      t.video_peak = decode_queue_.peak();
      t.video_peak_bytes = decode_queue_.peak_bytes();
      t.decoder_create_us = decoder_start_.create_us;
      t.decoder_hardware = decoder_start_.hardware;
      t.decoder_realtime_status = decoder_start_.realtime_status;
    }
#endif
    t.video_reference_only = reference_only_.load();
    t.video_decode_errors = video_decode_errors_.load();
    t.audio_plc_frames = audio_plc_frames_.load();
    t.audio_fec_frames = audio_fec_frames_.load();
    t.video_incomplete_drops = video_incomplete_drops_.load();
    t.video_sender_expired = video_sender_expired_.load();
    t.reordered_fragments = reordered_fragments_.load();
    t.target_bitrate_bps = static_cast<std::uint32_t>(target_bitrate_bps());
    t.target_fps = static_cast<std::uint32_t>(target_fps_.load());
    t.jitter_ms = jitter_ms_.load();
    t.loss_permille = loss_permille_.load();
    t.local_mic_rms = local_mic_rms_.load();
    std::lock_guard<std::mutex> lk(frame_mu_);
    t.video_published = remote_frame_seq_;
    t.video_codec = video_codec_name_;
    if (t.tx_video_frames) t.tx_video_codec = sent_h264_.load() ? "h264-vt" : "jpeg";
    // Legacy readers can still request JPEG snapshots. The binary call
    // path keeps just one copy and never pays for speculative Base64.
    if (include_legacy_b64) {
      if (local_is_jpeg_ && !local_rgba_.empty())
        t.local_video_jpeg_b64 = base64_encode(local_rgba_);
      if (remote_is_jpeg_ && !remote_rgba_.empty())
        t.remote_video_jpeg_b64 = base64_encode(remote_rgba_);
    }
    t.last_error = last_error_;
    return t;
  }

 private:
  std::uint32_t elapsed_ms() const noexcept {
    return static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - start_time_)
            .count());
  }

  bool video_expired(qos::Time captured) {
    if (!qos::stale_video(captured, std::chrono::steady_clock::now())) return false;
    ++video_sender_expired_;
    return true;
  }

  bool send_video_payload_paced(sealed::crypto::View payload, bool is_keyframe,
                                std::uint8_t codec_flags, qos::Time captured,
                                VideoSendTrace* trace = nullptr) {
    if (trace) *trace = {};
    std::vector<sealed::media_call::EncryptedMediaPacket> pkts;
    {
      std::lock_guard<std::mutex> lk(video_tx_mu_);
      if (stopped_.load() || video_expired(captured)) return false;
      const std::uint32_t ts_ms = elapsed_ms();
      pkts = participant_.encrypt_video_frame(payload, ts_ms, is_keyframe, codec_flags);
    }
    if (pkts.empty()) return false;

    // Bound pacing per fragment. Queueing downstream remains outside this lock.
    const std::size_t n = pkts.size();
    const auto origin = std::chrono::steady_clock::now();
    if (trace) trace->encrypted = origin;
    // Include the final fragment's minimum pacing delay before spending
    // bandwidth on the first. Counters allocated above remain consumed.
    if (qos::stale_video(captured, origin + sealed::bridge_media::fragment_offset(n - 1, n))) {
      ++video_sender_expired_;
      return false;
    }
    std::size_t sent_count = 0;
    for (std::size_t i = 0; i < n; ++i) {
      // A lost fragment invalidates this picture. Avoid spending the rest
      // of its pacing window on an incomplete frame. Never reuse counters.
      if (stopped_.load() || camera_off_.load() || !send_udp(pkts[i].wire, captured)) break;
      tx_bytes_.fetch_add(pkts[i].wire.size());
      ++sent_count;
      if (i + 1 < n && n > 4) {
        const auto due = origin + sealed::bridge_media::fragment_offset(i + 1, n);
        if (std::chrono::steady_clock::now() < due) {
#if defined(__APPLE__)
          // Producers may overlap. One event queue per sending thread avoids
          // one frame cancelling another frame's one-shot timer.
          thread_local sealed::media_call::MediaDeadline fragment_timer;
          if (fragment_timer.wait_until(due) != sealed::media_call::MediaDeadline::Result::due)
            break;
#else
          std::this_thread::sleep_until(due);
#endif
        }
      }
    }
    if (trace) {
      trace->sent = std::chrono::steady_clock::now();
      trace->fragments = sent_count;
    }
    if (sent_count == n) {
      sent_h264_.store((codec_flags & sealed::media_call::kVideoFlagCodecH264) != 0);
      tx_video_frames_.fetch_add(1);
    }
    return sent_count == n;
  }

  void send_feedback_packet(std::uint16_t loss_pm, std::uint16_t jitter, bool need_keyframe) {
    if (!peer_ready_.load() || stopped_.load()) return;
    std::array<sealed::crypto::Byte, 6> fb{};
    fb[0] = static_cast<sealed::crypto::Byte>((loss_pm >> 8) & 0xFF);
    fb[1] = static_cast<sealed::crypto::Byte>(loss_pm & 0xFF);
    fb[2] = static_cast<sealed::crypto::Byte>((jitter >> 8) & 0xFF);
    fb[3] = static_cast<sealed::crypto::Byte>(jitter & 0xFF);
    fb[4] = need_keyframe ? 1 : 0;
    fb[5] = 1;  // version 1
    std::lock_guard<std::mutex> lk(audio_tx_mu_);
    if (stopped_.load()) return;
    auto pkt = participant_.encrypt_audio_frame(
        fb, elapsed_ms(), sealed::media_call::kAudioFlagFeedback);
    if (send_udp(pkt.wire)) {
      tx_bytes_.fetch_add(pkt.wire.size());
    }
  }

  bool send_udp(sealed::crypto::View wire, std::optional<qos::Time> captured = {}) {
#if !defined(_WIN32)
    std::lock_guard<std::mutex> lk(send_mu_);
    if (sock_fd_ < 0 || !peer_ready_.load()) return false;
    if (captured && video_expired(*captured)) return false;
    struct sockaddr_in dst {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(peer_port_.load());
    dst.sin_addr.s_addr = htonl(route_.peer);
    const auto sent = ::sendto(sock_fd_, wire.data(), wire.size(), MSG_DONTWAIT,
                               reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<ssize_t>(wire.size());
#else
    (void)wire;
    (void)captured;
    return false;
#endif
  }

  void playout_loop() {
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    using Clock = std::chrono::steady_clock;
    sealed::media_call::PlayoutClock clock(Clock::now());
    std::uint64_t window_expected = 0;
    std::uint64_t window_lost = 0;
    auto last_fb = std::chrono::steady_clock::now();

    while (running_.load() && !stopped_.load()) {
#if defined(__APPLE__)
      const auto result = playout_deadline_.wait_until(clock.next);
      if (result == sealed::media_call::MediaDeadline::Result::interrupted) break;
      if (result == sealed::media_call::MediaDeadline::Result::unavailable)
#endif
      {
#if defined(__APPLE__)
        ++playout_timer_failures_;
#endif
        std::unique_lock<std::mutex> lk(jitter_mu_);
        audio_ready_.wait_until(lk, clock.next, [&] {
          return stopped_.load() || Clock::now() >= clock.next;
        });
      }
      if (stopped_.load()) break;
      const auto due = clock.due(Clock::now());
      if (due > 1) ++playout_overruns_;
      playout_skipped_.store(clock.skipped);
      using Action = sealed::media_call::JitterBuffer::Action;
      for (unsigned i = 0; i < due && !stopped_.load(); ++i) {
        sealed::media_call::JitterBuffer::Tick tick;
        {
          std::lock_guard<std::mutex> lk(jitter_mu_);
          tick = audio_jitter_.tick();
        }
        if (!opus_dec_) continue;
        if (tick.action != Action::wait) ++window_expected;
        if (tick.action == Action::try_fec || tick.action == Action::conceal) ++window_lost;
        auto emit_pcm = [&](const std::array<std::int16_t, 960>& pcm) {
          PlayoutCallback cb;
          {
            std::lock_guard<std::mutex> lk(playout_mu_);
            cb = playout_cb_;
          }
          if (cb) cb(pcm);
        };

        try {
          if (tick.action == Action::play) {
            emit_pcm(opus_dec_->decode_frame(tick.packet));
          } else if (tick.action == Action::try_fec) {
            // The decoder can substitute PLC if the packet has no LBRR data.
            emit_pcm(opus_dec_->decode_fec(tick.packet, tick.ahead));
            audio_fec_frames_.fetch_add(1);
          } else if (tick.action == Action::conceal) {
            emit_pcm(opus_dec_->decode_plc());
            audio_plc_frames_.fetch_add(1);
          }
        } catch (...) {
        }
      }

      const auto now = std::chrono::steady_clock::now();
      if (now - last_fb >= std::chrono::milliseconds(500)) {
        const std::uint16_t loss_pm =
            (window_expected > 0)
                ? static_cast<std::uint16_t>((window_lost * 1000ULL) / window_expected)
                : 0;
        loss_permille_.store(loss_pm);
        const bool need_kf = need_keyframe_.exchange(false);
        if (window_expected || need_kf)
          send_feedback_packet(loss_pm, static_cast<std::uint16_t>(std::min<std::uint32_t>(
              jitter_ms_.load(), 65535)), need_kf);
        window_expected = 0;
        window_lost = 0;
        last_fb = now;
      }
    }
  }

  using VideoFrame = sealed::media_call::LossTolerantFrameAssembler::AssembledFrame;

  void publish_jpeg(VideoFrame frame) {
    std::lock_guard<std::mutex> lk(frame_mu_);
    remote_trace_ = {};
    video_codec_name_ = "jpeg";
    remote_rgba_ = std::move(frame.payload);
    remote_w_ = remote_h_ = 0;
    remote_is_jpeg_ = true;
    ++remote_frame_seq_;
  }

#if defined(__APPLE__)
  void decode_loop() {
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
    for (;;) {
      VideoFrame frame;
      bool reference_only = false;
      {
        std::unique_lock<std::mutex> lk(decode_mu_);
        decode_ready_.wait(lk, [this] { return stopped_.load() || !decode_queue_.empty(); });
        if (stopped_.load()) return;
        frame = decode_queue_.take();
        reference_only = decode_queue_.reference_only(frame, std::chrono::steady_clock::now());
      }
      if (!frame.is_h264) {
        publish_jpeg(std::move(frame));
        continue;
      }
      const auto dequeued = std::chrono::steady_clock::now();
      {
        std::lock_guard lk(frame_mu_);
        decoding_trace_ = {frame.assembled_at, dequeued, {}};
      }
      sealed::bridge_media::VideoToolboxH264Decoder::Observation info;
      const bool ok = vt_dec_->decode_annexb(frame.payload.data(), frame.payload.size(),
                                             reference_only, &info);
      if (info.create_us || !ok) {
        std::lock_guard lk(decode_mu_);
        if (!decoder_start_.create_us) decoder_start_ = info;
        if (!ok) {
          ++video_decode_errors_;
          decode_queue_.discard();
          need_keyframe_.store(true);
        }
      }
      if (ok && reference_only) ++reference_only_;
    }
  }
#endif

  void recv_loop() {
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
#endif
#if !defined(_WIN32)
    std::array<sealed::crypto::Byte, 1600> buf{};
    while (running_.load() && !stopped_.load()) {
      struct sockaddr_in src {};
      socklen_t slen = sizeof(src);
      const ssize_t n = ::recvfrom(sock_fd_, buf.data(), buf.size(), 0,
                                   reinterpret_cast<struct sockaddr*>(&src), &slen);
      if (n <= 0) continue;
      const std::uint32_t src_ip = ntohl(src.sin_addr.s_addr);
      const std::uint16_t src_port = ntohs(src.sin_port);
      if (!route_.accepts(src_ip, src_port, peer_port_.load())) continue;

      const sealed::crypto::View wire{buf.data(), static_cast<std::size_t>(n)};
      rx_bytes_.fetch_add(wire.size());
      if (wire.size() <= sealed::media_call::kMediaHeaderBytes) {
        decrypt_failures_.fetch_add(1);
        continue;
      }
      const auto track_byte = wire[1];
      std::optional<sealed::media_call::CallParticipant::DecryptedMedia> dec;
      try {
        if (track_byte == static_cast<sealed::crypto::Byte>(sealed::media_call::TrackKind::audio)) {
          std::lock_guard<std::mutex> lk(audio_rx_mu_);
          if (stopped_.load()) break;
          dec = participant_.decrypt_audio_packet(wire);
        } else if (track_byte == static_cast<sealed::crypto::Byte>(sealed::media_call::TrackKind::video)) {
          std::lock_guard<std::mutex> lk(video_rx_mu_);
          if (stopped_.load()) break;
          dec = participant_.decrypt_video_packet(wire);
        }
      } catch (...) {
        decrypt_failures_.fetch_add(1);
        continue;
      }
      if (!dec) {
        decrypt_failures_.fetch_add(1);
        continue;
      }

      if (dec->header.track == sealed::media_call::TrackKind::audio) {
        if ((dec->header.flags & sealed::media_call::kAudioFlagFeedback) != 0) {
          if (dec->header.flags == sealed::media_call::kAudioFlagFeedback &&
              dec->payload.size() == 6 && dec->payload[5] == 1 && dec->payload[4] <= 1) {
            const std::uint16_t loss_pm =
                (static_cast<std::uint16_t>(dec->payload[0]) << 8) | dec->payload[1];
            const std::uint16_t jit =
                (static_cast<std::uint16_t>(dec->payload[2]) << 8) | dec->payload[3];
            if (loss_pm > 1000) continue;
            const bool req_kf = dec->payload[4] != 0;
            aimd_.on_feedback(loss_pm, jit);
            const int new_br = aimd_.target_bitrate_bps();
            const int new_fps = aimd_.target_fps();
            target_bitrate_bps_.store(new_br);
            target_fps_.store(new_fps);
            RateUpdateCallback rcb;
            {
              std::lock_guard<std::mutex> lk(rate_cb_mu_);
              rcb = rate_cb_;
            }
            if (rcb) rcb(target_bitrate_bps(), new_fps, req_kf);
          }
          continue;
        }
        if (dec->header.flags != 0 || dec->payload.empty()) continue;
        rx_audio_frames_.fetch_add(1);
        const std::uint32_t now_ms = elapsed_ms();
        if (last_audio_rx_ms_ > 0 && last_audio_tx_ms_ > 0) {
          // Difference the two clock intervals, including modulo-2^32 rollover.
          const std::int64_t transit_delta =
              static_cast<std::int32_t>((now_ms - last_audio_rx_ms_) -
                                        (dec->header.timestamp_ms - last_audio_tx_ms_));
          const double d = static_cast<double>(std::abs(transit_delta));
          jitter_est_ms_ = jitter_est_ms_ + (d - jitter_est_ms_) / 16.0;
          jitter_ms_.store(static_cast<std::uint32_t>(jitter_est_ms_));
        }
        last_audio_rx_ms_ = now_ms;
        last_audio_tx_ms_ = dec->header.timestamp_ms;

        std::lock_guard<std::mutex> lk(jitter_mu_);
        if (!jitter_init_) {
          audio_jitter_ = sealed::media_call::JitterBuffer(kAudioWindow, dec->header.seq);
          jitter_init_ = true;
        }
        const auto before = audio_jitter_.expected_seq();
        (void)audio_jitter_.push(dec->header.seq, std::move(dec->payload));
        if (audio_jitter_.expected_seq() != before) ++audio_resets_;
        audio_ready_.notify_one();
      } else if (dec->header.track == sealed::media_call::TrackKind::video && video_enabled_.load()) {
        const auto prev_drops = video_reasm_.dropped_incomplete();
        auto assembled = video_reasm_.push(*dec);
        if (video_reasm_.dropped_incomplete() > prev_drops) {
          video_incomplete_drops_.store(video_reasm_.dropped_incomplete());
          need_keyframe_.store(true);
        }
        reordered_fragments_.store(video_reasm_.reordered_fragments());
        if (assembled) {
          rx_video_frames_.fetch_add(1);
#if defined(__APPLE__)
          assembled->assembled_at = std::chrono::steady_clock::now();
          // Keep both codecs ordered. Never wait for VideoToolbox, a frame
          // poll or JPEG conversion on the shared voice receive thread.
          {
            std::lock_guard<std::mutex> lk(decode_mu_);
            if (!decode_queue_.push(std::move(*assembled))) need_keyframe_.store(true);
          }
          decode_ready_.notify_one();
#else
          if (!assembled->is_h264) publish_jpeg(std::move(*assembled));
#endif
        }
      }
    }
#endif
  }

  sealed::media_call::CallParticipant participant_;
  std::uint16_t peer_slot_ = 0;
  sealed::preview_lan::Route route_;
#if !defined(_WIN32)
  int sock_fd_ = -1;
#endif
  std::uint16_t local_port_ = 0;
  std::atomic<std::uint16_t> peer_port_{0};
  std::atomic<bool> video_enabled_{false};
  std::atomic<bool> muted_{false};
  std::atomic<bool> camera_off_{false};
  std::atomic<bool> peer_ready_{false};
  std::atomic<bool> running_{false};
  std::atomic<bool> stopped_{false};
  std::chrono::steady_clock::time_point start_time_;

  // Independent per-track locks (audio TX, video TX, audio RX, video RX).
  std::mutex send_mu_;  // Single datagram only. Never held across video pacing or joins.
  std::mutex audio_tx_mu_;
  std::mutex video_tx_mu_;
  std::mutex audio_rx_mu_;
  std::mutex video_rx_mu_;
  std::unique_ptr<sealed::media_call::OpusCodec> opus_enc_;
  sealed::media_call::OpusCodec::Scratch opus_scratch_{};
  std::unique_ptr<sealed::media_call::OpusCodec> opus_dec_;

#if defined(__APPLE__)
  sealed::media_call::MediaDeadline playout_deadline_;
#endif
  std::atomic<std::uint64_t> playout_timer_failures_{0};
  std::condition_variable audio_ready_;
  std::mutex jitter_mu_;
  bool jitter_init_ = false;
  static constexpr std::size_t kAudioWindow = 8;  // 160 ms maximum sequence span
  sealed::media_call::JitterBuffer audio_jitter_{kAudioWindow, 0};
  std::uint32_t last_audio_rx_ms_ = 0;
  std::uint32_t last_audio_tx_ms_ = 0;
  double jitter_est_ms_ = 0.0;

  sealed::media_call::LossTolerantFrameAssembler video_reasm_;
  sealed::media_call::AimdRateController aimd_;
#if defined(__APPLE__)
  mutable std::mutex decode_mu_;
  sealed::bridge_media::VideoToolboxH264Decoder::Observation decoder_start_{};
  std::condition_variable decode_ready_;
  sealed::media_call::VideoDecodeQueue decode_queue_;
  std::thread decode_thread_;
  std::unique_ptr<sealed::bridge_media::VideoToolboxH264Decoder> vt_dec_;
#endif

  std::thread recv_thread_;
  std::thread playout_thread_;

  std::mutex playout_mu_;
  PlayoutCallback playout_cb_;
  std::mutex rate_cb_mu_;
  RateUpdateCallback rate_cb_;

  mutable std::mutex frame_mu_;
  std::vector<std::uint8_t> local_rgba_;
  std::uint32_t local_w_ = 0;
  std::uint32_t local_h_ = 0;
  bool local_is_jpeg_ = true;
  std::uint32_t local_frame_seq_ = 0;

  VideoReceiveTrace decoding_trace_{}, remote_trace_{};
  std::vector<std::uint8_t> remote_rgba_;
  std::uint32_t remote_w_ = 0;
  std::uint32_t remote_h_ = 0;
  bool remote_is_jpeg_ = true;
  std::uint32_t remote_frame_seq_ = 0;

  std::atomic<bool> sent_h264_{false};
  std::string video_codec_name_ = "pending";
  std::string last_error_;

  std::atomic<std::uint64_t> tx_audio_frames_{0};
  std::atomic<std::uint64_t> rx_audio_frames_{0};
  std::atomic<std::uint64_t> tx_video_frames_{0};
  std::atomic<std::uint64_t> rx_video_frames_{0};
  std::atomic<std::uint64_t> tx_bytes_{0};
  std::atomic<std::uint64_t> rx_bytes_{0};
  std::atomic<std::uint64_t> decrypt_failures_{0};
  std::atomic<std::uint64_t> audio_resets_{0}, playout_overruns_{0}, playout_skipped_{0};
  std::atomic<std::uint64_t> reference_only_{0}, video_decode_errors_{0};
  std::atomic<std::uint64_t> audio_plc_frames_{0};
  std::atomic<std::uint64_t> audio_fec_frames_{0};
  std::atomic<std::uint64_t> video_incomplete_drops_{0};
  std::atomic<std::uint64_t> video_sender_expired_{0};
  std::atomic<std::uint64_t> reordered_fragments_{0};
  std::atomic<int> target_bitrate_bps_{900000};
  std::atomic<int> target_fps_{30};
  std::atomic<std::uint32_t> jitter_ms_{0};
  std::atomic<std::uint32_t> loss_permille_{0};
  std::atomic<bool> need_keyframe_{false};
  std::atomic<double> local_mic_rms_{0.0};
};

}  // namespace sealed::bridge_call
