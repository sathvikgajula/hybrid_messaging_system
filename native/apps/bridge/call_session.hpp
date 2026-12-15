#pragma once

// Sealed V3 — Real Native Bidirectional Encrypted Audio/Video Call Media Engine (Qt-Free)
//
// Uses our existing reviewed `sealed-media-call` primitives directly:
//   - RFC 9605 SFrame 0x0005 (`AES_256_GCM_SHA512_128`) keyed via HKDF-SHA-384 from the
//     D2b-authenticated 32-byte call secret
//   - Real `libopus` 48 kHz mono 20 ms VoIP audio (`OpusCodec`) with FEC/PLC
//   - Bounded MTU-fragmented JPEG-over-SFrame video (`CallParticipant::encrypt_video_frame` +
//     reassembly matching Qt `preview_call.hpp` wire format!)
//   - Loopback / pinned private LAN POSIX UDP transport (`preview_lan::route`)
//   - Cleanly hooks into macOS `AVAudioEngine` + `AVCaptureSession` (or synthetic media frames
//     for headless CI / two-profile automated tests) with instant stop & key erasure on hangup/lock.

#include "sealed/call_signal.hpp"
#include "sealed/crypto.hpp"
#include "sealed/media_call.hpp"
#include "sealed/preview_lan.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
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
  double local_mic_rms = 0.0;
  std::string local_video_jpeg_b64;
  std::string remote_video_jpeg_b64;
  std::string last_error;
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

// Reassembles MTU-fragmented SFrame video frames (matching preview_call.hpp wire format).
class VideoFrameReassembler {
 public:
  void clear() {
    cur_ts_ = 0;
    buf_.clear();
  }

  std::optional<sealed::crypto::Bytes> push(const sealed::media_call::CallParticipant::DecryptedMedia& m) {
    if (m.header.timestamp_ms != cur_ts_) {
      cur_ts_ = m.header.timestamp_ms;
      buf_.clear();
    }
    if (buf_.size() + m.payload.size() > sealed::preview_call::kMaxVideoFrameBytes) {
      buf_.clear();
      return std::nullopt;
    }
    buf_.insert(buf_.end(), m.payload.begin(), m.payload.end());
    if ((m.header.flags & sealed::media_call::kVideoFlagEndOfFrame) != 0) {
      auto complete = std::move(buf_);
      buf_.clear();
      if (complete.size() >= 4 && complete[0] == 0xFF && complete[1] == 0xD8) {
        return complete;
      }
    }
    return std::nullopt;
  }

 private:
  std::uint32_t cur_ts_ = 0;
  sealed::crypto::Bytes buf_;
};

class NativeCallSession {
 public:
  using PlayoutCallback = std::function<void(const std::array<std::int16_t, 960>&)>;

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
        video_enabled_(enable_video) {
    route_ = sealed::preview_lan::route(std::getenv("SEALED_LAN_IP"),
                                        std::getenv("SEALED_PREVIEW_HOME"), peer_dev);
    participant_.install_local_epoch(1, secret);
    participant_.install_peer_epoch(peer_slot_, peer_dev, 1, secret);

#if !defined(_WIN32)
    sock_fd_ = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (sock_fd_ < 0) {
      throw std::runtime_error("Failed to create UDP media socket");
    }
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
    tv.tv_usec = 40000;  // 40 ms recv timeout for responsive shutdown
    (void)::setsockopt(sock_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
    if (sealed::media_call::OpusCodec::available()) {
      opus_enc_ = std::make_unique<sealed::media_call::OpusCodec>(24000);
      opus_dec_ = std::make_unique<sealed::media_call::OpusCodec>(24000);
    }
  }

  ~NativeCallSession() { stop(); }

  NativeCallSession(const NativeCallSession&) = delete;
  NativeCallSession& operator=(const NativeCallSession&) = delete;

  std::uint16_t local_port() const noexcept { return local_port_; }
  bool video_enabled() const noexcept { return video_enabled_.load(); }
  void set_muted(bool m) noexcept { muted_.store(m); }
  void set_camera_off(bool off) noexcept { camera_off_.store(off); }
  void set_playout_callback(PlayoutCallback cb) {
    std::lock_guard<std::mutex> lk(playout_mu_);
    playout_cb_ = std::move(cb);
  }

  void connect_peer(std::uint16_t peer_port) {
    if (peer_port == 0) return;
    peer_port_.store(peer_port);
    peer_ready_.store(true);
    bool expected = false;
    if (running_.compare_exchange_strong(expected, true)) {
      recv_thread_ = std::thread([this]() { recv_loop(); });
    }
  }

  // Feed 960 mono 48 kHz int16 PCM samples (20 ms) from hardware mic OR synthetic generator.
  void send_audio_pcm(const std::array<std::int16_t, 960>& pcm) {
    if (!peer_ready_.load() || stopped_.load() || muted_.load()) return;
    double sum = 0.0;
    for (auto s : pcm) {
      const double f = static_cast<double>(s) / 32768.0;
      sum += f * f;
    }
    local_mic_rms_.store(std::min(1.0, std::sqrt(sum / 960.0) * 4.0));

    sealed::crypto::Bytes encoded;
    {
      std::lock_guard<std::mutex> lk(tx_mu_);
      if (stopped_.load()) return;
      if (opus_enc_) {
        encoded = opus_enc_->encode_frame(pcm);
      } else {
        // Fallback raw PCM if built without libopus (tests only)
        encoded.resize(pcm.size() * 2);
        std::memcpy(encoded.data(), pcm.data(), encoded.size());
      }
      audio_ts_ms_ += 20;
      auto pkt = participant_.encrypt_audio_frame(encoded, audio_ts_ms_);
      if (send_udp(pkt.wire)) {
        tx_audio_frames_.fetch_add(1);
        tx_bytes_.fetch_add(pkt.wire.size());
      }
    }
  }

  // Feed a bounded JPEG frame (<= 256 KiB) from hardware camera OR synthetic frame generator.
  void send_video_jpeg(sealed::crypto::View jpeg_bytes) {
    if (stopped_.load() || !video_enabled_.load() || camera_off_.load()) return;
    if (jpeg_bytes.size() < 4 || jpeg_bytes.size() > sealed::preview_call::kMaxVideoFrameBytes) {
      return;
    }
    {
      std::lock_guard<std::mutex> lk(frame_mu_);
      local_video_b64_ = base64_encode(jpeg_bytes);
    }
    if (!peer_ready_.load()) return;
    std::lock_guard<std::mutex> lk(tx_mu_);
    if (stopped_.load()) return;
    video_ts_ms_ += 100;
    auto pkts = participant_.encrypt_video_frame(jpeg_bytes, video_ts_ms_, true);
    bool sent_any = false;
    for (const auto& p : pkts) {
      if (send_udp(p.wire)) {
        tx_bytes_.fetch_add(p.wire.size());
        sent_any = true;
      }
    }
    if (sent_any) tx_video_frames_.fetch_add(1);
  }

  void stop() noexcept {
    if (stopped_.exchange(true)) return;
    peer_ready_.store(false);
    running_.store(false);
#if !defined(_WIN32)
    if (sock_fd_ >= 0) {
      ::shutdown(sock_fd_, SHUT_RDWR);
      ::close(sock_fd_);
      sock_fd_ = -1;
    }
#endif
    if (recv_thread_.joinable()) {
      recv_thread_.join();
    }
    {
      std::lock_guard<std::mutex> lk(playout_mu_);
      playout_cb_ = nullptr;
    }
    {
      std::lock_guard<std::mutex> lk(tx_mu_);
      participant_.end_call();
    }
    {
      std::lock_guard<std::mutex> lk(frame_mu_);
      local_video_b64_.clear();
      remote_video_b64_.clear();
    }
  }

  CallMediaTelemetry telemetry() const {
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
    t.local_mic_rms = local_mic_rms_.load();
    std::lock_guard<std::mutex> lk(frame_mu_);
    t.local_video_jpeg_b64 = local_video_b64_;
    t.remote_video_jpeg_b64 = remote_video_b64_;
    t.last_error = last_error_;
    return t;
  }

 private:
  bool send_udp(sealed::crypto::View wire) {
#if !defined(_WIN32)
    if (sock_fd_ < 0 || !peer_ready_.load()) return false;
    struct sockaddr_in dst {};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(peer_port_.load());
    dst.sin_addr.s_addr = htonl(route_.peer);
    const auto sent = ::sendto(sock_fd_, wire.data(), wire.size(), 0,
                               reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<ssize_t>(wire.size());
#else
    (void)wire;
    return false;
#endif
  }

  void recv_loop() {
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

      rx_bytes_.fetch_add(static_cast<std::uint64_t>(n));
      std::optional<sealed::media_call::CallParticipant::DecryptedMedia> dec;
      try {
        std::lock_guard<std::mutex> lk(tx_mu_);
        if (stopped_.load()) break;
        dec = participant_.decrypt_packet({buf.data(), static_cast<std::size_t>(n)});
      } catch (...) {
        decrypt_failures_.fetch_add(1);
        continue;
      }
      if (!dec) {
        decrypt_failures_.fetch_add(1);
        continue;
      }
      if (dec->header.track == sealed::media_call::TrackKind::audio) {
        rx_audio_frames_.fetch_add(1);
        if (opus_dec_) {
          try {
            const auto pcm = opus_dec_->decode_frame(dec->payload);
            PlayoutCallback cb;
            {
              std::lock_guard<std::mutex> lk(playout_mu_);
              cb = playout_cb_;
            }
            if (cb) cb(pcm);
          } catch (...) {
          }
        }
      } else if (dec->header.track == sealed::media_call::TrackKind::video && video_enabled_.load()) {
        if (auto jpeg = video_reasm_.push(*dec)) {
          rx_video_frames_.fetch_add(1);
          std::lock_guard<std::mutex> lk(frame_mu_);
          remote_video_b64_ = base64_encode(*jpeg);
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

  std::mutex tx_mu_;
  std::unique_ptr<sealed::media_call::OpusCodec> opus_enc_;
  std::unique_ptr<sealed::media_call::OpusCodec> opus_dec_;
  std::uint32_t audio_ts_ms_ = 0;
  std::uint32_t video_ts_ms_ = 0;

  sealed::preview_lan::JpegReceiver video_reasm_;
  std::thread recv_thread_;

  std::mutex playout_mu_;
  PlayoutCallback playout_cb_;

  std::atomic<std::uint64_t> tx_audio_frames_{0};
  std::atomic<std::uint64_t> rx_audio_frames_{0};
  std::atomic<std::uint64_t> tx_video_frames_{0};
  std::atomic<std::uint64_t> rx_video_frames_{0};
  std::atomic<std::uint64_t> tx_bytes_{0};
  std::atomic<std::uint64_t> rx_bytes_{0};
  std::atomic<std::uint64_t> decrypt_failures_{0};
  std::atomic<double> local_mic_rms_{0.0};

  mutable std::mutex frame_mu_;
  std::string local_video_b64_;
  std::string remote_video_b64_;
  std::string last_error_;
};

}  // namespace sealed::bridge_call
