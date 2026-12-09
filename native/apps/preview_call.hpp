#pragma once

// Sealed private-preview audio/video call session:
// - D2b-signaled call context + RFC 9605 SFrame + libopus 48 kHz VoIP + JPEG-over-SFrame video.
// - Loopback UDP transport only (127.0.0.1); not an internet NAT/TURN calling stack.
// - Requires SEALED_HAVE_MEDIA_CALL and SEALED_HAVE_QT_MULTIMEDIA.

#include "sealed/media_call.hpp"

#include <openssl/crypto.h>

#include <QAudioDevice>
#include <QAudioFormat>
#include <QAudioSink>
#include <QAudioSource>
#include <QBuffer>
#include <QByteArray>
#include <QCamera>
#include <QCameraDevice>
#include <QHostAddress>
#include <QIODevice>
#include <QImage>
#include <QMediaCaptureSession>
#include <QMediaDevices>
#include <QObject>
#include <QTimer>
#include <QUdpSocket>
#include <QVideoFrame>
#include <QVideoSink>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace sealed::preview_call {

inline constexpr char kSignalMagic[8] = {'S', 'C', 'A', 'L', 'L', '1', 0, 0};
inline constexpr std::size_t kSignalWireSize = 8 + 1 + 16 + 2 + 32 + 1;  // 60 bytes
inline constexpr std::size_t kMaxVideoFrameBytes = 256 * 1024;
inline constexpr std::size_t kMaxPcmBufferSamples = 48000;  // 1 second bounded cap

enum class SignalKind : std::uint8_t { offer = 1, accept = 2, reject = 3, end = 4 };

struct CallSignal {
  SignalKind kind = SignalKind::offer;
  std::array<std::uint8_t, 16> call_id{};
  std::uint16_t udp_port = 0;
  std::array<std::uint8_t, 32> secret{};
  bool video = false;

  void cleanse() noexcept {
    OPENSSL_cleanse(secret.data(), secret.size());
  }
};

inline sealed::crypto::Bytes encode_signal(const CallSignal& s) {
  sealed::crypto::Bytes out;
  out.reserve(kSignalWireSize);
  out.insert(out.end(), kSignalMagic, kSignalMagic + 8);
  out.push_back(static_cast<sealed::crypto::Byte>(s.kind));
  out.insert(out.end(), s.call_id.begin(), s.call_id.end());
  out.push_back(static_cast<sealed::crypto::Byte>((s.udp_port >> 8) & 0xff));
  out.push_back(static_cast<sealed::crypto::Byte>(s.udp_port & 0xff));
  out.insert(out.end(), s.secret.begin(), s.secret.end());
  out.push_back(static_cast<sealed::crypto::Byte>(s.video ? 1 : 0));
  return out;
}

inline std::optional<CallSignal> decode_signal(sealed::crypto::View wire) {
  // Reject malformed or trailing payloads strictly.
  if (wire.size() != kSignalWireSize && wire.size() != kSignalWireSize - 1) {
    return std::nullopt;
  }
  if (std::memcmp(wire.data(), kSignalMagic, 8) != 0) {
    return std::nullopt;
  }
  const std::uint8_t raw_kind = wire[8];
  if (raw_kind < 1 || raw_kind > 4) {
    return std::nullopt;
  }
  CallSignal s{};
  s.kind = static_cast<SignalKind>(raw_kind);
  std::copy_n(wire.begin() + 9, 16, s.call_id.begin());
  bool all_zero_id = true;
  for (auto b : s.call_id) {
    if (b != 0) {
      all_zero_id = false;
      break;
    }
  }
  if (all_zero_id) {
    return std::nullopt;
  }
  s.udp_port = static_cast<std::uint16_t>((wire[25] << 8) | wire[26]);
  std::copy_n(wire.begin() + 27, 32, s.secret.begin());
  if (wire.size() == kSignalWireSize) {
    if (wire[59] > 1) return std::nullopt;
    s.video = wire[59] != 0;
  }
  return s;
}

inline bool is_call_signal_wire(sealed::crypto::View wire) {
  return wire.size() >= 8 && std::memcmp(wire.data(), kSignalMagic, 8) == 0 &&
         decode_signal(wire).has_value();
}

class AudioCallSession : public QObject {
 public:
  struct DeviceConfig {
    QAudioDevice audio_input;
    QAudioDevice audio_output;
    QCameraDevice video_input;
  };

  AudioCallSession(QObject* parent, sealed::media_call::DeviceId local_dev,
                   sealed::media_call::DeviceId peer_dev, sealed::media_call::CallId call_id,
                   sealed::media_call::SessionId session_id, std::uint16_t local_slot,
                   std::uint16_t peer_slot, sealed::crypto::View secret, bool enable_video = false,
                   DeviceConfig devices = {})
      : QObject(parent),
        local_dev_(local_dev),
        peer_dev_(peer_dev),
        participant_(call_id, session_id, local_dev, local_slot),
        peer_slot_(peer_slot),
        video_enabled_(enable_video),
        devices_(std::move(devices)) {
    secret_.assign(secret.begin(), secret.end());
    participant_.install_local_epoch(1, secret_);
    participant_.install_peer_epoch(peer_slot_, peer_dev_, 1, secret_);

    sock_ = new QUdpSocket(this);
    if (!sock_->bind(QHostAddress::LocalHost, 0)) {
      last_error_ = "Unable to bind loopback media UDP socket";
    } else {
      local_port_ = sock_->localPort();
      connect(sock_, &QUdpSocket::readyRead, this, &AudioCallSession::on_datagram);
    }

    start_audio_input(devices_.audio_input.isNull() ? QMediaDevices::defaultAudioInput()
                                                    : devices_.audio_input);
    start_audio_output(devices_.audio_output.isNull() ? QMediaDevices::defaultAudioOutput()
                                                      : devices_.audio_output);

    encode_timer_ = new QTimer(this);
    connect(encode_timer_, &QTimer::timeout, this, &AudioCallSession::on_encode_tick);
    encode_timer_->start(20);

    if (video_enabled_) {
      const auto cams = QMediaDevices::videoInputs();
      QCameraDevice chosen = devices_.video_input;
      if (chosen.isNull() && !cams.isEmpty()) {
        chosen = cams.front();
      }
      start_camera(chosen);
    }
  }

  ~AudioCallSession() override { hangup(); }

  quint16 local_port() const { return local_port_; }
  bool video_enabled() const { return video_enabled_; }
  bool has_audio_input() const { return source_ != nullptr && mic_ != nullptr; }
  bool has_audio_output() const { return sink_ != nullptr && speaker_ != nullptr; }
  bool has_camera() const { return camera_ != nullptr; }
  const std::string& last_error() const { return last_error_; }

  void set_remote_video_callback(std::function<void(const QImage&)> cb) {
    on_remote_frame_ = std::move(cb);
  }
  void set_local_video_callback(std::function<void(const QImage&)> cb) {
    on_local_frame_ = std::move(cb);
  }

  void set_peer_endpoint(quint16 port) {
    peer_port_ = port;
    peer_ready_ = port != 0;
  }

  void set_muted(bool m) { muted_ = m; }
  bool is_muted() const { return muted_; }

  void set_audio_input_device(const QAudioDevice& dev) {
    if (ended_) return;
    devices_.audio_input = dev;
    start_audio_input(dev);
  }

  void set_audio_output_device(const QAudioDevice& dev) {
    if (ended_) return;
    devices_.audio_output = dev;
    start_audio_output(dev);
  }

  void set_camera_device(const QCameraDevice& dev) {
    if (ended_) return;
    devices_.video_input = dev;
    if (video_enabled_) {
      start_camera(dev);
    }
  }

  void set_camera_enabled(bool on) {
    if (ended_) return;
    video_enabled_ = on;
    if (on) {
      if (!camera_) {
        const auto cams = QMediaDevices::videoInputs();
        QCameraDevice chosen = devices_.video_input;
        if (chosen.isNull() && !cams.isEmpty()) chosen = cams.front();
        start_camera(chosen);
      } else {
        camera_->start();
      }
    } else if (camera_) {
      camera_->stop();
    }
  }

  void hangup() {
    if (ended_) return;
    ended_ = true;
    peer_ready_ = false;
    on_remote_frame_ = nullptr;
    on_local_frame_ = nullptr;
    if (encode_timer_) {
      encode_timer_->stop();
    }
    stop_audio_input();
    stop_audio_output();
    stop_camera();
    if (sock_) {
      sock_->close();
    }
    pcm_in_buf_.clear();
    video_reasm_.clear();
    participant_.end_call();
    if (!secret_.empty()) {
      OPENSSL_cleanse(secret_.data(), secret_.size());
      secret_.clear();
    }
  }

 private:
  static QAudioFormat target_opus_format() {
    QAudioFormat fmt;
    fmt.setSampleRate(sealed::media_call::OpusCodec::kSampleRate);
    fmt.setChannelCount(1);
    fmt.setSampleFormat(QAudioFormat::Int16);
    return fmt;
  }

  void stop_audio_input() {
    if (source_) {
      source_->stop();
      source_->deleteLater();
      source_ = nullptr;
    }
    mic_ = nullptr;
  }

  void stop_audio_output() {
    if (sink_) {
      sink_->stop();
      sink_->deleteLater();
      sink_ = nullptr;
    }
    speaker_ = nullptr;
  }

  void stop_camera() {
    if (camera_) {
      camera_->stop();
      camera_->deleteLater();
      camera_ = nullptr;
    }
    if (capture_) {
      capture_->setCamera(nullptr);
      capture_->setVideoSink(nullptr);
      capture_->deleteLater();
      capture_ = nullptr;
    }
    if (video_sink_) {
      video_sink_->deleteLater();
      video_sink_ = nullptr;
    }
  }

  void start_audio_input(const QAudioDevice& dev) {
    stop_audio_input();
    pcm_in_buf_.clear();
    if (dev.isNull()) {
      last_error_ = "No microphone device available";
      return;
    }
    QAudioFormat fmt = target_opus_format();
    if (!dev.isFormatSupported(fmt)) {
      fmt = dev.preferredFormat();
    }
    if (!fmt.isValid() || fmt.channelCount() <= 0 || fmt.sampleRate() <= 0) {
      last_error_ = "Unsupported microphone audio format";
      return;
    }
    in_fmt_ = fmt;
    source_ = new QAudioSource(dev, in_fmt_, this);
    mic_ = source_->start();
    if (!mic_) {
      last_error_ = "Failed to start microphone capture";
    }
  }

  void start_audio_output(const QAudioDevice& dev) {
    stop_audio_output();
    if (dev.isNull()) {
      if (last_error_.empty()) last_error_ = "No speaker device available";
      return;
    }
    QAudioFormat fmt = target_opus_format();
    if (!dev.isFormatSupported(fmt)) {
      fmt = dev.preferredFormat();
    }
    if (!fmt.isValid() || fmt.channelCount() <= 0 || fmt.sampleRate() <= 0) {
      if (last_error_.empty()) last_error_ = "Unsupported speaker audio format";
      return;
    }
    out_fmt_ = fmt;
    sink_ = new QAudioSink(dev, out_fmt_, this);
    speaker_ = sink_->start();
  }

  void start_camera(const QCameraDevice& dev) {
    stop_camera();
    if (dev.isNull()) {
      if (last_error_.empty()) last_error_ = "No camera device available";
      return;
    }
    camera_ = new QCamera(dev, this);
    video_sink_ = new QVideoSink(this);
    capture_ = new QMediaCaptureSession(this);
    capture_->setCamera(camera_);
    capture_->setVideoSink(video_sink_);
    connect(video_sink_, &QVideoSink::videoFrameChanged, this,
            &AudioCallSession::on_video_frame);
    camera_->start();
  }

  // Converts raw captured bytes in `in_fmt_` to 48 kHz mono Int16 samples and appends to bounded buffer.
  void ingest_mic_bytes(const QByteArray& raw) {
    const int ch = in_fmt_.channelCount();
    const int bpf = in_fmt_.bytesPerFrame();
    if (ch <= 0 || bpf <= 0 || raw.isEmpty()) return;
    const int frames = raw.size() / bpf;
    if (frames <= 0) return;

    std::vector<float> mono(static_cast<std::size_t>(frames), 0.0f);
    const auto* base = reinterpret_cast<const unsigned char*>(raw.constData());
    const auto sf = in_fmt_.sampleFormat();
    for (int f = 0; f < frames; ++f) {
      float acc = 0.0f;
      for (int c = 0; c < ch; ++c) {
        const auto* ptr = base + f * bpf + c * in_fmt_.bytesPerSample();
        float s = 0.0f;
        if (sf == QAudioFormat::Int16) {
          std::int16_t v = 0;
          std::memcpy(&v, ptr, sizeof(v));
          s = static_cast<float>(v) / 32768.0f;
        } else if (sf == QAudioFormat::Float) {
          std::memcpy(&s, ptr, sizeof(s));
        } else if (sf == QAudioFormat::Int32) {
          std::int32_t v = 0;
          std::memcpy(&v, ptr, sizeof(v));
          s = static_cast<float>(v) / 2147483648.0f;
        } else if (sf == QAudioFormat::UInt8) {
          s = (static_cast<float>(*ptr) - 128.0f) / 128.0f;
        }
        acc += s;
      }
      mono[static_cast<std::size_t>(f)] = acc / static_cast<float>(ch);
    }

    const int src_rate = in_fmt_.sampleRate();
    constexpr int dst_rate = sealed::media_call::OpusCodec::kSampleRate;
    if (src_rate == dst_rate) {
      for (float s : mono) {
        const float clamped = std::clamp(s, -1.0f, 1.0f);
        pcm_in_buf_.push_back(static_cast<std::int16_t>(std::lrint(clamped * 32767.0f)));
      }
    } else {
      const double ratio = static_cast<double>(src_rate) / static_cast<double>(dst_rate);
      const int out_n = static_cast<int>(static_cast<double>(frames) / ratio);
      for (int i = 0; i < out_n; ++i) {
        const double pos = static_cast<double>(i) * ratio;
        const int idx = std::min(static_cast<int>(pos), frames - 1);
        const int idx2 = std::min(idx + 1, frames - 1);
        const float frac = static_cast<float>(pos - static_cast<double>(idx));
        const float s = mono[static_cast<std::size_t>(idx)] * (1.0f - frac) +
                        mono[static_cast<std::size_t>(idx2)] * frac;
        const float clamped = std::clamp(s, -1.0f, 1.0f);
        pcm_in_buf_.push_back(static_cast<std::int16_t>(std::lrint(clamped * 32767.0f)));
      }
    }
    if (pcm_in_buf_.size() > kMaxPcmBufferSamples) {
      pcm_in_buf_.erase(pcm_in_buf_.begin(),
                        pcm_in_buf_.end() - static_cast<std::ptrdiff_t>(kMaxPcmBufferSamples));
    }
  }

  void play_opus_pcm(const std::array<std::int16_t, sealed::media_call::OpusCodec::kFrameSamples>& pcm) {
    if (!speaker_) return;
    const int dst_rate = out_fmt_.sampleRate();
    const int ch = out_fmt_.channelCount();
    const auto sf = out_fmt_.sampleFormat();
    if (dst_rate == sealed::media_call::OpusCodec::kSampleRate && ch == 1 &&
        sf == QAudioFormat::Int16) {
      speaker_->write(reinterpret_cast<const char*>(pcm.data()),
                      static_cast<qint64>(pcm.size() * sizeof(std::int16_t)));
      return;
    }
    const double ratio =
        static_cast<double>(sealed::media_call::OpusCodec::kSampleRate) / static_cast<double>(dst_rate);
    const int out_frames = static_cast<int>(static_cast<double>(pcm.size()) / ratio);
    QByteArray out(out_frames * out_fmt_.bytesPerFrame(), '\0');
    auto* base = reinterpret_cast<unsigned char*>(out.data());
    for (int f = 0; f < out_frames; ++f) {
      const int src_i = std::min(static_cast<int>(static_cast<double>(f) * ratio),
                                 static_cast<int>(pcm.size()) - 1);
      const float s = static_cast<float>(pcm[static_cast<std::size_t>(src_i)]) / 32768.0f;
      for (int c = 0; c < ch; ++c) {
        auto* ptr = base + f * out_fmt_.bytesPerFrame() + c * out_fmt_.bytesPerSample();
        if (sf == QAudioFormat::Int16) {
          const std::int16_t v = pcm[static_cast<std::size_t>(src_i)];
          std::memcpy(ptr, &v, sizeof(v));
        } else if (sf == QAudioFormat::Float) {
          std::memcpy(ptr, &s, sizeof(s));
        } else if (sf == QAudioFormat::Int32) {
          const std::int32_t v = static_cast<std::int32_t>(s * 2147483647.0f);
          std::memcpy(ptr, &v, sizeof(v));
        }
      }
    }
    speaker_->write(out);
  }

  void send_wire(const sealed::crypto::Bytes& wire) {
    if (!peer_ready_ || !sock_) return;
    QByteArray dg(reinterpret_cast<const char*>(wire.data()), static_cast<int>(wire.size()));
    sock_->writeDatagram(dg, QHostAddress::LocalHost, peer_port_);
  }

  void on_encode_tick() {
    if (ended_ || !mic_) return;
    QByteArray raw = mic_->readAll();
    if (muted_) {
      pcm_in_buf_.clear();
      return;
    }
    if (!raw.isEmpty()) {
      ingest_mic_bytes(raw);
    }
    if (!peer_ready_ || !sealed::media_call::OpusCodec::available()) {
      return;
    }
    constexpr std::size_t kFrame = sealed::media_call::OpusCodec::kFrameSamples;
    while (pcm_in_buf_.size() >= kFrame) {
      std::array<std::int16_t, kFrame> samples{};
      std::copy_n(pcm_in_buf_.begin(), kFrame, samples.begin());
      pcm_in_buf_.erase(pcm_in_buf_.begin(), pcm_in_buf_.begin() + static_cast<std::ptrdiff_t>(kFrame));
      try {
        if (!opus_) {
          opus_ = std::make_unique<sealed::media_call::OpusCodec>(24000);
        }
        auto encoded = opus_->encode_frame(samples);
        auto pkt = participant_.encrypt_audio_frame(encoded, ts_ms_);
        ts_ms_ += 20;
        send_wire(pkt.wire);
      } catch (...) {
      }
    }
  }

  void on_video_frame(const QVideoFrame& frame) {
    if (ended_ || !video_enabled_) return;
    // Throttle video frame rate (~15 fps) so loopback JPEG+SFrame stays smooth on M1.
    const auto now_ms = static_cast<std::uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
    if (last_video_sent_ms_ != 0 && (now_ms - last_video_sent_ms_) < 65) {
      return;
    }
    last_video_sent_ms_ = now_ms;

    QVideoFrame copy(frame);
    if (!copy.map(QVideoFrame::ReadOnly)) return;
    QImage img = copy.toImage();
    copy.unmap();
    if (img.isNull()) return;

    if (on_local_frame_) {
      on_local_frame_(img.flipped(Qt::Horizontal));
    }
    if (!peer_ready_) return;

    QImage tx = img.scaled(480, 360, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    QByteArray jpeg;
    QBuffer buf(&jpeg);
    buf.open(QIODevice::WriteOnly);
    if (!tx.save(&buf, "JPG", 65) || jpeg.isEmpty() ||
        static_cast<std::size_t>(jpeg.size()) > kMaxVideoFrameBytes) {
      return;
    }
    try {
      video_ts_ms_ += 66;
      auto pkts = participant_.encrypt_video_frame(
          {reinterpret_cast<const sealed::crypto::Byte*>(jpeg.constData()),
           static_cast<std::size_t>(jpeg.size())},
          video_ts_ms_, true);
      for (const auto& p : pkts) {
        send_wire(p.wire);
      }
    } catch (...) {
    }
  }

  void on_datagram() {
    while (sock_ && sock_->hasPendingDatagrams()) {
      QByteArray dg;
      dg.resize(static_cast<int>(sock_->pendingDatagramSize()));
      sock_->readDatagram(dg.data(), dg.size());
      try {
        auto dec = participant_.decrypt_packet(
            {reinterpret_cast<const sealed::crypto::Byte*>(dg.constData()),
             static_cast<std::size_t>(dg.size())});
        if (!dec) continue;
        if (dec->header.track == sealed::media_call::TrackKind::audio) {
          if (!opus_) {
            opus_ = std::make_unique<sealed::media_call::OpusCodec>(24000);
          }
          auto pcm = opus_->decode_frame(dec->payload);
          play_opus_pcm(pcm);
        } else if (dec->header.track == sealed::media_call::TrackKind::video && on_remote_frame_) {
          // Bounded timestamp-scoped video fragment reassembly (never mixes unrelated frames).
          if (!video_reasm_.empty() && dec->header.timestamp_ms != video_reasm_ts_) {
            video_reasm_.clear();
          }
          video_reasm_ts_ = dec->header.timestamp_ms;
          if (video_reasm_.size() + dec->payload.size() > kMaxVideoFrameBytes) {
            video_reasm_.clear();
            continue;
          }
          video_reasm_.insert(video_reasm_.end(), dec->payload.begin(), dec->payload.end());
          if (dec->header.flags & sealed::media_call::kVideoFlagEndOfFrame) {
            QImage img = QImage::fromData(
                QByteArray(reinterpret_cast<const char*>(video_reasm_.data()),
                           static_cast<int>(video_reasm_.size())),
                "JPG");
            video_reasm_.clear();
            if (!img.isNull()) {
              on_remote_frame_(img);
            }
          }
        }
      } catch (...) {
      }
    }
  }

  sealed::media_call::DeviceId local_dev_{};
  sealed::media_call::DeviceId peer_dev_{};
  sealed::media_call::CallParticipant participant_;
  std::uint16_t peer_slot_ = 0;
  sealed::crypto::Bytes secret_;
  DeviceConfig devices_;
  std::string last_error_;

  QUdpSocket* sock_ = nullptr;
  quint16 local_port_ = 0;
  quint16 peer_port_ = 0;
  bool peer_ready_ = false;
  bool muted_ = false;
  bool ended_ = false;
  bool video_enabled_ = false;
  std::uint32_t ts_ms_ = 0;
  std::uint32_t video_ts_ms_ = 0;
  std::uint32_t last_video_sent_ms_ = 0;

  QAudioFormat in_fmt_;
  QAudioFormat out_fmt_;
  QAudioSource* source_ = nullptr;
  QAudioSink* sink_ = nullptr;
  QIODevice* mic_ = nullptr;
  QIODevice* speaker_ = nullptr;
  std::vector<std::int16_t> pcm_in_buf_;
  QTimer* encode_timer_ = nullptr;
  std::unique_ptr<sealed::media_call::OpusCodec> opus_;

  QCamera* camera_ = nullptr;
  QVideoSink* video_sink_ = nullptr;
  QMediaCaptureSession* capture_ = nullptr;
  std::function<void(const QImage&)> on_remote_frame_;
  std::function<void(const QImage&)> on_local_frame_;
  sealed::crypto::Bytes video_reasm_;
  std::uint32_t video_reasm_ts_ = 0;
};

}  // namespace sealed::preview_call
