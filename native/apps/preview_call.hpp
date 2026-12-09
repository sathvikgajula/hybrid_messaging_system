#pragma once

// Narrow private-preview audio call session: D2b-delivered call secret + UDP SFrame/Opus.
// Requires SEALED_HAVE_MEDIA_CALL and SEALED_HAVE_QT_MULTIMEDIA.

#include "sealed/media_call.hpp"

#include <optional>

#include <QAudioFormat>
#include <QAudioSink>
#include <QAudioSource>
#include <QBuffer>
#include <QByteArray>
#include <QCamera>
#include <QHostAddress>
#include <QIODevice>
#include <QImage>
#include <QLabel>
#include <QMediaCaptureSession>
#include <QMediaDevices>
#include <QObject>
#include <QPixmap>
#include <QTimer>
#include <QUdpSocket>
#include <QVideoFrame>
#include <QVideoSink>

#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

namespace sealed::preview_call {

inline constexpr char kSignalMagic[8] = {'S', 'C', 'A', 'L', 'L', '1', 0, 0};

enum class SignalKind : std::uint8_t { offer = 1, accept = 2, reject = 3, end = 4 };

struct CallSignal {
  SignalKind kind = SignalKind::offer;
  std::array<std::uint8_t, 16> call_id{};
  std::uint16_t udp_port = 0;
  std::array<std::uint8_t, 32> secret{};
  bool video = false;
};

inline sealed::crypto::Bytes encode_signal(const CallSignal& s) {
  sealed::crypto::Bytes out;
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
  if (wire.size() < 8 + 1 + 16 + 2 + 32) {
    return std::nullopt;
  }
  if (std::memcmp(wire.data(), kSignalMagic, 8) != 0) {
    return std::nullopt;
  }
  CallSignal s{};
  s.kind = static_cast<SignalKind>(wire[8]);
  std::copy_n(wire.begin() + 9, 16, s.call_id.begin());
  s.udp_port = static_cast<std::uint16_t>((wire[25] << 8) | wire[26]);
  std::copy_n(wire.begin() + 27, 32, s.secret.begin());
  if (wire.size() >= 8 + 1 + 16 + 2 + 32 + 1) {
    s.video = wire[59] != 0;
  }
  return s;
}

class AudioCallSession : public QObject {
 public:
  AudioCallSession(QObject* parent, sealed::media_call::DeviceId local_dev,
                   sealed::media_call::DeviceId peer_dev, sealed::media_call::CallId call_id,
                   sealed::media_call::SessionId session_id, std::uint16_t local_slot,
                   std::uint16_t peer_slot, sealed::crypto::View secret, bool enable_video = false,
                   QLabel* remote_video_label = nullptr)
      : QObject(parent),
        local_dev_(local_dev),
        peer_dev_(peer_dev),
        participant_(call_id, session_id, local_dev, local_slot),
        peer_slot_(peer_slot),
        video_enabled_(enable_video),
        remote_label_(remote_video_label) {
    secret_.assign(secret.begin(), secret.end());
    participant_.install_local_epoch(1, secret_);
    participant_.install_peer_epoch(peer_slot_, peer_dev_, 1, secret_);
    sock_ = new QUdpSocket(this);
    sock_->bind(QHostAddress::LocalHost, 0);
    local_port_ = sock_->localPort();
    connect(sock_, &QUdpSocket::readyRead, this, &AudioCallSession::on_datagram);

    QAudioFormat fmt;
    fmt.setSampleRate(sealed::media_call::OpusCodec::kSampleRate);
    fmt.setChannelCount(1);
    fmt.setSampleFormat(QAudioFormat::Int16);
    auto in_dev = QMediaDevices::defaultAudioInput();
    auto out_dev = QMediaDevices::defaultAudioOutput();
    if (!in_dev.isNull() && in_dev.isFormatSupported(fmt)) {
      source_ = new QAudioSource(in_dev, fmt, this);
      mic_ = source_->start();
    }
    if (!out_dev.isNull() && out_dev.isFormatSupported(fmt)) {
      sink_ = new QAudioSink(out_dev, fmt, this);
      speaker_ = sink_->start();
    }
    encode_timer_ = new QTimer(this);
    connect(encode_timer_, &QTimer::timeout, this, &AudioCallSession::on_encode_tick);
    encode_timer_->start(20);

    if (video_enabled_) {
      auto cams = QMediaDevices::videoInputs();
      if (!cams.isEmpty()) {
        camera_ = new QCamera(cams.front(), this);
        video_sink_ = new QVideoSink(this);
        capture_ = new QMediaCaptureSession(this);
        capture_->setCamera(camera_);
        capture_->setVideoSink(video_sink_);
        connect(video_sink_, &QVideoSink::videoFrameChanged, this,
                &AudioCallSession::on_video_frame);
        camera_->start();
      }
    }
  }

  ~AudioCallSession() override { hangup(); }

  quint16 local_port() const { return local_port_; }
  bool video_enabled() const { return video_enabled_; }

  void set_peer_endpoint(quint16 port) {
    peer_port_ = port;
    peer_ready_ = port != 0;
  }

  void set_muted(bool m) { muted_ = m; }

  void hangup() {
    if (ended_) return;
    ended_ = true;
    if (encode_timer_) encode_timer_->stop();
    if (source_) source_->stop();
    if (sink_) sink_->stop();
    if (camera_) camera_->stop();
    participant_.end_call();
  }

 private:
  void send_wire(const sealed::crypto::Bytes& wire) {
    if (!peer_ready_) return;
    QByteArray dg(reinterpret_cast<const char*>(wire.data()), static_cast<int>(wire.size()));
    sock_->writeDatagram(dg, QHostAddress::LocalHost, peer_port_);
  }

  void on_encode_tick() {
    if (ended_ || muted_ || !mic_ || !peer_ready_ || !sealed::media_call::OpusCodec::available()) {
      return;
    }
    constexpr int nbytes = sealed::media_call::OpusCodec::kFrameSamples * 2;
    QByteArray pcm = mic_->read(nbytes);
    if (pcm.size() < nbytes) {
      return;
    }
    std::array<std::int16_t, sealed::media_call::OpusCodec::kFrameSamples> samples{};
    std::memcpy(samples.data(), pcm.constData(), nbytes);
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

  void on_video_frame(const QVideoFrame& frame) {
    if (ended_ || !peer_ready_ || !video_enabled_) return;
    QVideoFrame copy(frame);
    if (!copy.map(QVideoFrame::ReadOnly)) return;
    QImage img = copy.toImage();
    copy.unmap();
    if (img.isNull()) return;
    img = img.scaled(320, 240, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    QByteArray jpeg;
    QBuffer buf(&jpeg);
    buf.open(QIODevice::WriteOnly);
    img.save(&buf, "JPG", 60);
    try {
      auto pkts = participant_.encrypt_video_frame(
          {reinterpret_cast<const sealed::crypto::Byte*>(jpeg.constData()),
           static_cast<std::size_t>(jpeg.size())},
          ts_ms_, true);
      for (const auto& p : pkts) {
        send_wire(p.wire);
      }
    } catch (...) {
    }
  }

  void on_datagram() {
    while (sock_->hasPendingDatagrams()) {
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
          if (speaker_) {
            speaker_->write(reinterpret_cast<const char*>(pcm.data()),
                            static_cast<qint64>(pcm.size() * sizeof(std::int16_t)));
          }
        } else if (dec->header.track == sealed::media_call::TrackKind::video && remote_label_) {
          video_reasm_.insert(video_reasm_.end(), dec->payload.begin(), dec->payload.end());
          if (dec->header.flags & sealed::media_call::kVideoFlagEndOfFrame) {
            QImage img = QImage::fromData(
                QByteArray(reinterpret_cast<const char*>(video_reasm_.data()),
                           static_cast<int>(video_reasm_.size())),
                "JPG");
            video_reasm_.clear();
            if (!img.isNull()) {
              remote_label_->setPixmap(QPixmap::fromImage(img));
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
  QUdpSocket* sock_ = nullptr;
  quint16 local_port_ = 0;
  quint16 peer_port_ = 0;
  bool peer_ready_ = false;
  bool muted_ = false;
  bool ended_ = false;
  bool video_enabled_ = false;
  std::uint32_t ts_ms_ = 0;
  QAudioSource* source_ = nullptr;
  QAudioSink* sink_ = nullptr;
  QIODevice* mic_ = nullptr;
  QIODevice* speaker_ = nullptr;
  QTimer* encode_timer_ = nullptr;
  std::unique_ptr<sealed::media_call::OpusCodec> opus_;
  QCamera* camera_ = nullptr;
  QVideoSink* video_sink_ = nullptr;
  QMediaCaptureSession* capture_ = nullptr;
  QLabel* remote_label_ = nullptr;
  sealed::crypto::Bytes video_reasm_;
};

}  // namespace sealed::preview_call
