#pragma once

// Sealed V3 — Modern Call Interfaces & Local Audio/Video Device Test Studio
// - Never captures microphone or camera in the background; user clicks explicit Start Test.
// - Elapsed timer ticks ONLY once connected.
// - Explicit Stop Test / Hide / Destructor always tears down audio & camera hardware cleanly.

#include "design_tokens.hpp"
#include "icons.hpp"

#include <QBuffer>
#include <QDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

#if defined(SEALED_HAVE_QT_MULTIMEDIA)
#include <QAudioDevice>
#include <QAudioFormat>
#include <QAudioSink>
#include <QAudioSource>
#include <QCamera>
#include <QCameraDevice>
#include <QMediaCaptureSession>
#include <QMediaDevices>
#include <QVideoFrame>
#include <QVideoSink>
#endif

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>

namespace sealed::messenger {

class IncomingCallDialog : public QDialog {
 public:
  IncomingCallDialog(const QString& name, const QString& username, bool video,
                     QWidget* parent = nullptr)
      : QDialog(parent) {
    setWindowTitle(QStringLiteral("Incoming Encrypted Call"));
    setModal(false);
    setFixedSize(370, 420);
    setObjectName(QStringLiteral("incomingCallDialog"));

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(32, 32, 32, 32);
    lay->setSpacing(12);

    auto* badge = new QLabel(video ? QStringLiteral("Incoming E2EE Video Call · SFrame")
                                   : QStringLiteral("Incoming E2EE Audio Call · SFrame"));
    badge->setAlignment(Qt::AlignCenter);
    badge->setObjectName(QStringLiteral("pillAccent"));

    auto* avatar = new QLabel();
    avatar->setFixedSize(88, 88);
    avatar->setPixmap(make_avatar(name, 88));
    avatar->setAlignment(Qt::AlignCenter);

    auto* title = new QLabel(name);
    title->setAlignment(Qt::AlignCenter);
    title->setObjectName(QStringLiteral("heading"));

    auto* user = new QLabel(username);
    user->setAlignment(Qt::AlignCenter);
    user->setObjectName(QStringLiteral("muted"));
    user->setVisible(!username.isEmpty() && username != name);

    auto* row = new QHBoxLayout();
    row->setSpacing(16);
    decline = new QPushButton(QStringLiteral("Decline"));
    decline->setObjectName(QStringLiteral("dangerBtn"));
    decline->setFixedSize(128, 42);
    accept = new QPushButton(QStringLiteral("Accept"));
    accept->setObjectName(QStringLiteral("primaryBtn"));
    accept->setFixedSize(128, 42);
    row->addStretch();
    row->addWidget(decline);
    row->addWidget(accept);
    row->addStretch();

    lay->addStretch();
    lay->addWidget(badge, 0, Qt::AlignHCenter);
    lay->addSpacing(6);
    lay->addWidget(avatar, 0, Qt::AlignHCenter);
    lay->addWidget(title);
    lay->addWidget(user);
    lay->addStretch();
    lay->addLayout(row);
  }

  QPushButton* accept = nullptr;
  QPushButton* decline = nullptr;
};

class ActiveCallView : public QWidget {
 public:
  ActiveCallView(const QString& name, bool video, const QString& username = QString(),
                 QWidget* parent = nullptr)
      : QWidget(parent), video_(video) {
    setObjectName(QStringLiteral("callScreen"));
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(28, 24, 28, 24);
    root->setSpacing(12);

    auto* top_bar = new QHBoxLayout();
    auto* name_col = new QVBoxLayout();
    name_col->setSpacing(2);
    header_name_ = new QLabel(name);
    header_name_->setStyleSheet(QStringLiteral("font-size:20px;font-weight:700;color:#F1F3F7;"));
    header_user_ = new QLabel(username);
    header_user_->setStyleSheet(QStringLiteral("color:#9AA2B2;font-size:12.5px;"));
    header_user_->setVisible(!username.isEmpty() && username != name);
    name_col->addWidget(header_name_);
    if (header_user_->isVisible()) name_col->addWidget(header_user_);

    status_ = new QLabel(video_ ? QStringLiteral("Calling (video)…") : QStringLiteral("Calling…"));
    status_->setStyleSheet(QStringLiteral(
        "background:#1B1D23;border:1px solid #363C4A;border-radius:10px;"
        "padding:4px 12px;color:#9AA2B2;font-size:12.5px;font-weight:500;"));
    duration_ = new QLabel(QStringLiteral("00:00"));
    duration_->setStyleSheet(QStringLiteral(
        "background:#222742;border:1px solid #8B9DFA;border-radius:10px;"
        "padding:4px 12px;color:#8B9DFA;font-size:12.5px;font-weight:600;"));
    duration_->setVisible(false);

    top_bar->addLayout(name_col, 1);
    top_bar->addWidget(status_);
    top_bar->addWidget(duration_);
    root->addLayout(top_bar);

    avatar_ = new QLabel();
    avatar_->setFixedSize(128, 128);
    avatar_->setPixmap(make_avatar(name, 128));
    avatar_->setAlignment(Qt::AlignCenter);

    remote_video_ = new QLabel(QStringLiteral("Waiting for encrypted remote video frames…"));
    remote_video_->setAlignment(Qt::AlignCenter);
    remote_video_->setMinimumSize(480, 320);
    remote_video_->setStyleSheet(QStringLiteral(
        "background:#14161B;border:1px solid #252932;color:#9AA2B2;border-radius:14px;"));
    remote_video_->setVisible(video_);

    local_preview_ = new QLabel(QStringLiteral("Local camera"));
    local_preview_->setFixedSize(192, 136);
    local_preview_->setAlignment(Qt::AlignCenter);
    local_preview_->setStyleSheet(QStringLiteral(
        "background:#1B1D23;border:1px solid #363C4A;color:#9AA2B2;border-radius:12px;font-size:12px;"));
    local_preview_->setVisible(video_);

    if (video_) {
      root->addWidget(remote_video_, 1);
      auto* preview_row = new QHBoxLayout();
      preview_row->addStretch();
      preview_row->addWidget(local_preview_);
      root->addLayout(preview_row);
    } else {
      root->addStretch();
      root->addWidget(avatar_, 0, Qt::AlignHCenter);
      auto* sub = new QLabel(QStringLiteral("End-to-end encrypted · RFC 9605 SFrame + Opus 48 kHz"));
      sub->setAlignment(Qt::AlignCenter);
      sub->setStyleSheet(QStringLiteral("color:#9AA2B2;font-size:13px;"));
      root->addWidget(sub);
      root->addStretch();
    }

    auto* controls_frame = new QFrame();
    controls_frame->setStyleSheet(QStringLiteral(
        "QFrame{background:#15171C;border:1px solid #252932;border-radius:16px;}"));
    auto* controls = new QHBoxLayout(controls_frame);
    controls->setContentsMargins(20, 12, 20, 12);
    controls->setSpacing(16);
    mute = make_round(IconKind::mic, QStringLiteral("Mute / unmute microphone"));
    camera = make_round(IconKind::camera, QStringLiteral("Turn camera on / off"));
    camera->setVisible(video_);
    speaker = make_round(IconKind::speaker, QStringLiteral("Select microphone, speaker, or camera"));
    end = make_round(IconKind::end_call, QStringLiteral("End call"), true);
    controls->addWidget(mute);
    controls->addWidget(camera);
    controls->addWidget(speaker);
    controls->addWidget(end);

    auto* dock_row = new QHBoxLayout();
    dock_row->addStretch();
    dock_row->addWidget(controls_frame);
    dock_row->addStretch();
    root->addLayout(dock_row);

    tick_.setInterval(1000);
    QObject::connect(&tick_, &QTimer::timeout, this, [this]() {
      if (!connected_) return;
      ++elapsed_sec_;
      const int m = elapsed_sec_ / 60;
      const int s = elapsed_sec_ % 60;
      duration_->setText(QStringLiteral("%1:%2")
                             .arg(m, 2, 10, QLatin1Char('0'))
                             .arg(s, 2, 10, QLatin1Char('0')));
    });
  }

  void set_status(const QString& text) { status_->setText(text); }

  void mark_connected() {
    connected_ = true;
    elapsed_sec_ = 0;
    status_->setText(QStringLiteral("Connected · E2EE SFrame"));
    status_->setStyleSheet(QStringLiteral(
        "background:#152C20;border:1px solid #4ADE80;border-radius:10px;"
        "padding:4px 12px;color:#4ADE80;font-size:12.5px;font-weight:600;"));
    duration_->setText(QStringLiteral("00:00"));
    duration_->setVisible(true);
    tick_.start();
  }

  void set_muted(bool muted) {
    mute->setIcon(make_icon(muted ? IconKind::mic_off : IconKind::mic, Qt::white, 22));
  }

  void set_camera_off(bool off) {
    camera->setIcon(make_icon(off ? IconKind::camera_off : IconKind::camera, Qt::white, 22));
    if (off) {
      local_preview_->setPixmap(QPixmap());
      local_preview_->setText(QStringLiteral("Camera off"));
    }
  }

  QLabel* remote_video_label() const { return remote_video_; }
  QLabel* local_preview_label() const { return local_preview_; }

  QToolButton* mute = nullptr;
  QToolButton* camera = nullptr;
  QToolButton* speaker = nullptr;
  QToolButton* end = nullptr;

 private:
  QToolButton* make_round(IconKind kind, const QString& tip, bool danger = false) {
    auto* b = new QToolButton();
    b->setIcon(make_icon(kind, Qt::white, 22));
    b->setIconSize(QSize(22, 22));
    b->setFixedSize(48, 48);
    b->setToolTip(tip);
    b->setAccessibleName(tip);
    b->setCursor(Qt::PointingHandCursor);
    b->setStyleSheet(danger ? QStringLiteral(
                                  "QToolButton{background:#EF4444;border-radius:24px;border:none;}"
                                  "QToolButton:hover{background:#F85B5B;}")
                            : QStringLiteral(
                                  "QToolButton{background:#23262F;border-radius:24px;border:1px solid #363C4A;}"
                                  "QToolButton:hover{background:#292D36;}"));
    return b;
  }

  bool video_ = false;
  bool connected_ = false;
  int elapsed_sec_ = 0;
  QLabel* header_name_ = nullptr;
  QLabel* header_user_ = nullptr;
  QLabel* status_ = nullptr;
  QLabel* duration_ = nullptr;
  QLabel* avatar_ = nullptr;
  QLabel* remote_video_ = nullptr;
  QLabel* local_preview_ = nullptr;
  QTimer tick_;
};

// Local Audio & Video Device Test Studio (explicit opt-in; zero background capture; zero cloud calls).
class MediaTestStudio : public QFrame {
 public:
  explicit MediaTestStudio(QWidget* parent = nullptr) : QFrame(parent) {
    setObjectName(QStringLiteral("surfaceCard"));
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(18, 16, 18, 16);
    lay->setSpacing(12);

    auto* title = new QLabel(QStringLiteral("Local Device Verification Studio"));
    title->setObjectName(QStringLiteral("sectionTitle"));
    auto* sub = new QLabel(QStringLiteral(
        "Test microphone input level, local 440 Hz speaker tone, and opt-in camera preview on "
        "this machine. Capture starts only when you click Test and stops immediately on Stop or Lock."));
    sub->setWordWrap(true);
    sub->setObjectName(QStringLiteral("muted"));
    lay->addWidget(title);
    lay->addWidget(sub);

    // Microphone level row
    auto* mic_row = new QHBoxLayout();
    mic_row->setSpacing(10);
    mic_test_btn = new QPushButton(QStringLiteral("Test microphone"));
    mic_level = new QProgressBar();
    mic_level->setRange(0, 100);
    mic_level->setValue(0);
    mic_level->setFormat(QStringLiteral("Input level %p%"));
    mic_row->addWidget(mic_test_btn);
    mic_row->addWidget(mic_level, 1);
    lay->addLayout(mic_row);

    // Speaker tone + camera preview controls
    auto* av_row = new QHBoxLayout();
    av_row->setSpacing(10);
    speaker_test_btn = new QPushButton(QStringLiteral("Play local speaker tone (440 Hz)"));
    cam_test_btn = new QPushButton(QStringLiteral("Start camera preview"));
    av_row->addWidget(speaker_test_btn);
    av_row->addWidget(cam_test_btn);
    av_row->addStretch(1);
    lay->addLayout(av_row);

    cam_preview = new QLabel(QStringLiteral("Camera preview inactive (click Start camera preview to test)"));
    cam_preview->setAlignment(Qt::AlignCenter);
    cam_preview->setMinimumHeight(140);
    cam_preview->setMaximumHeight(220);
    cam_preview->setObjectName(QStringLiteral("subtleCard"));
    cam_preview->setVisible(false);
    lay->addWidget(cam_preview);

    status_label = new QLabel(QStringLiteral("Idle — no microphone or camera active."));
    status_label->setObjectName(QStringLiteral("subtle"));
    lay->addWidget(status_label);

    connect(mic_test_btn, &QPushButton::clicked, this, [this]() { toggle_mic_test(); });
    connect(speaker_test_btn, &QPushButton::clicked, this, [this]() { play_speaker_tone(); });
    connect(cam_test_btn, &QPushButton::clicked, this, [this]() { toggle_cam_test(); });
  }

  ~MediaTestStudio() override { stop_all(); }

  void set_permission_checks(std::function<bool()> mic_ok, std::function<bool()> cam_ok) {
    mic_ok_ = std::move(mic_ok);
    cam_ok_ = std::move(cam_ok);
  }

#if defined(SEALED_HAVE_QT_MULTIMEDIA)
  void set_devices(const QAudioDevice& mic, const QAudioDevice& spk, const QCameraDevice& cam) {
    mic_dev_ = mic;
    spk_dev_ = spk;
    cam_dev_ = cam;
  }
#endif

  void stop_all() {
    stop_mic_test();
    stop_cam_test();
    stop_speaker_tone();
    status_label->setText(QStringLiteral("Stopped — all local capture devices released."));
  }

  bool is_capturing() const noexcept { return mic_active_ || cam_active_; }

  QPushButton* mic_test_btn = nullptr;
  QPushButton* speaker_test_btn = nullptr;
  QPushButton* cam_test_btn = nullptr;
  QProgressBar* mic_level = nullptr;
  QLabel* cam_preview = nullptr;
  QLabel* status_label = nullptr;

 private:
  void toggle_mic_test() {
    if (mic_active_) {
      stop_mic_test();
      status_label->setText(QStringLiteral("Microphone test stopped."));
      return;
    }
    if (mic_ok_ && !mic_ok_()) {
      status_label->setText(QStringLiteral("Microphone permission required before testing input."));
      return;
    }
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    const QAudioDevice dev = mic_dev_.isNull() ? QMediaDevices::defaultAudioInput() : mic_dev_;
    if (dev.isNull()) {
      status_label->setText(QStringLiteral("No microphone device detected."));
      return;
    }
    QAudioFormat fmt;
    fmt.setSampleRate(48000);
    fmt.setChannelCount(1);
    fmt.setSampleFormat(QAudioFormat::Int16);
    if (!dev.isFormatSupported(fmt)) fmt = dev.preferredFormat();
    mic_fmt_ = fmt;
    mic_src_ = new QAudioSource(dev, fmt, this);
    mic_io_ = mic_src_->start();
    if (!mic_io_) {
      stop_mic_test();
      status_label->setText(QStringLiteral("Unable to open microphone stream."));
      return;
    }
    mic_active_ = true;
    mic_test_btn->setText(QStringLiteral("Stop microphone test"));
    status_label->setText(QStringLiteral("Listening locally on %1 (never transmitted).").arg(dev.description()));
    if (!mic_poll_) {
      mic_poll_ = new QTimer(this);
      mic_poll_->setInterval(60);
      connect(mic_poll_, &QTimer::timeout, this, [this]() { sample_mic_level(); });
    }
    mic_poll_->start();
#else
    status_label->setText(QStringLiteral("Built without Qt Multimedia audio capture support."));
#endif
  }

  void sample_mic_level() {
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    if (!mic_io_) return;
    const QByteArray raw = mic_io_->readAll();
    if (raw.isEmpty()) return;
    double sum_sq = 0.0;
    int count = 0;
    if (mic_fmt_.sampleFormat() == QAudioFormat::Int16) {
      const auto* s = reinterpret_cast<const std::int16_t*>(raw.constData());
      count = raw.size() / static_cast<int>(sizeof(std::int16_t));
      for (int i = 0; i < count; ++i) {
        const double v = static_cast<double>(s[i]) / 32768.0;
        sum_sq += v * v;
      }
    } else if (mic_fmt_.sampleFormat() == QAudioFormat::Float) {
      const auto* s = reinterpret_cast<const float*>(raw.constData());
      count = raw.size() / static_cast<int>(sizeof(float));
      for (int i = 0; i < count; ++i) {
        const double v = static_cast<double>(s[i]);
        sum_sq += v * v;
      }
    }
    if (count > 0) {
      const double rms = std::sqrt(sum_sq / count);
      const int pct = std::clamp(static_cast<int>(rms * 240.0), 0, 100);
      mic_level->setValue(pct);
    }
#endif
  }

  void stop_mic_test() {
    mic_active_ = false;
    mic_test_btn->setText(QStringLiteral("Test microphone"));
    mic_level->setValue(0);
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    if (mic_poll_) mic_poll_->stop();
    if (mic_src_) {
      mic_src_->stop();
      mic_src_->deleteLater();
      mic_src_ = nullptr;
    }
    mic_io_ = nullptr;
#endif
  }

  void play_speaker_tone() {
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    stop_speaker_tone();
    const QAudioDevice dev = spk_dev_.isNull() ? QMediaDevices::defaultAudioOutput() : spk_dev_;
    if (dev.isNull()) {
      status_label->setText(QStringLiteral("No speaker output device detected."));
      return;
    }
    QAudioFormat fmt;
    fmt.setSampleRate(48000);
    fmt.setChannelCount(1);
    fmt.setSampleFormat(QAudioFormat::Int16);
    if (!dev.isFormatSupported(fmt)) fmt = dev.preferredFormat();
    const int sr = std::max(8000, fmt.sampleRate());
    const int ch = std::max(1, fmt.channelCount());
    const int frames = (sr * 6) / 10;  // 600 ms clean sine chime
    tone_bytes_.clear();
    if (fmt.sampleFormat() == QAudioFormat::Float) {
      tone_bytes_.resize(frames * ch * static_cast<int>(sizeof(float)));
      auto* out = reinterpret_cast<float*>(tone_bytes_.data());
      for (int i = 0; i < frames; ++i) {
        const float env = (i < 1200) ? (i / 1200.0f) : ((frames - i < 2400) ? ((frames - i) / 2400.0f) : 1.0f);
        const float v = 0.18f * env * std::sin(2.0f * 3.14159265f * 440.0f * i / sr);
        for (int c = 0; c < ch; ++c) out[i * ch + c] = v;
      }
    } else {
      tone_bytes_.resize(frames * ch * static_cast<int>(sizeof(std::int16_t)));
      auto* out = reinterpret_cast<std::int16_t*>(tone_bytes_.data());
      for (int i = 0; i < frames; ++i) {
        const double env = (i < 1200) ? (i / 1200.0) : ((frames - i < 2400) ? ((frames - i) / 2400.0) : 1.0);
        const auto v = static_cast<std::int16_t>(5500.0 * env * std::sin(2.0 * 3.14159265 * 440.0 * i / sr));
        for (int c = 0; c < ch; ++c) out[i * ch + c] = v;
      }
    }
    tone_buf_ = new QBuffer(this);
    tone_buf_->setData(tone_bytes_);
    tone_buf_->open(QIODevice::ReadOnly);
    spk_sink_ = new QAudioSink(dev, fmt, this);
    spk_sink_->start(tone_buf_);
    status_label->setText(QStringLiteral("Played local 440 Hz test chime on %1.").arg(dev.description()));
    QTimer::singleShot(700, this, [this]() { stop_speaker_tone(); });
#else
    status_label->setText(QStringLiteral("Built without Qt Multimedia speaker output support."));
#endif
  }

  void stop_speaker_tone() {
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    if (spk_sink_) {
      spk_sink_->stop();
      spk_sink_->deleteLater();
      spk_sink_ = nullptr;
    }
    if (tone_buf_) {
      tone_buf_->close();
      tone_buf_->deleteLater();
      tone_buf_ = nullptr;
    }
#endif
  }

  void toggle_cam_test() {
    if (cam_active_) {
      stop_cam_test();
      status_label->setText(QStringLiteral("Camera preview stopped and hardware released."));
      return;
    }
    if (cam_ok_ && !cam_ok_()) {
      status_label->setText(QStringLiteral("Camera permission required before starting preview."));
      return;
    }
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    const auto cams = QMediaDevices::videoInputs();
    const QCameraDevice dev = !cam_dev_.isNull() ? cam_dev_ : (!cams.isEmpty() ? cams.front() : QCameraDevice{});
    if (dev.isNull()) {
      status_label->setText(QStringLiteral("No camera device detected."));
      return;
    }
    cam_ = new QCamera(dev, this);
    cam_sink_ = new QVideoSink(this);
    cam_session_ = new QMediaCaptureSession(this);
    cam_session_->setCamera(cam_);
    cam_session_->setVideoSink(cam_sink_);
    connect(cam_sink_, &QVideoSink::videoFrameChanged, this, [this](const QVideoFrame& frame) {
      if (!cam_active_) return;
      QImage img = frame.toImage();
      if (!img.isNull()) {
#if QT_VERSION >= QT_VERSION_CHECK(6, 9, 0)
        const QImage flipped = img.flipped(Qt::Horizontal);
#else
        const QImage flipped = img.mirrored(true, false);
#endif
        cam_preview->setPixmap(QPixmap::fromImage(
            flipped.scaled(320, 180, Qt::KeepAspectRatio, Qt::SmoothTransformation)));
      }
    });
    cam_preview->setVisible(true);
    cam_preview->setText(QStringLiteral("Starting camera preview…"));
    cam_->start();
    cam_active_ = true;
    cam_test_btn->setText(QStringLiteral("Stop camera preview"));
    status_label->setText(QStringLiteral("Local camera preview active on %1 (never transmitted).").arg(dev.description()));
#else
    status_label->setText(QStringLiteral("Built without Qt Multimedia camera support."));
#endif
  }

  void stop_cam_test() {
    cam_active_ = false;
    cam_test_btn->setText(QStringLiteral("Start camera preview"));
    cam_preview->setPixmap(QPixmap());
    cam_preview->setVisible(false);
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
    if (cam_) {
      cam_->stop();
      cam_->deleteLater();
      cam_ = nullptr;
    }
    if (cam_session_) {
      cam_session_->setCamera(nullptr);
      cam_session_->setVideoSink(nullptr);
      cam_session_->deleteLater();
      cam_session_ = nullptr;
    }
    if (cam_sink_) {
      cam_sink_->deleteLater();
      cam_sink_ = nullptr;
    }
#endif
  }

  std::function<bool()> mic_ok_;
  std::function<bool()> cam_ok_;
  bool mic_active_ = false;
  bool cam_active_ = false;
#if defined(SEALED_HAVE_QT_MULTIMEDIA)
  QAudioDevice mic_dev_;
  QAudioDevice spk_dev_;
  QCameraDevice cam_dev_;
  QAudioFormat mic_fmt_;
  QAudioSource* mic_src_ = nullptr;
  QIODevice* mic_io_ = nullptr;
  QTimer* mic_poll_ = nullptr;
  QAudioSink* spk_sink_ = nullptr;
  QBuffer* tone_buf_ = nullptr;
  QByteArray tone_bytes_;
  QCamera* cam_ = nullptr;
  QVideoSink* cam_sink_ = nullptr;
  QMediaCaptureSession* cam_session_ = nullptr;
#endif
};

}  // namespace sealed::messenger
