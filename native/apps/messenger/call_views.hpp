#pragma once

#include "icons.hpp"

#include <QDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

namespace sealed::messenger {

class IncomingCallDialog : public QDialog {
 public:
  IncomingCallDialog(const QString& name, const QString& username, bool video,
                     QWidget* parent = nullptr)
      : QDialog(parent) {
    setWindowTitle(QStringLiteral("Incoming call"));
    setModal(true);
    setFixedSize(360, 420);
    setStyleSheet(QStringLiteral("QDialog{background:#111B21;}"));
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(32, 32, 32, 32);
    lay->setSpacing(16);
    auto* avatar = new QLabel();
    avatar->setFixedSize(96, 96);
    avatar->setPixmap(make_avatar(name, 96));
    avatar->setAlignment(Qt::AlignCenter);
    auto* title = new QLabel(name);
    title->setAlignment(Qt::AlignCenter);
    title->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;"));
    auto* user = new QLabel(username);
    user->setAlignment(Qt::AlignCenter);
    user->setObjectName(QStringLiteral("muted"));
    auto* kind = new QLabel(video ? QStringLiteral("Incoming video call")
                                  : QStringLiteral("Incoming audio call"));
    kind->setAlignment(Qt::AlignCenter);
    kind->setStyleSheet(QStringLiteral("color:#00A884;font-size:14px;"));
    auto* row = new QHBoxLayout();
    row->setSpacing(24);
    decline = new QPushButton(QStringLiteral("Decline"));
    decline->setObjectName(QStringLiteral("dangerBtn"));
    decline->setFixedSize(120, 44);
    accept = new QPushButton(QStringLiteral("Accept"));
    accept->setObjectName(QStringLiteral("primaryBtn"));
    accept->setFixedSize(120, 44);
    row->addStretch();
    row->addWidget(decline);
    row->addWidget(accept);
    row->addStretch();
    lay->addStretch();
    lay->addWidget(avatar, 0, Qt::AlignHCenter);
    lay->addWidget(title);
    lay->addWidget(user);
    lay->addWidget(kind);
    lay->addStretch();
    lay->addLayout(row);
  }

  QPushButton* accept = nullptr;
  QPushButton* decline = nullptr;
};

class ActiveCallView : public QWidget {
 public:
  ActiveCallView(const QString& name, bool video, QWidget* parent = nullptr)
      : QWidget(parent), video_(video) {
    setStyleSheet(QStringLiteral("background:#0B141A;"));
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 24, 24, 24);
    root->setSpacing(16);

    header_name_ = new QLabel(name);
    header_name_->setAlignment(Qt::AlignCenter);
    header_name_->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;"));
    status_ = new QLabel(QStringLiteral("Calling…"));
    status_->setAlignment(Qt::AlignCenter);
    status_->setStyleSheet(QStringLiteral("color:#8696A0;font-size:14px;"));
    duration_ = new QLabel(QStringLiteral("00:00"));
    duration_->setAlignment(Qt::AlignCenter);
    duration_->setStyleSheet(QStringLiteral("color:#E9EDEF;font-size:13px;"));
    duration_->setVisible(false);

    avatar_ = new QLabel();
    avatar_->setFixedSize(140, 140);
    avatar_->setPixmap(make_avatar(name, 140));
    avatar_->setAlignment(Qt::AlignCenter);

    remote_video_ = new QLabel(QStringLiteral("Waiting for video…"));
    remote_video_->setAlignment(Qt::AlignCenter);
    remote_video_->setMinimumSize(480, 320);
    remote_video_->setStyleSheet(
        QStringLiteral("background:#111B21;color:#8696A0;border-radius:12px;"));
    remote_video_->setVisible(video_);

    local_preview_ = new QLabel(QStringLiteral("Camera"));
    local_preview_->setFixedSize(160, 120);
    local_preview_->setAlignment(Qt::AlignCenter);
    local_preview_->setStyleSheet(
        QStringLiteral("background:#202C33;color:#8696A0;border-radius:10px;"));
    local_preview_->setVisible(video_);

    if (video_) {
      root->addWidget(header_name_);
      root->addWidget(status_);
      root->addWidget(duration_);
      root->addWidget(remote_video_, 1);
      auto* preview_row = new QHBoxLayout();
      preview_row->addStretch();
      preview_row->addWidget(local_preview_);
      root->addLayout(preview_row);
    } else {
      root->addStretch();
      root->addWidget(avatar_, 0, Qt::AlignHCenter);
      root->addWidget(header_name_);
      root->addWidget(status_);
      root->addWidget(duration_);
      root->addStretch();
    }

    auto* controls = new QHBoxLayout();
    controls->setSpacing(20);
    mute = make_round(IconKind::mic, QStringLiteral("Mute"));
    camera = make_round(IconKind::camera, QStringLiteral("Camera"));
    camera->setVisible(video_);
    speaker = make_round(IconKind::speaker, QStringLiteral("Audio devices"));
    end = make_round(IconKind::end_call, QStringLiteral("End call"), true);
    controls->addStretch();
    controls->addWidget(mute);
    controls->addWidget(camera);
    controls->addWidget(speaker);
    controls->addWidget(end);
    controls->addStretch();
    root->addLayout(controls);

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
    status_->setText(QStringLiteral("Connected"));
    duration_->setVisible(true);
    tick_.start();
  }

  void set_muted(bool muted) {
    mute->setIcon(make_icon(muted ? IconKind::mic_off : IconKind::mic, Qt::white, 26));
  }

  void set_camera_off(bool off) {
    camera->setIcon(make_icon(off ? IconKind::camera_off : IconKind::camera, Qt::white, 26));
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
    b->setIcon(make_icon(kind, Qt::white, 26));
    b->setIconSize(QSize(26, 26));
    b->setFixedSize(56, 56);
    b->setToolTip(tip);
    b->setCursor(Qt::PointingHandCursor);
    b->setStyleSheet(danger ? QStringLiteral(
                                  "QToolButton{background:#E74C5E;border-radius:28px;}"
                                  "QToolButton:hover{background:#F15C6D;}")
                            : QStringLiteral(
                                  "QToolButton{background:#2A3942;border-radius:28px;}"
                                  "QToolButton:hover{background:#334652;}"));
    return b;
  }

  bool video_ = false;
  bool connected_ = false;
  int elapsed_sec_ = 0;
  QLabel* header_name_ = nullptr;
  QLabel* status_ = nullptr;
  QLabel* duration_ = nullptr;
  QLabel* avatar_ = nullptr;
  QLabel* remote_video_ = nullptr;
  QLabel* local_preview_ = nullptr;
  QTimer tick_;
};

}  // namespace sealed::messenger
