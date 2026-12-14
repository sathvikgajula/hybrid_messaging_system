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
    setModal(false);
    setFixedSize(360, 420);
    setStyleSheet(QStringLiteral("QDialog{background:#111B21;}"));
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(32, 32, 32, 32);
    lay->setSpacing(14);
    auto* avatar = new QLabel();
    avatar->setFixedSize(96, 96);
    avatar->setPixmap(make_avatar(name, 96));
    avatar->setAlignment(Qt::AlignCenter);
    auto* title = new QLabel(name);
    title->setAlignment(Qt::AlignCenter);
    title->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;color:#E9EDEF;"));
    auto* user = new QLabel(username);
    user->setAlignment(Qt::AlignCenter);
    user->setObjectName(QStringLiteral("muted"));
    user->setVisible(!username.isEmpty() && username != name);
    auto* kind = new QLabel(video ? QStringLiteral("Incoming encrypted video call")
                                  : QStringLiteral("Incoming encrypted audio call"));
    kind->setAlignment(Qt::AlignCenter);
    kind->setStyleSheet(QStringLiteral("color:#00A884;font-size:14px;font-weight:500;"));
    auto* row = new QHBoxLayout();
    row->setSpacing(20);
    decline = new QPushButton(QStringLiteral("Decline"));
    decline->setObjectName(QStringLiteral("dangerBtn"));
    decline->setFixedSize(124, 44);
    accept = new QPushButton(QStringLiteral("Accept"));
    accept->setObjectName(QStringLiteral("primaryBtn"));
    accept->setFixedSize(124, 44);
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
  ActiveCallView(const QString& name, bool video, const QString& username = QString(),
                 QWidget* parent = nullptr)
      : QWidget(parent), video_(video) {
    setObjectName(QStringLiteral("callScreen"));
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 24, 24, 24);
    root->setSpacing(12);

    header_name_ = new QLabel(name);
    header_name_->setAlignment(Qt::AlignCenter);
    header_name_->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;color:#E9EDEF;"));
    header_user_ = new QLabel(username);
    header_user_->setAlignment(Qt::AlignCenter);
    header_user_->setStyleSheet(QStringLiteral("color:#8696A0;font-size:13px;"));
    header_user_->setVisible(!username.isEmpty() && username != name);

    status_ = new QLabel(video_ ? QStringLiteral("Calling (video)…") : QStringLiteral("Calling…"));
    status_->setAlignment(Qt::AlignCenter);
    status_->setStyleSheet(QStringLiteral("color:#8696A0;font-size:14px;"));
    duration_ = new QLabel(QStringLiteral("00:00"));
    duration_->setAlignment(Qt::AlignCenter);
    duration_->setStyleSheet(QStringLiteral("color:#00A884;font-size:13px;font-weight:600;"));
    duration_->setVisible(false);

    avatar_ = new QLabel();
    avatar_->setFixedSize(140, 140);
    avatar_->setPixmap(make_avatar(name, 140));
    avatar_->setAlignment(Qt::AlignCenter);

    remote_video_ = new QLabel(QStringLiteral("Waiting for remote video…"));
    remote_video_->setAlignment(Qt::AlignCenter);
    remote_video_->setMinimumSize(480, 320);
    remote_video_->setStyleSheet(QStringLiteral(
        "background:#111B21;border:1px solid #24323B;color:#8696A0;border-radius:14px;"));
    remote_video_->setVisible(video_);

    local_preview_ = new QLabel(QStringLiteral("Local camera"));
    local_preview_->setFixedSize(180, 135);
    local_preview_->setAlignment(Qt::AlignCenter);
    local_preview_->setStyleSheet(QStringLiteral(
        "background:#202C33;border:1px solid #2F3E47;color:#8696A0;border-radius:12px;font-size:12px;"));
    local_preview_->setVisible(video_);

    if (video_) {
      root->addWidget(header_name_);
      if (header_user_->isVisible()) root->addWidget(header_user_);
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
      if (header_user_->isVisible()) root->addWidget(header_user_);
      root->addWidget(status_);
      root->addWidget(duration_);
      root->addStretch();
    }

    auto* controls = new QHBoxLayout();
    controls->setSpacing(20);
    mute = make_round(IconKind::mic, QStringLiteral("Mute / unmute microphone"));
    camera = make_round(IconKind::camera, QStringLiteral("Turn camera on / off"));
    camera->setVisible(video_);
    speaker = make_round(IconKind::speaker, QStringLiteral("Select microphone, speaker, or camera"));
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
    status_->setText(QStringLiteral("Connected · E2EE SFrame"));
    duration_->setText(QStringLiteral("00:00"));
    duration_->setVisible(true);
    tick_.start();
  }

  void set_muted(bool muted) {
    mute->setIcon(make_icon(muted ? IconKind::mic_off : IconKind::mic, Qt::white, 24));
  }

  void set_camera_off(bool off) {
    camera->setIcon(make_icon(off ? IconKind::camera_off : IconKind::camera, Qt::white, 24));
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
    b->setIcon(make_icon(kind, Qt::white, 24));
    b->setIconSize(QSize(24, 24));
    b->setFixedSize(56, 56);
    b->setToolTip(tip);
    b->setAccessibleName(tip);
    b->setCursor(Qt::PointingHandCursor);
    b->setStyleSheet(danger ? QStringLiteral(
                                  "QToolButton{background:#E74C5E;border-radius:28px;border:none;}"
                                  "QToolButton:hover{background:#F15C6D;}")
                            : QStringLiteral(
                                  "QToolButton{background:#2A3942;border-radius:28px;border:none;}"
                                  "QToolButton:hover{background:#354854;}"));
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

}  // namespace sealed::messenger
