#pragma once

#include "icons.hpp"

#include <QDateTime>
#include <QFontMetrics>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QResizeEvent>
#include <QScrollArea>
#include <QScrollBar>
#include <QSizePolicy>
#include <QTextEdit>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>

namespace sealed::messenger {

// Tightly wrapped modern message bubble with subtle directional corner shaping and metadata.
class MessageBubble : public QWidget {
 public:
  MessageBubble(bool outgoing, const QString& text, const QString& time_text,
                const QString& delivery_badge = QString(), QWidget* parent = nullptr)
      : QWidget(parent), outgoing_(outgoing), text_(text), meta_text_(time_text) {
    if (!delivery_badge.isEmpty()) {
      meta_text_ = meta_text_.isEmpty() ? delivery_badge : (meta_text_ + QStringLiteral("  ") + delivery_badge);
    }

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(14, 9, 14, 8);
    lay->setSpacing(3);

    body_ = new QLabel(text_);
    body_->setWordWrap(true);
    body_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    body_->setStyleSheet(QStringLiteral(
        "color:#E9EDEF;font-size:14.5px;background:transparent;"));
    lay->addWidget(body_);

    if (!meta_text_.isEmpty()) {
      meta_ = new QLabel(meta_text_);
      meta_->setAlignment(Qt::AlignRight);
      meta_->setStyleSheet(outgoing_
                               ? QStringLiteral("color:#A4D6C8;font-size:11px;background:transparent;")
                               : QStringLiteral("color:#8696A0;font-size:11px;background:transparent;"));
      lay->addWidget(meta_);
    }

    setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
    recompute_width(480);
  }

  void set_max_bubble_width(int max_w) {
    recompute_width(qMax(180, max_w));
  }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    // Slightly tighter top corner on the speaker side gives an authentic chat bubble silhouette.
    const qreal tl = outgoing_ ? 14.0 : 4.0;
    const qreal tr = outgoing_ ? 4.0 : 14.0;
    const qreal br = 14.0;
    const qreal bl = 14.0;

    QPainterPath path;
    path.moveTo(r.left() + tl, r.top());
    path.lineTo(r.right() - tr, r.top());
    path.quadTo(r.right(), r.top(), r.right(), r.top() + tr);
    path.lineTo(r.right(), r.bottom() - br);
    path.quadTo(r.right(), r.bottom(), r.right() - br, r.bottom());
    path.lineTo(r.left() + bl, r.bottom());
    path.quadTo(r.left(), r.bottom(), r.left(), r.bottom() - bl);
    path.lineTo(r.left(), r.top() + tl);
    path.quadTo(r.left(), r.top(), r.left() + tl, r.top());
    path.closeSubpath();

    p.fillPath(path, outgoing_ ? QColor(0x00, 0x5C, 0x4B) : QColor(0x20, 0x2C, 0x33));
  }

 private:
  void recompute_width(int max_w) {
    QFont bf = body_->font();
    bf.setPixelSize(15);
    QFontMetrics fm(bf);
    const int max_text_w = qMax(120, max_w - 28);
    const QRect natural = fm.boundingRect(QRect(0, 0, max_text_w, 10000),
                                          Qt::TextWordWrap | Qt::AlignLeft, text_);
    int meta_w = 0;
    if (meta_) {
      QFont mf = meta_->font();
      mf.setPixelSize(11);
      meta_w = QFontMetrics(mf).horizontalAdvance(meta_text_) + 4;
    }
    const int desired_text_w = qMin(max_text_w, qMax(natural.width() + 6, meta_w));
    body_->setMaximumWidth(desired_text_w);
    setMaximumWidth(desired_text_w + 30);
    updateGeometry();
  }

  bool outgoing_ = false;
  QString text_;
  QString meta_text_;
  QLabel* body_ = nullptr;
  QLabel* meta_ = nullptr;
};

class DateSeparator : public QWidget {
 public:
  explicit DateSeparator(const QString& label, QWidget* parent = nullptr) : QWidget(parent) {
    setStyleSheet(QStringLiteral("background:transparent;"));
    auto* lay = new QHBoxLayout(this);
    lay->setContentsMargins(0, 12, 0, 10);
    auto* chip = new QLabel(label);
    chip->setAlignment(Qt::AlignCenter);
    chip->setStyleSheet(QStringLiteral(
        "background:#182229;color:#8696A0;border:1px solid #24313A;border-radius:10px;"
        "padding:4px 12px;font-size:11.5px;font-weight:500;"));
    lay->addStretch();
    lay->addWidget(chip);
    lay->addStretch();
  }
};

class CallEventRow : public QWidget {
 public:
  explicit CallEventRow(const QString& text, QWidget* parent = nullptr) : QWidget(parent) {
    setStyleSheet(QStringLiteral("background:transparent;"));
    auto* lay = new QHBoxLayout(this);
    lay->setContentsMargins(0, 8, 0, 8);
    auto* chip = new QLabel(text);
    chip->setAlignment(Qt::AlignCenter);
    chip->setStyleSheet(QStringLiteral(
        "background:#152028;color:#8696A0;border-radius:10px;padding:4px 12px;font-size:12px;"));
    lay->addStretch();
    lay->addWidget(chip);
    lay->addStretch();
  }
};

class MessageTimeline : public QScrollArea {
 public:
  explicit MessageTimeline(QWidget* parent = nullptr) : QScrollArea(parent) {
    setWidgetResizable(true);
    setFrameShape(QFrame::NoFrame);
    setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setStyleSheet(QStringLiteral("QScrollArea{background:#0B141A;border:none;}"));

    inner_ = new QWidget();
    inner_->setObjectName(QStringLiteral("timelineCanvas"));
    layout_ = new QVBoxLayout(inner_);
    layout_->setContentsMargins(28, 16, 28, 18);
    layout_->setSpacing(6);
    layout_->addStretch(1);
    setWidget(inner_);
  }

  void clear_messages() {
    bubbles_.clear();
    while (layout_->count() > 1) {
      auto* item = layout_->takeAt(0);
      if (auto* w = item->widget()) w->deleteLater();
      delete item;
    }
  }

  void add_date(const QString& label) {
    layout_->insertWidget(layout_->count() - 1, new DateSeparator(label, inner_));
  }

  void add_call_event(const QString& text) {
    layout_->insertWidget(layout_->count() - 1, new CallEventRow(text, inner_));
  }

  void add_bubble(bool outgoing, const QString& text, const QString& time_text,
                  const QString& delivery_badge = QString()) {
    auto* row = new QWidget(inner_);
    row->setStyleSheet(QStringLiteral("background:transparent;"));
    auto* hl = new QHBoxLayout(row);
    hl->setContentsMargins(0, 1, 0, 1);
    hl->setSpacing(0);
    auto* bubble = new MessageBubble(outgoing, text, time_text, delivery_badge, row);
    const int avail = qMax(260, static_cast<int>(viewport()->width() * 0.66));
    bubble->set_max_bubble_width(avail);
    bubbles_.push_back(bubble);
    if (outgoing) {
      hl->addStretch(1);
      hl->addWidget(bubble, 0, Qt::AlignRight);
    } else {
      hl->addWidget(bubble, 0, Qt::AlignLeft);
      hl->addStretch(1);
    }
    layout_->insertWidget(layout_->count() - 1, row);
  }

  void scroll_to_bottom() {
    QTimer::singleShot(0, this, [this]() {
      verticalScrollBar()->setValue(verticalScrollBar()->maximum());
    });
  }

 protected:
  void resizeEvent(QResizeEvent* e) override {
    QScrollArea::resizeEvent(e);
    const int avail = qMax(260, static_cast<int>(viewport()->width() * 0.66));
    for (auto* b : bubbles_) {
      if (b) b->set_max_bubble_width(avail);
    }
  }

 private:
  QWidget* inner_ = nullptr;
  QVBoxLayout* layout_ = nullptr;
  std::vector<MessageBubble*> bubbles_;
};

class ConversationRow : public QWidget {
 public:
  ConversationRow(const QString& name, const QString& preview, const QString& time_text,
                  int unread_count = 0, QWidget* parent = nullptr)
      : QWidget(parent) {
    setStyleSheet(QStringLiteral("background:transparent;"));
    auto* lay = new QHBoxLayout(this);
    lay->setContentsMargins(10, 10, 12, 10);
    lay->setSpacing(12);

    avatar_ = new QLabel();
    avatar_->setFixedSize(44, 44);
    avatar_->setPixmap(make_avatar(name, 44));

    auto* text_col = new QVBoxLayout();
    text_col->setContentsMargins(0, 1, 0, 1);
    text_col->setSpacing(3);

    auto* top_line = new QHBoxLayout();
    top_line->setContentsMargins(0, 0, 0, 0);
    top_line->setSpacing(8);
    name_ = new QLabel(name);
    name_->setStyleSheet(QStringLiteral("font-size:15px;font-weight:600;color:#E9EDEF;"));
    time_ = new QLabel(time_text);
    time_->setStyleSheet(unread_count > 0
                             ? QStringLiteral("color:#00A884;font-size:11.5px;font-weight:600;")
                             : QStringLiteral("color:#8696A0;font-size:11.5px;"));
    time_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    top_line->addWidget(name_, 1);
    top_line->addWidget(time_, 0);

    auto* bottom_line = new QHBoxLayout();
    bottom_line->setContentsMargins(0, 0, 0, 0);
    bottom_line->setSpacing(8);
    preview_ = new QLabel(preview.isEmpty() ? QStringLiteral("Start a conversation") : preview);
    preview_->setStyleSheet(QStringLiteral("color:#8696A0;font-size:13px;"));
    bottom_line->addWidget(preview_, 1);

    if (unread_count > 0) {
      auto* badge = new QLabel(QString::number(unread_count));
      badge->setAlignment(Qt::AlignCenter);
      badge->setMinimumSize(20, 20);
      badge->setStyleSheet(QStringLiteral(
          "background:#00A884;color:#0B141A;border-radius:10px;padding:0 6px;"
          "font-size:11px;font-weight:700;"));
      bottom_line->addWidget(badge, 0);
    }

    text_col->addLayout(top_line);
    text_col->addLayout(bottom_line);

    lay->addWidget(avatar_, 0, Qt::AlignVCenter);
    lay->addLayout(text_col, 1);
    setMinimumHeight(68);
  }

 private:
  QLabel* avatar_ = nullptr;
  QLabel* name_ = nullptr;
  QLabel* preview_ = nullptr;
  QLabel* time_ = nullptr;
};

// Auto-expanding multiline composer: Enter sends, Shift+Enter inserts a newline.
class ComposerEdit : public QTextEdit {
 public:
  explicit ComposerEdit(QWidget* parent = nullptr) : QTextEdit(parent) {
    setPlaceholderText(QStringLiteral("Type a message"));
    setAcceptRichText(false);
    document()->setDocumentMargin(2);
    setMinimumHeight(40);
    setMaximumHeight(112);
    setFixedHeight(40);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setStyleSheet(QStringLiteral(
        "QTextEdit{background:#2A3942;border:1px solid #32434D;border-radius:12px;"
        "padding:7px 14px;font-size:14.5px;color:#E9EDEF;}"
        "QTextEdit:focus{border:1px solid #00A884;}"));
    connect(this, &QTextEdit::textChanged, this, [this]() { adjust_height(); });
  }

  void set_send_action(std::function<void()> fn) { send_ = std::move(fn); }

 protected:
  void keyPressEvent(QKeyEvent* e) override {
    if (e->key() == Qt::Key_Return || e->key() == Qt::Key_Enter) {
      if (e->modifiers() & Qt::ShiftModifier) {
        QTextEdit::keyPressEvent(e);
        return;
      }
      if (send_) send_();
      return;
    }
    QTextEdit::keyPressEvent(e);
  }

 private:
  void adjust_height() {
    const int doc_h = static_cast<int>(document()->size().height()) + 18;
    const int h = qBound(40, doc_h, 112);
    setFixedHeight(h);
    setVerticalScrollBarPolicy(doc_h > 112 ? Qt::ScrollBarAsNeeded : Qt::ScrollBarAlwaysOff);
  }

  std::function<void()> send_;
};

class NavRail : public QWidget {
 public:
  explicit NavRail(QWidget* parent = nullptr) : QWidget(parent) {
    setObjectName(QStringLiteral("navRail"));
    setFixedWidth(64);
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(8, 16, 8, 16);
    lay->setSpacing(10);

    auto make_btn = [&](IconKind k, const QString& tip) {
      auto* b = new QToolButton();
      b->setIcon(make_icon(k, QColor(0xAE, 0xBA, 0xC1), 22));
      b->setIconSize(QSize(22, 22));
      b->setCheckable(true);
      b->setAutoExclusive(true);
      b->setToolTip(tip);
      b->setAccessibleName(tip);
      b->setFixedSize(46, 46);
      b->setCursor(Qt::PointingHandCursor);
      return b;
    };

    chats = make_btn(IconKind::chats, QStringLiteral("Chats"));
    calls = make_btn(IconKind::calls, QStringLiteral("Calls"));
    contacts = make_btn(IconKind::contacts, QStringLiteral("Contacts"));
    settings = make_btn(IconKind::settings, QStringLiteral("Settings"));

    me = new QToolButton();
    me->setCheckable(false);
    me->setToolTip(QStringLiteral("Profile"));
    me->setAccessibleName(QStringLiteral("Profile"));
    me->setFixedSize(42, 42);
    me->setIconSize(QSize(34, 34));
    me->setCursor(Qt::PointingHandCursor);
    me->setStyleSheet(QStringLiteral(
        "QToolButton{background:transparent;border:none;border-radius:21px;padding:0;}"
        "QToolButton:hover{background:#2A3942;}"));
    me->setIcon(QIcon(make_avatar(QStringLiteral("Me"), 34)));

    chats->setChecked(true);
    update_active_icons();

    for (auto* b : {chats, calls, contacts, settings}) {
      connect(b, &QToolButton::toggled, this, [this](bool) { update_active_icons(); });
    }

    lay->addWidget(chats, 0, Qt::AlignHCenter);
    lay->addWidget(calls, 0, Qt::AlignHCenter);
    lay->addWidget(contacts, 0, Qt::AlignHCenter);
    lay->addStretch(1);
    lay->addWidget(settings, 0, Qt::AlignHCenter);
    lay->addSpacing(4);
    lay->addWidget(me, 0, Qt::AlignHCenter);
  }

  void set_user_avatar(const QString& label) {
    me->setIcon(QIcon(make_avatar(label.isEmpty() ? QStringLiteral("Me") : label, 34)));
    me->setToolTip(label.isEmpty() ? QStringLiteral("Profile") : label);
  }

  QToolButton* chats = nullptr;
  QToolButton* calls = nullptr;
  QToolButton* contacts = nullptr;
  QToolButton* settings = nullptr;
  QToolButton* me = nullptr;

 private:
  void update_active_icons() {
    auto tint = [](QToolButton* b, IconKind k) {
      const QColor c = b->isChecked() ? QColor(0x00, 0xA8, 0x84) : QColor(0x86, 0x96, 0xA0);
      b->setIcon(make_icon(k, c, 22));
    };
    tint(chats, IconKind::chats);
    tint(calls, IconKind::calls);
    tint(contacts, IconKind::contacts);
    tint(settings, IconKind::settings);
  }
};

}  // namespace sealed::messenger
