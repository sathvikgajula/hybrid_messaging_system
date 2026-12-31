#pragma once

// Sealed V3 — Reusable Modern Workspace Widgets
// Includes architectural non-green MessageBubble, Collapsible Labeled NavSidebar,
// CommandPaletteDialog (Cmd/Ctrl+K), explicit out-of-band SafetyNumberDialog,
// graphical QrPairingDialog, and expandable SecurityCapabilityCard.

#include "design_tokens.hpp"
#include "icons.hpp"
#include "qr_matrix.hpp"
#include "sealed/security_status.hpp"

#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDialog>
#include <QFontMetrics>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QPushButton>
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
#include <string_view>
#include <vector>

namespace sealed::messenger {

inline QString outgoing_status(bool acknowledged, std::string_view local) {
  QString queue = QStringLiteral("Queue unknown");
  if (local == "pending") queue = QStringLiteral("Pending handoff");
  else if (local == "queued") queue = QStringLiteral("Queued locally");
  else if (local == "held") queue = QStringLiteral("Queued · Held for review");
  else if (local == "cancelled") queue = QStringLiteral("Cancelled locally");
  else if (local == "not_queued") queue = QStringLiteral("Not queued");
  else if (local == "unavailable") queue = QStringLiteral("Queue status unavailable");
  return queue + (acknowledged ? QStringLiteral(" · Acknowledged") : QStringLiteral(" · Unconfirmed"));
}

// Architectural message bubble (subtle Obsidian/Alabaster surface + Iris outgoing tint; zero WhatsApp green).
class MessageBubble : public QWidget {
 public:
  MessageBubble(bool outgoing, const QString& text, const QString& time_text,
                const QString& delivery_badge = QString(), QWidget* parent = nullptr)
      : QWidget(parent), outgoing_(outgoing), text_(text), meta_text_(time_text) {
    if (!delivery_badge.isEmpty()) {
      meta_text_ = meta_text_.isEmpty() ? delivery_badge
                                        : (meta_text_ + QStringLiteral("  ·  ") + delivery_badge);
    }

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(14, 10, 14, 9);
    lay->setSpacing(4);

    body_ = new QLabel(text_);
    body_->setWordWrap(true);
    body_->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    body_->setObjectName(QStringLiteral("bubbleBody"));
    lay->addWidget(body_);

    if (!meta_text_.isEmpty()) {
      meta_ = new QLabel(meta_text_);
      meta_->setWordWrap(true);
      meta_->setAlignment(Qt::AlignRight);
      meta_->setObjectName(outgoing_ ? QStringLiteral("bubbleMetaOut")
                                     : QStringLiteral("bubbleMetaIn"));
      lay->addWidget(meta_);
    }

    setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
    recompute_width(500);
  }

  void set_max_bubble_width(int max_w) { recompute_width(qMax(180, max_w)); }

 protected:
  void paintEvent(QPaintEvent*) override {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    const bool light = qApp && qApp->property("sealedLightTheme").toBool();
    const ThemeTokens t = tokens_for_mode(light);

    QPainterPath path;
    path.addRoundedRect(r, 12.0, 12.0);
    p.fillPath(path, outgoing_ ? t.bubble_out_bg : t.bubble_in_bg);
    p.setPen(QPen(outgoing_ ? t.bubble_out_border : t.bubble_in_border, 1.0));
    p.drawPath(path);
  }

 private:
  void recompute_width(int max_w) {
    QFont bf = body_->font();
    bf.setPixelSize(15);
    QFontMetrics fm(bf);
    const int max_text_w = qMax(140, max_w - 30);
    const QRect natural = fm.boundingRect(QRect(0, 0, max_text_w, 10000),
                                          Qt::TextWordWrap | Qt::AlignLeft, text_);
    int meta_w = 0;
    if (meta_) {
      QFont mf = meta_->font();
      mf.setPixelSize(11);
      meta_w = QFontMetrics(mf).horizontalAdvance(meta_text_) + 6;
    }
    const int desired_text_w = qMin(max_text_w, qMax(natural.width() + 8, meta_w));
    body_->setMaximumWidth(desired_text_w);
    setMaximumWidth(desired_text_w + 32);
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
    lay->setContentsMargins(0, 14, 0, 10);
    auto* chip = new QLabel(label);
    chip->setAlignment(Qt::AlignCenter);
    chip->setObjectName(QStringLiteral("dateChip"));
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
    chip->setWordWrap(true);
    chip->setAlignment(Qt::AlignCenter);
    chip->setObjectName(QStringLiteral("callEventChip"));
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
    setObjectName(QStringLiteral("messageTimeline"));

    inner_ = new QWidget();
    inner_->setObjectName(QStringLiteral("timelineCanvas"));
    layout_ = new QVBoxLayout(inner_);
    layout_->setContentsMargins(28, 16, 28, 18);
    layout_->setSpacing(7);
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
    const int avail = qMax(260, static_cast<int>(viewport()->width() * 0.64));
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
    const int avail = qMax(260, static_cast<int>(viewport()->width() * 0.64));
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
                  int unread_count = 0, bool verified = false, QWidget* parent = nullptr)
      : QWidget(parent) {
    setStyleSheet(QStringLiteral("background:transparent;"));
    auto* lay = new QHBoxLayout(this);
    lay->setContentsMargins(10, 9, 10, 9);
    lay->setSpacing(11);

    avatar_ = new QLabel();
    avatar_->setFixedSize(40, 40);
    avatar_->setPixmap(make_avatar(name, 40));

    auto* text_col = new QVBoxLayout();
    text_col->setContentsMargins(0, 0, 0, 0);
    text_col->setSpacing(3);

    auto* top_line = new QHBoxLayout();
    top_line->setContentsMargins(0, 0, 0, 0);
    top_line->setSpacing(6);
    name_ = new QLabel(verified ? (name + QStringLiteral("  ✓")) : name);
    name_->setObjectName(QStringLiteral("convName"));
    time_ = new QLabel(time_text);
    time_->setObjectName(QStringLiteral("subtle"));
    time_->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    top_line->addWidget(name_, 1);
    top_line->addWidget(time_, 0);

    auto* bottom_line = new QHBoxLayout();
    bottom_line->setContentsMargins(0, 0, 0, 0);
    bottom_line->setSpacing(8);
    preview_ = new QLabel(preview.isEmpty() ? QStringLiteral("No messages yet") : preview);
    preview_->setObjectName(QStringLiteral("muted"));
    preview_->setStyleSheet(QStringLiteral("font-size:12.5px;"));
    bottom_line->addWidget(preview_, 1);

    if (unread_count > 0) {
      auto* badge = new QLabel(QString::number(unread_count));
      badge->setAlignment(Qt::AlignCenter);
      badge->setObjectName(QStringLiteral("pillAccent"));
      bottom_line->addWidget(badge, 0);
    }

    text_col->addLayout(top_line);
    text_col->addLayout(bottom_line);

    lay->addWidget(avatar_, 0, Qt::AlignVCenter);
    lay->addLayout(text_col, 1);
    setMinimumHeight(62);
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
    setPlaceholderText(QStringLiteral("Write an encrypted message… (Enter to send, Shift+Enter for newline)"));
    setAcceptRichText(false);
    document()->setDocumentMargin(2);
    setMinimumHeight(40);
    setMaximumHeight(112);
    setFixedHeight(40);
    setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    setObjectName(QStringLiteral("composerEdit"));
    setAccessibleName(QStringLiteral("Message composer"));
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

// Collapsible labeled workspace navigation sidebar (Linear/Things-inspired, zero icon-only guesswork).
class NavRail : public QWidget {
 public:
  explicit NavRail(QWidget* parent = nullptr) : QWidget(parent) {
    setObjectName(QStringLiteral("navSidebar"));
    setFixedWidth(188);
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(10, 12, 10, 12);
    lay->setSpacing(4);

    // Brand header + collapse button
    auto* brand_row = new QHBoxLayout();
    brand_row->setContentsMargins(4, 2, 2, 10);
    brand_row->setSpacing(8);
    brand_logo_ = new QLabel();
    brand_logo_->setFixedSize(26, 26);
    brand_logo_->setPixmap(make_brand_logo(26));
    brand_title_ = new QLabel(QStringLiteral("Sealed"));
    brand_title_->setStyleSheet(QStringLiteral("font-size:15px;font-weight:700;letter-spacing:-0.2px;"));
    collapse_btn = new QToolButton();
    collapse_btn->setObjectName(QStringLiteral("headerAction"));
    collapse_btn->setFixedSize(28, 28);
    collapse_btn->setToolTip(QStringLiteral("Collapse / expand navigation sidebar"));
    collapse_btn->setAccessibleName(QStringLiteral("Toggle navigation sidebar"));
    collapse_btn->setCursor(Qt::PointingHandCursor);
    brand_row->addWidget(brand_logo_);
    brand_row->addWidget(brand_title_, 1);
    brand_row->addWidget(collapse_btn);
    lay->addLayout(brand_row);

    auto make_nav = [&](IconKind k, const QString& label) {
      auto* b = new QToolButton();
      b->setObjectName(QStringLiteral("navItem"));
      b->setText(label);
      b->setIconSize(QSize(18, 18));
      b->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
      b->setCheckable(true);
      b->setAutoExclusive(true);
      b->setToolTip(label);
      b->setAccessibleName(label);
      b->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
      b->setMinimumHeight(36);
      b->setCursor(Qt::PointingHandCursor);
      b->setProperty("navLabel", label);
      b->setProperty("iconKind", static_cast<int>(k));
      return b;
    };

    chats = make_nav(IconKind::chats, QStringLiteral("Conversations"));
    calls = make_nav(IconKind::calls, QStringLiteral("Calls"));
    contacts = make_nav(IconKind::contacts, QStringLiteral("Contacts"));
    settings = make_nav(IconKind::settings, QStringLiteral("Settings"));

    chats->setChecked(true);

    lay->addWidget(chats);
    lay->addWidget(calls);
    lay->addWidget(contacts);
    lay->addStretch(1);
    lay->addWidget(settings);

    // Bottom profile chip (clearly distinct from settings & theme controls)
    me = new QToolButton();
    me->setObjectName(QStringLiteral("navItem"));
    me->setCheckable(false);
    me->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    me->setIconSize(QSize(26, 26));
    me->setMinimumHeight(40);
    me->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    me->setCursor(Qt::PointingHandCursor);
    me->setToolTip(QStringLiteral("Open Identity & Profile"));
    me->setAccessibleName(QStringLiteral("Profile and Identity"));
    me->setText(QStringLiteral("Profile"));
    me->setIcon(QIcon(make_avatar(QStringLiteral("Me"), 26)));
    lay->addSpacing(4);
    lay->addWidget(me);

    for (auto* b : {chats, calls, contacts, settings}) {
      connect(b, &QToolButton::toggled, this, [this](bool) { update_theme_icons(light_mode_); });
    }
    connect(collapse_btn, &QToolButton::clicked, this, [this]() { set_collapsed(!collapsed_); });
    update_theme_icons(false);
  }

  void set_collapsed(bool c) {
    collapsed_ = c;
    setFixedWidth(collapsed_ ? 62 : 188);
    brand_title_->setVisible(!collapsed_);
    brand_logo_->setVisible(!collapsed_);
    const auto style = collapsed_ ? Qt::ToolButtonIconOnly : Qt::ToolButtonTextBesideIcon;
    for (auto* b : {chats, calls, contacts, settings, me}) {
      b->setToolButtonStyle(style);
    }
  }

  bool is_collapsed() const noexcept { return collapsed_; }

  void set_user_avatar(const QString& label) {
    const QString disp = label.isEmpty() ? QStringLiteral("Profile") : label;
    me->setIcon(QIcon(make_avatar(disp, 26)));
    me->setText(disp);
    me->setToolTip(QStringLiteral("Identity & Profile (%1)").arg(disp));
  }

  void update_theme_icons(bool light_mode) {
    light_mode_ = light_mode;
    const ThemeTokens t = tokens_for_mode(light_mode);
    auto tint = [&](QToolButton* b, IconKind k) {
      b->setIcon(make_icon(k, b->isChecked() ? t.accent : t.ink_muted, 18));
    };
    tint(chats, IconKind::chats);
    tint(calls, IconKind::calls);
    tint(contacts, IconKind::contacts);
    tint(settings, IconKind::settings);
    collapse_btn->setIcon(make_icon(IconKind::sidebar, t.ink_muted, 16));
  }

  QToolButton* chats = nullptr;
  QToolButton* calls = nullptr;
  QToolButton* contacts = nullptr;
  QToolButton* settings = nullptr;
  QToolButton* me = nullptr;
  QToolButton* collapse_btn = nullptr;

 private:
  bool collapsed_ = false;
  bool light_mode_ = false;
  QLabel* brand_logo_ = nullptr;
  QLabel* brand_title_ = nullptr;
};

// Local-only Cmd/Ctrl+K Command Palette (reuses real app actions; zero external search/AI).
class CommandPaletteDialog : public QDialog {
 public:
  struct Entry {
    QString title;
    QString subtitle;
    std::function<void()> action;
  };

  explicit CommandPaletteDialog(std::vector<Entry> entries, QWidget* parent = nullptr)
      : QDialog(parent), entries_(std::move(entries)) {
    setObjectName(QStringLiteral("modernDialog"));
    setWindowTitle(QStringLiteral("Command Palette"));
    setModal(true);
    setMinimumSize(480, 360);

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(16, 16, 16, 16);
    lay->setSpacing(10);

    filter_ = new QLineEdit();
    filter_->setPlaceholderText(QStringLiteral("Type a command or navigate… (Esc to close)"));
    filter_->setAccessibleName(QStringLiteral("Filter commands"));
    list_ = new QListWidget();
    list_->setObjectName(QStringLiteral("cardList"));
    list_->setAccessibleName(QStringLiteral("Available commands"));

    auto* hint = new QLabel(QStringLiteral("Local actions only · Enter to run · Esc to cancel"));
    hint->setObjectName(QStringLiteral("subtle"));

    lay->addWidget(filter_);
    lay->addWidget(list_, 1);
    lay->addWidget(hint);

    connect(filter_, &QLineEdit::textChanged, this, [this](const QString& q) { populate(q); });
    connect(filter_, &QLineEdit::returnPressed, this, [this]() { execute_current(); });
    connect(list_, &QListWidget::itemActivated, this, [this](QListWidgetItem*) { execute_current(); });

    populate(QString());
    filter_->setFocus();
  }

  int visible_count() const { return list_->count(); }
  void set_filter_text(const QString& text) { filter_->setText(text); }
  bool trigger_first() {
    if (list_->count() == 0) return false;
    list_->setCurrentRow(0);
    return execute_current();
  }

 private:
  void populate(const QString& query) {
    list_->clear();
    shown_.clear();
    const QString q = query.trimmed().toLower();
    for (std::size_t i = 0; i < entries_.size(); ++i) {
      const auto& e = entries_[i];
      if (!q.isEmpty() && !e.title.toLower().contains(q) && !e.subtitle.toLower().contains(q)) {
        continue;
      }
      shown_.push_back(i);
      const QString row = e.subtitle.isEmpty() ? e.title : (e.title + QStringLiteral("  —  ") + e.subtitle);
      list_->addItem(row);
    }
    if (list_->count() > 0) list_->setCurrentRow(0);
  }

  bool execute_current() {
    const int row = list_->currentRow();
    if (row < 0 || static_cast<std::size_t>(row) >= shown_.size()) return false;
    auto fn = entries_[shown_[static_cast<std::size_t>(row)]].action;
    accept();
    if (fn) fn();
    return true;
  }

  std::vector<Entry> entries_;
  std::vector<std::size_t> shown_;
  QLineEdit* filter_ = nullptr;
  QListWidget* list_ = nullptr;
};

// Explicit Out-of-Band Safety Number Verification Dialog.
// Prevents accidental blind trust toggling: marking verified REQUIRES confirming
// all 60 digits obtained from the peer out of band.
class SafetyNumberDialog : public QDialog {
 public:
  enum class Decision { Unchanged, MarkVerified, RevokeTrust };

  SafetyNumberDialog(const QString& contact_name, const QString& device_id_hex,
                     const QString& safety_number, bool currently_verified,
                     QWidget* parent = nullptr)
      : QDialog(parent), expected_(digits(safety_number)) {
    setObjectName(QStringLiteral("modernDialog"));
    setWindowTitle(QStringLiteral("Verify Identity — %1").arg(contact_name));
    setModal(true);
    setMinimumWidth(480);

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(24, 22, 24, 22);
    lay->setSpacing(14);

    auto* hdr = new QHBoxLayout();
    hdr->setSpacing(12);
    auto* av = new QLabel();
    av->setFixedSize(44, 44);
    av->setPixmap(make_avatar(contact_name, 44));
    auto* hcol = new QVBoxLayout();
    hcol->setSpacing(2);
    auto* title = new QLabel(contact_name);
    title->setObjectName(QStringLiteral("sectionTitle"));
    auto* dev = new QLabel(QStringLiteral("Device ID: %1…").arg(device_id_hex.left(24)));
    dev->setObjectName(QStringLiteral("monoBody"));
    hcol->addWidget(title);
    hcol->addWidget(dev);
    auto* pill = new QLabel(currently_verified ? QStringLiteral("Verified locally")
                                               : QStringLiteral("Unverified"));
    pill->setObjectName(currently_verified ? QStringLiteral("pillSuccess")
                                           : QStringLiteral("pillWarning"));
    hdr->addWidget(av);
    hdr->addLayout(hcol, 1);
    hdr->addWidget(pill, 0, Qt::AlignTop);
    lay->addLayout(hdr);

    auto* explain = new QLabel(QStringLiteral(
        "Compare this 60-digit ML-DSA-65 safety number with %1 in person or over a trusted voice "
        "channel. Transport encryption does not verify peer identity on its own.")
                                   .arg(contact_name));
    explain->setWordWrap(true);
    explain->setObjectName(QStringLiteral("muted"));
    lay->addWidget(explain);

    auto* code = new QLabel(safety_number);
    code->setWordWrap(true);
    code->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
    code->setObjectName(QStringLiteral("safetyCode"));
    lay->addWidget(code);

    auto* copy_btn = new QPushButton(QStringLiteral("Copy safety number"));
    connect(copy_btn, &QPushButton::clicked, this, [safety_number]() {
      if (auto* cb = QGuiApplication::clipboard()) cb->setText(safety_number);
    });
    lay->addWidget(copy_btn, 0, Qt::AlignLeft);

    if (!currently_verified) {
      auto* prompt = new QLabel(QStringLiteral(
          "Enter all 60 digits obtained directly from your contact on a separate channel."));
      prompt->setWordWrap(true);
      prompt->setObjectName(QStringLiteral("cardLabel"));
      confirm_edit_ = new QLineEdit();
      confirm_edit_->setPlaceholderText(QStringLiteral("Enter all 60 digits (spaces ignored)"));
      confirm_edit_->setAccessibleName(QStringLiteral("Confirm all 60 safety number digits"));
      error_lbl_ = new QLabel();
      error_lbl_->setStyleSheet(QStringLiteral("color:#EF4444;font-size:12.5px;"));
      lay->addWidget(prompt);
      lay->addWidget(confirm_edit_);
      lay->addWidget(error_lbl_);
    }

    auto* btns = new QHBoxLayout();
    btns->setSpacing(10);
    if (currently_verified) {
      revoke_btn_ = new QPushButton(QStringLiteral("Revoke local verification"));
      revoke_btn_->setObjectName(QStringLiteral("subtleDangerBtn"));
      connect(revoke_btn_, &QPushButton::clicked, this, [this]() {
        decision_ = Decision::RevokeTrust;
        accept();
      });
      btns->addWidget(revoke_btn_);
    } else {
      verify_btn_ = new QPushButton(QStringLiteral("Confirm && mark verified"));
      verify_btn_->setObjectName(QStringLiteral("primaryBtn"));
      connect(verify_btn_, &QPushButton::clicked, this, [this]() { attempt_verify(); });
      btns->addWidget(verify_btn_);
    }
    btns->addStretch(1);
    auto* close_btn = new QPushButton(QStringLiteral("Close"));
    connect(close_btn, &QPushButton::clicked, this, &QDialog::reject);
    btns->addWidget(close_btn);
    lay->addLayout(btns);
  }

  static QString digits(const QString& sn) {
    QString result;
    for (QChar ch : sn) {
      if (ch == QLatin1Char(' ')) continue;
      if (ch < QLatin1Char('0') || ch > QLatin1Char('9')) return {};
      result.append(ch);
    }
    return result;
  }

  QString comparison() const {
    return confirm_edit_ ? confirm_edit_->text() : QString{};
  }

  bool attempt_verify() {
    if (!confirm_edit_) return false;
    if (expected_.size() != 60 || digits(comparison()) != expected_) {
      if (error_lbl_) {
        error_lbl_->setText(QStringLiteral(
            "Confirmation digits do not match. Compare the safety number again before verifying."));
      }
      return false;
    }
    decision_ = Decision::MarkVerified;
    accept();
    return true;
  }

  void set_confirmation_input(const QString& s) {
    if (confirm_edit_) confirm_edit_->setText(s);
  }
  Decision decision() const noexcept { return decision_; }

 private:
  QString expected_;
  QLineEdit* confirm_edit_ = nullptr;
  QLabel* error_lbl_ = nullptr;
  QPushButton* verify_btn_ = nullptr;
  QPushButton* revoke_btn_ = nullptr;
  Decision decision_ = Decision::Unchanged;
};

// Real Graphical QR Pairing Dialog (renders actual ISO/IEC 18004 QR code + canonical URI).
class QrPairingDialog : public QDialog {
 public:
  QrPairingDialog(const QString& label, const QString& uri, QWidget* parent = nullptr)
      : QDialog(parent) {
    setObjectName(QStringLiteral("modernDialog"));
    setWindowTitle(QStringLiteral("In-Person QR Pairing"));
    setModal(true);
    setMinimumWidth(440);

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(24, 22, 24, 22);
    lay->setSpacing(14);

    auto* title = new QLabel(QStringLiteral("Pair with %1").arg(label));
    title->setObjectName(QStringLiteral("sectionTitle"));
    title->setAlignment(Qt::AlignCenter);

    auto* qr_frame = new QFrame();
    qr_frame->setStyleSheet(QStringLiteral(
        "QFrame{background:#FFFFFF;border-radius:12px;padding:12px;border:1px solid #D8DCE6;}"));
    auto* qr_lay = new QVBoxLayout(qr_frame);
    qr_lay->setContentsMargins(10, 10, 10, 10);
    auto* qr_lbl = new QLabel();
    qr_lbl->setAlignment(Qt::AlignCenter);
    qr_lbl->setPixmap(render_qr_pixmap(uri.toStdString(), 240));
    qr_lay->addWidget(qr_lbl);

    auto* uri_box = new QPlainTextEdit(uri);
    uri_box->setReadOnly(true);
    uri_box->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    uri_box->setWordWrapMode(QTextOption::WrapAnywhere);
    uri_box->setFixedHeight(74);
    uri_box->setObjectName(QStringLiteral("safetyCode"));

    auto* note = new QLabel(QStringLiteral(
        "The 64-bit checksum detects QR scan or copy errors only. Always confirm the 60-digit "
        "safety number out of band after pairing."));
    note->setWordWrap(true);
    note->setObjectName(QStringLiteral("muted"));

    auto* btns = new QHBoxLayout();
    auto* copy_btn = new QPushButton(QStringLiteral("Copy pairing URI"));
    copy_btn->setObjectName(QStringLiteral("primaryBtn"));
    connect(copy_btn, &QPushButton::clicked, this, [uri]() {
      if (auto* cb = QGuiApplication::clipboard()) cb->setText(uri);
    });
    auto* close_btn = new QPushButton(QStringLiteral("Done"));
    connect(close_btn, &QPushButton::clicked, this, &QDialog::accept);
    btns->addWidget(copy_btn);
    btns->addStretch(1);
    btns->addWidget(close_btn);

    lay->addWidget(title);
    lay->addWidget(qr_frame, 0, Qt::AlignHCenter);
    lay->addWidget(uri_box);
    lay->addWidget(note);
    lay->addLayout(btns);
  }
};

// Structured Security Capability Row with plain-English explanation + expandable technical facts.
class SecurityCapabilityRow : public QFrame {
 public:
  explicit SecurityCapabilityRow(const sealed::security::CapabilityEntry& entry,
                                 QWidget* parent = nullptr)
      : QFrame(parent) {
    setObjectName(QStringLiteral("subtleCard"));
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(14, 11, 14, 11);
    lay->setSpacing(6);

    auto* top = new QHBoxLayout();
    top->setSpacing(10);
    auto* name = new QLabel(QString::fromStdString(entry.name));
    name->setStyleSheet(QStringLiteral("font-weight:600;font-size:13.5px;"));

    QString badge_text;
    QString badge_obj;
    if (entry.state == sealed::security::CapabilityState::active) {
      badge_text = entry.negotiated ? QStringLiteral("✓ Active & negotiated")
                                    : QStringLiteral("✓ Available locally");
      badge_obj = QStringLiteral("pillSuccess");
    } else if (entry.state == sealed::security::CapabilityState::unverified) {
      badge_text = QStringLiteral("⚠ Preview · Review pending");
      badge_obj = QStringLiteral("pillWarning");
    } else {
      badge_text = QStringLiteral("○ Unavailable on this device");
      badge_obj = QStringLiteral("pillNeutral");
    }
    auto* badge = new QLabel(badge_text);
    badge->setObjectName(badge_obj);

    auto* details_btn = new QToolButton();
    details_btn->setText(QStringLiteral("Details ▸"));
    details_btn->setCheckable(true);
    details_btn->setCursor(Qt::PointingHandCursor);

    top->addWidget(name, 1);
    top->addWidget(badge, 0);
    top->addWidget(details_btn, 0);

    auto* summary = new QLabel(QString::fromStdString(entry.detail));
    summary->setWordWrap(true);
    summary->setObjectName(QStringLiteral("muted"));
    summary->setStyleSheet(QStringLiteral("font-size:12.5px;"));

    auto* tech = new QLabel(QStringLiteral(
        "Compiled: %1  ·  Available on device: %2  ·  Enabled for profile: %3  ·  "
        "Negotiated in session: %4  ·  Tested/verified: %5  ·  Production approved: %6")
                                .arg(entry.compiled ? "Yes" : "No",
                                     entry.available ? "Yes" : "No",
                                     entry.enabled ? "Yes" : "No",
                                     entry.negotiated ? "Yes" : "No",
                                     entry.verified ? "Yes" : "No",
                                     (entry.state == sealed::security::CapabilityState::active &&
                                      entry.verified && entry.enabled)
                                         ? "Core primitive"
                                         : "No (gate closed)"));
    tech->setWordWrap(true);
    tech->setObjectName(QStringLiteral("monoBody"));
    tech->setVisible(false);

    connect(details_btn, &QToolButton::toggled, this, [details_btn, tech](bool on) {
      tech->setVisible(on);
      details_btn->setText(on ? QStringLiteral("Details ▾") : QStringLiteral("Details ▸"));
    });

    lay->addLayout(top);
    lay->addWidget(summary);
    lay->addWidget(tech);
  }
};

}  // namespace sealed::messenger
