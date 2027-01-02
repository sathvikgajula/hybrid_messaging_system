#pragma once

// Sealed V3 — Modern Native Workspace Shell
// Distinctive Obsidian / Alabaster / Iris interface with:
// - Global persistent Light / Dark / System Appearance control + native menu bar
// - Collapsible labeled navigation (Conversations, Calls, Contacts, Settings + Profile)
// - Split-view Conversations + collapsible Peer Identity Inspector
// - Full Calls workspace (contact picker, filtered history, opt-in Device Test Studio)
// - Full Contacts workspace (searchable list, inspector, graphical QR pairing, explicit verification)
// - Honest Security Capability Dashboard + Recovery 7-day veto tracker + Diagnostics separation

#include "call_views.hpp"
#include "design_tokens.hpp"
#include "icons.hpp"
#include "media_permissions.hpp"
#include "theme.hpp"
#include "widgets.hpp"

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QToolButton>
#include <QVariant>
#include <QVBoxLayout>
#include <QWidget>

#include <vector>

namespace sealed::messenger {

class MainShell : public QWidget {
 public:
  explicit MainShell(QWidget* parent = nullptr) : QWidget(parent) {
    setWindowTitle(QStringLiteral("Sealed"));
    resize(1220, 780);
    setMinimumSize(800, 600);

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);

    build_top_bar();
    outer->addWidget(top_bar_);
    directory_notice = new QLabel(this);
    directory_notice->setWordWrap(true);
    directory_notice->setTextFormat(Qt::PlainText);
    directory_notice->setObjectName(QStringLiteral("pillWarning"));
    directory_notice->setMargin(8);
    directory_notice->hide();
    outer->addWidget(directory_notice);

    auto* body = new QHBoxLayout();
    body->setContentsMargins(0, 0, 0, 0);
    body->setSpacing(0);

    rail = new NavRail(this);
    body->addWidget(rail);

    pages = new QStackedWidget(this);
    body->addWidget(pages, 1);
    outer->addLayout(body, 1);

    build_chats_page();
    build_calls_page();
    build_contacts_page();
    build_settings_page();

    pages->addWidget(chats_page_);
    pages->addWidget(calls_page_);
    pages->addWidget(contacts_page_);
    pages->addWidget(settings_page_);

    QObject::connect(rail->chats, &QToolButton::clicked, this,
                     [this]() { pages->setCurrentWidget(chats_page_); });
    QObject::connect(rail->calls, &QToolButton::clicked, this,
                     [this]() { pages->setCurrentWidget(calls_page_); });
    QObject::connect(rail->contacts, &QToolButton::clicked, this,
                     [this]() { pages->setCurrentWidget(contacts_page_); });
    QObject::connect(rail->settings, &QToolButton::clicked, this,
                     [this]() { pages->setCurrentWidget(settings_page_); });
    QObject::connect(rail->me, &QToolButton::clicked, this, [this]() {
      rail->settings->setChecked(true);
      pages->setCurrentWidget(settings_page_);
      settings_nav_->setCurrentRow(1);  // Profile & Identity
      settings_stack_->setCurrentIndex(1);
    });

    apply_theme_icons(false, ThemePreference::Dark);
  }

  // --- Global chrome handles ---
  QMenuBar* menu_bar = nullptr;
  QLabel* connectivity_pill = nullptr;
  QLabel* preview_pill = nullptr;
  QToolButton* cmd_palette_btn = nullptr;
  QToolButton* appearance_btn = nullptr;
  QToolButton* top_lock_btn = nullptr;

  // --- Navigation & pages ---
  NavRail* rail = nullptr;
  QStackedWidget* pages = nullptr;

  // --- Conversations page ---
  QListWidget* conversation_list = nullptr;
  QLineEdit* search_edit = nullptr;
  QToolButton* new_chat_btn = nullptr;
  QPushButton* empty_add_contact_btn = nullptr;

  QLabel* header_avatar = nullptr;
  QLabel* header_name = nullptr;
  QLabel* header_username = nullptr;
  QLabel* header_trust_pill = nullptr;
  QLabel* directory_notice = nullptr;
  QToolButton* audio_btn = nullptr;
  QToolButton* video_btn = nullptr;
  QToolButton* overflow_btn = nullptr;

  MessageTimeline* timeline = nullptr;
  ComposerEdit* composer = nullptr;
  QToolButton* send_btn = nullptr;
  QToolButton* attach_btn = nullptr;
  QWidget* conversation_pane = nullptr;
  QWidget* empty_pane = nullptr;
  QStackedWidget* chat_stack = nullptr;
  QLabel* transport_status = nullptr;  // Alias wired to diagnostics; never pollutes chat header

  // Collapsible Peer Identity Inspector (Conversations right panel)
  QWidget* peer_inspector = nullptr;
  QLabel* insp_avatar = nullptr;
  QLabel* insp_name = nullptr;
  QLabel* insp_trust_pill = nullptr;
  QLabel* insp_device_id = nullptr;
  QLabel* insp_safety_num = nullptr;
  QPushButton* insp_verify_btn = nullptr;
  QPushButton* insp_revoke_trust_btn = nullptr;
  QPushButton* insp_remove_btn = nullptr;

  // --- Calls page ---
  QComboBox* call_contact_combo = nullptr;
  QPushButton* calls_audio_btn = nullptr;
  QPushButton* calls_video_btn = nullptr;
  QLabel* calls_perm_pill = nullptr;
  QPushButton* calls_filter_all = nullptr;
  QPushButton* calls_filter_in = nullptr;
  QPushButton* calls_filter_out = nullptr;
  QPushButton* calls_filter_missed = nullptr;
  QListWidget* calls_history = nullptr;
  MediaTestStudio* calls_test_studio = nullptr;

  // --- Contacts page ---
  QLineEdit* contacts_search_edit = nullptr;
  QListWidget* contacts_list = nullptr;
  QPushButton* add_contact_btn = nullptr;
  QPushButton* contacts_my_qr_btn = nullptr;
  QPushButton* contacts_import_uri_btn = nullptr;
  QLabel* contact_detail_avatar = nullptr;
  QLabel* contact_detail_name = nullptr;
  QLabel* contact_detail_trust = nullptr;
  QLabel* contact_detail_device = nullptr;
  QLabel* contact_detail_safety = nullptr;
  QPushButton* contact_message_btn = nullptr;
  QPushButton* contact_audio_btn = nullptr;
  QPushButton* contact_video_btn = nullptr;
  QPushButton* verify_contact_btn = nullptr;
  QPushButton* revoke_trust_btn = nullptr;
  QPushButton* remove_contact_btn = nullptr;

  // --- Settings: 0. Appearance ---
  QComboBox* theme_combo = nullptr;
  QPushButton* theme_light_btn = nullptr;
  QPushButton* theme_dark_btn = nullptr;
  QPushButton* theme_system_btn = nullptr;
  QLabel* theme_effective_label = nullptr;

  // --- Settings: 1. Profile & Identity ---
  QLabel* profile_avatar = nullptr;
  QLabel* profile_label = nullptr;
  QLabel* profile_meta = nullptr;
  QLabel* profile_ids_label = nullptr;
  QPushButton* copy_account_id_btn = nullptr;
  QPushButton* copy_device_id_btn = nullptr;
  QPushButton* profile_qr_btn = nullptr;
  QPushButton* rename_profile_btn = nullptr;
  QPushButton* lock_btn = nullptr;

  // --- Settings: 2. Audio & Video ---
  QComboBox* mic_combo = nullptr;
  QComboBox* speaker_combo = nullptr;
  QComboBox* camera_combo = nullptr;
  QLabel* mic_perm_label = nullptr;
  QLabel* mic_perm_guidance = nullptr;
  QLabel* cam_perm_label = nullptr;
  QLabel* cam_perm_guidance = nullptr;
  QPushButton* refresh_av_btn = nullptr;
  QPushButton* request_mic_btn = nullptr;
  QPushButton* open_mic_settings_btn = nullptr;
  QPushButton* request_cam_btn = nullptr;
  QPushButton* open_cam_settings_btn = nullptr;
  MediaTestStudio* av_test_studio = nullptr;

  // --- Settings: 3. Privacy & Security ---
  QSpinBox* retention_spin = nullptr;
  QSpinBox* autolock_spin = nullptr;
  QCheckBox* hide_prev_cb = nullptr;
  QCheckBox* noclobber_cb = nullptr;
  QPushButton* save_privacy_btn = nullptr;
  QPushButton* emergency_terminate_btn = nullptr;
  QPushButton* export_pairing_btn = nullptr;
  QPushButton* verify_pairing_btn = nullptr;
  QLabel* recovery_policy_label = nullptr;
  QVBoxLayout* security_caps_list_lay = nullptr;
  QLabel* security_caps_label = nullptr;  // Raw copyable diagnostic block
  QToolButton* raw_caps_toggle_btn = nullptr;
  QPushButton* copy_diag_btn = nullptr;

  // --- Settings: 4. Devices ---
  QListWidget* devices_list = nullptr;
  QPushButton* approve_link_btn = nullptr;
  QPushButton* rotate_dev_btn = nullptr;
  QPushButton* revoke_dev_btn = nullptr;

  // --- Settings: 5. Network & Diagnostics ---
  QLabel* outbox_label = nullptr;
  QListWidget* net_list = nullptr;
  QPushButton* add_net_btn = nullptr;
  QPushButton* rm_net_btn = nullptr;
  QPushButton* health_net_btn = nullptr;
  QPlainTextEdit* diag_log_view = nullptr;

  // --- Settings: 6. History & Backups ---
  QLineEdit* search_history_input = nullptr;
  QPushButton* search_history_btn = nullptr;
  QListWidget* history_list = nullptr;
  QPushButton* export_backup_btn = nullptr;
  QPushButton* import_backup_btn = nullptr;
  QProgressBar* file_progress = nullptr;
  QLabel* file_status = nullptr;
  QPushButton* seal_file_btn = nullptr;
  QPushButton* open_file_btn = nullptr;
  QPushButton* repair_file_btn = nullptr;
  QPushButton* cancel_file_btn = nullptr;

  // --- Settings: 7. About ---
  QLabel* about_label = nullptr;

  QListWidget* settings_nav_ = nullptr;
  QStackedWidget* settings_stack_ = nullptr;

  void show_conversation(bool on) {
    chat_stack->setCurrentWidget(on ? conversation_pane : empty_pane);
  }

  void set_connectivity_state(const QString& label, const QString& pill_style = QStringLiteral("pillNeutral")) {
    if (!connectivity_pill) return;
    connectivity_pill->setText(label);
    connectivity_pill->setObjectName(pill_style);
    connectivity_pill->style()->unpolish(connectivity_pill);
    connectivity_pill->style()->polish(connectivity_pill);
  }

  void append_diagnostic_line(const QString& msg) {
    if (transport_status) transport_status->setText(msg);
    if (!diag_log_view || msg.isEmpty()) return;
    const QString stamped =
        QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")) + QStringLiteral("  ") + msg;
    diag_log_view->appendPlainText(stamped);
    // Keep bounded log buffer in memory
    if (diag_log_view->blockCount() > 200) {
      QTextCursor c = diag_log_view->textCursor();
      c.movePosition(QTextCursor::Start);
      c.movePosition(QTextCursor::Down, QTextCursor::KeepAnchor, 40);
      c.removeSelectedText();
    }
  }

  void set_header(const QString& name, const QString& subtitle, bool verified = false) {
    header_name->setText(name);
    if (!subtitle.isEmpty() && subtitle != name) {
      header_username->setText(subtitle);
      header_username->setVisible(true);
    } else {
      header_username->setText(QStringLiteral("Post-quantum direct thread"));
      header_username->setVisible(true);
    }
    header_avatar->setPixmap(make_avatar(name.isEmpty() ? subtitle : name, 38));
    if (header_trust_pill) {
      header_trust_pill->setText(verified ? QStringLiteral("✓ Verified") : QStringLiteral("⚠ Unverified"));
      header_trust_pill->setObjectName(verified ? QStringLiteral("pillSuccess")
                                                : QStringLiteral("pillWarning"));
      header_trust_pill->style()->unpolish(header_trust_pill);
      header_trust_pill->style()->polish(header_trust_pill);
    }
  }

  void set_conversation_trust(const QString& label, bool verified, bool changed) {
    verified = verified && !changed;
    send_btn->setEnabled(!changed);
    attach_btn->setEnabled(!changed);
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    audio_btn->setEnabled(!changed);
    video_btn->setEnabled(!changed);
#endif
    const auto prefix = label.startsWith(QLatin1Char('@')) ? label + QStringLiteral(" · ") : QString();
    const auto state = changed ? QStringLiteral("Key changed")
                               : verified ? QStringLiteral("Verified locally") : QStringLiteral("Unverified");
    set_header(label, prefix + QStringLiteral("PQ encrypted · ") + state, verified);
    if (insp_trust_pill) {
      insp_trust_pill->setText((verified ? QStringLiteral("✓ ") : QStringLiteral("⚠ ")) + state);
      insp_trust_pill->setObjectName(verified ? QStringLiteral("pillSuccess") : QStringLiteral("pillWarning"));
      insp_trust_pill->style()->unpolish(insp_trust_pill);
      insp_trust_pill->style()->polish(insp_trust_pill);
    }
    if (insp_revoke_trust_btn) insp_revoke_trust_btn->setEnabled(verified);
  }

  void populate_security_dashboard(const std::vector<sealed::security::CapabilityEntry>& entries,
                                   const QString& raw_text) {
    if (security_caps_list_lay) {
      while (QLayoutItem* item = security_caps_list_lay->takeAt(0)) {
        if (auto* w = item->widget()) w->deleteLater();
        delete item;
      }
      for (const auto& e : entries) {
        security_caps_list_lay->addWidget(new SecurityCapabilityRow(e));
      }
    }
    if (security_caps_label) {
      security_caps_label->setText(raw_text);
    }
  }

  void apply_theme_icons(bool light_mode, ThemePreference pref = ThemePreference::System) {
    const ThemeTokens t = tokens_for_mode(light_mode);
    if (rail) rail->update_theme_icons(light_mode);
    if (new_chat_btn) new_chat_btn->setIcon(make_icon(IconKind::new_chat, t.accent, 18));
    if (audio_btn) audio_btn->setIcon(make_icon(IconKind::phone, t.ink, 18));
    if (video_btn) video_btn->setIcon(make_icon(IconKind::video, t.ink, 18));
    if (overflow_btn) overflow_btn->setIcon(make_icon(IconKind::info, t.ink, 18));
    if (attach_btn) attach_btn->setIcon(make_icon(IconKind::attach, t.ink_muted, 18));
    if (send_btn) send_btn->setIcon(make_icon(IconKind::send, t.accent_ink, 18));
    if (cmd_palette_btn) cmd_palette_btn->setIcon(make_icon(IconKind::command, t.ink_muted, 15));
    if (top_lock_btn) top_lock_btn->setIcon(make_icon(IconKind::lock, t.ink_muted, 15));
    if (appearance_btn) {
      IconKind k = IconKind::moon;
      QString lbl = QStringLiteral("Dark");
      if (pref == ThemePreference::System) {
        k = IconKind::system_theme;
        lbl = light_mode ? QStringLiteral("System (Light)") : QStringLiteral("System (Dark)");
      } else if (light_mode) {
        k = IconKind::sun;
        lbl = QStringLiteral("Light");
      }
      appearance_btn->setIcon(make_icon(k, t.ink_muted, 15));
      appearance_btn->setText(lbl);
    }
    if (theme_effective_label) {
      theme_effective_label->setText(
          QStringLiteral("Current preference: %1 · Active appearance: %2")
              .arg(theme_preference_name(pref), light_mode ? QStringLiteral("Light (Alabaster)")
                                                           : QStringLiteral("Dark (Obsidian)")));
    }
    if (theme_system_btn) theme_system_btn->setChecked(pref == ThemePreference::System);
    if (theme_light_btn) theme_light_btn->setChecked(pref == ThemePreference::Light);
    if (theme_dark_btn) theme_dark_btn->setChecked(pref == ThemePreference::Dark);
  }

 private:
  static QFrame* make_card(QVBoxLayout*& card_lay_out) {
    auto* card = new QFrame();
    card->setObjectName(QStringLiteral("surfaceCard"));
    card_lay_out = new QVBoxLayout(card);
    card_lay_out->setContentsMargins(20, 18, 20, 18);
    card_lay_out->setSpacing(12);
    return card;
  }

  void build_top_bar() {
    top_bar_ = new QWidget();
    top_bar_->setObjectName(QStringLiteral("topBar"));
    top_bar_->setFixedHeight(44);
    auto* lay = new QHBoxLayout(top_bar_);
    lay->setContentsMargins(14, 6, 14, 6);
    lay->setSpacing(10);

    connectivity_pill = new QLabel(QStringLiteral("● Local relay initializing"));
    connectivity_pill->setObjectName(QStringLiteral("pillNeutral"));
    connectivity_pill->setAccessibleName(QStringLiteral("Network connectivity status"));

    preview_pill = new QLabel(QStringLiteral("Private Preview · Production Gates D/G Closed"));
    preview_pill->setObjectName(QStringLiteral("pillWarning"));

    cmd_palette_btn = new QToolButton();
    cmd_palette_btn->setObjectName(QStringLiteral("chromeAction"));
    cmd_palette_btn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    cmd_palette_btn->setText(QStringLiteral("Commands  ⌘K"));
    cmd_palette_btn->setToolTip(QStringLiteral("Open local command palette (Cmd/Ctrl+K)"));
    cmd_palette_btn->setAccessibleName(QStringLiteral("Open command palette"));
    cmd_palette_btn->setCursor(Qt::PointingHandCursor);

    appearance_btn = new QToolButton();
    appearance_btn->setObjectName(QStringLiteral("chromeAction"));
    appearance_btn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    appearance_btn->setPopupMode(QToolButton::MenuButtonPopup);
    appearance_btn->setText(QStringLiteral("Dark"));
    appearance_btn->setToolTip(QStringLiteral("Click to toggle Light/Dark · Menu for System (⌘⇧L)"));
    appearance_btn->setAccessibleName(QStringLiteral("Appearance theme switcher"));
    appearance_btn->setCursor(Qt::PointingHandCursor);

    top_lock_btn = new QToolButton();
    top_lock_btn->setObjectName(QStringLiteral("chromeAction"));
    top_lock_btn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    top_lock_btn->setText(QStringLiteral("Lock"));
    top_lock_btn->setToolTip(QStringLiteral("Lock local encrypted vault"));
    top_lock_btn->setAccessibleName(QStringLiteral("Lock vault"));
    top_lock_btn->setCursor(Qt::PointingHandCursor);

    lay->addWidget(connectivity_pill);
    lay->addWidget(preview_pill);
    lay->addStretch(1);
    lay->addWidget(cmd_palette_btn);
    lay->addWidget(appearance_btn);
    lay->addWidget(top_lock_btn);
  }

  void build_chats_page() {
    chats_page_ = new QWidget();
    auto* lay = new QHBoxLayout(chats_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    // Conversation sidebar
    auto* sidebar = new QWidget();
    sidebar->setObjectName(QStringLiteral("chatSidebar"));
    sidebar->setFixedWidth(284);
    auto* side_lay = new QVBoxLayout(sidebar);
    side_lay->setContentsMargins(12, 14, 12, 12);
    side_lay->setSpacing(10);

    auto* side_top = new QHBoxLayout();
    auto* chats_heading = new QLabel(QStringLiteral("Conversations"));
    chats_heading->setObjectName(QStringLiteral("sectionTitle"));
    new_chat_btn = new QToolButton();
    new_chat_btn->setObjectName(QStringLiteral("headerAction"));
    new_chat_btn->setIconSize(QSize(18, 18));
    new_chat_btn->setToolTip(QStringLiteral("Start conversation or find local @username"));
    new_chat_btn->setAccessibleName(QStringLiteral("New conversation"));
    new_chat_btn->setFixedSize(32, 32);
    new_chat_btn->setCursor(Qt::PointingHandCursor);
    side_top->addWidget(chats_heading);
    side_top->addStretch();
    side_top->addWidget(new_chat_btn);

    search_edit = new QLineEdit();
    search_edit->setObjectName(QStringLiteral("sidebarSearch"));
    search_edit->setPlaceholderText(QStringLiteral("Filter contacts or @username (local)"));
    search_edit->setAccessibleName(QStringLiteral("Search local contacts"));
    search_edit->setClearButtonEnabled(true);

    conversation_list = new QListWidget();
    conversation_list->setObjectName(QStringLiteral("conversationList"));
    conversation_list->setSpacing(2);
    conversation_list->setUniformItemSizes(false);
    conversation_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);

    side_lay->addLayout(side_top);
    side_lay->addWidget(search_edit);
    side_lay->addWidget(conversation_list, 1);

    // Center conversation stack
    chat_stack = new QStackedWidget();
    empty_pane = new QWidget();
    empty_pane->setObjectName(QStringLiteral("chatEmptyPane"));
    auto* empty_lay = new QVBoxLayout(empty_pane);
    empty_lay->setSpacing(12);
    auto* empty_logo = new QLabel();
    empty_logo->setFixedSize(64, 64);
    empty_logo->setPixmap(make_brand_logo(64));
    empty_logo->setAlignment(Qt::AlignCenter);
    auto* empty_title = new QLabel(QStringLiteral("No conversation selected"));
    empty_title->setAlignment(Qt::AlignCenter);
    empty_title->setObjectName(QStringLiteral("sectionTitle"));
    auto* empty_sub = new QLabel(QStringLiteral(
        "Select a contact on the left, pair in person with a QR code, or press ⌘K to jump anywhere."));
    empty_sub->setAlignment(Qt::AlignCenter);
    empty_sub->setObjectName(QStringLiteral("muted"));
    empty_sub->setWordWrap(true);
    empty_sub->setMaximumWidth(420);
    empty_add_contact_btn = new QPushButton(QStringLiteral("Open Contacts && QR Pairing"));
    empty_add_contact_btn->setObjectName(QStringLiteral("primaryBtn"));
    empty_lay->addStretch();
    empty_lay->addWidget(empty_logo, 0, Qt::AlignHCenter);
    empty_lay->addWidget(empty_title);
    empty_lay->addWidget(empty_sub, 0, Qt::AlignHCenter);
    empty_lay->addSpacing(6);
    empty_lay->addWidget(empty_add_contact_btn, 0, Qt::AlignHCenter);
    empty_lay->addStretch();

    conversation_pane = new QWidget();
    conversation_pane->setObjectName(QStringLiteral("conversationPane"));
    auto* conv_root = new QHBoxLayout(conversation_pane);
    conv_root->setContentsMargins(0, 0, 0, 0);
    conv_root->setSpacing(0);

    auto* thread_col = new QVBoxLayout();
    thread_col->setContentsMargins(0, 0, 0, 0);
    thread_col->setSpacing(0);

    auto* header = new QWidget();
    header->setObjectName(QStringLiteral("chatHeader"));
    header->setFixedHeight(62);
    auto* header_lay = new QHBoxLayout(header);
    header_lay->setContentsMargins(18, 8, 16, 8);
    header_lay->setSpacing(12);
    header_avatar = new QLabel();
    header_avatar->setFixedSize(38, 38);
    auto* name_col = new QVBoxLayout();
    name_col->setContentsMargins(0, 0, 0, 0);
    name_col->setSpacing(1);
    header_name = new QLabel(QStringLiteral("Contact"));
    header_name->setObjectName(QStringLiteral("headerName"));
    header_username = new QLabel();
    header_username->setObjectName(QStringLiteral("muted"));
    header_username->setStyleSheet(QStringLiteral("font-size:12px;"));
    name_col->addWidget(header_name);
    name_col->addWidget(header_username);

    header_trust_pill = new QLabel(QStringLiteral("⚠ Unverified"));
    header_trust_pill->setObjectName(QStringLiteral("pillWarning"));

    audio_btn = new QToolButton();
    audio_btn->setObjectName(QStringLiteral("headerAction"));
    audio_btn->setIconSize(QSize(18, 18));
    audio_btn->setToolTip(QStringLiteral("Start encrypted audio call"));
    audio_btn->setAccessibleName(QStringLiteral("Audio call"));
    audio_btn->setFixedSize(34, 34);
    audio_btn->setCursor(Qt::PointingHandCursor);

    video_btn = new QToolButton();
    video_btn->setObjectName(QStringLiteral("headerAction"));
    video_btn->setIconSize(QSize(18, 18));
    video_btn->setToolTip(QStringLiteral("Start encrypted video call"));
    video_btn->setAccessibleName(QStringLiteral("Video call"));
    video_btn->setFixedSize(34, 34);
    video_btn->setCursor(Qt::PointingHandCursor);

    overflow_btn = new QToolButton();
    overflow_btn->setObjectName(QStringLiteral("headerAction"));
    overflow_btn->setIconSize(QSize(18, 18));
    overflow_btn->setToolTip(QStringLiteral("Toggle peer identity & safety number inspector"));
    overflow_btn->setAccessibleName(QStringLiteral("Peer identity inspector"));
    overflow_btn->setFixedSize(34, 34);
    overflow_btn->setCursor(Qt::PointingHandCursor);

    header_lay->addWidget(header_avatar);
    header_lay->addLayout(name_col, 1);
    header_lay->addWidget(header_trust_pill);
    header_lay->addWidget(audio_btn);
    header_lay->addWidget(video_btn);
    header_lay->addWidget(overflow_btn);

    timeline = new MessageTimeline();

    auto* composer_bar = new QWidget();
    composer_bar->setObjectName(QStringLiteral("composerBar"));
    composer_bar->setMinimumHeight(60);
    auto* composer_lay = new QHBoxLayout(composer_bar);
    composer_lay->setContentsMargins(14, 10, 14, 10);
    composer_lay->setSpacing(10);

    attach_btn = new QToolButton();
    attach_btn->setObjectName(QStringLiteral("headerAction"));
    attach_btn->setIconSize(QSize(18, 18));
    attach_btn->setToolTip(QStringLiteral("Encrypt & shard attachment (3-of-5 RS)…"));
    attach_btn->setAccessibleName(QStringLiteral("Attach encrypted file"));
    attach_btn->setFixedSize(36, 36);
    attach_btn->setCursor(Qt::PointingHandCursor);

    composer = new ComposerEdit();

    send_btn = new QToolButton();
    send_btn->setObjectName(QStringLiteral("sendBtn"));
    send_btn->setIconSize(QSize(18, 18));
    send_btn->setToolTip(QStringLiteral("Send post-quantum encrypted message (Enter)"));
    send_btn->setAccessibleName(QStringLiteral("Send message"));
    send_btn->setFixedSize(38, 38);
    send_btn->setCursor(Qt::PointingHandCursor);

    composer_lay->addWidget(attach_btn, 0, Qt::AlignBottom);
    composer_lay->addWidget(composer, 1);
    composer_lay->addWidget(send_btn, 0, Qt::AlignBottom);

    thread_col->addWidget(header);
    thread_col->addWidget(timeline, 1);
    thread_col->addWidget(composer_bar);

    // Collapsible Peer Identity Inspector
    peer_inspector = new QWidget();
    peer_inspector->setObjectName(QStringLiteral("peerInspector"));
    peer_inspector->setFixedWidth(280);
    peer_inspector->setVisible(false);
    auto* ilay = new QVBoxLayout(peer_inspector);
    ilay->setContentsMargins(18, 18, 18, 18);
    ilay->setSpacing(12);
    auto* ititle = new QLabel(QStringLiteral("Peer Identity"));
    ititle->setObjectName(QStringLiteral("cardLabel"));
    insp_avatar = new QLabel();
    insp_avatar->setFixedSize(56, 56);
    insp_name = new QLabel(QStringLiteral("Contact"));
    insp_name->setObjectName(QStringLiteral("sectionTitle"));
    insp_trust_pill = new QLabel(QStringLiteral("⚠ Unverified"));
    insp_trust_pill->setObjectName(QStringLiteral("pillWarning"));
    insp_device_id = new QLabel();
    insp_device_id->setWordWrap(true);
    insp_device_id->setTextInteractionFlags(Qt::TextSelectableByMouse);
    insp_device_id->setObjectName(QStringLiteral("monoBody"));
    auto* isn_lbl = new QLabel(QStringLiteral("60-Digit Safety Number (ML-DSA-65)"));
    isn_lbl->setObjectName(QStringLiteral("cardLabel"));
    insp_safety_num = new QLabel();
    insp_safety_num->setWordWrap(true);
    insp_safety_num->setTextInteractionFlags(Qt::TextSelectableByMouse);
    insp_safety_num->setObjectName(QStringLiteral("safetyCode"));
    insp_verify_btn = new QPushButton(QStringLiteral("Verify Safety Number…"));
    insp_verify_btn->setObjectName(QStringLiteral("primaryBtn"));
    insp_revoke_trust_btn = new QPushButton(QStringLiteral("Revoke Verification"));
    insp_remove_btn = new QPushButton(QStringLiteral("Remove Contact"));
    insp_remove_btn->setObjectName(QStringLiteral("subtleDangerBtn"));

    ilay->addWidget(ititle);
    ilay->addWidget(insp_avatar, 0, Qt::AlignHCenter);
    ilay->addWidget(insp_name, 0, Qt::AlignHCenter);
    ilay->addWidget(insp_trust_pill, 0, Qt::AlignHCenter);
    ilay->addWidget(insp_device_id);
    ilay->addWidget(isn_lbl);
    ilay->addWidget(insp_safety_num);
    ilay->addWidget(insp_verify_btn);
    ilay->addWidget(insp_revoke_trust_btn);
    ilay->addWidget(insp_remove_btn);
    ilay->addStretch(1);

    conv_root->addLayout(thread_col, 1);
    conv_root->addWidget(peer_inspector);

    chat_stack->addWidget(empty_pane);
    chat_stack->addWidget(conversation_pane);
    chat_stack->setCurrentWidget(empty_pane);

    lay->addWidget(sidebar);
    lay->addWidget(chat_stack, 1);

    QObject::connect(empty_add_contact_btn, &QPushButton::clicked, this, [this]() {
      rail->contacts->setChecked(true);
      pages->setCurrentWidget(contacts_page_);
    });
  }

  void build_calls_page() {
    auto* scroll = new QScrollArea();
    scroll->setObjectName(QStringLiteral("settingsScroll"));
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* inner = new QWidget();
    inner->setObjectName(QStringLiteral("workspaceCanvas"));
    auto* lay = new QVBoxLayout(inner);
    lay->setContentsMargins(32, 24, 32, 28);
    lay->setSpacing(16);

    auto* hdr_row = new QHBoxLayout();
    auto* heading = new QLabel(QStringLiteral("Calls"));
    heading->setObjectName(QStringLiteral("heading"));
    calls_perm_pill = new QLabel(QStringLiteral("Media permissions: Checking…"));
    calls_perm_pill->setObjectName(QStringLiteral("pillNeutral"));
    hdr_row->addWidget(heading);
    hdr_row->addStretch(1);
    hdr_row->addWidget(calls_perm_pill);
    lay->addLayout(hdr_row);

    // Quick-start call card
    QVBoxLayout* start_lay = nullptr;
    auto* start_card = make_card(start_lay);
    auto* start_hdr = new QLabel(QStringLiteral("Start an Encrypted Local Call (RFC 9605 SFrame + Opus)"));
    start_hdr->setObjectName(QStringLiteral("cardLabel"));
    auto* start_row = new QHBoxLayout();
    start_row->setSpacing(10);
    call_contact_combo = new QComboBox();
    call_contact_combo->setMinimumWidth(240);
    calls_audio_btn = new QPushButton(QStringLiteral("Audio call"));
    calls_audio_btn->setObjectName(QStringLiteral("primaryBtn"));
    calls_video_btn = new QPushButton(QStringLiteral("Video call"));
    start_row->addWidget(call_contact_combo, 1);
    start_row->addWidget(calls_audio_btn);
    start_row->addWidget(calls_video_btn);
    start_lay->addWidget(start_hdr);
    start_lay->addLayout(start_row);
    lay->addWidget(start_card);

    // Recent calls card with filter pills
    QVBoxLayout* hist_lay = nullptr;
    auto* hist_card = make_card(hist_lay);
    auto* frow = new QHBoxLayout();
    frow->setSpacing(8);
    auto* htitle = new QLabel(QStringLiteral("Recent Call Activity"));
    htitle->setObjectName(QStringLiteral("sectionTitle"));
    auto* fgrp = new QButtonGroup(hist_card);
    fgrp->setExclusive(true);
    auto make_pill = [&](const QString& txt, bool on = false) {
      auto* b = new QPushButton(txt);
      b->setObjectName(QStringLiteral("filterPill"));
      b->setCheckable(true);
      b->setChecked(on);
      b->setCursor(Qt::PointingHandCursor);
      fgrp->addButton(b);
      return b;
    };
    calls_filter_all = make_pill(QStringLiteral("All"), true);
    calls_filter_in = make_pill(QStringLiteral("Incoming"));
    calls_filter_out = make_pill(QStringLiteral("Outgoing"));
    calls_filter_missed = make_pill(QStringLiteral("Declined"));
    frow->addWidget(htitle);
    frow->addStretch(1);
    frow->addWidget(calls_filter_all);
    frow->addWidget(calls_filter_in);
    frow->addWidget(calls_filter_out);
    frow->addWidget(calls_filter_missed);
    hist_lay->addLayout(frow);

    calls_history = new QListWidget();
    calls_history->setObjectName(QStringLiteral("cardList"));
    calls_history->setMinimumHeight(140);
    hist_lay->addWidget(calls_history);
    lay->addWidget(hist_card);

    // Embedded local device test studio
    calls_test_studio = new MediaTestStudio();
    lay->addWidget(calls_test_studio);
    lay->addStretch(1);

    scroll->setWidget(inner);
    calls_page_ = scroll;
  }

  void build_contacts_page() {
    contacts_page_ = new QWidget();
    auto* lay = new QHBoxLayout(contacts_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    // Left contacts list pane
    auto* left = new QWidget();
    left->setObjectName(QStringLiteral("contactsSidebar"));
    left->setFixedWidth(310);
    auto* llay = new QVBoxLayout(left);
    llay->setContentsMargins(14, 16, 14, 14);
    llay->setSpacing(10);

    auto* hdr = new QLabel(QStringLiteral("Contacts"));
    hdr->setObjectName(QStringLiteral("sectionTitle"));
    contacts_search_edit = new QLineEdit();
    contacts_search_edit->setObjectName(QStringLiteral("sidebarSearch"));
    contacts_search_edit->setPlaceholderText(QStringLiteral("Filter saved contacts…"));
    contacts_search_edit->setClearButtonEnabled(true);

    contacts_list = new QListWidget();
    contacts_list->setObjectName(QStringLiteral("cardList"));

    auto* cta_row = new QHBoxLayout();
    cta_row->setSpacing(8);
    add_contact_btn = new QPushButton(QStringLiteral("Add by ID"));
    contacts_import_uri_btn = new QPushButton(QStringLiteral("Pair via URI"));
    contacts_import_uri_btn->setObjectName(QStringLiteral("primaryBtn"));
    cta_row->addWidget(contacts_import_uri_btn, 1);
    cta_row->addWidget(add_contact_btn);

    contacts_my_qr_btn = new QPushButton(QStringLiteral("Show My QR Pairing Code"));

    llay->addWidget(hdr);
    llay->addWidget(contacts_search_edit);
    llay->addWidget(contacts_list, 1);
    llay->addLayout(cta_row);
    llay->addWidget(contacts_my_qr_btn);

    // Right contact detail inspector
    auto* right = new QWidget();
    right->setObjectName(QStringLiteral("workspaceCanvas"));
    auto* rlay = new QVBoxLayout(right);
    rlay->setContentsMargins(32, 28, 32, 28);
    rlay->setSpacing(16);

    QVBoxLayout* dlay = nullptr;
    auto* dcard = make_card(dlay);
    auto* dhdr = new QHBoxLayout();
    dhdr->setSpacing(14);
    contact_detail_avatar = new QLabel();
    contact_detail_avatar->setFixedSize(56, 56);
    contact_detail_avatar->setPixmap(make_avatar(QStringLiteral("?"), 56));
    auto* dcol = new QVBoxLayout();
    dcol->setSpacing(4);
    contact_detail_name = new QLabel(QStringLiteral("Select a contact"));
    contact_detail_name->setObjectName(QStringLiteral("profileName"));
    contact_detail_trust = new QLabel(QStringLiteral("Choose a contact on the left to inspect identity keys."));
    contact_detail_trust->setObjectName(QStringLiteral("muted"));
    dcol->addWidget(contact_detail_name);
    dcol->addWidget(contact_detail_trust);
    dhdr->addWidget(contact_detail_avatar);
    dhdr->addLayout(dcol, 1);

    auto* quick_row = new QHBoxLayout();
    quick_row->setSpacing(10);
    contact_message_btn = new QPushButton(QStringLiteral("Message"));
    contact_message_btn->setObjectName(QStringLiteral("primaryBtn"));
    contact_audio_btn = new QPushButton(QStringLiteral("Audio call"));
    contact_video_btn = new QPushButton(QStringLiteral("Video call"));
    quick_row->addWidget(contact_message_btn);
    quick_row->addWidget(contact_audio_btn);
    quick_row->addWidget(contact_video_btn);
    quick_row->addStretch(1);

    auto* did_hdr = new QLabel(QStringLiteral("Device Identity (ML-DSA-65)"));
    did_hdr->setObjectName(QStringLiteral("cardLabel"));
    contact_detail_device = new QLabel(QStringLiteral("—"));
    contact_detail_device->setWordWrap(true);
    contact_detail_device->setTextInteractionFlags(Qt::TextSelectableByMouse);
    contact_detail_device->setObjectName(QStringLiteral("monoBody"));

    auto* sn_hdr = new QLabel(QStringLiteral("60-Digit Safety Number"));
    sn_hdr->setObjectName(QStringLiteral("cardLabel"));
    contact_detail_safety = new QLabel(QStringLiteral("Select a contact to compute safety number."));
    contact_detail_safety->setWordWrap(true);
    contact_detail_safety->setTextInteractionFlags(Qt::TextSelectableByMouse);
    contact_detail_safety->setObjectName(QStringLiteral("safetyCode"));

    auto* trust_row = new QHBoxLayout();
    trust_row->setSpacing(10);
    verify_contact_btn = new QPushButton(QStringLiteral("Verify Safety Number…"));
    verify_contact_btn->setObjectName(QStringLiteral("primaryBtn"));
    revoke_trust_btn = new QPushButton(QStringLiteral("Revoke Verification"));
    remove_contact_btn = new QPushButton(QStringLiteral("Remove Contact"));
    remove_contact_btn->setObjectName(QStringLiteral("subtleDangerBtn"));
    trust_row->addWidget(verify_contact_btn);
    trust_row->addWidget(revoke_trust_btn);
    trust_row->addStretch(1);
    trust_row->addWidget(remove_contact_btn);

    dlay->addLayout(dhdr);
    dlay->addLayout(quick_row);
    dlay->addWidget(did_hdr);
    dlay->addWidget(contact_detail_device);
    dlay->addWidget(sn_hdr);
    dlay->addWidget(contact_detail_safety);
    dlay->addLayout(trust_row);

    rlay->addWidget(dcard);
    rlay->addStretch(1);

    lay->addWidget(left);
    lay->addWidget(right, 1);
  }

  void build_settings_page() {
    settings_page_ = new QWidget();
    auto* lay = new QHBoxLayout(settings_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    auto* nav = new QWidget();
    nav->setObjectName(QStringLiteral("settingsSidebar"));
    nav->setFixedWidth(220);
    auto* nav_lay = new QVBoxLayout(nav);
    nav_lay->setContentsMargins(14, 18, 14, 18);
    nav_lay->setSpacing(10);
    auto* heading = new QLabel(QStringLiteral("Settings"));
    heading->setObjectName(QStringLiteral("sectionTitle"));
    settings_nav_ = new QListWidget();
    settings_nav_->setObjectName(QStringLiteral("settingsNav"));
    settings_nav_->addItems({
        QStringLiteral("Appearance"),
        QStringLiteral("Profile & Identity"),
        QStringLiteral("Audio & Video"),
        QStringLiteral("Privacy & Security"),
        QStringLiteral("Devices"),
        QStringLiteral("Network & Diagnostics"),
        QStringLiteral("History & Files"),
        QStringLiteral("About"),
    });
    settings_nav_->setCurrentRow(0);
    nav_lay->addWidget(heading);
    nav_lay->addWidget(settings_nav_, 1);

    settings_stack_ = new QStackedWidget();
    settings_stack_->setObjectName(QStringLiteral("settingsContent"));

    auto wrap_scroll = [](QWidget* content) {
      auto* sc = new QScrollArea();
      sc->setObjectName(QStringLiteral("settingsScroll"));
      sc->setWidgetResizable(true);
      sc->setFrameShape(QFrame::NoFrame);
      sc->setWidget(content);
      return sc;
    };

    // --- 0. Appearance ---
    auto* app_pg = new QWidget();
    app_pg->setObjectName(QStringLiteral("settingsContent"));
    auto* apl = new QVBoxLayout(app_pg);
    apl->setContentsMargins(32, 26, 32, 28);
    apl->setSpacing(16);
    auto* aptitle = new QLabel(QStringLiteral("Appearance"));
    aptitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* apc_lay = nullptr;
    auto* apc = make_card(apc_lay);
    auto* ap_sub = new QLabel(QStringLiteral(
        "Choose Light, Dark, or follow macOS System appearance. You can also toggle immediately "
        "from the top bar button, View → Appearance, or ⌘⇧L without losing drafts or calls."));
    ap_sub->setWordWrap(true);
    ap_sub->setObjectName(QStringLiteral("muted"));
    auto* ap_btns = new QHBoxLayout();
    ap_btns->setSpacing(10);
    auto* tgrp = new QButtonGroup(apc);
    tgrp->setExclusive(true);
    auto make_tbtn = [&](const QString& txt) {
      auto* b = new QPushButton(txt);
      b->setObjectName(QStringLiteral("filterPill"));
      b->setCheckable(true);
      b->setMinimumHeight(34);
      tgrp->addButton(b);
      return b;
    };
    theme_system_btn = make_tbtn(QStringLiteral("System (Follow OS)"));
    theme_light_btn = make_tbtn(QStringLiteral("Light (Alabaster)"));
    theme_dark_btn = make_tbtn(QStringLiteral("Dark (Obsidian)"));
    theme_combo = new QComboBox();
    theme_combo->addItems({QStringLiteral("System"), QStringLiteral("Light"), QStringLiteral("Dark")});
    theme_combo->setVisible(false);  // Legacy compatibility handle synced with buttons
    ap_btns->addWidget(theme_system_btn);
    ap_btns->addWidget(theme_light_btn);
    ap_btns->addWidget(theme_dark_btn);
    ap_btns->addStretch(1);
    theme_effective_label = new QLabel();
    theme_effective_label->setObjectName(QStringLiteral("monoBody"));
    apc_lay->addWidget(ap_sub);
    apc_lay->addLayout(ap_btns);
    apc_lay->addWidget(theme_effective_label);
    apl->addWidget(aptitle);
    apl->addWidget(apc);
    apl->addStretch(1);

    // --- 1. Profile & Identity ---
    auto* profile = new QWidget();
    profile->setObjectName(QStringLiteral("settingsContent"));
    auto* pl = new QVBoxLayout(profile);
    pl->setContentsMargins(32, 26, 32, 28);
    pl->setSpacing(16);
    auto* ptitle = new QLabel(QStringLiteral("Profile & Identity"));
    ptitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* pcard_lay = nullptr;
    auto* pcard = make_card(pcard_lay);
    auto* pheader = new QHBoxLayout();
    pheader->setSpacing(16);
    profile_avatar = new QLabel();
    profile_avatar->setFixedSize(64, 64);
    profile_avatar->setPixmap(make_avatar(QStringLiteral("Me"), 64));
    auto* ptext = new QVBoxLayout();
    ptext->setSpacing(4);
    profile_label = new QLabel();
    profile_label->setObjectName(QStringLiteral("profileName"));
    profile_meta = new QLabel();
    profile_meta->setObjectName(QStringLiteral("muted"));
    ptext->addWidget(profile_label);
    ptext->addWidget(profile_meta);
    pheader->addWidget(profile_avatar);
    pheader->addLayout(ptext, 1);

    profile_ids_label = new QLabel(QStringLiteral("Account & Device identifiers appear when unlocked."));
    profile_ids_label->setWordWrap(true);
    profile_ids_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    profile_ids_label->setObjectName(QStringLiteral("safetyCode"));

    auto* pbtns = new QHBoxLayout();
    pbtns->setSpacing(10);
    rename_profile_btn = new QPushButton(QStringLiteral("Edit display name"));
    profile_qr_btn = new QPushButton(QStringLiteral("Show QR Pairing Code"));
    profile_qr_btn->setObjectName(QStringLiteral("primaryBtn"));
    copy_account_id_btn = new QPushButton(QStringLiteral("Copy Account ID"));
    copy_device_id_btn = new QPushButton(QStringLiteral("Copy Device ID"));
    lock_btn = new QPushButton(QStringLiteral("Lock vault"));
    pbtns->addWidget(profile_qr_btn);
    pbtns->addWidget(rename_profile_btn);
    pbtns->addWidget(copy_account_id_btn);
    pbtns->addWidget(copy_device_id_btn);
    pbtns->addStretch(1);
    pbtns->addWidget(lock_btn);
    pcard_lay->addLayout(pheader);
    pcard_lay->addWidget(profile_ids_label);
    pcard_lay->addLayout(pbtns);
    pl->addWidget(ptitle);
    pl->addWidget(pcard);
    pl->addStretch(1);

    // --- 2. Audio & Video ---
    auto* av = new QWidget();
    av->setObjectName(QStringLiteral("settingsContent"));
    auto* avl = new QVBoxLayout(av);
    avl->setContentsMargins(32, 26, 32, 28);
    avl->setSpacing(16);
    auto* avtitle = new QLabel(QStringLiteral("Audio & Video"));
    avtitle->setObjectName(QStringLiteral("heading"));

    // Permission cards (distinct from device enumeration)
    QVBoxLayout* perm_lay = nullptr;
    auto* perm_card = make_card(perm_lay);
    auto* perm_hdr = new QLabel(QStringLiteral("OS Media Authorization (AVFoundation / TCC)"));
    perm_hdr->setObjectName(QStringLiteral("sectionTitle"));

    auto* mic_prow = new QHBoxLayout();
    mic_perm_label = new QLabel(QStringLiteral("Microphone: Checking…"));
    mic_perm_label->setObjectName(QStringLiteral("pillNeutral"));
    request_mic_btn = new QPushButton(QStringLiteral("Request microphone"));
    request_mic_btn->setObjectName(QStringLiteral("primaryBtn"));
    open_mic_settings_btn = new QPushButton(QStringLiteral("Open System Settings"));
    mic_prow->addWidget(mic_perm_label);
    mic_prow->addStretch(1);
    mic_prow->addWidget(request_mic_btn);
    mic_prow->addWidget(open_mic_settings_btn);
    mic_perm_guidance = new QLabel();
    mic_perm_guidance->setWordWrap(true);
    mic_perm_guidance->setObjectName(QStringLiteral("muted"));

    auto* cam_prow = new QHBoxLayout();
    cam_perm_label = new QLabel(QStringLiteral("Camera: Checking…"));
    cam_perm_label->setObjectName(QStringLiteral("pillNeutral"));
    request_cam_btn = new QPushButton(QStringLiteral("Request camera"));
    request_cam_btn->setObjectName(QStringLiteral("primaryBtn"));
    open_cam_settings_btn = new QPushButton(QStringLiteral("Open System Settings"));
    cam_prow->addWidget(cam_perm_label);
    cam_prow->addStretch(1);
    cam_prow->addWidget(request_cam_btn);
    cam_prow->addWidget(open_cam_settings_btn);
    cam_perm_guidance = new QLabel();
    cam_perm_guidance->setWordWrap(true);
    cam_perm_guidance->setObjectName(QStringLiteral("muted"));

    perm_lay->addWidget(perm_hdr);
    perm_lay->addLayout(mic_prow);
    perm_lay->addWidget(mic_perm_guidance);
    perm_lay->addSpacing(6);
    perm_lay->addLayout(cam_prow);
    perm_lay->addWidget(cam_perm_guidance);

    // Hardware device selection card
    QVBoxLayout* avcard_lay = nullptr;
    auto* avcard = make_card(avcard_lay);
    auto* dev_hdr = new QLabel(QStringLiteral("Input & Output Devices (Persisted by Hardware ID)"));
    dev_hdr->setObjectName(QStringLiteral("sectionTitle"));
    auto* avform = new QFormLayout();
    avform->setSpacing(10);
    mic_combo = new QComboBox();
    speaker_combo = new QComboBox();
    camera_combo = new QComboBox();
    avform->addRow(QStringLiteral("Microphone"), mic_combo);
    avform->addRow(QStringLiteral("Speaker"), speaker_combo);
    avform->addRow(QStringLiteral("Camera"), camera_combo);
    refresh_av_btn = new QPushButton(QStringLiteral("Refresh hardware && permissions"));
    avcard_lay->addWidget(dev_hdr);
    avcard_lay->addLayout(avform);
    avcard_lay->addWidget(refresh_av_btn, 0, Qt::AlignLeft);

    av_test_studio = new MediaTestStudio();
    avl->addWidget(avtitle);
    avl->addWidget(perm_card);
    avl->addWidget(avcard);
    avl->addWidget(av_test_studio);
    avl->addStretch(1);

    // --- 3. Privacy & Security ---
    auto* privacy = new QWidget();
    privacy->setObjectName(QStringLiteral("settingsContent"));
    auto* prv = new QVBoxLayout(privacy);
    prv->setContentsMargins(32, 26, 32, 28);
    prv->setSpacing(16);
    auto* prtitle = new QLabel(QStringLiteral("Privacy & Security"));
    prtitle->setObjectName(QStringLiteral("heading"));

    QVBoxLayout* prcard_lay = nullptr;
    auto* prcard = make_card(prcard_lay);
    auto* pr_hdr = new QLabel(QStringLiteral("Vault Policy & Emergency Controls"));
    pr_hdr->setObjectName(QStringLiteral("sectionTitle"));
    auto* form = new QFormLayout();
    form->setSpacing(10);
    retention_spin = new QSpinBox();
    retention_spin->setRange(1, 30);
    autolock_spin = new QSpinBox();
    autolock_spin->setRange(1, 1440);
    hide_prev_cb = new QCheckBox(QStringLiteral("Hide message previews when vault is locked"));
    noclobber_cb = new QCheckBox(QStringLiteral("Refuse overwriting existing files on attachment open"));
    form->addRow(QStringLiteral("Retention window (days)"), retention_spin);
    form->addRow(QStringLiteral("Auto-lock timeout (minutes)"), autolock_spin);
    form->addRow(QString(), hide_prev_cb);
    form->addRow(QString(), noclobber_cb);
    auto* pr_btn_row = new QHBoxLayout();
    pr_btn_row->setSpacing(10);
    save_privacy_btn = new QPushButton(QStringLiteral("Save policy"));
    save_privacy_btn->setObjectName(QStringLiteral("primaryBtn"));
    emergency_terminate_btn = new QPushButton(QStringLiteral("Emergency terminate && lock"));
    emergency_terminate_btn->setObjectName(QStringLiteral("dangerBtn"));
    pr_btn_row->addWidget(save_privacy_btn);
    pr_btn_row->addWidget(emergency_terminate_btn);
    pr_btn_row->addStretch(1);
    auto* emerg_note = new QLabel(QStringLiteral(
        "Emergency terminate immediately stops calls, releases camera/mic hardware, cancels file "
        "operations, clears transient in-memory UI state, and locks the SQLCipher vault."));
    emerg_note->setWordWrap(true);
    emerg_note->setObjectName(QStringLiteral("subtle"));
    prcard_lay->addWidget(pr_hdr);
    prcard_lay->addLayout(form);
    prcard_lay->addLayout(pr_btn_row);
    prcard_lay->addWidget(emerg_note);

    // Pairing card
    QVBoxLayout* pair_lay = nullptr;
    auto* pair_card = make_card(pair_lay);
    auto* pair_hdr = new QLabel(QStringLiteral("In-Person QR Pairing"));
    pair_hdr->setObjectName(QStringLiteral("sectionTitle"));
    auto* pair_note = new QLabel(QStringLiteral(
        "Render a local ISO 18004 QR code or exchange canonical sealed://pair/v1 URIs in person. "
        "Always confirm the 60-digit ML-DSA-65 safety number out of band."));
    pair_note->setWordWrap(true);
    pair_note->setObjectName(QStringLiteral("muted"));
    auto* pair_btn_row = new QHBoxLayout();
    pair_btn_row->setSpacing(10);
    export_pairing_btn = new QPushButton(QStringLiteral("Show QR Pairing Code"));
    export_pairing_btn->setObjectName(QStringLiteral("primaryBtn"));
    verify_pairing_btn = new QPushButton(QStringLiteral("Import && Verify Pairing URI…"));
    pair_btn_row->addWidget(export_pairing_btn);
    pair_btn_row->addWidget(verify_pairing_btn);
    pair_btn_row->addStretch(1);
    pair_lay->addWidget(pair_hdr);
    pair_lay->addWidget(pair_note);
    pair_lay->addLayout(pair_btn_row);

    // Recovery & 7-day veto card
    QVBoxLayout* rec_lay = nullptr;
    auto* rec_card = make_card(rec_lay);
    auto* rec_hdr = new QLabel(QStringLiteral("Identity Recovery & 7-Day Unilateral Veto Policy"));
    rec_hdr->setObjectName(QStringLiteral("sectionTitle"));
    recovery_policy_label = new QLabel(QStringLiteral(
        "Offline root: FIPS 205 SLH-DSA-SHAKE-192s (SLRA1/SLRR1)\n"
        "Delay & veto: SGR2 mandatory 7-day (604,800 s) owner veto window starting ONLY after "
        "authenticated notice receipt and quorum approval\n"
        "Access rule: Separate physical hardware anchor + verified social guardian threshold\n"
        "Partition honesty: A network-partitioned device cannot force veto delivery; physical anchor "
        "& LoRa bench remain hardware-pending"));
    recovery_policy_label->setWordWrap(true);
    recovery_policy_label->setObjectName(QStringLiteral("bodyText"));
    rec_lay->addWidget(rec_hdr);
    rec_lay->addWidget(recovery_policy_label);

    // Honest Security Capability Dashboard
    QVBoxLayout* caps_lay = nullptr;
    auto* caps_card = make_card(caps_lay);
    auto* caps_top = new QHBoxLayout();
    auto* caps_hdr = new QLabel(QStringLiteral("Security Capability Dashboard"));
    caps_hdr->setObjectName(QStringLiteral("sectionTitle"));
    raw_caps_toggle_btn = new QToolButton();
    raw_caps_toggle_btn->setText(QStringLiteral("Raw flags ▸"));
    raw_caps_toggle_btn->setCheckable(true);
    copy_diag_btn = new QPushButton(QStringLiteral("Copy diagnostics"));
    caps_top->addWidget(caps_hdr, 1);
    caps_top->addWidget(raw_caps_toggle_btn);
    caps_top->addWidget(copy_diag_btn);

    auto* caps_sub = new QLabel(QStringLiteral(
        "Truthful inventory separating what is compiled, available on this machine, enabled for "
        "this profile, negotiated per session, tested, and production-approved."));
    caps_sub->setWordWrap(true);
    caps_sub->setObjectName(QStringLiteral("muted"));

    security_caps_list_lay = new QVBoxLayout();
    security_caps_list_lay->setSpacing(8);

    security_caps_label = new QLabel();
    security_caps_label->setWordWrap(true);
    security_caps_label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    security_caps_label->setObjectName(QStringLiteral("safetyCode"));
    security_caps_label->setVisible(false);

    QObject::connect(raw_caps_toggle_btn, &QToolButton::toggled, this, [this](bool on) {
      security_caps_label->setVisible(on);
      raw_caps_toggle_btn->setText(on ? QStringLiteral("Raw flags ▾")
                                      : QStringLiteral("Raw flags ▸"));
    });
    QObject::connect(copy_diag_btn, &QPushButton::clicked, this, [this]() {
      if (auto* cb = QGuiApplication::clipboard()) cb->setText(security_caps_label->text());
    });

    caps_lay->addLayout(caps_top);
    caps_lay->addWidget(caps_sub);
    caps_lay->addLayout(security_caps_list_lay);
    caps_lay->addWidget(security_caps_label);

    prv->addWidget(prtitle);
    prv->addWidget(prcard);
    prv->addWidget(pair_card);
    prv->addWidget(rec_card);
    prv->addWidget(caps_card);
    prv->addStretch(1);

    // --- 4. Devices ---
    auto* devices = new QWidget();
    devices->setObjectName(QStringLiteral("settingsContent"));
    auto* dl = new QVBoxLayout(devices);
    dl->setContentsMargins(32, 26, 32, 28);
    dl->setSpacing(14);
    auto* dtitle = new QLabel(QStringLiteral("Linked Devices"));
    dtitle->setObjectName(QStringLiteral("heading"));
    devices_list = new QListWidget();
    devices_list->setObjectName(QStringLiteral("cardList"));
    auto* db = new QHBoxLayout();
    db->setSpacing(10);
    approve_link_btn = new QPushButton(QStringLiteral("Approve link request (SLRQ1)"));
    approve_link_btn->setObjectName(QStringLiteral("primaryBtn"));
    rotate_dev_btn = new QPushButton(QStringLiteral("Rotate device key"));
    revoke_dev_btn = new QPushButton(QStringLiteral("Revoke selected"));
    revoke_dev_btn->setObjectName(QStringLiteral("subtleDangerBtn"));
    db->addWidget(approve_link_btn);
    db->addWidget(rotate_dev_btn);
    db->addWidget(revoke_dev_btn);
    db->addStretch(1);
    dl->addWidget(dtitle);
    dl->addWidget(devices_list, 1);
    dl->addLayout(db);

    // --- 5. Network & Diagnostics ---
    auto* net_pg = new QWidget();
    net_pg->setObjectName(QStringLiteral("settingsContent"));
    auto* nl = new QVBoxLayout(net_pg);
    nl->setContentsMargins(32, 26, 32, 28);
    nl->setSpacing(14);
    auto* ntitle = new QLabel(QStringLiteral("Network & Diagnostics"));
    ntitle->setObjectName(QStringLiteral("heading"));
    outbox_label = new QLabel();
    outbox_label->setObjectName(QStringLiteral("muted"));
    net_list = new QListWidget();
    net_list->setObjectName(QStringLiteral("cardList"));
    net_list->setMaximumHeight(160);
    auto* net_btns = new QHBoxLayout();
    net_btns->setSpacing(10);
    add_net_btn = new QPushButton(QStringLiteral("Configure endpoint…"));
    add_net_btn->setObjectName(QStringLiteral("primaryBtn"));
    rm_net_btn = new QPushButton(QStringLiteral("Remove"));
    health_net_btn = new QPushButton(QStringLiteral("Run pure-PQ health check"));
    net_btns->addWidget(add_net_btn);
    net_btns->addWidget(rm_net_btn);
    net_btns->addWidget(health_net_btn);
    net_btns->addStretch(1);

    auto* diag_hdr = new QLabel(QStringLiteral("Transport & Outbox Diagnostics (No Plaintext Logged)"));
    diag_hdr->setObjectName(QStringLiteral("cardLabel"));
    transport_status = new QLabel(QStringLiteral("Initializing…"));
    transport_status->setObjectName(QStringLiteral("monoBody"));
    diag_log_view = new QPlainTextEdit();
    diag_log_view->setReadOnly(true);
    diag_log_view->setMinimumHeight(140);
    diag_log_view->setPlaceholderText(QStringLiteral("Transport diagnostics appear here…"));

    nl->addWidget(ntitle);
    nl->addWidget(outbox_label);
    nl->addWidget(net_list);
    nl->addLayout(net_btns);
    nl->addWidget(diag_hdr);
    nl->addWidget(transport_status);
    nl->addWidget(diag_log_view, 1);

    // --- 6. History & Files ---
    auto* history = new QWidget();
    history->setObjectName(QStringLiteral("settingsContent"));
    auto* hl = new QVBoxLayout(history);
    hl->setContentsMargins(32, 26, 32, 28);
    hl->setSpacing(14);
    auto* htitle = new QLabel(QStringLiteral("History, Backups & Encrypted Files"));
    htitle->setObjectName(QStringLiteral("heading"));
    auto* search_row = new QHBoxLayout();
    search_row->setSpacing(10);
    search_history_input = new QLineEdit();
    search_history_input->setPlaceholderText(QStringLiteral("Search local encrypted history…"));
    search_history_btn = new QPushButton(QStringLiteral("Search"));
    search_row->addWidget(search_history_input, 1);
    search_row->addWidget(search_history_btn);
    history_list = new QListWidget();
    history_list->setObjectName(QStringLiteral("cardList"));
    auto* backup_row = new QHBoxLayout();
    backup_row->setSpacing(10);
    export_backup_btn = new QPushButton(QStringLiteral("Export encrypted history backup"));
    import_backup_btn = new QPushButton(QStringLiteral("Import offline backup (resets trust)"));
    backup_row->addWidget(export_backup_btn);
    backup_row->addWidget(import_backup_btn);
    backup_row->addStretch(1);

    auto* f_hdr = new QLabel(QStringLiteral("Encrypted Streaming Files (Tink AEAD + 3-of-5 Reed-Solomon)"));
    f_hdr->setObjectName(QStringLiteral("cardLabel"));
    file_progress = new QProgressBar();
    file_progress->setRange(0, 100);
    file_status = new QLabel(QStringLiteral("Ready."));
    file_status->setObjectName(QStringLiteral("muted"));
    auto* file_btns = new QHBoxLayout();
    file_btns->setSpacing(10);
    seal_file_btn = new QPushButton(QStringLiteral("Seal file…"));
    seal_file_btn->setObjectName(QStringLiteral("primaryBtn"));
    open_file_btn = new QPushButton(QStringLiteral("Open shards…"));
    repair_file_btn = new QPushButton(QStringLiteral("Repair missing shards…"));
    cancel_file_btn = new QPushButton(QStringLiteral("Cancel"));
    cancel_file_btn->setEnabled(false);
    file_btns->addWidget(seal_file_btn);
    file_btns->addWidget(open_file_btn);
    file_btns->addWidget(repair_file_btn);
    file_btns->addWidget(cancel_file_btn);
    file_btns->addStretch(1);

    hl->addWidget(htitle);
    hl->addLayout(search_row);
    hl->addWidget(history_list, 1);
    hl->addLayout(backup_row);
    hl->addWidget(f_hdr);
    hl->addLayout(file_btns);
    hl->addWidget(file_progress);
    hl->addWidget(file_status);

    // --- 7. About ---
    auto* about = new QWidget();
    about->setObjectName(QStringLiteral("settingsContent"));
    auto* ab = new QVBoxLayout(about);
    ab->setContentsMargins(32, 26, 32, 28);
    ab->setSpacing(16);
    auto* abtitle = new QLabel(QStringLiteral("About Sealed"));
    abtitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* abcard_lay = nullptr;
    auto* abcard = make_card(abcard_lay);
    about_label = new QLabel(QStringLiteral(
        "Sealed V3 · Independent Post-Quantum Messenger (Private Development Preview — Unaudited)\n\n"
        "Cryptographic baseline: FIPS 203 ML-KEM-768, FIPS 204 ML-DSA-65, FIPS 205 SLH-DSA-SHAKE-192s, "
        "AES-256-GCM, HKDF-SHA-384, SQLCipher schema 12 + Argon2id SLWK v2.\n"
        "Direct-messaging candidate: sealed.v3.d2b.v1 (Production Gate D closed pending independent audit).\n"
        "Group messaging: Gate G closed (isolated OpenMLS draft research only).\n"
        "Media preview: Opus 48 kHz + RFC 9605 SFrame over loopback or private LAN.\n"
        "Runtime dependencies: Native C++23 / Qt 6 · Zero Python · Zero hosted cloud services."));
    about_label->setWordWrap(true);
    about_label->setObjectName(QStringLiteral("bodyText"));
    abcard_lay->addWidget(about_label);
    ab->addWidget(abtitle);
    ab->addWidget(abcard);
    ab->addStretch(1);

    settings_stack_->addWidget(wrap_scroll(app_pg));
    settings_stack_->addWidget(wrap_scroll(profile));
    settings_stack_->addWidget(wrap_scroll(av));
    settings_stack_->addWidget(wrap_scroll(privacy));
    settings_stack_->addWidget(devices);
    settings_stack_->addWidget(net_pg);
    settings_stack_->addWidget(history);
    settings_stack_->addWidget(about);

    QObject::connect(settings_nav_, &QListWidget::currentRowChanged, settings_stack_,
                     &QStackedWidget::setCurrentIndex);

    lay->addWidget(nav);
    lay->addWidget(settings_stack_, 1);
  }

  QWidget* top_bar_ = nullptr;
  QWidget* chats_page_ = nullptr;
  QWidget* calls_page_ = nullptr;
  QWidget* contacts_page_ = nullptr;
  QWidget* settings_page_ = nullptr;
};

// Modern restrained onboarding dialog (Obsidian/Alabaster/Iris — zero WhatsApp styling).
inline QDialog* make_onboarding_dialog(QWidget* parent = nullptr) {
  auto* welcome = new QDialog(parent);
  welcome->setWindowTitle(QStringLiteral("Welcome to Sealed"));
  welcome->setFixedSize(450, 500);
  welcome->setObjectName(QStringLiteral("onboardingDialog"));
  auto* lay = new QVBoxLayout(welcome);
  lay->setContentsMargins(40, 36, 40, 36);
  lay->setSpacing(12);

  auto* icon = new QLabel();
  icon->setFixedSize(64, 64);
  icon->setPixmap(make_brand_logo(64));
  icon->setAlignment(Qt::AlignCenter);

  auto* brand = new QLabel(QStringLiteral("Sealed"));
  brand->setAlignment(Qt::AlignCenter);
  brand->setObjectName(QStringLiteral("brandTitle"));

  auto* badge = new QLabel(QStringLiteral("Pure Post-Quantum · Local-First Vault"));
  badge->setAlignment(Qt::AlignCenter);
  badge->setObjectName(QStringLiteral("pillAccent"));

  auto* sub = new QLabel(QStringLiteral(
      "Create a local ML-DSA-65 + ML-KEM-768 identity protected inside an encrypted SQLCipher vault."));
  sub->setAlignment(Qt::AlignCenter);
  sub->setObjectName(QStringLiteral("muted"));
  sub->setWordWrap(true);

  auto* user = new QLineEdit();
  user->setObjectName(QStringLiteral("onboardingUser"));
  user->setPlaceholderText(QStringLiteral("@username"));
  user->setAlignment(Qt::AlignCenter);
  user->setMinimumHeight(42);

  auto* create = new QPushButton(QStringLiteral("Create local identity"));
  create->setObjectName(QStringLiteral("primaryBtn"));
  create->setMinimumHeight(42);

  auto* err = new QLabel();
  err->setObjectName(QStringLiteral("onboardingErr"));
  err->setAlignment(Qt::AlignCenter);
  err->setStyleSheet(QStringLiteral("color:#EF4444;font-size:13px;"));
  err->setWordWrap(true);

  auto* foot = new QLabel(QStringLiteral(
      "Keys never leave this device. No cloud accounts or phone numbers required."));
  foot->setAlignment(Qt::AlignCenter);
  foot->setObjectName(QStringLiteral("subtle"));
  foot->setWordWrap(true);

  lay->addStretch();
  lay->addWidget(icon, 0, Qt::AlignHCenter);
  lay->addWidget(brand);
  lay->addWidget(badge, 0, Qt::AlignHCenter);
  lay->addSpacing(4);
  lay->addWidget(sub);
  lay->addSpacing(8);
  lay->addWidget(user);
  lay->addWidget(create);
  lay->addWidget(err);
  lay->addWidget(foot);
  lay->addStretch();

  welcome->setProperty("userEdit", QVariant::fromValue<void*>(user));
  welcome->setProperty("createBtn", QVariant::fromValue<void*>(create));
  welcome->setProperty("errLabel", QVariant::fromValue<void*>(err));
  return welcome;
}

}  // namespace sealed::messenger
