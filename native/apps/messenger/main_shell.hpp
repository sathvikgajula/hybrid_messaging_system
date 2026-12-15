#pragma once

#include "call_views.hpp"
#include "icons.hpp"
#include "theme.hpp"
#include "widgets.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QProgressBar>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QSpinBox>
#include <QStackedWidget>
#include <QToolButton>
#include <QVariant>
#include <QVBoxLayout>
#include <QWidget>

namespace sealed::messenger {

class MainShell : public QWidget {
 public:
  explicit MainShell(QWidget* parent = nullptr) : QWidget(parent) {
    setWindowTitle(QStringLiteral("Sealed"));
    resize(1180, 760);
    setMinimumSize(860, 560);

    auto* root = new QHBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    rail = new NavRail(this);
    root->addWidget(rail);

    pages = new QStackedWidget(this);
    root->addWidget(pages, 1);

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
    QObject::connect(rail->settings, &QToolButton::clicked, this, [this]() {
      pages->setCurrentWidget(settings_page_);
    });
    QObject::connect(rail->me, &QToolButton::clicked, this, [this]() {
      rail->settings->setChecked(true);
      pages->setCurrentWidget(settings_page_);
      settings_nav_->setCurrentRow(0);
      settings_stack_->setCurrentIndex(0);
    });
  }

  // --- Public UI handles used by desktop_main ---
  NavRail* rail = nullptr;
  QStackedWidget* pages = nullptr;

  QListWidget* conversation_list = nullptr;
  QLineEdit* search_edit = nullptr;
  QToolButton* new_chat_btn = nullptr;

  QLabel* header_avatar = nullptr;
  QLabel* header_name = nullptr;
  QLabel* header_username = nullptr;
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
  QLabel* transport_status = nullptr;

  QListWidget* calls_history = nullptr;

  QListWidget* contacts_list = nullptr;
  QPushButton* add_contact_btn = nullptr;
  QPushButton* verify_contact_btn = nullptr;
  QPushButton* remove_contact_btn = nullptr;

  // Profile
  QLabel* profile_avatar = nullptr;
  QLabel* profile_label = nullptr;
  QLabel* profile_meta = nullptr;
  QComboBox* theme_combo = nullptr;
  QPushButton* rename_profile_btn = nullptr;
  QPushButton* lock_btn = nullptr;

  // Audio & Video Settings
  QComboBox* mic_combo = nullptr;
  QComboBox* speaker_combo = nullptr;
  QComboBox* camera_combo = nullptr;
  QLabel* mic_perm_label = nullptr;
  QLabel* cam_perm_label = nullptr;
  QPushButton* refresh_av_btn = nullptr;
  QPushButton* request_mic_btn = nullptr;
  QPushButton* request_cam_btn = nullptr;

  // Privacy & Security
  QSpinBox* retention_spin = nullptr;
  QSpinBox* autolock_spin = nullptr;
  QCheckBox* hide_prev_cb = nullptr;
  QCheckBox* noclobber_cb = nullptr;
  QPushButton* save_privacy_btn = nullptr;
  QPushButton* emergency_terminate_btn = nullptr;
  QPushButton* export_pairing_btn = nullptr;
  QPushButton* verify_pairing_btn = nullptr;
  QLabel* recovery_policy_label = nullptr;
  QLabel* security_caps_label = nullptr;

  // Devices
  QListWidget* devices_list = nullptr;
  QPushButton* approve_link_btn = nullptr;
  QPushButton* rotate_dev_btn = nullptr;
  QPushButton* revoke_dev_btn = nullptr;

  // History & Backups
  QLineEdit* search_history_input = nullptr;
  QPushButton* search_history_btn = nullptr;
  QListWidget* history_list = nullptr;
  QPushButton* export_backup_btn = nullptr;
  QPushButton* import_backup_btn = nullptr;

  // Advanced
  QLabel* outbox_label = nullptr;
  QListWidget* net_list = nullptr;
  QPushButton* add_net_btn = nullptr;
  QPushButton* rm_net_btn = nullptr;
  QPushButton* health_net_btn = nullptr;
  QProgressBar* file_progress = nullptr;
  QLabel* file_status = nullptr;
  QPushButton* seal_file_btn = nullptr;
  QPushButton* open_file_btn = nullptr;
  QPushButton* repair_file_btn = nullptr;
  QPushButton* cancel_file_btn = nullptr;

  // About
  QLabel* about_label = nullptr;

  QListWidget* settings_nav_ = nullptr;
  QStackedWidget* settings_stack_ = nullptr;

  void show_conversation(bool on) {
    chat_stack->setCurrentWidget(on ? conversation_pane : empty_pane);
  }

  void apply_theme_icons(bool light_mode) {
    const QColor hdr_color = light_mode ? QColor(0x2A, 0x39, 0x42) : QColor(0xE9, 0xED, 0xEF);
    const QColor send_color = light_mode ? QColor(0xFF, 0xFF, 0xFF) : QColor(0x0B, 0x14, 0x1A);
    if (audio_btn) audio_btn->setIcon(make_icon(IconKind::phone, hdr_color, 20));
    if (video_btn) video_btn->setIcon(make_icon(IconKind::video, hdr_color, 20));
    if (overflow_btn) overflow_btn->setIcon(make_icon(IconKind::overflow, hdr_color, 20));
    if (send_btn) send_btn->setIcon(make_icon(IconKind::send, send_color, 19));
  }

  void set_header(const QString& name, const QString& username) {
    header_name->setText(name);
    if (!username.isEmpty() && username != name) {
      header_username->setText(username);
      header_username->setVisible(true);
    } else if (name.startsWith(QLatin1Char('@'))) {
      header_username->setText(QStringLiteral("Direct message"));
      header_username->setVisible(true);
    } else {
      header_username->setText(QString());
      header_username->setVisible(false);
    }
    header_avatar->setPixmap(make_avatar(name.isEmpty() ? username : name, 40));
  }

 private:
  static QFrame* make_card(QVBoxLayout*& card_lay_out) {
    auto* card = new QFrame();
    card->setObjectName(QStringLiteral("settingsCard"));
    card_lay_out = new QVBoxLayout(card);
    card_lay_out->setContentsMargins(20, 18, 20, 18);
    card_lay_out->setSpacing(12);
    return card;
  }

  void build_chats_page() {
    chats_page_ = new QWidget();
    auto* lay = new QHBoxLayout(chats_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    // Sidebar (objectName="chatSidebar" so QSS border-right does NOT cascade onto child labels)
    auto* sidebar = new QWidget();
    sidebar->setObjectName(QStringLiteral("chatSidebar"));
    sidebar->setFixedWidth(300);
    auto* side_lay = new QVBoxLayout(sidebar);
    side_lay->setContentsMargins(14, 16, 14, 12);
    side_lay->setSpacing(12);

    auto* side_top = new QHBoxLayout();
    side_top->setContentsMargins(2, 0, 0, 0);
    auto* chats_heading = new QLabel(QStringLiteral("Chats"));
    chats_heading->setObjectName(QStringLiteral("heading"));
    new_chat_btn = new QToolButton();
    new_chat_btn->setIcon(make_icon(IconKind::new_chat, QColor(0x00, 0xA8, 0x84), 20));
    new_chat_btn->setIconSize(QSize(20, 20));
    new_chat_btn->setToolTip(QStringLiteral("New conversation"));
    new_chat_btn->setFixedSize(36, 36);
    new_chat_btn->setCursor(Qt::PointingHandCursor);
    side_top->addWidget(chats_heading);
    side_top->addStretch();
    side_top->addWidget(new_chat_btn);

    search_edit = new QLineEdit();
    search_edit->setObjectName(QStringLiteral("sidebarSearch"));
    search_edit->setPlaceholderText(QStringLiteral("Search or find @username"));
    search_edit->setClearButtonEnabled(true);

    conversation_list = new QListWidget();
    conversation_list->setObjectName(QStringLiteral("conversationList"));
    conversation_list->setSpacing(2);
    conversation_list->setUniformItemSizes(false);
    conversation_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);

    side_lay->addLayout(side_top);
    side_lay->addWidget(search_edit);
    side_lay->addWidget(conversation_list, 1);

    // Main chat area
    chat_stack = new QStackedWidget();
    empty_pane = new QWidget();
    empty_pane->setObjectName(QStringLiteral("chatEmptyPane"));
    auto* empty_lay = new QVBoxLayout(empty_pane);
    empty_lay->setSpacing(12);
    auto* empty_logo = new QLabel();
    empty_logo->setFixedSize(72, 72);
    empty_logo->setPixmap(make_brand_logo(72));
    empty_logo->setAlignment(Qt::AlignCenter);
    auto* empty_title = new QLabel(QStringLiteral("Sealed"));
    empty_title->setAlignment(Qt::AlignCenter);
    empty_title->setObjectName(QStringLiteral("brandTitle"));
    auto* empty_sub =
        new QLabel(QStringLiteral("Select a conversation or find someone with @username"));
    empty_sub->setAlignment(Qt::AlignCenter);
    empty_sub->setObjectName(QStringLiteral("muted"));
    auto* preview = new QLabel(QStringLiteral("Private post-quantum preview · unaudited"));
    preview->setAlignment(Qt::AlignCenter);
    preview->setObjectName(QStringLiteral("previewFoot"));
    empty_lay->addStretch();
    empty_lay->addWidget(empty_logo, 0, Qt::AlignHCenter);
    empty_lay->addWidget(empty_title);
    empty_lay->addWidget(empty_sub);
    empty_lay->addSpacing(4);
    empty_lay->addWidget(preview);
    empty_lay->addStretch();

    conversation_pane = new QWidget();
    conversation_pane->setObjectName(QStringLiteral("conversationPane"));
    auto* conv_lay = new QVBoxLayout(conversation_pane);
    conv_lay->setContentsMargins(0, 0, 0, 0);
    conv_lay->setSpacing(0);

    auto* header = new QWidget();
    header->setObjectName(QStringLiteral("chatHeader"));
    header->setFixedHeight(66);
    auto* header_lay = new QHBoxLayout(header);
    header_lay->setContentsMargins(18, 8, 16, 8);
    header_lay->setSpacing(12);
    header_avatar = new QLabel();
    header_avatar->setFixedSize(40, 40);
    auto* name_col = new QVBoxLayout();
    name_col->setContentsMargins(0, 0, 0, 0);
    name_col->setSpacing(1);
    header_name = new QLabel(QStringLiteral("Contact"));
    header_name->setObjectName(QStringLiteral("headerName"));
    header_username = new QLabel();
    header_username->setObjectName(QStringLiteral("muted"));
    header_username->setStyleSheet(QStringLiteral("font-size:12px;"));

    transport_status = new QLabel();
    transport_status->setObjectName(QStringLiteral("muted"));
    transport_status->setStyleSheet(QStringLiteral("font-size:11px;padding-right:8px;"));

    name_col->addWidget(header_name);
    name_col->addWidget(header_username);

    audio_btn = new QToolButton();
    audio_btn->setObjectName(QStringLiteral("headerAction"));
    audio_btn->setIcon(make_icon(IconKind::phone, QColor(0xE9, 0xED, 0xEF), 20));
    audio_btn->setIconSize(QSize(20, 20));
    audio_btn->setToolTip(QStringLiteral("Audio call"));
    audio_btn->setFixedSize(38, 38);
    audio_btn->setCursor(Qt::PointingHandCursor);

    video_btn = new QToolButton();
    video_btn->setObjectName(QStringLiteral("headerAction"));
    video_btn->setIcon(make_icon(IconKind::video, QColor(0xE9, 0xED, 0xEF), 20));
    video_btn->setIconSize(QSize(20, 20));
    video_btn->setToolTip(QStringLiteral("Video call"));
    video_btn->setFixedSize(38, 38);
    video_btn->setCursor(Qt::PointingHandCursor);

    overflow_btn = new QToolButton();
    overflow_btn->setObjectName(QStringLiteral("headerAction"));
    overflow_btn->setIcon(make_icon(IconKind::overflow, QColor(0xE9, 0xED, 0xEF), 20));
    overflow_btn->setIconSize(QSize(20, 20));
    overflow_btn->setToolTip(QStringLiteral("Contact info & safety number"));
    overflow_btn->setFixedSize(38, 38);
    overflow_btn->setCursor(Qt::PointingHandCursor);

    header_lay->addWidget(header_avatar);
    header_lay->addLayout(name_col, 1);
    header_lay->addWidget(transport_status);
    header_lay->addWidget(audio_btn);
    header_lay->addWidget(video_btn);
    header_lay->addWidget(overflow_btn);

    timeline = new MessageTimeline();

    auto* composer_bar = new QWidget();
    composer_bar->setObjectName(QStringLiteral("composerBar"));
    composer_bar->setMinimumHeight(62);
    auto* composer_lay = new QHBoxLayout(composer_bar);
    composer_lay->setContentsMargins(14, 10, 14, 10);
    composer_lay->setSpacing(10);

    attach_btn = new QToolButton();
    attach_btn->setObjectName(QStringLiteral("headerAction"));
    attach_btn->setIcon(make_icon(IconKind::attach, QColor(0x86, 0x96, 0xA0), 21));
    attach_btn->setIconSize(QSize(21, 21));
    attach_btn->setToolTip(QStringLiteral("Encrypt file…"));
    attach_btn->setFixedSize(38, 38);
    attach_btn->setCursor(Qt::PointingHandCursor);

    composer = new ComposerEdit();

    send_btn = new QToolButton();
    send_btn->setObjectName(QStringLiteral("sendBtn"));
    send_btn->setIcon(make_icon(IconKind::send, QColor(0x0B, 0x14, 0x1A), 19));
    send_btn->setIconSize(QSize(19, 19));
    send_btn->setToolTip(QStringLiteral("Send message"));
    send_btn->setFixedSize(40, 40);
    send_btn->setCursor(Qt::PointingHandCursor);

    composer_lay->addWidget(attach_btn, 0, Qt::AlignBottom);
    composer_lay->addWidget(composer, 1);
    composer_lay->addWidget(send_btn, 0, Qt::AlignBottom);

    conv_lay->addWidget(header);
    conv_lay->addWidget(timeline, 1);
    conv_lay->addWidget(composer_bar);

    chat_stack->addWidget(empty_pane);
    chat_stack->addWidget(conversation_pane);
    chat_stack->setCurrentWidget(empty_pane);

    lay->addWidget(sidebar);
    lay->addWidget(chat_stack, 1);
  }

  void build_calls_page() {
    calls_page_ = new QWidget();
    calls_page_->setObjectName(QStringLiteral("settingsContent"));
    auto* lay = new QVBoxLayout(calls_page_);
    lay->setContentsMargins(32, 28, 32, 28);
    lay->setSpacing(14);
    auto* heading = new QLabel(QStringLiteral("Calls"));
    heading->setObjectName(QStringLiteral("heading"));
    auto* sub = new QLabel(QStringLiteral(
        "Start an audio or video call from any conversation header. Recent call events appear below."));
    sub->setObjectName(QStringLiteral("muted"));
    sub->setWordWrap(true);
    calls_history = new QListWidget();
    calls_history->setObjectName(QStringLiteral("cardList"));
    lay->addWidget(heading);
    lay->addWidget(sub);
    lay->addWidget(calls_history, 1);
  }

  void build_contacts_page() {
    contacts_page_ = new QWidget();
    contacts_page_->setObjectName(QStringLiteral("settingsContent"));
    auto* lay = new QVBoxLayout(contacts_page_);
    lay->setContentsMargins(32, 28, 32, 28);
    lay->setSpacing(14);
    auto* heading = new QLabel(QStringLiteral("Contacts"));
    heading->setObjectName(QStringLiteral("heading"));
    contacts_list = new QListWidget();
    contacts_list->setObjectName(QStringLiteral("cardList"));
    auto* row = new QHBoxLayout();
    row->setSpacing(10);
    add_contact_btn = new QPushButton(QStringLiteral("Add contact"));
    verify_contact_btn = new QPushButton(QStringLiteral("Toggle local verification"));
    remove_contact_btn = new QPushButton(QStringLiteral("Remove"));
    row->addWidget(add_contact_btn);
    row->addWidget(verify_contact_btn);
    row->addWidget(remove_contact_btn);
    row->addStretch();
    lay->addWidget(heading);
    lay->addWidget(contacts_list, 1);
    lay->addLayout(row);
  }

  void build_settings_page() {
    settings_page_ = new QWidget();
    auto* lay = new QHBoxLayout(settings_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    auto* nav = new QWidget();
    nav->setObjectName(QStringLiteral("settingsSidebar"));
    nav->setFixedWidth(240);
    auto* nav_lay = new QVBoxLayout(nav);
    nav_lay->setContentsMargins(14, 18, 14, 18);
    nav_lay->setSpacing(12);
    auto* heading = new QLabel(QStringLiteral("Settings"));
    heading->setObjectName(QStringLiteral("heading"));
    heading->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;padding-left:6px;"));
    settings_nav_ = new QListWidget();
    settings_nav_->setObjectName(QStringLiteral("settingsNav"));
    settings_nav_->addItems({QStringLiteral("Profile"), QStringLiteral("Audio and Video"),
                             QStringLiteral("Privacy and Security"), QStringLiteral("Devices"),
                             QStringLiteral("History and Backups"), QStringLiteral("Advanced"),
                             QStringLiteral("About")});
    settings_nav_->setCurrentRow(0);
    nav_lay->addWidget(heading);
    nav_lay->addWidget(settings_nav_, 1);

    settings_stack_ = new QStackedWidget();
    settings_stack_->setObjectName(QStringLiteral("settingsContent"));

    // --- 0. Profile ---
    auto* profile = new QWidget();
    profile->setObjectName(QStringLiteral("settingsContent"));
    auto* pl = new QVBoxLayout(profile);
    pl->setContentsMargins(36, 30, 36, 30);
    pl->setSpacing(18);
    auto* ptitle = new QLabel(QStringLiteral("Profile"));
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
    profile_meta->setStyleSheet(QStringLiteral("font-size:13px;"));
    ptext->addWidget(profile_label);
    ptext->addWidget(profile_meta);
    pheader->addWidget(profile_avatar);
    pheader->addLayout(ptext, 1);
    auto* appearance_row = new QHBoxLayout();
    appearance_row->setSpacing(12);
    auto* appearance_lbl = new QLabel(QStringLiteral("Appearance"));
    appearance_lbl->setObjectName(QStringLiteral("cardLabel"));
    theme_combo = new QComboBox();
    theme_combo->addItems({QStringLiteral("Dark"), QStringLiteral("Light")});
    theme_combo->setFixedWidth(140);
    appearance_row->addWidget(appearance_lbl);
    appearance_row->addWidget(theme_combo);
    appearance_row->addStretch();
    auto* pbtns = new QHBoxLayout();
    pbtns->setSpacing(10);
    rename_profile_btn = new QPushButton(QStringLiteral("Edit display name"));
    lock_btn = new QPushButton(QStringLiteral("Lock account"));
    pbtns->addWidget(rename_profile_btn);
    pbtns->addWidget(lock_btn);
    pbtns->addStretch();
    pcard_lay->addLayout(pheader);
    pcard_lay->addLayout(appearance_row);
    pcard_lay->addLayout(pbtns);
    pl->addWidget(ptitle);
    pl->addWidget(pcard);
    pl->addStretch();

    // --- 1. Audio and Video ---
    auto* av = new QWidget();
    av->setObjectName(QStringLiteral("settingsContent"));
    auto* avl = new QVBoxLayout(av);
    avl->setContentsMargins(36, 30, 36, 30);
    avl->setSpacing(18);
    auto* avtitle = new QLabel(QStringLiteral("Audio and Video"));
    avtitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* avcard_lay = nullptr;
    auto* avcard = make_card(avcard_lay);
    auto* avform = new QFormLayout();
    avform->setSpacing(12);
    mic_combo = new QComboBox();
    speaker_combo = new QComboBox();
    camera_combo = new QComboBox();
    avform->addRow(QStringLiteral("Microphone"), mic_combo);
    avform->addRow(QStringLiteral("Speaker"), speaker_combo);
    avform->addRow(QStringLiteral("Camera"), camera_combo);
    avcard_lay->addLayout(avform);

    mic_perm_label = new QLabel(QStringLiteral("Microphone permission: Checking…"));
    mic_perm_label->setStyleSheet(QStringLiteral("color:#8696A0;font-size:13px;"));
    cam_perm_label = new QLabel(QStringLiteral("Camera permission: Checking…"));
    cam_perm_label->setStyleSheet(QStringLiteral("color:#8696A0;font-size:13px;"));
    auto* avbtns = new QHBoxLayout();
    avbtns->setSpacing(10);
    refresh_av_btn = new QPushButton(QStringLiteral("Refresh devices"));
    request_mic_btn = new QPushButton(QStringLiteral("Request microphone access"));
    request_cam_btn = new QPushButton(QStringLiteral("Request camera access"));
    avbtns->addWidget(refresh_av_btn);
    avbtns->addWidget(request_mic_btn);
    avbtns->addWidget(request_cam_btn);
    avbtns->addStretch();
    avcard_lay->addWidget(mic_perm_label);
    avcard_lay->addWidget(cam_perm_label);
    avcard_lay->addLayout(avbtns);

    auto* av_note = new QLabel(QStringLiteral(
        "Media streams use Opus + RFC 9605 SFrame over local loopback UDP in this preview."));
    av_note->setWordWrap(true);
    av_note->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12.5px;"));
    avl->addWidget(avtitle);
    avl->addWidget(avcard);
    avl->addWidget(av_note);
    avl->addStretch();

    // --- 2. Privacy and Security ---
    auto* privacy_scroll = new QScrollArea();
    privacy_scroll->setObjectName(QStringLiteral("settingsScroll"));
    privacy_scroll->setWidgetResizable(true);
    privacy_scroll->setFrameShape(QFrame::NoFrame);
    auto* privacy = new QWidget();
    privacy->setObjectName(QStringLiteral("settingsContent"));
    auto* prv = new QVBoxLayout(privacy);
    prv->setContentsMargins(36, 30, 36, 30);
    prv->setSpacing(18);
    auto* prtitle = new QLabel(QStringLiteral("Privacy and Security"));
    prtitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* prcard_lay = nullptr;
    auto* prcard = make_card(prcard_lay);
    auto* form = new QFormLayout();
    form->setSpacing(12);
    retention_spin = new QSpinBox();
    retention_spin->setRange(1, 30);
    autolock_spin = new QSpinBox();
    autolock_spin->setRange(1, 1440);
    hide_prev_cb = new QCheckBox(QStringLiteral("Hide previews when vault is locked"));
    noclobber_cb = new QCheckBox(QStringLiteral("Refuse overwriting existing files"));
    form->addRow(QStringLiteral("Retention (days)"), retention_spin);
    form->addRow(QStringLiteral("Auto-lock (minutes)"), autolock_spin);
    form->addRow(QString(), hide_prev_cb);
    form->addRow(QString(), noclobber_cb);
    auto* pr_btn_row = new QHBoxLayout();
    save_privacy_btn = new QPushButton(QStringLiteral("Save privacy settings"));
    save_privacy_btn->setObjectName(QStringLiteral("primaryBtn"));
    emergency_terminate_btn = new QPushButton(QStringLiteral("Emergency terminate && lock"));
    emergency_terminate_btn->setObjectName(QStringLiteral("dangerBtn"));
    pr_btn_row->addWidget(save_privacy_btn);
    pr_btn_row->addWidget(emergency_terminate_btn);
    pr_btn_row->addStretch();
    prcard_lay->addLayout(form);
    prcard_lay->addLayout(pr_btn_row);

    QVBoxLayout* pair_lay = nullptr;
    auto* pair_card = make_card(pair_lay);
    auto* pair_hdr = new QLabel(QStringLiteral("In-Person QR Pairing & Identity Verification"));
    pair_hdr->setObjectName(QStringLiteral("cardLabel"));
    auto* pair_note = new QLabel(QStringLiteral(
        "Exchange sealed://pair/v1 URIs in person, then confirm the 60-digit safety number out of band. "
        "The URI checksum detects transcription errors only and does not replace identity verification."));
    pair_note->setWordWrap(true);
    pair_note->setObjectName(QStringLiteral("muted"));
    auto* pair_btn_row = new QHBoxLayout();
    pair_btn_row->setSpacing(10);
    export_pairing_btn = new QPushButton(QStringLiteral("Export QR Pairing URI"));
    verify_pairing_btn = new QPushButton(QStringLiteral("Verify Pairing URI…"));
    pair_btn_row->addWidget(export_pairing_btn);
    pair_btn_row->addWidget(verify_pairing_btn);
    pair_btn_row->addStretch();
    pair_lay->addWidget(pair_hdr);
    pair_lay->addWidget(pair_note);
    pair_lay->addLayout(pair_btn_row);

    QVBoxLayout* rec_lay = nullptr;
    auto* rec_card = make_card(rec_lay);
    auto* rec_hdr = new QLabel(QStringLiteral("Identity Recovery & Guardian Veto Policy"));
    rec_hdr->setObjectName(QStringLiteral("cardLabel"));
    recovery_policy_label = new QLabel(QStringLiteral(
        "Offline root: FIPS 205 SLH-DSA-SHAKE-192s (SLRA1/SLRR1)\n"
        "Recovery gate: SGR2 mandatory 7-day (604,800 s) owner veto window after authenticated notice receipt\n"
        "Access rule: Separate physical anchor + verified guardian threshold (hardware anchor & LoRa bench pending)"));
    recovery_policy_label->setWordWrap(true);
    recovery_policy_label->setObjectName(QStringLiteral("monoBody"));
    rec_lay->addWidget(rec_hdr);
    rec_lay->addWidget(recovery_policy_label);

    QVBoxLayout* caps_lay = nullptr;
    auto* caps_card = make_card(caps_lay);
    auto* caps_hdr = new QLabel(QStringLiteral("Security Capabilities Status (Active / Unavailable / Unverified)"));
    caps_hdr->setObjectName(QStringLiteral("cardLabel"));
    security_caps_label = new QLabel();
    security_caps_label->setWordWrap(true);
    security_caps_label->setObjectName(QStringLiteral("monoBody"));
    caps_lay->addWidget(caps_hdr);
    caps_lay->addWidget(security_caps_label);

    prv->addWidget(prtitle);
    prv->addWidget(prcard);
    prv->addWidget(pair_card);
    prv->addWidget(rec_card);
    prv->addWidget(caps_card);
    prv->addStretch();
    privacy_scroll->setWidget(privacy);

    // --- 3. Devices ---
    auto* devices = new QWidget();
    devices->setObjectName(QStringLiteral("settingsContent"));
    auto* dl = new QVBoxLayout(devices);
    dl->setContentsMargins(36, 30, 36, 30);
    dl->setSpacing(16);
    auto* dtitle = new QLabel(QStringLiteral("Devices"));
    dtitle->setObjectName(QStringLiteral("heading"));
    devices_list = new QListWidget();
    devices_list->setObjectName(QStringLiteral("cardList"));
    auto* db = new QHBoxLayout();
    db->setSpacing(10);
    approve_link_btn = new QPushButton(QStringLiteral("Approve link request"));
    rotate_dev_btn = new QPushButton(QStringLiteral("Rotate device key"));
    revoke_dev_btn = new QPushButton(QStringLiteral("Revoke selected"));
    db->addWidget(approve_link_btn);
    db->addWidget(rotate_dev_btn);
    db->addWidget(revoke_dev_btn);
    db->addStretch();
    dl->addWidget(dtitle);
    dl->addWidget(devices_list, 1);
    dl->addLayout(db);

    // --- 4. History and Backups ---
    auto* history = new QWidget();
    history->setObjectName(QStringLiteral("settingsContent"));
    auto* hl = new QVBoxLayout(history);
    hl->setContentsMargins(36, 30, 36, 30);
    hl->setSpacing(14);
    auto* htitle = new QLabel(QStringLiteral("History and Backups"));
    htitle->setObjectName(QStringLiteral("heading"));
    auto* search_row = new QHBoxLayout();
    search_row->setSpacing(10);
    search_history_input = new QLineEdit();
    search_history_input->setPlaceholderText(QStringLiteral("Search encrypted history…"));
    search_history_btn = new QPushButton(QStringLiteral("Search"));
    search_row->addWidget(search_history_input, 1);
    search_row->addWidget(search_history_btn);
    history_list = new QListWidget();
    history_list->setObjectName(QStringLiteral("cardList"));
    auto* backup_row = new QHBoxLayout();
    backup_row->setSpacing(10);
    export_backup_btn = new QPushButton(QStringLiteral("Export encrypted backup"));
    import_backup_btn = new QPushButton(QStringLiteral("Import offline backup"));
    backup_row->addWidget(export_backup_btn);
    backup_row->addWidget(import_backup_btn);
    backup_row->addStretch();
    hl->addWidget(htitle);
    hl->addLayout(search_row);
    hl->addWidget(history_list, 1);
    hl->addLayout(backup_row);

    // --- 5. Advanced ---
    auto* advanced = new QWidget();
    advanced->setObjectName(QStringLiteral("settingsContent"));
    auto* al = new QVBoxLayout(advanced);
    al->setContentsMargins(36, 30, 36, 30);
    al->setSpacing(14);
    auto* advtitle = new QLabel(QStringLiteral("Advanced"));
    advtitle->setObjectName(QStringLiteral("heading"));
    outbox_label = new QLabel();
    outbox_label->setStyleSheet(QStringLiteral("color:#8696A0;font-size:13px;"));
    net_list = new QListWidget();
    net_list->setObjectName(QStringLiteral("cardList"));
    auto* net_btns = new QHBoxLayout();
    net_btns->setSpacing(10);
    add_net_btn = new QPushButton(QStringLiteral("Configure endpoint…"));
    rm_net_btn = new QPushButton(QStringLiteral("Remove"));
    health_net_btn = new QPushButton(QStringLiteral("Health check"));
    net_btns->addWidget(add_net_btn);
    net_btns->addWidget(rm_net_btn);
    net_btns->addWidget(health_net_btn);
    net_btns->addStretch();
    file_progress = new QProgressBar();
    file_progress->setRange(0, 100);
    file_status = new QLabel(QStringLiteral("Ready."));
    file_status->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12.5px;"));
    auto* file_btns = new QHBoxLayout();
    file_btns->setSpacing(10);
    seal_file_btn = new QPushButton(QStringLiteral("Seal file…"));
    open_file_btn = new QPushButton(QStringLiteral("Open shards…"));
    repair_file_btn = new QPushButton(QStringLiteral("Repair shards…"));
    cancel_file_btn = new QPushButton(QStringLiteral("Cancel"));
    cancel_file_btn->setEnabled(false);
    file_btns->addWidget(seal_file_btn);
    file_btns->addWidget(open_file_btn);
    file_btns->addWidget(repair_file_btn);
    file_btns->addWidget(cancel_file_btn);
    file_btns->addStretch();
    al->addWidget(advtitle);
    al->addWidget(outbox_label);
    auto* ep_hdr = new QLabel(QStringLiteral("Controlled network endpoints"));
    ep_hdr->setObjectName(QStringLiteral("cardLabel"));
    al->addWidget(ep_hdr);
    al->addWidget(net_list);
    al->addLayout(net_btns);
    auto* f_hdr = new QLabel(QStringLiteral("Encrypted streaming files (Tink + 3-of-5 Reed-Solomon)"));
    f_hdr->setObjectName(QStringLiteral("cardLabel"));
    al->addWidget(f_hdr);
    al->addLayout(file_btns);
    al->addWidget(file_progress);
    al->addWidget(file_status);
    al->addStretch();

    // --- 6. About ---
    auto* about = new QWidget();
    about->setObjectName(QStringLiteral("settingsContent"));
    auto* ab = new QVBoxLayout(about);
    ab->setContentsMargins(36, 30, 36, 30);
    ab->setSpacing(18);
    auto* abtitle = new QLabel(QStringLiteral("About"));
    abtitle->setObjectName(QStringLiteral("heading"));
    QVBoxLayout* abcard_lay = nullptr;
    auto* abcard = make_card(abcard_lay);
    about_label = new QLabel(QStringLiteral(
        "Sealed · Private Development Preview (unaudited)\n\n"
        "Cryptographic baseline: ML-KEM-768, ML-DSA-65, SLH-DSA-SHAKE-192s, "
        "AES-256-GCM, HKDF-SHA-384, SQLCipher WAL + Argon2id SLWK v2.\n"
        "Direct-messaging protocol: sealed.v3.d2b.v1 (production Gate D closed).\n"
        "Media preview: Opus + RFC 9605 SFrame over local loopback UDP only."));
    about_label->setWordWrap(true);
    about_label->setObjectName(QStringLiteral("bodyText"));
    abcard_lay->addWidget(about_label);
    ab->addWidget(abtitle);
    ab->addWidget(abcard);
    ab->addStretch();

    settings_stack_->addWidget(profile);
    settings_stack_->addWidget(av);
    settings_stack_->addWidget(privacy_scroll);
    settings_stack_->addWidget(devices);
    settings_stack_->addWidget(history);
    settings_stack_->addWidget(advanced);
    settings_stack_->addWidget(about);

    QObject::connect(settings_nav_, &QListWidget::currentRowChanged, settings_stack_,
                     &QStackedWidget::setCurrentIndex);

    lay->addWidget(nav);
    lay->addWidget(settings_stack_, 1);
  }

  QWidget* chats_page_ = nullptr;
  QWidget* calls_page_ = nullptr;
  QWidget* contacts_page_ = nullptr;
  QWidget* settings_page_ = nullptr;
};

// Shared polished onboarding dialog used identically by both the app and screenshot capture.
inline QDialog* make_onboarding_dialog(QWidget* parent = nullptr) {
  auto* welcome = new QDialog(parent);
  welcome->setWindowTitle(QStringLiteral("Welcome to Sealed"));
  welcome->setFixedSize(440, 510);
  welcome->setObjectName(QStringLiteral("onboardingDialog"));
  auto* lay = new QVBoxLayout(welcome);
  lay->setContentsMargins(40, 36, 40, 36);
  lay->setSpacing(14);

  auto* icon = new QLabel();
  icon->setFixedSize(72, 72);
  icon->setPixmap(make_brand_logo(72));
  icon->setAlignment(Qt::AlignCenter);

  auto* brand = new QLabel(QStringLiteral("Sealed"));
  brand->setAlignment(Qt::AlignCenter);
  brand->setObjectName(QStringLiteral("brandTitle"));

  auto* heading = new QLabel(QStringLiteral("Welcome to Sealed"));
  heading->setAlignment(Qt::AlignCenter);
  heading->setObjectName(QStringLiteral("sectionTitle"));

  auto* sub = new QLabel(QStringLiteral("Private conversations start with a username."));
  sub->setAlignment(Qt::AlignCenter);
  sub->setObjectName(QStringLiteral("muted"));
  sub->setWordWrap(true);

  auto* user = new QLineEdit();
  user->setObjectName(QStringLiteral("onboardingUser"));
  user->setPlaceholderText(QStringLiteral("@username"));
  user->setAlignment(Qt::AlignCenter);
  user->setMinimumHeight(44);

  auto* create = new QPushButton(QStringLiteral("Create account"));
  create->setObjectName(QStringLiteral("primaryBtn"));
  create->setMinimumHeight(44);

  auto* err = new QLabel();
  err->setObjectName(QStringLiteral("onboardingErr"));
  err->setAlignment(Qt::AlignCenter);
  err->setStyleSheet(QStringLiteral("color:#E74C5E;font-size:13px;"));
  err->setWordWrap(true);

  auto* foot = new QLabel(QStringLiteral("Your identity stays protected on this device."));
  foot->setAlignment(Qt::AlignCenter);
  foot->setObjectName(QStringLiteral("muted"));
  foot->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12.5px;"));
  foot->setWordWrap(true);

  lay->addStretch();
  lay->addWidget(icon, 0, Qt::AlignHCenter);
  lay->addWidget(brand);
  lay->addSpacing(6);
  lay->addWidget(heading);
  lay->addWidget(sub);
  lay->addSpacing(6);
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
