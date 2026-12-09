#pragma once

#include "call_views.hpp"
#include "icons.hpp"
#include "theme.hpp"
#include "widgets.hpp"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QDialog>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTextEdit>
#include <QToolButton>
#include <QVariant>
#include <QVBoxLayout>
#include <QWidget>

#include <functional>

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
      settings_stack_->setCurrentIndex(0);
    });
    QObject::connect(rail->me, &QToolButton::clicked, this, [this]() {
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

  QListWidget* contacts_list = nullptr;
  QPushButton* add_contact_btn = nullptr;
  QPushButton* verify_contact_btn = nullptr;
  QPushButton* remove_contact_btn = nullptr;

  QLineEdit* search_history_input = nullptr;
  QPushButton* search_history_btn = nullptr;
  QListWidget* history_list = nullptr;
  QPushButton* export_backup_btn = nullptr;
  QPushButton* import_backup_btn = nullptr;

  QListWidget* devices_list = nullptr;
  QPushButton* approve_link_btn = nullptr;
  QPushButton* rotate_dev_btn = nullptr;
  QPushButton* revoke_dev_btn = nullptr;

  QProgressBar* file_progress = nullptr;
  QLabel* file_status = nullptr;
  QPushButton* seal_file_btn = nullptr;
  QPushButton* open_file_btn = nullptr;
  QPushButton* repair_file_btn = nullptr;
  QPushButton* cancel_file_btn = nullptr;

  QSpinBox* retention_spin = nullptr;
  QSpinBox* autolock_spin = nullptr;
  QCheckBox* hide_prev_cb = nullptr;
  QCheckBox* noclobber_cb = nullptr;
  QPushButton* save_privacy_btn = nullptr;
  QListWidget* net_list = nullptr;
  QPushButton* add_net_btn = nullptr;
  QPushButton* rm_net_btn = nullptr;
  QPushButton* health_net_btn = nullptr;

  QLabel* outbox_label = nullptr;
  QLabel* profile_label = nullptr;
  QPushButton* rename_profile_btn = nullptr;
  QPushButton* lock_btn = nullptr;
  QLabel* about_label = nullptr;
  QListWidget* settings_nav_ = nullptr;
  QStackedWidget* settings_stack_ = nullptr;

  QListWidget* calls_history = nullptr;

  void show_conversation(bool on) {
    chat_stack->setCurrentWidget(on ? conversation_pane : empty_pane);
  }

  void set_header(const QString& name, const QString& username) {
    header_name->setText(name);
    header_username->setText(username);
    header_avatar->setPixmap(make_avatar(name.isEmpty() ? username : name, 40));
  }

 private:
  void build_chats_page() {
    chats_page_ = new QWidget();
    auto* lay = new QHBoxLayout(chats_page_);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);

    // Sidebar
    auto* sidebar = new QWidget();
    sidebar->setFixedWidth(300);
    sidebar->setStyleSheet(QStringLiteral("background:#111B21;border-right:1px solid #2F3E47;"));
    auto* side_lay = new QVBoxLayout(sidebar);
    side_lay->setContentsMargins(12, 12, 12, 12);
    side_lay->setSpacing(10);

    auto* side_top = new QHBoxLayout();
    auto* chats_heading = new QLabel(QStringLiteral("Chats"));
    chats_heading->setObjectName(QStringLiteral("heading"));
    chats_heading->setStyleSheet(QStringLiteral("font-size:22px;font-weight:700;"));
    new_chat_btn = new QToolButton();
    new_chat_btn->setIcon(make_icon(IconKind::new_chat, QColor(0x00, 0xA8, 0x84), 22));
    new_chat_btn->setIconSize(QSize(22, 22));
    new_chat_btn->setToolTip(QStringLiteral("New conversation"));
    new_chat_btn->setFixedSize(36, 36);
    side_top->addWidget(chats_heading);
    side_top->addStretch();
    side_top->addWidget(new_chat_btn);

    search_edit = new QLineEdit();
    search_edit->setPlaceholderText(QStringLiteral("Search or find @username"));
    search_edit->setClearButtonEnabled(true);

    conversation_list = new QListWidget();
    conversation_list->setSpacing(2);
    conversation_list->setUniformItemSizes(false);
    conversation_list->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);

    side_lay->addLayout(side_top);
    side_lay->addWidget(search_edit);
    side_lay->addWidget(conversation_list, 1);

    // Main chat area
    chat_stack = new QStackedWidget();
    empty_pane = new QWidget();
    empty_pane->setStyleSheet(QStringLiteral("background:#0B141A;"));
    auto* empty_lay = new QVBoxLayout(empty_pane);
    auto* empty_title = new QLabel(QStringLiteral("Sealed"));
    empty_title->setAlignment(Qt::AlignCenter);
    empty_title->setStyleSheet(QStringLiteral("font-size:28px;font-weight:700;color:#E9EDEF;"));
    auto* empty_sub =
        new QLabel(QStringLiteral("Select a conversation or find someone with @username"));
    empty_sub->setAlignment(Qt::AlignCenter);
    empty_sub->setObjectName(QStringLiteral("muted"));
    auto* preview = new QLabel(QStringLiteral("Private preview · unaudited"));
    preview->setAlignment(Qt::AlignCenter);
    preview->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12px;"));
    empty_lay->addStretch();
    empty_lay->addWidget(empty_title);
    empty_lay->addWidget(empty_sub);
    empty_lay->addSpacing(8);
    empty_lay->addWidget(preview);
    empty_lay->addStretch();

    conversation_pane = new QWidget();
    conversation_pane->setStyleSheet(QStringLiteral("background:#0B141A;"));
    auto* conv_lay = new QVBoxLayout(conversation_pane);
    conv_lay->setContentsMargins(0, 0, 0, 0);
    conv_lay->setSpacing(0);

    auto* header = new QWidget();
    header->setFixedHeight(68);
    header->setStyleSheet(QStringLiteral("background:#202C33;border-bottom:1px solid #2F3E47;"));
    auto* header_lay = new QHBoxLayout(header);
    header_lay->setContentsMargins(16, 8, 16, 8);
    header_lay->setSpacing(12);
    header_avatar = new QLabel();
    header_avatar->setFixedSize(40, 40);
    auto* name_col = new QVBoxLayout();
    name_col->setSpacing(0);
    header_name = new QLabel(QStringLiteral("Contact"));
    header_name->setStyleSheet(QStringLiteral("font-size:16px;font-weight:600;"));
    header_username = new QLabel();
    header_username->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12px;"));
    name_col->addWidget(header_name);
    name_col->addWidget(header_username);
    audio_btn = new QToolButton();
    audio_btn->setIcon(make_icon(IconKind::phone, QColor(0xE9, 0xED, 0xEF), 22));
    audio_btn->setIconSize(QSize(22, 22));
    audio_btn->setToolTip(QStringLiteral("Audio call"));
    audio_btn->setFixedSize(40, 40);
    video_btn = new QToolButton();
    video_btn->setIcon(make_icon(IconKind::video, QColor(0xE9, 0xED, 0xEF), 22));
    video_btn->setIconSize(QSize(22, 22));
    video_btn->setToolTip(QStringLiteral("Video call"));
    video_btn->setFixedSize(40, 40);
    overflow_btn = new QToolButton();
    overflow_btn->setIcon(make_icon(IconKind::overflow, QColor(0xE9, 0xED, 0xEF), 22));
    overflow_btn->setIconSize(QSize(22, 22));
    overflow_btn->setToolTip(QStringLiteral("Contact info"));
    overflow_btn->setFixedSize(40, 40);
    header_lay->addWidget(header_avatar);
    header_lay->addLayout(name_col, 1);
    header_lay->addWidget(audio_btn);
    header_lay->addWidget(video_btn);
    header_lay->addWidget(overflow_btn);

    timeline = new MessageTimeline();

    auto* composer_bar = new QWidget();
    composer_bar->setFixedHeight(68);
    composer_bar->setStyleSheet(QStringLiteral("background:#202C33;border-top:1px solid #2F3E47;"));
    auto* composer_lay = new QHBoxLayout(composer_bar);
    composer_lay->setContentsMargins(12, 10, 12, 10);
    composer_lay->setSpacing(10);
    attach_btn = new QToolButton();
    attach_btn->setIcon(make_icon(IconKind::attach, QColor(0x86, 0x96, 0xA0), 22));
    attach_btn->setIconSize(QSize(22, 22));
    attach_btn->setToolTip(QStringLiteral("Attach file"));
    attach_btn->setFixedSize(40, 40);
    composer = new ComposerEdit();
    send_btn = new QToolButton();
    send_btn->setIcon(make_icon(IconKind::send, QColor(0x11, 0x1B, 0x21), 20));
    send_btn->setIconSize(QSize(20, 20));
    send_btn->setToolTip(QStringLiteral("Send"));
    send_btn->setFixedSize(40, 40);
    send_btn->setStyleSheet(
        QStringLiteral("QToolButton{background:#00A884;border-radius:20px;}"
                       "QToolButton:hover{background:#06C297;}"
                       "QToolButton:disabled{background:#1A242B;}"));
    composer_lay->addWidget(attach_btn);
    composer_lay->addWidget(composer, 1);
    composer_lay->addWidget(send_btn);

    transport_status = new QLabel();
    transport_status->setStyleSheet(
        QStringLiteral("color:#8696A0;font-size:11px;padding:2px 16px 8px 16px;background:#0B141A;"));
    transport_status->setWordWrap(true);

    conv_lay->addWidget(header);
    conv_lay->addWidget(timeline, 1);
    conv_lay->addWidget(composer_bar);
    conv_lay->addWidget(transport_status);

    chat_stack->addWidget(empty_pane);
    chat_stack->addWidget(conversation_pane);
    chat_stack->setCurrentWidget(empty_pane);

    lay->addWidget(sidebar);
    lay->addWidget(chat_stack, 1);
  }

  void build_calls_page() {
    calls_page_ = new QWidget();
    auto* lay = new QVBoxLayout(calls_page_);
    lay->setContentsMargins(32, 32, 32, 32);
    auto* heading = new QLabel(QStringLiteral("Calls"));
    heading->setObjectName(QStringLiteral("heading"));
    auto* sub = new QLabel(QStringLiteral(
        "Start an audio or video call from a conversation header. "
        "Recent call events appear below when available."));
    sub->setObjectName(QStringLiteral("muted"));
    sub->setWordWrap(true);
    calls_history = new QListWidget();
    lay->addWidget(heading);
    lay->addWidget(sub);
    lay->addWidget(calls_history, 1);
  }

  void build_contacts_page() {
    contacts_page_ = new QWidget();
    auto* lay = new QVBoxLayout(contacts_page_);
    lay->setContentsMargins(24, 24, 24, 24);
    auto* heading = new QLabel(QStringLiteral("Contacts"));
    heading->setObjectName(QStringLiteral("heading"));
    contacts_list = new QListWidget();
    auto* row = new QHBoxLayout();
    add_contact_btn = new QPushButton(QStringLiteral("Add contact"));
    verify_contact_btn = new QPushButton(QStringLiteral("Toggle local trust"));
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
    nav->setFixedWidth(220);
    nav->setStyleSheet(QStringLiteral("background:#111B21;border-right:1px solid #2F3E47;"));
    auto* nav_lay = new QVBoxLayout(nav);
    nav_lay->setContentsMargins(12, 16, 12, 16);
    auto* heading = new QLabel(QStringLiteral("Settings"));
    heading->setStyleSheet(QStringLiteral("font-size:20px;font-weight:700;padding:4px 8px;"));
    settings_nav_ = new QListWidget();
    settings_nav_->addItems({QStringLiteral("Profile"), QStringLiteral("Audio and Video"),
                             QStringLiteral("Privacy and Security"), QStringLiteral("Devices"),
                             QStringLiteral("History and Backups"), QStringLiteral("Advanced"),
                             QStringLiteral("About")});
    settings_nav_->setCurrentRow(0);
    nav_lay->addWidget(heading);
    nav_lay->addWidget(settings_nav_, 1);

    settings_stack_ = new QStackedWidget();
    settings_stack_->setStyleSheet(QStringLiteral("background:#0B141A;"));

    // Profile
    auto* profile = new QWidget();
    auto* pl = new QVBoxLayout(profile);
    pl->setContentsMargins(32, 32, 32, 32);
    profile_label = new QLabel();
    profile_label->setStyleSheet(QStringLiteral("font-size:18px;font-weight:600;"));
    rename_profile_btn = new QPushButton(QStringLiteral("Edit display name"));
    lock_btn = new QPushButton(QStringLiteral("Lock account"));
    pl->addWidget(new QLabel(QStringLiteral("Profile")));
    pl->addWidget(profile_label);
    pl->addWidget(rename_profile_btn);
    pl->addWidget(lock_btn);
    pl->addStretch();

    // Audio/Video placeholder settings
    auto* av = new QWidget();
    auto* avl = new QVBoxLayout(av);
    avl->setContentsMargins(32, 32, 32, 32);
    avl->addWidget(new QLabel(QStringLiteral("Audio and Video")));
    auto* av_note = new QLabel(QStringLiteral(
        "Microphone and camera permissions are requested when you start a call. "
        "Device selection is available from the in-call controls."));
    av_note->setWordWrap(true);
    av_note->setObjectName(QStringLiteral("muted"));
    avl->addWidget(av_note);
    avl->addStretch();

    // Privacy
    auto* privacy = new QWidget();
    auto* prv = new QVBoxLayout(privacy);
    prv->setContentsMargins(32, 32, 32, 32);
    auto* form = new QFormLayout();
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
    save_privacy_btn = new QPushButton(QStringLiteral("Save privacy settings"));
    prv->addWidget(new QLabel(QStringLiteral("Privacy and Security")));
    prv->addLayout(form);
    prv->addWidget(save_privacy_btn);
    prv->addStretch();

    // Devices
    auto* devices = new QWidget();
    auto* dl = new QVBoxLayout(devices);
    dl->setContentsMargins(32, 32, 32, 32);
    devices_list = new QListWidget();
    auto* db = new QHBoxLayout();
    approve_link_btn = new QPushButton(QStringLiteral("Approve link request"));
    rotate_dev_btn = new QPushButton(QStringLiteral("Rotate device key"));
    revoke_dev_btn = new QPushButton(QStringLiteral("Revoke selected"));
    db->addWidget(approve_link_btn);
    db->addWidget(rotate_dev_btn);
    db->addWidget(revoke_dev_btn);
    dl->addWidget(new QLabel(QStringLiteral("Devices")));
    dl->addWidget(devices_list, 1);
    dl->addLayout(db);

    // History
    auto* history = new QWidget();
    auto* hl = new QVBoxLayout(history);
    hl->setContentsMargins(32, 32, 32, 32);
    auto* search_row = new QHBoxLayout();
    search_history_input = new QLineEdit();
    search_history_input->setPlaceholderText(QStringLiteral("Search encrypted history…"));
    search_history_btn = new QPushButton(QStringLiteral("Search"));
    search_row->addWidget(search_history_input, 1);
    search_row->addWidget(search_history_btn);
    history_list = new QListWidget();
    auto* backup_row = new QHBoxLayout();
    export_backup_btn = new QPushButton(QStringLiteral("Export encrypted backup"));
    import_backup_btn = new QPushButton(QStringLiteral("Import offline backup"));
    backup_row->addWidget(export_backup_btn);
    backup_row->addWidget(import_backup_btn);
    hl->addWidget(new QLabel(QStringLiteral("History and Backups")));
    hl->addLayout(search_row);
    hl->addWidget(history_list, 1);
    hl->addLayout(backup_row);

    // Advanced
    auto* advanced = new QWidget();
    auto* al = new QVBoxLayout(advanced);
    al->setContentsMargins(32, 32, 32, 32);
    outbox_label = new QLabel();
    net_list = new QListWidget();
    auto* net_btns = new QHBoxLayout();
    add_net_btn = new QPushButton(QStringLiteral("Configure endpoint…"));
    rm_net_btn = new QPushButton(QStringLiteral("Remove"));
    health_net_btn = new QPushButton(QStringLiteral("Health check"));
    net_btns->addWidget(add_net_btn);
    net_btns->addWidget(rm_net_btn);
    net_btns->addWidget(health_net_btn);
    file_progress = new QProgressBar();
    file_progress->setRange(0, 100);
    file_status = new QLabel(QStringLiteral("Ready."));
    auto* file_btns = new QHBoxLayout();
    seal_file_btn = new QPushButton(QStringLiteral("Seal file…"));
    open_file_btn = new QPushButton(QStringLiteral("Open shards…"));
    repair_file_btn = new QPushButton(QStringLiteral("Repair shards…"));
    cancel_file_btn = new QPushButton(QStringLiteral("Cancel"));
    cancel_file_btn->setEnabled(false);
    file_btns->addWidget(seal_file_btn);
    file_btns->addWidget(open_file_btn);
    file_btns->addWidget(repair_file_btn);
    file_btns->addWidget(cancel_file_btn);
    al->addWidget(new QLabel(QStringLiteral("Advanced")));
    al->addWidget(outbox_label);
    al->addWidget(new QLabel(QStringLiteral("Controlled network endpoints")));
    al->addWidget(net_list);
    al->addLayout(net_btns);
    al->addWidget(new QLabel(QStringLiteral("Encrypted files")));
    al->addLayout(file_btns);
    al->addWidget(file_progress);
    al->addWidget(file_status);
    al->addStretch();

    // About
    auto* about = new QWidget();
    auto* ab = new QVBoxLayout(about);
    ab->setContentsMargins(32, 32, 32, 32);
    about_label = new QLabel(QStringLiteral(
        "Sealed\nPrivate development preview · unaudited\n"
        "Post-quantum messaging (ML-KEM-768 / ML-DSA-65)\n"
        "Not for production use."));
    about_label->setWordWrap(true);
    ab->addWidget(new QLabel(QStringLiteral("About")));
    ab->addWidget(about_label);
    ab->addStretch();

    settings_stack_->addWidget(profile);
    settings_stack_->addWidget(av);
    settings_stack_->addWidget(privacy);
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

inline QDialog* make_onboarding_dialog() {
  auto* welcome = new QDialog();
  welcome->setWindowTitle(QStringLiteral("Welcome to Sealed"));
  welcome->setFixedSize(480, 420);
  welcome->setStyleSheet(theme_qss());
  auto* lay = new QVBoxLayout(welcome);
  lay->setContentsMargins(40, 40, 40, 40);
  lay->setSpacing(16);
  auto* icon = new QLabel();
  icon->setFixedSize(72, 72);
  icon->setPixmap(make_avatar(QStringLiteral("Sealed"), 72));
  icon->setAlignment(Qt::AlignCenter);
  auto* brand = new QLabel(QStringLiteral("Sealed"));
  brand->setAlignment(Qt::AlignCenter);
  brand->setStyleSheet(QStringLiteral("font-size:32px;font-weight:700;color:#E9EDEF;"));
  auto* sub = new QLabel(
      QStringLiteral("Private post-quantum messaging. Choose a username to create your account."));
  sub->setAlignment(Qt::AlignCenter);
  sub->setObjectName(QStringLiteral("muted"));
  sub->setWordWrap(true);
  auto* user = new QLineEdit();
  user->setObjectName(QStringLiteral("onboardingUser"));
  user->setPlaceholderText(QStringLiteral("username"));
  user->setMinimumHeight(44);
  auto* create = new QPushButton(QStringLiteral("Create account"));
  create->setObjectName(QStringLiteral("primaryBtn"));
  create->setMinimumHeight(44);
  auto* err = new QLabel();
  err->setObjectName(QStringLiteral("onboardingErr"));
  err->setStyleSheet(QStringLiteral("color:#F15C6D;"));
  err->setWordWrap(true);
  lay->addStretch();
  lay->addWidget(icon, 0, Qt::AlignHCenter);
  lay->addWidget(brand);
  lay->addWidget(sub);
  lay->addSpacing(8);
  lay->addWidget(user);
  lay->addWidget(create);
  lay->addWidget(err);
  lay->addStretch();
  // Stash pointers via dynamic properties for desktop_main wiring
  welcome->setProperty("userEdit", QVariant::fromValue<void*>(user));
  welcome->setProperty("createBtn", QVariant::fromValue<void*>(create));
  welcome->setProperty("errLabel", QVariant::fromValue<void*>(err));
  return welcome;
}

}  // namespace sealed::messenger
