// Writes real Qt 6 presentation-layer screenshots of all redesigned Sealed views (Dark & Light).
// Usage: sealed-ui-shots <mode> <output.png> [dark|light]
// Modes: onboarding, main, calls, contacts, profile, audio-video, privacy, network,
//        qr-pairing, safety-verify, incoming, audio-call, video-call
#include "messenger/main_shell.hpp"
#include "sealed/security_status.hpp"

#include <QApplication>
#include <QDialog>
#include <QTimer>
#include <QVBoxLayout>

static void dump(QWidget* w, const QString& path) {
  w->ensurePolished();
  w->show();
  w->raise();
  QApplication::processEvents();
  const QPixmap px = w->grab();
  px.save(path, "PNG");
  QApplication::quit();
}

int main(int argc, char** argv) {
  if (!qEnvironmentVariableIsSet("QT_QPA_PLATFORM")) {
#if defined(__APPLE__)
    qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("cocoa"));
#else
    qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
#endif
  }
  QApplication app(argc, argv);
  const QString mode = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("main");
  const QString out = argc > 2 ? QString::fromLocal8Bit(argv[2]) : QStringLiteral("/tmp/sealed-shot.png");
  const bool light = (argc > 3 && QString::fromLocal8Bit(argv[3]) == QStringLiteral("light"));
  const auto pref = light ? sealed::messenger::ThemePreference::Light
                          : sealed::messenger::ThemePreference::Dark;
  app.setProperty("sealedLightTheme", light);
  app.setStyleSheet(sealed::messenger::theme_qss(light));

  if (mode == QStringLiteral("onboarding")) {
    auto* welcome = sealed::messenger::make_onboarding_dialog();
    QTimer::singleShot(200, &app, [welcome, out]() { dump(welcome, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("incoming")) {
    auto* dlg = new sealed::messenger::IncomingCallDialog(QStringLiteral("Bob"),
                                                           QStringLiteral("@bob"), true);
    QTimer::singleShot(200, &app, [dlg, out]() { dump(dlg, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("audio-call") || mode == QStringLiteral("video-call")) {
    const bool video = mode == QStringLiteral("video-call");
    auto* host = new QWidget();
    host->setWindowTitle(QStringLiteral("Sealed"));
    host->resize(1180, 740);
    auto* lay = new QVBoxLayout(host);
    lay->setContentsMargins(0, 0, 0, 0);
    auto* view =
        new sealed::messenger::ActiveCallView(QStringLiteral("Bob"), video, QStringLiteral("@bob"), host);
    view->mark_connected();
    lay->addWidget(view);
    QTimer::singleShot(200, &app, [host, out]() { dump(host, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("qr-pairing")) {
    sealed::security::PairingUriPayload p{};
    p.account_id.fill(0x41);
    p.device_id.fill(0x42);
    p.root_vk_sha256.fill(0x43);
    p.label = "alice";
    const auto uri = sealed::security::encode_pairing_uri(p);
    auto* dlg = new sealed::messenger::QrPairingDialog(QStringLiteral("@alice"),
                                                       QString::fromStdString(uri));
    QTimer::singleShot(200, &app, [dlg, out]() { dump(dlg, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("safety-verify")) {
    auto* dlg = new sealed::messenger::SafetyNumberDialog(
        QStringLiteral("Bob"), QStringLiteral("b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b8"),
        QStringLiteral("43690 96293 84805 22420 72436 93569 06676 96695 00700 83716 12611 47816"),
        false);
    QTimer::singleShot(200, &app, [dlg, out]() { dump(dlg, out); });
    return app.exec();
  }

  auto* shell = new sealed::messenger::MainShell();
  shell->apply_theme_icons(light, pref);
  shell->set_connectivity_state(QStringLiteral("● Local relay connected"),
                                QStringLiteral("pillSuccess"));
  shell->rail->set_user_avatar(QStringLiteral("Alice"));
  shell->profile_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Alice"), 64));
  shell->profile_label->setText(QStringLiteral("@alice"));
  shell->profile_meta->setText(QStringLiteral("Protected on this device · Argon2id SLWK v2 + SQLCipher schema 10"));
  shell->profile_ids_label->setText(QStringLiteral(
      "Account Root ID: dff5aa84b06ef1c265158828ebf000fbfba73969155ee75d8929f2136f7d6819\n"
      "Device ID:       237db31f7bc36b44fa28b2cfa588112aae69f234a046a7a60797f9156b1757f1"));

  const auto entries = sealed::security::collect_capability_status(true, true);
  shell->populate_security_dashboard(
      entries, QString::fromStdString(sealed::security::format_capability_status(true, true)));

  shell->mic_perm_label->setText(QStringLiteral("Microphone: Allowed"));
  shell->mic_perm_label->setObjectName(QStringLiteral("pillSuccess"));
  shell->mic_perm_guidance->setText(
      QStringLiteral("Microphone is authorized via AVFoundation for local encrypted calls."));
  shell->cam_perm_label->setText(QStringLiteral("Camera: Not requested"));
  shell->cam_perm_label->setObjectName(QStringLiteral("pillWarning"));
  shell->cam_perm_guidance->setText(
      QStringLiteral("Camera access has not been requested yet. Click Request camera when ready."));
  shell->calls_perm_pill->setText(QStringLiteral("Mic: Allowed · Camera: Not requested"));
  shell->mic_combo->addItem(QStringLiteral("MacBook Pro Microphone (Built-in)"));
  shell->speaker_combo->addItem(QStringLiteral("MacBook Pro Speakers (Built-in)"));
  shell->camera_combo->addItem(QStringLiteral("FaceTime HD Camera"));

  shell->outbox_label->setText(QStringLiteral("Crash-safe outbox (SPWO2): 0 pending wires"));
  shell->net_list->addItem(
      QStringLiteral("authority | 127.0.0.1 h2=19640 h3=19740 | spki=pinned MLKEM768+mldsa65"));
  shell->net_list->addItem(
      QStringLiteral("mailbox   | 127.0.0.1 h2=19660 h3=19760 | spki=pinned MLKEM768+mldsa65"));
  shell->append_diagnostic_line(
      QStringLiteral("Submitted encrypted wire via PQ H2 mailbox (seq 12, 2458 bytes)"));

  shell->call_contact_combo->addItem(QStringLiteral("Bob (@bob)"), QStringLiteral("bob"));
  shell->call_contact_combo->addItem(QStringLiteral("Carol (@carol)"), QStringLiteral("carol"));
  shell->calls_history->addItem(QStringLiteral("Bob · Connected audio call  ·  Today, 07:42"));
  shell->calls_history->addItem(QStringLiteral("Bob · Outgoing video call  ·  Yesterday, 19:15"));

  auto add_conv = [&](const QString& name, const QString& prev, const QString& time, int unread, bool ver) {
    auto* it = new QListWidgetItem();
    it->setData(Qt::UserRole, name.toLower());
    it->setData(Qt::UserRole + 1, name);
    it->setSizeHint(QSize(0, 62));
    shell->conversation_list->addItem(it);
    shell->conversation_list->setItemWidget(
        it, new sealed::messenger::ConversationRow(name, prev, time, unread, ver));
  };
  add_conv(QStringLiteral("Bob"), QStringLiteral("Safety number confirmed. Ready for local SFrame call."), QStringLiteral("07:42"), 0, true);
  add_conv(QStringLiteral("Carol"), QStringLiteral("Attached encrypted project archive (3-of-5 RS)"), QStringLiteral("Yesterday"), 2, false);
  shell->conversation_list->setCurrentRow(0);

  shell->contacts_list->addItem(QStringLiteral("Bob · verified locally"));
  shell->contacts_list->addItem(QStringLiteral("Carol · unverified"));
  shell->contacts_list->setCurrentRow(0);
  shell->contact_detail_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Bob"), 56));
  shell->contact_detail_name->setText(QStringLiteral("Bob"));
  shell->contact_detail_trust->setText(QStringLiteral("✓ Verified locally after out-of-band safety number comparison"));
  shell->contact_detail_device->setText(QStringLiteral("b7e92c40a81f4d0e6c5a3b2f91d8e7c6a5b4c3d2e1f0a9b80123456789abcdef"));
  shell->contact_detail_safety->setText(QStringLiteral("43690 96293 84805 22420 72436 93569 06676 96695 00700 83716 12611 47816"));

  shell->set_header(QStringLiteral("Bob"), QStringLiteral("@bob · PQ encrypted · Verified locally"), true);
  shell->insp_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Bob"), 56));
  shell->insp_name->setText(QStringLiteral("Bob"));
  shell->insp_trust_pill->setText(QStringLiteral("✓ Verified locally"));
  shell->insp_trust_pill->setObjectName(QStringLiteral("pillSuccess"));
  shell->insp_trust_pill->style()->unpolish(shell->insp_trust_pill);
  shell->insp_trust_pill->style()->polish(shell->insp_trust_pill);
  shell->mic_perm_label->setText(QStringLiteral("Microphone: Not requested yet"));
  shell->mic_perm_label->setObjectName(QStringLiteral("pillWarning"));
  shell->mic_perm_label->style()->unpolish(shell->mic_perm_label);
  shell->mic_perm_label->style()->polish(shell->mic_perm_label);
  shell->cam_perm_label->setText(QStringLiteral("Camera: Not requested yet"));
  shell->cam_perm_label->setObjectName(QStringLiteral("pillWarning"));
  shell->cam_perm_label->style()->unpolish(shell->cam_perm_label);
  shell->cam_perm_label->style()->polish(shell->cam_perm_label);
  shell->insp_device_id->setText(QStringLiteral("Device ID:\nb7e92c40a81f4d0e6c5a3b2f91d8e7c6..."));
  shell->insp_safety_num->setText(QStringLiteral("43690 96293 84805 22420 72436 93569\n06676 96695 00700 83716 12611 47816"));
  shell->peer_inspector->setVisible(true);
  shell->show_conversation(true);
  shell->timeline->add_date(QStringLiteral("Today"));
  shell->timeline->add_bubble(
      false, QStringLiteral("Hello Alice — ML-KEM-768 + ML-DSA-65 session active over local mailbox."),
      QStringLiteral("07:41"));
  shell->timeline->add_bubble(
      true, QStringLiteral("Safety number confirmed. Ready for local SFrame call."),
      QStringLiteral("07:42"), QStringLiteral("Delivered ✓✓"));

  if (mode == QStringLiteral("calls")) {
    shell->rail->calls->setChecked(true);
    shell->pages->setCurrentIndex(1);
  } else if (mode == QStringLiteral("contacts")) {
    shell->rail->contacts->setChecked(true);
    shell->pages->setCurrentIndex(2);
  } else if (mode == QStringLiteral("profile")) {
    shell->rail->settings->setChecked(true);
    shell->pages->setCurrentIndex(3);
    shell->settings_nav_->setCurrentRow(1);
    shell->settings_stack_->setCurrentIndex(1);
  } else if (mode == QStringLiteral("audio-video")) {
    shell->rail->settings->setChecked(true);
    shell->pages->setCurrentIndex(3);
    shell->settings_nav_->setCurrentRow(2);
    shell->settings_stack_->setCurrentIndex(2);
  } else if (mode == QStringLiteral("privacy") || mode == QStringLiteral("settings")) {
    shell->rail->settings->setChecked(true);
    shell->pages->setCurrentIndex(3);
    shell->settings_nav_->setCurrentRow(3);
    shell->settings_stack_->setCurrentIndex(3);
  } else if (mode == QStringLiteral("network") || mode == QStringLiteral("advanced")) {
    shell->rail->settings->setChecked(true);
    shell->pages->setCurrentIndex(3);
    shell->settings_nav_->setCurrentRow(5);
    shell->settings_stack_->setCurrentIndex(5);
  }

  QTimer::singleShot(250, &app, [shell, out]() { dump(shell, out); });
  return app.exec();
}
