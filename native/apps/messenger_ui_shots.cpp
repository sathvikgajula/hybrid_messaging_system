// Writes real Qt 6 presentation-layer screenshots to PNG paths.
// Usage: sealed-ui-shots <mode> <output.png> [dark|light]
// Modes: onboarding, main, settings, privacy, advanced, incoming, audio-call, video-call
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
  const QString mode = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("onboarding");
  const QString out = argc > 2 ? QString::fromLocal8Bit(argv[2]) : QStringLiteral("/tmp/sealed-shot.png");
  const bool light = (argc > 3 && QString::fromLocal8Bit(argv[3]) == QStringLiteral("light"));
  app.setProperty("sealedLightTheme", light);
  app.setStyleSheet(sealed::messenger::theme_qss(light));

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
    host->resize(1180, 760);
    auto* lay = new QVBoxLayout(host);
    lay->setContentsMargins(0, 0, 0, 0);
    auto* view =
        new sealed::messenger::ActiveCallView(QStringLiteral("Bob"), video, QStringLiteral("@bob"), host);
    view->mark_connected();
    lay->addWidget(view);
    QTimer::singleShot(200, &app, [host, out]() { dump(host, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("main") || mode == QStringLiteral("settings") ||
      mode == QStringLiteral("privacy") || mode == QStringLiteral("advanced") ||
      mode == QStringLiteral("bubbles")) {
    auto* shell = new sealed::messenger::MainShell();
    shell->apply_theme_icons(light);
    if (shell->theme_combo) shell->theme_combo->setCurrentIndex(light ? 1 : 0);
    shell->rail->set_user_avatar(QStringLiteral("Alice"));
    shell->profile_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Alice"), 64));
    shell->profile_label->setText(QStringLiteral("@alice"));
    shell->profile_meta->setText(QStringLiteral("Protected on this device · macOS Keychain (SLWK v2)"));
    if (shell->security_caps_label) {
      shell->security_caps_label->setText(
          QString::fromStdString(sealed::security::format_capability_status(true, true)));
    }
    shell->outbox_label->setText(QStringLiteral("Opaque outbox: empty (SPWO2 crash-safe WAL)"));
    shell->net_list->addItem(
        QStringLiteral("authority | 127.0.0.1 h2=18443 h3=0 | spki=pinned pure-PQ MLKEM768+mldsa65"));
    shell->net_list->addItem(
        QStringLiteral("mailbox   | 127.0.0.1 h2=18461 h3=0 | spki=pinned pure-PQ MLKEM768+mldsa65"));
    shell->file_progress->setValue(100);
    shell->file_status->setText(
        QStringLiteral("Verified & opened 65536 B from 3-of-5 Reed-Solomon shards (NoClobber)"));

    auto* item = new QListWidgetItem();
    item->setData(Qt::UserRole, QStringLiteral("bob"));
    item->setData(Qt::UserRole + 1, QStringLiteral("Bob"));
    item->setSizeHint(QSize(0, 68));
    shell->conversation_list->addItem(item);
    shell->conversation_list->setItemWidget(
        item, new sealed::messenger::ConversationRow(QStringLiteral("Bob"),
                                                     QStringLiteral("Safety number verified! Ready for off-grid test."),
                                                     QStringLiteral("10:42")));
    shell->conversation_list->setCurrentRow(0);
    shell->set_header(QStringLiteral("Bob"), QStringLiteral("@bob · PQ encrypted · Verified locally"));
    shell->show_conversation(true);
    shell->timeline->add_date(QStringLiteral("Today"));
    shell->timeline->add_bubble(false, QStringLiteral("Hello Alice — ML-KEM-768 + ML-DSA-65 session active over local mailbox."),
                                QStringLiteral("10:41"));
    shell->timeline->add_bubble(true, QStringLiteral("Safety number verified! Ready for off-grid test."),
                                QStringLiteral("10:42"), QStringLiteral("✓✓"));
    shell->transport_status->setText(QStringLiteral("Pure-PQ H2 Mailbox · Connected"));
    if (mode == QStringLiteral("settings") || mode == QStringLiteral("privacy") ||
        mode == QStringLiteral("advanced")) {
      shell->rail->settings->setChecked(true);
      shell->pages->setCurrentIndex(3);
      if (mode == QStringLiteral("privacy")) {
        shell->settings_nav_->setCurrentRow(2);
        shell->settings_stack_->setCurrentIndex(2);
      } else if (mode == QStringLiteral("advanced")) {
        shell->settings_nav_->setCurrentRow(5);
        shell->settings_stack_->setCurrentIndex(5);
      }
    }
    QTimer::singleShot(250, &app, [shell, out]() { dump(shell, out); });
    return app.exec();
  }

  auto* welcome = sealed::messenger::make_onboarding_dialog();
  QTimer::singleShot(200, &app, [welcome, out]() { dump(welcome, out); });
  return app.exec();
}
