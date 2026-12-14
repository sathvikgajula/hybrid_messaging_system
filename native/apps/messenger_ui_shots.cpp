// Writes presentation-layer screenshots to PNG paths (no screencapture dependency).
// Usage: sealed-ui-shots <mode> <output.png>
#include "messenger/main_shell.hpp"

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
  qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("cocoa"));
  QApplication app(argc, argv);
  app.setStyleSheet(sealed::messenger::theme_qss());
  const QString mode = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QStringLiteral("onboarding");
  const QString out = argc > 2 ? QString::fromLocal8Bit(argv[2]) : QStringLiteral("/tmp/sealed-shot.png");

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
    view->set_status(video ? QStringLiteral("Video calling…") : QStringLiteral("Calling…"));
    lay->addWidget(view);
    QTimer::singleShot(200, &app, [host, out]() { dump(host, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("main") || mode == QStringLiteral("settings") ||
      mode == QStringLiteral("bubbles")) {
    auto* shell = new sealed::messenger::MainShell();
    shell->rail->set_user_avatar(QStringLiteral("Alice"));
    shell->profile_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Alice"), 64));
    shell->profile_label->setText(QStringLiteral("@alice"));
    shell->profile_meta->setText(QStringLiteral("Protected on this device · macOS Keychain (SLWK v2)"));
    auto* item = new QListWidgetItem();
    item->setData(Qt::UserRole, QStringLiteral("bob"));
    item->setData(Qt::UserRole + 1, QStringLiteral("Bob"));
    item->setSizeHint(QSize(0, 68));
    shell->conversation_list->addItem(item);
    shell->conversation_list->setItemWidget(
        item, new sealed::messenger::ConversationRow(QStringLiteral("Bob"),
                                                     QStringLiteral("how are you?"),
                                                     QStringLiteral("10:42")));
    shell->conversation_list->setCurrentRow(0);
    shell->set_header(QStringLiteral("Bob"), QStringLiteral("@bob"));
    shell->show_conversation(true);
    shell->timeline->add_date(QStringLiteral("Today"));
    shell->timeline->add_bubble(false, QStringLiteral("hi"), QStringLiteral("10:41"));
    shell->timeline->add_bubble(true, QStringLiteral("how are you?"), QStringLiteral("10:42"),
                                QStringLiteral("Delivered"));
    shell->transport_status->setText(QStringLiteral("Connected"));
    if (mode == QStringLiteral("settings")) {
      shell->rail->settings->setChecked(true);
      shell->pages->setCurrentIndex(3);
    }
    QTimer::singleShot(250, &app, [shell, out]() { dump(shell, out); });
    return app.exec();
  }

  auto* welcome = sealed::messenger::make_onboarding_dialog();
  QTimer::singleShot(200, &app, [welcome, out]() { dump(welcome, out); });
  return app.exec();
}
