// Writes presentation-layer screenshots to PNG paths (no screencapture dependency).
// Usage: sealed-ui-shots <mode> <output.png>
#include "messenger/main_shell.hpp"

#include <QApplication>
#include <QDialog>
#include <QLabel>
#include <QLineEdit>
#include <QPainter>
#include <QPushButton>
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
    auto* view = new sealed::messenger::ActiveCallView(QStringLiteral("Bob"), video, host);
    view->set_status(video ? QStringLiteral("Video calling…") : QStringLiteral("Calling…"));
    lay->addWidget(view);
    QTimer::singleShot(200, &app, [host, out]() { dump(host, out); });
    return app.exec();
  }

  if (mode == QStringLiteral("main") || mode == QStringLiteral("settings") ||
      mode == QStringLiteral("bubbles")) {
    auto* shell = new sealed::messenger::MainShell();
    shell->rail->me->setIcon(QIcon(sealed::messenger::make_avatar(QStringLiteral("Alice"), 34)));
    auto* item = new QListWidgetItem();
    item->setData(Qt::UserRole, QStringLiteral("bob"));
    item->setData(Qt::UserRole + 1, QStringLiteral("Bob"));
    item->setSizeHint(QSize(0, 72));
    shell->conversation_list->addItem(item);
    shell->conversation_list->setItemWidget(
        item, new sealed::messenger::ConversationRow(QStringLiteral("Bob"),
                                                     QStringLiteral("how are you?"),
                                                     QStringLiteral("now")));
    shell->conversation_list->setCurrentRow(0);
    shell->set_header(QStringLiteral("Bob"), QStringLiteral("@bob"));
    shell->show_conversation(true);
    shell->timeline->add_date(QStringLiteral("Today"));
    shell->timeline->add_bubble(false, QStringLiteral("hi"), QStringLiteral("10:41"));
    shell->timeline->add_bubble(true, QStringLiteral("how are you?"), QStringLiteral("10:42"));
    shell->transport_status->setText(QStringLiteral("Mailbox ready — private preview"));
    if (mode == QStringLiteral("settings")) {
      shell->pages->setCurrentIndex(3);
    }
    QTimer::singleShot(250, &app, [shell, out]() { dump(shell, out); });
    return app.exec();
  }

  auto* welcome = new QDialog();
  welcome->setWindowTitle(QStringLiteral("Welcome to Sealed"));
  welcome->setFixedSize(440, 520);
  welcome->setStyleSheet(QStringLiteral("QDialog{background:#111B21;}"));
  auto* lay = new QVBoxLayout(welcome);
  lay->setContentsMargins(40, 36, 40, 36);
  lay->setSpacing(14);
  auto* logo = new QLabel();
  logo->setFixedSize(72, 72);
  {
    QPixmap px(72, 72);
    px.fill(Qt::transparent);
    QPainter painter(&px);
    painter.setRenderHint(QPainter::Antialiasing, true);
    painter.setBrush(QColor(0x00, 0xA8, 0x84));
    painter.setPen(Qt::NoPen);
    painter.drawRoundedRect(0, 0, 72, 72, 18, 18);
    painter.setPen(QPen(Qt::white, 4));
    painter.setBrush(Qt::NoBrush);
    painter.drawRoundedRect(22, 28, 28, 24, 6, 6);
    painter.drawArc(28, 16, 16, 20, 0, 180 * 16);
    logo->setPixmap(px);
  }
  auto* brand = new QLabel(QStringLiteral("Sealed"));
  brand->setAlignment(Qt::AlignCenter);
  brand->setStyleSheet(QStringLiteral("font-size:28px;font-weight:700;color:#E9EDEF;"));
  auto* heading = new QLabel(QStringLiteral("Welcome to Sealed"));
  heading->setAlignment(Qt::AlignCenter);
  heading->setStyleSheet(QStringLiteral("font-size:18px;font-weight:600;color:#E9EDEF;"));
  auto* sub = new QLabel(QStringLiteral("Private conversations start with a username."));
  sub->setAlignment(Qt::AlignCenter);
  sub->setObjectName(QStringLiteral("muted"));
  sub->setWordWrap(true);
  auto* user = new QLineEdit();
  user->setPlaceholderText(QStringLiteral("@username"));
  user->setAlignment(Qt::AlignCenter);
  user->setMinimumHeight(44);
  auto* create = new QPushButton(QStringLiteral("Create account"));
  create->setObjectName(QStringLiteral("primaryBtn"));
  create->setMinimumHeight(44);
  auto* foot = new QLabel(QStringLiteral("Your identity stays protected on this device."));
  foot->setAlignment(Qt::AlignCenter);
  foot->setObjectName(QStringLiteral("muted"));
  foot->setWordWrap(true);
  lay->addStretch();
  lay->addWidget(logo, 0, Qt::AlignHCenter);
  lay->addWidget(brand);
  lay->addSpacing(8);
  lay->addWidget(heading);
  lay->addWidget(sub);
  lay->addSpacing(8);
  lay->addWidget(user);
  lay->addWidget(create);
  lay->addWidget(foot);
  lay->addStretch();
  QTimer::singleShot(200, &app, [welcome, out]() { dump(welcome, out); });
  return app.exec();
}
