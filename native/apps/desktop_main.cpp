#include "sealed/client.hpp"

#include <QApplication>
#include <QLabel>
#include <QListWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <filesystem>
#include <string>

namespace {

std::string short_hex(const std::array<sealed::crypto::Byte, 32>& id) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(8, '\0');
  for (std::size_t i = 0; i < 4; ++i) {
    out[2 * i] = alphabet[id[i] >> 4];
    out[2 * i + 1] = alphabet[id[i] & 15];
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  QApplication app(argc, argv);
  const std::filesystem::path root =
      argc > 1 ? std::filesystem::path{argv[1]}
               : std::filesystem::temp_directory_path() / "sealed-v2-10-desktop";

  sealed::client::Core core = [&] {
    if (std::filesystem::exists(root / "account.bin")) {
      return sealed::client::Core::open(root);
    }
    return sealed::client::Core::create(root, "desktop-local");
  }();

  const auto account = core.account();
  const auto status = core.status();

  QWidget window;
  window.setWindowTitle(QStringLiteral("Sealed V2 (local shell)"));
  auto* layout = new QVBoxLayout(&window);
  auto* title = new QLabel(QStringLiteral("Sealed"));
  title->setStyleSheet(QStringLiteral("font-size: 28px; font-weight: 600;"));
  layout->addWidget(title);
  layout->addWidget(new QLabel(QString::fromStdString(
      "Local account " + short_hex(account.account) + " / device " + short_hex(account.device) +
      " — label: " + account.label)));
  layout->addWidget(new QLabel(QString::fromStdString(
      "Direct messaging: " + sealed::client::availability_name(status.direct_session) + " — " +
      status.direct_reason)));
  layout->addWidget(new QLabel(QString::fromStdString(
      "Groups: " + sealed::client::availability_name(status.group_mls) + " — " + status.group_reason)));
  layout->addWidget(new QLabel(QStringLiteral(
      "Send controls stay disabled while gates D and G remain blocked. No fabricated sessions.")));

  auto* contacts = new QListWidget;
  for (const auto& c : core.contacts()) {
    contacts->addItem(QString::fromStdString(
        c.label + " [" +
        (c.trust == sealed::client::Trust::locally_marked ? "local" : "unverified") + "] " +
        short_hex(c.peer)));
  }
  if (contacts->count() == 0) {
    contacts->addItem(QStringLiteral("(no local contacts)"));
  }
  layout->addWidget(new QLabel(QStringLiteral("Contacts")));
  layout->addWidget(contacts);

  const auto pending = core.pending_outgoing();
  layout->addWidget(new QLabel(QString::fromStdString(
      pending ? "Opaque outbox: pending durable entry" : "Opaque outbox: empty")));

  window.resize(520, 420);
  window.show();
  return app.exec();
}
