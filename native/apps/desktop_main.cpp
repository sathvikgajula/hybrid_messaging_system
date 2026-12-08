#include "sealed/client.hpp"

#include <QApplication>
#include <QLabel>
#include <QListWidget>
#include <QVBoxLayout>
#include <QWidget>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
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

bool want_smoke(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--smoke") == 0) {
      return true;
    }
  }
  return false;
}

std::filesystem::path root_arg(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], "--smoke") == 0) {
      continue;
    }
    return std::filesystem::path{argv[i]};
  }
  return std::filesystem::temp_directory_path() / "sealed-v2-10-desktop";
}

}  // namespace

int main(int argc, char** argv) {
  const bool smoke = want_smoke(argc, argv);
  // Offscreen platform is required for headless CI smoke; ignore failures when a display exists.
  if (smoke) {
    qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
  }
  QApplication app(argc, argv);
  const std::filesystem::path root = root_arg(argc, argv);

  sealed::client::Core core = [&] {
    if (std::filesystem::exists(root / "keys" / "wrapped.bin")) {
      const char* pass = std::getenv("SEALED_DESKTOP_PASS");
      if (!pass || !*pass) {
        throw std::runtime_error("passphrase account requires SEALED_DESKTOP_PASS");
      }
      sealed::crypto::View view{reinterpret_cast<const sealed::crypto::Byte*>(pass), std::strlen(pass)};
      return sealed::client::Core::open_with_passphrase(root, view);
    }
    if (std::filesystem::exists(root / "account.bin")) {
      return sealed::client::Core::open(root);
    }
    if (const char* pass = std::getenv("SEALED_DESKTOP_PASS"); pass && *pass) {
      setenv("SEALED_PLATFORM_FAST_KDF", "1", 0);
      sealed::crypto::View view{reinterpret_cast<const sealed::crypto::Byte*>(pass), std::strlen(pass)};
      return sealed::client::Core::create_with_passphrase(root, view, "desktop-local");
    }
    return sealed::client::Core::create(root, "desktop-local");
  }();

  const auto account = core.account();
  const auto status = core.status();

  if (smoke) {
    std::cout << "desktop-smoke-ok account=" << short_hex(account.account)
              << " device=" << short_hex(account.device)
              << " direct=" << sealed::client::availability_name(status.direct_session)
              << " group=" << sealed::client::availability_name(status.group_mls)
              << " unlocked=" << (core.unlocked() ? "yes" : "no") << '\n';
    return 0;
  }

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
