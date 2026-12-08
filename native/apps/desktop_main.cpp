#include "sealed/client.hpp"

#include <openssl/crypto.h>

#include <QApplication>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <unistd.h>

namespace {

struct CleansedSecret {
  std::string value;
  ~CleansedSecret() {
    if (!value.empty()) {
      OPENSSL_cleanse(value.data(), value.size());
    }
  }
  sealed::crypto::View view() const noexcept {
    return {reinterpret_cast<const sealed::crypto::Byte*>(value.data()), value.size()};
  }
};

std::string short_hex(const std::array<sealed::crypto::Byte, 32>& id) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(8, '\0');
  for (std::size_t i = 0; i < 4; ++i) {
    out[2 * i] = alphabet[id[i] >> 4];
    out[2 * i + 1] = alphabet[id[i] & 15];
  }
  return out;
}

bool has_flag(int argc, char** argv, const char* flag) {
  for (int i = 1; i < argc; ++i) {
    if (std::strcmp(argv[i], flag) == 0) {
      return true;
    }
  }
  return false;
}

std::filesystem::path root_arg(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {
    if (argv[i][0] == '-') {
      continue;
    }
    return std::filesystem::path{argv[i]};
  }
  return sealed::platform::default_app_data_dir() / "default-account";
}

CleansedSecret read_stdin_passphrase() {
  CleansedSecret out;
  char ch = 0;
  while (out.value.size() < sealed::platform::kMaxPassphraseBytes + 1) {
    const ssize_t n = ::read(STDIN_FILENO, &ch, 1);
    if (n <= 0 || ch == '\n') {
      break;
    }
    if (ch != '\r') {
      out.value.push_back(ch);
    }
  }
  if (out.value.empty() || out.value.size() > sealed::platform::kMaxPassphraseBytes) {
    throw std::runtime_error("passphrase stdin empty or out of bounds");
  }
  return out;
}

CleansedSecret prompt_gui_passphrase(const QString& title, const QString& label) {
  bool ok = false;
  QString entered =
      QInputDialog::getText(nullptr, title, label, QLineEdit::Password, QString(), &ok);
  if (!ok || entered.isEmpty()) {
    throw std::runtime_error("passphrase entry cancelled");
  }
  const QByteArray utf8 = entered.toUtf8();
  CleansedSecret out;
  out.value.assign(utf8.constData(), static_cast<std::size_t>(utf8.size()));
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  const bool smoke = has_flag(argc, argv, "--smoke");
  const bool pass_stdin = has_flag(argc, argv, "--passphrase-stdin");
  if (smoke) {
    qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
  }
  QApplication app(argc, argv);

  try {
    const std::filesystem::path root = root_arg(argc, argv);
    const bool exists = std::filesystem::exists(root / "keys" / "wrapped.bin");

    CleansedSecret pass = pass_stdin
                              ? read_stdin_passphrase()
                              : prompt_gui_passphrase(
                                    exists ? QStringLiteral("Unlock Sealed Vault")
                                           : QStringLiteral("Create Sealed Account"),
                                    exists ? QStringLiteral("Enter account passphrase:")
                                           : QStringLiteral("Choose a strong account passphrase:"));

    auto core = std::make_shared<sealed::client::Core>(
        exists ? sealed::client::Core::open_with_passphrase(root, pass.view())
               : sealed::client::Core::create_with_passphrase(root, pass.view(), "desktop-local"));

    const auto account = core->account();
    const auto status = core->status();

    if (smoke) {
      // Exercise lock/unlock boundary and verify locked metadata access fails closed.
      core->lock();
      bool locked_refused = false;
      try {
        (void)core->contacts();
      } catch (const sealed::platform::LockedError&) {
        locked_refused = true;
      }
      if (!locked_refused) {
        throw std::runtime_error("locked contacts unexpectedly succeeded");
      }
      core->unlock(pass.view());
      std::cout << "desktop-smoke-ok account=" << short_hex(account.account)
                << " device=" << short_hex(account.device)
                << " direct=" << sealed::client::availability_name(status.direct_session)
                << " group=" << sealed::client::availability_name(status.group_mls)
                << " unlocked=" << (core->unlocked() ? "yes" : "no") << '\n';
      return 0;
    }

    QWidget window;
    window.setWindowTitle(QStringLiteral("Sealed V2 (native local shell)"));
    auto* layout = new QVBoxLayout(&window);
    auto* title = new QLabel(QStringLiteral("Sealed"));
    title->setStyleSheet(QStringLiteral("font-size: 28px; font-weight: 600;"));
    layout->addWidget(title);

    auto* acct_label = new QLabel();
    auto* lock_state = new QLabel();
    auto* contacts_list = new QListWidget();
    auto* outbox_label = new QLabel();

    auto refresh = [&]() {
      if (!core->unlocked()) {
        acct_label->setText(QStringLiteral("Vault locked — metadata hidden"));
        lock_state->setText(QStringLiteral("State: LOCKED"));
        contacts_list->clear();
        contacts_list->addItem(QStringLiteral("(unlock vault to view encrypted contacts)"));
        outbox_label->setText(QStringLiteral("Opaque outbox: locked"));
        return;
      }
      const auto a = core->account();
      acct_label->setText(QString::fromStdString(
          "Local account " + short_hex(a.account) + " / device " + short_hex(a.device) +
          " — label: " + a.label));
      lock_state->setText(QStringLiteral("State: UNLOCKED (Argon2id SLWK v2)"));
      contacts_list->clear();
      for (const auto& c : core->contacts()) {
        contacts_list->addItem(QString::fromStdString(
            c.label + " [" +
            (c.trust == sealed::client::Trust::locally_marked ? "local" : "unverified") + "] " +
            short_hex(c.peer)));
      }
      if (contacts_list->count() == 0) {
        contacts_list->addItem(QStringLiteral("(no local contacts)"));
      }
      const auto pending = core->pending_outgoing();
      outbox_label->setText(QString::fromStdString(
          pending ? "Opaque outbox: pending durable entry" : "Opaque outbox: empty"));
    };

    layout->addWidget(acct_label);
    layout->addWidget(lock_state);
    layout->addWidget(new QLabel(QString::fromStdString(
        "Direct messaging: " + sealed::client::availability_name(status.direct_session) + " — " +
        status.direct_reason)));
    layout->addWidget(new QLabel(QString::fromStdString(
        "Groups: " + sealed::client::availability_name(status.group_mls) + " — " +
        status.group_reason)));
    layout->addWidget(new QLabel(QStringLiteral(
        "Send controls stay disabled while gates D and G remain blocked. No fabricated sessions.")));

    auto* buttons = new QHBoxLayout();
    auto* lock_btn = new QPushButton(QStringLiteral("Lock / Unlock"));
    auto* label_btn = new QPushButton(QStringLiteral("Rename Account"));
    buttons->addWidget(lock_btn);
    buttons->addWidget(label_btn);
    layout->addLayout(buttons);

    QObject::connect(lock_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (core->unlocked()) {
          core->lock();
        } else {
          auto p = prompt_gui_passphrase(QStringLiteral("Unlock Vault"),
                                         QStringLiteral("Enter account passphrase:"));
          core->unlock(p.view());
        }
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Vault Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(label_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) {
          throw std::runtime_error("Unlock vault before renaming account");
        }
        bool ok = false;
        QString next = QInputDialog::getText(&window, QStringLiteral("Rename Account"),
                                             QStringLiteral("New account label:"),
                                             QLineEdit::Normal,
                                             QString::fromStdString(core->account().label), &ok);
        if (ok && !next.isEmpty()) {
          core->set_account_label(next.toStdString());
          refresh();
        }
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Account Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    layout->addWidget(new QLabel(QStringLiteral("Encrypted Contacts")));
    layout->addWidget(contacts_list);
    layout->addWidget(outbox_label);

    refresh();
    window.resize(560, 460);
    window.show();
    return app.exec();
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
}
