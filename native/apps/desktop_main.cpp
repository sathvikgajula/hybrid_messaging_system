#include "sealed/client.hpp"

#include <openssl/crypto.h>

#include <QApplication>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QTabWidget>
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
#include <vector>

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

std::string short_hex16(const sealed::storage::Id& id) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(8, '\0');
  for (std::size_t i = 0; i < 4; ++i) {
    out[2 * i] = alphabet[id[i] >> 4];
    out[2 * i + 1] = alphabet[id[i] & 15];
  }
  return out;
}

std::array<sealed::crypto::Byte, 32> parse_hex32(std::string_view hex) {
  if (hex.size() != 64) {
    throw std::runtime_error("peer ID must be 64 hex characters (32 bytes)");
  }
  std::array<sealed::crypto::Byte, 32> out{};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid hex character");
  };
  for (std::size_t i = 0; i < 32; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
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

CleansedSecret prompt_gui_passphrase(QWidget* parent, const QString& title, const QString& label) {
  bool ok = false;
  QString entered =
      QInputDialog::getText(parent, title, label, QLineEdit::Password, QString(), &ok);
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
                                    nullptr,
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
      // Exercise contacts, authenticated device-link request/approval, and lock/unlock boundaries.
      sealed::client::PeerId peer{};
      peer.fill(0x2a);
      core->upsert_contact(peer, "Smoke Peer", sealed::client::Trust::locally_marked);
      if (core->contacts().size() != 1) {
        throw std::runtime_error("desktop smoke contact check failed");
      }
      const auto req_path = root.parent_path() / (root.filename().string() + "-smoke.slrq1");
      const auto cred_path = root.parent_path() / (root.filename().string() + "-smoke.slcr1");
      const auto pend_root = root.parent_path() / (root.filename().string() + "-smoke-linked");
      std::error_code ec;
      std::filesystem::remove(req_path, ec);
      std::filesystem::remove(cred_path, ec);
      std::filesystem::remove_all(pend_root, ec);
      auto pending = sealed::client::Core::create_pending_device_with_passphrase(
          pend_root, pass.view(), req_path, "smoke-linked", 300);
      (void)core->approve_device_link_request(req_path, cred_path);
      pending.complete_device_link(cred_path);
      if (!pending.linked_from_credential() || pending.has_root_authority()) {
        throw std::runtime_error("desktop smoke linked device check failed");
      }
      std::filesystem::remove(req_path, ec);
      std::filesystem::remove(cred_path, ec);
      std::filesystem::remove_all(pend_root, ec);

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
      if (core->devices().empty()) {
        throw std::runtime_error("desktop smoke devices empty");
      }
      std::cout << "desktop-smoke-ok account=" << short_hex(account.account)
                << " device=" << short_hex(account.device)
                << " direct=" << sealed::client::availability_name(status.direct_session)
                << " group=" << sealed::client::availability_name(status.group_mls)
                << " unlocked=" << (core->unlocked() ? "yes" : "no") << '\n';
      return 0;
    }

    QWidget window;
    window.setWindowTitle(QStringLiteral("Sealed V2 — Pure Post-Quantum Local Client"));
    auto* root_layout = new QVBoxLayout(&window);

    // Header & lock bar
    auto* header_row = new QHBoxLayout();
    auto* title = new QLabel(QStringLiteral("Sealed V2"));
    title->setStyleSheet(QStringLiteral("font-size: 24px; font-weight: 600;"));
    auto* lock_btn = new QPushButton(QStringLiteral("Lock / Unlock"));
    auto* label_btn = new QPushButton(QStringLiteral("Rename Account"));
    header_row->addWidget(title);
    header_row->addStretch();
    header_row->addWidget(label_btn);
    header_row->addWidget(lock_btn);
    root_layout->addLayout(header_row);

    auto* acct_label = new QLabel();
    auto* lock_state = new QLabel();
    root_layout->addWidget(acct_label);
    root_layout->addWidget(lock_state);

    auto* tabs = new QTabWidget(&window);
    root_layout->addWidget(tabs);

    // --- Tab 1: Contacts ---
    auto* contacts_tab = new QWidget();
    auto* contacts_layout = new QVBoxLayout(contacts_tab);
    auto* contacts_list = new QListWidget();
    auto* contact_btns = new QHBoxLayout();
    auto* add_contact_btn = new QPushButton(QStringLiteral("Add Contact"));
    auto* verify_contact_btn = new QPushButton(QStringLiteral("Toggle Local Trust"));
    auto* remove_contact_btn = new QPushButton(QStringLiteral("Remove Contact"));
    contact_btns->addWidget(add_contact_btn);
    contact_btns->addWidget(verify_contact_btn);
    contact_btns->addWidget(remove_contact_btn);
    contacts_layout->addWidget(contacts_list);
    contacts_layout->addLayout(contact_btns);
    tabs->addTab(contacts_tab, QStringLiteral("Contacts"));

    // --- Tab 2: Encrypted History & Backups ---
    auto* history_tab = new QWidget();
    auto* history_layout = new QVBoxLayout(history_tab);
    auto* search_row = new QHBoxLayout();
    auto* search_input = new QLineEdit();
    search_input->setPlaceholderText(QStringLiteral("Search local encrypted history..."));
    auto* search_btn = new QPushButton(QStringLiteral("Search"));
    search_row->addWidget(search_input);
    search_row->addWidget(search_btn);
    auto* history_list = new QListWidget();
    auto* backup_row = new QHBoxLayout();
    auto* export_backup_btn = new QPushButton(QStringLiteral("Export Encrypted Backup"));
    auto* import_backup_btn = new QPushButton(QStringLiteral("Import Offline Backup"));
    backup_row->addWidget(export_backup_btn);
    backup_row->addWidget(import_backup_btn);
    history_layout->addLayout(search_row);
    history_layout->addWidget(history_list);
    history_layout->addLayout(backup_row);
    tabs->addTab(history_tab, QStringLiteral("History & Backups"));

    // --- Tab 3: Devices & ML-DSA Linking ---
    auto* devices_tab = new QWidget();
    auto* devices_layout = new QVBoxLayout(devices_tab);
    auto* devices_list = new QListWidget();
    auto* dev_btns = new QHBoxLayout();
    auto* approve_link_btn = new QPushButton(QStringLiteral("Approve Device-Link Request"));
    auto* rotate_dev_btn = new QPushButton(QStringLiteral("Rotate Device Key"));
    dev_btns->addWidget(approve_link_btn);
    dev_btns->addWidget(rotate_dev_btn);
    devices_layout->addWidget(devices_list);
    devices_layout->addLayout(dev_btns);
    tabs->addTab(devices_tab, QStringLiteral("Devices & Linking"));

    // --- Tab 4: Protocol Gates & Status ---
    auto* status_tab = new QWidget();
    auto* status_layout = new QVBoxLayout(status_tab);
    auto* outbox_label = new QLabel();
    status_layout->addWidget(new QLabel(QString::fromStdString(
        "Direct messaging: " + sealed::client::availability_name(status.direct_session) + " — " +
        status.direct_reason)));
    status_layout->addWidget(new QLabel(QString::fromStdString(
        "Group MLS: " + sealed::client::availability_name(status.group_mls) + " — " +
        status.group_reason)));
    status_layout->addWidget(new QLabel(QString::fromStdString(
        "Transport: " + sealed::client::availability_name(status.transport) + " — " +
        status.transport_reason)));
    status_layout->addWidget(new QLabel(QString::fromStdString(
        "Mailbox: " + sealed::client::availability_name(status.mailbox) + " — " +
        status.mailbox_reason)));
    status_layout->addWidget(new QLabel(QString::fromStdString(
        "Files: " + sealed::client::availability_name(status.files) + " — " +
        status.files_reason)));
    status_layout->addWidget(outbox_label);
    auto* send_disabled_btn = new QPushButton(QStringLiteral("Send Message (Disabled: Gates D & G Closed)"));
    send_disabled_btn->setEnabled(false);
    status_layout->addWidget(send_disabled_btn);
    status_layout->addStretch();
    tabs->addTab(status_tab, QStringLiteral("Protocol Gates"));

    std::vector<sealed::client::Contact> cached_contacts;

    auto refresh_history = [&]() {
      history_list->clear();
      if (!core->unlocked()) {
        history_list->addItem(QStringLiteral("(unlock vault to view encrypted history)"));
        return;
      }
      const auto q = search_input->text().toStdString();
      const auto rows = core->search_history(q, 100);
      for (const auto& r : rows) {
        const auto v = r.payload.view();
        std::string preview(reinterpret_cast<const char*>(v.data()),
                            std::min<std::size_t>(v.size(), 96));
        history_list->addItem(QString::fromStdString(
            "op=" + short_hex16(r.op) + " | " + preview));
      }
      if (rows.empty()) {
        history_list->addItem(QStringLiteral("(no matching encrypted history records)"));
      }
    };

    auto refresh = [&]() {
      cached_contacts.clear();
      if (!core->unlocked()) {
        acct_label->setText(QStringLiteral("Vault locked — metadata hidden"));
        lock_state->setText(QStringLiteral("State: LOCKED"));
        contacts_list->clear();
        contacts_list->addItem(QStringLiteral("(unlock vault to view encrypted contacts)"));
        devices_list->clear();
        devices_list->addItem(QStringLiteral("(unlock vault to view devices)"));
        approve_link_btn->setEnabled(false);
        rotate_dev_btn->setEnabled(false);
        outbox_label->setText(QStringLiteral("Opaque outbox: locked"));
        refresh_history();
        return;
      }
      const auto a = core->account();
      const bool is_root = core->has_root_authority();
      acct_label->setText(QString::fromStdString(
          "Account " + short_hex(a.account) + " / Device " + short_hex(a.device) + " (" +
          (is_root ? "root" : "linked") + ") — " + a.label));
      lock_state->setText(QStringLiteral("State: UNLOCKED (SLWK v2 Argon2id + SQLCipher v4)"));

      contacts_list->clear();
      cached_contacts = core->contacts();
      for (const auto& c : cached_contacts) {
        contacts_list->addItem(QString::fromStdString(
            c.label + " [" +
            (c.trust == sealed::client::Trust::locally_marked ? "local-verified" : "unverified") +
            "] " + short_hex(c.peer)));
      }
      if (cached_contacts.empty()) {
        contacts_list->addItem(QStringLiteral("(no local contacts)"));
      }

      devices_list->clear();
      for (const auto& d : core->devices()) {
        devices_list->addItem(QString::fromStdString(
            short_hex(d.device) + " [" +
            (d.role == sealed::client::DeviceRole::primary_root ? "root" : "linked") + "/" +
            (d.status == sealed::client::DeviceStatus::active ? "active" : "revoked") + "]" +
            (d.is_self ? " (this device)" : "") + " — " + d.label));
      }
      approve_link_btn->setEnabled(is_root);
      rotate_dev_btn->setEnabled(is_root);

      const auto pending = core->pending_outgoing();
      outbox_label->setText(QString::fromStdString(
          pending ? "Opaque outbox: pending durable entry" : "Opaque outbox: empty"));
      refresh_history();
    };

    QObject::connect(lock_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (core->unlocked()) {
          core->lock();
        } else {
          auto p = prompt_gui_passphrase(&window, QStringLiteral("Unlock Vault"),
                                         QStringLiteral("Enter account passphrase:"));
          core->unlock(p.view());
        }
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Vault Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(label_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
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
        QMessageBox::warning(&window, QStringLiteral("Account Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(add_contact_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        bool ok = false;
        QString peer_hex = QInputDialog::getText(&window, QStringLiteral("Add Contact"),
                                                 QStringLiteral("Peer ID (64 hex chars):"),
                                                 QLineEdit::Normal, QString(), &ok);
        if (!ok || peer_hex.isEmpty()) return;
        QString label = QInputDialog::getText(&window, QStringLiteral("Add Contact"),
                                              QStringLiteral("Contact display label:"),
                                              QLineEdit::Normal, QString(), &ok);
        if (!ok || label.isEmpty()) return;
        core->upsert_contact(parse_hex32(peer_hex.toStdString()), label.toStdString(),
                             sealed::client::Trust::unverified);
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Contact Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(verify_contact_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const int row = contacts_list->currentRow();
        if (row < 0 || static_cast<std::size_t>(row) >= cached_contacts.size()) return;
        const auto& c = cached_contacts[static_cast<std::size_t>(row)];
        const auto next_trust = (c.trust == sealed::client::Trust::locally_marked)
                                    ? sealed::client::Trust::unverified
                                    : sealed::client::Trust::locally_marked;
        core->upsert_contact(c.peer, c.label, next_trust);
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Contact Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(remove_contact_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const int row = contacts_list->currentRow();
        if (row < 0 || static_cast<std::size_t>(row) >= cached_contacts.size()) return;
        core->remove_contact(cached_contacts[static_cast<std::size_t>(row)].peer);
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Contact Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(search_btn, &QPushButton::clicked, &window, [&]() { refresh_history(); });
    QObject::connect(search_input, &QLineEdit::returnPressed, &window, [&]() { refresh_history(); });

    QObject::connect(export_backup_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString dest = QFileDialog::getSaveFileName(&window, QStringLiteral("Export Encrypted Backup Directory"));
        if (dest.isEmpty()) return;
        auto bp = prompt_gui_passphrase(&window, QStringLiteral("Backup Passphrase"),
                                        QStringLiteral("Choose a strong backup recovery passphrase:"));
        core->backup_history(std::filesystem::path{dest.toStdString()}, bp.view());
        QMessageBox::information(&window, QStringLiteral("Backup Exported"),
                                 QStringLiteral("History-only encrypted backup created (no active keys/sessions included)."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Backup Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(import_backup_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString src = QFileDialog::getExistingDirectory(&window, QStringLiteral("Select Encrypted Backup Directory"));
        if (src.isEmpty()) return;
        auto bp = prompt_gui_passphrase(&window, QStringLiteral("Import Backup"),
                                        QStringLiteral("Enter backup recovery passphrase:"));
        const auto n = core->import_offline_history(std::filesystem::path{src.toStdString()}, bp.view());
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("History Imported"),
            QString::fromStdString("Imported " + std::to_string(n) +
                                   " encrypted history records. All contact trust was reset to unverified."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Import Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(approve_link_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString req_path = QFileDialog::getOpenFileName(&window, QStringLiteral("Select Device-Link Request (SLRQ1)"));
        if (req_path.isEmpty()) return;
        QString cred_path = QFileDialog::getSaveFileName(&window, QStringLiteral("Save Signed Device Credential (SLCR1)"));
        if (cred_path.isEmpty()) return;
        const auto did = core->approve_device_link_request(
            std::filesystem::path{req_path.toStdString()},
            std::filesystem::path{cred_path.toStdString()});
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("Device Approved"),
            QString::fromStdString("Signed ML-DSA-65 credential for device " + short_hex(did) +
                                   " exported. Return it to the pending device to complete linking."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Linking Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(rotate_dev_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const auto next = core->rotate_device_key();
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("Device Key Rotated"),
            QString::fromStdString("Rotated local ML-DSA-65 device key to " + short_hex(next) +
                                   " and revoked previous device entry."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Rotation Error"), QString::fromUtf8(ex.what()));
      }
    });

    refresh();
    window.resize(680, 520);
    window.show();
    return app.exec();
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
}
