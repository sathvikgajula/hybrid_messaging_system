#include "sealed/client.hpp"
#include "sealed/platform.hpp"
#include "sealed/recovery.hpp"
#include "sealed/streaming_files.hpp"
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/preview_transport.hpp"
#include "sealed/services.hpp"
#endif
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
#include "preview_call.hpp"
#endif

#include <openssl/crypto.h>

#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QKeyEvent>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPixmap>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTextEdit>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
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

std::string full_hex(sealed::crypto::View v) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(v.size() * 2, '\0');
  for (std::size_t i = 0; i < v.size(); ++i) {
    out[2 * i] = alphabet[v[i] >> 4];
    out[2 * i + 1] = alphabet[v[i] & 15];
  }
  return out;
}

std::string short_hex(const std::array<sealed::crypto::Byte, 32>& id) {
  return full_hex(id).substr(0, 8);
}

std::string short_hex16(const sealed::storage::Id& id) { return full_hex(id).substr(0, 8); }

std::array<sealed::crypto::Byte, 32> parse_hex32(std::string_view hex) {
  if (hex.size() != 64) {
    throw std::runtime_error("ID/pin must be 64 hex characters (32 bytes)");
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

std::array<int, 3> find_three_shards(const std::filesystem::path& shards_dir) {
  std::array<int, 3> found{-1, -1, -1};
  int count = 0;
  for (int i = 0; i < 5 && count < 3; ++i) {
    if (std::filesystem::exists(shards_dir / ("shard-" + std::to_string(i) + ".bin"))) {
      found[static_cast<std::size_t>(count++)] = i;
    }
  }
  if (count < 3) {
    throw std::runtime_error("fewer than 3 surviving shards found");
  }
  return found;
}

sealed::streaming_files::ObjectKey read_key_file(const std::filesystem::path& p) {
  std::ifstream in(p);
  if (!in) throw std::runtime_error("cannot read key file");
  std::string line;
  std::getline(in, line);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
    line.pop_back();
  }
  auto arr = parse_hex32(line);
  OPENSSL_cleanse(line.data(), line.size());
  return arr;
}

void write_key_file(const std::filesystem::path& p, const sealed::streaming_files::ObjectKey& k) {
  int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) throw std::runtime_error("cannot create exclusive key file");
  std::string s = full_hex(k) + "\n";
  const ssize_t n = ::write(fd, s.data(), s.size());
  ::fsync(fd);
  ::close(fd);
  OPENSSL_cleanse(s.data(), s.size());
  if (n != 65) {
    ::unlink(p.c_str());
    throw std::runtime_error("short write on key file");
  }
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

// Private-preview automatic delivery: encrypted D2b wires are dropped into a local spool
// directory so Alice/Bob do not need manual Save/Open dialogs. Not a production mailbox.
std::filesystem::path preview_spool_root(const std::filesystem::path& vault_root) {
  if (const char* env = std::getenv("SEALED_PREVIEW_SPOOL"); env && *env) {
    return std::filesystem::path{env};
  }
  return vault_root.parent_path() / "sealed-preview-spool";
}

std::string device_hex64(const sealed::client::DeviceId& id) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(64, '0');
  for (std::size_t i = 0; i < 32; ++i) {
    out[2 * i] = alphabet[id[i] >> 4];
    out[2 * i + 1] = alphabet[id[i] & 15];
  }
  return out;
}

void write_spool_file(const std::filesystem::path& path, sealed::crypto::View bytes) {
  std::filesystem::create_directories(path.parent_path());
  sealed::platform::write_private_file_atomic(path, bytes);
}

sealed::crypto::Bytes read_entire_file(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    throw std::runtime_error("cannot read " + path.string());
  }
  return sealed::crypto::Bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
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

std::string humanize_vault_error(const std::exception& ex) {
  const std::string msg = ex.what();
  if (msg.find("GCM authentication failed") != std::string::npos) {
    return "Unable to unlock this account. Check the passphrase and try again.";
  }
  if (msg.find("keychain") != std::string::npos) {
    return "Unable to unlock this account from the system credential store.";
  }
  return msg;
}

constexpr const char* kKeychainService = "dev.sealed.preview";

QString sealed_theme_qss() {
  return QStringLiteral(
      "QWidget { background-color:#111B21; color:#E9EDEF; font-size:14px; }"
      "QLineEdit, QTextEdit, QSpinBox, QComboBox { background:#2A3942; border:1px solid #2A3942;"
      " border-radius:8px; padding:8px; color:#E9EDEF; selection-background-color:#00A884; }"
      "QPushButton { background:#202C33; border:1px solid #2A3942; border-radius:10px; padding:8px 14px; }"
      "QPushButton:hover { background:#2A3942; }"
      "QPushButton#primaryBtn { background:#00A884; color:#04261f; font-weight:600; border:0; }"
      "QPushButton#dangerBtn { background:#F15C6D; color:white; border:0; }"
      "QListWidget { background:#111B21; border:0; outline:0; }"
      "QListWidget::item { padding:10px 12px; border-radius:10px; margin:2px 4px; }"
      "QListWidget::item:selected { background:#2A3942; }"
      "QTabWidget::pane { border:0; }"
      "QTabBar::tab { background:#202C33; color:#8696A0; padding:10px 14px; border:0; }"
      "QTabBar::tab:selected { color:#E9EDEF; background:#111B21; }"
      "QLabel#muted { color:#8696A0; }"
      "QScrollBar:vertical { background:#111B21; width:10px; }"
      "QScrollBar::handle:vertical { background:#2A3942; border-radius:4px; }");
}

class ComposerEdit : public QTextEdit {
 public:
  explicit ComposerEdit(QWidget* parent = nullptr) : QTextEdit(parent) {
    setAcceptRichText(false);
    setPlaceholderText(QStringLiteral("Type a message"));
    setFixedHeight(64);
  }
  void set_send_action(std::function<void()> fn) { send_ = std::move(fn); }

 protected:
  void keyPressEvent(QKeyEvent* e) override {
    if (e->key() == Qt::Key_Return && !(e->modifiers() & Qt::ShiftModifier)) {
      if (send_) send_();
      e->accept();
      return;
    }
    QTextEdit::keyPressEvent(e);
  }

 private:
  std::function<void()> send_;
};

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
  app.setApplicationName(QStringLiteral("Sealed"));
  app.setOrganizationName(QStringLiteral("Sealed"));
  app.setStyleSheet(sealed_theme_qss());

  try {
    std::filesystem::path root = root_arg(argc, argv);
    if (root.empty() || root == ".") {
      root = sealed::platform::default_app_data_dir() / "default-account";
    }
    const bool exists = std::filesystem::exists(root / "keys" / "wrapped.bin");
    std::shared_ptr<sealed::client::Core> core;

    if (pass_stdin) {
      CleansedSecret pass = read_stdin_passphrase();
      const auto marker = sealed::client::Core::protection_marker(root);
      if (marker == "keychain-wrap-v2") {
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
        core = std::make_shared<sealed::client::Core>(
            sealed::client::Core::open_with_keychain(root, kKeychainService));
#else
        throw std::runtime_error("Keychain account requires macOS Keychain support");
#endif
      } else {
        core = std::make_shared<sealed::client::Core>(
            sealed::client::Core::open_with_passphrase(root, pass.view()));
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
        try {
          core->migrate_passphrase_wrap_to_keychain(pass.view(), kKeychainService);
        } catch (...) {
        }
#endif
      }
    } else if (exists) {
      const auto marker = sealed::client::Core::protection_marker(root);
      if (marker == "keychain-wrap-v2") {
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
        core = std::make_shared<sealed::client::Core>(
            sealed::client::Core::open_with_keychain(root, kKeychainService));
#else
        throw std::runtime_error("Keychain account requires macOS Keychain support");
#endif
      } else {
        CleansedSecret pass = prompt_gui_passphrase(
            nullptr, QStringLiteral("Unlock Sealed"),
            QStringLiteral("Enter the passphrase for this existing account:"));
        core = std::make_shared<sealed::client::Core>(
            sealed::client::Core::open_with_passphrase(root, pass.view()));
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
        const auto mig = QMessageBox::question(
            nullptr, QStringLiteral("Sealed"),
            QStringLiteral("Enable passwordless unlock on this Mac using Keychain?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes);
        if (mig == QMessageBox::Yes) {
          try {
            core->migrate_passphrase_wrap_to_keychain(pass.view(), kKeychainService);
          } catch (const std::exception& ex) {
            QMessageBox::warning(nullptr, QStringLiteral("Migration"),
                                 QString::fromStdString(humanize_vault_error(ex)));
          }
        }
#endif
      }
    } else {
      QDialog welcome;
      welcome.setWindowTitle(QStringLiteral("Welcome to Sealed"));
      auto* lay = new QVBoxLayout(&welcome);
      auto* brand = new QLabel(QStringLiteral("Sealed"));
      brand->setStyleSheet(QStringLiteral("font-size:32px;font-weight:700;color:#E9EDEF;"));
      auto* sub = new QLabel(QStringLiteral("Choose a username to create your private account."));
      sub->setObjectName(QStringLiteral("muted"));
      sub->setWordWrap(true);
      auto* user = new QLineEdit();
      user->setPlaceholderText(QStringLiteral("username"));
      auto* create = new QPushButton(QStringLiteral("Create account"));
      create->setObjectName(QStringLiteral("primaryBtn"));
      auto* err = new QLabel();
      err->setStyleSheet(QStringLiteral("color:#F15C6D;"));
      lay->addWidget(brand);
      lay->addWidget(sub);
      lay->addWidget(user);
      lay->addWidget(create);
      lay->addWidget(err);
      welcome.resize(420, 260);
      QObject::connect(create, &QPushButton::clicked, &welcome, [&]() {
        try {
          const auto handle = sealed::recovery::normalize_handle(user->text().trimmed().toStdString());
          const std::string label = "@" + handle;
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
          core = std::make_shared<sealed::client::Core>(
              sealed::client::Core::create_with_keychain(root, label, kKeychainService));
#else
          throw std::runtime_error(
              "Passwordless accounts require macOS Keychain in this preview build.");
#endif
          // Local username index for preview discovery (not an unauthenticated remote directory).
          if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
            const auto idx = std::filesystem::path(ph) / "username-index";
            std::filesystem::create_directories(idx);
            std::ofstream out(idx / handle, std::ios::trunc);
            out << sealed::client::Core::protection_marker(root) << '\n';
            // device id filled after create below via reopen path — write root path for lookup
            out << root.string() << '\n';
          }
          welcome.accept();
        } catch (const std::exception& ex) {
          err->setText(QString::fromStdString(humanize_vault_error(ex)));
        }
      });
      if (welcome.exec() != QDialog::Accepted || !core) {
        return 0;
      }
    }

    if (!core) {
      throw std::runtime_error("Unable to open Sealed account");
    }

    // Register username → vault path for local preview discovery.
    if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
      try {
        auto handle = core->account().label;
        if (!handle.empty() && handle[0] == '@') handle.erase(0, 1);
        if (!handle.empty()) {
          const auto idx = std::filesystem::path(ph) / "username-index";
          std::filesystem::create_directories(idx);
          std::ofstream out(idx / handle, std::ios::trunc);
          out << device_hex64(core->account().device) << '\n';
          out << root.string() << '\n';
          const auto vk_path = std::filesystem::path(ph) / (handle + ".vk");
          (void)core->export_root_verify_key();  // ensure keys available
          // export via writing bytes
          auto vk = core->export_root_verify_key();
          std::ofstream vkout(vk_path, std::ios::binary | std::ios::trunc);
          vkout.write(reinterpret_cast<const char*>(vk.data()),
                      static_cast<std::streamsize>(vk.size()));
          out << vk_path.string() << '\n';
        }
      } catch (...) {
      }
    }

    const auto account = core->account();
    const auto status = core->status();

    if (smoke) {
      CleansedSecret smoke_pass;
      smoke_pass.value = "smoke-passphrase-not-for-production";
      // 1. Contacts & device-link request/approval + revocation.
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
          pend_root, smoke_pass.view(), req_path, "smoke-linked", 300);
      const auto linked_did = core->approve_device_link_request(req_path, cred_path);
      pending.complete_device_link(cred_path);
      if (!pending.linked_from_credential() || pending.has_root_authority()) {
        throw std::runtime_error("desktop smoke linked device check failed");
      }
      (void)core->revoke_device(linked_did);

      // 2. Encrypted privacy settings & controlled-network endpoint config in active.db.
      sealed::client::PrivacySettings ps{21, 10, true, true};
      core->set_privacy_settings(ps);
      sealed::client::NetworkEndpoint ep{
          "mailbox", 18443, 18444, "/tmp/dev-ca.pem",
          "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"};
      core->upsert_network_endpoint(ep);

      // 3. Streaming encrypted file seal -> drop 2 shards -> repair -> open + NoClobber check.
      const auto fdir = root.parent_path() / (root.filename().string() + "-smoke-files");
      std::filesystem::remove_all(fdir, ec);
      std::filesystem::create_directories(fdir);
      const auto in_p = fdir / "sample.bin";
      {
        std::ofstream f(in_p, std::ios::binary | std::ios::trunc);
        std::string body(65536, 'Q');
        f.write(body.data(), static_cast<std::streamsize>(body.size()));
      }
      const auto oid = sealed::streaming_files::fresh_object_id();
      const auto okey = sealed::streaming_files::fresh_object_key();
      const auto obj_dir = fdir / "obj";
      const auto manifest = sealed::streaming_files::seal_and_shard(obj_dir, oid, okey, in_p);
      std::filesystem::remove(obj_dir / "shards" / "shard-0.bin");
      std::filesystem::remove(obj_dir / "shards" / "shard-3.bin");
      const std::array<int, 3> repair_src{1, 2, 4};
      const std::array<int, 3> open_src{0, 3, 4};
      sealed::streaming_files::repair_missing_shards(obj_dir / "shards", obj_dir / "manifest.bin",
                                                     okey, repair_src);
      const auto out_p = fdir / "recovered.bin";
      (void)sealed::streaming_files::reconstruct_and_open(
          obj_dir / "shards", obj_dir / "manifest.bin", okey, open_src, out_p);
      bool noclobber_blocked = false;
      try {
        (void)sealed::streaming_files::reconstruct_and_open(
            obj_dir / "shards", obj_dir / "manifest.bin", okey, open_src, out_p);
      } catch (...) {
        noclobber_blocked = true;
      }
      if (!noclobber_blocked || manifest.plaintext_size != 65536) {
        throw std::runtime_error("desktop smoke streaming-files check failed");
      }

      std::filesystem::remove(req_path, ec);
      std::filesystem::remove(cred_path, ec);
      std::filesystem::remove_all(pend_root, ec);
      std::filesystem::remove_all(fdir, ec);

      // 4. Lock/unlock boundary verifies private settings & endpoints remain inaccessible while locked.
      core->lock();
      bool locked_refused = false;
      try {
        (void)core->privacy_settings();
      } catch (const sealed::platform::LockedError&) {
        locked_refused = true;
      }
      if (!locked_refused) {
        throw std::runtime_error("locked privacy_settings unexpectedly succeeded");
      }
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
      core->unlock_with_keychain(kKeychainService);
#else
      throw std::runtime_error("smoke unlock requires keychain support");
#endif
      const auto reloaded_ps = core->privacy_settings();
      const auto reloaded_eps = core->network_endpoints();
      if (reloaded_ps.retention_days != 21 || reloaded_eps.size() != 1 ||
          reloaded_eps[0].role != "mailbox") {
        throw std::runtime_error("desktop smoke encrypted settings reload failed");
      }
      std::cout << "desktop-smoke-ok account=" << short_hex(account.account)
                << " device=" << short_hex(account.device)
                << " direct=" << sealed::client::availability_name(status.direct_session)
                << " group=" << sealed::client::availability_name(status.group_mls)
                << " retention=" << reloaded_ps.retention_days
                << " unlocked=" << (core->unlocked() ? "yes" : "no") << '\n';
      return 0;
    }

    QWidget window;
    window.setWindowTitle(QStringLiteral("Sealed"));
    auto* root_layout = new QVBoxLayout(&window);
    root_layout->setContentsMargins(0, 0, 0, 0);
    root_layout->setSpacing(0);

    auto* header_row = new QHBoxLayout();
    header_row->setContentsMargins(16, 12, 16, 8);
    auto* title = new QLabel(QStringLiteral("Sealed"));
    title->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; letter-spacing:-0.5px;"));
    auto* preview_note = new QLabel(QStringLiteral("Private preview · unaudited"));
    preview_note->setObjectName(QStringLiteral("muted"));
    auto* lock_btn = new QPushButton(QStringLiteral("Lock"));
    auto* label_btn = new QPushButton(QStringLiteral("Profile"));
    header_row->addWidget(title);
    header_row->addWidget(preview_note);
    header_row->addStretch();
    header_row->addWidget(label_btn);
    header_row->addWidget(lock_btn);
    root_layout->addLayout(header_row);

    auto* acct_label = new QLabel();
    acct_label->setObjectName(QStringLiteral("muted"));
    acct_label->setContentsMargins(16, 0, 16, 0);
    auto* lock_state = new QLabel();
    lock_state->setVisible(false);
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
    // Added after Messenger tab below.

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
    tabs->addTab(history_tab, QStringLiteral("Settings · History"));

    // --- Tab 3: Devices & ML-DSA Linking ---
    auto* devices_tab = new QWidget();
    auto* devices_layout = new QVBoxLayout(devices_tab);
    auto* devices_list = new QListWidget();
    auto* dev_btns = new QHBoxLayout();
    auto* approve_link_btn = new QPushButton(QStringLiteral("Approve Link Request"));
    auto* rotate_dev_btn = new QPushButton(QStringLiteral("Rotate Device Key"));
    auto* revoke_dev_btn = new QPushButton(QStringLiteral("Revoke Selected Device"));
    dev_btns->addWidget(approve_link_btn);
    dev_btns->addWidget(rotate_dev_btn);
    dev_btns->addWidget(revoke_dev_btn);
    devices_layout->addWidget(devices_list);
    devices_layout->addLayout(dev_btns);
    tabs->addTab(devices_tab, QStringLiteral("Settings · Devices"));

    // --- Tab 4: Encrypted Files (Tink AES256_GCM_HKDF_1MB + 3-of-5 RS) ---
    auto* files_tab = new QWidget();
    auto* files_layout = new QVBoxLayout(files_tab);
    auto* files_info = new QLabel(QStringLiteral(
        "Bounded-memory Tink AES256_GCM_HKDF_1MB streaming encryption + 3-of-5 striped Reed-Solomon "
        "(hard 4 GiB cap, NoClobber destination protection by default)."));
    files_info->setWordWrap(true);
    auto* file_progress = new QProgressBar();
    file_progress->setRange(0, 100);
    file_progress->setValue(0);
    auto* file_status = new QLabel(QStringLiteral("Ready."));
    auto* file_btns = new QHBoxLayout();
    auto* seal_file_btn = new QPushButton(QStringLiteral("Seal & 3-of-5 Shard File..."));
    auto* open_file_btn = new QPushButton(QStringLiteral("Open & Verify Shards..."));
    auto* repair_file_btn = new QPushButton(QStringLiteral("Repair Missing Shards..."));
    auto* cancel_file_btn = new QPushButton(QStringLiteral("Cancel"));
    cancel_file_btn->setEnabled(false);
    file_btns->addWidget(seal_file_btn);
    file_btns->addWidget(open_file_btn);
    file_btns->addWidget(repair_file_btn);
    file_btns->addWidget(cancel_file_btn);
    files_layout->addWidget(files_info);
    files_layout->addLayout(file_btns);
    files_layout->addWidget(file_progress);
    files_layout->addWidget(file_status);
    files_layout->addStretch();
    tabs->addTab(files_tab, QStringLiteral("Settings · Files"));

    // --- Tab 5: Privacy & Controlled Network (encrypted SQLCipher active.db) ---
    auto* privacy_tab = new QWidget();
    auto* privacy_layout = new QVBoxLayout(privacy_tab);
    auto* form = new QFormLayout();
    auto* retention_spin = new QSpinBox();
    retention_spin->setRange(1, 30);
    auto* autolock_spin = new QSpinBox();
    autolock_spin->setRange(1, 1440);
    auto* hide_prev_cb = new QCheckBox(QStringLiteral("Hide previews when vault is locked"));
    auto* noclobber_cb = new QCheckBox(QStringLiteral("Refuse overwriting existing files (NoClobber)"));
    form->addRow(QStringLiteral("Retention (days, 1-30):"), retention_spin);
    form->addRow(QStringLiteral("Auto-lock timeout (minutes):"), autolock_spin);
    form->addRow(QString(), hide_prev_cb);
    form->addRow(QString(), noclobber_cb);
    auto* save_privacy_btn = new QPushButton(QStringLiteral("Save Encrypted Privacy Settings"));
    privacy_layout->addLayout(form);
    privacy_layout->addWidget(save_privacy_btn);

    privacy_layout->addWidget(new QLabel(QStringLiteral(
        "Controlled-Dev Loopback Services (127.0.0.1 + mandatory SPKI pin):")));
    auto* net_list = new QListWidget();
    auto* net_btns = new QHBoxLayout();
    auto* add_net_btn = new QPushButton(QStringLiteral("Configure Endpoint..."));
    auto* rm_net_btn = new QPushButton(QStringLiteral("Remove Endpoint"));
    auto* health_net_btn = new QPushButton(QStringLiteral("Pure-PQ Health Check"));
    net_btns->addWidget(add_net_btn);
    net_btns->addWidget(rm_net_btn);
    net_btns->addWidget(health_net_btn);
    privacy_layout->addWidget(net_list);
    privacy_layout->addLayout(net_btns);
    tabs->addTab(privacy_tab, QStringLiteral("Settings · Privacy"));

    // --- Tab 6: Protocol Gates & Status ---
    auto* status_tab = new QWidget();
    auto* status_layout = new QVBoxLayout(status_tab);
    auto* outbox_label = new QLabel();
    auto add_wrapped = [&](const std::string& text) {
      auto* l = new QLabel(QString::fromStdString(text));
      l->setWordWrap(true);
      status_layout->addWidget(l);
    };
    add_wrapped("Direct messaging: " + sealed::client::availability_name(status.direct_session) +
                " — " + status.direct_reason);
    add_wrapped("Group MLS: " + sealed::client::availability_name(status.group_mls) + " — " +
                status.group_reason);
    add_wrapped("Transport: " + sealed::client::availability_name(status.transport) + " — " +
                status.transport_reason);
    add_wrapped("Mailbox: " + sealed::client::availability_name(status.mailbox) + " — " +
                status.mailbox_reason);
    add_wrapped("Files: " + sealed::client::availability_name(status.files) + " — " +
                status.files_reason);
    status_layout->addWidget(outbox_label);
    auto* send_disabled_btn =
        new QPushButton(QStringLiteral("Send Message (Disabled: Gates D & G Closed)"));
    send_disabled_btn->setEnabled(false);
    status_layout->addWidget(send_disabled_btn);
    status_layout->addStretch();
    tabs->addTab(status_tab, QStringLiteral("Settings · Advanced"));

    // --- Chats (primary) ---
    auto* dm_tab = new QWidget();
    auto* dm_layout = new QVBoxLayout(dm_tab);
    dm_layout->setContentsMargins(12, 8, 12, 12);
    auto* dm_peer_combo = new QComboBox();
    dm_peer_combo->setEditable(false);
    auto* dm_peer_edit = new QLineEdit();
    dm_peer_edit->setPlaceholderText(QStringLiteral("Find @username or paste peer id"));
    auto* dm_top_row = new QHBoxLayout();
    auto* dm_export_pk_btn = new QPushButton(QStringLiteral("Publish Identity"));
    dm_export_pk_btn->setVisible(false);
    auto* dm_safety_btn = new QPushButton(QStringLiteral("Safety Number"));
    auto* dm_recv_btn = new QPushButton(QStringLiteral("Import Wire File..."));
    dm_recv_btn->setVisible(false);
    auto* dm_audio_btn = new QPushButton(QStringLiteral("Audio"));
    auto* dm_video_btn = new QPushButton(QStringLiteral("Video"));
    auto* dm_mute_btn = new QPushButton(QStringLiteral("Mute"));
    auto* dm_end_btn = new QPushButton(QStringLiteral("End"));
    dm_end_btn->setObjectName(QStringLiteral("dangerBtn"));
    auto* dm_accept_btn = new QPushButton(QStringLiteral("Accept"));
    dm_accept_btn->setObjectName(QStringLiteral("primaryBtn"));
    auto* dm_reject_btn = new QPushButton(QStringLiteral("Decline"));
    dm_top_row->addWidget(dm_peer_combo, 1);
    dm_top_row->addWidget(dm_peer_edit, 1);
    dm_top_row->addWidget(dm_audio_btn);
    dm_top_row->addWidget(dm_video_btn);
    dm_top_row->addWidget(dm_safety_btn);
    dm_top_row->addWidget(dm_export_pk_btn);
    dm_top_row->addWidget(dm_recv_btn);
    dm_layout->addLayout(dm_top_row);
    auto* dm_timeline = new QListWidget();
    dm_timeline->setSpacing(6);
    dm_layout->addWidget(dm_timeline, 1);
    auto* dm_compose_row = new QHBoxLayout();
    auto* dm_msg_edit = new ComposerEdit();
    auto* dm_send_btn = new QPushButton(QStringLiteral("Send"));
    dm_send_btn->setObjectName(QStringLiteral("primaryBtn"));
    dm_compose_row->addWidget(dm_msg_edit, 1);
    dm_compose_row->addWidget(dm_send_btn);
    dm_layout->addLayout(dm_compose_row);
    auto* dm_call_row = new QHBoxLayout();
    dm_call_row->addWidget(dm_accept_btn);
    dm_call_row->addWidget(dm_reject_btn);
    dm_call_row->addWidget(dm_mute_btn);
    dm_call_row->addWidget(dm_end_btn);
    dm_layout->addLayout(dm_call_row);
    auto* dm_remote_video = new QLabel();
    dm_remote_video->setMinimumHeight(180);
    dm_remote_video->setAlignment(Qt::AlignCenter);
    dm_remote_video->setStyleSheet(QStringLiteral("background:#0B141A;color:#8696A0;border-radius:12px;"));
    dm_remote_video->setVisible(false);
    dm_layout->addWidget(dm_remote_video);
    dm_accept_btn->setEnabled(false);
    dm_reject_btn->setEnabled(false);
    dm_mute_btn->setEnabled(false);
    dm_end_btn->setEnabled(false);
#if !defined(SEALED_HAVE_MEDIA_CALL) || !defined(SEALED_HAVE_QT_MULTIMEDIA)
    dm_audio_btn->setEnabled(false);
    dm_video_btn->setEnabled(false);
    dm_video_btn->setToolTip(QStringLiteral("Video requires media+Qt Multimedia build flags"));
#endif
    auto* dm_spool_status = new QLabel(QStringLiteral("Transport: (initializing)"));
    dm_spool_status->setWordWrap(true);
    dm_layout->addWidget(dm_spool_status);
    tabs->insertTab(0, dm_tab, QStringLiteral("Chats"));
    tabs->insertTab(1, contacts_tab, QStringLiteral("Contacts"));
    tabs->setCurrentWidget(dm_tab);

    const auto spool_root = preview_spool_root(root);
    const auto self_hex = device_hex64(account.device);
    std::filesystem::create_directories(spool_root / self_hex / "inbox");
    std::filesystem::create_directories(spool_root / self_hex / "processed");
    dm_spool_status->setText(
        QStringLiteral("Transport initializing… device %1")
            .arg(QString::fromStdString(self_hex.substr(0, 16) + "...")));

    std::vector<sealed::client::Contact> cached_contacts;
    std::vector<sealed::client::DeviceInfo> cached_devices;
    std::vector<sealed::client::NetworkEndpoint> cached_endpoints;
    std::atomic<bool> file_cancel{false};
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    sealed::preview_call::AudioCallSession* active_call = nullptr;
    std::optional<sealed::preview_call::CallSignal> pending_offer;
#endif
    const char* transport_env = std::getenv("SEALED_PREVIEW_TRANSPORT");
    const char* spool_env = std::getenv("SEALED_PREVIEW_ALLOW_SPOOL");
    // Default: mailbox when configured. Spool only if explicitly allowed (or mailbox missing).
    const bool prefer_mailbox =
        transport_env == nullptr || std::string_view{transport_env} == "mailbox" ||
        std::string_view{transport_env ? transport_env : ""} == "mailbox-only";
    const bool allow_spool =
        spool_env == nullptr ? false : (std::string_view{spool_env} == "1" ||
                                        std::string_view{spool_env} == "true");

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
        history_list->addItem(
            QString::fromStdString("op=" + short_hex16(r.op) + " | " + preview));
      }
      if (rows.empty()) {
        history_list->addItem(QStringLiteral("(no matching encrypted history records)"));
      }
    };

    auto refresh = [&]() {
      cached_contacts.clear();
      cached_devices.clear();
      cached_endpoints.clear();
      if (!core->unlocked()) {
        acct_label->setText(QStringLiteral("Vault locked — metadata hidden"));
        lock_state->setText(QStringLiteral("State: LOCKED"));
        contacts_list->clear();
        contacts_list->addItem(QStringLiteral("(unlock vault to view encrypted contacts)"));
        devices_list->clear();
        devices_list->addItem(QStringLiteral("(unlock vault to view devices)"));
        net_list->clear();
        net_list->addItem(QStringLiteral("(unlock vault to view encrypted network endpoints)"));
        approve_link_btn->setEnabled(false);
        rotate_dev_btn->setEnabled(false);
        revoke_dev_btn->setEnabled(false);
        save_privacy_btn->setEnabled(false);
        add_net_btn->setEnabled(false);
        rm_net_btn->setEnabled(false);
        health_net_btn->setEnabled(false);
        outbox_label->setText(QStringLiteral("Opaque outbox: locked"));
        refresh_history();
        return;
      }
      const auto a = core->account();
      const bool is_root = core->has_root_authority();
      acct_label->setText(QString::fromStdString(
          "Account " + short_hex(a.account) + " / Device " + short_hex(a.device) + " (" +
          (is_root ? "root" : "linked") + ") — " + a.label));
      lock_state->setText(QStringLiteral("State: UNLOCKED (SLWK v2 Argon2id + SQLCipher v6)"));

      contacts_list->clear();
      cached_contacts = core->contacts();
      const QString prev_peer = dm_peer_combo->currentData().toString();
      dm_peer_combo->clear();
      for (const auto& c : cached_contacts) {
        contacts_list->addItem(QString::fromStdString(
            c.label + " [" +
            (c.trust == sealed::client::Trust::locally_marked ? "local-verified" : "unverified") +
            "] " + short_hex(c.peer)));
        dm_peer_combo->addItem(QString::fromStdString(c.label + " (" + short_hex(c.peer) + ")"),
                               QString::fromStdString(device_hex64(c.peer)));
      }
      if (cached_contacts.empty()) {
        contacts_list->addItem(QStringLiteral("(no local contacts)"));
      } else {
        int idx = dm_peer_combo->findData(prev_peer);
        dm_peer_combo->setCurrentIndex(idx >= 0 ? idx : 0);
        if (dm_peer_edit->text().trimmed().isEmpty()) {
          dm_peer_edit->setText(dm_peer_combo->currentData().toString());
        }
      }

      devices_list->clear();
      cached_devices = core->devices();
      for (const auto& d : cached_devices) {
        devices_list->addItem(QString::fromStdString(
            short_hex(d.device) + " [" +
            (d.role == sealed::client::DeviceRole::primary_root ? "root" : "linked") + "/" +
            (d.status == sealed::client::DeviceStatus::active ? "active" : "revoked") + "]" +
            (d.is_self ? " (this device)" : "") + " — " + d.label));
      }
      approve_link_btn->setEnabled(is_root);
      rotate_dev_btn->setEnabled(is_root);
      revoke_dev_btn->setEnabled(is_root);

      const auto ps = core->privacy_settings();
      retention_spin->setValue(static_cast<int>(ps.retention_days));
      autolock_spin->setValue(static_cast<int>(ps.auto_lock_minutes));
      hide_prev_cb->setChecked(ps.hide_previews_when_locked);
      noclobber_cb->setChecked(ps.no_clobber_downloads);
      save_privacy_btn->setEnabled(true);

      net_list->clear();
      cached_endpoints = core->network_endpoints();
      for (const auto& ep : cached_endpoints) {
        net_list->addItem(QString::fromStdString(
            ep.role + " | 127.0.0.1 h2=" + std::to_string(ep.h2_port) +
            " h3=" + std::to_string(ep.h3_port) + " | spki=" + ep.spki_pin_hex.substr(0, 12) +
            "..."));
      }
      if (cached_endpoints.empty()) {
        net_list->addItem(QStringLiteral("(no controlled-dev loopback endpoints configured)"));
      }
      add_net_btn->setEnabled(true);
      rm_net_btn->setEnabled(!cached_endpoints.empty());
      health_net_btn->setEnabled(!cached_endpoints.empty());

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
        QMessageBox::warning(&window, QStringLiteral("Vault Error"),
                             QString::fromStdString(humanize_vault_error(ex)));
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
        QMessageBox::warning(&window, QStringLiteral("Account Error"),
                             QString::fromUtf8(ex.what()));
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
        QMessageBox::warning(&window, QStringLiteral("Contact Error"),
                             QString::fromUtf8(ex.what()));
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
        QMessageBox::warning(&window, QStringLiteral("Contact Error"),
                             QString::fromUtf8(ex.what()));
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
        QMessageBox::warning(&window, QStringLiteral("Contact Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(search_btn, &QPushButton::clicked, &window, [&]() { refresh_history(); });
    QObject::connect(search_input, &QLineEdit::returnPressed, &window,
                     [&]() { refresh_history(); });

    QObject::connect(export_backup_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString dest =
            QFileDialog::getSaveFileName(&window, QStringLiteral("Export Encrypted Backup Directory"));
        if (dest.isEmpty()) return;
        auto bp = prompt_gui_passphrase(&window, QStringLiteral("Backup Passphrase"),
                                        QStringLiteral("Choose a strong backup recovery passphrase:"));
        core->backup_history(std::filesystem::path{dest.toStdString()}, bp.view());
        QMessageBox::information(
            &window, QStringLiteral("Backup Exported"),
            QStringLiteral("History-only encrypted backup created (no active keys/sessions included)."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Backup Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(import_backup_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString src = QFileDialog::getExistingDirectory(
            &window, QStringLiteral("Select Encrypted Backup Directory"));
        if (src.isEmpty()) return;
        auto bp = prompt_gui_passphrase(&window, QStringLiteral("Import Backup"),
                                        QStringLiteral("Enter backup recovery passphrase:"));
        const auto n =
            core->import_offline_history(std::filesystem::path{src.toStdString()}, bp.view());
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("History Imported"),
            QString::fromStdString("Imported " + std::to_string(n) +
                                   " encrypted history records. All contact trust reset to unverified."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Import Error"), QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(approve_link_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString req_path = QFileDialog::getOpenFileName(
            &window, QStringLiteral("Select Device-Link Request (SLRQ1)"));
        if (req_path.isEmpty()) return;
        QString cred_path = QFileDialog::getSaveFileName(
            &window, QStringLiteral("Save Signed Device Credential (SLCR1)"));
        if (cred_path.isEmpty()) return;
        const auto did = core->approve_device_link_request(
            std::filesystem::path{req_path.toStdString()},
            std::filesystem::path{cred_path.toStdString()});
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("Device Approved"),
            QString::fromStdString("Signed ML-DSA-65 credential for device " + short_hex(did) +
                                   " exported."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Linking Error"),
                             QString::fromUtf8(ex.what()));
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
                                   " and revoked previous entry."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Rotation Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(revoke_dev_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const int row = devices_list->currentRow();
        if (row < 0 || static_cast<std::size_t>(row) >= cached_devices.size()) return;
        const auto& d = cached_devices[static_cast<std::size_t>(row)];
        QString rev_out = QFileDialog::getSaveFileName(
            &window, QStringLiteral("Optional: Export SLRV1 Revocation Certificate"));
        (void)core->revoke_device(
            d.device, rev_out.isEmpty() ? std::filesystem::path{} : std::filesystem::path{rev_out.toStdString()});
        refresh();
        QMessageBox::information(
            &window, QStringLiteral("Device Revoked"),
            QString::fromStdString("Revoked device " + short_hex(d.device) + " with root-signed SLRV1."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Revocation Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    // Encrypted Files actions
    QObject::connect(cancel_file_btn, &QPushButton::clicked, &window,
                     [&]() { file_cancel.store(true); });

    QObject::connect(seal_file_btn, &QPushButton::clicked, &window, [&]() {
      try {
        QString in_file =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select File to Seal (<= 4 GiB)"));
        if (in_file.isEmpty()) return;
        QString out_dir =
            QFileDialog::getSaveFileName(&window, QStringLiteral("Output Encrypted Object Directory"));
        if (out_dir.isEmpty()) return;
        QString key_out =
            QFileDialog::getSaveFileName(&window, QStringLiteral("Save 256-bit Object Key (0600)"));
        if (key_out.isEmpty()) return;

        file_cancel.store(false);
        cancel_file_btn->setEnabled(true);
        file_progress->setValue(15);
        file_status->setText(QStringLiteral("Sealing & sharding (Tink AES256_GCM_HKDF_1MB + 3-of-5 RS)..."));
        QApplication::processEvents();
        if (file_cancel.load()) {
          file_status->setText(QStringLiteral("Cancelled before encryption."));
          cancel_file_btn->setEnabled(false);
          return;
        }
        const auto oid = sealed::streaming_files::fresh_object_id();
        const auto okey = sealed::streaming_files::fresh_object_key();
        const auto m = sealed::streaming_files::seal_and_shard(
            std::filesystem::path{out_dir.toStdString()}, oid, okey,
            std::filesystem::path{in_file.toStdString()});
        write_key_file(std::filesystem::path{key_out.toStdString()}, okey);
        const auto amp = sealed::streaming_files::compute_amplification(m);
        file_progress->setValue(100);
        cancel_file_btn->setEnabled(false);
        file_status->setText(QString::fromStdString(
            "Sealed " + std::to_string(m.plaintext_size) + " B into 5 shards (" +
            std::to_string(amp.total_shard_bytes) + " B total) | SHA-256=" +
            full_hex(m.plaintext_sha256).substr(0, 16) + "..."));
      } catch (const std::exception& ex) {
        cancel_file_btn->setEnabled(false);
        file_progress->setValue(0);
        QMessageBox::warning(&window, QStringLiteral("File Seal Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(open_file_btn, &QPushButton::clicked, &window, [&]() {
      try {
        QString shards_dir =
            QFileDialog::getExistingDirectory(&window, QStringLiteral("Select Shards Directory"));
        if (shards_dir.isEmpty()) return;
        QString manifest_p =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select manifest.bin"));
        if (manifest_p.isEmpty()) return;
        QString key_p =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select 256-bit Key File"));
        if (key_p.isEmpty()) return;
        QString dest_p =
            QFileDialog::getSaveFileName(&window, QStringLiteral("Save Verified Plaintext File"));
        if (dest_p.isEmpty()) return;

        file_progress->setValue(25);
        QApplication::processEvents();
        const auto okey = read_key_file(std::filesystem::path{key_p.toStdString()});
        const auto surv = find_three_shards(std::filesystem::path{shards_dir.toStdString()});
        sealed::streaming_files::StreamOptions opts{};
        const bool no_clobber = core->unlocked() ? core->privacy_settings().no_clobber_downloads : true;
        opts.publish_policy = no_clobber
                                  ? sealed::streaming_files::PublishPolicy::NoClobber
                                  : sealed::streaming_files::PublishPolicy::OverwriteAuthorized;
        const auto m = sealed::streaming_files::reconstruct_and_open(
            std::filesystem::path{shards_dir.toStdString()},
            std::filesystem::path{manifest_p.toStdString()}, okey, surv,
            std::filesystem::path{dest_p.toStdString()}, opts);
        file_progress->setValue(100);
        file_status->setText(QString::fromStdString(
            "Verified & opened " + std::to_string(m.plaintext_size) + " B | SHA-256=" +
            full_hex(m.plaintext_sha256).substr(0, 16) + "..."));
      } catch (const std::exception& ex) {
        file_progress->setValue(0);
        QMessageBox::warning(&window, QStringLiteral("File Open Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(repair_file_btn, &QPushButton::clicked, &window, [&]() {
      try {
        QString shards_dir =
            QFileDialog::getExistingDirectory(&window, QStringLiteral("Select Shards Directory"));
        if (shards_dir.isEmpty()) return;
        QString manifest_p =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select manifest.bin"));
        if (manifest_p.isEmpty()) return;
        QString key_p =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select 256-bit Key File"));
        if (key_p.isEmpty()) return;

        file_progress->setValue(30);
        QApplication::processEvents();
        const auto okey = read_key_file(std::filesystem::path{key_p.toStdString()});
        const auto surv = find_three_shards(std::filesystem::path{shards_dir.toStdString()});
        sealed::streaming_files::repair_missing_shards(
            std::filesystem::path{shards_dir.toStdString()},
            std::filesystem::path{manifest_p.toStdString()}, okey, surv);
        file_progress->setValue(100);
        file_status->setText(QStringLiteral("Repaired all missing shards and verified manifest digests."));
      } catch (const std::exception& ex) {
        file_progress->setValue(0);
        QMessageBox::warning(&window, QStringLiteral("Shard Repair Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    auto selected_peer = [&]() -> sealed::client::DeviceId {
      QString hex = dm_peer_combo->currentData().toString();
      if (hex.size() != 64) {
        hex = dm_peer_edit->text().trimmed();
      }
      if (hex.size() != 64) {
        throw std::runtime_error("Select a contact (or paste a 64-hex peer id)");
      }
      dm_peer_edit->setText(hex);
      return parse_hex32(hex.toStdString());
    };

    auto refresh_dm_timeline = [&](const sealed::client::DeviceId& peer) {
      dm_timeline->clear();
      for (const auto& m : core->d2b_conversation_messages(peer)) {
        auto v = m.body.view();
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
        if (sealed::preview_call::decode_signal(v)) {
          dm_timeline->addItem(QStringLiteral("[CALL SIGNAL]"));
          continue;
        }
#endif
        std::string body(reinterpret_cast<const char*>(v.data()), v.size());
        const bool out = m.direction == sealed::client::DirectMessageDirection::outgoing;
        auto* item = new QListWidgetItem(QString::fromStdString(body));
        item->setTextAlignment(out ? Qt::AlignRight : Qt::AlignLeft);
        item->setBackground(out ? QColor(QStringLiteral("#005C4B")) : QColor(QStringLiteral("#202C33")));
        item->setForeground(QColor(QStringLiteral("#E9EDEF")));
        dm_timeline->addItem(item);
      }
      dm_timeline->scrollToBottom();
    };

    auto mailbox_endpoint = [&]() -> std::optional<sealed::client::NetworkEndpoint> {
      for (const auto& ep : core->network_endpoints()) {
        if (ep.role == "mailbox" && ep.h2_port != 0) {
          return ep;
        }
      }
      return std::nullopt;
    };

    auto deliver_ack = [&](const sealed::client::DeviceId& peer, sealed::crypto::View ack) {
      if (ack.empty()) {
        return;
      }
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        if (auto ep = mailbox_endpoint()) {
          auto cli = sealed::preview_transport::make_mailbox_client(*ep);
          const auto seq_path = root / "preview-seq" / (device_hex64(peer) + ".out");
          auto seq = sealed::preview_transport::load_seq(seq_path);
          auto oid = sealed::preview_transport::dm_oid(peer, account.device, seq);
          sealed::preview_transport::mailbox_put_bytes(cli, oid, ack);
          sealed::preview_transport::store_seq(seq_path, seq + 1);
          return;
        }
        throw std::runtime_error("Mailbox required for ACK delivery");
      }
#endif
      if (!allow_spool) {
        throw std::runtime_error("Spool disabled; cannot deliver ACK");
      }
      const auto peer_hex = device_hex64(peer);
      const auto ack_name =
          "ack-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
          ".wire";
      write_spool_file(spool_root / peer_hex / "inbox" / ack_name, ack);
    };

    auto handle_inbound_plaintext = [&](const sealed::client::DeviceId& peer,
                                        sealed::crypto::View body) {
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
      if (auto sig = sealed::preview_call::decode_signal(body)) {
        if (sig->kind == sealed::preview_call::SignalKind::offer) {
          pending_offer = *sig;
          dm_accept_btn->setEnabled(true);
          dm_reject_btn->setEnabled(true);
          const auto kind = sig->video ? QStringLiteral("Video") : QStringLiteral("Audio");
          dm_spool_status->setText(QStringLiteral("Incoming %1 call…").arg(kind.toLower()));
          dm_accept_btn->setEnabled(true);
          dm_reject_btn->setEnabled(true);
          dm_remote_video->setVisible(sig->video);
          QMessageBox::information(
              &window, QStringLiteral("Incoming %1 call").arg(kind),
              QStringLiteral("%1 is calling. Use Accept or Decline.").arg(kind));
        } else if (sig->kind == sealed::preview_call::SignalKind::accept && active_call) {
          active_call->set_peer_endpoint(sig->udp_port);
          dm_spool_status->setText(QStringLiteral("Connected"));
          dm_mute_btn->setEnabled(true);
          dm_end_btn->setEnabled(true);
          dm_remote_video->setVisible(active_call->video_enabled());
        } else if (sig->kind == sealed::preview_call::SignalKind::reject ||
                   sig->kind == sealed::preview_call::SignalKind::end) {
          if (active_call) {
            active_call->hangup();
            active_call->deleteLater();
            active_call = nullptr;
          }
          pending_offer.reset();
          dm_accept_btn->setEnabled(false);
          dm_reject_btn->setEnabled(false);
          dm_mute_btn->setEnabled(false);
          dm_end_btn->setEnabled(false);
          dm_spool_status->setText(QStringLiteral("Call ended"));
        }
        return;
      }
#else
      (void)peer;
      (void)body;
#endif
    };

    auto publish_identity_to_mailbox = [&]() -> std::uint64_t {
#if defined(SEALED_HAVE_SERVICES)
      auto ep = mailbox_endpoint();
      if (!ep) {
        throw std::runtime_error("mailbox endpoint not configured");
      }
      auto cli = sealed::preview_transport::make_mailbox_client(*ep);
      auto bundle = core->d2b_export_prekey_bundle();
      auto root_vk = core->export_root_verify_key();
      // Fresh generation so each published SLPK1 is a distinct one-time mailbox object.
      const auto gen_path = root / "preview-seq" / "prekey.gen";
      auto gen = sealed::preview_transport::load_seq(gen_path) + 1;
      sealed::preview_transport::store_seq(gen_path, gen);
      sealed::preview_transport::mailbox_put_bytes(
          cli, sealed::preview_transport::prekey_oid(account.device, gen), bundle);
      sealed::preview_transport::mailbox_put_bytes(
          cli, sealed::preview_transport::vk_oid(account.device), root_vk);
      if (allow_spool) {
        write_spool_file(spool_root / self_hex / "prekey.slpk1", bundle);
        write_spool_file(spool_root / self_hex / "identity.vk", root_vk);
      }
      return gen;
#else
      throw std::runtime_error("services unavailable");
#endif
    };

    auto process_received_wire = [&](sealed::crypto::Bytes wire) {
      auto res = core->d2b_receive_wire(wire);
      deliver_ack(res.peer_device, res.ack_wire);
      if (!res.plaintext.view().empty()) {
        handle_inbound_plaintext(res.peer_device, res.plaintext.view());
      }
      // After accepting a session init, OPK is consumed — publish a fresh prekey generation.
      if (res.kind == sealed::client::DirectWireEvent::received_init) {
        try {
          (void)publish_identity_to_mailbox();
          dm_spool_status->setText(QStringLiteral("Auto-published fresh prekey after session init"));
        } catch (const std::exception& ex) {
          dm_spool_status->setText(
              QStringLiteral("Prekey auto-publish failed: %1").arg(QString::fromUtf8(ex.what())));
        }
      }
      const auto peer_hex_full = device_hex64(res.peer_device);
      if (dm_peer_edit->text().trimmed().isEmpty()) {
        dm_peer_edit->setText(QString::fromStdString(peer_hex_full));
      }
      int idx = dm_peer_combo->findData(QString::fromStdString(peer_hex_full));
      if (idx >= 0) {
        dm_peer_combo->setCurrentIndex(idx);
      }
      refresh_dm_timeline(res.peer_device);
      return res;
    };

    auto ensure_peer_pinned = [&](const sealed::client::DeviceId& peer) {
      try {
        (void)core->compute_peer_safety_number(peer);
        return;  // already pinned in vault
      } catch (...) {
      }
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        if (auto ep = mailbox_endpoint()) {
          auto cli = sealed::preview_transport::make_mailbox_client(*ep);
          auto oid = sealed::preview_transport::vk_oid(peer);
          if (auto got = sealed::preview_transport::mailbox_try_get(cli, oid)) {
            // Vault pin is the durable authenticated binding; mailbox VK may remain for peers.
            core->pin_peer_identity(peer, *got, "preview-peer",
                                    sealed::client::Trust::locally_marked);
            return;
          }
        }
      }
#endif
      if (allow_spool) {
        const auto vk_path = spool_root / device_hex64(peer) / "identity.vk";
        if (std::filesystem::exists(vk_path)) {
          auto vk = read_entire_file(vk_path);
          core->pin_peer_identity(peer, vk, "preview-peer",
                                  sealed::client::Trust::locally_marked);
          return;
        }
      }
      throw std::runtime_error(
          "Peer identity not pinned. Peer must Publish Identity over the mailbox.");
    };

    auto load_peer_prekey = [&](const sealed::client::DeviceId& peer) -> sealed::crypto::Bytes {
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        if (auto ep = mailbox_endpoint()) {
          auto cli = sealed::preview_transport::make_mailbox_client(*ep);
          const auto seen_path = root / "preview-seq" / (device_hex64(peer) + ".prekey-seen");
          auto seen = sealed::preview_transport::load_seq(seen_path);
          // Probe next generations: each GET consumes exactly one published SLPK1 object.
          for (std::uint64_t gen = seen + 1; gen <= seen + 16; ++gen) {
            auto oid = sealed::preview_transport::prekey_oid(peer, gen);
            if (auto got = sealed::preview_transport::mailbox_try_get(cli, oid)) {
              sealed::preview_transport::store_seq(seen_path, gen);
              // Generation advanced: next session must use a newer published SLPK1 (fresh OPK).
              return *got;
            }
          }
        }
      }
#endif
      if (allow_spool) {
        const auto spool_prekey = spool_root / device_hex64(peer) / "prekey.slpk1";
        if (std::filesystem::exists(spool_prekey)) {
          return read_entire_file(spool_prekey);
        }
      }
      throw std::runtime_error(
          "Peer prekey unavailable. Peer must Publish Identity (fresh generation).");
    };

    auto deliver_outbound_wire = [&](const sealed::client::DeviceId& peer, sealed::crypto::View wire) {
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        if (auto ep = mailbox_endpoint()) {
          auto cli = sealed::preview_transport::make_mailbox_client(*ep);
          const auto seq_path = root / "preview-seq" / (device_hex64(peer) + ".out");
          auto seq = sealed::preview_transport::load_seq(seq_path);
          auto oid = sealed::preview_transport::dm_oid(peer, account.device, seq);
          sealed::preview_transport::mailbox_put_bytes(cli, oid, wire);
          sealed::preview_transport::store_seq(seq_path, seq + 1);
          dm_spool_status->setText(
              QStringLiteral("Sent via PQ mailbox HTTP/2 (seq %1, %2 bytes)")
                  .arg(static_cast<qulonglong>(seq))
                  .arg(static_cast<qulonglong>(wire.size())));
          return;
        }
        throw std::runtime_error("Mailbox transport required but endpoint not configured");
      }
#endif
      if (!allow_spool) {
        throw std::runtime_error("Spool disabled (SEALED_PREVIEW_ALLOW_SPOOL=0); configure mailbox");
      }
      const auto peer_hex = device_hex64(peer);
      const auto wire_name =
          "dm-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) +
          ".wire";
      write_spool_file(spool_root / peer_hex / "inbox" / wire_name, wire);
      dm_spool_status->setText(
          QStringLiteral("Sent via local preview spool (%1 bytes)")
              .arg(static_cast<qulonglong>(wire.size())));
    };

    auto drain_preview_inbox = [&]() {
      if (!core->unlocked()) {
        return;
      }
      if (allow_spool && std::filesystem::exists(spool_root)) {
        for (const auto& peer_dir : std::filesystem::directory_iterator(spool_root)) {
          if (!peer_dir.is_directory()) continue;
          const auto name = peer_dir.path().filename().string();
          if (name.size() != 64 || name == self_hex) continue;
          const auto vk_path = peer_dir.path() / "identity.vk";
          if (!std::filesystem::exists(vk_path)) continue;
          try {
            auto peer = parse_hex32(name);
            auto vk = read_entire_file(vk_path);
            core->pin_peer_identity(peer, vk, "preview-peer",
                                    sealed::client::Trust::locally_marked);
          } catch (...) {
          }
        }
      }

#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        if (auto ep = mailbox_endpoint()) {
          try {
            auto cli = sealed::preview_transport::make_mailbox_client(*ep);
            for (const auto& c : core->contacts()) {
              const auto seq_path = root / "preview-seq" / (device_hex64(c.peer) + ".in");
              auto seq = sealed::preview_transport::load_seq(seq_path);
              for (std::uint64_t try_seq = seq; try_seq < seq + 8; ++try_seq) {
                auto oid = sealed::preview_transport::dm_oid(account.device, c.peer, try_seq);
                auto got = sealed::preview_transport::mailbox_try_get(cli, oid);
                if (!got) {
                  break;
                }
                auto res = process_received_wire(*got);
                sealed::preview_transport::store_seq(seq_path, try_seq + 1);
                dm_spool_status->setText(
                    QStringLiteral("Mailbox delivered wire from %1")
                        .arg(QString::fromStdString(device_hex64(res.peer_device).substr(0, 16) +
                                                    "...")));
              }
            }
          } catch (const std::exception& ex) {
            dm_spool_status->setText(QStringLiteral("Mailbox poll: %1").arg(QString::fromUtf8(ex.what())));
          }
        }
      }
#endif

      if (!allow_spool) {
        return;
      }
      const auto inbox = spool_root / self_hex / "inbox";
      const auto processed = spool_root / self_hex / "processed";
      if (!std::filesystem::exists(inbox)) {
        return;
      }
      for (const auto& entry : std::filesystem::directory_iterator(inbox)) {
        if (!entry.is_regular_file()) continue;
        const auto path = entry.path();
        try {
          auto wire = read_entire_file(path);
          auto res = process_received_wire(std::move(wire));
          std::filesystem::create_directories(processed);
          std::filesystem::rename(path, processed / path.filename());
          dm_spool_status->setText(
              QStringLiteral("Spool delivered inbound wire from %1")
                  .arg(QString::fromStdString(device_hex64(res.peer_device).substr(0, 16) + "...")));
        } catch (const std::exception& ex) {
          dm_spool_status->setText(QStringLiteral("Inbox ingest error: %1")
                                       .arg(QString::fromUtf8(ex.what())));
        }
      }
    };

    auto* dm_poll_timer = new QTimer(&window);
    QObject::connect(dm_poll_timer, &QTimer::timeout, &window, drain_preview_inbox);
    dm_poll_timer->start(750);

    QObject::connect(dm_peer_combo, &QComboBox::currentIndexChanged, &window, [&](int) {
      const auto hex = dm_peer_combo->currentData().toString();
      if (hex.size() == 64) {
        dm_peer_edit->setText(hex);
        try {
          refresh_dm_timeline(parse_hex32(hex.toStdString()));
        } catch (...) {
        }
      }
    });

    QObject::connect(dm_export_pk_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const auto gen = publish_identity_to_mailbox();
        QMessageBox::information(
            &window, QStringLiteral("Identity Published"),
            QStringLiteral("Published verify key + prekey generation %1 to the PQ mailbox.")
                .arg(static_cast<qulonglong>(gen)));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Publish Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_safety_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        auto peer = selected_peer();
        ensure_peer_pinned(peer);
        QMessageBox::information(&window, QStringLiteral("60-Digit Safety Number"),
                                 QString::fromStdString(core->compute_peer_safety_number(peer)));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Safety Number Error"), QString::fromUtf8(ex.what()));
      }
    });
    dm_msg_edit->set_send_action([&]() { dm_send_btn->click(); });

    QObject::connect(dm_send_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        // Username search: resolve @handle via local preview username-index when present.
        {
          auto typed = dm_peer_edit->text().trimmed().toStdString();
          if (!typed.empty() && typed[0] == '@') typed.erase(0, 1);
          if (!typed.empty() && typed.size() != 64) {
            try {
              typed = sealed::recovery::normalize_handle(typed);
              if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
                const auto idx = std::filesystem::path(ph) / "username-index" / typed;
                if (std::filesystem::exists(idx)) {
                  std::ifstream in(idx);
                  std::string devhex;
                  std::string vault_path;
                  std::string vk_path;
                  std::getline(in, devhex);
                  std::getline(in, vault_path);
                  std::getline(in, vk_path);
                  if (devhex.size() == 64) {
                    dm_peer_edit->setText(QString::fromStdString(devhex));
                    if (!vk_path.empty() && std::filesystem::exists(vk_path)) {
                      auto peer = parse_hex32(devhex);
                      auto vk = read_entire_file(vk_path);
                      try {
                        (void)core->compute_peer_safety_number(peer);
                      } catch (...) {
                        core->pin_peer_identity(peer, vk, "@" + typed,
                                                sealed::client::Trust::locally_marked);
                      }
                      core->upsert_contact(peer, "@" + typed, sealed::client::Trust::locally_marked);
                      refresh();
                      int cidx = dm_peer_combo->findData(QString::fromStdString(devhex));
                      if (cidx >= 0) dm_peer_combo->setCurrentIndex(cidx);
                    }
                  }
                }
              }
            } catch (...) {
            }
          }
        }
        auto peer = selected_peer();
        const auto text = dm_msg_edit->toPlainText().trimmed().toStdString();
        if (text.empty()) throw std::runtime_error("Message cannot be empty");
        ensure_peer_pinned(peer);
        std::optional<sealed::crypto::Bytes> bundle_buf;
        std::optional<sealed::crypto::View> bundle_view;
        bool have_session = false;
        for (const auto& s : core->d2b_sessions()) {
          if (s.peer_device == peer && !s.terminated) have_session = true;
        }
        if (!have_session) {
          bundle_buf = load_peer_prekey(peer);
          bundle_view = *bundle_buf;
        }
        auto res = core->d2b_send_message(
            peer, {reinterpret_cast<const sealed::crypto::Byte*>(text.data()), text.size()},
            bundle_view);
        deliver_outbound_wire(peer, res.wire);
        dm_msg_edit->clear();
        refresh_dm_timeline(peer);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Send Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_recv_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        QString in_p = QFileDialog::getOpenFileName(&window, QStringLiteral("Import Encrypted D2b Wire or ACK"));
        if (in_p.isEmpty()) return;
        auto wire = read_entire_file(in_p.toStdString());
        (void)process_received_wire(std::move(wire));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Direct Receive Error"), QString::fromUtf8(ex.what()));
      }
    });

#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    auto send_call_signal = [&](const sealed::client::DeviceId& peer,
                                const sealed::preview_call::CallSignal& sig) {
      ensure_peer_pinned(peer);
      auto body = sealed::preview_call::encode_signal(sig);
      std::optional<sealed::crypto::Bytes> bundle_buf;
      std::optional<sealed::crypto::View> bundle_view;
      bool have_session = false;
      for (const auto& s : core->d2b_sessions()) {
        if (s.peer_device == peer && !s.terminated) have_session = true;
      }
      if (!have_session) {
        bundle_buf = load_peer_prekey(peer);
        bundle_view = *bundle_buf;
      }
      auto res = core->d2b_send_message(peer, body, bundle_view);
      deliver_outbound_wire(peer, res.wire);
    };

    auto start_outbound_call = [&](bool video) {
      if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
      if (!sealed::media_call::OpusCodec::available()) {
        throw std::runtime_error("libopus unavailable in this build");
      }
      auto peer = selected_peer();
      sealed::preview_call::CallSignal offer{};
      offer.kind = sealed::preview_call::SignalKind::offer;
      offer.video = video;
      auto cid = sealed::crypto::random_secret(16);
      std::copy_n(cid.view().begin(), 16, offer.call_id.begin());
      auto sec = sealed::crypto::random_secret(32);
      std::copy_n(sec.view().begin(), 32, offer.secret.begin());
      sealed::media_call::CallId call_id{};
      sealed::media_call::SessionId session_id{};
      std::copy(offer.call_id.begin(), offer.call_id.end(), call_id.begin());
      auto sid = sealed::crypto::sha256(offer.secret);
      std::copy(sid.begin(), sid.end(), session_id.begin());
      if (active_call) {
        active_call->hangup();
        active_call->deleteLater();
      }
      active_call = new sealed::preview_call::AudioCallSession(
          &window, account.device, peer, call_id, session_id, 1, 2, offer.secret, video,
          dm_remote_video);
      offer.udp_port = active_call->local_port();
      send_call_signal(peer, offer);
      dm_end_btn->setEnabled(true);
      dm_mute_btn->setEnabled(true);
      dm_spool_status->setText(video ? QStringLiteral("Video calling… waiting for accept")
                                     : QStringLiteral("Calling… waiting for accept"));
      dm_timeline->addItem(video ? QStringLiteral("[OUT] Video call offer")
                                 : QStringLiteral("[OUT] Audio call offer"));
    };
    QObject::connect(dm_audio_btn, &QPushButton::clicked, &window, [&]() {
      try {
        start_outbound_call(false);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Call Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_video_btn, &QPushButton::clicked, &window, [&]() {
      try {
        start_outbound_call(true);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Video Call Error"),
                             QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_accept_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!pending_offer) throw std::runtime_error("No pending call");
        auto peer = selected_peer();
        sealed::media_call::CallId call_id{};
        sealed::media_call::SessionId session_id{};
        std::copy(pending_offer->call_id.begin(), pending_offer->call_id.end(), call_id.begin());
        auto sid = sealed::crypto::sha256(pending_offer->secret);
        std::copy(sid.begin(), sid.end(), session_id.begin());
        if (active_call) {
          active_call->hangup();
          active_call->deleteLater();
        }
        active_call = new sealed::preview_call::AudioCallSession(
            &window, account.device, peer, call_id, session_id, 2, 1, pending_offer->secret,
            pending_offer->video, dm_remote_video);
        active_call->set_peer_endpoint(pending_offer->udp_port);
        sealed::preview_call::CallSignal acc = *pending_offer;
        acc.kind = sealed::preview_call::SignalKind::accept;
        acc.udp_port = active_call->local_port();
        send_call_signal(peer, acc);
        const bool video = pending_offer->video;
        pending_offer.reset();
        dm_accept_btn->setEnabled(false);
        dm_reject_btn->setEnabled(false);
        dm_mute_btn->setEnabled(true);
        dm_end_btn->setEnabled(true);
        dm_remote_video->setVisible(video);
        dm_spool_status->setText(QStringLiteral("Connected"));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Accept Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_reject_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!pending_offer) return;
        auto peer = selected_peer();
        sealed::preview_call::CallSignal rej = *pending_offer;
        rej.kind = sealed::preview_call::SignalKind::reject;
        send_call_signal(peer, rej);
        pending_offer.reset();
        dm_accept_btn->setEnabled(false);
        dm_reject_btn->setEnabled(false);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Reject Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_mute_btn, &QPushButton::clicked, &window, [&]() {
      if (!active_call) return;
      static bool muted = false;
      muted = !muted;
      active_call->set_muted(muted);
      dm_mute_btn->setText(muted ? QStringLiteral("Unmute") : QStringLiteral("Mute"));
    });
    QObject::connect(dm_end_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (active_call) {
          auto peer = selected_peer();
          sealed::preview_call::CallSignal end{};
          end.kind = sealed::preview_call::SignalKind::end;
          send_call_signal(peer, end);
          active_call->hangup();
          active_call->deleteLater();
          active_call = nullptr;
        }
        dm_end_btn->setEnabled(false);
        dm_mute_btn->setEnabled(false);
        dm_remote_video->setPixmap(QPixmap());
        dm_remote_video->setVisible(false);
        dm_spool_status->setText(QStringLiteral("Call ended"));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("End Call Error"), QString::fromUtf8(ex.what()));
      }
    });
#else
    QObject::connect(dm_audio_btn, &QPushButton::clicked, &window, [&]() {
      QMessageBox::warning(&window, QStringLiteral("Audio Unavailable"),
                           QStringLiteral("Rebuild with SEALED_RESEARCH_MEDIA + Qt Multimedia."));
    });
    QObject::connect(dm_video_btn, &QPushButton::clicked, &window, [&]() {
      QMessageBox::warning(&window, QStringLiteral("Video Unavailable"),
                           QStringLiteral("Rebuild with SEALED_RESEARCH_MEDIA + Qt Multimedia."));
    });
#endif

    drain_preview_inbox();

    QObject::connect(save_privacy_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        sealed::client::PrivacySettings ps{};
        ps.retention_days = static_cast<std::uint32_t>(retention_spin->value());
        ps.auto_lock_minutes = static_cast<std::uint32_t>(autolock_spin->value());
        ps.hide_previews_when_locked = hide_prev_cb->isChecked();
        ps.no_clobber_downloads = noclobber_cb->isChecked();
        core->set_privacy_settings(ps);
        QMessageBox::information(&window, QStringLiteral("Privacy Settings Saved"),
                                 QStringLiteral("Settings persisted inside encrypted SQLCipher active.db."));
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Privacy Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(add_net_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        bool ok = false;
        QString role = QInputDialog::getItem(
            &window, QStringLiteral("Endpoint Role"), QStringLiteral("Controlled-dev daemon role:"),
            {QStringLiteral("authority"), QStringLiteral("witness"), QStringLiteral("mailbox")}, 0,
            false, &ok);
        if (!ok) return;
        int h2 = QInputDialog::getInt(&window, QStringLiteral("Loopback HTTP/2 Port"),
                                      QStringLiteral("127.0.0.1 HTTP/2 port:"), 18443, 1, 65535, 1,
                                      &ok);
        if (!ok) return;
        int h3 = QInputDialog::getInt(&window, QStringLiteral("Loopback HTTP/3 Port"),
                                      QStringLiteral("127.0.0.1 HTTP/3 port (0 if unused):"), 0, 0,
                                      65535, 1, &ok);
        if (!ok) return;
        QString ca_p =
            QFileDialog::getOpenFileName(&window, QStringLiteral("Select Controlled-Dev CA PEM"));
        if (ca_p.isEmpty()) return;
        QString spki = QInputDialog::getText(&window, QStringLiteral("Mandatory SPKI Pin"),
                                             QStringLiteral("SHA-256 SPKI pin (64 hex chars):"),
                                             QLineEdit::Normal, QString(), &ok);
        if (!ok || spki.isEmpty()) return;
        core->upsert_network_endpoint(sealed::client::NetworkEndpoint{
            role.toStdString(), static_cast<std::uint16_t>(h2), static_cast<std::uint16_t>(h3),
            ca_p.toStdString(), spki.toStdString()});
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Network Config Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(rm_net_btn, &QPushButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const int row = net_list->currentRow();
        if (row < 0 || static_cast<std::size_t>(row) >= cached_endpoints.size()) return;
        core->remove_network_endpoint(cached_endpoints[static_cast<std::size_t>(row)].role);
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Network Config Error"),
                             QString::fromUtf8(ex.what()));
      }
    });

    QObject::connect(health_net_btn, &QPushButton::clicked, &window, [&]() {
      try {
#if defined(SEALED_HAVE_SERVICES)
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        const int row = net_list->currentRow();
        if (row < 0 || static_cast<std::size_t>(row) >= cached_endpoints.size()) return;
        const auto& ep = cached_endpoints[static_cast<std::size_t>(row)];
        auto spki = parse_hex32(ep.spki_pin_hex);
        sealed::services::ServiceClient cli(sealed::services::Protocol::Http2, ep.h2_port,
                                            ep.ca_cert_path, spki);
        const bool ok = cli.health();
        QMessageBox::information(
            &window, QStringLiteral("Pure-PQ Health Check"),
            QString::fromStdString("Loopback 127.0.0.1:" + std::to_string(ep.h2_port) + " (" +
                                   ep.role + ") SPKI-pinned pure-PQ H2 health: " +
                                   (ok ? "HEALTHY" : "UNHEALTHY")));
#else
        QMessageBox::warning(&window, QStringLiteral("Unavailable"),
                             QStringLiteral("Controlled-network services were not enabled in this build."));
#endif
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Health Check Failed"),
                             QString::fromUtf8(ex.what()));
      }
    });

    // Preview convenience: publish identity/prekey once so peers can message without a manual step.
    try {
      if (prefer_mailbox && mailbox_endpoint()) {
        const auto gen = publish_identity_to_mailbox();
        dm_spool_status->setText(
            QStringLiteral("Mailbox ready — published identity/prekey generation %1")
                .arg(static_cast<qulonglong>(gen)));
      } else if (!allow_spool) {
        dm_spool_status->setText(
            QStringLiteral("Mailbox-only mode: configure a mailbox endpoint (preview launcher does this)."));
      } else {
        dm_spool_status->setText(QStringLiteral("Spool transport enabled (development fallback)."));
      }
    } catch (const std::exception& ex) {
      dm_spool_status->setText(
          QStringLiteral("Identity auto-publish deferred: %1").arg(QString::fromUtf8(ex.what())));
    }

    refresh();
    window.resize(740, 560);
    window.show();
    return app.exec();
  } catch (const std::exception& ex) {
    const auto msg = humanize_vault_error(ex);
    std::cerr << "error: " << msg << '\n';
    if (!smoke) {
      QMessageBox::critical(nullptr, QStringLiteral("Sealed Preview"), QString::fromStdString(msg));
    }
    return 1;
  }
}
