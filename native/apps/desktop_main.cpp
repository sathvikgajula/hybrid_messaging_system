#include "sealed/client.hpp"
#include "sealed/platform.hpp"
#include "sealed/recovery.hpp"
#include "sealed/security_status.hpp"
#include "sealed/streaming_files.hpp"
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/preview_transport.hpp"
#include "sealed/services.hpp"
#endif
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
#include "preview_call.hpp"
#if __has_include(<QPermissions>)
#include <QPermissions>
#define SEALED_HAVE_QT_PERMISSIONS 1
#endif
#endif

#include <openssl/crypto.h>

#include "messenger/main_shell.hpp"
#include "messenger/theme.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QColor>
#include <QComboBox>
#include <QDate>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QInputDialog>
#include <QLabel>
#include <QListWidget>
#include <QListWidgetItem>
#include <QMenu>
#include <QMessageBox>
#include <QPixmap>
#include <QLineEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QScreen>
#include <QSpinBox>
#include <QTimer>
#include <QToolButton>
#include <QSize>
#include <QVBoxLayout>
#include <QWidget>
#include <QPainter>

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
#include <map>
#include <memory>
#include <optional>
#include <set>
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
  const bool start_light =
      has_flag(argc, argv, "--light") ||
      (std::getenv("SEALED_THEME") && std::string_view{std::getenv("SEALED_THEME")} == "light");
  if (smoke) {
    qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
  }
  QApplication app(argc, argv);
  app.setApplicationName(QStringLiteral("Sealed"));
  app.setOrganizationName(QStringLiteral("Sealed"));
  app.setProperty("sealedLightTheme", start_light);
  app.setStyleSheet(sealed::messenger::theme_qss(start_light));

  try {
    std::filesystem::path root = root_arg(argc, argv);
    if (root.empty() || root == ".") {
      root = sealed::platform::default_app_data_dir() / "default-account";
    }
    // If launched directly from Finder without launcher env vars, check adjacent preview.env.
    if (!smoke && (!std::getenv("SEALED_PREVIEW_HOME") || !*std::getenv("SEALED_PREVIEW_HOME"))) {
      const auto env_cand = root.parent_path() / "preview.env";
      if (std::filesystem::is_regular_file(env_cand)) {
        std::ifstream ein(env_cand);
        std::string line;
        while (std::getline(ein, line)) {
          const auto eq = line.find('=');
          if (eq == std::string::npos) continue;
          const std::string k = line.substr(0, eq);
          std::string v = line.substr(eq + 1);
          while (!v.empty() && (v.back() == '\r' || v.back() == '\n')) v.pop_back();
          if (k == "SEALED_PREVIEW_HOME" || k == "SEALED_PREVIEW_CLUSTER" ||
              k == "SEALED_PREVIEW_MAILBOX_PORT" || k == "SEALED_PREVIEW_TRANSPORT" ||
              k == "SEALED_PREVIEW_ALLOW_SPOOL") {
            setenv(k.c_str(), v.c_str(), 0);
          }
        }
      }
    }
    const bool exists = std::filesystem::exists(root / "keys" / "wrapped.bin");
    std::shared_ptr<sealed::client::Core> core;
    CleansedSecret scripted_pass;  // retained for smoke lock/unlock when passphrase-wrapped

    if (pass_stdin) {
      // Scripted path used by CI smoke + Alice/Bob launcher.
      // Fresh roots must CREATE; existing roots OPEN. Never auto-migrate here —
      // silent Keychain conversion would break subsequent passphrase CLI reopen.
      scripted_pass = read_stdin_passphrase();
      if (!exists) {
        const char* label = smoke ? "desktop-smoke" : "desktop-local";
        core = std::make_shared<sealed::client::Core>(
            sealed::client::Core::create_with_passphrase(root, scripted_pass.view(), label));
      } else {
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
              sealed::client::Core::open_with_passphrase(root, scripted_pass.view()));
        }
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
      std::unique_ptr<QDialog> welcome(sealed::messenger::make_onboarding_dialog());
      auto* user = static_cast<QLineEdit*>(welcome->property("userEdit").value<void*>());
      auto* create = static_cast<QPushButton*>(welcome->property("createBtn").value<void*>());
      auto* err = static_cast<QLabel*>(welcome->property("errLabel").value<void*>());
      auto try_create = [&]() {
        try {
          auto typed = user->text().trimmed().toStdString();
          if (!typed.empty() && typed[0] == '@') typed.erase(0, 1);
          const auto handle = sealed::recovery::normalize_handle(typed);
          if (handle.empty()) throw std::runtime_error("Enter a username");
          const std::string label = "@" + handle;
          if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
            const auto idx = std::filesystem::path(ph) / "username-index" / handle;
            if (std::filesystem::exists(idx)) {
              throw std::runtime_error(
                  "That @username is already registered in this local preview index");
            }
          }
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
          core = std::make_shared<sealed::client::Core>(
              sealed::client::Core::create_with_keychain(root, label, kKeychainService));
#else
          // Non-macOS / no-Keychain builds still need a usable creation path for CI/smoke.
          CleansedSecret generated;
          generated.value = "preview-local-" + full_hex(sealed::crypto::random_secret(16).view());
          core = std::make_shared<sealed::client::Core>(
              sealed::client::Core::create_with_passphrase(root, generated.view(), label));
#endif
          welcome->accept();
        } catch (const std::exception& ex) {
          err->setText(QString::fromStdString(humanize_vault_error(ex)));
        }
      };
      QObject::connect(create, &QPushButton::clicked, welcome.get(), try_create);
      QObject::connect(user, &QLineEdit::returnPressed, welcome.get(), try_create);
      if (welcome->exec() != QDialog::Accepted || !core) {
        return 0;
      }
    }

    if (!core) {
      throw std::runtime_error("Unable to open Sealed account");
    }

    // Register username → device/vk for local preview discovery only.
    // Never overwrite a different device binding for the same @username.
    if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
      try {
        auto handle = core->account().label;
        if (!handle.empty() && handle[0] == '@') handle.erase(0, 1);
        if (!handle.empty()) {
          const auto idx_dir = std::filesystem::path(ph) / "username-index";
          std::filesystem::create_directories(idx_dir);
          const auto idx = idx_dir / handle;
          const std::string self_dev = device_hex64(core->account().device);
          if (std::filesystem::exists(idx)) {
            std::ifstream in(idx);
            std::string existing_dev;
            std::getline(in, existing_dev);
            if (!existing_dev.empty() && existing_dev != self_dev) {
              throw std::runtime_error(
                  "Local preview username index already binds @" + handle +
                  " to a different device");
            }
          }
          const auto vk_path = std::filesystem::path(ph) / (handle + ".vk");
          auto vk = core->export_root_verify_key();
          std::ofstream vkout(vk_path, std::ios::binary | std::ios::trunc);
          vkout.write(reinterpret_cast<const char*>(vk.data()),
                      static_cast<std::streamsize>(vk.size()));
          std::ofstream out(idx, std::ios::trunc);
          out << self_dev << '\n';
          out << root.string() << '\n';
          out << vk_path.string() << '\n';
        }
      } catch (const std::exception& ex) {
        std::cerr << "preview username-index: " << ex.what() << '\n';
      } catch (...) {
      }
    }

    // Auto-provision trusted preview mailbox config for new/personal accounts.
    if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
      try {
        bool have_mailbox = false;
        for (const auto& ep : core->network_endpoints()) {
          if (ep.role == "mailbox" && ep.h2_port != 0) {
            have_mailbox = true;
            break;
          }
        }
        if (!have_mailbox) {
          const auto preview = std::filesystem::path(ph);
          const auto cluster = [&]() -> std::filesystem::path {
            if (const char* c = std::getenv("SEALED_PREVIEW_CLUSTER"); c && *c) {
              return std::filesystem::path(c);
            }
            return preview / "cluster";
          }();
          const auto ca = cluster / "pki" / "ca.crt";
          const auto pin_path = cluster / "pki" / "mailbox-1" / "spki.pin";
          std::uint16_t mb_port = 0;
          if (const char* p = std::getenv("SEALED_PREVIEW_MAILBOX_PORT"); p && *p) {
            mb_port = static_cast<std::uint16_t>(std::stoi(p));
          }
          if (mb_port != 0 && std::filesystem::exists(ca) && std::filesystem::exists(pin_path)) {
            std::ifstream pin_in(pin_path);
            std::string pin;
            std::getline(pin_in, pin);
            while (!pin.empty() && (pin.back() == '\r' || pin.back() == '\n')) pin.pop_back();
            if (pin.size() == 64) {
              core->upsert_network_endpoint(sealed::client::NetworkEndpoint{
                  "mailbox", mb_port, 0, ca.string(), pin});
            }
          }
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
      {
        const auto marker = sealed::client::Core::protection_marker(root);
        if (marker == "keychain-wrap-v2") {
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
          core->unlock_with_keychain(kKeychainService);
#else
          throw std::runtime_error("smoke unlock requires keychain support");
#endif
        } else if (!scripted_pass.value.empty()) {
          core->unlock(scripted_pass.view());
        } else {
          throw std::runtime_error("smoke unlock requires passphrase-stdin or keychain wrap");
        }
      }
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

    sealed::messenger::MainShell window;
    if (auto* scr = QGuiApplication::primaryScreen()) {
      const QRect avail = scr->availableGeometry();
      const int w = qBound(860, 1180, avail.width() - 40);
      const int h = qBound(560, 760, avail.height() - 40);
      window.resize(w, h);
    }
    auto* shell = &window;

    // Compatibility aliases — map old widget names to the reconstructed shell.
    auto* contacts_list = shell->contacts_list;
    auto* add_contact_btn = shell->add_contact_btn;
    auto* verify_contact_btn = shell->verify_contact_btn;
    auto* remove_contact_btn = shell->remove_contact_btn;
    auto* search_input = shell->search_history_input;
    auto* search_btn = shell->search_history_btn;
    auto* history_list = shell->history_list;
    auto* export_backup_btn = shell->export_backup_btn;
    auto* import_backup_btn = shell->import_backup_btn;
    auto* devices_list = shell->devices_list;
    auto* approve_link_btn = shell->approve_link_btn;
    auto* rotate_dev_btn = shell->rotate_dev_btn;
    auto* revoke_dev_btn = shell->revoke_dev_btn;
    auto* file_progress = shell->file_progress;
    auto* file_status = shell->file_status;
    auto* seal_file_btn = shell->seal_file_btn;
    auto* open_file_btn = shell->open_file_btn;
    auto* repair_file_btn = shell->repair_file_btn;
    auto* cancel_file_btn = shell->cancel_file_btn;
    auto* retention_spin = shell->retention_spin;
    auto* autolock_spin = shell->autolock_spin;
    auto* hide_prev_cb = shell->hide_prev_cb;
    auto* noclobber_cb = shell->noclobber_cb;
    auto* save_privacy_btn = shell->save_privacy_btn;
    auto* net_list = shell->net_list;
    auto* add_net_btn = shell->add_net_btn;
    auto* rm_net_btn = shell->rm_net_btn;
    auto* health_net_btn = shell->health_net_btn;
    auto* outbox_label = shell->outbox_label;
    auto* label_btn = shell->rename_profile_btn;
    auto* lock_btn = shell->lock_btn;
    auto* acct_label = shell->profile_label;
    auto* lock_state = new QLabel();
    lock_state->setVisible(false);

    auto* dm_timeline = shell->timeline;
    auto* dm_msg_edit = shell->composer;
    auto* dm_send_btn = shell->send_btn;
    auto* dm_audio_btn = shell->audio_btn;
    auto* dm_video_btn = shell->video_btn;
    auto* dm_spool_status = shell->transport_status;
    auto* dm_attach_btn = shell->attach_btn;
    QString selected_peer_hex;
    QString selected_peer_label;

    // Call UI is contextual — not permanently in the chat layout.
    sealed::messenger::IncomingCallDialog* incoming_dialog = nullptr;
    sealed::messenger::ActiveCallView* active_call_view = nullptr;
    QWidget* call_overlay = nullptr;

#if !defined(SEALED_HAVE_MEDIA_CALL) || !defined(SEALED_HAVE_QT_MULTIMEDIA)
    dm_audio_btn->setEnabled(false);
    dm_video_btn->setEnabled(false);
    dm_video_btn->setToolTip(QStringLiteral("Video requires media+Qt Multimedia build flags"));
#endif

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
    std::map<std::string, int> unread_counts;
    std::map<std::string, std::string> last_timeline_sig_by_peer;
    std::atomic<bool> file_cancel{false};
    QTimer* dm_poll_timer = nullptr;
    const auto outbox_dir = root / "preview-outbox";
#if defined(SEALED_HAVE_SERVICES)
    std::unique_ptr<sealed::services::ServiceClient> cached_mb_cli;
    std::uint16_t cached_mb_port = 0;
    std::string cached_mb_pin;
#endif
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    sealed::preview_call::AudioCallSession* active_call = nullptr;
    sealed::client::DeviceId active_call_peer{};
    std::array<std::uint8_t, 16> active_call_id{};
    bool call_muted = false;
    bool call_camera_off = false;
    std::optional<sealed::preview_call::CallSignal> pending_offer;
    sealed::client::DeviceId pending_offer_peer{};
    std::function<void()> dm_accept_call;
    std::function<void()> dm_reject_call;
    std::function<void()> dm_end_call;
    QAudioDevice selected_mic;
    QAudioDevice selected_speaker;
    QCameraDevice selected_cam;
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
        shell->rail->set_user_avatar(QStringLiteral("Locked"));
        shell->profile_avatar->setPixmap(sealed::messenger::make_avatar(QStringLiteral("Locked"), 64));
        acct_label->setText(QStringLiteral("Vault locked — metadata hidden"));
        shell->profile_meta->setText(QStringLiteral("Unlock account to access keys and contacts"));
        lock_btn->setText(QStringLiteral("Unlock account"));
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
        if (shell->export_pairing_btn) shell->export_pairing_btn->setEnabled(false);
        if (shell->verify_pairing_btn) shell->verify_pairing_btn->setEnabled(false);
        add_net_btn->setEnabled(false);
        rm_net_btn->setEnabled(false);
        health_net_btn->setEnabled(false);
        outbox_label->setText(QStringLiteral("Opaque outbox: locked"));
        refresh_history();
        return;
      }
      const auto a = core->account();
      const bool is_root = core->has_root_authority();
      const QString acct_display =
          QString::fromStdString(a.label.empty() ? "Account" : a.label);
      shell->rail->set_user_avatar(acct_display);
      shell->profile_avatar->setPixmap(sealed::messenger::make_avatar(acct_display, 64));
      acct_label->setText(acct_display);
      const auto prot_marker = sealed::client::Core::protection_marker(root);
      shell->profile_meta->setText(
          prot_marker == "keychain-wrap-v2"
              ? QStringLiteral("Protected on this device · macOS Keychain (SLWK v2)")
              : QStringLiteral("Protected on this device · Passphrase (Argon2id SLWK v2)"));
      lock_btn->setText(QStringLiteral("Lock account"));
      lock_state->setText(QStringLiteral("State: UNLOCKED (SLWK v2 Argon2id + SQLCipher v7)"));

      contacts_list->clear();
      cached_contacts = core->contacts();
      const QString prev_peer = selected_peer_hex;
      shell->conversation_list->clear();

      struct CallHistRow {
        std::int64_t ts = 0;
        QString text;
      };
      std::vector<CallHistRow> call_rows;

      auto format_short_time = [](std::int64_t ts_s) -> QString {
        if (ts_s <= 0) return {};
        const auto dt = QDateTime::fromSecsSinceEpoch(ts_s).toLocalTime();
        if (dt.date() == QDate::currentDate()) {
          return dt.toString(QStringLiteral("HH:mm"));
        }
        if (dt.date() == QDate::currentDate().addDays(-1)) {
          return QStringLiteral("Yesterday");
        }
        return dt.toString(QStringLiteral("MMM d"));
      };

      for (const auto& c : cached_contacts) {
        const QString label = QString::fromStdString(c.label.empty() ? short_hex(c.peer) : c.label);
        const QString hex = QString::fromStdString(device_hex64(c.peer));
        contacts_list->addItem(
            label + (c.trust == sealed::client::Trust::locally_marked
                         ? QStringLiteral(" · verified locally")
                         : QStringLiteral(" · unverified")));
        QString preview;
        QString time_txt;
        try {
          const auto msgs = core->d2b_conversation_messages(c.peer);
          for (const auto& cm : msgs) {
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
            if (auto cs = sealed::preview_call::decode_signal(cm.body.view())) {
              const bool out = cm.direction == sealed::client::DirectMessageDirection::outgoing;
              QString ev = label + QStringLiteral(" · ");
              using SK = sealed::preview_call::SignalKind;
              if (cs->kind == SK::offer) {
                ev += out ? QStringLiteral("Outgoing") : QStringLiteral("Incoming");
              } else if (cs->kind == SK::accept) {
                ev += QStringLiteral("Connected");
              } else if (cs->kind == SK::reject) {
                ev += QStringLiteral("Declined");
              } else {
                ev += QStringLiteral("Ended");
              }
              ev += cs->video ? QStringLiteral(" video call") : QStringLiteral(" audio call");
              const QString dt_str =
                  cm.timestamp_s > 0
                      ? QDateTime::fromSecsSinceEpoch(cm.timestamp_s)
                            .toLocalTime()
                            .toString(QStringLiteral("MMM d, HH:mm"))
                      : QString();
              if (!dt_str.isEmpty()) ev += QStringLiteral("  ·  ") + dt_str;
              call_rows.push_back(CallHistRow{cm.timestamp_s, ev});
            }
#endif
          }
          for (auto it = msgs.rbegin(); it != msgs.rend(); ++it) {
            if (it->timestamp_s > 0 && time_txt.isEmpty()) {
              time_txt = format_short_time(it->timestamp_s);
            }
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
            if (auto cs = sealed::preview_call::decode_signal(it->body.view())) {
              preview = cs->video ? QStringLiteral("Video call") : QStringLiteral("Audio call");
              break;
            }
#endif
            auto v = it->body.view();
            QString raw = QString::fromUtf8(reinterpret_cast<const char*>(v.data()),
                                            static_cast<int>(std::min<std::size_t>(v.size(), 96)));
            raw.replace(QLatin1Char('\n'), QLatin1Char(' '));
            preview = raw;
            break;
          }
        } catch (...) {
        }
        const int unread = unread_counts[hex.toStdString()];
        auto* item = new QListWidgetItem();
        item->setData(Qt::UserRole, hex);
        item->setData(Qt::UserRole + 1, label);
        item->setSizeHint(QSize(0, 68));
        shell->conversation_list->addItem(item);
        shell->conversation_list->setItemWidget(
            item, new sealed::messenger::ConversationRow(label, preview, time_txt, unread));
      }
      shell->calls_history->clear();
      std::sort(call_rows.begin(), call_rows.end(),
                [](const CallHistRow& lhs, const CallHistRow& rhs) { return lhs.ts > rhs.ts; });
      if (call_rows.empty()) {
        shell->calls_history->addItem(QStringLiteral("(no call history yet)"));
      } else {
        for (const auto& cr : call_rows) {
          shell->calls_history->addItem(cr.text);
        }
      }
      if (cached_contacts.empty()) {
        contacts_list->addItem(QStringLiteral("(no local contacts)"));
      } else if (!prev_peer.isEmpty()) {
        for (int i = 0; i < shell->conversation_list->count(); ++i) {
          if (shell->conversation_list->item(i)->data(Qt::UserRole).toString() == prev_peer) {
            shell->conversation_list->setCurrentRow(i);
            break;
          }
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
      if (shell->export_pairing_btn) shell->export_pairing_btn->setEnabled(true);
      if (shell->verify_pairing_btn) shell->verify_pairing_btn->setEnabled(true);
      if (shell->recovery_policy_label) {
        shell->recovery_policy_label->setText(QString::fromStdString(
            "Account Root ID: " + short_hex(a.account) + " | Device ID: " + short_hex(a.device) + "\n"
            "Offline root: FIPS 205 SLH-DSA-SHAKE-192s (SLRA1/SLRR1)\n"
            "Recovery gate: SGR2 mandatory 7-day (604,800 s) owner veto window after authenticated notice receipt\n"
            "Access rule: Separate physical anchor + verified guardian threshold (hardware anchor & LoRa bench pending)"));
      }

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
          if (dm_poll_timer) dm_poll_timer->stop();
#if defined(SEALED_HAVE_SERVICES)
          cached_mb_cli.reset();
#endif
          core->lock();
        } else {
          if (sealed::client::Core::protection_marker(root) == "keychain-wrap-v2") {
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
            core->unlock_with_keychain(kKeychainService);
#else
            throw std::runtime_error("Keychain account requires macOS Keychain support");
#endif
          } else {
            auto p = prompt_gui_passphrase(&window, QStringLiteral("Unlock Vault"),
                                           QStringLiteral("Enter account passphrase:"));
            core->unlock(p.view());
          }
          if (dm_poll_timer) dm_poll_timer->start(750);
        }
        refresh();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Vault Error"),
                             QString::fromStdString(humanize_vault_error(ex)));
      }
    });

    if (shell->security_caps_label) {
#if defined(SEALED_HAVE_MEDIA_CALL)
      constexpr bool has_media = true;
#else
      constexpr bool has_media = false;
#endif
#if defined(SEALED_HAVE_SERVICES)
      constexpr bool has_svc = true;
#else
      constexpr bool has_svc = false;
#endif
      shell->security_caps_label->setText(QString::fromStdString(
          sealed::security::format_capability_status(has_media, has_svc)));
    }
    if (shell->theme_combo) {
      shell->theme_combo->setCurrentIndex(start_light ? 1 : 0);
      shell->apply_theme_icons(start_light);
      QObject::connect(shell->theme_combo, &QComboBox::currentIndexChanged, &window, [&](int idx) {
        const bool light = (idx == 1);
        app.setProperty("sealedLightTheme", light);
        app.setStyleSheet(sealed::messenger::theme_qss(light));
        shell->apply_theme_icons(light);
        window.update();
      });
    }
    if (shell->export_pairing_btn) {
      QObject::connect(shell->export_pairing_btn, &QPushButton::clicked, &window, [&]() {
        try {
          if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
          const auto a = core->account();
          const auto root_vk = core->export_root_verify_key();
          const auto rvk_hash = sealed::crypto::sha256(root_vk);
          sealed::security::PairingUriPayload payload{};
          payload.account_id = a.account;
          payload.device_id = a.device;
          payload.root_vk_sha256 = rvk_hash;
          payload.label = a.label;
          const auto uri = sealed::security::encode_pairing_uri(payload);
          if (auto* cb = QGuiApplication::clipboard()) {
            cb->setText(QString::fromStdString(uri));
          }
          QMessageBox::information(
              &window, QStringLiteral("QR Pairing URI Copied"),
              QString::fromStdString(
                  "Copied canonical in-person pairing URI to clipboard:\n\n" + uri +
                  "\n\nVerify the 60-digit safety number out of band after pairing. "
                  "The URI checksum detects transcription errors only."));
        } catch (const std::exception& ex) {
          QMessageBox::warning(&window, QStringLiteral("Pairing Export Error"),
                               QString::fromUtf8(ex.what()));
        }
      });
    }
    if (shell->verify_pairing_btn) {
      QObject::connect(shell->verify_pairing_btn, &QPushButton::clicked, &window, [&]() {
        try {
          if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
          bool ok = false;
          const QString uri = QInputDialog::getText(
              &window, QStringLiteral("Verify Pairing URI"),
              QStringLiteral("Paste peer sealed://pair/v1 URI:"),
              QLineEdit::Normal, QString(), &ok);
          if (!ok || uri.trimmed().isEmpty()) return;
          const auto decoded = sealed::security::decode_pairing_uri(uri.trimmed().toStdString());
          const QString summary = QString::fromStdString(
              "Checksum valid (transcription check only; confirm 60-digit safety number out of band).\n\n"
              "Label: @" + decoded.label + "\n"
              "Account ID: " + short_hex(decoded.account_id) + "\n"
              "Device ID: " + short_hex(decoded.device_id) + "\n"
              "Root VK SHA-256: " + short_hex(decoded.root_vk_sha256) + "\n\n"
              "Add this peer to local Contacts as unverified?");
          if (QMessageBox::question(&window, QStringLiteral("Valid Pairing URI"), summary,
                                    QMessageBox::Yes | QMessageBox::No,
                                    QMessageBox::Yes) == QMessageBox::Yes) {
            core->upsert_contact(decoded.device_id, "@" + decoded.label,
                                 sealed::client::Trust::unverified);
            refresh();
          }
        } catch (const std::exception& ex) {
          QMessageBox::warning(&window, QStringLiteral("Invalid Pairing URI"),
                               QString::fromUtf8(ex.what()));
        }
      });
    }
    if (shell->emergency_terminate_btn) {
      QObject::connect(shell->emergency_terminate_btn, &QPushButton::clicked, &window, [&]() {
        // Emergency session termination: stop polling, cancel pending network/file
        // work, stop active audio/video capture & media workers, wipe transient
        // call secrets, clear cached UI/contact state, and lock the vault
        // (releasing in-memory keys so resumption requires fresh authentication).
        if (dm_poll_timer) dm_poll_timer->stop();
        file_cancel.store(true);
#if defined(SEALED_HAVE_SERVICES)
        cached_mb_cli.reset();
        cached_mb_port = 0;
        cached_mb_pin.clear();
#endif
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
        if (active_call) {
          active_call->hangup();
          active_call->deleteLater();
          active_call = nullptr;
          active_call_peer = {};
          active_call_id = {};
        }
        if (pending_offer) {
          pending_offer->cleanse();
          pending_offer.reset();
        }
        pending_offer_peer = {};
        if (incoming_dialog) {
          incoming_dialog->hide();
          incoming_dialog->deleteLater();
          incoming_dialog = nullptr;
        }
        if (call_overlay) {
          call_overlay->hide();
          call_overlay->deleteLater();
          call_overlay = nullptr;
          active_call_view = nullptr;
        } else if (active_call_view) {
          active_call_view->close();
          active_call_view = nullptr;
        }
#endif
        selected_peer_hex.clear();
        selected_peer_label.clear();
        unread_counts.clear();
        last_timeline_sig_by_peer.clear();
        cached_contacts.clear();
        shell->composer->clear();
        shell->timeline->clear_messages();
        shell->show_conversation(false);
        if (core->unlocked()) {
          core->lock();
        }
        refresh();
      });
    }

#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    auto refresh_av_devices = [&]() {
      const auto mics = QMediaDevices::audioInputs();
      const auto spks = QMediaDevices::audioOutputs();
      const auto cams = QMediaDevices::videoInputs();

      shell->mic_combo->blockSignals(true);
      shell->speaker_combo->blockSignals(true);
      shell->camera_combo->blockSignals(true);
      shell->mic_combo->clear();
      shell->speaker_combo->clear();
      shell->camera_combo->clear();

      if (mics.isEmpty()) {
        shell->mic_combo->addItem(QStringLiteral("(no microphone detected)"));
      } else {
        int cur = 0;
        for (int i = 0; i < mics.size(); ++i) {
          shell->mic_combo->addItem(mics[i].description());
          if (!selected_mic.isNull() && mics[i].id() == selected_mic.id()) cur = i;
        }
        shell->mic_combo->setCurrentIndex(cur);
        selected_mic = mics[cur];
      }
      if (spks.isEmpty()) {
        shell->speaker_combo->addItem(QStringLiteral("(no speaker detected)"));
      } else {
        int cur = 0;
        for (int i = 0; i < spks.size(); ++i) {
          shell->speaker_combo->addItem(spks[i].description());
          if (!selected_speaker.isNull() && spks[i].id() == selected_speaker.id()) cur = i;
        }
        shell->speaker_combo->setCurrentIndex(cur);
        selected_speaker = spks[cur];
      }
      if (cams.isEmpty()) {
        shell->camera_combo->addItem(QStringLiteral("(no camera detected)"));
      } else {
        int cur = 0;
        for (int i = 0; i < cams.size(); ++i) {
          shell->camera_combo->addItem(cams[i].description());
          if (!selected_cam.isNull() && cams[i].id() == selected_cam.id()) cur = i;
        }
        shell->camera_combo->setCurrentIndex(cur);
        selected_cam = cams[cur];
      }

      shell->mic_combo->blockSignals(false);
      shell->speaker_combo->blockSignals(false);
      shell->camera_combo->blockSignals(false);

#if defined(SEALED_HAVE_QT_PERMISSIONS)
      auto status_text = [](Qt::PermissionStatus s) -> QString {
        if (s == Qt::PermissionStatus::Granted) return QStringLiteral("Granted");
        if (s == Qt::PermissionStatus::Denied) return QStringLiteral("Denied (enable in macOS System Settings)");
        return QStringLiteral("Not yet requested");
      };
      shell->mic_perm_label->setText(
          QStringLiteral("Microphone permission: ") +
          status_text(qApp->checkPermission(QMicrophonePermission{})));
      shell->cam_perm_label->setText(
          QStringLiteral("Camera permission: ") +
          status_text(qApp->checkPermission(QCameraPermission{})));
#else
      shell->mic_perm_label->setText(QStringLiteral("Microphone permission: OS managed"));
      shell->cam_perm_label->setText(QStringLiteral("Camera permission: OS managed"));
#endif
    };

    refresh_av_devices();
    QObject::connect(shell->mic_combo, &QComboBox::currentIndexChanged, &window, [&](int idx) {
      const auto mics = QMediaDevices::audioInputs();
      if (idx >= 0 && idx < mics.size()) {
        selected_mic = mics[idx];
        if (active_call) active_call->set_audio_input_device(selected_mic);
      }
    });
    QObject::connect(shell->speaker_combo, &QComboBox::currentIndexChanged, &window, [&](int idx) {
      const auto spks = QMediaDevices::audioOutputs();
      if (idx >= 0 && idx < spks.size()) {
        selected_speaker = spks[idx];
        if (active_call) active_call->set_audio_output_device(selected_speaker);
      }
    });
    QObject::connect(shell->camera_combo, &QComboBox::currentIndexChanged, &window, [&](int idx) {
      const auto cams = QMediaDevices::videoInputs();
      if (idx >= 0 && idx < cams.size()) {
        selected_cam = cams[idx];
        if (active_call) active_call->set_camera_device(selected_cam);
      }
    });
    QObject::connect(shell->refresh_av_btn, &QPushButton::clicked, &window, refresh_av_devices);
    QObject::connect(shell->request_mic_btn, &QPushButton::clicked, &window, [&]() {
#if defined(SEALED_HAVE_QT_PERMISSIONS)
      qApp->requestPermission(QMicrophonePermission{}, &window,
                              [&](const QPermission&) { refresh_av_devices(); });
#else
      refresh_av_devices();
#endif
    });
    QObject::connect(shell->request_cam_btn, &QPushButton::clicked, &window, [&]() {
#if defined(SEALED_HAVE_QT_PERMISSIONS)
      qApp->requestPermission(QCameraPermission{}, &window,
                              [&](const QPermission&) { refresh_av_devices(); });
#else
      refresh_av_devices();
#endif
    });
#endif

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
      if (selected_peer_hex.size() != 64) {
        throw std::runtime_error("Select a conversation first");
      }
      return parse_hex32(selected_peer_hex.toStdString());
    };

    auto refresh_dm_timeline = [&](const sealed::client::DeviceId& peer, bool force = false) {
      const auto peer_hex = device_hex64(peer);
      const auto msgs = core->d2b_conversation_messages(peer);
      std::size_t acked_count = 0;
      std::size_t total_bytes = 0;
      for (const auto& m : msgs) {
        if (m.status == sealed::client::DirectMessageStatus::acked) ++acked_count;
        total_bytes += m.body.view().size();
      }
      const std::string sig_key =
          std::to_string(msgs.size()) + ":" + std::to_string(acked_count) + ":" +
          std::to_string(total_bytes) + ":" +
          (msgs.empty() ? std::string{} : full_hex(msgs.back().msg_id));
      if (!force && last_timeline_sig_by_peer[peer_hex] == sig_key) {
        return;
      }
      last_timeline_sig_by_peer[peer_hex] = sig_key;

      dm_timeline->clear_messages();
      QString last_day;
      const QDate today = QDate::currentDate();
      for (const auto& m : msgs) {
        if (m.timestamp_s > 0) {
          const QDate d = QDateTime::fromSecsSinceEpoch(m.timestamp_s).toLocalTime().date();
          QString day_lbl;
          if (d == today) {
            day_lbl = QStringLiteral("Today");
          } else if (d == today.addDays(-1)) {
            day_lbl = QStringLiteral("Yesterday");
          } else {
            day_lbl = d.toString(QStringLiteral("MMM d, yyyy"));
          }
          if (day_lbl != last_day) {
            last_day = day_lbl;
            dm_timeline->add_date(day_lbl);
          }
        }
        auto v = m.body.view();
        const QString time_str =
            m.timestamp_s > 0
                ? QDateTime::fromSecsSinceEpoch(m.timestamp_s).toLocalTime().toString(
                      QStringLiteral("HH:mm"))
                : QString();
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
        if (auto sig = sealed::preview_call::decode_signal(v)) {
          const bool out = m.direction == sealed::client::DirectMessageDirection::outgoing;
          QString ev;
          using SK = sealed::preview_call::SignalKind;
          if (sig->kind == SK::offer) ev = out ? QStringLiteral("Outgoing call") : QStringLiteral("Incoming call");
          else if (sig->kind == SK::accept) ev = QStringLiteral("Call connected");
          else if (sig->kind == SK::reject) ev = QStringLiteral("Call declined");
          else ev = QStringLiteral("Call ended");
          if (sig->video) ev += QStringLiteral(" · video");
          if (!time_str.isEmpty()) ev += QStringLiteral(" · ") + time_str;
          dm_timeline->add_call_event(ev);
          continue;
        }
#endif
        std::string body(reinterpret_cast<const char*>(v.data()), v.size());
        const bool out = m.direction == sealed::client::DirectMessageDirection::outgoing;
        QString status_badge;
        if (out) {
          status_badge = m.status == sealed::client::DirectMessageStatus::acked
                             ? QStringLiteral("✓✓")
                             : QStringLiteral("✓");
        }
        dm_timeline->add_bubble(out, QString::fromUtf8(body.data(), static_cast<int>(body.size())),
                                time_str, status_badge);
      }
      dm_timeline->scroll_to_bottom();
    };

    auto peer_trust_subtitle = [&](const sealed::client::DeviceId& peer,
                                   const QString& label) -> QString {
      QString sub;
      if (label.startsWith(QLatin1Char('@'))) {
        sub = label + QStringLiteral(" · ");
      }
      bool verified = false;
      for (const auto& c : cached_contacts) {
        if (c.peer == peer && c.trust == sealed::client::Trust::locally_marked) {
          verified = true;
          break;
        }
      }
      sub += verified ? QStringLiteral("PQ encrypted · Verified locally")
                      : QStringLiteral("PQ encrypted · Unverified");
      return sub;
    };

    auto select_conversation = [&](const QString& hex, const QString& label) {
      selected_peer_hex = hex;
      selected_peer_label = label;
      const bool had_unread = unread_counts[hex.toStdString()] > 0;
      unread_counts[hex.toStdString()] = 0;
      try {
        const auto peer = parse_hex32(hex.toStdString());
        shell->set_header(label, peer_trust_subtitle(peer, label));
        shell->show_conversation(true);
        refresh_dm_timeline(peer, true);
        if (had_unread) refresh();
      } catch (...) {
        shell->set_header(label, label.startsWith(QLatin1Char('@')) ? label : QString());
        shell->show_conversation(true);
      }
    };

    auto mailbox_endpoint = [&]() -> std::optional<sealed::client::NetworkEndpoint> {
      for (const auto& ep : core->network_endpoints()) {
        if (ep.role == "mailbox" && ep.h2_port != 0) {
          return ep;
        }
      }
      return std::nullopt;
    };

#if defined(SEALED_HAVE_SERVICES)
    auto mailbox_client = [&]() -> sealed::services::ServiceClient& {
      auto ep = mailbox_endpoint();
      if (!ep) {
        throw std::runtime_error("Mailbox transport required but endpoint not configured");
      }
      if (!cached_mb_cli || cached_mb_port != ep->h2_port || cached_mb_pin != ep->spki_pin_hex) {
        cached_mb_cli = std::make_unique<sealed::services::ServiceClient>(
            sealed::preview_transport::make_mailbox_client(*ep));
        cached_mb_port = ep->h2_port;
        cached_mb_pin = ep->spki_pin_hex;
      }
      return *cached_mb_cli;
    };
#endif

#if defined(SEALED_HAVE_SERVICES)
    auto flush_pending_outbox = [&]() -> sealed::preview_transport::OutboxFlushResult {
      return sealed::preview_transport::PendingWireOutbox::flush(
          outbox_dir, account.device,
          [&](const sealed::mailbox::ObjectId& oid, sealed::crypto::View w) {
            try {
              sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
            } catch (...) {
              cached_mb_cli.reset();
              sealed::preview_transport::mailbox_put_bytes(mailbox_client(), oid, w);
            }
          });
    };
#endif

    auto deliver_ack = [&](const sealed::client::DeviceId& peer, sealed::crypto::View ack) {
      if (ack.empty()) {
        return;
      }
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        const auto seq_path = root / "preview-seq" / (device_hex64(peer) + ".out");
        const auto seq = sealed::preview_transport::PendingWireOutbox::next_seq_for(
            outbox_dir, peer, sealed::preview_transport::load_seq(seq_path));
        // Write-ahead: persist encrypted ACK ciphertext + advance seq BEFORE network put
        // so a transient mailbox drop never loses the ACK or stalls receiver seq progression.
        sealed::preview_transport::PendingWireOutbox::enqueue(outbox_dir, peer, seq, ack);
        sealed::preview_transport::store_seq(seq_path, seq + 1);
        const auto fr = flush_pending_outbox();
        if (fr.remaining > 0) {
          dm_spool_status->setText(
              QStringLiteral("ACK queued offline (%1 pending retry)")
                  .arg(static_cast<qulonglong>(fr.remaining)));
        }
        return;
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

    auto close_call_ui = [&]() {
      if (incoming_dialog) {
        incoming_dialog->hide();
        incoming_dialog->deleteLater();
        incoming_dialog = nullptr;
      }
      if (call_overlay) {
        call_overlay->hide();
        call_overlay->deleteLater();
        call_overlay = nullptr;
        active_call_view = nullptr;
      }
      shell->show_conversation(selected_peer_hex.size() == 64);
    };

    auto handle_inbound_plaintext = [&](const sealed::client::DeviceId& peer,
                                        sealed::crypto::View body) -> bool {
#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
      if (auto sig = sealed::preview_call::decode_signal(body)) {
        QString label = selected_peer_label;
        if (label.isEmpty()) label = QString::fromStdString(short_hex(peer));
        for (const auto& c : cached_contacts) {
          if (c.peer == peer) {
            label = QString::fromStdString(c.label.empty() ? short_hex(c.peer) : c.label);
            break;
          }
        }
        if (sig->kind == sealed::preview_call::SignalKind::offer) {
          if (active_call || pending_offer || !sig->udp_port ||
              std::all_of(sig->secret.begin(), sig->secret.end(), [](auto b) { return b == 0; }))
            return true;
          pending_offer = *sig;
          pending_offer_peer = peer;
          dm_spool_status->setText(sig->video ? QStringLiteral("Incoming video call…")
                                              : QStringLiteral("Incoming audio call…"));
          if (incoming_dialog) {
            incoming_dialog->hide();
            incoming_dialog->deleteLater();
          }
          incoming_dialog = new sealed::messenger::IncomingCallDialog(
              label, label.startsWith(QLatin1Char('@')) ? label : QString(), sig->video, &window);
          QObject::connect(incoming_dialog->accept, &QPushButton::clicked, &window, [&]() {
            if (dm_accept_call) dm_accept_call();
          });
          QObject::connect(incoming_dialog->decline, &QPushButton::clicked, &window, [&]() {
            if (dm_reject_call) dm_reject_call();
          });
          QObject::connect(incoming_dialog, &QDialog::rejected, incoming_dialog, [&]() {
            if (dm_reject_call && pending_offer) dm_reject_call();
          });
          QTimer::singleShot(45000, incoming_dialog, [&, id = sig->call_id]() {
            if (pending_offer && pending_offer->call_id == id && dm_reject_call) dm_reject_call();
          });
          incoming_dialog->show();
          incoming_dialog->raise();
          incoming_dialog->activateWindow();
        } else if (sig->kind == sealed::preview_call::SignalKind::accept && active_call) {
          if (!sig->udp_port || peer != active_call_peer || sig->call_id != active_call_id ||
              active_call->video_enabled() != sig->video) {
            return true;
          }
          active_call->set_peer_endpoint(sig->udp_port);
          dm_spool_status->setText(QStringLiteral("Connected"));
          if (active_call_view) active_call_view->mark_connected();
        } else if (sig->kind == sealed::preview_call::SignalKind::reject ||
                   sig->kind == sealed::preview_call::SignalKind::end) {
          const bool matches_active =
              active_call && peer == active_call_peer && sig->call_id == active_call_id;
          const bool matches_pending =
              pending_offer && peer == pending_offer_peer && sig->call_id == pending_offer->call_id;
          if (!matches_active && !matches_pending) {
            return true;
          }
          if (active_call) {
            active_call->hangup();
            active_call->deleteLater();
            active_call = nullptr;
            active_call_peer = {};
            active_call_id = {};
          }
          if (pending_offer) {
            pending_offer->cleanse();
            pending_offer.reset();
          }
          pending_offer_peer = {};
          close_call_ui();
          dm_spool_status->setText(QStringLiteral("Call ended"));
        }
        return true;
      }
#else
      (void)peer;
      (void)body;

#endif
      return false;
    };

    auto lookup_preview_handle = [&](const sealed::client::DeviceId& peer) -> std::string {
      const char* ph = std::getenv("SEALED_PREVIEW_HOME");
      if (!ph || !*ph) return {};
      const auto idx_dir = std::filesystem::path(ph) / "username-index";
      if (!std::filesystem::exists(idx_dir)) return {};
      const auto target = device_hex64(peer);
      std::error_code ec;
      for (const auto& entry : std::filesystem::directory_iterator(idx_dir, ec)) {
        if (!entry.is_regular_file()) continue;
        std::ifstream in(entry.path());
        std::string devhex;
        std::getline(in, devhex);
        if (devhex == target) {
          return "@" + entry.path().filename().string();
        }
      }
      return {};
    };

    auto publish_identity_to_mailbox = [&]() -> std::uint64_t {
#if defined(SEALED_HAVE_SERVICES)
      auto& cli = mailbox_client();
      auto bundle = core->d2b_export_prekey_bundle();
      auto root_vk = core->export_root_verify_key();
      // Fresh generation so each published SLPK1 is a distinct one-time mailbox object.
      const auto gen_path = root / "preview-seq" / "prekey.gen";
      auto gen = sealed::preview_transport::load_seq(gen_path) + 1;
      sealed::preview_transport::store_seq(gen_path, gen);
      try {
        sealed::preview_transport::mailbox_put_bytes(
            cli, sealed::preview_transport::prekey_oid(account.device, gen), bundle);
        sealed::preview_transport::mailbox_put_bytes(
            cli, sealed::preview_transport::vk_oid(account.device), root_vk);
      } catch (...) {
        cached_mb_cli.reset();
        auto& fresh = mailbox_client();
        sealed::preview_transport::mailbox_put_bytes(
            fresh, sealed::preview_transport::prekey_oid(account.device, gen), bundle);
        sealed::preview_transport::mailbox_put_bytes(
            fresh, sealed::preview_transport::vk_oid(account.device), root_vk);
      }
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
      bool was_call_signal = false;
      if (!res.plaintext.view().empty()) {
        was_call_signal =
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
      // Ensure peer appears cleanly in contacts (with @handle if indexed) preserving any existing trust.
      const auto peer_hex_full = QString::fromStdString(device_hex64(res.peer_device));
      bool known_contact = false;
      QString label = peer_hex_full.left(8);
      for (const auto& c : core->contacts()) {
        if (c.peer == res.peer_device) {
          known_contact = true;
          label = QString::fromStdString(c.label.empty() ? short_hex(c.peer) : c.label);
          break;
        }
      }
      if (!known_contact) {
        const auto h = lookup_preview_handle(res.peer_device);
        const std::string store_lbl = h.empty() ? short_hex(res.peer_device) : h;
        try {
          core->upsert_contact(res.peer_device, store_lbl, sealed::client::Trust::unverified);
        } catch (...) {
        }
        label = QString::fromStdString(store_lbl);
      }
      if (!was_call_signal && res.kind != sealed::client::DirectWireEvent::received_ack &&
          selected_peer_hex != peer_hex_full) {
        unread_counts[peer_hex_full.toStdString()] += 1;
      }
      if (selected_peer_hex.isEmpty()) {
        select_conversation(peer_hex_full, label);
        refresh();
      } else if (selected_peer_hex == peer_hex_full) {
        refresh_dm_timeline(res.peer_device);
        refresh();
      } else {
        refresh();
      }
      return res;
    };

    auto ensure_peer_pinned = [&](const sealed::client::DeviceId& peer,
                                  const std::string& label_hint = {}) {
      try {
        (void)core->compute_peer_safety_number(peer);
        return;  // already pinned in vault
      } catch (...) {
      }
      if (std::getenv("SEALED_LAN_IP")) {
        const auto* home = std::getenv("SEALED_PREVIEW_HOME");
        if (!home) throw std::runtime_error("Missing LAN configuration");
        const auto path = std::filesystem::path(home) / "lan-keys" / device_hex64(peer);
        const auto key = read_entire_file(path);
        core->pin_peer_identity(peer, key, lookup_preview_handle(peer), sealed::client::Trust::unverified);
        return;
      }
      const std::string resolved_label =
          !label_hint.empty() ? label_hint
                              : ([&]() {
                                  auto h = lookup_preview_handle(peer);
                                  return h.empty() ? std::string("preview-peer") : h;
                                })();
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        auto& cli = mailbox_client();
        auto oid = sealed::preview_transport::vk_oid(peer);
        auto fetched = sealed::preview_transport::mailbox_fetch(cli, oid);
        if (fetched.status == sealed::preview_transport::FetchStatus::transport_error) {
          cached_mb_cli.reset();
          fetched = sealed::preview_transport::mailbox_fetch(mailbox_client(), oid);
        }
        if (fetched.status == sealed::preview_transport::FetchStatus::ok) {
          core->pin_peer_identity(peer, fetched.bytes, resolved_label,
                                  sealed::client::Trust::unverified);
          return;
        }
        if (fetched.status == sealed::preview_transport::FetchStatus::transport_error) {
          throw std::runtime_error("Mailbox error loading peer identity: " + fetched.error);
        }
      }
#endif
      if (allow_spool) {
        const auto vk_path = spool_root / device_hex64(peer) / "identity.vk";
        if (std::filesystem::exists(vk_path)) {
          auto vk = read_entire_file(vk_path);
          core->pin_peer_identity(peer, vk, resolved_label, sealed::client::Trust::unverified);
          return;
        }
      }
      throw std::runtime_error(
          "Peer identity not pinned. Peer must Publish Identity over the mailbox.");
    };

    auto load_peer_prekey = [&](const sealed::client::DeviceId& peer) -> sealed::crypto::Bytes {
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        auto& cli = mailbox_client();
        const auto seen_path = root / "preview-seq" / (device_hex64(peer) + ".prekey-seen");
        auto seen = sealed::preview_transport::load_seq(seen_path);
        // Probe next generations: each GET consumes an available published SLPK1 object.
        for (std::uint64_t gen = seen + 1; gen <= seen + 16; ++gen) {
          auto oid = sealed::preview_transport::prekey_oid(peer, gen);
          auto fetched = sealed::preview_transport::mailbox_fetch(cli, oid);
          if (fetched.status == sealed::preview_transport::FetchStatus::transport_error) {
            cached_mb_cli.reset();
            throw std::runtime_error("Mailbox error loading peer prekey: " + fetched.error);
          }
          if (fetched.status == sealed::preview_transport::FetchStatus::ok) {
            sealed::preview_transport::store_seq(seen_path, gen);
            return std::move(fetched.bytes);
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
          "Peer prekey unavailable. Peer must be signed in on the mailbox.");
    };

    auto deliver_outbound_wire = [&](const sealed::client::DeviceId& peer, sealed::crypto::View wire) {
#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox) {
        const auto seq_path = root / "preview-seq" / (device_hex64(peer) + ".out");
        const auto seq = sealed::preview_transport::PendingWireOutbox::next_seq_for(
            outbox_dir, peer, sealed::preview_transport::load_seq(seq_path));
        // Write-ahead: durably enqueue encrypted wire BEFORE network put so an offline
        // mailbox never silently discards an already-ratcheted D2b ciphertext.
        sealed::preview_transport::PendingWireOutbox::enqueue(outbox_dir, peer, seq, wire);
        sealed::preview_transport::store_seq(seq_path, seq + 1);
        const auto fr = flush_pending_outbox();
        if (fr.remaining == 0) {
          dm_spool_status->setText(
              QStringLiteral("Sent via PQ mailbox HTTP/2 (seq %1, %2 bytes)")
                  .arg(static_cast<qulonglong>(seq))
                  .arg(static_cast<qulonglong>(wire.size())));
        } else {
          dm_spool_status->setText(
              QStringLiteral("Offline — queued encrypted ciphertext (%1 pending retry)")
                  .arg(static_cast<qulonglong>(fr.remaining)));
        }
        return;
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
            core->pin_peer_identity(peer, vk, "preview-peer", sealed::client::Trust::unverified);
          } catch (...) {
          }
        }
      }

#if defined(SEALED_HAVE_SERVICES)
      if (prefer_mailbox && mailbox_endpoint().has_value()) {
        // Flush any encrypted outbound messages or ACKs queued while offline/reconnecting.
        if (sealed::preview_transport::PendingWireOutbox::pending_count(outbox_dir) > 0) {
          const auto fr = flush_pending_outbox();
          if (fr.flushed > 0) {
            dm_spool_status->setText(
                QStringLiteral("Flushed %1 queued encrypted wire(s) after reconnect (%2 remaining)")
                    .arg(static_cast<qulonglong>(fr.flushed))
                    .arg(static_cast<qulonglong>(fr.remaining)));
          }
        }
        struct PollPeer {
          sealed::client::DeviceId peer{};
          std::string label;
        };
        std::vector<PollPeer> poll_peers;
        std::set<std::string> seen_hex;
        for (const auto& c : core->contacts()) {
          const auto h = device_hex64(c.peer);
          if (h != self_hex && seen_hex.insert(h).second) {
            poll_peers.push_back(PollPeer{c.peer, c.label});
          }
        }
        // Also poll username-index peers so incoming first-contact messages succeed
        // even before the recipient manually searches for the sender.
        if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
          const auto idx_dir = std::filesystem::path(ph) / "username-index";
          std::error_code ec;
          if (std::filesystem::exists(idx_dir, ec)) {
            for (const auto& entry : std::filesystem::directory_iterator(idx_dir, ec)) {
              if (!entry.is_regular_file()) continue;
              std::ifstream in(entry.path());
              std::string devhex;
              std::getline(in, devhex);
              if (devhex.size() == 64 && devhex != self_hex && seen_hex.insert(devhex).second) {
                try {
                  poll_peers.push_back(
                      PollPeer{parse_hex32(devhex), "@" + entry.path().filename().string()});
                } catch (...) {
                }
              }
            }
          }
        }

        try {
          // Reacquire the client for each fetch; nested operations may reset the cache.
          for (const auto& pp : poll_peers) {
            try {
              const auto phex = device_hex64(pp.peer);
              const auto seq_path = root / "preview-seq" / (phex + ".in");
              auto seq = sealed::preview_transport::load_seq(seq_path);
              for (std::uint64_t try_seq = seq; try_seq < seq + 8; ++try_seq) {
                auto oid = sealed::preview_transport::dm_oid(account.device, pp.peer, try_seq);
                auto fetched = sealed::preview_transport::mailbox_fetch(mailbox_client(), oid);
                if (fetched.status == sealed::preview_transport::FetchStatus::not_found) {
                  break;
                }
                if (fetched.status == sealed::preview_transport::FetchStatus::transport_error) {
                  cached_mb_cli.reset();
                  dm_spool_status->setText(
                      QStringLiteral("Mailbox poll error: %1").arg(QString::fromStdString(fetched.error)));
                  break;
                }
                ensure_peer_pinned(pp.peer, pp.label);
                auto res = process_received_wire(std::move(fetched.bytes));
                sealed::preview_transport::store_seq(seq_path, try_seq + 1);
                dm_spool_status->setText(
                    QStringLiteral("Mailbox delivered wire from %1")
                        .arg(QString::fromStdString(device_hex64(res.peer_device).substr(0, 16) +
                                                    "...")));
              }
            } catch (const std::exception& peer_ex) {
              dm_spool_status->setText(
                  QStringLiteral("Inbox poll (%1): %2")
                      .arg(QString::fromStdString(pp.label.empty() ? short_hex(pp.peer) : pp.label),
                           QString::fromUtf8(peer_ex.what())));
            }
          }
        } catch (const std::exception& ex) {
          cached_mb_cli.reset();
          dm_spool_status->setText(QStringLiteral("Mailbox poll: %1").arg(QString::fromUtf8(ex.what())));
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

    dm_poll_timer = new QTimer(&window);
    QObject::connect(dm_poll_timer, &QTimer::timeout, &window, drain_preview_inbox);
    dm_poll_timer->start(750);

    QObject::connect(shell->overflow_btn, &QToolButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        auto peer = selected_peer();
        ensure_peer_pinned(peer);
        std::string cur_label = selected_peer_label.toStdString();
        sealed::client::Trust cur_trust = sealed::client::Trust::unverified;
        for (const auto& c : cached_contacts) {
          if (c.peer == peer) {
            if (!c.label.empty()) cur_label = c.label;
            cur_trust = c.trust;
            break;
          }
        }
        const auto sn = core->compute_peer_safety_number(peer);
        QDialog info_dlg(&window);
        info_dlg.setWindowTitle(QStringLiteral("Contact & Safety Number"));
        info_dlg.setModal(true);
        info_dlg.setMinimumWidth(420);
        auto* vlay = new QVBoxLayout(&info_dlg);
        vlay->setContentsMargins(20, 20, 20, 20);
        vlay->setSpacing(12);
        auto* hdr = new QHBoxLayout();
        auto* av = new QLabel();
        const QString disp = QString::fromStdString(cur_label);
        av->setPixmap(sealed::messenger::make_avatar(disp, 48));
        auto* ttl_col = new QVBoxLayout();
        auto* name_lbl = new QLabel(disp);
        name_lbl->setStyleSheet(QStringLiteral("font-size:16px;font-weight:700;color:#E9EDEF;"));
        auto* trust_lbl = new QLabel(
            cur_trust == sealed::client::Trust::locally_marked
                ? QStringLiteral("Verified locally on this device")
                : QStringLiteral("Unverified — compare this 60-digit safety number in person"));
        trust_lbl->setWordWrap(true);
        trust_lbl->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12px;"));
        ttl_col->addWidget(name_lbl);
        ttl_col->addWidget(trust_lbl);
        hdr->addWidget(av);
        hdr->addLayout(ttl_col, 1);
        vlay->addLayout(hdr);

        auto* sn_title = new QLabel(QStringLiteral("60-Digit Safety Number (ML-DSA-65 / Device Identity)"));
        sn_title->setStyleSheet(QStringLiteral("color:#8696A0;font-size:12px;font-weight:600;"));
        vlay->addWidget(sn_title);
        auto* sn_box = new QLabel(QString::fromStdString(sn));
        sn_box->setWordWrap(true);
        sn_box->setTextInteractionFlags(Qt::TextSelectableByMouse);
        sn_box->setStyleSheet(QStringLiteral(
            "background:#111B21;border:1px solid #2A3942;border-radius:10px;"
            "padding:12px;font-family:Menlo,monospace;font-size:13px;color:#E9EDEF;"));
        vlay->addWidget(sn_box);

        auto* btn_row = new QHBoxLayout();
        auto* toggle_btn = new QPushButton(
            cur_trust == sealed::client::Trust::locally_marked
                ? QStringLiteral("Clear Local Verification")
                : QStringLiteral("Mark Verified"));
        toggle_btn->setObjectName(QStringLiteral("accentBtn"));
        auto* close_btn = new QPushButton(QStringLiteral("Close"));
        btn_row->addWidget(toggle_btn);
        btn_row->addStretch(1);
        btn_row->addWidget(close_btn);
        vlay->addLayout(btn_row);

        QObject::connect(toggle_btn, &QPushButton::clicked, &info_dlg, [&]() {
          const auto next_trust =
              cur_trust == sealed::client::Trust::locally_marked
                  ? sealed::client::Trust::unverified
                  : sealed::client::Trust::locally_marked;
          core->upsert_contact(peer, cur_label, next_trust);
          cur_trust = next_trust;
          refresh();
          shell->set_header(disp, peer_trust_subtitle(peer, disp));
          info_dlg.accept();
        });
        QObject::connect(close_btn, &QPushButton::clicked, &info_dlg, &QDialog::accept);
        info_dlg.exec();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Safety Number Error"), QString::fromUtf8(ex.what()));
      }
    });
    dm_msg_edit->set_send_action([&]() { dm_send_btn->click(); });

    QObject::connect(dm_send_btn, &QToolButton::clicked, &window, [&]() {
      try {
        if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
        // Username search: resolve @handle via local preview username-index when present.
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

#if defined(SEALED_HAVE_MEDIA_CALL) && defined(SEALED_HAVE_QT_MULTIMEDIA)
    auto send_call_signal = [&](const sealed::client::DeviceId& peer,
                                const sealed::preview_call::CallSignal& sig) {
      ensure_peer_pinned(peer);
      auto body = sealed::preview_call::encode_signal(sig);
      struct Wipe {
        sealed::crypto::Bytes& bytes;
        ~Wipe() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
      } wipe{body};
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

    auto show_active_call_view = [&](const QString& name, bool video) {
      if (call_overlay) {
        call_overlay->hide();
        call_overlay->deleteLater();
        call_overlay = nullptr;
        active_call_view = nullptr;
      }
      auto* dlg = new QDialog(&window);
      dlg->setWindowTitle(video ? QStringLiteral("Video call") : QStringLiteral("Audio call"));
      dlg->setModal(true);
      dlg->setStyleSheet(QStringLiteral("QDialog{background:#0B141A;}"));
      dlg->resize(window.size());
      auto* lay = new QVBoxLayout(dlg);
      lay->setContentsMargins(0, 0, 0, 0);
      const QString sub = name.startsWith(QLatin1Char('@')) ? name : QString();
      active_call_view = new sealed::messenger::ActiveCallView(name, video, sub, dlg);
      lay->addWidget(active_call_view);
      call_overlay = dlg;
      QObject::connect(dlg, &QDialog::rejected, dlg, [&, dlg]() {
        if (call_overlay == dlg && dm_end_call) dm_end_call();
      });
      QObject::connect(active_call_view->end, &QToolButton::clicked, dlg, [&]() {
        if (dm_end_call) dm_end_call();
      });
      QObject::connect(active_call_view->mute, &QToolButton::clicked, dlg, [&]() {
        if (!active_call) return;
        call_muted = !call_muted;
        active_call->set_muted(call_muted);
        if (active_call_view) active_call_view->set_muted(call_muted);
      });
      QObject::connect(active_call_view->camera, &QToolButton::clicked, dlg, [&]() {
        if (!active_call || !active_call_view) return;
        call_camera_off = !call_camera_off;
        active_call->set_camera_enabled(!call_camera_off);
        active_call_view->set_camera_off(call_camera_off);
      });
      QObject::connect(active_call_view->speaker, &QToolButton::clicked, dlg, [&]() {
        QMenu menu(active_call_view);
        auto* spk_hdr = menu.addAction(QStringLiteral("Speaker / Output"));
        spk_hdr->setEnabled(false);
        for (const auto& dev : QMediaDevices::audioOutputs()) {
          auto* act = menu.addAction(dev.description());
          act->setCheckable(true);
          act->setChecked(!selected_speaker.isNull() && dev.id() == selected_speaker.id());
          QObject::connect(act, &QAction::triggered, dlg, [&, dev]() {
            selected_speaker = dev;
            if (active_call) active_call->set_audio_output_device(dev);
            refresh_av_devices();
          });
        }
        menu.addSeparator();
        auto* mic_hdr = menu.addAction(QStringLiteral("Microphone / Input"));
        mic_hdr->setEnabled(false);
        for (const auto& dev : QMediaDevices::audioInputs()) {
          auto* act = menu.addAction(dev.description());
          act->setCheckable(true);
          act->setChecked(!selected_mic.isNull() && dev.id() == selected_mic.id());
          QObject::connect(act, &QAction::triggered, dlg, [&, dev]() {
            selected_mic = dev;
            if (active_call) active_call->set_audio_input_device(dev);
            refresh_av_devices();
          });
        }
        if (video) {
          menu.addSeparator();
          auto* cam_hdr = menu.addAction(QStringLiteral("Camera"));
          cam_hdr->setEnabled(false);
          for (const auto& dev : QMediaDevices::videoInputs()) {
            auto* act = menu.addAction(dev.description());
            act->setCheckable(true);
            act->setChecked(!selected_cam.isNull() && dev.id() == selected_cam.id());
            QObject::connect(act, &QAction::triggered, dlg, [&, dev]() {
              selected_cam = dev;
              if (active_call) active_call->set_camera_device(dev);
              refresh_av_devices();
            });
          }
        }
        menu.exec(active_call_view->speaker->mapToGlobal(QPoint(0, -menu.sizeHint().height())));
      });
      dlg->show();
      dlg->raise();
      dlg->activateWindow();
    };

    auto require_media_access = [](bool video) {
      if (!sealed::media_call::OpusCodec::available()) throw std::runtime_error("Opus unavailable");
#if defined(SEALED_HAVE_QT_PERMISSIONS)
      if (qApp->checkPermission(QMicrophonePermission{}) != Qt::PermissionStatus::Granted ||
          (video && qApp->checkPermission(QCameraPermission{}) != Qt::PermissionStatus::Granted))
        throw std::runtime_error("Grant media permissions before calling");
#else
      (void)video;
#endif
    };
    auto launch_outbound_call = [&](bool video, const sealed::client::DeviceId& intended) {
      require_media_access(video);
      if (selected_peer() != intended) throw std::runtime_error("Selected contact changed");
      if (active_call || pending_offer) throw std::runtime_error("Finish the current call first");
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
        active_call = nullptr;
      }
      call_muted = false;
      call_camera_off = false;
      show_active_call_view(selected_peer_label.isEmpty() ? QStringLiteral("Contact")
                                                          : selected_peer_label,
                            video);
      QLabel* remote = active_call_view ? active_call_view->remote_video_label() : nullptr;
      QLabel* local = active_call_view ? active_call_view->local_preview_label() : nullptr;
      sealed::preview_call::AudioCallSession::DeviceConfig dev_cfg{
          selected_mic, selected_speaker, selected_cam};
      active_call = new sealed::preview_call::AudioCallSession(
          &window, account.device, peer, call_id, session_id, 1, 2, offer.secret, video, dev_cfg);
      if (remote) {
        active_call->set_remote_video_callback([remote](const QImage& img) {
          remote->setPixmap(QPixmap::fromImage(
              img.scaled(remote->size(), Qt::KeepAspectRatio, Qt::SmoothTransformation)));
        });
      }
      if (local) {
        active_call->set_local_video_callback([local](const QImage& img) {
          local->setPixmap(QPixmap::fromImage(
              img.scaled(local->size(), Qt::KeepAspectRatio, Qt::SmoothTransformation)));
        });
      }
      active_call_peer = peer;
      active_call_id = offer.call_id;
      QTimer::singleShot(45000, active_call, [&, id = offer.call_id]() {
        if (active_call && active_call_id == id && !active_call->connected_to_peer() && dm_end_call)
          dm_end_call();
      });
      offer.udp_port = active_call->local_port();
      try {
        send_call_signal(peer, offer);
      } catch (...) {
        offer.cleanse();
        active_call->hangup();
        active_call->deleteLater();
        active_call = nullptr;
        active_call_peer = {};
        active_call_id = {};
        close_call_ui();
        throw;
      }
      offer.cleanse();
      QString status_msg = video ? QStringLiteral("Video calling…") : QStringLiteral("Calling…");
      if (!active_call->last_error().empty()) {
        status_msg += QStringLiteral(" (") + QString::fromStdString(active_call->last_error()) +
                      QStringLiteral(")");
      }
      if (active_call_view) {
        active_call_view->set_status(status_msg);
      }
      dm_spool_status->setText(status_msg);
      refresh_av_devices();
    };

    auto start_outbound_call = [&](bool video) {
      const auto intended = selected_peer();
      if (!core->unlocked()) throw std::runtime_error("Unlock vault first");
#if defined(SEALED_HAVE_QT_PERMISSIONS)
      if (qApp->checkPermission(QMicrophonePermission{}) == Qt::PermissionStatus::Undetermined) {
        qApp->requestPermission(QMicrophonePermission{}, &window, [&, video, intended](const QPermission&) {
          if (video &&
              qApp->checkPermission(QCameraPermission{}) == Qt::PermissionStatus::Undetermined) {
            qApp->requestPermission(QCameraPermission{}, &window, [&, video, intended](const QPermission&) {
              try {
                launch_outbound_call(video, intended);
              } catch (const std::exception& ex) {
                QMessageBox::warning(&window, QStringLiteral("Call Error"), QString::fromUtf8(ex.what()));
              }
            });
            return;
          }
          try {
            launch_outbound_call(video, intended);
          } catch (const std::exception& ex) {
            QMessageBox::warning(&window, QStringLiteral("Call Error"), QString::fromUtf8(ex.what()));
          }
        });
        return;
      }
      if (video && qApp->checkPermission(QCameraPermission{}) == Qt::PermissionStatus::Undetermined) {
        qApp->requestPermission(QCameraPermission{}, &window, [&, video, intended](const QPermission&) {
          try {
            launch_outbound_call(video, intended);
          } catch (const std::exception& ex) {
            QMessageBox::warning(&window, QStringLiteral("Video Call Error"),
                                 QString::fromUtf8(ex.what()));
          }
        });
        return;
      }
#endif
      launch_outbound_call(video, intended);
    };

    dm_accept_call = [&]() {
      if (!pending_offer) return;
      auto launch_accept = [&, id = pending_offer->call_id, caller = pending_offer_peer]() {
        if (!pending_offer || pending_offer->call_id != id || pending_offer_peer != caller ||
            active_call || !core->unlocked()) return;
        require_media_access(pending_offer->video);
        if (!pending_offer) throw std::runtime_error("No pending call");
        auto peer = pending_offer_peer;
        if (peer == sealed::client::DeviceId{}) {
          throw std::runtime_error("Incoming call peer identity missing");
        }
        sealed::media_call::CallId call_id{};
        sealed::media_call::SessionId session_id{};
        std::copy(pending_offer->call_id.begin(), pending_offer->call_id.end(), call_id.begin());
        auto sid = sealed::crypto::sha256(pending_offer->secret);
        std::copy(sid.begin(), sid.end(), session_id.begin());
        if (active_call) {
          active_call->hangup();
          active_call->deleteLater();
          active_call = nullptr;
        }
        QString label;
        for (const auto& c : cached_contacts) {
          if (c.peer == peer) {
            label = QString::fromStdString(c.label.empty() ? short_hex(c.peer) : c.label);
            break;
          }
        }
        if (label.isEmpty()) label = QString::fromStdString(short_hex(peer));
        const bool video = pending_offer->video;
        call_muted = false;
        call_camera_off = false;
        show_active_call_view(label, video);
        QLabel* remote = active_call_view ? active_call_view->remote_video_label() : nullptr;
        QLabel* local = active_call_view ? active_call_view->local_preview_label() : nullptr;
        sealed::preview_call::AudioCallSession::DeviceConfig dev_cfg{
            selected_mic, selected_speaker, selected_cam};
        active_call = new sealed::preview_call::AudioCallSession(
            &window, account.device, peer, call_id, session_id, 2, 1, pending_offer->secret, video,
            dev_cfg);
        if (remote) {
          active_call->set_remote_video_callback([remote](const QImage& img) {
            remote->setPixmap(QPixmap::fromImage(
                img.scaled(remote->size(), Qt::KeepAspectRatio, Qt::SmoothTransformation)));
          });
        }
        if (local) {
          active_call->set_local_video_callback([local](const QImage& img) {
            local->setPixmap(QPixmap::fromImage(
                img.scaled(local->size(), Qt::KeepAspectRatio, Qt::SmoothTransformation)));
          });
        }
        active_call_peer = peer;
        active_call_id = pending_offer->call_id;

        sealed::preview_call::CallSignal acc = *pending_offer;
        acc.cleanse();
        acc.kind = sealed::preview_call::SignalKind::accept;
        acc.udp_port = active_call->local_port();
        try {
          send_call_signal(peer, acc);
          active_call->set_peer_endpoint(pending_offer->udp_port);
        } catch (...) {
          acc.cleanse();
          active_call->hangup();
          active_call->deleteLater();
          active_call = nullptr;
          active_call_peer = {};
          active_call_id = {};
          close_call_ui();
          throw;
        }
        acc.cleanse();
        pending_offer->cleanse();
        pending_offer.reset();
        pending_offer_peer = {};
        if (incoming_dialog) {
          incoming_dialog->hide();
          incoming_dialog->deleteLater();
          incoming_dialog = nullptr;
        }
        if (active_call_view) {
          active_call_view->mark_connected();
          if (!active_call->last_error().empty()) {
            active_call_view->set_status(QStringLiteral("Connected (") +
                                         QString::fromStdString(active_call->last_error()) +
                                         QStringLiteral(")"));
          }
        }
        dm_spool_status->setText(QStringLiteral("Connected"));
        refresh_av_devices();
      };
      try {
#if defined(SEALED_HAVE_QT_PERMISSIONS)
        if (qApp->checkPermission(QMicrophonePermission{}) == Qt::PermissionStatus::Undetermined) {
          qApp->requestPermission(QMicrophonePermission{}, &window, [&, launch_accept](const QPermission&) {
            if (pending_offer && pending_offer->video &&
                qApp->checkPermission(QCameraPermission{}) == Qt::PermissionStatus::Undetermined) {
              qApp->requestPermission(QCameraPermission{}, &window, [&, launch_accept](const QPermission&) {
                try {
                  launch_accept();
                } catch (const std::exception& ex) {
                  QMessageBox::warning(&window, QStringLiteral("Accept Error"), QString::fromUtf8(ex.what()));
                }
              });
              return;
            }
            try {
              launch_accept();
            } catch (const std::exception& ex) {
              QMessageBox::warning(&window, QStringLiteral("Accept Error"), QString::fromUtf8(ex.what()));
            }
          });
          return;
        }
        if (pending_offer && pending_offer->video &&
            qApp->checkPermission(QCameraPermission{}) == Qt::PermissionStatus::Undetermined) {
          qApp->requestPermission(QCameraPermission{}, &window, [&, launch_accept](const QPermission&) {
            try {
              launch_accept();
            } catch (const std::exception& ex) {
              QMessageBox::warning(&window, QStringLiteral("Accept Error"), QString::fromUtf8(ex.what()));
            }
          });
          return;
        }
#endif
        launch_accept();
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Accept Error"), QString::fromUtf8(ex.what()));
      }
    };

    dm_reject_call = [&]() {
      try {
        if (!pending_offer) return;
        auto peer = pending_offer_peer;
        sealed::preview_call::CallSignal rej = *pending_offer;
        rej.cleanse();
        rej.kind = sealed::preview_call::SignalKind::reject;
        rej.cleanse();
        if (peer != sealed::client::DeviceId{}) {
          try {
            send_call_signal(peer, rej);
          } catch (const std::exception& ex) {
            dm_spool_status->setText(
                QStringLiteral("Call declined (signal not delivered: %1)")
                    .arg(QString::fromUtf8(ex.what())));
          }
        }
        if (pending_offer) pending_offer->cleanse();
        pending_offer.reset();
        pending_offer_peer = {};
        if (incoming_dialog) {
          incoming_dialog->hide();
          incoming_dialog->deleteLater();
          incoming_dialog = nullptr;
        }
        if (!dm_spool_status->text().startsWith(QStringLiteral("Call declined"))) {
          dm_spool_status->setText(QStringLiteral("Call declined"));
        }
        if (peer != sealed::client::DeviceId{}) {
          if (selected_peer_hex == QString::fromStdString(device_hex64(peer))) {
            refresh_dm_timeline(peer);
          }
          refresh();
        }
      } catch (const std::exception& ex) {
        if (pending_offer) pending_offer->cleanse();
        pending_offer.reset();
        pending_offer_peer = {};
        if (incoming_dialog) {
          incoming_dialog->hide();
          incoming_dialog->deleteLater();
          incoming_dialog = nullptr;
        }
        QMessageBox::warning(&window, QStringLiteral("Reject Error"), QString::fromUtf8(ex.what()));
      }
    };

    dm_end_call = [&]() {
      // Local media cleanup must always succeed, even when signaling fails.
      const auto peer = active_call_peer;
      const auto call_id = active_call_id;
      if (active_call) active_call->hangup();
      try {
        if (active_call && peer != sealed::client::DeviceId{}) {
          try {
            sealed::preview_call::CallSignal end{};
            end.kind = sealed::preview_call::SignalKind::end;
            end.call_id = call_id;
            send_call_signal(peer, end);
          } catch (const std::exception& ex) {
            dm_spool_status->setText(
                QStringLiteral("Call ended (signal not delivered: %1)")
                    .arg(QString::fromUtf8(ex.what())));
          }
        }
      } catch (...) {
      }
      if (active_call) {
        active_call->hangup();
        active_call->deleteLater();
        active_call = nullptr;
      }
      active_call_peer = {};
      active_call_id = {};
      call_muted = false;
      call_camera_off = false;
      close_call_ui();
      if (!dm_spool_status->text().startsWith(QStringLiteral("Call ended"))) {
        dm_spool_status->setText(QStringLiteral("Call ended"));
      }
      if (peer != sealed::client::DeviceId{}) {
        if (selected_peer_hex == QString::fromStdString(device_hex64(peer))) {
          refresh_dm_timeline(peer);
        }
        refresh();
      }
    };

    QObject::connect(dm_audio_btn, &QToolButton::clicked, &window, [&]() {
      try {
        start_outbound_call(false);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Call Error"), QString::fromUtf8(ex.what()));
      }
    });
    QObject::connect(dm_video_btn, &QToolButton::clicked, &window, [&]() {
      try {
        start_outbound_call(true);
      } catch (const std::exception& ex) {
        QMessageBox::warning(&window, QStringLiteral("Video Call Error"),
                             QString::fromUtf8(ex.what()));
      }
    });
#else
    QObject::connect(dm_audio_btn, &QToolButton::clicked, &window, [&]() {
      QMessageBox::warning(&window, QStringLiteral("Audio Unavailable"),
                           QStringLiteral("Rebuild with SEALED_RESEARCH_MEDIA + Qt Multimedia."));
    });
    QObject::connect(dm_video_btn, &QToolButton::clicked, &window, [&]() {
      QMessageBox::warning(&window, QStringLiteral("Video Unavailable"),
                           QStringLiteral("Rebuild with SEALED_RESEARCH_MEDIA + Qt Multimedia."));
    });
#endif


    QObject::connect(shell->conversation_list, &QListWidget::itemClicked, &window,
                     [&](QListWidgetItem* item) {
                       if (!item) return;
                       select_conversation(item->data(Qt::UserRole).toString(),
                                           item->data(Qt::UserRole + 1).toString());
                     });

    auto resolve_username = [&](QString typed) -> bool {
      typed = typed.trimmed();
      if (typed.startsWith(QLatin1Char('@'))) typed = typed.mid(1);
      if (typed.isEmpty()) return false;
      try {
        const auto handle = sealed::recovery::normalize_handle(typed.toStdString());
        if (const char* ph = std::getenv("SEALED_PREVIEW_HOME"); ph && *ph) {
          const auto idx = std::filesystem::path(ph) / "username-index" / handle;
          if (!std::filesystem::exists(idx)) return false;
          std::ifstream in(idx);
          std::string devhex;
          std::string vault_path;
          std::string vk_path;
          std::getline(in, devhex);
          std::getline(in, vault_path);
          std::getline(in, vk_path);
          if (devhex.size() != 64) return false;
          auto peer = parse_hex32(devhex);
          if (std::getenv("SEALED_LAN_IP")) {
            ensure_peer_pinned(peer);
          } else if (!vk_path.empty() && std::filesystem::exists(vk_path)) {
            auto vk = read_entire_file(vk_path);
            try {
              (void)core->compute_peer_safety_number(peer);
            } catch (...) {
              // Pin identity from the local preview index, but do not mark user-verified.
              core->pin_peer_identity(peer, vk, "@" + handle, sealed::client::Trust::unverified);
            }
          }
          auto preserved_trust = sealed::client::Trust::unverified;
          for (const auto& c : cached_contacts) {
            if (c.peer == peer) {
              preserved_trust = c.trust;
              break;
            }
          }
          core->upsert_contact(peer, "@" + handle, preserved_trust);
          refresh();
          select_conversation(QString::fromStdString(devhex), QString::fromStdString("@" + handle));
          return true;
        }
      } catch (...) {
      }
      return false;
    };

    QObject::connect(shell->search_edit, &QLineEdit::returnPressed, &window, [&]() {
      if (!resolve_username(shell->search_edit->text())) {
        QMessageBox::information(
            &window, QStringLiteral("Not found"),
            QStringLiteral("No local preview match for that @username. "
                           "Username discovery uses the local development index only."));
      }
    });
    QObject::connect(shell->new_chat_btn, &QToolButton::clicked, &window, [&]() {
      shell->search_edit->setFocus();
      shell->search_edit->selectAll();
    });

    // Attachment reuses encrypted file sealing flow when available.
    QObject::connect(dm_attach_btn, &QToolButton::clicked, &window, [&]() { seal_file_btn->click(); });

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
