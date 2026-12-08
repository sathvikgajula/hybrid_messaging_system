#include "sealed/client.hpp"

#include <openssl/crypto.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <termios.h>
#include <unistd.h>
#include <vector>

namespace {

struct CleansedString {
  std::string value;
  ~CleansedString() {
    if (!value.empty()) {
      OPENSSL_cleanse(value.data(), value.size());
    }
  }
  sealed::crypto::View view() const noexcept {
    return {reinterpret_cast<const sealed::crypto::Byte*>(value.data()), value.size()};
  }
};

std::string read_line_from_fd(int fd) {
  std::string line;
  char ch = 0;
  while (line.size() < sealed::platform::kMaxPassphraseBytes + 1) {
    const ssize_t n = ::read(fd, &ch, 1);
    if (n <= 0) {
      break;
    }
    if (ch == '\n') {
      break;
    }
    if (ch != '\r') {
      line.push_back(ch);
    }
  }
  return line;
}

CleansedString read_passphrase(const char* prompt, bool from_stdin, int fd_override) {
  CleansedString out;
  if (fd_override >= 0) {
    out.value = read_line_from_fd(fd_override);
  } else if (from_stdin) {
    out.value = read_line_from_fd(STDIN_FILENO);
  } else if (::isatty(STDIN_FILENO)) {
    std::cerr << prompt << std::flush;
    struct termios oldt{};
    const bool have_tty = (::tcgetattr(STDIN_FILENO, &oldt) == 0);
    if (have_tty) {
      struct termios newt = oldt;
      newt.c_lflag &= ~static_cast<tcflag_t>(ECHO);
      ::tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    }
    out.value = read_line_from_fd(STDIN_FILENO);
    if (have_tty) {
      ::tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
      std::cerr << '\n';
    }
  } else {
    throw std::runtime_error(
        "refusing non-interactive passphrase without --passphrase-stdin or --passphrase-fd");
  }
  if (out.value.empty() || out.value.size() > sealed::platform::kMaxPassphraseBytes) {
    throw std::runtime_error("passphrase empty or exceeds maximum length");
  }
  return out;
}

std::string hex32(const std::array<sealed::crypto::Byte, 32>& id) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(8, '\0');
  for (std::size_t i = 0; i < 4; ++i) {
    out[2 * i] = alphabet[id[i] >> 4];
    out[2 * i + 1] = alphabet[id[i] & 15];
  }
  return out + "...";
}

void usage() {
  std::cerr << "Usage: sealed-cli [--passphrase-stdin | --passphrase-fd <fd>] <root> <cmd> ...\n"
            << "Passphrases are read from TTY (echo disabled), stdin, or fd — never argv.\n"
            << "Commands:\n"
            << "  create [label]\n"
            << "  open\n"
            << "  status\n"
            << "  lock\n"
            << "  unlock\n"
            << "  label <text>\n"
            << "  contact-add <peer-hex32> <label> [unverified|local]\n"
            << "  contact-remove <peer-hex32>\n"
            << "  contacts\n"
            << "  outbox-enqueue <op-hex16> <stream-hex16> <payload>\n"
            << "  outbox-pending\n"
            << "  history-search [query]\n"
            << "  history-backup <dest>    (reads account pass line 1, backup pass line 2)\n"
            << "  history-import <dir>     (reads account pass line 1, backup pass line 2)\n"
            << "  link-request <req-out> [label] [ttl-sec]\n"
            << "  link-approve <req-in> <cred-out> [ttl-sec]\n"
            << "  link-complete <cred-in>\n"
            << "  devices\n"
            << "  device-rotate\n"
            << "  device-rotate-request <req-out> [ttl-sec]\n"
            << "  device-rotate-approve <req-in> <cred-out> [ttl-sec]\n"
            << "  device-rotate-complete <cred-in>\n"
            << "  device-revoke <device-hex32> [rev-out]\n";
}

std::array<sealed::crypto::Byte, 32> parse_hex32(std::string_view hex) {
  if (hex.size() != 64) {
    throw std::runtime_error("expected 32-byte hex");
  }
  std::array<sealed::crypto::Byte, 32> out{};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("hex");
  };
  for (std::size_t i = 0; i < 32; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
  }
  return out;
}

sealed::storage::Id parse_hex16(std::string_view hex) {
  if (hex.size() != 32) {
    throw std::runtime_error("expected 16-byte hex");
  }
  sealed::storage::Id out{};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("hex");
  };
  for (std::size_t i = 0; i < 16; ++i) {
    out[i] = static_cast<sealed::crypto::Byte>((nibble(hex[2 * i]) << 4) | nibble(hex[2 * i + 1]));
  }
  return out;
}

}  // namespace

int main(int argc, char** argv) {
  bool pass_stdin = false;
  int pass_fd = -1;
  std::vector<std::string_view> pos;
  for (int i = 1; i < argc; ++i) {
    const std::string_view a{argv[i]};
    if (a == "--passphrase-stdin") {
      pass_stdin = true;
    } else if (a == "--passphrase-fd" && i + 1 < argc) {
      pass_fd = std::atoi(argv[++i]);
      if (pass_fd < 0) {
        std::cerr << "error: invalid fd\n";
        return 2;
      }
    } else {
      pos.push_back(a);
    }
  }
  if (pos.size() < 2) {
    usage();
    return 2;
  }

  const std::filesystem::path root{pos[0]};
  const std::string cmd{pos[1]};
  try {
    if (cmd == "create" || cmd == "create-passphrase") {
      const std::string label = pos.size() > 2 ? std::string(pos[2]) : "local";
      auto pass = read_passphrase("New account passphrase: ", pass_stdin, pass_fd);
      auto core = sealed::client::Core::create_with_passphrase(root, pass.view(), label);
      const auto account = core.account();
      std::cout << "created account=" << hex32(account.account) << " device=" << hex32(account.device)
                << " label=" << account.label << '\n';
      return 0;
    }
    if (cmd == "link-request" && pos.size() > 2) {
      const std::filesystem::path req_path{pos[2]};
      const std::string label = pos.size() > 3 ? std::string(pos[3]) : "linked";
      std::int64_t ttl = 600;
      if (pos.size() > 4) ttl = std::stoll(std::string(pos[4]));
      auto pass = read_passphrase("New pending-device passphrase: ", pass_stdin, pass_fd);
      auto core = sealed::client::Core::create_pending_device_with_passphrase(
          root, pass.view(), req_path, label, ttl);
      std::cout << "link-request-created pending=" << (core.is_pending_link() ? "yes" : "no")
                << " ttl=" << ttl << '\n';
      return 0;
    }

    auto pass = read_passphrase("Account passphrase: ", pass_stdin, pass_fd);
    auto core = sealed::client::Core::open_with_passphrase(root, pass.view());

    if (cmd == "open" || cmd == "open-passphrase") {
      std::cout << "opened unlocked=" << (core.unlocked() ? "yes" : "no") << '\n';
      return 0;
    }
    if (cmd == "lock") {
      core.lock();
      std::cout << "locked\n";
      return 0;
    }
    if (cmd == "unlock") {
      core.lock();
      core.unlock(pass.view());
      std::cout << "unlocked\n";
      return 0;
    }
    if (cmd == "status") {
      const auto st = core.status();
      const auto account = core.account();
      std::cout << "account=" << hex32(account.account) << " device=" << hex32(account.device)
                << " label=" << account.label << '\n';
      std::cout << "direct=" << sealed::client::availability_name(st.direct_session) << " ("
                << st.direct_reason << ")\n";
      std::cout << "group=" << sealed::client::availability_name(st.group_mls) << " ("
                << st.group_reason << ")\n";
      std::cout << "transport=" << sealed::client::availability_name(st.transport) << '\n';
      std::cout << "mailbox=" << sealed::client::availability_name(st.mailbox) << '\n';
      std::cout << "files=" << sealed::client::availability_name(st.files) << '\n';
      std::cout << "can_send_direct=" << (core.can_send_direct() ? "yes" : "no") << '\n';
      std::cout << "can_send_group=" << (core.can_send_group() ? "yes" : "no") << '\n';
      return 0;
    }
    if (cmd == "label" && pos.size() > 2) {
      core.set_account_label(pos[2]);
      std::cout << "label-updated\n";
      return 0;
    }
    if (cmd == "contact-add" && pos.size() > 3) {
      auto peer = parse_hex32(pos[2]);
      auto trust = sealed::client::Trust::unverified;
      if (pos.size() > 4 && pos[4] == "local") {
        trust = sealed::client::Trust::locally_marked;
      }
      core.upsert_contact(peer, pos[3], trust);
      std::cout << "contact-stored\n";
      return 0;
    }
    if (cmd == "contact-remove" && pos.size() > 2) {
      core.remove_contact(parse_hex32(pos[2]));
      std::cout << "contact-removed\n";
      return 0;
    }
    if (cmd == "contacts") {
      for (const auto& c : core.contacts()) {
        std::cout << hex32(c.peer) << " trust="
                  << (c.trust == sealed::client::Trust::locally_marked ? "local" : "unverified")
                  << " label=" << c.label << '\n';
      }
      return 0;
    }
    if (cmd == "outbox-enqueue" && pos.size() > 4) {
      auto op = parse_hex16(pos[2]);
      auto stream = parse_hex16(pos[3]);
      std::string_view payload = pos[4];
      sealed::crypto::Bytes state{1, 0};
      core.enqueue(op, stream, 0, state,
                   sealed::crypto::View{reinterpret_cast<const sealed::crypto::Byte*>(payload.data()),
                                        payload.size()});
      std::cout << "outbox-queued (opaque; not a messaging send)\n";
      return 0;
    }
    if (cmd == "outbox-pending") {
      if (auto op = core.pending_outgoing()) {
        auto wire = core.queued(*op);
        std::cout << "pending op bytes=" << (wire ? wire->size() : 0) << '\n';
      } else {
        std::cout << "outbox-empty\n";
      }
      return 0;
    }
    if (cmd == "history-search") {
      const std::string_view q = pos.size() > 2 ? pos[2] : std::string_view{};
      const auto rows = core.search_history(q, 100);
      std::cout << "history-matches=" << rows.size() << '\n';
      return 0;
    }
    if (cmd == "history-backup" && pos.size() > 2) {
      auto backup_pass = read_passphrase("Backup recovery passphrase: ", pass_stdin, pass_fd);
      core.backup_history(std::filesystem::path{pos[2]}, backup_pass.view());
      std::cout << "history-backup-ok\n";
      return 0;
    }
    if (cmd == "history-import" && pos.size() > 2) {
      auto backup_pass = read_passphrase("Backup recovery passphrase: ", pass_stdin, pass_fd);
      const auto n = core.import_offline_history(std::filesystem::path{pos[2]}, backup_pass.view());
      std::cout << "history-import-ok rows=" << n << " fresh-trust=yes sessions=none\n";
      return 0;
    }
    if (cmd == "link-approve" && pos.size() > 3) {
      std::int64_t ttl = 30 * 86400;
      if (pos.size() > 4) ttl = std::stoll(std::string(pos[4]));
      const auto did = core.approve_device_link_request(std::filesystem::path{pos[2]},
                                                        std::filesystem::path{pos[3]}, ttl);
      std::cout << "link-approved device=" << hex32(did) << '\n';
      return 0;
    }
    if (cmd == "link-complete" && pos.size() > 2) {
      core.complete_device_link(std::filesystem::path{pos[2]});
      const auto account = core.account();
      std::cout << "link-completed account=" << hex32(account.account)
                << " device=" << hex32(account.device)
                << " root_authority=" << (core.has_root_authority() ? "yes" : "no") << '\n';
      return 0;
    }
    if (cmd == "devices") {
      for (const auto& d : core.devices()) {
        std::cout << hex32(d.device)
                  << " role=" << (d.role == sealed::client::DeviceRole::primary_root ? "root" : "linked")
                  << " status=" << (d.status == sealed::client::DeviceStatus::active ? "active" : "revoked")
                  << (d.is_self ? " [self]" : "") << " label=" << d.label << '\n';
      }
      return 0;
    }
    if (cmd == "device-rotate") {
      const auto next = core.rotate_device_key();
      std::cout << "device-rotated new_device=" << hex32(next) << '\n';
      return 0;
    }
    if (cmd == "device-rotate-request" && pos.size() > 2) {
      std::int64_t ttl = 600;
      if (pos.size() > 3) ttl = std::stoll(std::string(pos[3]));
      const auto next = core.export_device_rotation_request(std::filesystem::path{pos[2]}, ttl);
      std::cout << "device-rotate-requested new_device=" << hex32(next) << '\n';
      return 0;
    }
    if (cmd == "device-rotate-approve" && pos.size() > 3) {
      std::int64_t ttl = 30 * 86400;
      if (pos.size() > 4) ttl = std::stoll(std::string(pos[4]));
      const auto next = core.approve_device_rotation_request(std::filesystem::path{pos[2]},
                                                             std::filesystem::path{pos[3]}, ttl);
      std::cout << "device-rotate-approved new_device=" << hex32(next) << '\n';
      return 0;
    }
    if (cmd == "device-rotate-complete" && pos.size() > 2) {
      core.complete_device_rotation(std::filesystem::path{pos[2]});
      std::cout << "device-rotate-completed new_device=" << hex32(core.account().device) << '\n';
      return 0;
    }
    if (cmd == "device-revoke" && pos.size() > 2) {
      const std::filesystem::path rev_out = pos.size() > 3 ? std::filesystem::path{pos[3]} : std::filesystem::path{};
      (void)core.revoke_device(parse_hex32(pos[2]), rev_out);
      std::cout << "device-revoked\n";
      return 0;
    }
    usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
}
