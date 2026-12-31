#include "sealed/client.hpp"
#include "sealed/preview_dispatch.hpp"
#include "sealed/recovery.hpp"
#include "sealed/security_status.hpp"
#include "sealed/streaming_files.hpp"
#if defined(SEALED_HAVE_SERVICES)
#include "sealed/services.hpp"
#endif

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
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
            << "  device-revoke <device-hex32> [rev-out]\n"
            << "  settings-get\n"
            << "  settings-set <retention-days> <auto-lock-min> <hide-previews:0|1> <no-clobber:0|1>\n"
            << "  net-set <authority|witness|mailbox> <h2-port> <h3-port> <ca-cert-path> <spki-hex64>\n"
            << "  net-remove <role>\n"
            << "  net-list\n"
            << "  net-health <role>\n"
            << "  file-seal <in-file> <object-dir> <key-out>\n"
            << "  file-repair <shards-dir> <manifest-bin> <key-in>\n"
            << "  file-open <shards-dir> <manifest-bin> <key-in> <out-file> [--overwrite]\n"
            << "  handle-check <raw-handle>\n"
            << "  recovery-anchor-verify <slra1-file>\n"
            << "  identity-export <root-vk-out>\n"
            << "  peer-pin <peer-dev-hex64> <peer-root-vk-in> <label>\n"
            << "  safety-number <peer-dev-hex64>\n"
            << "  peer-confirm <peer-dev-hex64> (enter all 60 digits from peer on stdin)\n"
            << "  prekey-export <slpk1-out> [ttl-sec]\n"
            << "  dm-send <peer-dev-hex64> <wire-out> <message> [slpk1-in]\n"
            << "  dm-recv <wire-in> [ack-out]\n"
            << "  dm-revoke-peer <peer-dev-hex64> <slrv1-in>\n"
            << "  dm-history <peer-dev-hex64>\n"
            << "  dm-sessions\n"
            << "  security-status\n"
            << "  pair-uri-export [label]\n"
            << "  pair-uri-verify <uri>\n"
            << "  emergency-terminate\n";
}

std::string full_hex(sealed::crypto::View v) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(v.size() * 2, '\0');
  for (std::size_t i = 0; i < v.size(); ++i) {
    out[2 * i] = alphabet[v[i] >> 4];
    out[2 * i + 1] = alphabet[v[i] & 15];
  }
  return out;
}

std::array<int, 3> find_three_surviving_shards(const std::filesystem::path& shards_dir) {
  std::array<int, 3> found{-1, -1, -1};
  int count = 0;
  for (int i = 0; i < 5 && count < 3; ++i) {
    if (std::filesystem::exists(shards_dir / ("shard-" + std::to_string(i) + ".bin"))) {
      found[static_cast<std::size_t>(count++)] = i;
    }
  }
  if (count < 3) {
    throw std::runtime_error("fewer than 3 surviving shards found in " + shards_dir.string());
  }
  return found;
}

sealed::streaming_files::ObjectKey read_key_hex_file(const std::filesystem::path& path) {
  std::ifstream in(path);
  if (!in) throw std::runtime_error("cannot read key file: " + path.string());
  std::string line;
  std::getline(in, line);
  while (!line.empty() && (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
    line.pop_back();
  }
  if (line.size() != 64) throw std::runtime_error("expected 64-hex 256-bit object key");
  sealed::streaming_files::ObjectKey k{};
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    throw std::runtime_error("invalid hex in key file");
  };
  for (std::size_t i = 0; i < 32; ++i) {
    k[i] = static_cast<sealed::crypto::Byte>((nibble(line[2 * i]) << 4) | nibble(line[2 * i + 1]));
  }
  OPENSSL_cleanse(line.data(), line.size());
  return k;
}

void write_key_hex_file(const std::filesystem::path& path,
                        const sealed::streaming_files::ObjectKey& key) {
  int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) throw std::runtime_error("cannot create exclusive key file: " + path.string());
  std::string hex = full_hex(key) + "\n";
  const ssize_t n = ::write(fd, hex.data(), hex.size());
  ::fsync(fd);
  ::close(fd);
  OPENSSL_cleanse(hex.data(), hex.size());
  if (n != static_cast<ssize_t>(65)) {
    ::unlink(path.c_str());
    throw std::runtime_error("short write on key file");
  }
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
    if (cmd == "handle-check" && pos.size() > 2) {
      const std::string canonical = sealed::recovery::normalize_handle(pos[2]);
      std::cout << "handle-ok canonical=" << canonical << '\n';
      return 0;
    }
    if (cmd == "recovery-anchor-verify" && pos.size() > 2) {
      std::ifstream in(std::filesystem::path{pos[2]}, std::ios::binary);
      if (!in) throw std::runtime_error("cannot open recovery anchor file");
      sealed::crypto::Bytes wire((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
      const auto anchor = sealed::recovery::decode_recovery_anchor_wire(wire);
      if (!sealed::recovery::verify_recovery_anchor(anchor)) {
        throw std::runtime_error("recovery anchor signature verification failed");
      }
      std::cout << "recovery-anchor-ok account=" << hex32(anchor.account_id)
                << " created_at=" << anchor.created_at << '\n';
      return 0;
    }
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
                  << (c.key_changed ? "key_changed" :
                      c.trust == sealed::client::Trust::locally_marked ? "local" : "unverified")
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
      std::cout << "history-backup-ok preview-dms=excluded sessions=excluded\n";
      return 0;
    }
    if (cmd == "history-import" && pos.size() > 2) {
      auto backup_pass = read_passphrase("Backup recovery passphrase: ", pass_stdin, pass_fd);
      sealed::storage::HistoryImportResult result;
      try {
        result = core.import_offline_history_report(std::filesystem::path{pos[2]}, backup_pass.view());
      } catch (...) {
        if (core.has_incomplete_import()) {
          std::cerr << "Import incomplete. Contact verification may have been reset. "
                       "Retry with the original archive.\n";
        }
        throw;
      }
      std::cout << "history-import-ok rows=" << result.rows_added
                << (result.already_complete ? " replay=yes trust=unchanged" : " replay=no trust=reset")
                << " sessions-imported=0 existing-sessions=preserved preview-dms=excluded\n";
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
    if (cmd == "settings-get") {
      const auto s = core.privacy_settings();
      std::cout << "retention_days=" << s.retention_days
                << " auto_lock_minutes=" << s.auto_lock_minutes
                << " hide_previews=" << (s.hide_previews_when_locked ? 1 : 0)
                << " no_clobber=" << (s.no_clobber_downloads ? 1 : 0) << '\n';
      return 0;
    }
    if (cmd == "settings-set" && pos.size() > 5) {
      sealed::client::PrivacySettings s{};
      s.retention_days = static_cast<std::uint32_t>(std::stoul(std::string(pos[2])));
      s.auto_lock_minutes = static_cast<std::uint32_t>(std::stoul(std::string(pos[3])));
      s.hide_previews_when_locked = (pos[4] != "0");
      s.no_clobber_downloads = (pos[5] != "0");
      core.set_privacy_settings(s);
      std::cout << "settings-updated\n";
      return 0;
    }
    if (cmd == "net-set" && pos.size() > 6) {
      sealed::client::NetworkEndpoint ep{};
      ep.role = std::string(pos[2]);
      ep.h2_port = static_cast<std::uint16_t>(std::stoul(std::string(pos[3])));
      ep.h3_port = static_cast<std::uint16_t>(std::stoul(std::string(pos[4])));
      ep.ca_cert_path = std::string(pos[5]);
      ep.spki_pin_hex = std::string(pos[6]);
      core.upsert_network_endpoint(ep);
      std::cout << "net-endpoint-saved role=" << ep.role << '\n';
      return 0;
    }
    if (cmd == "net-remove" && pos.size() > 2) {
      core.remove_network_endpoint(pos[2]);
      std::cout << "net-endpoint-removed\n";
      return 0;
    }
    if (cmd == "net-list") {
      for (const auto& ep : core.network_endpoints()) {
        std::cout << ep.role << " h2=" << ep.h2_port << " h3=" << ep.h3_port
                  << " ca=" << ep.ca_cert_path << " spki=" << ep.spki_pin_hex.substr(0, 12)
                  << "...\n";
      }
      return 0;
    }
    if (cmd == "net-health" && pos.size() > 2) {
#if defined(SEALED_HAVE_SERVICES)
      const auto eps = core.network_endpoints();
      for (const auto& ep : eps) {
        if (ep.role == pos[2]) {
          auto spki = parse_hex32(ep.spki_pin_hex);
          sealed::services::ServiceClient cli(sealed::services::Protocol::Http2, ep.h2_port,
                                              ep.ca_cert_path, spki);
          const bool ok = cli.health();
          std::cout << "net-health role=" << ep.role << " h2=" << ep.h2_port
                    << " healthy=" << (ok ? "yes" : "no") << '\n';
          return ok ? 0 : 1;
        }
      }
      throw std::runtime_error("no configured endpoint for role");
#else
      throw std::runtime_error("controlled-network services unavailable in this build");
#endif
    }
    if (cmd == "file-seal" && pos.size() > 4) {
      const auto oid = sealed::streaming_files::fresh_object_id();
      const auto okey = sealed::streaming_files::fresh_object_key();
      const auto manifest = sealed::streaming_files::seal_and_shard(
          std::filesystem::path{pos[3]}, oid, okey, std::filesystem::path{pos[2]});
      write_key_hex_file(std::filesystem::path{pos[4]}, okey);
      const auto amp = sealed::streaming_files::compute_amplification(manifest);
      std::cout << "file-sealed bytes=" << manifest.plaintext_size
                << " shards_total=" << amp.total_shard_bytes
                << " sha256=" << full_hex(manifest.plaintext_sha256) << '\n';
      return 0;
    }
    if (cmd == "file-repair" && pos.size() > 4) {
      const auto okey = read_key_hex_file(std::filesystem::path{pos[4]});
      const auto survivors = find_three_surviving_shards(std::filesystem::path{pos[2]});
      sealed::streaming_files::repair_missing_shards(std::filesystem::path{pos[2]},
                                                     std::filesystem::path{pos[3]}, okey,
                                                     survivors);
      std::cout << "file-repaired\n";
      return 0;
    }
    if (cmd == "file-open" && pos.size() > 5) {
      const auto okey = read_key_hex_file(std::filesystem::path{pos[4]});
      const auto survivors = find_three_surviving_shards(std::filesystem::path{pos[2]});
      const auto prefs = core.privacy_settings();
      sealed::streaming_files::StreamOptions opts{};
      const bool force_overwrite = (pos.size() > 6 && pos[6] == "--overwrite");
      opts.publish_policy =
          (force_overwrite || !prefs.no_clobber_downloads)
              ? sealed::streaming_files::PublishPolicy::OverwriteAuthorized
              : sealed::streaming_files::PublishPolicy::NoClobber;
      const auto manifest = sealed::streaming_files::reconstruct_and_open(
          std::filesystem::path{pos[2]}, std::filesystem::path{pos[3]}, okey, survivors,
          std::filesystem::path{pos[5]}, opts);
      std::cout << "file-opened bytes=" << manifest.plaintext_size
                << " sha256=" << full_hex(manifest.plaintext_sha256) << '\n';
      return 0;
    }
    if (cmd == "identity-export" && pos.size() > 2) {
      auto vk = core.export_root_verify_key();
      sealed::platform::write_private_file_atomic(std::filesystem::path{pos[2]}, vk);
      std::cout << "identity-exported bytes=" << vk.size()
                << " device=" << full_hex(core.account().device) << '\n';
      return 0;
    }
    if (cmd == "peer-pin" && pos.size() > 4) {
      auto peer_dev = parse_hex32(pos[2]);
      std::ifstream in(std::filesystem::path{pos[3]}, std::ios::binary);
      if (!in) throw std::runtime_error("cannot read peer root_vk file");
      sealed::crypto::Bytes vk((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
      core.pin_peer_identity(peer_dev, vk, pos[4]);
      std::cout << "peer-pinned device=" << hex32(peer_dev) << " label=" << pos[4] << '\n';
      return 0;
    }
    if (cmd == "safety-number" && pos.size() > 2) {
      auto peer_dev = parse_hex32(pos[2]);
      if (core.peer_key_changed(peer_dev)) {
        std::cerr << "Peer key changed. Showing the retained original safety number.\n";
      }
      std::cout << core.compute_peer_safety_number(peer_dev) << '\n';
      return 0;
    }
    if (cmd == "peer-confirm" && pos.size() == 3) {
      const auto peer = parse_hex32(pos[2]);
      const bool changed = core.peer_key_changed(peer);
      if (changed) std::cerr << "Peer key changed. Only the original key can be confirmed.\n";
      std::cerr << "Enter all 60 digits obtained directly from the peer to verify the retained key.\n";
      std::string compared;
      if (!std::getline(std::cin, compared)) throw std::runtime_error("missing safety number");
      core.confirm_peer_safety_number(peer, compared, changed);
      std::cout << "peer-confirmed device=" << hex32(peer) << '\n';
      return 0;
    }
    if (cmd == "prekey-export" && pos.size() > 2) {
      const std::int64_t ttl = (pos.size() > 3) ? std::stoll(std::string(pos[3])) : 7 * 86400;
      auto bundle = core.d2b_export_prekey_bundle(16, ttl);
      sealed::platform::write_private_file_atomic(std::filesystem::path{pos[2]}, bundle);
      std::cout << "prekey-exported bytes=" << bundle.size() << '\n';
      return 0;
    }
    if (cmd == "dm-send" && pos.size() > 4) {
      auto peer_dev = parse_hex32(pos[2]);
      std::optional<sealed::crypto::Bytes> bundle_buf;
      std::optional<sealed::crypto::View> bundle_view;
      if (pos.size() > 5) {
        std::ifstream in(std::filesystem::path{pos[5]}, std::ios::binary);
        if (!in) throw std::runtime_error("cannot read SLPK1 prekey bundle");
        bundle_buf.emplace((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        bundle_view = *bundle_buf;
      }
      sealed::crypto::View pt{reinterpret_cast<const sealed::crypto::Byte*>(pos[4].data()),
                              pos[4].size()};
      auto res = core.d2b_send_message(peer_dev, pt, bundle_view);
      sealed::platform::write_private_file_atomic(std::filesystem::path{pos[3]}, res.wire);
      std::cout << "dm-sent epoch=" << res.epoch << " index=" << res.msg_index
                << " init=" << (res.initiated_new_session ? "yes" : "no")
                << " bytes=" << res.wire.size() << '\n';
      return 0;
    }
    if (cmd == "dm-recv" && pos.size() > 2) {
      std::ifstream in(std::filesystem::path{pos[2]}, std::ios::binary);
      if (!in) throw std::runtime_error("cannot read direct wire file");
      sealed::crypto::Bytes wire((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
      auto res = core.d2b_receive_wire(wire);
      if (res.kind == sealed::client::DirectWireEvent::received_ack) {
        std::cout << "dm-ack peer=" << hex32(res.peer_device) << " epoch=" << res.epoch
                  << " index=" << res.msg_index << '\n';
        return 0;
      }
      if (pos.size() > 3 && !res.ack_wire.empty()) {
        sealed::platform::write_private_file_atomic(std::filesystem::path{pos[3]}, res.ack_wire);
      }
      std::string text(reinterpret_cast<const char*>(res.plaintext.view().data()),
                       res.plaintext.view().size());
      std::cout << "dm-recv peer=" << hex32(res.peer_device) << " epoch=" << res.epoch
                << " index=" << res.msg_index << " text=" << text << '\n';
      return 0;
    }
    if (cmd == "dm-revoke-peer" && pos.size() > 3) {
      auto peer_dev = parse_hex32(pos[2]);
      std::ifstream in(std::filesystem::path{pos[3]}, std::ios::binary);
      if (!in) throw std::runtime_error("cannot read SLRV1 revocation file");
      sealed::crypto::Bytes rev((std::istreambuf_iterator<char>(in)),
                                std::istreambuf_iterator<char>());
      core.d2b_import_peer_revocation(peer_dev, rev);
      std::cout << "dm-peer-revoked device=" << hex32(peer_dev) << '\n';
      return 0;
    }
    if (cmd == "dm-history" && pos.size() > 2) {
      auto peer_dev = parse_hex32(pos[2]);
      const auto view = sealed::preview_transport::conversation_snapshot(core, root / "preview-outbox", peer_dev);
      for (const auto& m : view.messages) {
        if (m.direction == sealed::client::DirectMessageDirection::outgoing) {
          std::cout << (m.status == sealed::client::DirectMessageStatus::acked ? "out [acked]" : "out [unconfirmed]")
                    << " [local=" << view.local_status(m) << "]";
        } else {
          std::cout << "in [received]";
        }
        std::string body(reinterpret_cast<const char*>(m.body.view().data()), m.body.view().size());
        std::cout << " e=" << m.epoch << " i=" << m.msg_index << " " << body
                  << '\n';
      }
      return 0;
    }
    if (cmd == "dm-sessions") {
      for (const auto& s : core.d2b_sessions()) {
        std::cout << "peer=" << hex32(s.peer_device) << " sid=" << hex32(s.session_id)
                  << " confirmed=" << (s.key_confirmed ? "yes" : "no")
                  << " terminated=" << (s.terminated ? "yes" : "no")
                  << " send_e=" << s.send_epoch << " recv_e=" << s.recv_epoch << '\n';
      }
      return 0;
    }
    if (cmd == "security-status") {
#if defined(SEALED_HAVE_SERVICES)
      constexpr bool has_svc = true;
#else
      constexpr bool has_svc = false;
#endif
      std::cout << sealed::security::format_capability_status(false, has_svc);
      return 0;
    }
    if (cmd == "pair-uri-export") {
      const auto vk = core.export_root_verify_key();
      const auto acct = core.account();
      sealed::security::PairingUriPayload p{};
      p.account_id = acct.account;
      p.device_id = acct.device;
      p.root_vk_sha256 = sealed::crypto::sha256(vk);
      p.label = (pos.size() > 2) ? pos[2] : acct.label;
      std::cout << sealed::security::encode_pairing_uri(p) << '\n';
      return 0;
    }
    if (cmd == "pair-uri-verify" && pos.size() > 2) {
      const auto p = sealed::security::decode_pairing_uri(pos[2]);
      std::cout << "pair-uri-valid label=" << p.label
                << " account=" << full_hex(p.account_id)
                << " device=" << full_hex(p.device_id)
                << " root_vk_sha256=" << full_hex(p.root_vk_sha256) << '\n';
      return 0;
    }
    if (cmd == "emergency-terminate") {
      if (core.unlocked()) core.lock();
      std::cout << "emergency-terminated locked=yes\n";
      return 0;
    }
    usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
}
