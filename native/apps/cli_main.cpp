#include "sealed/client.hpp"

#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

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
  std::cerr << "sealed-cli <root> create [label]\n"
            << "sealed-cli <root> create-passphrase <pass> [label]\n"
            << "sealed-cli <root> open-passphrase <pass>\n"
            << "sealed-cli <root> status [pass]\n"
            << "sealed-cli <root> lock <pass>\n"
            << "sealed-cli <root> unlock <pass>\n"
            << "sealed-cli <root> label <text>\n"
            << "sealed-cli <root> contact-add <peer-hex32> <label> [unverified|local]\n"
            << "sealed-cli <root> contacts\n"
            << "sealed-cli <root> outbox-enqueue <op-hex16> <stream-hex16> <payload>\n"
            << "sealed-cli <root> outbox-pending\n"
            << "sealed-cli <root> history-backup <dest>\n"
            << "sealed-cli <root> history-import <backup-dir>\n"
            << "sealed-cli <root> link-export <offer-path> [pass]\n"
            << "sealed-cli <new-root> link-accept <offer-path> [label]\n"
            << "sealed-cli <new-root> link-accept-passphrase <offer-path> <pass> [label]\n";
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
  if (argc < 3) {
    usage();
    return 2;
  }
  const std::filesystem::path root{argv[1]};
  const std::string cmd{argv[2]};
  try {
    if (cmd == "create") {
      const std::string label = argc > 3 ? argv[3] : "local";
      auto core = sealed::client::Core::create(root, label);
      const auto account = core.account();
      std::cout << "created account=" << hex32(account.account) << " device=" << hex32(account.device)
                << " label=" << account.label << '\n';
      return 0;
    }
    if (cmd == "create-passphrase" && argc > 3) {
      setenv("SEALED_PLATFORM_FAST_KDF", "1", 0);
      const std::string label = argc > 4 ? argv[4] : "local";
      sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[3]),
                                std::strlen(argv[3])};
      auto core = sealed::client::Core::create_with_passphrase(root, pass, label);
      std::cout << "created-passphrase label=" << core.account().label << '\n';
      return 0;
    }
    if (cmd == "open-passphrase" && argc > 3) {
      sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[3]),
                                std::strlen(argv[3])};
      auto core = sealed::client::Core::open_with_passphrase(root, pass);
      std::cout << "opened-passphrase unlocked=" << (core.unlocked() ? "yes" : "no") << '\n';
      return 0;
    }
    if (cmd == "lock" && argc > 3) {
      sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[3]),
                                std::strlen(argv[3])};
      auto core = sealed::client::Core::open_with_passphrase(root, pass);
      core.lock();
      std::cout << "locked\n";
      return 0;
    }
    if (cmd == "unlock" && argc > 3) {
      sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[3]),
                                std::strlen(argv[3])};
      auto core = sealed::client::Core::open_with_passphrase(root, pass);
      // open_with_passphrase already unlocks; demonstrate lock then unlock.
      core.lock();
      core.unlock(pass);
      std::cout << "unlocked\n";
      return 0;
    }
    if (cmd == "link-accept" && argc > 3) {
      const std::string label = argc > 4 ? argv[4] : "linked";
      auto core = sealed::client::Core::create_from_device_link_offer(root, argv[3], label);
      const auto account = core.account();
      std::cout << "linked account=" << hex32(account.account) << " device=" << hex32(account.device)
                << " label=" << account.label << " sessions=none\n";
      return 0;
    }
    if (cmd == "link-accept-passphrase" && argc > 4) {
      setenv("SEALED_PLATFORM_FAST_KDF", "1", 0);
      const std::string label = argc > 5 ? argv[5] : "linked";
      sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[4]),
                                std::strlen(argv[4])};
      auto core = sealed::client::Core::create_from_device_link_offer_with_passphrase(
          root, argv[3], pass, label);
      std::cout << "linked-passphrase label=" << core.account().label << " sessions=none\n";
      return 0;
    }
    sealed::client::Core core = [&] {
      if (std::filesystem::exists(root / "keys" / "wrapped.bin")) {
        if (argc <= 3) {
          throw std::runtime_error("passphrase account: supply <pass> after the command");
        }
        sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(argv[3]),
                                  std::strlen(argv[3])};
        return sealed::client::Core::open_with_passphrase(root, pass);
      }
      return sealed::client::Core::open(root);
    }();
    // For passphrase accounts, argv[3] is the pass; shift remaining args for subcommands.
    const int arg_base = std::filesystem::exists(root / "keys" / "wrapped.bin") ? 4 : 3;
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
    if (cmd == "label" && argc > arg_base) {
      core.set_account_label(argv[arg_base]);
      std::cout << "label-updated\n";
      return 0;
    }
    if (cmd == "contact-add" && argc > arg_base + 1) {
      auto peer = parse_hex32(argv[arg_base]);
      auto trust = sealed::client::Trust::unverified;
      if (argc > arg_base + 2 && std::string(argv[arg_base + 2]) == "local") {
        trust = sealed::client::Trust::locally_marked;
      }
      core.upsert_contact(peer, argv[arg_base + 1], trust);
      std::cout << "contact-stored\n";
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
    if (cmd == "outbox-enqueue" && argc > arg_base + 2) {
      auto op = parse_hex16(argv[arg_base]);
      auto stream = parse_hex16(argv[arg_base + 1]);
      std::string payload = argv[arg_base + 2];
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
    if (cmd == "history-backup" && argc > arg_base) {
      core.backup_history(argv[arg_base]);
      std::cout << "history-backup-ok\n";
      return 0;
    }
    if (cmd == "history-import" && argc > arg_base) {
      const auto n = core.import_offline_history(argv[arg_base]);
      std::cout << "history-import-ok rows=" << n << " fresh-trust=yes sessions=none\n";
      return 0;
    }
    if (cmd == "link-export" && argc > arg_base) {
      core.export_device_link_offer(argv[arg_base]);
      std::cout << "link-export-ok bearer-offer (offline transfer; no sessions copied)\n";
      return 0;
    }
    usage();
    return 2;
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << '\n';
    return 1;
  }
}
