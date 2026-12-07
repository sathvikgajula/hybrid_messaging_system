#include "sealed/network.hpp"

#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("network case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-13-network";
  fs::remove_all(root);

  sealed::network::NodeId op{};
  op.fill(0x11);
  auto dir = sealed::network::Directory::create(root, op);
  dir.set_clock(1000);
  expect(!dir.admission().permissionless, "permissionless disabled");
  expect(!dir.admission().blocker.empty(), "admission blocker recorded");

  auto mailbox_key = sealed::crypto::SigningKey::generate();
  auto relay_key = sealed::crypto::SigningKey::generate();
  auto mb = dir.provision(mailbox_key,
                          static_cast<std::uint8_t>(sealed::network::Role::mailbox), 3600, {});
  auto rl = dir.provision(relay_key, static_cast<std::uint8_t>(sealed::network::Role::relay), 3600,
                          {});
  expect(mb.id != rl.id, "distinct node ids");
  expect(dir.verify_published(mb) && dir.verify_published(rl), "signatures verify");
  expect(dir.authorized(mb.id, sealed::network::Role::mailbox), "mailbox authorized");
  expect(!dir.authorized(mb.id, sealed::network::Role::relay), "mailbox not relay");
  expect(dir.authorized(rl.id, sealed::network::Role::relay), "relay authorized");

  dir.set_clock(1000 + 3600);
  expect(!dir.authorized(mb.id, sealed::network::Role::mailbox), "expired");

  dir.set_clock(1500);
  // Re-provision fresh TTL after reopen.
  {
    auto again = sealed::network::Directory::open(root, op);
    again.set_clock(1500);
    expect(again.lookup(rl.id).has_value(), "durable lookup");
    again.revoke(rl.id);
    expect(!again.lookup(rl.id).has_value(), "revoked hidden");
    expect(!again.authorized(rl.id, sealed::network::Role::relay), "revoked unauthorized");
    expect(!again.verify_published(rl), "revoked fails verify");
  }

  // Tampered descriptor fails.
  auto bad = mb;
  bad.roles = static_cast<std::uint8_t>(sealed::network::Role::sfu);
  expect(!dir.verify_published(bad), "tamper refused");

  std::cout << "controlled-network-ok\n";
  return 0;
}
