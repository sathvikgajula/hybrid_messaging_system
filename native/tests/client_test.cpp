#include "sealed/client.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;

namespace {
void expect(bool ok, const char* name) {
  if (!ok) {
    throw std::runtime_error(std::string("client case failed: ") + name);
  }
  std::cout << "ok " << name << '\n';
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root = argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-10-client";
  fs::remove_all(root);

  auto core = sealed::client::Core::create(root, "alice-dev");
  auto account = core.account();
  expect(!account.label.empty() && account.account != account.device, "account created");

  auto status = core.status();
  expect(status.direct_session == sealed::client::Availability::unavailable, "direct unavailable");
  expect(status.group_mls == sealed::client::Availability::unavailable, "group unavailable");
  expect(!core.can_send_direct() && !core.can_send_group(), "send refused");

  sealed::client::PeerId peer{};
  peer.fill(0x44);
  core.upsert_contact(peer, "bob", sealed::client::Trust::locally_marked);
  auto contacts = core.contacts();
  expect(contacts.size() == 1 && contacts[0].label == "bob", "contact stored");

  sealed::storage::Id op{};
  op.fill(0x01);
  sealed::storage::Id stream{};
  stream.fill(0x02);
  sealed::crypto::Bytes state{0x10, 0x20};
  const sealed::crypto::Byte wire[] = {0xaa, 0xbb, 0xcc};
  core.enqueue(op, stream, 0, state, wire);
  expect(core.queued(op).has_value() && core.queued(op)->size() == 3, "opaque outbox");
  expect(core.pending_outgoing().has_value(), "pending outgoing");

  // Exact retry bytes after reopen.
  {
    auto again = sealed::client::Core::open(root);
    expect(again.account().label == "alice-dev", "reopen account");
    expect(again.queued(op) == core.queued(op), "exact outbox bytes");
    expect(again.contacts().size() == 1, "contacts durable");
    expect(!again.can_send_direct(), "still refused after reopen");
  }

  core.confirm_delivered(op);
  expect(!core.pending_outgoing().has_value(), "confirmed clears pending");

  // Authenticated receive path produces durable history for offline import.
  sealed::storage::Id incoming{};
  incoming.fill(0x41);
  sealed::storage::Id in_stream{};
  in_stream.fill(0x42);
  sealed::crypto::Byte hist_payload[] = {'h', 'i', 's', 't'};
  core.stage_verified(incoming, in_stream, 0, state, wire, hist_payload);
  core.complete_received(incoming);
  expect(core.history(incoming).has_value(), "history row present");

  sealed::client::PeerId peer2{};
  peer2.fill(0x55);
  core.upsert_contact(peer2, "trusted-peer", sealed::client::Trust::locally_marked);
  expect(core.contacts().size() == 2, "trusted contact stored");

  const fs::path backup = root / "history-backup";
  core.backup_history(backup);
  expect(fs::exists(backup) && fs::exists(backup / "backup.key"), "history backup directory");

  {
    const fs::path import_root = root / "import-account";
    auto dest = sealed::client::Core::create(import_root, "importer");
    sealed::client::PeerId other{};
    other.fill(0x66);
    dest.upsert_contact(other, "local-before-import", sealed::client::Trust::locally_marked);
    const auto imported = dest.import_offline_history(backup);
    expect(imported >= 1, "imported history rows");
    expect(dest.history(incoming).has_value(), "imported history readable");
    expect(fs::exists(import_root / "import-fresh-trust.marker"), "fresh trust marker");
    bool all_unverified = true;
    for (const auto& c : dest.contacts()) {
      if (c.trust != sealed::client::Trust::unverified) {
        all_unverified = false;
      }
    }
    expect(all_unverified && !dest.contacts().empty(), "contacts reset to unverified");
    expect(!dest.can_send_direct() && !dest.can_send_group(), "no sessions after import");
  }

  // Passphrase-wrapped path with lock/unlock via sealed-platform.
  const fs::path pw_root = root / "passphrase-account";
  const sealed::crypto::Byte pass[] = {'p', 'a', 's', 's'};
  setenv("SEALED_PLATFORM_FAST_KDF", "1", 1);
  auto pw = sealed::client::Core::create_with_passphrase(pw_root, pass, "pw-alice");
  expect(pw.unlocked(), "passphrase unlocked");
  pw.lock();
  expect(!pw.unlocked(), "passphrase locked");
  bool locked_ops = false;
  try {
    (void)pw.pending_outgoing();
  } catch (const std::exception&) {
    locked_ops = true;
  }
  expect(locked_ops, "locked vault denied");
  pw.unlock(pass);
  expect(pw.unlocked() && pw.account().label == "pw-alice", "unlock restores");
  auto again = sealed::client::Core::open_with_passphrase(pw_root, pass);
  expect(again.account().label == "pw-alice", "reopen with passphrase");

  // Authorized offline device link: same account id, fresh device/vault, no sessions.
  {
    const fs::path offer = root / "device.link";
    core.export_device_link_offer(offer);
    expect(fs::exists(offer), "link offer written");
    const fs::path linked_root = root / "linked-device";
    auto linked = sealed::client::Core::create_from_device_link_offer(linked_root, offer, "phone");
    expect(linked.linked_from_offer(), "linked marker");
    expect(linked.account().account == core.account().account, "same account id");
    expect(linked.account().device != core.account().device, "distinct device id");
    expect(!linked.can_send_direct() && !linked.can_send_group(), "no sessions on linked device");
    expect(linked.contacts().empty(), "no contact copy");
    bool rejected = false;
    try {
      const fs::path damaged_path = root / "device.link.bad";
      {
        std::ifstream in(offer, std::ios::binary);
        std::vector<char> buf((std::istreambuf_iterator<char>(in)), {});
        expect(!buf.empty(), "offer readable");
        buf.back() = static_cast<char>(buf.back() ^ 0x5a);
        std::ofstream out(damaged_path, std::ios::binary | std::ios::trunc);
        out.write(buf.data(), static_cast<std::streamsize>(buf.size()));
      }
      (void)sealed::client::Core::create_from_device_link_offer(root / "bad-link", damaged_path, "x");
    } catch (const std::exception&) {
      rejected = true;
    }
    expect(rejected, "tampered offer rejected");
  }

  std::cout << "client-core-ok\n";
  return 0;
}
