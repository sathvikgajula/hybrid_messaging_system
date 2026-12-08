#include "sealed/client.hpp"

#include <algorithm>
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

bool dir_contains_bytes(const fs::path& dir, std::string_view needle) {
  for (const auto& entry : fs::recursive_directory_iterator(dir)) {
    if (!entry.is_regular_file()) {
      continue;
    }
    std::ifstream in(entry.path(), std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (data.find(needle) != std::string::npos) {
      return true;
    }
  }
  return false;
}

template <typename Fn>
bool throws_locked(Fn&& fn) {
  try {
    fn();
    return false;
  } catch (const sealed::platform::LockedError&) {
    return true;
  }
}

template <typename Fn>
bool throws_any(Fn&& fn) {
  try {
    fn();
    return false;
  } catch (const std::exception&) {
    return true;
  }
}
}  // namespace

int main(int argc, char** argv) {
  const fs::path root =
      argc > 1 ? fs::path{argv[1]} : fs::temp_directory_path() / "sealed-v2-10-client";
  fs::remove_all(root);
  fs::create_directories(root);

  const fs::path alice_root = root / "alice";
  const std::string pass_str = "correct-horse-battery-staple";
  const sealed::crypto::View pass{reinterpret_cast<const sealed::crypto::Byte*>(pass_str.data()),
                                  pass_str.size()};
  const std::string backup_pass_str = "portable-recovery-secret-99";
  const sealed::crypto::View backup_pass{
      reinterpret_cast<const sealed::crypto::Byte*>(backup_pass_str.data()),
      backup_pass_str.size()};

  auto core = sealed::client::Core::create_with_passphrase(alice_root, pass,
                                                           "secret-alice-label-9876");
  auto account = core.account();
  expect(account.label == "secret-alice-label-9876" && account.account != account.device,
         "passphrase account created");
  expect(!fs::exists(alice_root / "account.bin"), "no plaintext account.bin");
  expect(!fs::exists(alice_root / "contacts"), "no plaintext contacts dir");
  expect(!fs::exists(alice_root / "keys" / "active.key"), "no raw active.key");
  expect(!fs::exists(alice_root / "keys" / "history.key"), "no raw history.key");

  auto status = core.status();
  expect(status.direct_session == sealed::client::Availability::unavailable, "direct unavailable");
  expect(status.group_mls == sealed::client::Availability::unavailable, "group unavailable");
  expect(!core.can_send_direct() && !core.can_send_group(), "send refused");

  sealed::client::PeerId peer{};
  peer.fill(0x44);
  core.upsert_contact(peer, "secret-bob-contact-4321", sealed::client::Trust::locally_marked);
  auto contacts = core.contacts();
  expect(contacts.size() == 1 && contacts[0].label == "secret-bob-contact-4321" &&
             contacts[0].trust == sealed::client::Trust::locally_marked,
         "encrypted contact stored");

  // Locked session MUST deny ALL private metadata and vault methods.
  core.lock();
  expect(!core.unlocked(), "client locked");
  expect(throws_locked([&] { (void)core.account(); }), "locked denies account");
  expect(throws_locked([&] { core.set_account_label("x"); }), "locked denies set_account_label");
  expect(throws_locked([&] { (void)core.contacts(); }), "locked denies contacts");
  expect(throws_locked([&] { core.upsert_contact(peer, "x", sealed::client::Trust::unverified); }),
         "locked denies upsert_contact");
  expect(throws_locked([&] { core.remove_contact(peer); }), "locked denies remove_contact");
  expect(throws_locked([&] { (void)core.pending_outgoing(); }), "locked denies pending_outgoing");
  expect(throws_locked([&] { (void)core.import_provenance(); }), "locked denies provenance");
  expect(throws_locked([&] { core.backup_history(root / "no-backup", backup_pass); }),
         "locked denies backup");

  // Wrong passphrase cannot unlock.
  const std::string wrong_str = "wrong-passphrase";
  const sealed::crypto::View wrong{reinterpret_cast<const sealed::crypto::Byte*>(wrong_str.data()),
                                   wrong_str.size()};
  expect(throws_any([&] { core.unlock(wrong); }), "wrong passphrase unlock denied");
  expect(!core.unlocked(), "still locked after wrong passphrase");

  core.unlock(pass);
  expect(core.unlocked() && core.account().label == "secret-alice-label-9876", "unlock restores");

  // Opaque outbox and exact retry bytes after reopen.
  sealed::storage::Id op{};
  op.fill(0x01);
  sealed::storage::Id stream{};
  stream.fill(0x02);
  sealed::crypto::Bytes state{0x10, 0x20};
  const sealed::crypto::Byte wire[] = {0xaa, 0xbb, 0xcc};
  core.enqueue(op, stream, 0, state, wire);
  expect(core.queued(op).has_value() && core.queued(op)->size() == 3, "opaque outbox");
  expect(core.pending_outgoing().has_value(), "pending outgoing");

  {
    auto again = sealed::client::Core::open_with_passphrase(alice_root, pass);
    expect(again.account().label == "secret-alice-label-9876", "reopen account");
    expect(again.queued(op) == core.queued(op), "exact outbox bytes");
    expect(again.contacts().size() == 1 && again.contacts()[0].label == "secret-bob-contact-4321",
           "encrypted contacts durable across reopen");
    expect(!again.can_send_direct(), "still refused after reopen");
  }

  core.confirm_delivered(op);
  expect(!core.pending_outgoing().has_value(), "confirmed clears pending");

  // Authenticated receive path produces durable history for portable encrypted backup.
  sealed::storage::Id incoming{};
  incoming.fill(0x41);
  sealed::storage::Id in_stream{};
  in_stream.fill(0x42);
  const std::string hist_text = "secret-history-message-7777";
  const sealed::crypto::View hist_payload{
      reinterpret_cast<const sealed::crypto::Byte*>(hist_text.data()), hist_text.size()};
  core.stage_verified(incoming, in_stream, 0, state, wire, hist_payload);
  core.complete_received(incoming);
  expect(core.history(incoming).has_value(), "history row present");

  // Plaintext metadata scan: neither account label, contact label, nor history text may appear
  // in plaintext anywhere in the client data directory (DBs, WALs, wrapped keys).
  expect(!dir_contains_bytes(alice_root, "secret-alice-label-9876"),
         "account label not plaintext on disk");
  expect(!dir_contains_bytes(alice_root, "secret-bob-contact-4321"),
         "contact label not plaintext on disk");
  expect(!dir_contains_bytes(alice_root, "secret-history-message-7777"),
         "history payload not plaintext on disk");

  // Portable encrypted history backup (NO raw backup.key).
  const fs::path backup1 = root / "history-backup-1";
  core.backup_history(backup1, backup_pass);
  expect(fs::exists(backup1 / "history-backup.db") && fs::exists(backup1 / "backup.wrap"),
         "encrypted history backup created");
  expect(!fs::exists(backup1 / "backup.key"), "no raw backup.key in backup");
  expect(!dir_contains_bytes(backup1, "secret-history-message-7777"),
         "backup db has no plaintext history");
  expect(!dir_contains_bytes(backup1, "secret-bob-contact-4321"),
         "backup db has no contact metadata");

  // Attempting to backup to an existing destination must fail and preserve existing files.
  const fs::path existing_dest = root / "preserve-me";
  fs::create_directories(existing_dest);
  {
    std::ofstream f(existing_dest / "sentinel.txt");
    f << "keep-intact";
  }
  expect(throws_any([&] { core.backup_history(existing_dest, backup_pass); }),
         "existing backup destination refused");
  expect(fs::exists(existing_dest / "sentinel.txt"), "existing destination preserved");

  // Create a second backup to test swapped-archive rejection.
  const fs::path backup2 = root / "history-backup-2";
  core.backup_history(backup2, backup_pass);

  // Import into a separate account: test wrong pass, tampered wrapper, swapped DB, legacy key,
  // incomplete archive, and valid import with atomic fresh-trust reset & idempotency.
  {
    const fs::path import_root = root / "import-account";
    auto dest = sealed::client::Core::create_with_passphrase(import_root, pass, "importer");
    sealed::client::PeerId other{};
    other.fill(0x66);
    dest.upsert_contact(other, "local-before-import", sealed::client::Trust::locally_marked);

    // Wrong backup passphrase fails closed AND does NOT reset contacts!
    expect(throws_any([&] { dest.import_offline_history(backup1, wrong); }),
           "wrong backup passphrase fails");
    expect(dest.contacts()[0].trust == sealed::client::Trust::locally_marked,
           "failed auth preserves contact state");

    // Swapped history-backup.db (backup2's DB paired with backup1's wrap) fails closed!
    const fs::path swapped = root / "swapped-backup";
    fs::create_directories(swapped);
    fs::copy_file(backup1 / "backup.wrap", swapped / "backup.wrap");
    fs::copy_file(backup2 / "history-backup.db", swapped / "history-backup.db");
    expect(throws_any([&] { dest.import_offline_history(swapped, backup_pass); }),
           "swapped backup archive rejected");

    // Tampered backup.wrap fails closed.
    const fs::path tampered = root / "tampered-backup";
    fs::create_directories(tampered);
    fs::copy_file(backup1 / "history-backup.db", tampered / "history-backup.db");
    {
      std::ifstream in(backup1 / "backup.wrap", std::ios::binary);
      std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      raw.back() ^= 0x01;
      std::ofstream out(tampered / "backup.wrap", std::ios::binary);
      out.write(raw.data(), static_cast<std::streamsize>(raw.size()));
    }
    expect(throws_any([&] { dest.import_offline_history(tampered, backup_pass); }),
           "tampered backup.wrap rejected");

    // Legacy archive with raw backup.key fails closed.
    const fs::path legacy_dir = root / "legacy-backup";
    fs::create_directories(legacy_dir);
    fs::copy_file(backup1 / "history-backup.db", legacy_dir / "history-backup.db");
    fs::copy_file(backup1 / "backup.wrap", legacy_dir / "backup.wrap");
    std::ofstream(legacy_dir / "backup.key") << "raw-key-forbidden";
    expect(throws_any([&] { dest.import_offline_history(legacy_dir, backup_pass); }),
           "legacy backup.key archive rejected");

    // Valid import succeeds, resets ALL contacts to unverified, records encrypted provenance.
    const auto imported = dest.import_offline_history(backup1, backup_pass);
    expect(imported == 1, "imported history rows");
    auto got_hist = dest.history(incoming);
    expect(got_hist.has_value() && got_hist->view().size() == hist_text.size(),
           "imported history readable");
    expect(!fs::exists(import_root / "import-fresh-trust.marker"),
           "no plaintext import marker file");
    expect(!dest.has_incomplete_import() && dest.import_provenance().size() == 1 &&
               dest.import_provenance()[0].complete &&
               dest.import_provenance()[0].imported_rows == 1,
           "encrypted import provenance recorded");
    bool all_unverified = true;
    for (const auto& c : dest.contacts()) {
      if (c.trust != sealed::client::Trust::unverified) {
        all_unverified = false;
      }
    }
    expect(all_unverified && !dest.contacts().empty(), "contacts reset to unverified");
    expect(!dest.can_send_direct() && !dest.can_send_group(), "no sessions after import");

    // Idempotent replay of the same backup returns 0 new rows.
    expect(dest.import_offline_history(backup1, backup_pass) == 0, "idempotent import replay");

    // Encrypted history search finds imported content and ignores non-matching queries.
    expect(dest.list_history(50).size() == 1, "list_history returns imported row");
    expect(dest.search_history("secret-history-message-7777", 50).size() == 1, "search_history match");
    expect(dest.search_history("no-such-phrase", 50).empty(), "search_history miss");
  }

  // ML-DSA-65 authorized offline device linking, expiry/tamper refusal, rotation, and revocation.
  {
    auto alice = sealed::client::Core::open_with_passphrase(alice_root, pass);
    expect(alice.has_root_authority(), "primary device has root authority");
    expect(!alice.linked_from_offer(), "primary device not linked from offer");
    expect(alice.devices().size() == 1 && alice.devices()[0].is_self, "primary device roster");

    const std::int64_t t_issue = 1700000000;
    const fs::path offer_path = root / "alice-link.offer";
    const auto offer_id = alice.export_device_link_offer(offer_path, 600, t_issue);
    expect(fs::exists(offer_path), "offer file written");
    expect(!fs::exists(alice_root / "links"), "no plaintext links directory inside client root");
    expect(!fs::exists(alice_root / "keys" / "link.sealed"), "no separate link key file on disk");
    expect(alice.link_offers().size() == 1 && alice.link_offers()[0].offer_id == offer_id,
           "offer recorded in encrypted vault");

    // Reject expired offer (t_issue + 601 > t_issue + 600).
    const std::string linked_pass_s = "linked-device-pass-2026";
    const sealed::crypto::View linked_pass{
        reinterpret_cast<const sealed::crypto::Byte*>(linked_pass_s.data()), linked_pass_s.size()};
    expect(throws_any([&] {
             (void)sealed::client::Core::create_from_device_link_offer_with_passphrase(
                 root / "expired-dev", offer_path, linked_pass, "expired", t_issue + 601);
           }),
           "expired device-link offer rejected");

    // Reject tampered signature and tampered account_id binding.
    {
      std::ifstream in(offer_path, std::ios::binary);
      std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      auto bad_sig = root / "bad-sig.offer";
      auto raw_sig = raw;
      raw_sig.back() ^= 0x01;
      std::ofstream(bad_sig, std::ios::binary).write(raw_sig.data(), static_cast<std::streamsize>(raw_sig.size()));
      expect(throws_any([&] {
               (void)sealed::client::Core::create_from_device_link_offer_with_passphrase(
                   root / "bad-sig-dev", bad_sig, linked_pass, "bad", t_issue + 10);
             }),
             "tampered signature offer rejected");

      auto bad_acct = root / "bad-acct.offer";
      auto raw_acct = raw;
      raw_acct[6] ^= 0x01;  // tamper account_id byte
      std::ofstream(bad_acct, std::ios::binary).write(raw_acct.data(), static_cast<std::streamsize>(raw_acct.size()));
      expect(throws_any([&] {
               (void)sealed::client::Core::create_from_device_link_offer_with_passphrase(
                   root / "bad-acct-dev", bad_acct, linked_pass, "bad", t_issue + 10);
             }),
             "tampered account_id binding rejected");

      auto bad_trail = root / "bad-trail.offer";
      auto raw_trail = raw + "X";
      std::ofstream(bad_trail, std::ios::binary).write(raw_trail.data(), static_cast<std::streamsize>(raw_trail.size()));
      expect(throws_any([&] {
               (void)sealed::client::Core::create_from_device_link_offer_with_passphrase(
                   root / "bad-trail-dev", bad_trail, linked_pass, "bad", t_issue + 10);
             }),
             "trailing bytes in offer rejected");
    }

    // Valid accept creates a distinct linked device sharing account_id, with no root seed/contacts/history.
    const fs::path linked_root = root / "alice-tablet";
    auto linked = sealed::client::Core::create_from_device_link_offer_with_passphrase(
        linked_root, offer_path, linked_pass, "Alice Tablet", t_issue + 60);
    expect(linked.account().account == alice.account().account, "linked shares account_id");
    expect(linked.account().device != alice.account().device, "linked has distinct device_id");
    expect(linked.linked_from_offer(), "linked_from_offer true inside encrypted vault");
    expect(!linked.has_root_authority(), "linked device does not hold root seed");
    expect(linked.contacts().empty() && linked.list_history().empty() && !linked.pending_outgoing(),
           "no contacts/history/outbox copied on link");
    expect(!fs::exists(linked_root / "linked-from.offer") && !fs::exists(linked_root / "keys" / "link.verify"),
           "zero plaintext link provenance files on disk");
    expect(throws_any([&] { (void)linked.export_device_link_offer(root / "unauth.offer", 300, t_issue + 70); }),
           "secondary linked device refused from minting root link offers");

    // Reopen linked device across fresh handle + test lock gating.
    linked.lock();
    expect(throws_locked([&] { (void)linked.linked_from_offer(); }), "locked linked_from_offer refused");
    expect(throws_locked([&] { (void)linked.devices(); }), "locked devices refused");
    expect(throws_locked([&] { (void)linked.search_history("x"); }), "locked search_history refused");
    linked.unlock(linked_pass);
    expect(linked.linked_from_offer(), "linked_from_offer persists after unlock");

    // Offer revocation + local device key rotation.
    alice.revoke_device_link_offer(offer_id);
    expect(alice.link_offers()[0].status == 2, "offer revoked in encrypted journal");
    const auto old_dev = alice.account().device;
    const auto new_dev = alice.rotate_device_key(t_issue + 120);
    expect(new_dev != old_dev && alice.account().device == new_dev, "device rotated");
    const auto devs = alice.devices();
    expect(devs.size() == 2, "old revoked + new active in roster");
    int active_cnt = 0, revoked_cnt = 0;
    for (const auto& d : devs) {
      if (d.status == sealed::client::DeviceStatus::active) ++active_cnt;
      if (d.status == sealed::client::DeviceStatus::revoked) ++revoked_cnt;
    }
    expect(active_cnt == 1 && revoked_cnt == 1, "1 active 1 revoked after rotation");
  }

  // Planting legacy raw active.key in a client dir must cause open_with_passphrase to fail closed.
  {
    std::ofstream(alice_root / "keys" / "active.key") << "legacy-raw";
    expect(throws_any([&] { (void)sealed::client::Core::open_with_passphrase(alice_root, pass); }),
           "legacy raw key file refused on open");
    fs::remove(alice_root / "keys" / "active.key");
  }

  std::cout << "client-core-ok\n";
  return 0;
}
