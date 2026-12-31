#include "sealed/client.hpp"

#include <algorithm>
#include <chrono>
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
    expect(dest.d2b_sessions().empty() && !dest.pending_outgoing(), "fresh import has no direct sessions or outbox");
    expect(!dest.can_send_direct() && !dest.can_send_group(), "production gates remain closed");

    // Idempotent replay of the same backup returns 0 new rows.
    expect(dest.import_offline_history(backup1, backup_pass) == 0, "idempotent import replay");

    // Encrypted history search finds imported content and ignores non-matching queries.
    expect(dest.list_history(50).size() == 1, "list_history returns imported row");
    expect(dest.search_history("secret-history-message-7777", 50).size() == 1, "search_history match");
    expect(dest.search_history("no-such-phrase", 50).empty(), "search_history miss");
  }

  // The crossing is deterministic: neither side can see the other initiation until
  // both outgoing records have committed. Check both vaults again after reopening.
  {
    using namespace sealed::client;
    const auto left = root / "cross-left", right = root / "cross-right";
    auto a = Core::create_with_passphrase(left, pass, "left");
    auto b = Core::create_with_passphrase(right, pass, "right");
    const auto aid = a.account().device, bid = b.account().device;
    a.pin_peer_identity(bid, b.export_root_verify_key(), "right");
    b.pin_peer_identity(aid, a.export_root_verify_key(), "left");
    const auto akeys = a.d2b_export_prekey_bundle(), bkeys = b.d2b_export_prekey_bundle();
    const Bytes first{1, 2}, second{3, 4}, reply{5, 6};
    const auto ab = a.d2b_send_message(bid, first, bkeys);
    const auto ba = b.d2b_send_message(aid, second, akeys);
    const auto winner = aid < bid ? ab.session_id : ba.session_id;
    expect(ab.initiated_new_session && ba.initiated_new_session && ab.session_id != ba.session_id,
           "two independent outbound setups");
    const auto to_a = a.d2b_receive_wire(ba.wire);
    const auto to_b = b.d2b_receive_wire(ab.wire);
    expect(to_a.session_id == ba.session_id && to_b.session_id == ab.session_id &&
               !to_a.ack_wire.empty() && !to_b.ack_wire.empty(),
           "each DM0 produces its own receipt");
    a.lock();
    b.lock();
    a = Core::open_with_passphrase(left, pass);
    b = Core::open_with_passphrase(right, pass);
    auto check_side = [&](Core& side, const DeviceId& other, const DirectSendResult& out,
                          const Bytes& own, const Bytes& received) {
      const auto sessions = side.d2b_sessions();
      const auto pending = side.d2b_pending_outgoing_wires(other);
      const auto rows = side.d2b_conversation_messages(other);
      expect(sessions.size() == 1 && sessions[0].peer_device == other &&
                 sessions[0].session_id == winner && sessions[0].is_initiator == (out.session_id == winner),
             "crossed setups converge across restart");
      expect(pending.size() == 1 && pending[0].msg_id == out.msg_id && pending[0].wire == out.wire &&
                 rows.size() == 2 && rows[0].msg_id == out.msg_id &&
                 rows[0].direction == DirectMessageDirection::outgoing &&
                 rows[1].direction == DirectMessageDirection::incoming &&
                 sealed::crypto::ct_equal(rows[0].body.view(), own) &&
                 sealed::crypto::ct_equal(rows[1].body.view(), received),
             "both DM0 records and exact unacknowledged outbound bytes survive");
      expect(!side.can_send_direct() && !side.can_send_group(), "crossed setup cannot activate messaging");
    };
    check_side(a, bid, ab, first, second);
    check_side(b, aid, ba, second, first);
    auto& responder = aid < bid ? b : a;
    auto& initiator = aid < bid ? a : b;
    const auto follow = responder.d2b_send_message(initiator.account().device, reply);
    const auto delivered = initiator.d2b_receive_wire(follow.wire);
    expect(!follow.initiated_new_session && follow.session_id == winner &&
               delivered.session_id == winner && sealed::crypto::ct_equal(delivered.plaintext.view(), reply) &&
               throws_any([&] { (void)initiator.d2b_receive_wire(follow.wire); }) &&
               initiator.d2b_conversation_messages(responder.account().device).size() == 3,
           "canonical reply after reopen delivered once");
  }

  // Both directions have an old DM0 and identical numeric receipt coordinates.
  // Commit additional old-session traffic before either crosses the setup.
  {
    using namespace sealed::client;
    const auto path_a = root / "old-a", path_b = root / "old-b";
    auto a = Core::create_with_passphrase(path_a, pass, "old-a");
    auto b = Core::create_with_passphrase(path_b, pass, "old-b");
    const bool a_wins = a.account().device < b.account().device;
    auto& small = a_wins ? a : b;
    auto& large = a_wins ? b : a;
    const auto s = small.account().device, l = large.account().device;
    small.pin_peer_identity(l, large.export_root_verify_key(), "large");
    large.pin_peer_identity(s, small.export_root_verify_key(), "small");
    const auto small_bundle = small.d2b_export_prekey_bundle();
    const auto big_bundle = large.d2b_export_prekey_bundle();
    const auto live = small.d2b_send_message(l, Bytes{1}, big_bundle);
    const auto old = large.d2b_send_message(s, Bytes{2}, small_bundle);
    const auto one = large.d2b_send_message(s, Bytes{3});
    const auto two = large.d2b_send_message(s, Bytes{4});
    const auto three = large.d2b_send_message(s, Bytes{5});
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto old_dm = small.d2b_receive_wire(old.wire, now);
    const auto active_dm = large.d2b_receive_wire(live.wire, now);
    auto reopen = [&] {
      a.lock();
      b.lock();
      a = Core::open_with_passphrase(path_a, pass);
      b = Core::open_with_passphrase(path_b, pass);
    };
    reopen();
    expect(old_dm.superseded && !active_dm.superseded &&
               large.d2b_receive_wire(old_dm.ack_wire).superseded &&
               throws_any([&] { (void)large.d2b_receive_wire(old_dm.ack_wire); }) &&
               small.d2b_pending_outgoing_wires(l).size() == 1,
           "retired receipt applies once to its own setup");
    const auto canonical = large.d2b_send_message(s, Bytes{6});
    expect(small.d2b_receive_wire(canonical.wire).kem_ratcheted_now,
           "winner ratchets before older traffic drains");
    auto bad = two.wire;
    bad.back() ^= 1;
    const auto mailbox = DirectDelivery::preview_mailbox;
    using sealed::storage::InboxSlot;
    const InboxSlot ahead{l, 0, 1};
    expect(throws_any([&] { (void)small.d2b_receive_wire(bad, 0, {}, mailbox, ahead); }) &&
               throws_any([&] { (void)small.d2b_receive_wire(two.wire, 0, {0, 0}, mailbox, ahead); }) &&
               !small.inbox_progress(l), "invalid or short-output receive leaves retired slot available");
    const auto later = small.d2b_receive_wire(two.wire, 0, {}, mailbox, ahead);
    reopen();
    const auto earlier = small.d2b_receive_wire(one.wire, 0, {}, mailbox, InboxSlot{l, 2, 0});
    const auto cursor = small.inbox_progress(l);
    expect(later.superseded && earlier.superseded && earlier.session_id == old.session_id &&
               later.plaintext.view()[0] == 4 && earlier.plaintext.view()[0] == 3 &&
               cursor && cursor->next == 2 && cursor->gaps.empty() &&
               small.pending_handoffs(l).size() == 3 &&
               throws_any([&] { (void)small.d2b_receive_wire(two.wire); }),
           "reordered drain survives restart, repairs the gap and commits receipts once");
    expect(large.d2b_receive_wire(earlier.ack_wire).superseded &&
               large.d2b_receive_wire(later.ack_wire).superseded &&
               large.d2b_pending_outgoing_wires(s).size() == 2 &&
               small.d2b_send_message(l, Bytes{7}).session_id == live.session_id,
           "old receipt cannot acknowledge or reactivate the winning chain");
    expect(throws_any([&] { (void)small.d2b_receive_wire(three.wire, now+300); }) &&
               throws_any([&] { (void)small.d2b_receive_wire(three.wire, now+299); }),
           "expiry is exclusive, durable and cannot be reversed by clock rollback");
    reopen();
    expect(throws_any([&] { (void)small.d2b_receive_wire(three.wire); }) &&
               small.d2b_sessions().size() == 1 && small.d2b_sessions()[0].session_id == live.session_id,
           "retired state stays retired after restart");
  }

  // History is portable. Preview sessions, pins, messages and retry bytes are device-local.
  {
    using sealed::client::Core;
    const auto dest_path = root / "active-import";
    const auto archive = root / "active-archive";
    auto source = Core::create_with_passphrase(root / "active-source", pass, "source");
    auto dest = Core::create_with_passphrase(dest_path, pass, "destination");
    const auto remote = core.account().device;
    const auto local = dest.account().device;
    const auto from = source.account().device;
    source.stage_verified(incoming, in_stream, 0, state, wire, hist_payload);
    source.complete_received(incoming);
    source.pin_peer_identity(remote, core.export_root_verify_key(), "source peer");
    const auto src_bundle = core.d2b_export_prekey_bundle();
    (void)source.d2b_send_message(remote, hist_payload, src_bundle);
    expect(source.d2b_pending_outgoing_wires(remote).size() == 1, "source has queued preview wire");
    source.enqueue(op, stream, 0, state, wire);
    source.backup_history(archive, backup_pass);

    dest.pin_peer_identity(from, source.export_root_verify_key(), "destination peer");
    const auto number = dest.compute_peer_safety_number(from);
    dest.confirm_peer_safety_number(from, number);
    source.pin_peer_identity(local, dest.export_root_verify_key(), "return peer");
    const auto dest_bundle = source.d2b_export_prekey_bundle();
    const auto sent = dest.d2b_send_message(from, hist_payload, dest_bundle);
    const auto session = dest.d2b_sessions().at(0);
    const auto pending = dest.d2b_pending_outgoing_wires(from).at(0);
    auto check_destination = [&](Core& target, bool verified) {
      const auto sessions = target.d2b_sessions();
      const auto queued = target.d2b_pending_outgoing_wires(from);
      const auto pins = target.contacts();
      expect(target.account().device == local && pins.size() == 1 && pins[0].peer == from &&
                 pins[0].verified() == verified && target.compute_peer_safety_number(from) == number,
             "destination identity and pin retained with expected trust");
      expect(sessions.size() == 1 && sessions[0].session_id == session.session_id &&
                 sessions[0].peer_device == from && sessions[0].send_epoch == session.send_epoch &&
                 sessions[0].send_msg_index == session.send_msg_index,
             "only destination session survives without rollback");
      expect(queued.size() == 1 && queued[0].msg_id == pending.msg_id && queued[0].wire == sent.wire &&
                 queued[0].wire == pending.wire && target.d2b_pending_outgoing_wires(remote).empty() &&
                 target.d2b_conversation_messages(remote).empty() && !target.pending_outgoing(),
             "exact pending wire retained and source messages and queues excluded");
      expect(throws_any([&] { (void)target.compute_peer_safety_number(remote); }),
             "source pin excluded");
      expect(target.list_history().size() == 1 && target.history(incoming).has_value(),
             "portable history imported once");
    };
    // Save a closed copy from this exact destination, before the import.
    const auto history_db = dest_path / "vault" / "history.db";
    dest.lock();
    fs::copy_file(history_db, root / "before-history.db");
    dest = Core::open_with_passphrase(dest_path, pass);
    const auto report = dest.import_offline_history_report(archive, backup_pass);
    expect(!report.already_complete && report.rows_added == 1, "first import report");
    check_destination(dest, false);
    dest.lock();
    auto reopened = Core::open_with_passphrase(dest_path, pass);
    check_destination(reopened, false);
    reopened.confirm_peer_safety_number(from, number);
    reopened.lock();
    fs::rename(history_db, root / "complete-history.db");
    fs::rename(root / "before-history.db", history_db);
    reopened = Core::open_with_passphrase(dest_path, pass);
    expect(throws_any([&] { (void)reopened.import_offline_history_report(archive, backup_pass); }),
           "authenticated archive cannot mask a rolled-back destination");
    expect(!reopened.history(incoming) && reopened.contacts().at(0).verified() &&
               reopened.pending_handoffs(from).at(0).wire == sent.wire,
           "failed replay cannot restore history, reset verification or replace a pending send");
    reopened.lock();
    fs::rename(history_db, root / "rolled-back-history.db");
    fs::rename(root / "complete-history.db", history_db);
    reopened = Core::open_with_passphrase(dest_path, pass);
    const auto replay = reopened.import_offline_history_report(archive, backup_pass);
    expect(replay.already_complete && replay.rows_added == 0, "replay distinguished from empty import");
    check_destination(reopened, true);
    reopened.lock();
    auto final_dest = Core::open_with_passphrase(dest_path, pass);
    check_destination(final_dest, true);
    auto delivered = source.d2b_receive_wire(pending.wire);
    expect(std::ranges::equal(delivered.plaintext.view(), hist_payload), "preserved wire decrypts");
    (void)final_dest.d2b_receive_wire(delivered.ack_wire);
    expect(final_dest.d2b_pending_outgoing_wires(from).empty(), "preserved wire acknowledges after restart");
  }

  // ML-DSA-65 request/approval device linking (SLRQ1 -> SLCR1), copied-credential refusal,
  // idempotent retry, admission cap, authenticated two-step linked rotation (SLRT1 -> SLCR1),
  // atomic primary rotation, and root-signed revocation (SLRV1).
  {
    auto alice = sealed::client::Core::open_with_passphrase(alice_root, pass);
    expect(alice.has_root_authority(), "primary device has root authority");
    expect(!alice.linked_from_credential(), "primary device not linked from credential");
    expect(alice.devices().size() == 1 && alice.devices()[0].is_self, "primary device roster");
    auto genesis_wire = alice.device_credential_wire(alice.account().device);
    expect(genesis_wire.has_value(), "primary genesis credential stored");
    auto verified_genesis =
        sealed::client::verify_device_credential(*genesis_wire, 0, alice.account().account);
    expect(verified_genesis.purpose == sealed::client::CredentialPurpose::primary_genesis &&
               verified_genesis.device == alice.account().device,
           "standalone verifier validates primary genesis credential");

    const std::int64_t t0 = 1700000000;
    const std::string linked_pass_s = "linked-device-pass-2026";
    const sealed::crypto::View linked_pass{
        reinterpret_cast<const sealed::crypto::Byte*>(linked_pass_s.data()), linked_pass_s.size()};

    // Step 1: Pending new device generates independent keys locally and exports PoP-signed SLRQ1.
    const fs::path tablet_root = root / "alice-tablet";
    const fs::path tablet_req = root / "tablet.slrq1";
    auto tablet = sealed::client::Core::create_pending_device_with_passphrase(
        tablet_root, linked_pass, tablet_req, "Alice Tablet", 600, t0);
    expect(tablet.is_pending_link(), "new device starts in pending_link state");
    expect(throws_any([&] { (void)tablet.account(); }), "pending device refuses account() before link");
    expect(throws_any([&] { (void)tablet.contacts(); }), "pending device refuses contacts() before link");

    // Step 1b: A second unrelated pending device also generates its own keys locally.
    const fs::path bystander_root = root / "bystander-dev";
    const fs::path bystander_req = root / "bystander.slrq1";
    auto bystander = sealed::client::Core::create_pending_device_with_passphrase(
        bystander_root, linked_pass, bystander_req, "Bystander", 600, t0);

    // Negative SLRQ1 tests: expired request, tampered PoP sig, trailing bytes, admission cap=1.
    expect(throws_any([&] {
             (void)alice.approve_device_link_request(tablet_req, root / "exp.slcr1", 86400, 64, t0 + 601);
           }),
           "expired SLRQ1 rejected");
    expect(throws_any([&] {
             (void)alice.approve_device_link_request(tablet_req, root / "cap.slcr1", 86400, 1, t0 + 10);
           }),
           "admission cap=1 rejects second active device");
    {
      std::ifstream in(tablet_req, std::ios::binary);
      std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      auto bad_pop = root / "bad-pop.slrq1";
      auto raw_pop = raw;
      raw_pop.back() ^= 0x01;
      std::ofstream(bad_pop, std::ios::binary)
          .write(raw_pop.data(), static_cast<std::streamsize>(raw_pop.size()));
      expect(throws_any([&] {
               (void)alice.approve_device_link_request(bad_pop, root / "bad1.slcr1", 86400, 64, t0 + 10);
             }),
             "tampered SLRQ1 PoP rejected");

      auto bad_trail = root / "bad-trail.slrq1";
      auto raw_trail = raw + "X";
      std::ofstream(bad_trail, std::ios::binary)
          .write(raw_trail.data(), static_cast<std::streamsize>(raw_trail.size()));
      expect(throws_any([&] {
               (void)alice.approve_device_link_request(bad_trail, root / "bad2.slcr1", 86400, 64, t0 + 10);
             }),
             "trailing bytes in SLRQ1 rejected");
    }

    // Step 2: Root approves exact requested device -> outputs root-signed SLCR1.
    const fs::path tablet_cred = root / "tablet.slcr1";
    const auto approved_dev_id =
        alice.approve_device_link_request(tablet_req, tablet_cred, 86400, 64, t0 + 20);
    expect(alice.devices().size() == 2, "root enrolled linked device");

    // Idempotent retry on exact same SLRQ1 returns byte-identical SLCR1.
    const fs::path tablet_cred_retry = root / "tablet-retry.slcr1";
    const auto retry_dev_id =
        alice.approve_device_link_request(tablet_req, tablet_cred_retry, 86400, 64, t0 + 25);
    expect(retry_dev_id == approved_dev_id, "idempotent approval retry returns same device");
    {
      std::ifstream f1(tablet_cred, std::ios::binary), f2(tablet_cred_retry, std::ios::binary);
      std::string b1((std::istreambuf_iterator<char>(f1)), {});
      std::string b2((std::istreambuf_iterator<char>(f2)), {});
      expect(b1 == b2, "idempotent approval retry returns byte-identical SLCR1");
    }

    // CRITICAL §4 CHECK: Copying tablet's valid SLCR1 to an unrelated pending device MUST FAIL!
    expect(throws_any([&] { bystander.complete_device_link(tablet_cred, t0 + 30); }),
           "copied SLCR1 refused by unrelated pending device");
    expect(bystander.is_pending_link(), "bystander remains unactivated after refused credential");

    // Expired credential refused.
    expect(throws_any([&] { tablet.complete_device_link(tablet_cred, t0 + 20 + 86401); }),
           "expired SLCR1 refused");

    // Tampered SLCR1 signature refused.
    {
      std::ifstream in(tablet_cred, std::ios::binary);
      std::string raw((std::istreambuf_iterator<char>(in)), {});
      raw.back() ^= 0x01;
      auto bad_cred = root / "bad-sig.slcr1";
      std::ofstream(bad_cred, std::ios::binary)
          .write(raw.data(), static_cast<std::streamsize>(raw.size()));
      expect(throws_any([&] { tablet.complete_device_link(bad_cred, t0 + 30); }),
             "tampered SLCR1 signature refused");
    }

    // Step 3: Tablet completes linking with its own root-signed SLCR1.
    tablet.complete_device_link(tablet_cred, t0 + 30);
    expect(!tablet.is_pending_link(), "tablet activated after complete_device_link");
    expect(tablet.account().account == alice.account().account, "linked shares account_id");
    expect(tablet.account().device == approved_dev_id, "linked uses its own locally generated device_id");
    expect(tablet.linked_from_credential(), "linked_from_credential true inside encrypted vault");
    expect(!tablet.has_root_authority(), "linked device does not hold root seed");
    expect(tablet.contacts().empty() && tablet.list_history().empty() && !tablet.pending_outgoing(),
           "no contacts/history/outbox copied on link");
    expect(!fs::exists(tablet_root / "linked-from.offer") && !fs::exists(tablet_root / "keys" / "link.verify"),
           "zero plaintext link provenance files on disk");

    // Idempotent retry of complete_device_link with exact same SLCR1 succeeds cleanly.
    tablet.complete_device_link(tablet_cred, t0 + 35);

    // Secondary linked device CANNOT approve new links and CANNOT self-sign rotate_device_key()!
    expect(throws_any([&] {
             (void)tablet.approve_device_link_request(bystander_req, root / "unauth.slcr1", 86400, 64, t0 + 40);
           }),
           "linked device refused from approving new links");
    expect(throws_any([&] { (void)tablet.rotate_device_key(86400, t0 + 40); }),
           "linked device refused from self-signed rotate_device_key()");

    // Two-step root-authorized rotation for linked device (SLRT1 -> SLCR1), preserving pending outbox!
    sealed::storage::Id tab_op{}, tab_stream{};
    tab_op.fill(0x61);
    tab_stream.fill(0x62);
    const std::string tab_wire_s = "pending-before-linked-rotation";
    const sealed::crypto::View tab_wire{
        reinterpret_cast<const sealed::crypto::Byte*>(tab_wire_s.data()), tab_wire_s.size()};
    const sealed::crypto::Bytes tab_state{0x01, 0x02};
    tablet.enqueue(tab_op, tab_stream, 0, tab_state, tab_wire);

    const auto tablet_old_id = tablet.account().device;
    const fs::path rot_req = root / "tablet-rot.slrt1";
    const auto staged_new_id = tablet.export_device_rotation_request(rot_req, 600, t0 + 50);

    // Tampered old-device continuity signature in SLRT1 must fail!
    {
      std::ifstream in(rot_req, std::ios::binary);
      std::string raw((std::istreambuf_iterator<char>(in)), {});
      raw[raw.size() - 3309 - 10] ^= 0x01;  // flip byte inside old_device_sig
      auto bad_rot = root / "bad-rot-old.slrt1";
      std::ofstream(bad_rot, std::ios::binary)
          .write(raw.data(), static_cast<std::streamsize>(raw.size()));
      expect(throws_any([&] {
               (void)alice.approve_device_rotation_request(bad_rot, root / "bad-rot.slcr1", 86400, t0 + 55);
             }),
             "tampered old-device continuity sig in SLRT1 refused");
    }

    const fs::path rot_cred = root / "tablet-rot.slcr1";
    const auto approved_rot_id =
        alice.approve_device_rotation_request(rot_req, rot_cred, 86400, t0 + 60);
    expect(approved_rot_id == staged_new_id, "root approved exact rotated linked device");
    tablet.complete_device_rotation(rot_cred, t0 + 65);
    expect(tablet.account().device == staged_new_id && tablet.account().device != tablet_old_id,
           "linked device rotated atomically with root-signed credential");
    expect(tablet.pending_outgoing() == tab_op && tablet.queued(tab_op).has_value(),
           "pending outbox preserved across linked device rotation");

    // Verify rotated credential independently via standalone verifier.
    auto rot_wire = tablet.device_credential_wire(staged_new_id);
    expect(rot_wire.has_value(), "rotated credential stored");
    auto verified_rot =
        sealed::client::verify_device_credential(*rot_wire, t0 + 70, alice.account().account);
    expect(verified_rot.purpose == sealed::client::CredentialPurpose::device_rotation &&
               verified_rot.prev_device == tablet_old_id &&
               verified_rot.device == staged_new_id,
           "standalone verifier validates rotation chain prev_device -> new_device");

    // Lock gating check on linked device.
    tablet.lock();
    expect(throws_locked([&] { (void)tablet.linked_from_credential(); }), "locked linked_from_credential refused");
    expect(throws_locked([&] { (void)tablet.devices(); }), "locked devices refused");
    expect(throws_locked([&] { (void)tablet.search_history("x"); }), "locked search_history refused");
    tablet.unlock(linked_pass);
    expect(tablet.account().device == staged_new_id, "rotated device persists across unlock");

    // Root-authorized revocation emits independently verifiable SLRV1 certificate.
    const fs::path rev_path = root / "tablet-rev.slrv1";
    auto rev_wire = alice.revoke_device(staged_new_id, rev_path, t0 + 80);
    auto verified_rev =
        sealed::client::verify_device_revocation(rev_wire, alice.account().account);
    expect(verified_rev.revoked_device == staged_new_id && verified_rev.revoked_at_s == t0 + 80,
           "standalone verifier validates root-signed SLRV1 revocation");

    // Primary root atomic rotation works and updates roster cleanly.
    const auto old_root_dev = alice.account().device;
    const auto new_root_dev = alice.rotate_device_key(86400, t0 + 120);
    expect(new_root_dev != old_root_dev && alice.account().device == new_root_dev,
           "primary root device rotated atomically");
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
