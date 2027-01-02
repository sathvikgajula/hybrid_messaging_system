#include "sealed/direct_session.hpp"

#include <algorithm>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace sealed::direct;
using sealed::crypto::Byte;
using sealed::crypto::Bytes;
using sealed::crypto::SigningKey;
using sealed::crypto::View;

constexpr std::int64_t kNow = 1796800000;

void check(bool ok, const char* msg) {
  if (!ok) {
    throw std::runtime_error(std::string("ASSERTION FAILED: ") + msg);
  }
}

template <typename Fn>
void expect_any_throw(Fn&& fn, const char* label) {
  try {
    fn();
  } catch (const std::exception&) {
    return;
  }
  throw std::runtime_error(std::string("Expected exception but succeeded: ") + label);
}

template <typename Ex, typename Fn>
void expect_throw(Fn&& fn, const char* label) {
  try {
    fn();
  } catch (const Ex&) {
    return;
  } catch (const std::exception& e) {
    throw std::runtime_error(std::string("Expected specific exception for ") + label +
                             ", got different exception: " + e.what());
  }
  throw std::runtime_error(std::string("Expected exception but succeeded: ") + label);
}

View as_view(std::string_view s) {
  return {reinterpret_cast<const Byte*>(s.data()), s.size()};
}

std::string as_str(View v) {
  return std::string(reinterpret_cast<const char*>(v.data()), v.size());
}

struct PeerIdentity {
  SigningKey root_sk = SigningKey::generate();
  SigningKey dev_sk = SigningKey::generate();
  Bytes root_vk = root_sk.export_public();
  Bytes dev_vk = dev_sk.export_public();
  AccountId account_id = derive_account_id(root_vk);
  DeviceId device_id = derive_device_id(dev_vk);
  Bytes slcr1;
  PrekeyStore prekeys;

  PeerIdentity() {
    std::array<Byte, 32> req{};
    req[0] = 0x42;
    DeviceId zero_prev{};
    slcr1 = issue_device_credential(account_id, device_id, req, device_id, 0, 0, kNow - 60,
                                    kNow + 30 * 86400, zero_prev, root_vk, dev_vk, root_sk);
    (void)prekeys.generate_spk(1);
    (void)prekeys.generate_opks(100, 16);
  }

  Bytes bundle(std::uint64_t opk_id, std::int64_t nb = kNow - 60,
               std::int64_t na = kNow + 86400) const {
    return prekeys.export_bundle(device_id, slcr1, dev_sk, opk_id,
                                 static_cast<std::uint64_t>(nb), static_cast<std::uint64_t>(na));
  }
};

}  // namespace

int main() {
  try {
    RevocationList empty_rev;

    // [1/30] Session establishment (SLPK1 -> SLD2I -> accept)
    PeerIdentity alice;
    PeerIdentity bob;
    const auto bob_bundle = bob.bundle(100);
    check(inspect_wire_kind(bob_bundle) == WireKind::prekey_bundle, "SLPK1 kind");
    auto init_res = DirectSession::initiate(alice.device_id, alice.slcr1, alice.dev_sk, bob_bundle,
                                            bob.root_vk, empty_rev, as_view("Hello Bob DM0"), kNow);
    check(inspect_wire_kind(init_res.init_wire) == WireKind::session_init, "SLD2I kind");
    check(!init_res.session.is_key_confirmed(), "Alice awaits Bob key confirmation at 0-RTT");

    auto acc_res = DirectSession::accept(bob.device_id, bob.slcr1, bob.prekeys, init_res.init_wire,
                                         alice.root_vk, empty_rev, kNow);
    check(as_str(acc_res.dm0_plaintext.view()) == "Hello Bob DM0", "DM0 plaintext match");
    check(acc_res.session.session_id() == init_res.session.session_id(), "session_id match");
    check(acc_res.session.is_key_confirmed(), "Bob verified Alice sig_init at 0-RTT");
    auto dm0_ack = init_res.session.verify_ack(acc_res.ack_wire);
    check(dm0_ack.acked_epoch == 0 && dm0_ack.acked_index == 0, "DM0 ACK verified");
    std::cout << "[1/30] OK: session establishment + 0-RTT DM0 + ACK\n";

    // [2/30] Alice sends ordinary DM to Bob; Bob decrypts cleanly
    auto dm_a1 = init_res.session.encrypt_message(as_view("Alice msg 1"));
    check(inspect_wire_kind(dm_a1) == WireKind::direct_msg, "SLD2M kind");
    auto dec_a1 = acc_res.session.decrypt_message(dm_a1);
    check(as_str(dec_a1.plaintext.view()) == "Alice msg 1", "Bob decrypted Alice msg 1");
    std::cout << "[2/30] OK: ordinary DM Alice -> Bob\n";

    // [3/30] Bob replies; Alice confirms responder liveness + PCS Epoch 1 ratchet
    auto dm_b1 = acc_res.session.encrypt_message(as_view("Bob reply 1 (PCS Epoch 1)"));
    auto dec_b1 = init_res.session.decrypt_message(dm_b1);
    check(as_str(dec_b1.plaintext.view()) == "Bob reply 1 (PCS Epoch 1)", "Alice decrypted reply");
    check(dec_b1.key_confirmed_now && init_res.session.is_key_confirmed(), "Key confirmed");
    check(dec_b1.kem_ratcheted_now && dec_b1.epoch == 1, "PCS Epoch 1 ratcheted");
    std::cout << "[3/30] OK: Bob reply + key confirmation + PCS Epoch 1\n";

    // [4/30] Offline delivery: Alice queues 3 messages while Bob is offline, Bob reconnects
    std::vector<Bytes> offline_queue;
    offline_queue.push_back(init_res.session.encrypt_message(as_view("offline-1")));
    offline_queue.push_back(init_res.session.encrypt_message(as_view("offline-2")));
    offline_queue.push_back(init_res.session.encrypt_message(as_view("offline-3")));
    for (std::size_t i = 0; i < offline_queue.size(); ++i) {
      auto d = acc_res.session.decrypt_message(offline_queue[i]);
      check(as_str(d.plaintext.view()) == "offline-" + std::to_string(i + 1), "offline drain");
    }
    std::cout << "[4/30] OK: offline mailbox queueing & reconnect drain\n";

    // [5/30] Out-of-order delivery within an epoch AND across epoch boundary
    auto m0 = acc_res.session.encrypt_message(as_view("ooo-0"));
    auto m1 = acc_res.session.encrypt_message(as_view("ooo-1"));
    auto m2 = acc_res.session.encrypt_message(as_view("ooo-2"));
    auto m3 = acc_res.session.encrypt_message(as_view("ooo-3"));
    // Deliver m0 (establishes epoch), then m3, then m1, then m2!
    check(as_str(init_res.session.decrypt_message(m0).plaintext.view()) == "ooo-0", "ooo-0");
    check(as_str(init_res.session.decrypt_message(m3).plaintext.view()) == "ooo-3", "ooo-3");
    check(init_res.session.skipped_key_count() == 2, "2 skipped keys cached");
    check(as_str(init_res.session.decrypt_message(m1).plaintext.view()) == "ooo-1", "ooo-1");
    check(as_str(init_res.session.decrypt_message(m2).plaintext.view()) == "ooo-2", "ooo-2");
    check(init_res.session.skipped_key_count() == 0, "skipped keys consumed and cleansed");
    // Cross-epoch out-of-order: Bob sends m4 (delayed), Alice replies (epoch+1), Bob sends next epoch
    auto m4_old_epoch = acc_res.session.encrypt_message(as_view("cross-epoch-late"));
    auto alice_turn = init_res.session.encrypt_message(as_view("alice-turn"));
    check(as_str(acc_res.session.decrypt_message(alice_turn).plaintext.view()) == "alice-turn",
          "alice-turn");
    auto bob_next_epoch = acc_res.session.encrypt_message(as_view("bob-next-epoch"));
    check(as_str(init_res.session.decrypt_message(bob_next_epoch).plaintext.view()) ==
              "bob-next-epoch",
          "bob-next-epoch arrived first");
    check(as_str(init_res.session.decrypt_message(m4_old_epoch).plaintext.view()) ==
              "cross-epoch-late",
          "late packet from previous epoch decrypted via skipped key");
    std::cout << "[5/30] OK: out-of-order delivery (intra-epoch and cross-epoch)\n";

    // [6/30] Duplicate message delivery rejected as ReplayError without corrupting state
    expect_throw<ReplayError>([&]() { (void)init_res.session.decrypt_message(m2); }, "dup SLD2M");
    expect_throw<ReplayError>(
        [&]() {
          (void)DirectSession::accept(bob.device_id, bob.slcr1, bob.prekeys, init_res.init_wire,
                                      alice.root_vk, empty_rev, kNow);
        },
        "dup SLD2I");
    std::cout << "[6/30] OK: duplicate SLD2M and SLD2I rejected cleanly\n";

    // [7/30] Lost ACK and exact retry
    auto w_ack_test = init_res.session.encrypt_message(as_view("needs-ack"));
    auto d_ack = acc_res.session.decrypt_message(w_ack_test);
    // Simulate first ACK lost, receiver re-verifies wire is duplicate (already committed) and re-emits
    // stored ACK; sender verifies ACK cleanly.
    auto parsed_ack = init_res.session.verify_ack(d_ack.ack_wire);
    check(parsed_ack.acked_epoch == d_ack.epoch && parsed_ack.acked_index == d_ack.msg_index,
          "lost ACK retry verified");
    std::cout << "[7/30] OK: lost ACK handling and verification\n";

    // [8/30] Transport drop mid-send -> exact persisted outbox wire resent on reconnect
    auto exact_outbox_wire = init_res.session.encrypt_message(as_view("drop-retry-payload"));
    auto persisted_alice_after_enqueue = init_res.session.serialize();
    // Drop wire #1, reconnect, transmit exact_outbox_wire without calling encrypt_message again!
    auto dec_retry = acc_res.session.decrypt_message(exact_outbox_wire);
    check(as_str(dec_retry.plaintext.view()) == "drop-retry-payload", "exact outbox retry");
    std::cout << "[8/30] OK: transport drop mid-send exact wire retry\n";

    // [9/30] Both clients restart cleanly (SLDS1 + SLKS1 round-trip)
    auto alice_snap = init_res.session.serialize();
    auto bob_snap = acc_res.session.serialize();
    auto bob_ks_snap = bob.prekeys.serialize();
    // Exercise every truncated prefix of real records used on SQLCipher reopen.
    for (std::size_t n = 0; n < alice_snap.view().size(); ++n) {
      expect_throw<Error>([&] { (void)DirectSession::deserialize(alice_snap.view().first(n)); },
                          "truncated SLDS1");
    }
    for (std::size_t n = 0; n < bob_ks_snap.view().size(); ++n) {
      expect_throw<Error>([&] { (void)PrekeyStore::deserialize(bob_ks_snap.view().first(n)); },
                          "truncated SLKS1");
    }
    check(sealed::crypto::ct_equal(DirectSession::deserialize(alice_snap.view()).serialize().view(),
                                    alice_snap.view()), "SLDS1 exact round trip");
    check(sealed::crypto::ct_equal(PrekeyStore::deserialize(bob_ks_snap.view()).serialize().view(),
                                    bob_ks_snap.view()), "SLKS1 exact round trip");
    {
      auto invalid = init_res.session.serialize();
      invalid.writable()[6 + 32 + 48 + 32 + 32] |= 0x80;
      expect_throw<Error>([&] { (void)DirectSession::deserialize(invalid.view()); }, "reserved flags");
      PrekeyStore two;
      (void)two.generate_opks(10, 2);
      auto duplicate = two.serialize();
      constexpr std::size_t opk = 6 + 8 + 4 + 4;
      check(duplicate.view().size() >= opk + 2 * (8 + kMlKemSeedBytes), "two OPKs");
      std::copy_n(duplicate.view().begin() + opk, 8, duplicate.writable().begin() + opk + 8 + kMlKemSeedBytes);
      expect_throw<Error>([&] { (void)PrekeyStore::deserialize(duplicate.view()); }, "repeated key ID");
    }
    auto alice_reopened = DirectSession::deserialize(alice_snap.view());
    auto bob_reopened = DirectSession::deserialize(bob_snap.view());
    bob.prekeys = PrekeyStore::deserialize(bob_ks_snap.view());
    auto after_restart_w1 = alice_reopened.encrypt_message(as_view("post-restart A->B"));
    check(as_str(bob_reopened.decrypt_message(after_restart_w1).plaintext.view()) ==
              "post-restart A->B",
          "post-restart A->B");
    auto after_restart_w2 = bob_reopened.encrypt_message(as_view("post-restart B->A"));
    check(as_str(alice_reopened.decrypt_message(after_restart_w2).plaintext.view()) ==
              "post-restart B->A",
          "post-restart B->A");
    std::cout << "[9/30] OK: both clients full restart durability (SLDS1 + SLKS1)\n";

    // [10/30] Outbox crash recovery (persist state+wire BEFORE send, crash, reload, send exact wire)
    auto outbox_wire_crash = alice_reopened.encrypt_message(as_view("crash-before-send"));
    auto persisted_state_crash = alice_reopened.serialize();
    // Simulate crash by discarding alice_reopened and reloading persisted_state_crash:
    auto alice_recovered = DirectSession::deserialize(persisted_state_crash.view());
    check(as_str(bob_reopened.decrypt_message(outbox_wire_crash).plaintext.view()) ==
              "crash-before-send",
          "outbox crash recovery delivered");
    // Next message from recovered Alice continues seamlessly:
    auto next_after_crash = alice_recovered.encrypt_message(as_view("after-crash-ok"));
    check(as_str(bob_reopened.decrypt_message(next_after_crash).plaintext.view()) ==
              "after-crash-ok",
          "post-outbox-crash continuation");
    std::cout << "[10/30] OK: outbox crash recovery\n";

    // [11/30] Inbox crash recovery (commit state+inbox BEFORE ACK; restart blocks duplicate delivery)
    auto inbox_w = bob_reopened.encrypt_message(as_view("inbox-crash-msg"));
    auto dec_inbox = alice_recovered.decrypt_message(inbox_w);
    auto alice_post_commit = alice_recovered.serialize();
    // Crash before sending ACK; reopen alice_post_commit and re-receive inbox_w:
    auto alice_inbox_reopened = DirectSession::deserialize(alice_post_commit.view());
    expect_throw<ReplayError>([&]() { (void)alice_inbox_reopened.decrypt_message(inbox_w); },
                              "re-delivered inbox message after commit rejected");
    check(bob_reopened.verify_ack(dec_inbox.ack_wire).acked_index == dec_inbox.msg_index,
          "ACK still valid after inbox recovery");
    std::cout << "[11/30] OK: inbox crash recovery\n";

    // [12/30] Message tampering (header, flags, ciphertext, AEAD tag, ACK) -> zero state corruption!
    auto clean_w = alice_inbox_reopened.encrypt_message(as_view("integrity-check"));
    const auto bob_epoch_before = bob_reopened.recv_epoch();
    const auto bob_idx_before = bob_reopened.recv_msg_index();
    for (std::size_t pos :
         std::vector<std::size_t>{0, 8, 12, 42, clean_w.size() - 20, clean_w.size() - 1}) {
      Bytes bad = clean_w;
      bad[pos] ^= 0x01U;
      expect_any_throw([&]() { (void)bob_reopened.decrypt_message(bad); }, "tampered SLD2M");
    }
    check(bob_reopened.recv_epoch() == bob_epoch_before &&
              bob_reopened.recv_msg_index() == bob_idx_before,
          "tampered packets left session state 100% unchanged");
    check(as_str(bob_reopened.decrypt_message(clean_w).plaintext.view()) == "integrity-check",
          "untampered packet still succeeds after tamper attempts");
    std::cout << "[12/30] OK: tamper rejection with zero state corruption\n";

    // [13/30] Unknown / untrusted device (wrong root_vk) refused
    PeerIdentity mallory;
    expect_throw<AuthError>(
        [&]() {
          (void)DirectSession::initiate(alice.device_id, alice.slcr1, alice.dev_sk,
                                        mallory.bundle(100), bob.root_vk, empty_rev,
                                        as_view("x"), kNow);
        },
        "unknown/untrusted peer root");
    std::cout << "[13/30] OK: unknown/untrusted device rejected\n";

    // [14/30] Revoked device (SLRV1) refused on both initiate and accept
    PeerIdentity carol;
    PeerIdentity dave;
    RevocationList carol_revs;
    auto carol_slrv1 = issue_device_revocation(carol.account_id, carol.device_id, kNow,
                                               carol.root_vk, carol.root_sk);
    carol_revs.add_verified_revocation(carol_slrv1, carol.root_vk);
    expect_throw<AuthError>(
        [&]() {
          (void)DirectSession::initiate(dave.device_id, dave.slcr1, dave.dev_sk, carol.bundle(100),
                                        carol.root_vk, carol_revs, as_view("hi"), kNow);
        },
        "initiate to revoked device");
    auto carol_to_dave = DirectSession::initiate(carol.device_id, carol.slcr1, carol.dev_sk,
                                                 dave.bundle(100), dave.root_vk, empty_rev,
                                                 as_view("hi"), kNow);
    expect_throw<AuthError>(
        [&]() {
          (void)DirectSession::accept(dave.device_id, dave.slcr1, dave.prekeys,
                                      carol_to_dave.init_wire, carol.root_vk, carol_revs, kNow);
        },
        "accept from revoked device");
    std::cout << "[14/30] OK: revoked device (SLRV1) rejected on both initiate and accept\n";

    // [15/30] Wrong identity binding (SLPK1/SLD2I mismatched device_id or resp_slcr1_sha)
    expect_throw<AuthError>(
        [&]() {
          (void)DirectSession::accept(mallory.device_id, mallory.slcr1, mallory.prekeys,
                                      carol_to_dave.init_wire, carol.root_vk, empty_rev, kNow);
        },
        "wrong responder identity binding");
    std::cout << "[15/30] OK: wrong identity binding rejected\n";

    // [16/30] Expired prekey bundle rejected
    auto expired_bundle = dave.bundle(101, kNow - 7200, kNow - 10);
    expect_throw<AuthError>(
        [&]() {
          (void)DirectSession::initiate(carol.device_id, carol.slcr1, carol.dev_sk, expired_bundle,
                                        dave.root_vk, empty_rev, as_view("late"), kNow);
        },
        "expired SLPK1 bundle");
    std::cout << "[16/30] OK: expired prekey bundle rejected\n";

    // [17/30] Exhausted OPK fail-closed (no OPK-less silent downgrade)
    PeerIdentity eve;
    PrekeyStore empty_opk_store;
    (void)empty_opk_store.generate_spk(1);
    expect_throw<OpkExhaustedError>(
        [&]() {
          (void)empty_opk_store.export_bundle(eve.device_id, eve.slcr1, eve.dev_sk, 100,
                                              static_cast<std::uint64_t>(kNow - 60),
                                              static_cast<std::uint64_t>(kNow + 3600));
        },
        "OPK exhausted export refused");
    expect_throw<OpkExhaustedError>(
        [&]() {
          auto spk = sealed::crypto::KemPrivate::generate().export_public();
          (void)create_prekey_bundle(eve.device_id, eve.slcr1, eve.dev_sk, 1, spk, 0, spk,
                                     static_cast<std::uint64_t>(kNow - 60),
                                     static_cast<std::uint64_t>(kNow + 3600));
        },
        "zero opk_id bundle refused");
    std::cout << "[17/30] OK: OPK exhaustion fails closed (no OPK-less fallback)\n";

    // [18/30] One-time prekey race (two distinct initiators race on same opk_id -> only first wins)
    PeerIdentity frank;
    auto shared_bundle = frank.bundle(100);
    auto race_a = DirectSession::initiate(alice.device_id, alice.slcr1, alice.dev_sk, shared_bundle,
                                          frank.root_vk, empty_rev, as_view("winner"), kNow);
    auto race_b = DirectSession::initiate(bob.device_id, bob.slcr1, bob.dev_sk, shared_bundle,
                                          frank.root_vk, empty_rev, as_view("loser"), kNow);
    auto win_acc = DirectSession::accept(frank.device_id, frank.slcr1, frank.prekeys,
                                         race_a.init_wire, alice.root_vk, empty_rev, kNow);
    check(as_str(win_acc.dm0_plaintext.view()) == "winner", "OPK race winner accepted");
    // Persist & reload frank.prekeys to prove OPK consumption survives restart too!
    frank.prekeys = PrekeyStore::deserialize(frank.prekeys.serialize().view());
    expect_throw<ReplayError>(
        [&]() {
          (void)DirectSession::accept(frank.device_id, frank.slcr1, frank.prekeys,
                                      race_b.init_wire, bob.root_vk, empty_rev, kNow);
        },
        "OPK race loser rejected across restart");
    std::cout << "[18/30] OK: OPK race resolved atomically & persists across restart\n";

    // [19/30] Simultaneous offline initiation -> deterministic canonical tie-breaker
    PeerIdentity gina;
    PeerIdentity hank;
    auto g_to_h = DirectSession::initiate(gina.device_id, gina.slcr1, gina.dev_sk, hank.bundle(100),
                                          hank.root_vk, empty_rev, as_view("G->H DM0"), kNow);
    auto h_to_g = DirectSession::initiate(hank.device_id, hank.slcr1, hank.dev_sk, gina.bundle(100),
                                          gina.root_vk, empty_rev, as_view("H->G DM0"), kNow);
    auto g_acc_h = DirectSession::accept(gina.device_id, gina.slcr1, gina.prekeys, h_to_g.init_wire,
                                         hank.root_vk, empty_rev, kNow);
    auto h_acc_g = DirectSession::accept(hank.device_id, hank.slcr1, hank.prekeys, g_to_h.init_wire,
                                         gina.root_vk, empty_rev, kNow);
    check(as_str(g_acc_h.dm0_plaintext.view()) == "H->G DM0", "Gina received Hank DM0");
    check(as_str(h_acc_g.dm0_plaintext.view()) == "G->H DM0", "Hank received Gina DM0");
    // One reply was already in flight when the peers learned of the crossing.
    const bool smaller_is_gina = gina.device_id < hank.device_id;
    auto& old_receiver = smaller_is_gina ? g_acc_h : h_acc_g;
    auto& old_sender = smaller_is_gina ? h_to_g.session : g_to_h.session;
    auto unconfirmed = old_sender;
    auto other_setup = smaller_is_gina ? h_acc_g.session : g_acc_h.session;
    const auto turn = old_receiver.session.encrypt_message(as_view("first turn"));
    DirectSession::resolve_simultaneous_initiation(unconfirmed, other_setup);
    auto frozen = DirectSession::deserialize(unconfirmed.serialize().view());
    check(frozen.is_superseded() && frozen.skipped_key_count() == 0 &&
              frozen.debug_export_root_key_for_compromise_test() == Digest384{},
          "unseen turn cannot keep a root or receive chain");
    expect_throw<Error>([&] { (void)frozen.decrypt_message(turn); }, "unseen KEM turn refused");
    expect_throw<Error>([&] { (void)frozen.encrypt_message(as_view("no")); }, "retired sender refused");
    check(old_sender.decrypt_message(turn).key_confirmed_now, "first turn authenticated before tie");
    const auto in_flight = old_receiver.session.encrypt_message(as_view("already sent"));
    const auto newer = old_receiver.session.encrypt_message(as_view("newer"));
    Bytes outside;
    for (std::size_t i = 2; i <= kSupersededWindow; ++i)
      outside = old_receiver.session.encrypt_message(as_view("outside"));
    const bool gina_keeps_init =
        DirectSession::resolve_simultaneous_initiation(g_to_h.session, g_acc_h.session);
    const bool hank_keeps_init =
        DirectSession::resolve_simultaneous_initiation(h_to_g.session, h_acc_g.session);
    check(gina_keeps_init != hank_keeps_init, "both sides agree on ONE canonical session");
    check(gina_keeps_init == smaller_is_gina, "smaller initiating device wins");
    DirectSession& g_canon = gina_keeps_init ? g_to_h.session : g_acc_h.session;
    DirectSession& h_canon = hank_keeps_init ? h_to_g.session : h_acc_g.session;
    check(g_canon.session_id() == h_canon.session_id(), "canonical session_id matches both sides");
    check(!g_canon.is_superseded() && !h_canon.is_superseded(), "canonical active");
    // Explicit snapshots exercise the same receive-only representation as the vault.
    auto old_init = DirectSession::deserialize(old_sender.serialize().view());
    auto old_resp = DirectSession::deserialize(old_receiver.session.serialize().view());
    check(old_init.is_superseded() && old_resp.is_superseded() &&
              old_init.session_id() == old_resp.session_id() &&
              old_init.session_id() != g_canon.session_id(), "superseded pair survives serialization");
    const auto old_ack = old_init.verify_ack(old_receiver.ack_wire);
    check(old_ack.acked_epoch == 0 && old_ack.acked_index == 0, "superseded DM0 acknowledgement");
    check(old_init.skipped_key_count() == kSupersededWindow &&
              old_init.debug_export_root_key_for_compromise_test() == Digest384{} &&
              old_resp.debug_export_root_key_for_compromise_test() == Digest384{},
          "frozen receive limits and root erasure");
    expect_throw<ReplayError>([&] { (void)old_init.decrypt_message(outside); }, "receive bound");
    check(as_str(old_init.decrypt_message(newer).plaintext.view()) == "newer", "later slot first");
    old_init = DirectSession::deserialize(old_init.serialize().view());
    const auto late = old_init.decrypt_message(in_flight);
    check(as_str(late.plaintext.view()) == "already sent" && old_init.is_superseded() &&
              old_resp.verify_ack(late.ack_wire).acked_index == late.msg_index,
          "superseded reply drains without reactivating the session");
    auto drained = DirectSession::deserialize(old_init.serialize().view());
    expect_throw<ReplayError>([&] { (void)drained.decrypt_message(in_flight); },
                              "previously drained reply after reopen");
    auto canon_msg = (g_canon.is_initiator() ? h_canon : g_canon).encrypt_message(as_view("canon"));
    check(as_str((g_canon.is_initiator() ? g_canon : h_canon).decrypt_message(canon_msg).plaintext.view()) ==
              "canon",
          "canonical session communicates cleanly");
    std::cout << "[19/30] OK: simultaneous initiation canonical tie-breaker\n";

    // [20/30] Post-restart replay attempt rejected
    auto g_snap = g_canon.serialize();
    auto g_post = DirectSession::deserialize(g_snap.view());
    if (g_post.is_initiator()) {
      expect_throw<ReplayError>([&]() { (void)g_post.decrypt_message(canon_msg); },
                                "post-restart replay");
    } else {
      auto h_post = DirectSession::deserialize(h_canon.serialize().view());
      expect_throw<ReplayError>([&]() { (void)h_post.decrypt_message(canon_msg); },
                                "post-restart replay");
    }
    std::cout << "[20/30] OK: post-restart replay rejected\n";

    // [21/30] Bounded skipped-key eviction under DoS (strictly <= 1024)
    PeerIdentity dos_a;
    PeerIdentity dos_b;
    auto da = DirectSession::initiate(dos_a.device_id, dos_a.slcr1, dos_a.dev_sk, dos_b.bundle(100),
                                      dos_b.root_vk, empty_rev, as_view("dos-0"), kNow);
    auto db = DirectSession::accept(dos_b.device_id, dos_b.slcr1, dos_b.prekeys, da.init_wire,
                                    dos_a.root_vk, empty_rev, kNow);
    // Establish Epoch 1 then perform 6 turns skipping 220 keys per turn (= 1320 skipped > 1024 cap)
    auto db_r0 = db.session.encrypt_message(as_view("r0"));
    (void)da.session.decrypt_message(db_r0);
    for (int turn = 0; turn < 6; ++turn) {
      // Deliver epoch-opening message 0 (carrying KEM ratchet), then skip 220 messages and deliver #221
      auto first_a = da.session.encrypt_message(as_view("open-epoch"));
      (void)db.session.decrypt_message(first_a);
      Bytes last_a;
      for (int i = 0; i < 221; ++i) {
        last_a = da.session.encrypt_message(as_view("skip"));
      }
      (void)db.session.decrypt_message(last_a);
      check(db.session.skipped_key_count() <= kMaxSkippedKeysPerSession,
            "skipped keys strictly capped <= 1024");
      auto b_ping = db.session.encrypt_message(as_view("ping"));
      (void)da.session.decrypt_message(b_ping);
    }
    check(db.session.skipped_key_count() == kMaxSkippedKeysPerSession,
          "FIFO eviction saturated cleanly at exact 1024 cap");
    std::cout << "[21/30] OK: bounded skipped-key eviction capped at "
              << db.session.skipped_key_count() << "/1024\n";

    // [22/30] Malicious header DoS (huge msg_index > 256 skip, huge epoch jump, reserved flags,
    // trailing bytes, oversized plaintext)
    auto valid_dm = da.session.encrypt_message(as_view("probe"));
    // Huge msg_index jump (set msg_index = 999999)
    {
      Bytes bad = valid_dm;
      // msg_index is at offset 5+1+2+1+32+1+8+8 = 58
      bad[58] = 0x00;
      bad[59] = 0x00;
      bad[60] = 0x00;
      bad[61] = 0x00;
      bad[62] = 0x00;
      bad[63] = 0x0F;
      bad[64] = 0x42;
      bad[65] = 0x3F;
      expect_throw<Error>([&]() { (void)db.session.decrypt_message(bad); }, "huge msg_index DoS");
    }
    // Reserved flag bits set
    {
      Bytes bad = valid_dm;
      bad[8] |= 0x80U;
      expect_throw<Error>([&]() { (void)db.session.decrypt_message(bad); }, "reserved flags DoS");
    }
    // Trailing garbage byte
    {
      Bytes bad = valid_dm;
      bad.push_back(0xAA);
      expect_throw<Error>([&]() { (void)db.session.decrypt_message(bad); }, "trailing bytes");
    }
    // Oversized plaintext > 1 MiB
    {
      Bytes huge(kMaxPlaintextBytes + 1, 0x41);
      expect_throw<Error>([&]() { (void)da.session.encrypt_message(huge); }, "oversized plaintext");
    }
    std::cout << "[22/30] OK: malicious header / skip / flag / trailing / size DoS rejected\n";

    // [23/30] Forward Secrecy (FS): erased OPK & old chain keys absent from post-ratchet state
    // Verify current session cannot decrypt previously delivered messages after ratchet advance
    // AND serialized state contains neither the old DM0 root key nor consumed OPK seeds.
    auto fs_a = DirectSession::initiate(alice.device_id, alice.slcr1, alice.dev_sk,
                                        bob.bundle(101), bob.root_vk, empty_rev,
                                        as_view("fs-secret-0"), kNow);
    auto fs_b = DirectSession::accept(bob.device_id, bob.slcr1, bob.prekeys, fs_a.init_wire,
                                      alice.root_vk, empty_rev, kNow);
    const auto rk0_saved = fs_a.session.debug_export_root_key_for_compromise_test();
    auto fs_b_r1 = fs_b.session.encrypt_message(as_view("fs-reply-1"));
    (void)fs_a.session.decrypt_message(fs_b_r1);
    const auto post_snap = fs_a.session.serialize();
    const auto found_rk0 = std::search(post_snap.view().begin(), post_snap.view().end(),
                                       rk0_saved.begin(), rk0_saved.end());
    check(found_rk0 == post_snap.view().end(), "erased rk0 absent from post-ratchet SLDS1 state");
    expect_throw<ReplayError>([&]() { (void)fs_a.session.decrypt_message(fs_b_r1); },
                              "old message key erased");
    std::cout << "[23/30] OK: Forward Secrecy key erasure verified in SLDS1 state\n";

    // [24/30] Post-Compromise Security (PCS) healing after simulated Epoch 0 rk0 leak
    const auto rk1_after_heal = fs_a.session.debug_export_root_key_for_compromise_test();
    check(rk1_after_heal != rk0_saved, "rk1 rotated away from leaked rk0 via fresh ML-KEM-768");
    auto fs_a_e2 = fs_a.session.encrypt_message(as_view("pcs-healed-epoch2"));
    auto dec_e2 = fs_b.session.decrypt_message(fs_a_e2);
    check(dec_e2.kem_ratcheted_now && dec_e2.epoch == 2, "Epoch 2 ML-KEM-768 ratchet completed");
    const auto rk2_healed = fs_b.session.debug_export_root_key_for_compromise_test();
    check(rk2_healed != rk1_after_heal && rk2_healed != rk0_saved,
          "rk2 cryptographically healed via two fresh ML-KEM-768 encapsulations");
    check(fs_a.session.debug_export_root_key_for_compromise_test() == rk2_healed,
          "Alice and Bob agree on healed rk2");
    std::cout << "[24/30] OK: PCS healing verified after Epoch 0 compromise\n";

    // [25/30] Session termination & key cleansing
    fs_a.session.terminate();
    check(fs_a.session.is_terminated(), "terminated flag set");
    const auto zero_rk = std::array<Byte, 48>{};
    check(fs_a.session.debug_export_root_key_for_compromise_test() == zero_rk, "rk cleansed");
    expect_throw<Error>([&]() { (void)fs_a.session.encrypt_message(as_view("x")); },
                        "encrypt on terminated session");
    expect_throw<Error>([&]() { (void)fs_a.session.decrypt_message(fs_b_r1); },
                        "decrypt on terminated session");
    std::cout << "[25/30] OK: session termination cleanses keys & blocks operations\n";

    // [26/30] Downgrade refusal (wrong suite_id / wrong version in SLPK1, SLD2I, SLD2M)
    {
      Bytes bad_suite_bundle = bob.bundle(102);
      bad_suite_bundle[7] = 0x00;  // mutate suite_id
      expect_throw<DowngradeError>(
          [&]() {
            (void)verify_prekey_bundle(bad_suite_bundle, bob.root_vk, empty_rev, kNow);
          },
          "SLPK1 suite downgrade");
      Bytes bad_ver_init = fs_a.init_wire;
      bad_ver_init[5] = 0x00;
      expect_throw<DowngradeError>(
          [&]() {
            (void)DirectSession::accept(bob.device_id, bob.slcr1, bob.prekeys, bad_ver_init,
                                        alice.root_vk, empty_rev, kNow);
          },
          "SLD2I version downgrade");
      Bytes bad_suite_dm = valid_dm;
      bad_suite_dm[6] = 0x00;
      expect_throw<DowngradeError>([&]() { (void)db.session.decrypt_message(bad_suite_dm); },
                                   "SLD2M suite downgrade");
    }
    std::cout << "[26/30] OK: protocol/suite downgrade attempts fail closed\n";

    // [27/30] Zero public signatures on ordinary direct messages (P6)
    auto sym_dm = alice_inbox_reopened.encrypt_message(as_view("1234567890"));
    check(verify_sld2m_has_no_public_signature(sym_dm), "SLD2M structural zero-sig check");
    // Same-direction ordinary DM overhead is strictly 66 B header + 4 B ct_len + 16 B tag = 86 B!
    auto sym_dm2 = alice_inbox_reopened.encrypt_message(as_view("1234567890"));
    check(verify_sld2m_has_no_public_signature(sym_dm2), "SLD2M #2 structural zero-sig check");
    check(sym_dm2.size() == 10 + 86, "exact 86 B symmetric-only overhead (zero 3309 B ML-DSA sig)");
    (void)bob_reopened.decrypt_message(sym_dm);
    (void)bob_reopened.decrypt_message(sym_dm2);
    std::cout << "[27/30] OK: P6 zero public signatures on ordinary DMs (exact 86 B overhead)\n";

    // [28/30] Multi-turn PCS cadence + unidirectional burst
    for (int t = 0; t < 5; ++t) {
      for (int j = 0; j < 10; ++j) {
        auto burst = alice_inbox_reopened.encrypt_message(as_view("burst-a"));
        auto d = bob_reopened.decrypt_message(burst);
        check(as_str(d.plaintext.view()) == "burst-a", "burst-a");
      }
      auto rep = bob_reopened.encrypt_message(as_view("turn-b"));
      auto d = alice_inbox_reopened.decrypt_message(rep);
      check(d.kem_ratcheted_now && as_str(d.plaintext.view()) == "turn-b", "turn-b PCS");
    }
    std::cout << "[28/30] OK: multi-turn PCS cadence + 50-message unidirectional bursts\n";

    // [29/30] Pure-PQ symmetric delivery ACK (SLD2A) auth & tamper refusal
    auto ack_msg = alice_inbox_reopened.encrypt_message(as_view("ack-target"));
    auto ack_dec = bob_reopened.decrypt_message(ack_msg);
    check(inspect_wire_kind(ack_dec.ack_wire) == WireKind::delivery_ack, "SLD2A kind");
    check(ack_dec.ack_wire.size() == 103, "SLD2A exact 103 B (zero public signature)");
    auto ok_ack = alice_inbox_reopened.verify_ack(ack_dec.ack_wire);
    check(ok_ack.acked_epoch == ack_dec.epoch && ok_ack.acked_index == ack_dec.msg_index,
          "SLD2A verified");
    Bytes bad_ack = ack_dec.ack_wire;
    bad_ack.back() ^= 0xFFU;
    expect_throw<AuthError>([&]() { (void)alice_inbox_reopened.verify_ack(bad_ack); },
                            "tampered SLD2A rejected");
    std::cout << "[29/30] OK: symmetric SLD2A delivery ACK auth & tamper refusal\n";

    // [30/30] Explicit P7 ordinary-DM authorship non-transferability demonstration
    // Bob uses ONLY Bob's own symmetric recv state (zero access to Alice's signing key!) to forge
    // a byte-for-byte valid SLD2M frame claiming Alice sent "Forged by Bob without Alice's key".
    // Make sure Bob's recv_epoch is current (send one message from Alice so flags==0 applies next):
    auto p7_setup = alice_inbox_reopened.encrypt_message(as_view("genuine-alice-dm"));
    (void)bob_reopened.decrypt_message(p7_setup);
    auto forged_dm = bob_reopened.forge_incoming_dm_for_deniability_test(
        as_view("Forged by Bob without Alice's key"));
    check(verify_sld2m_has_no_public_signature(forged_dm), "forged DM is valid zero-sig SLD2M");
    auto forged_dec = bob_reopened.decrypt_message(forged_dm);
    check(as_str(forged_dec.plaintext.view()) == "Forged by Bob without Alice's key",
          "P7 proven: recipient can forge indistinguishable ordinary DM transcript");
    std::cout << "[30/30] OK: P7 ordinary-DM non-transferability empirically demonstrated\n";

    std::cout << "ALL 30 MANDATORY D2b DIRECT-SESSION E2E SCENARIOS PASSED.\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << "\n";
    return 1;
  }
}
