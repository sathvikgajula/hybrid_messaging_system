#include "sealed/guarded_recovery.hpp"
// Tests for FIPS 205 SLH-DSA-SHAKE-192s offline account recovery (SLRA1/SLRR1),
// anti-confusable handle normalization, symmetric safety numbers, and Byzantine
// witness operator-diversity quorum verification (V2-04 / V2.1 P04).

#include "sealed/fs_atomic.hpp"
#include "sealed/network.hpp"
#include "sealed/recovery.hpp"

#include <fstream>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using namespace sealed;

namespace {
struct TestClock : std::chrono::steady_clock {
  static inline time_point time{};
  static time_point now() noexcept { return time; }
};

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("identity-recovery-freshness FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

template <class Fn>
void expect_throw(Fn&& fn, const char* msg) {
  bool threw = false;
  try {
    fn();
  } catch (const std::exception&) {
    threw = true;
  }
  expect(threw, msg);
}

network::NodeId make_id(std::uint8_t tag) {
  network::NodeId id{};
  id.fill(tag);
  return id;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    const fs::path work =
        (argc >= 2) ? fs::path(argv[1]) : (fs::temp_directory_path() / "sealed-recovery-test");
    std::error_code ec;
    fs::remove_all(work, ec);
    fs::create_directories(work);

    // 1. FIPS 205 SLH-DSA-SHAKE-192s offline recovery keygen, raw sk export/import, sign/verify.
    const auto rec_key = crypto::RecoverySigningKey::generate();
    const auto rec_sk = rec_key.export_private();
    expect(rec_sk.view().size() == crypto::kSlhDsa192sPrivateBytes, "SLH-DSA-192s sk 96 B");
    const auto rec_key_reloaded = crypto::RecoverySigningKey::import_private(rec_sk.view());
    expect(rec_key_reloaded.export_public() == rec_key.export_public(),
           "SLH-DSA-192s sk import/export roundtrip");
    expect(rec_key.export_public().size() == crypto::kSlhDsa192sPublicBytes, "SLH-DSA-192s pk 48 B");

    // 2. Dual-signed RecoveryAnchor (SLRA1) & wire roundtrip + negative checks.
    const auto root1 = crypto::SigningKey::generate();
    const auto root2 = crypto::SigningKey::generate();
    const auto root3 = crypto::SigningKey::generate();
    const auto rogue_rec = crypto::RecoverySigningKey::generate();
    const recovery::AccountId acct = make_id(0xA1);

    const auto anchor = recovery::create_recovery_anchor(acct, root1, rec_key, 1000);
    expect(recovery::verify_recovery_anchor(anchor), "SLRA1 dual-signed anchor verifies");
    const auto anchor_wire = recovery::encode_recovery_anchor_wire(anchor);
    const auto anchor_dec = recovery::decode_recovery_anchor_wire(anchor_wire);
    expect(recovery::verify_recovery_anchor(anchor_dec), "SLRA1 wire decode verifies");

    auto bad_anchor_wire = anchor_wire;
    bad_anchor_wire.push_back(0x00);
    expect_throw([&] { (void)recovery::decode_recovery_anchor_wire(bad_anchor_wire); },
                 "SLRA1 trailing byte rejected");
    auto tampered_anchor = anchor;
    tampered_anchor.recovery_signature[10] ^= 0x01;
    expect(!recovery::verify_recovery_anchor(tampered_anchor), "SLRA1 tampered SLH-DSA sig rejected");

    // 3. PeerIdentityPin + authenticated SLH-DSA root replacement (SLRR1).
    auto peer_pin = recovery::PeerIdentityPin::from_anchor(anchor_dec);
    {
      using namespace sealed::recovery;
      using Gate = GuardedRecovery<TestClock>;
      auto g1 = crypto::SigningKey::generate(), g2 = crypto::SigningKey::generate();
      auto token = crypto::SigningKey::generate();
      auto owner1 = crypto::SigningKey::generate(), owner2 = crypto::SigningKey::generate();
      auto make_channel = [](crypto::SigningKey& receiver) {
        using namespace sealed::direct;
        auto root = crypto::SigningKey::generate(), sender = crypto::SigningKey::generate();
        auto root_vk = root.export_public();
        auto certificate = [&](const auto& public_key) {
          const auto id = derive_device_id(public_key);
          return issue_device_credential(derive_account_id(root_vk), id, {}, id, 0, 0,
                                         1000, 3000, {}, root_vk, public_key, root);
        };
        const auto peer = derive_device_id(receiver.export_public());
        const auto cert = certificate(receiver.export_public());
        PrekeyStore keys;
        (void)keys.generate_spk(1);
        (void)keys.generate_opks(1, 1);
        auto bundle = keys.export_bundle(peer, cert, receiver, 1, 1000, 3000);
        auto tx = DirectSession::initiate(derive_device_id(sender.export_public()),
            certificate(sender.export_public()), sender, bundle, root_vk, {}, Bytes{1}, 2000);
        auto rx = DirectSession::accept(peer, cert, keys, tx.init_wire, root_vk, {}, 2000);
        return std::make_pair(std::move(tx.session), std::move(rx.session));
      };
      auto a = make_channel(owner1), b = make_channel(owner2);
      auto route = [&](const Digest& d) {
        return d == a.first.peer_device_id() ? &a.first : &b.first;
      };
      GuardianPolicy policy{{g1.export_public(), g2.export_public(), root3.export_public()},
                            2, token.export_public(), {owner1.export_public(), owner2.export_public()}};
      auto proposal = create_root_recovery(acct, 1, root1.export_public(), root2, rec_key,
                                           2000, 2000 + 10 * 86400, "guarded");
      auto duplicate = policy;
      duplicate.anchor = duplicate.guardians.front();
      expect_throw([&]{ Gate bad(peer_pin, duplicate, proposal, 2000); }, "no role overlap");
      Gate gate(peer_pin, policy, proposal, 2000);
      unsigned alerts = 0;
      Bytes failed;
      auto enqueue = [&](const Digest& d, crypto::View message) {
        if (++alerts == 1) {
          failed.assign(message.begin(), message.end());
          return false;
        }
        if (alerts == 3) expect(crypto::ct_equal(failed, message), "same record retried");
        auto& rx = d == a.first.peer_device_id() ? a.second : b.second;
        auto notice = rx.decrypt_message(message);
        expect(crypto::ct_equal(notice.plaintext.view(), gate.challenge()), "encrypted alert payload");
        return true;
      };
      gate.notify(route, enqueue, 2000);
      expect(gate.state() == Gate::State::notifying, "partial alert blocks recovery");
      gate.notify(route, enqueue, 2001);
      expect(alerts == 3 && gate.state() == Gate::State::pending, "only failed route retried");
      auto approve = decision_context(Decision::approve);
      auto vote = g1.sign(gate.challenge(), approve);
      gate.submit(Decision::approve, 0, vote, 2001);
      gate.submit(Decision::approve, 0, vote, 2001);
      const auto due = 2001 + 7 * 86400;
      gate.submit(Decision::anchor, 0, token.sign(gate.challenge(), decision_context(Decision::anchor)), due);
      expect_throw([&]{ gate.apply(due); }, "wall clock cannot skip seven days");
      TestClock::time += std::chrono::days(7);
      expect_throw([&]{ gate.apply(due); }, "duplicate guardian insufficient");
      gate.submit(Decision::approve, 1, g2.sign(gate.challenge(), approve), due);
      gate.apply(due);
      expect(gate.identity().active_root_verify_key == root2.export_public(), "authorized rotation");
      expect_throw([&]{ gate.apply(due); }, "rotation cannot repeat");
      auto restricted=policy;
      restricted.clauses={{2,{{0,1},{1,1}}},{3,{{2,3}}}};
      auto invalid=restricted;
      invalid.clauses.front().minimum=3;
      expect_throw([&]{ Gate bad(peer_pin,invalid,proposal,2001); }, "unreachable policy");
      expect(recovery_challenge(restricted,proposal,{})!=recovery_challenge(policy,proposal,{}),
             "access structure bound to votes");
      Gate family(peer_pin,restricted,proposal,2001);
      family.notify(route, [](auto&, auto){return true;}, 2001);
      family.submit(Decision::approve,0,g1.sign(family.challenge(),approve),2001);
      family.submit(Decision::approve,1,g2.sign(family.challenge(),approve),2001);
      family.submit(Decision::anchor,0,token.sign(family.challenge(),decision_context(Decision::anchor)),2001);
      TestClock::time += std::chrono::days(7);
      expect_throw([&]{ family.apply(due); }, "neighbor required in addition to threshold");
      family.submit(Decision::approve,2,root3.sign(family.challenge(),approve),due);
      family.apply(due);
      expect(family.state()==Gate::State::applied,"family plus neighbor plus anchor");
      Gate missing(peer_pin, policy, proposal, 2001);
      missing.notify(route, [](auto&, auto){return true;}, 2001);
      missing.submit(Decision::approve, 0, g1.sign(missing.challenge(), approve), 2001);
      missing.submit(Decision::approve, 1, g2.sign(missing.challenge(), approve), 2001);
      TestClock::time += std::chrono::days(7);
      expect_throw([&]{ missing.apply(due); }, "anchor required");
      Gate retry(peer_pin, policy, proposal, 2001);
      retry.notify(route, [](auto&, auto){return true;}, 2001);
      expect_throw([&]{ retry.submit(Decision::approve, 0, vote, 2001); }, "old attempt rejected");
      retry.submit(Decision::veto, 0, root1.sign(retry.challenge(), decision_context(Decision::veto)), 2002);
      expect(retry.state() == Gate::State::vetoed, "owner veto");
      expect_throw([&]{ retry.apply(due); }, "veto terminal");
      Gate device(peer_pin, policy, proposal, 2001);
      device.submit(Decision::device_veto, 1, owner2.sign(device.challenge(),
                    decision_context(Decision::device_veto)), 2001);
      expect(device.state() == Gate::State::vetoed, "owner device veto before last alert");
      Gate rollback(peer_pin, policy, proposal, 2001);
      expect_throw([&]{ rollback.apply(2000); }, "clock rollback");
      expect(rollback.state() == Gate::State::expired, "rollback terminal");
    }
    const auto tr1 = recovery::create_root_recovery(
        acct, 1, root1.export_public(), root2, rec_key, 2000, 3000, "device-loss-root-replace");
    const auto tr1_wire = recovery::encode_root_recovery_wire(tr1);
    const auto tr1_dec = recovery::decode_root_recovery_wire(tr1_wire);

    // Negative checks before applying: expired, premature, rogue recovery key, tampered PoP.
    expect(!recovery::verify_root_recovery(tr1_dec, rec_key.export_public(), root1.export_public(), 0, 1999),
           "SLRR1 premature timestamp rejected");
    expect(!recovery::verify_root_recovery(tr1_dec, rec_key.export_public(), root1.export_public(), 0, 3001),
           "SLRR1 expired timestamp rejected");
    expect(!recovery::verify_root_recovery(tr1_dec, rogue_rec.export_public(), root1.export_public(), 0, 2500),
           "SLRR1 wrong recovery authority rejected");
    auto bad_pop = tr1_dec;
    bad_pop.new_root_pop[0] ^= 0xFF;
    expect(!recovery::verify_root_recovery(bad_pop, rec_key.export_public(), root1.export_public(), 0, 2500),
           "SLRR1 tampered incoming root PoP rejected");

    // Same-root replacement refused at creation.
    expect_throw([&] {
      (void)recovery::create_root_recovery(acct, 1, root1.export_public(), root1, rec_key, 2000, 3000, "noop");
    }, "SLRR1 same-root replacement refused");

    // Valid transition advances active_root_verify_key and recovery_epoch!
    peer_pin.apply_recovery(tr1_dec, 2500);
    expect(peer_pin.recovery_epoch == 1 && peer_pin.active_root_verify_key == root2.export_public(),
           "PeerIdentityPin updated root to root2 at epoch 1");

    // Replay of epoch 1 transition is refused (monotonic epoch + prev_root_digest mismatch).
    expect_throw([&] { peer_pin.apply_recovery(tr1_dec, 2500); },
                 "SLRR1 stale epoch replay refused");

    // Unauthorized replacement signed by rogue recovery key is blocked without mutating pin.
    const auto rogue_tr = recovery::create_root_recovery(
        acct, 2, root2.export_public(), root3, rogue_rec, 2600, 3600, "impostor");
    expect_throw([&] { peer_pin.apply_recovery(rogue_tr, 2700); },
                 "unauthorized root replacement blocked");
    expect(peer_pin.active_root_verify_key == root2.export_public(),
           "pin unchanged after blocked recovery");

    // Valid second recovery epoch (root2 -> root3).
    const auto tr2 = recovery::create_root_recovery(
        acct, 2, root2.export_public(), root3, rec_key, 2600, 3600, "scheduled-root-rotate");
    peer_pin.apply_recovery(tr2, 2700);
    expect(peer_pin.recovery_epoch == 2 && peer_pin.active_root_verify_key == root3.export_public(),
           "PeerIdentityPin chained root2 -> root3 at epoch 2");

    // 4. Anti-confusable handle normalization.
    expect(recovery::normalize_handle("@Alice.Smith_42") == "alice.smith_42",
           "canonical ASCII handle normalized");
    expect_throw([] { (void)recovery::normalize_handle("ab"); }, "short handle rejected");
    expect_throw([] { (void)recovery::normalize_handle(".alice"); }, "leading dot rejected");
    expect_throw([] { (void)recovery::normalize_handle("alice..bob"); }, "double dot rejected");
    // Cyrillic small letter 'а' (U+0430, 0xD0 0xB0) homoglyph for Latin 'a':
    expect_throw([] { (void)recovery::normalize_handle("\xD0\xB0lice"); },
                 "Cyrillic homoglyph handle rejected");
    // Zero-width space (U+200B, 0xE2 0x80 0x8B):
    expect_throw([] { (void)recovery::normalize_handle("ali\xE2\x80\x8B" "ce"); },
                 "zero-width invisible char rejected");

    // 5. Symmetric deterministic 60-digit safety number.
    const auto acct_b = make_id(0xB2);
    const auto sn_ab = recovery::compute_safety_number(acct, root3.export_public(), acct_b, root1.export_public());
    const auto sn_ba = recovery::compute_safety_number(acct_b, root1.export_public(), acct, root3.export_public());
    expect(sn_ab == sn_ba && sn_ab.size() == 12 * 5 + 11, "safety number symmetric & 60 digits");
    const auto sn_old = recovery::compute_safety_number(acct, root1.export_public(), acct_b, root1.export_public());
    expect(sn_ab != sn_old, "safety number changes after root recovery");

    // 6. WitnessQuorum operator-diversity enforcement (3-of-4 across 4 distinct operators vs Sybil).
    std::vector<network::Directory> dirs;
    std::vector<network::WitnessKey> wkeys;
    std::vector<std::pair<network::NodeDescriptor, crypto::Bytes>> diverse_descs;
    for (std::uint8_t i = 1; i <= 4; ++i) {
      auto d = network::Directory::create(work / ("wop" + std::to_string(i)), make_id(i));
      d.set_clock(1000);
      auto wk = crypto::SigningKey::generate();
      const auto desc = d.provision(wk, static_cast<std::uint8_t>(network::Role::witness), 3600, {});
      wkeys.push_back(network::WitnessKey{desc.id, desc.verify_key});
      diverse_descs.push_back({desc, d.authority_verify_key()});
      dirs.push_back(std::move(d));
    }
    const auto quorum = network::WitnessQuorum::for_byzantine_tolerance(wkeys, 1);
    expect(quorum.verify_operator_diversity(diverse_descs, 1500),
           "3-of-4 witness quorum passes operator diversity across 4 distinct operators");

    // Single-operator Sybil quorum (4 witness keys under the SAME operator) MUST be rejected!
    std::vector<network::WitnessKey> sybil_keys;
    std::vector<std::pair<network::NodeDescriptor, crypto::Bytes>> sybil_descs;
    for (int i = 0; i < 4; ++i) {
      auto wk = crypto::SigningKey::generate();
      const auto desc = dirs[0].provision(wk, static_cast<std::uint8_t>(network::Role::witness), 3600, {});
      sybil_keys.push_back(network::WitnessKey{desc.id, desc.verify_key});
      sybil_descs.push_back({desc, dirs[0].authority_verify_key()});
    }
    const auto sybil_quorum = network::WitnessQuorum::for_byzantine_tolerance(sybil_keys, 1);
    expect(!sybil_quorum.verify_operator_diversity(sybil_descs, 1500),
           "single-operator Sybil witness quorum rejected");

    // 7. Cross-platform POSIX/Win32 fs_atomic atomic replace verification.
    {
      const fs::path target = work / "atomic" / "state.bin";
      const crypto::Bytes v1 = {'v', '1', '-', 'i', 'n', 'i', 't'};
      const crypto::Bytes v2 = {'v', '2', '-', 'r', 'e', 'p', 'l', 'a', 'c', 'e', 'd'};
      sealed::fs_atomic::write_file_atomic(target, v1);
      sealed::fs_atomic::write_file_atomic(target, v2);
      std::ifstream in(target, std::ios::binary);
      const crypto::Bytes got((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
      expect(got == v2, "cross-platform fs_atomic write_file_atomic replaces atomically");
    }

    fs::remove_all(work, ec);
    std::cout << "identity-recovery-freshness-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n';
    return 1;
  }
}
