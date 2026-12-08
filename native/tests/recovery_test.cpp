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
