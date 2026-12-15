// P4: Offline-Surviving Post-Quantum Cryptographic Agility Lifecycle Test.
// Verifies SCAM1 signed manifest verification, stage -> activate -> fresh rekey
// -> inventory migration -> sunset retirement, downgrade/stripping/mixed-epoch
// rejection, offline restart rollback rejection, untrusted prediction-weight
// refusal, and emergency recovery from a compromised operational ML-DSA-65 key
// via an independent previously pinned FIPS 205 SLH-DSA-SHAKE-192s key!
#include "sealed/crypto_agility.hpp"

#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>

using namespace sealed;
using namespace sealed::agility;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("crypto-agility FAIL: ") + msg);
  std::cout << "ok " << msg << "\n";
}

template <class Fn>
void expect_throw(Fn&& fn, const char* msg) {
  try {
    fn();
  } catch (const std::exception&) {
    std::cout << "ok " << msg << "\n";
    return;
  }
  throw std::runtime_error(std::string("crypto-agility expected throw: ") + msg);
}

Digest tag_digest(const char* s) {
  return crypto::sha256({reinterpret_cast<const Byte*>(s), std::strlen(s)});
}

}  // namespace

int main() try {
  const auto work = std::filesystem::temp_directory_path() / "sealed_p4_crypto_agility_test";
  std::filesystem::remove_all(work);
  std::filesystem::create_directories(work);
  const auto head_file = work / "agility_head.bin";

  auto op_k1 = crypto::SigningKey::generate();
  auto op_k2 = crypto::SigningKey::generate();  // replacement after compromise of op_k1
  auto slh_emergency = crypto::RecoverySigningKey::generate();

  const Digest kat_v1 = tag_digest("nist-acvp-fips203-204-205-v1");
  const Digest kat_v2 = tag_digest("nist-acvp-fips203-204-205-v2");
  const Digest code_h = tag_digest("sealed-native-v3-code-hash");
  const std::set<Digest> kats{kat_v1, kat_v2};
  const std::set<Digest> codes{code_h};

  auto make_manifest = [&](std::uint64_t gen, const Digest& pred, std::uint32_t suite_id,
                           std::uint64_t act_ep, std::uint64_t sun_ep, const Digest& kat) {
    AgilityManifest m{};
    m.manifest_generation = gen;
    m.predecessor_manifest_digest = pred;
    m.suite_id = suite_id;
    m.security_level_bits = 192;
    m.purpose = SuitePurpose::messaging;
    m.activation_epoch = act_ep;
    m.sunset_epoch = sun_ep;
    m.min_client_version = 1;
    m.permitted_combinations = {0x0005u, 0x0101u};
    m.kat_vector_digest = kat;
    m.parameter_id = "ML-KEM-768+ML-DSA-65+AES-256-GCM";
    m.approved_code_hash = code_h;
    m.prediction_weights_trusted = false;
    return m;
  };

  Bytes m1_wire;
  Digest m1_dig{};
  std::array<Byte, 32> key_s1{};

  // 1. Genesis suite activation (gen=1, suite 0x1001) + exclusive OS writer lock check
  {
    AgilityMigrationEngine eng(head_file, op_k1.export_public(), slh_emergency.export_public(), 1,
                               kats, codes);
    expect_throw([&] {
      AgilityMigrationEngine dup(head_file, op_k1.export_public(), slh_emergency.export_public(), 1,
                                 kats, codes);
    }, "exclusive OS writer lock blocks duplicate AgilityMigrationEngine");

    auto m1 = make_manifest(1, Digest{}, 0x1001u, 100, 500, kat_v1);
    sign_manifest_operational(m1, op_k1);
    m1_wire = m1.encode();
    m1_dig = m1.digest();

    // Negative checks BEFORE valid stage:
    // (a) Prediction weights attempting to act as trusted authority -> REJECTED!
    auto bad_weights = m1;
    bad_weights.prediction_weights_trusted = true;
    sign_manifest_operational(bad_weights, op_k1);
    expect_throw([&] { eng.stage_manifest(bad_weights.encode()); },
                 "prediction weights refused as trusted authority");
    // (b) Downgrade below 192-bit floor -> REJECTED!
    auto bad_down = m1;
    bad_down.security_level_bits = 112;
    sign_manifest_operational(bad_down, op_k1);
    expect_throw([&] { eng.stage_manifest(bad_down.encode()); },
                 "security-level downgrade rejected");
    // (c) Suite stripping (empty permitted combinations) -> REJECTED at decode!
    auto bad_strip = m1;
    bad_strip.permitted_combinations.clear();
    sign_manifest_operational(bad_strip, op_k1);
    expect_throw([&] { eng.stage_manifest(bad_strip.encode()); },
                 "suite stripping (empty permitted combinations) rejected");
    // (d) Unverified KAT digest -> REJECTED!
    auto bad_kat = m1;
    bad_kat.kat_vector_digest = tag_digest("unverified-kat");
    sign_manifest_operational(bad_kat, op_k1);
    expect_throw([&] { eng.stage_manifest(bad_kat.encode()); },
                 "unverified KAT digest rejected");

    eng.stage_manifest(m1_wire);
    eng.activate_staged(100, 0);
    auto kem1 = crypto::KemPrivate::generate();
    auto enc1 = crypto::KemPublic::import_raw(kem1.export_public()).encapsulate();
    key_s1 = eng.reauthenticate_and_rekey(enc1.shared.view(),
                                          {reinterpret_cast<const Byte*>("peerA"), 5});
    expect(eng.active_suite_id() == 0x1001u && eng.accepts_suite(0x1001u, 0x0005u) &&
               !eng.accepts_suite(0x1001u, 0x9999u),
           "genesis suite 0x1001 active with enforced permitted combinations");

    // 2. Scheduled migration gen=1 -> gen=2 (suite 0x1002):
    //    stage -> activate -> fresh rekey -> inventory migrate -> sunset retire old suite!
    auto m2 = make_manifest(2, m1_dig, 0x1002u, 200, 900, kat_v2);
    m2.parameter_id = "ML-KEM-1024+ML-DSA-87+AES-256-GCM";
    sign_manifest_operational(m2, op_k1);

    // Mixed-epoch manifest with wrong predecessor digest MUST fail!
    auto bad_pred = m2;
    bad_pred.predecessor_manifest_digest[0] ^= 0xFF;
    sign_manifest_operational(bad_pred, op_k1);
    expect_throw([&] { eng.stage_manifest(bad_pred.encode()); },
                 "mixed-epoch wrong predecessor_manifest_digest rejected");

    eng.stage_manifest(m2.encode());
    eng.activate_staged(200, /*items_to_migrate=*/2);
    // Cannot retire old suite BEFORE fresh rekey & inventory verification!
    expect_throw([&] { eng.retire_draining_suite(500); },
                 "retire blocked prior to fresh rekey & inventory migration");

    auto kem2 = crypto::KemPrivate::generate();
    auto enc2 = crypto::KemPublic::import_raw(kem2.export_public()).encapsulate();
    auto key_s2 = eng.reauthenticate_and_rekey(enc2.shared.view(),
                                               {reinterpret_cast<const Byte*>("peerA"), 5});
    expect(!crypto::ct_equal(key_s1, key_s2), "fresh independent session key derived on migration");

    eng.migrate_inventory_item();
    expect_throw([&] { eng.retire_draining_suite(500); },
                 "retire blocked while 1 legacy inventory item remains");
    eng.migrate_inventory_item();
    expect(eng.is_inventory_verified(), "inventory verified after migrating all items");
    // Cannot retire prior to sunset_epoch (500)!
    expect_throw([&] { eng.retire_draining_suite(499); }, "retire blocked prior to sunset_epoch");
    eng.retire_draining_suite(500);
    expect(eng.is_suite_retired(0x1001u) && !eng.accepts_suite(0x1001u, 0x0005u) &&
               eng.accepts_suite(0x1002u, 0x0005u),
           "old suite 0x1001 permanently retired after sunset & inventory verification");
  }

  // 3. Offline restart & rollback defense + emergency recovery after compromised op_k1!
  {
    AgilityMigrationEngine restarted(head_file, op_k1.export_public(),
                                     slh_emergency.export_public(), 1, kats, codes);
    expect(restarted.pinned_generation() == 2 && restarted.is_suite_retired(0x1001u),
           "persisted agility head reloaded across restart");
    // Offline rollback against older validly-signed manifest m1 MUST be rejected!
    expect_throw([&] { restarted.stage_manifest(m1_wire); },
                 "offline rollback to older validly-signed manifest m1 rejected");

    // Re-staging retired suite 0x1001 at gen=3 MUST be rejected as downgrade!
    auto m_down = make_manifest(3, restarted.head_manifest_digest(), 0x1001u, 600, 1200, kat_v2);
    sign_manifest_operational(m_down, op_k1);
    expect_throw([&] { restarted.stage_manifest(m_down.encode()); },
                 "re-staging retired suite 0x1001 rejected as downgrade");

    // Operational key op_k1 CANNOT self-invoke emergency key revocation!
    auto bad_self_rev = make_manifest(3, restarted.head_manifest_digest(), 0x1003u, 600, 1200, kat_v2);
    bad_self_rev.revokes_prior_operational_key = true;
    bad_self_rev.replacement_operational_vk = op_k2.export_public();
    sign_manifest_operational(bad_self_rev, op_k1);
    expect_throw([&] { restarted.stage_manifest(bad_self_rev.encode()); },
                 "operational key cannot self-invoke emergency revocation");

    // Emergency recovery signed by INDEPENDENT previously pinned FIPS 205 SLH-DSA-192s key!
    auto m_em = make_manifest(3, restarted.head_manifest_digest(), 0x1003u, 600, 1500, kat_v2);
    m_em.parameter_id = "ML-KEM-1024+SLH-DSA-192s+AES-256-GCM";
    m_em.revokes_prior_operational_key = true;
    m_em.replacement_operational_vk = op_k2.export_public();
    sign_manifest_emergency(m_em, slh_emergency);

    restarted.stage_manifest(m_em.encode());
    restarted.activate_staged(600, 0);
    expect(restarted.active_suite_id() == 0x1003u && restarted.pinned_generation() == 3,
           "emergency SLH-DSA migration activated suite 0x1003 & rotated operational authority");

    // Compromised old operational key op_k1 is now REJECTED forever!
    auto m_rogue = make_manifest(4, restarted.head_manifest_digest(), 0x1004u, 700, 2000, kat_v2);
    sign_manifest_operational(m_rogue, op_k1);
    expect_throw([&] { restarted.stage_manifest(m_rogue.encode()); },
                 "compromised old ML-DSA-65 operational key rejected after SLH-DSA recovery");

    // New operational key op_k2 is accepted!
    auto m_new = make_manifest(4, restarted.head_manifest_digest(), 0x1004u, 700, 2000, kat_v2);
    sign_manifest_operational(m_new, op_k2);
    restarted.stage_manifest(m_new.encode());
    restarted.activate_staged(700, 0);
    expect(restarted.active_suite_id() == 0x1004u && restarted.pinned_generation() == 4,
           "replacement ML-DSA-65 operational key accepted post-recovery");
  }

  // 4. Section 8: Full disk-image restoration rollback, interrupted migration,
  //    and frozen offline client contiguous catch-up vs skipped-generation refusal!
  {
    const auto work_s8 = work / "section8_rewind";
    std::filesystem::create_directories(work_s8);
    const auto h_live = work_s8 / "head.bin";
    const auto h_backup_gen1 = work_s8 / "head_gen1_disk_backup.bin";

    auto m1 = make_manifest(1, Digest{}, 0x2001u, 100, 500, kat_v1);
    sign_manifest_operational(m1, op_k1);
    auto m2 = make_manifest(2, m1.digest(), 0x2002u, 200, 900, kat_v2);
    sign_manifest_operational(m2, op_k1);
    auto m3 = make_manifest(3, m2.digest(), 0x2003u, 300, 1500, kat_v2);
    sign_manifest_operational(m3, op_k1);

    // (a) Interrupted migration: stage m2 then restart WITHOUT activating -> staged m2 MUST NOT auto-activate!
    {
      AgilityMigrationEngine e(h_live, op_k1.export_public(), slh_emergency.export_public(), 1, kats, codes);
      e.stage_manifest(m1.encode());
      e.activate_staged(100, 0);
      std::filesystem::copy_file(h_live, h_backup_gen1, std::filesystem::copy_options::overwrite_existing);
      e.stage_manifest(m2.encode());
      expect(e.has_staged_manifest() && e.pinned_generation() == 1, "m2 staged prior to crash");
    }
    {
      AgilityMigrationEngine after_crash(h_live, op_k1.export_public(), slh_emergency.export_public(), 1, kats, codes);
      expect(!after_crash.has_staged_manifest() && after_crash.pinned_generation() == 1 &&
                 after_crash.active_suite_id() == 0x2001u,
             "interrupted pre-activation staged manifest does not silently activate after restart");
      // Frozen offline client rejects skipping gen=2 straight to gen=3!
      expect_throw([&] { after_crash.stage_manifest(m3.encode()); },
                   "frozen offline client rejects skipped-generation jump gen=1 -> gen=3");
      // Contiguous catch-up gen=1 -> gen=2 -> gen=3 succeeds cleanly!
      after_crash.stage_manifest(m2.encode());
      after_crash.activate_staged(200, 0);
      after_crash.stage_manifest(m3.encode());
      after_crash.activate_staged(300, 0);
      expect(after_crash.pinned_generation() == 3 && after_crash.active_suite_id() == 0x2003u,
             "frozen offline client catches up via contiguous signed manifest chain gen=1->2->3");
    }

    // (b) Full disk-image restoration rollback: overwrite `h_live` with old `h_backup_gen1`!
    //     An independent external freshness witness floor (gen=3, m3.digest()) MUST catch it!
    std::filesystem::copy_file(h_backup_gen1, h_live, std::filesystem::copy_options::overwrite_existing);
    {
      AgilityMigrationEngine rewound(h_live, op_k1.export_public(), slh_emergency.export_public(), 1, kats, codes);
      expect(rewound.pinned_generation() == 1, "disk image restored to old gen=1 snapshot");
      expect_throw([&] { rewound.verify_external_freshness_floor(3, m3.digest()); },
                   "independent external freshness witness detects full disk-image restoration rollback");
      // Forked digest at same generation also caught!
      Digest wrong_dig = m1.digest();
      wrong_dig[0] ^= 0xFF;
      expect_throw([&] { rewound.verify_external_freshness_floor(1, wrong_dig); },
                   "external freshness witness detects forked head digest at same generation");
    }
  }

  std::filesystem::remove_all(work);
  std::cout << "ALL P4 CRYPTOGRAPHIC AGILITY & OFFLINE RECOVERY TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
