// Module C1 & C2: Cross-platform crash-safe hardware ratchet & quantum
// erasure-free interface verification suite.
#include "quantum_erasure.hpp"
#include "ratchet_journal.hpp"
#include "test_team.hpp"

#include <atomic>
#include <filesystem>
#include <iostream>
#include <thread>

using namespace sealed;
using namespace sealed::research;
using namespace sealed::research::grid;
using namespace sealed::research::ratchet;
using namespace sealed::research::quantum_erasure;

namespace {

// Faithful cross-platform TPM behavior simulator (models NV monotonic counter,
// PCR7 boot measurement, PCR15 policy-barrier counter, cached policy sessions
// invalidated by PCR update counter, and signed quote verification).
struct SimTpmDriver final : RatchetDriver {
  HardwareIdentity id{{0x11}, {0x22}, {0x33}};
  std::uint64_t nv_counter = 10;
  Digest pcr7{0x77};
  Digest pcr15{0x15};
  std::uint32_t pcr_updates = 1;
  Key ak = Key::generate();
  std::map<Handle, std::uint64_t> child_nv_policy;

  HardwareSnapshot inspect() const override { return {id, nv_counter, pcr7, pcr15, pcr_updates}; }

  Bytes make_quote(const Transition& t) const {
    Bytes b;
    append(b, authorization(t));
    append(b, id.parent_name);
    append(b, id.nv_name);
    append(b, id.ak_name);
    codec::append_u64(b, nv_counter);
    append(b, pcr7);
    append(b, pcr15);
    auto sig = ak.sign(b, label("sealed.sim.tpm.quote.v1"));
    return Bytes(sig.begin(), sig.end());
  }

  bool verify_quote(const HardwareSnapshot& snap, const Transition& t, View quote) const override {
    Bytes b;
    append(b, authorization(t));
    append(b, snap.identity.parent_name);
    append(b, snap.identity.nv_name);
    append(b, snap.identity.ak_name);
    codec::append_u64(b, snap.nv_counter);
    append(b, snap.pcr7);
    append(b, snap.pcr15);
    return crypto::VerificationKey::import_raw(ak.export_public())
        .verify(b, label("sealed.sim.tpm.quote.v1"), quote);
  }

  Handle create_nonexportable_child(const Digest& epoch_id, std::uint64_t target_nv,
                                    Digest& out_wrapped_digest) override {
    Bytes b;
    append(b, epoch_id);
    codec::append_u64(b, target_nv);
    out_wrapped_digest = crypto::sha256(b);
    auto h = crypto::sha256(out_wrapped_digest);
    child_nv_policy[h] = target_nv;
    return h;
  }

  void nv_increment() override { ++nv_counter; }

  void pcr15_extend(const Digest& bound_auth) override {
    pcr15 = pcr_extend_sha256(pcr15, bound_auth);
    ++pcr_updates;
  }

  // Models cached PolicyPCR+PolicyNV session: valid ONLY if both NV counter
  // matches AND pcr_updates has not incremented since session was cached!
  struct CachedPolicySession {
    Handle key{};
    std::uint32_t captured_pcr_updates = 0;
  };
  CachedPolicySession authorize_key(Handle key) const {
    require(child_nv_policy.at(key) == nv_counter);
    return {key, pcr_updates};
  }
  bool use_cached_session(const CachedPolicySession& s) const {
    return s.captured_pcr_updates == pcr_updates && child_nv_policy.at(s.key) == nv_counter;
  }
};

void test_crash_safe_ratchet(const std::filesystem::path& work) {
  std::filesystem::remove_all(work);
  std::filesystem::create_directories(work);
  const auto jpath = work / "ratchet_wal.bin";

  SimTpmDriver tpm;
  Key authority = Key::generate();
  auto sign_rec = [&](View stmt) { return authority.sign(stmt, record_domain()); };
  auto make_transition = [](Digest prev, Digest next) {
    return Transition{prev, next, crypto::sha256(next), challenge()};
  };

  Digest tip0{0xA0};
  std::vector<EpochRecord> chain;
  Digest tip1{0xA1};
  EpochRecord rec1{};
  SimTpmDriver::CachedPolicySession cached_epoch1{};

  // 1. Normal advance Epoch 0 -> 1 + duplicate writer lock rejection!
  {
    CrashSafeRatchet coord(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, tpm.nv_counter,
                           tip0, tpm.pcr15);
    // Duplicate concurrent writer on the same journal path MUST fail closed via flock!
    rejects([&] {
      CrashSafeRatchet dup(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, tpm.nv_counter,
                           tip0, tpm.pcr15);
    });
    auto t01 = make_transition(tip0, tip1);
    auto q01 = tpm.make_quote(t01);
    auto c01 = authority.sign(authorization(t01), label("sealed.tpm.advance.v1"));
    rec1 = coord.advance(tpm, t01, q01, c01, sign_rec);
    chain.push_back(rec1);
    require(coord.current_epoch() == 1 && coord.current_nv() == 11 && coord.current_tip() == tip1 &&
            coord.last_record_digest() == rec1.digest());
    cached_epoch1 = tpm.authorize_key(rec1.opaque_handle);
    require(tpm.use_cached_session(cached_epoch1));

    // 2. Crash AFTER staging (BEFORE NV_Increment) -> clean rollback, zero NV wasted!
    Digest tip2{0xA2};
    auto t12 = make_transition(tip1, tip2);
    auto q12 = tpm.make_quote(t12);
    auto c12 = authority.sign(authorization(t12), label("sealed.tpm.advance.v1"));
    rejects([&] {
      (void)coord.advance(tpm, t12, q12, c12, sign_rec, CrashSafeRatchet::CrashPoint::after_stage);
    });
  }  // simulated crash exit (releases OS lock)

  // Substituted hardware/PCR7 pin check: reloading journal with mismatched caller-pinned
  // hw_id or pcr7 MUST fail closed (journal bytes can NEVER overwrite caller pins!).
  {
    auto fake_hw = tpm.id;
    fake_hw.ak_name[0] ^= 0xFF;
    rejects([&] {
      CrashSafeRatchet bad_pin(jpath, fake_hw, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    });
    Digest fake_pcr7 = tpm.pcr7;
    fake_pcr7[0] ^= 0xFF;
    rejects([&] {
      CrashSafeRatchet bad_pcr(jpath, tpm.id, fake_pcr7, authority.export_public(), 0, 0, tip0, {});
    });
  }

  // Reconcile pre-increment crash -> clean rollback!
  {
    CrashSafeRatchet restarted(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    auto res = restarted.reconcile_after_crash(tpm, sign_rec);
    require(res.outcome == CrashSafeRatchet::RecoveryOutcome::rolled_back_pre_increment &&
            !res.finalized_record.has_value());
    require(restarted.current_epoch() == 1 && restarted.current_nv() == 11 && tpm.nv_counter == 11);
  }

  // 3. Crash IN THE EXACT WINDOW between NV_Increment and PCR_Extend(15)!
  //    First test authority OFFLINE during recovery: completes PCR15 barrier
  //    WITHOUT double-incrementing NV, stays pending_authority_record (does NOT
  //    activate without signed EpochRecord!), then authority returns and unified
  //    idempotent finalization produces verified EpochRecord chaining last_record_digest!
  Digest tip2{0xA2};
  auto t12 = make_transition(tip1, tip2);
  auto q12 = tpm.make_quote(t12);
  auto c12 = authority.sign(authorization(t12), label("sealed.tpm.advance.v1"));
  {
    CrashSafeRatchet r2(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    rejects([&] {
      (void)r2.advance(tpm, t12, q12, c12, sign_rec,
                       CrashSafeRatchet::CrashPoint::after_nv_increment);
    });
    require(tpm.nv_counter == 12);  // NV incremented, PCR15 not yet extended!
  }
  {
    CrashSafeRatchet restarted(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    // Authority offline -> repairs PCR15 barrier, invalidates old cached session,
    // stays pending without activating or double-incrementing NV!
    auto pending = restarted.reconcile_after_crash(tpm, nullptr);
    require(pending.outcome == CrashSafeRatchet::RecoveryOutcome::pending_authority_record &&
            !pending.finalized_record.has_value());
    require(restarted.phase() == JournalPhase::committing && restarted.current_epoch() == 1 &&
            tpm.nv_counter == 12);
    require(!tpm.use_cached_session(cached_epoch1));
    rejects([&] { (void)tpm.authorize_key(rec1.opaque_handle); });

    // Authority returns with rogue signature -> STILL stays pending (verifies locally!)
    Key rogue = Key::generate();
    auto bad_sign = [&](View stmt) { return rogue.sign(stmt, record_domain()); };
    auto still_pending = restarted.reconcile_after_crash(tpm, bad_sign);
    require(still_pending.outcome == CrashSafeRatchet::RecoveryOutcome::pending_authority_record &&
            restarted.current_epoch() == 1 && tpm.nv_counter == 12);

    // Real authority returns -> unified idempotent finalization produces verified EpochRecord
    // chaining directly from rec1.digest() WITHOUT incrementing NV twice!
    auto done = restarted.reconcile_after_crash(tpm, sign_rec);
    require(done.outcome == CrashSafeRatchet::RecoveryOutcome::finalized_post_barrier &&
            done.finalized_record.has_value());
    chain.push_back(*done.finalized_record);
    require(restarted.current_epoch() == 2 && restarted.current_nv() == 12 &&
            tpm.nv_counter == 12 && restarted.current_tip() == tip2 &&
            restarted.last_record_digest() == done.finalized_record->digest());
    // Current key (epoch 2) authorizes cleanly while old key (epoch 1) stays rejected!
    auto cached_epoch2 = tpm.authorize_key(done.finalized_record->opaque_handle);
    require(tpm.use_cached_session(cached_epoch2));
  }

  // 4. Crash AFTER PCR_Extend(15) before final journal commit -> idempotent commit
  //    producing chained EpochRecord #3, then verify the ENTIRE 3-epoch chain offline!
  Digest tip3{0xA3};
  auto t23 = make_transition(tip2, tip3);
  auto q23 = tpm.make_quote(t23);
  auto c23 = authority.sign(authorization(t23), label("sealed.tpm.advance.v1"));
  {
    CrashSafeRatchet r3(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    rejects([&] {
      (void)r3.advance(tpm, t23, q23, c23, sign_rec,
                       CrashSafeRatchet::CrashPoint::after_pcr15_extend);
    });
  }
  {
    CrashSafeRatchet restarted(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    auto done3 = restarted.reconcile_after_crash(tpm, sign_rec);
    require(done3.outcome == CrashSafeRatchet::RecoveryOutcome::finalized_post_barrier &&
            done3.finalized_record.has_value());
    chain.push_back(*done3.finalized_record);
    require(restarted.current_epoch() == 3 && restarted.current_nv() == 13 &&
            tpm.nv_counter == 13 && restarted.current_tip() == tip3);
  }
  // Independent offline verification of the FULL chain (including crash-recovered records #2 & #3)!
  verify_epoch_chain(authority.export_public(), tpm.id, tpm.pcr7, chain);

  // 5. Tampered journal MAC MUST be rejected on reload!
  {
    const auto tamper_path = work / "tamper_wal.bin";
    std::filesystem::copy_file(jpath, tamper_path, std::filesystem::copy_options::overwrite_existing);
    std::ifstream in(tamper_path, std::ios::binary);
    Bytes raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    raw[8] ^= 0xFF;
    sealed::fs_atomic::write_file_atomic(tamper_path, raw);
    rejects([&] {
      CrashSafeRatchet tampered(tamper_path, tpm.id, tpm.pcr7, authority.export_public(), 0, 0,
                                tip0, {});
    });
  }

  // 6. Distinguish process restart vs TPM reset (PCR7 or volatile PCR15 changed -> quarantine!)
  //    + TPM replacement quarantine & authorized hardware replacement ceremony!
  {
    CrashSafeRatchet r(jpath, tpm.id, tpm.pcr7, authority.export_public(), 0, 0, tip0, {});
    // TPM reset changes PCR7 boot measurement -> quarantined!
    auto saved_pcr7 = tpm.pcr7;
    tpm.pcr7[0] ^= 0xAA;
    auto reset_res = r.reconcile_after_crash(tpm, sign_rec);
    tpm.pcr7 = saved_pcr7;
    require(reset_res.outcome == CrashSafeRatchet::RecoveryOutcome::quarantined &&
            r.phase() == JournalPhase::quarantined);
    // While quarantined, normal advance MUST fail closed!
    SimTpmDriver replacement_tpm;
    replacement_tpm.id = {{0x91}, {0x92}, {0x93}};
    replacement_tpm.nv_counter = 1;
    Digest tip4{0xA4};
    auto t34 = make_transition(tip3, tip4);
    rejects([&] {
      (void)r.advance(replacement_tpm, t34, replacement_tpm.make_quote(t34),
                      authority.sign(authorization(t34), label("sealed.tpm.advance.v1")), sign_rec);
    });
    // Authorized hardware replacement ceremony un-quarantines onto new hardware!
    Digest rnonce = challenge();
    Bytes rmsg{'T', 'P', 'R', '1'};
    append(rmsg, tpm.id.parent_name);
    append(rmsg, replacement_tpm.id.parent_name);
    append(rmsg, replacement_tpm.id.nv_name);
    append(rmsg, replacement_tpm.id.ak_name);
    append(rmsg, replacement_tpm.pcr7);
    codec::append_u64(rmsg, replacement_tpm.nv_counter);
    append(rmsg, replacement_tpm.pcr15);
    append(rmsg, r.current_tip());
    codec::append_u64(rmsg, r.current_epoch());
    append(rmsg, rnonce);
    auto rsig = authority.sign(rmsg, label("sealed.research.ratchet.replace-hw.v1"));
    r.authorize_hardware_replacement(replacement_tpm.id, replacement_tpm.pcr7,
                                     replacement_tpm.nv_counter, replacement_tpm.pcr15, rnonce,
                                     rsig);
    require(r.phase() == JournalPhase::idle && r.pinned_hardware() == replacement_tpm.id);
    auto rec4 = r.advance(replacement_tpm, t34, replacement_tpm.make_quote(t34),
                          authority.sign(authorization(t34), label("sealed.tpm.advance.v1")),
                          sign_rec);
    require(rec4.epoch == 4 && rec4.nv_counter == 2);
  }

  std::filesystem::remove_all(work);
  std::cout << "Crash-safe hardware ratchet (caller-pinned HW/PCR7, RWL2 MAC, flock writer lock, unified idempotent finalization, authority-offline pending, TPM reset quarantine & replacement) PASS\n";
}

void test_quantum_erasure_interfaces() {
  // 1. Shmueli-Zhandry multi-bit non-collapsing commitment classical predicate.
  struct DemoCircuit final : PublicCircuit {
    Index preimage_bytes() const override { return 4; }
    Digest evaluate(View preimage) const override { return crypto::sha256(preimage); }
  } crs;
  Bytes s0{0x00, 1, 2, 3}, s1{0x80, 4, 5, 6}, s2{0x80, 7, 8, 9};
  std::vector<Digest> pks{crs.evaluate(s0), crs.evaluate(s1), crs.evaluate(s2)};
  Bytes msg_bits{0, 1, 1};
  std::vector<Bytes> sigmas{s0, s1, s2};
  require(MultiBitNonCollapsingVerification::verify(crs, pks, msg_bits, sigmas));
  Bytes wrong_bits{0, 0, 1};
  require(!MultiBitNonCollapsingVerification::verify(crs, pks, wrong_bits, sigmas));

  // 2. arXiv:2606.23612 eq. 3.66 multi-bit affine subspace verification + pre-obfuscation boundary!
  PreObfuscationAffineCheck affine{
      {{0x55},
       {{1, 0, 1, 0}, {0, 1, 0, 1}},  // A: 2 independent columns in GF(2)^4
       {{1, 1, 0, 0}, {0, 0, 1, 1}},  // B: 2 columns; wait: check independence A U B!
       {0, 0, 0, 0},
       {0, 0}},
      false};
  // Note: {1,0,1,0} ^ {0,1,0,1} = {1,1,1,1} = {1,1,0,0} ^ {0,0,1,1} -> linearly dependent!
  // Dependent A U B MUST be rejected!
  require(!affine.verify_classical_predicate({0x55}, Bytes{0, 0}, Bytes{0, 0, 0, 0}));
  // Replace B with genuinely independent columns completing GF(2)^4 basis:
  affine.internal_relation.B = {{1, 0, 0, 0}, {0, 1, 0, 0}};
  // For m={1,0}, b_l={0,0}, b_n={0,0,0,0}: B*(m+b_l) = {1,0,0,0};
  // sigma = A*{1,0} + {1,0,0,0} = {1,0,1,0} ^ {1,0,0,0} = {0,0,1,0} -> valid!
  require(affine.verify_classical_predicate({0x55}, Bytes{1, 0}, Bytes{0, 0, 1, 0}));
  // Wrong message m={0,0} MUST fail!
  require(!affine.verify_classical_predicate({0x55}, Bytes{0, 0}, Bytes{0, 0, 1, 0}));
  // Pre-obfuscation honesty check MUST report unsafe for public distribution!
  require(!affine.safe_for_public_distribution());

  // 3. Single-use quantum state collapse & fail-closed UnavailableQuantumProvider!
  struct SingleUseMock final : QuantumOneShotSigner {
    Bytes measure_state(const Digest& d) override { return Bytes(d.begin(), d.end()); }
  } qsigner;
  Transition tr{{1}, {2}, {3}, {4}};
  auto auth = qsigner.authorize_once(tr, {9});
  require(qsigner.is_collapsed() && auth.one_shot_signature.size() == 32);
  rejects([&] { (void)qsigner.authorize_once(tr, {9}); });

  UnavailableQuantumProvider unavailable;
  require(!unavailable.available());
  rejects([&] { (void)unavailable.encrypt_to_statement({1}, Bytes{1}); });
  rejects([&] { (void)unavailable.decrypt_with_witness({{1}, Bytes{1}}, Bytes{1}); });
  rejects([&] { (void)unavailable.evaluate_with_witness({{1}, Bytes{1}}, {2}, Bytes{1}); });
  rejects([&] { (void)unavailable.release_to_enclave(tr, {auth}, {{1}, Bytes{1}}); });

  ClassicalHardwareRetirementProfile profile;
  static_assert(!ClassicalHardwareRetirementProfile::provides_quantum_no_cloning);
  static_assert(!ClassicalHardwareRetirementProfile::prevents_prior_plaintext_copy);
  require(!profile.limitation_notice.empty());
  std::cout << "Quantum erasure-free interfaces & classical verification predicates PASS\n";
}

}  // namespace

int main(int argc, char** argv) try {
  const std::filesystem::path work =
      (argc >= 2) ? std::filesystem::path(argv[1])
                  : (std::filesystem::temp_directory_path() / "sealed-ratchet-c1-test");
  test_crash_safe_ratchet(work);
  test_quantum_erasure_interfaces();
  std::cout << "ALL MODULE C CRASH-SAFE RATCHET & QUANTUM INTERFACE TESTS PASSED\n";
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << "\n";
  return 1;
}
