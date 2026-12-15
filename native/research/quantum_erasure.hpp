#pragma once
#include "epoch_security.hpp"

#include <string>
#include <vector>

// Module C2: Formally Separated Quantum Erasure-Free Secret Sharing Interfaces
// and Independently Testable Classical Verification Predicates.
//
// References:
//   - Cojocaru et al., "Proactive Secret Sharing without Erasures", ePrint 2026/1072
//   - Shmueli & Zhandry, "On One-Shot Signatures, Quantum vs Classical Binding,
//     and Obfuscating Permutations", arXiv:2507.12456
//   - "A Quantum Algorithm for One-Shot Signatures", arXiv:2606.23612 (eq. 3.66)
//
// HONESTY INVARIANT:
//   Classical hardware retirement (TPM counters, PCRs, software deletion) MUST
//   NEVER be represented as mathematical quantum no-cloning. The classical and
//   quantum interfaces below are strictly disjoint types with zero implicit
//   conversion or downgrade.
namespace sealed::research::quantum_erasure {
using namespace grid;

// 1. Classical Verification Predicates (independently testable in software!)
// 1a. Shmueli-Zhandry multi-bit non-collapsing commitment predicate:
//     Verifies a vector of independent one-bit non-collapsing preimages against
//     a pinned public-key vector (pk_0..pk_{L-1}) and message bits (m_0..m_{L-1}).
struct MultiBitNonCollapsingVerification {
  static bool verify(const PublicCircuit& crs, const std::vector<Digest>& pks, View message_bits,
                     const std::vector<Bytes>& sigmas) {
    if (pks.empty() || pks.size() > 256 || pks.size() != message_bits.size() ||
        pks.size() != sigmas.size())
      return false;
    for (Index i = 0; i < pks.size(); ++i) {
      if (!verify_bit(crs, pks[i], message_bits[i], sigmas[i])) return false;
    }
    return true;
  }
};

// 1b. arXiv:2606.23612 eq. 3.66 Affine Subspace Verification Predicate
//     (pre-obfuscation boundary check: matrices A, B, b_n, b_l MUST stay inside
//     an obfuscated circuit; publishing them enables trivial forgery!).
struct PreObfuscationAffineCheck {
  AffineRelation internal_relation;
  bool obfuscated_circuit_available = false;  // MUST be true before deployment!

  bool verify_classical_predicate(const Digest& pk, View message_bits, View sigma_bits) const {
    return internal_relation.verify(pk, message_bits, sigma_bits);
  }
  bool safe_for_public_distribution() const noexcept {
    // arXiv:2606.23612 requires a secure obfuscator hiding (A, B, b_n, b_l).
    // Without obfuscation, publishing the relation allows linear-algebra forgery!
    return obfuscated_circuit_available;
  }
};

// 2. Quantum Signing State & One-Shot Authorization (strictly non-copyable,
//    single-measurement semantics — no classical implementation can claim this!).
struct OneShotAuthorization {
  Transition transition;
  Digest quantum_pk{};
  Bytes one_shot_signature;
  bool verified_by_classical_predicate = false;
};

class QuantumOneShotSigner {
  bool collapsed_ = false;
  virtual Bytes measure_state(const Digest& msg_digest) = 0;

 protected:
  QuantumOneShotSigner() = default;

 public:
  virtual ~QuantumOneShotSigner() = default;
  QuantumOneShotSigner(const QuantumOneShotSigner&) = delete;
  QuantumOneShotSigner& operator=(const QuantumOneShotSigner&) = delete;
  QuantumOneShotSigner(QuantumOneShotSigner&&) = delete;

  bool is_collapsed() const noexcept { return collapsed_; }

  OneShotAuthorization authorize_once(const Transition& t, const Digest& qpk) {
    require(!std::exchange(collapsed_, true) && qpk != Digest{});
    auto sig = measure_state(authorization(t));
    require(!sig.empty() && sig.size() <= crypto::record_limit);
    return {t, qpk, std::move(sig), false};
  }
};

// 3. Extractable Witness Encryption (ePrint 2026/1072).
struct WitnessCiphertext {
  Digest statement_hash{};
  Bytes payload;
};

class ExtractableWitnessEncryption {
 public:
  virtual ~ExtractableWitnessEncryption() = default;
  virtual bool available() const noexcept = 0;
  virtual WitnessCiphertext encrypt_to_statement(const Digest& statement_hash,
                                                 View plaintext_share) = 0;
  virtual Bytes decrypt_with_witness(const WitnessCiphertext& ct, View witness) = 0;
};

// 4. Functional Witness Encryption (ePrint 2026/1072): evaluates f(m) only when
//    a valid witness for the epoch transition statement is supplied.
class FunctionalWitnessEncryption {
 public:
  virtual ~FunctionalWitnessEncryption() = default;
  virtual bool available() const noexcept = 0;
  virtual Bytes evaluate_with_witness(const WitnessCiphertext& ct, const Digest& fn_id,
                                      View witness) = 0;
};

// 5. Threshold One-Shot Decryption (combining t+1 committee one-shot
//    authorizations into epoch share release without classical erasure).
class ThresholdOneShotDecryption {
 public:
  virtual ~ThresholdOneShotDecryption() = default;
  virtual bool available() const noexcept = 0;
  virtual Index threshold() const noexcept = 0;
  virtual Handle release_to_enclave(const Transition& t,
                                    const std::vector<OneShotAuthorization>& auths,
                                    const WitnessCiphertext& ct) = 0;
};

// 6. Fail-closed Null Quantum Provider (default when quantum hardware / iO /
//    extractable WE do not exist — refuses ALL operations rather than faking
//    quantum no-cloning with classical erasure or TPM counters!).
class UnavailableQuantumProvider final : public ExtractableWitnessEncryption,
                                         public FunctionalWitnessEncryption,
                                         public ThresholdOneShotDecryption {
 public:
  bool available() const noexcept override { return false; }
  Index threshold() const noexcept override { return 0; }
  WitnessCiphertext encrypt_to_statement(const Digest&, View) override {
    throw std::runtime_error("extractable witness encryption unavailable (research pending)");
  }
  Bytes decrypt_with_witness(const WitnessCiphertext&, View) override {
    throw std::runtime_error("extractable witness encryption unavailable (research pending)");
  }
  Bytes evaluate_with_witness(const WitnessCiphertext&, const Digest&, View) override {
    throw std::runtime_error("functional witness encryption unavailable (research pending)");
  }
  Handle release_to_enclave(const Transition&, const std::vector<OneShotAuthorization>&,
                            const WitnessCiphertext&) override {
    throw std::runtime_error("threshold one-shot decryption unavailable (quantum hardware pending)");
  }
};

// 7. Explicitly labeled Classical Hardware Retirement Profile descriptor
//    (strictly distinct from QuantumOneShotSigner!).
struct ClassicalHardwareRetirementProfile {
  static constexpr bool provides_quantum_no_cloning = false;
  static constexpr bool prevents_prior_plaintext_copy = false;
  bool tpm_nv_counter_enforced = false;
  bool pcr_policy_barrier_enforced = false;
  bool crash_safe_wal_reconciled = false;
  std::string limitation_notice =
      "Classical TPM NV+PCR ratchet retires key handles after advance; it is NOT "
      "mathematical quantum no-cloning and cannot invalidate previously copied plaintext.";
};

}  // namespace sealed::research::quantum_erasure
