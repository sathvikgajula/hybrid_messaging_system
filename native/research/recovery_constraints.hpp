#pragma once
#include "committee.hpp"
#include "sealed/guarded_recovery.hpp"
namespace sealed::research::constraints {

// Numerical screen for Blum et al., ePrint 2026/2018. The degree t needs
// t+1 shares for reconstruction. This does not prove a protocol realizes APSS.
enum class Budget { both, single };
enum class Faults { read_and_omit, byzantine };
constexpr bool apss_range(std::uint32_t n, std::uint32_t t, std::uint32_t f,
                          Budget budget, Faults faults) noexcept {
  if (!n || !f || t >= n ||
      (budget != Budget::both && budget != Budget::single) ||
      (faults != Faults::read_and_omit && faults != Faults::byzantine)) return false;
  const std::uint64_t lost = faults == Faults::byzantine ? 2 : 1;
  const std::uint64_t factor = lost + (budget == Budget::single ? 2 : 1);
  return t >= factor * f && t + lost * f < n;
}

// A checker may only submit a normal, attempt-bound veto from a registered
// authority. No unsigned flag, guardian approval or checker verdict can veto.
// No extractor is installed. Never promise plausible deniability to a user.
struct CheckedVeto {
  Digest attempt;
  recovery::Decision role;
  Index signer;
  Signature signature;
};
class DesignatedChecker {
 public:
  virtual ~DesignatedChecker() = default;
  virtual std::optional<CheckedVeto> extract(const Digest& attempt, View challenge,
                                            View approved_proof) const = 0;
};
enum class Review { hold, no_signal, vetoed };
template<class Clock>
Review review_approval(recovery::GuardedRecovery<Clock>& gate,
                       const DesignatedChecker* checker, View approved_proof,
                       std::uint64_t now_s) {
  if (!checker || approved_proof.empty() || approved_proof.size() > 4*1024*1024 || !now_s)
    return Review::hold;
  try {
    auto result = checker->extract(gate.attempt_id(),gate.challenge(),approved_proof);
    if (!result) return Review::no_signal; // No authority to approve or apply.
    if (result->attempt != gate.attempt_id() ||
        (result->role != recovery::Decision::veto && result->role != recovery::Decision::device_veto))
      return Review::hold;
    const auto status = gate.submit_checked(result->role,result->signer,result->signature,now_s);
    return status == recovery::SubmitStatus::vetoed ? Review::vetoed : Review::hold;
  } catch (...) { return Review::hold; }
}
} // namespace sealed::research::constraints
