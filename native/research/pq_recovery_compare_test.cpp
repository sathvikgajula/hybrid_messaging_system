// Isolated Research Benchmark & Policy Guardrail (MOD-A-IMPOSS / MOD-A-TSIG / MOD-B4-PQ):
//   1. Enforces exact Blum et al. ePrint 2026/2018 Table 1 Asynchronous PSS resilience bounds
//      across ALL FOUR mobile-corruption models (BOTH/SINGLE x partially_malicious/malicious)
//      strictly separated from static BFT (n >= 3f + 1):
//        - BOTH   + partially malicious : f_max = floor((n-1)/3), t = 2f, n >= 3f + 1
//        - SINGLE + partially malicious : f_max = floor((n-1)/4), t = 3f, n >= 4f + 1
//        - BOTH   + malicious           : f_max = floor((n-1)/5), t = 3f, n >= 5f + 1
//        - SINGLE + malicious           : f_max = floor((n-1)/6), t = 4f, n >= 6f + 1
//      (So in SINGLE + malicious, n=7 tolerates at most f=1; n=13 is required for f=2.)
//   2. Measures real local OpenSSL ML-DSA-65 EXPLICIT QUORUM CERTIFICATES (non-threshold
//      comparative baseline — NOT a threshold signature scheme) for n=4 (q=3) and n=7 (q=5).
//   3. Enforces fail-closed PQ social recovery composition guardrails across SOVS2,
//      BeaverDam (2026/2794), T-LeOPaRd (2026/3292), AESOP (2026/3223), Gold (2026/1953),
//      and PQ PVSS (2026/813), keeping operational ZK enrollment CLOSED.

#include "sealed/crypto.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace sealed::crypto;
using Clock = std::chrono::steady_clock;

namespace {

void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("pq-recovery-compare FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}

// 1. Exact separation of Static BFT vs. Blum et al. ePrint 2026/2018 Table 1 Mobile APSS models.
enum class CommitteeFaultModel : std::uint8_t {
  static_bft = 0,                 // Non-mobile static Byzantine faults: n >= 3f + 1
  apss_both_partially_malicious,  // 2026/2018 Table 1: n >= 3f + 1, t = 2f
  apss_single_partially_malicious,// 2026/2018 Table 1: n >= 4f + 1, t = 3f
  apss_both_malicious,            // 2026/2018 Table 1: n >= 5f + 1, t = 3f
  apss_single_malicious,          // 2026/2018 Table 1: n >= 6f + 1, t = 4f
};

struct ApssTable1Bound {
  std::size_t divisor = 3;      // n >= divisor * f + 1
  std::size_t t_multiplier = 1; // feasible reconstruction threshold t = t_multiplier * f (t+1 shares)
};

constexpr ApssTable1Bound table1_bound(CommitteeFaultModel m) noexcept {
  switch (m) {
    case CommitteeFaultModel::static_bft: return {3, 1};
    case CommitteeFaultModel::apss_both_partially_malicious: return {3, 2};
    case CommitteeFaultModel::apss_single_partially_malicious: return {4, 3};
    case CommitteeFaultModel::apss_both_malicious: return {5, 3};
    case CommitteeFaultModel::apss_single_malicious: return {6, 4};
  }
  return {6, 4};
}

struct CommitteePolicy {
  CommitteeFaultModel model = CommitteeFaultModel::apss_single_malicious;
  std::size_t n = 0;  // total committee members
  std::size_t f = 0;  // per-epoch corruption budget

  std::size_t max_feasible_f() const noexcept {
    if (n == 0) return 0;
    return (n - 1) / table1_bound(model).divisor;
  }

  std::size_t required_n_for_f() const noexcept {
    return table1_bound(model).divisor * f + 1;
  }

  // Feasible sharing degree t (reconstruction needs t + 1 shares) per 2026/2018 Table 1.
  std::size_t feasible_reconstruction_t() const noexcept {
    return valid() ? (table1_bound(model).t_multiplier * f) : 0;
  }

  bool valid() const noexcept {
    return f >= 1 && n >= required_n_for_f();
  }
};

// 2. Explicit Quorum Certificate of individual ML-DSA-65 signatures
//    (comparative baseline ONLY — NOT a threshold signature scheme).
struct MemberSig {
  std::uint32_t member_id = 0;
  Signature sig{};
};

struct ExplicitQuorumCert {
  std::uint64_t epoch = 0;
  std::array<Byte, 32> payload_digest{};
  std::vector<MemberSig> sigs;
  static constexpr bool kIsThresholdSignatureScheme = false;

  std::size_t wire_bytes() const noexcept {
    std::size_t total = 8 + 32 + 4;
    for (const auto& ms : sigs) total += 4 + ms.sig.size();
    return total;
  }
};

Bytes quorum_signing_body(std::uint64_t epoch, const std::array<Byte, 32>& digest) {
  Bytes b;
  const char* tag = "SPQQC1";
  b.insert(b.end(), reinterpret_cast<const Byte*>(tag), reinterpret_cast<const Byte*>(tag) + 6);
  for (int i = 0; i < 8; ++i) b.push_back(static_cast<Byte>((epoch >> (8 * i)) & 0xFFU));
  b.insert(b.end(), digest.begin(), digest.end());
  return b;
}

bool verify_quorum_cert(const ExplicitQuorumCert& qc, const std::vector<VerificationKey>& roster,
                        std::size_t required_quorum, std::uint64_t expected_epoch,
                        const std::array<Byte, 32>& expected_digest) {
  if (qc.epoch != expected_epoch || qc.payload_digest != expected_digest) return false;
  if (qc.sigs.size() < required_quorum) return false;
  const auto body = quorum_signing_body(qc.epoch, qc.payload_digest);
  const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'p', 'q', '.', 'q', 'c', '1'};
  std::set<std::uint32_t> seen;
  std::size_t valid = 0;
  for (const auto& ms : qc.sigs) {
    if (ms.member_id >= roster.size()) return false;
    if (!seen.insert(ms.member_id).second) return false;
    if (!roster[ms.member_id].verify(body, ctx, ms.sig)) return false;
    ++valid;
  }
  return valid >= required_quorum;
}

// 3. PQ Social Recovery Candidate Composition Guardrail.
struct RecoveryCandidateSpec {
  const char* name;
  const char* citation;
  bool uses_classical_dl;
  bool is_threshold_capable;
  bool has_reviewed_vss_composition_proof;
  bool local_artifact_executed;
  const char* external_paper_cost_note;

  bool qualifies_as_post_quantum_recovery() const noexcept { return !uses_classical_dl; }
  bool operational_zk_enrollment_allowed() const noexcept {
    return !uses_classical_dl && is_threshold_capable && has_reviewed_vss_composition_proof;
  }
};

}  // namespace

int main() {
  try {
    // Part 1: Exhaustive Table 1 regression checks for Blum et al. ePrint 2026/2018.
    // Explicitly verifies ALL FOUR mobile APSS regimes + static BFT separation!
    struct Table1Case {
      CommitteeFaultModel model;
      std::size_t n;
      std::size_t f;
      bool expect_valid;
      std::size_t expect_f_max;
      std::size_t expect_t;
    };
    const std::vector<Table1Case> table1_cases = {
        // Static BFT (non-mobile): n >= 3f + 1
        {CommitteeFaultModel::static_bft, 4, 1, true, 1, 1},
        {CommitteeFaultModel::static_bft, 7, 2, true, 2, 2},
        {CommitteeFaultModel::static_bft, 4, 2, false, 1, 0},
        // BOTH + partially malicious: n >= 3f + 1, f_max = floor((n-1)/3), t = 2f
        {CommitteeFaultModel::apss_both_partially_malicious, 4, 1, true, 1, 2},
        {CommitteeFaultModel::apss_both_partially_malicious, 7, 2, true, 2, 4},
        {CommitteeFaultModel::apss_both_partially_malicious, 6, 2, false, 1, 0},
        // SINGLE + partially malicious: n >= 4f + 1, f_max = floor((n-1)/4), t = 3f
        {CommitteeFaultModel::apss_single_partially_malicious, 4, 1, false, 0, 0},
        {CommitteeFaultModel::apss_single_partially_malicious, 5, 1, true, 1, 3},
        {CommitteeFaultModel::apss_single_partially_malicious, 9, 2, true, 2, 6},
        // BOTH + malicious: n >= 5f + 1, f_max = floor((n-1)/5), t = 3f
        {CommitteeFaultModel::apss_both_malicious, 5, 1, false, 0, 0},
        {CommitteeFaultModel::apss_both_malicious, 6, 1, true, 1, 3},
        {CommitteeFaultModel::apss_both_malicious, 11, 2, true, 2, 6},
        // SINGLE + malicious: n >= 6f + 1, f_max = floor((n-1)/6), t = 4f
        // Critical check: n=4 supports ZERO malicious mobile faults; n=7 supports f<=1; n=13 required for f=2!
        {CommitteeFaultModel::apss_single_malicious, 4, 1, false, 0, 0},
        {CommitteeFaultModel::apss_single_malicious, 6, 1, false, 0, 0},
        {CommitteeFaultModel::apss_single_malicious, 7, 1, true, 1, 4},
        {CommitteeFaultModel::apss_single_malicious, 7, 2, false, 1, 0},
        {CommitteeFaultModel::apss_single_malicious, 12, 2, false, 1, 0},
        {CommitteeFaultModel::apss_single_malicious, 13, 2, true, 2, 8},
    };
    for (const auto& c : table1_cases) {
      CommitteePolicy p{c.model, c.n, c.f};
      if (p.valid() != c.expect_valid || p.max_feasible_f() != c.expect_f_max ||
          p.feasible_reconstruction_t() != c.expect_t) {
        throw std::runtime_error("ePrint 2026/2018 Table 1 bound check mismatch");
      }
    }
    expect(true,
           "Blum et al. ePrint 2026/2018 Table 1 bounds verified across all 4 mobile APSS models "
           "(3f+1, 4f+1, 5f+1, 6f+1; n=7->f<=1 and n=13->f=2 in SINGLE+malicious)");

    // Part 2: Benchmark real OpenSSL ML-DSA-65 EXPLICIT QUORUM certificates
    // (explicitly non-threshold comparative baseline for static BFT n=4,q=3 & n=7,q=5).
    static_assert(!ExplicitQuorumCert::kIsThresholdSignatureScheme,
                  "explicit quorum cert must not claim to be a threshold signature scheme");
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'p', 'q', '.', 'q', 'c', '1'};
    for (auto [n, f, q] : std::vector<std::tuple<std::size_t, std::size_t, std::size_t>>{
             {4, 1, 3}, {7, 2, 5}}) {
      CommitteePolicy pol{CommitteeFaultModel::static_bft, n, f};
      expect(pol.valid() && q == (n - f), "static-BFT explicit quorum satisfies n >= 3f+1, q = n-f");

      std::vector<SigningKey> sks;
      std::vector<VerificationKey> vks;
      sks.reserve(n);
      vks.reserve(n);
      for (std::size_t i = 0; i < n; ++i) {
        sks.push_back(SigningKey::generate());
        vks.push_back(VerificationKey::import_raw(sks.back().export_public()));
      }

      std::array<Byte, 32> digest{};
      digest.fill(static_cast<Byte>(0x30 + n));
      const std::uint64_t epoch = 42;
      const auto body = quorum_signing_body(epoch, digest);

      constexpr int kRuns = 10;
      double sign_us_total = 0.0;
      double ver_us_total = 0.0;
      ExplicitQuorumCert last_qc{};

      for (int r = 0; r < kRuns; ++r) {
        auto t0 = Clock::now();
        ExplicitQuorumCert qc{};
        qc.epoch = epoch;
        qc.payload_digest = digest;
        qc.sigs.reserve(q);
        for (std::uint32_t i = 0; i < q; ++i) {
          qc.sigs.push_back(MemberSig{i, sks[i].sign(body, ctx)});
        }
        auto t1 = Clock::now();
        const bool ok = verify_quorum_cert(qc, vks, q, epoch, digest);
        auto t2 = Clock::now();
        if (!ok) throw std::runtime_error("honest ML-DSA-65 quorum cert failed verification");
        sign_us_total += std::chrono::duration<double, std::micro>(t1 - t0).count();
        ver_us_total += std::chrono::duration<double, std::micro>(t2 - t1).count();
        last_qc = std::move(qc);
      }

      std::cout << std::fixed << std::setprecision(2)
                << "bench mldsa65_explicit_quorum_non_threshold n=" << n << " f_static=" << f
                << " q=" << q << " wire_bytes=" << last_qc.wire_bytes()
                << " sign_quorum_us=" << (sign_us_total / kRuns)
                << " verify_quorum_us=" << (ver_us_total / kRuns) << '\n';

      auto dup = last_qc;
      dup.sigs.back() = dup.sigs.front();
      expect(!verify_quorum_cert(dup, vks, q, epoch, digest),
             "duplicate signer ID in explicit quorum cert rejected");

      auto tampered = last_qc;
      tampered.sigs[0].sig[0] ^= 0x01;
      expect(!verify_quorum_cert(tampered, vks, q, epoch, digest),
             "1-bit tampered ML-DSA-65 signature in explicit quorum cert rejected");

      auto under = last_qc;
      under.sigs.pop_back();
      expect(!verify_quorum_cert(under, vks, q, epoch, digest),
             "sub-quorum (< n-f) certificate rejected fail-closed");

      expect(!verify_quorum_cert(last_qc, vks, q, epoch + 1, digest),
             "wrong-epoch explicit quorum certificate rejected fail-closed");
    }

    // Part 3: Fail-closed PQ social recovery composition guardrails.
    const std::vector<RecoveryCandidateSpec> candidates = {
        {"SOVS2-Ristretto255", "RFC 9497 + ePrint 2026/181", true, true, false, true,
         "local Ristretto255 classical DL; ML-DSA auth does NOT make OPRF PQ"},
        {"BeaverDam", "CCS 2026 / ePrint 2026/2794", false, true, false, false,
         "external report: symmetric one-time threshold OPRF; needs SOVS2 composition"},
        {"T-LeOPaRd", "ePrint 2026/3292 (Dec 10/13 2026)", false, true, false, false,
         "external report: ~1s / 78KB per party (AVX-512+Python artifact, K=200)"},
        {"AESOP", "ePrint 2026/3223 (Dec 5/9 2026)", false, false, false, false,
         "external report: 2-party only, 14ms / 775KB single (not threshold VSS)"},
        {"Distributed-Gold-PRF", "ePrint 2026/1953", false, true, false, false,
         "external report: small-committee PQ OPRF; separate composition needed"},
        {"Practical-PQ-PVSS", "ePrint 2026/813", false, true, false, false,
         "external report: noninteractive PQ PVSS; IBE PKG trust caveat"},
    };

    for (const auto& c : candidates) {
      if (std::string(c.name) == "SOVS2-Ristretto255") {
        expect(!c.qualifies_as_post_quantum_recovery(),
               "SOVS2-Ristretto255 honestly classified as NOT post-quantum recovery");
      }
      if (std::string(c.name) == "AESOP") {
        expect(!c.is_threshold_capable, "AESOP honestly classified as 2-party (non-threshold)");
      }
      expect(!c.operational_zk_enrollment_allowed(),
             "operational ZK enrollment gate stays CLOSED without reviewed composition proof");
    }

    std::cout << "PASS: research-pq-recovery-compare (ePrint 2026/2018 Table 1 + explicit ML-DSA-65 quorum + PQ guardrails)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
