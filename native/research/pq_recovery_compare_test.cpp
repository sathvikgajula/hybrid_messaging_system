// Isolated Research Benchmark & Policy Guardrail (MOD-A-IMPOSS / MOD-A-TSIG / MOD-B4-PQ):
//   1. Enforces ePrint 2026/2018 Asynchronous PSS resilience invariant (n >= 3t + 1) across
//      committee sizes n in {4, 5, 6, 7, 10}, rejecting over-threshold configs fail-closed.
//   2. Measures real local OpenSSL ML-DSA-65 explicit quorum certificates for n=4,t=1 (q=3)
//      and n=7,t=2 (q=5) as the state-reuse-free comparator against threshold ML-DSA
//      (Quorus 2.0 2026/3044, Triptych 2026/3084, Beskar 2026/3023).
//   3. Enforces fail-closed PQ recovery composition rules across SOVS2, BeaverDam (2026/2794),
//      T-LeOPaRd (2026/3292), AESOP (2026/3223), Gold (2026/1953), and PQ PVSS (2026/813),
//      keeping operational ZK enrollment closed until reviewed composition proofs exist.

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

// 1. ePrint 2026/2018 Asynchronous PSS exact resilience check:
//    In an asynchronous network with mobile Byzantine corruption, tolerating t active
//    Byzantine faults requires n >= 3t + 1 (quorum size q = n - t >= 2t + 1).
struct AsyncPssCommitteePolicy {
  std::size_t n = 0;
  std::size_t t = 0;
  bool valid_async_byzantine() const noexcept { return n >= 4 && t >= 1 && n >= 3 * t + 1; }
  std::size_t quorum_size() const noexcept { return valid_async_byzantine() ? (n - t) : 0; }
};

// 2. Explicit Quorum Certificate of individual ML-DSA-65 signatures (zero threshold nonce-reuse).
struct MemberSig {
  std::uint32_t member_id = 0;
  Signature sig{};
};

struct ExplicitQuorumCert {
  std::uint64_t epoch = 0;
  std::array<Byte, 32> payload_digest{};
  std::vector<MemberSig> sigs;

  std::size_t wire_bytes() const noexcept {
    // 8 B epoch + 32 B digest + 4 B count + per-signer (4 B id + ML-DSA-65 sig)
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
    if (!seen.insert(ms.member_id).second) return false;  // Reject duplicate signer ID!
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
  const char* external_paper_cost_note;  // Explicitly separated from local measurements!

  bool qualifies_as_post_quantum_recovery() const noexcept { return !uses_classical_dl; }
  bool operational_zk_enrollment_allowed() const noexcept {
    return !uses_classical_dl && is_threshold_capable && has_reviewed_vss_composition_proof;
  }
};

}  // namespace

int main() {
  try {
    // Part 1: Enforce ePrint 2026/2018 async PSS resilience bounds.
    struct Case {
      std::size_t n;
      std::size_t t;
      bool expect_ok;
      std::size_t expect_q;
    };
    const std::vector<Case> cases = {
        {4, 1, true, 3},   {4, 2, false, 0}, {5, 1, true, 4},   {5, 2, false, 0},
        {6, 1, true, 5},   {6, 2, false, 0}, {7, 2, true, 5},   {7, 3, false, 0},
        {10, 3, true, 7},  {10, 4, false, 0}, {3, 1, false, 0},
    };
    for (const auto& c : cases) {
      AsyncPssCommitteePolicy p{c.n, c.t};
      if (p.valid_async_byzantine() != c.expect_ok || p.quorum_size() != c.expect_q) {
        throw std::runtime_error("APSS resilience bound check mismatch");
      }
    }
    expect(true, "ePrint 2026/2018 async PSS n>=3t+1 resilience bounds enforced across n={3..10}");

    // Part 2: Benchmark real OpenSSL ML-DSA-65 explicit quorum certificates (n=4,t=1 & n=7,t=2).
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'p', 'q', '.', 'q', 'c', '1'};
    for (auto [n, t] : std::vector<std::pair<std::size_t, std::size_t>>{{4, 1}, {7, 2}}) {
      AsyncPssCommitteePolicy pol{n, t};
      expect(pol.valid_async_byzantine(), "committee satisfies n >= 3t+1");
      const std::size_t q = pol.quorum_size();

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
                << "bench mldsa65_explicit_quorum n=" << n << " t=" << t << " q=" << q
                << " wire_bytes=" << last_qc.wire_bytes()
                << " sign_quorum_us=" << (sign_us_total / kRuns)
                << " verify_quorum_us=" << (ver_us_total / kRuns) << '\n';

      // Negative controls on explicit quorum certificate:
      auto dup = last_qc;
      dup.sigs.back() = dup.sigs.front();
      expect(!verify_quorum_cert(dup, vks, q, epoch, digest),
             "duplicate signer ID in quorum cert rejected");

      auto tampered = last_qc;
      tampered.sigs[0].sig[0] ^= 0x01;
      expect(!verify_quorum_cert(tampered, vks, q, epoch, digest),
             "1-bit tampered ML-DSA-65 signature in quorum cert rejected");

      auto under = last_qc;
      under.sigs.pop_back();
      expect(!verify_quorum_cert(under, vks, q, epoch, digest),
             "sub-quorum (< n-t) certificate rejected fail-closed");

      expect(!verify_quorum_cert(last_qc, vks, q, epoch + 1, digest),
             "wrong-epoch quorum certificate rejected fail-closed");
    }

    // Part 3: Fail-closed PQ social recovery comparator guardrails (honest separation).
    const std::vector<RecoveryCandidateSpec> candidates = {
        {"SOVS2-Ristretto255", "RFC 9497 + ePrint 2026/181", true, true, false, true,
         "local Ristretto255 classical DL; ML-DSA auth does NOT make OPRF PQ"},
        {"BeaverDam", "CCS 2026 / ePrint 2026/2794", false, true, false, false,
         "external report: symmetric one-time threshold OPRF; needs SOVS2 composition"},
        {"T-LeOPaRd", "ePrint 2026/3292 (Dec 2026)", false, true, false, false,
         "external report: ~1s / 78KB per party (AVX-512+Python artifact, K=200)"},
        {"AESOP", "ePrint 2026/3223 (Dec 2026)", false, false, false, false,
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
      // Every candidate MUST keep operational_zk_enrollment_allowed == false until reviewed proof!
      expect(!c.operational_zk_enrollment_allowed(),
             "operational ZK enrollment gate stays CLOSED without reviewed composition proof");
    }

    std::cout << "PASS: research-pq-recovery-compare (APSS bounds + ML-DSA-65 quorum bench + PQ comparator)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
