#include "verifiable_pir.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace sealed::research::vpir;
using Clock = std::chrono::steady_clock;

namespace {
void expect(bool ok, const char* msg) {
  if (!ok) throw std::runtime_error(std::string("verifiable-pir FAIL: ") + msg);
  std::cout << "ok " << msg << '\n';
}
}  // namespace

int main() {
  try {
    // 1. Explicit architectural boundary checks (honest P1/P2 conflict & non-anonymity).
    constexpr PirSecurityBoundary b{};
    expect(b.hides_query_index && b.detects_malicious_server_answer,
           "verifiable PIR hides query index and verifies server answers");
    expect(!b.provides_network_anonymity,
           "honesty boundary: PIR does NOT provide network/timing anonymity");
    expect(!b.compatible_with_zero_hint_stateless_p2,
           "honesty boundary: offline hint conflicts with zero-hint P1/P2 statelessness");
    expect(!b.claims_128bit_soundness_at_n128_z2_32,
           "honesty boundary: n_lwe=128 + Z_{2^32} check is NOT 128-bit concrete security/soundness");

    auto auth_sk = sealed::crypto::SigningKey::generate();
    auto auth_vk = sealed::crypto::VerificationKey::import_raw(auth_sk.export_public());

    // 2. Benchmark & verify across 1,000 / 4,000 / 16,000 64-byte records.
    for (std::size_t n : {std::size_t{1000}, std::size_t{4000}, std::size_t{16000}}) {
      const std::uint64_t epoch = 7;
      auto srv = PirServerState::create(n, epoch);
      auto bundle = srv.preprocess_and_sign(auth_sk);
      auto cli = VerifiedHintClient::init(bundle, auth_vk, epoch);

      const std::size_t tr = srv.rows / 2;
      const std::size_t tc = srv.cols / 3;
      const std::uint8_t expected = srv.D[tr * srv.cols + tc];

      const int runs = (n >= 16000) ? 5 : 10;
      double q_us = 0.0, s_us = 0.0, v_us = 0.0;
      for (int r = 0; r < runs; ++r) {
        auto t0 = Clock::now();
        auto qs = cli.make_query(tr, tc, 0x1000ULL + static_cast<std::uint64_t>(r));
        auto t1 = Clock::now();
        auto ans = srv.answer(qs.query_q);
        auto t2 = Clock::now();
        std::uint8_t got = 0;
        const bool ok = cli.verify_and_decrypt(qs, ans, got);
        auto t3 = Clock::now();
        if (!ok || got != expected) {
          throw std::runtime_error("honest verifiable PIR round-trip failed");
        }
        q_us += std::chrono::duration<double, std::micro>(t1 - t0).count();
        s_us += std::chrono::duration<double, std::micro>(t2 - t1).count();
        v_us += std::chrono::duration<double, std::micro>(t3 - t2).count();
      }
      const std::size_t db_bytes = n * kRecordBytes;
      const std::size_t hint_bytes = bundle.H.size() * sizeof(std::uint32_t);
      const std::size_t check_bytes = bundle.V.size() * sizeof(std::uint32_t);
      const std::size_t online_bytes = (srv.cols + srv.rows) * sizeof(std::uint32_t);
      const double ratio = static_cast<double>(hint_bytes + check_bytes) / static_cast<double>(db_bytes);

      std::cout << std::fixed << std::setprecision(2)
                << "bench vpir n=" << n << " db=" << db_bytes << "B"
                << " hint=" << hint_bytes << "B check=" << check_bytes << "B"
                << " hint_db_ratio=" << ratio << "x"
                << " online_wire=" << online_bytes << "B"
                << " query_us=" << (q_us / runs)
                << " server_us=" << (s_us / runs)
                << " verify_dec_us=" << (v_us / runs) << '\n';
    }

    // 2b. Concrete LWE dimension n_lwe=1024 single-shot cost measurement on n=1,000 records
    //     to quantify true P1/P2 stateless hint burden at realistic SimplePIR LWE dimension.
    {
      auto srv1024 = PirServerState::create(1000, 9, 1024);
      auto b1024 = srv1024.preprocess_and_sign(auth_sk);
      auto c1024 = VerifiedHintClient::init(b1024, auth_vk, 9);
      const std::size_t tr = srv1024.rows / 2;
      const std::size_t tc = srv1024.cols / 3;
      auto t0 = Clock::now();
      auto qs = c1024.make_query(tr, tc, 0x55AA55AAULL);
      auto t1 = Clock::now();
      auto ans = srv1024.answer(qs.query_q);
      auto t2 = Clock::now();
      std::uint8_t got = 0;
      const bool ok = c1024.verify_and_decrypt(qs, ans, got);
      auto t3 = Clock::now();
      expect(ok && got == srv1024.D[tr * srv1024.cols + tc],
             "concrete n_lwe=1024 SimplePIR round-trip verified exact byte recovery");
      const std::size_t hint_b = b1024.H.size() * sizeof(std::uint32_t);
      const std::size_t check_b = b1024.V.size() * sizeof(std::uint32_t);
      std::cout << std::fixed << std::setprecision(2)
                << "bench vpir_n1024 n=1000 db=64000B hint=" << hint_b << "B check=" << check_b
                << "B hint_db_ratio="
                << (static_cast<double>(hint_b + check_b) / 64000.0) << "x"
                << " query_us=" << std::chrono::duration<double, std::micro>(t1 - t0).count()
                << " server_us=" << std::chrono::duration<double, std::micro>(t2 - t1).count()
                << " verify_dec_us=" << std::chrono::duration<double, std::micro>(t3 - t2).count()
                << '\n';
    }

    // 3. Adversarial negative controls on n=1000 database (ALL MUST FAIL CLOSED).
    auto srv = PirServerState::create(1000, 11);
    auto bundle = srv.preprocess_and_sign(auth_sk);
    auto cli = VerifiedHintClient::init(bundle, auth_vk, 11);
    const std::size_t tr = srv.rows / 2;
    const std::size_t tc = srv.cols / 3;
    auto qs = cli.make_query(tr, tc, 0xCAFEBABEULL);
    auto honest_ans = srv.answer(qs.query_q);
    std::uint8_t out_byte = 0;
    expect(cli.verify_and_decrypt(qs, honest_ans, out_byte) &&
               out_byte == srv.D[tr * srv.cols + tc],
           "honest answer passes linear check and recovers exact byte");

    // 3a. 1-bit flip in target row of server answer -> REJECTED.
    {
      auto bad = honest_ans;
      bad[tr] ^= 1U;
      expect(!cli.verify_and_decrypt(qs, bad, out_byte),
             "1-bit tamper on target answer row detected and rejected");
    }

    // 3b. 1-bit flip in NON-target row & MSB zero-divisor flip (0x80000000) -> REJECTED!
    {
      auto bad = honest_ans;
      bad[(tr + 7) % srv.rows] ^= 1U;
      expect(!cli.verify_and_decrypt(qs, bad, out_byte),
             "1-bit tamper on non-target answer row detected and rejected");
      auto bad_msb = honest_ans;
      bad_msb[(tr + 11) % srv.rows] ^= 0x80000000U;
      expect(!cli.verify_and_decrypt(qs, bad_msb, out_byte),
             "MSB-only (0x80000000) Z_{2^32} zero-divisor tamper rejected via odd-unit check matrix");
    }

    // 3c. Malicious server silently alters a DB cell after hint preprocessing -> REJECTED!
    {
      auto evil_srv = srv;
      evil_srv.D[tr * evil_srv.cols + tc] ^= 0x01U;
      auto evil_ans = evil_srv.answer(qs.query_q);
      expect(!cli.verify_and_decrypt(qs, evil_ans, out_byte),
             "post-preprocessing DB cell substitution detected and rejected");
    }

    // 3d. Tampered authority ML-DSA-65 manifest signature -> REJECTED!
    {
      auto bad_bundle = bundle;
      bad_bundle.manifest.authority_sig[0] ^= 0x80U;
      expect(!VerifiedHintClient::verify_bundle(bad_bundle, auth_vk, 11),
             "forged ML-DSA-65 hint manifest signature rejected");
    }

    // 3e. Stale epoch hint presented for newer epoch 12 -> REJECTED!
    {
      expect(!VerifiedHintClient::verify_bundle(bundle, auth_vk, 12),
             "stale-epoch hint bundle rejected against epoch 12");
    }

    // 3f. Tampered check matrix V bytes without re-signing -> REJECTED!
    {
      auto bad_bundle = bundle;
      bad_bundle.V[0] ^= 1U;
      expect(!VerifiedHintClient::verify_bundle(bad_bundle, auth_vk, 11),
             "tampered check matrix V rejected by digest check");
    }

    // 3g. Truncated answer vector -> REJECTED!
    {
      auto short_ans = honest_ans;
      short_ans.pop_back();
      expect(!cli.verify_and_decrypt(qs, short_ans, out_byte),
             "truncated server answer vector rejected fail-closed");
    }

    std::cout << "PASS: research-verifiable-pir (LWE round-trip + VeriSimplePIR checks + tamper controls)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
