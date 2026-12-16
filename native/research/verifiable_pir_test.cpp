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

// Faithful re-implementation of the v1 (pre-2026-12-16) check, kept ONLY as a documented
// failing witness: C derived from PUBLIC data, entries forced odd, arithmetic mod 2^32.
bool legacy_v1_public_odd_check(const PirServerState& srv, const std::vector<std::uint32_t>& q,
                                const std::vector<std::uint32_t>& ans32) {
  constexpr std::size_t k = 16;
  Digest32 pub_seed = sha256_bytes("legacy-public-seed", 18);  // any server-known derivation
  auto C = expand_u32_matrix(pub_seed, "C", k * srv.rows);
  for (auto& v : C) v |= 1U;
  for (std::size_t m = 0; m < k; ++m) {
    std::uint32_t lhs = 0, rhs = 0;
    for (std::size_t r = 0; r < srv.rows; ++r) lhs += C[m * srv.rows + r] * ans32[r];
    for (std::size_t c = 0; c < srv.cols; ++c) {
      std::uint32_t v = 0;
      for (std::size_t r = 0; r < srv.rows; ++r) v += C[m * srv.rows + r] * srv.D[r * srv.cols + c];
      rhs += v * q[c];
    }
    if (lhs != rhs) return false;
  }
  return true;
}

std::vector<std::uint32_t> low32(const std::vector<std::uint64_t>& a) {
  std::vector<std::uint32_t> o(a.size());
  for (std::size_t i = 0; i < a.size(); ++i) o[i] = static_cast<std::uint32_t>(a[i]);
  return o;
}
}  // namespace

int main() {
  try {
    constexpr PirSecurityBoundary b{};
    expect(b.hides_query_index && b.detects_malicious_server_answer,
           "boundary: hides query index; detects malicious answers under A1-A3");
    expect(b.requires_trusted_noncolluding_publisher && !b.publicly_verifiable,
           "boundary: designated-verifier with trusted non-colluding publisher (NOT VeriSimplePIR)");
    expect(!b.provides_network_anonymity, "boundary: PIR does NOT provide network/timing anonymity");
    expect(!b.compatible_with_zero_hint_stateless_p2,
           "boundary: offline hint conflicts with zero-hint P1/P2 statelessness");
    expect(!b.claims_128bit_lwe_security_at_n128, "boundary: n_lwe=128 is NOT 128-bit LWE security");

    // 0. F_p (p = 2^61 - 1) arithmetic against an independent shift-and-add reference.
    {
      auto fp_mul_ref = [](std::uint64_t x, std::uint64_t y) noexcept -> std::uint64_t {
        std::uint64_t acc = 0;
        while (y > 0) {
          if (y & 1ULL) acc = fp_add(acc, x);
          x = fp_add(x, x);
          y >>= 1;
        }
        return acc;
      };
      const std::uint64_t edge[] = {0, 1, 2, kP - 1, kP - 2, (std::uint64_t{1} << 60), 0xFFFFFFFFULL};
      bool ok = true;
      for (auto x : edge)
        for (auto y : edge) {
          ok = ok && fp_mul(x, y) == fp_mul_ref(x, y) && fp_add(x, y) == (x + y) % kP;
        }
      std::array<Byte, 32> s{};
      s[0] = 7;
      auto rnd = expand_fp_matrix(s, 20000);
      for (std::size_t i = 0; i + 1 < rnd.size(); i += 2) {
        ok = ok && rnd[i] < kP && fp_mul(rnd[i], rnd[i + 1]) == fp_mul_ref(rnd[i], rnd[i + 1]);
      }
      expect(ok, "F_p mul/add match independent reference on edge + 10,000 random pairs");
    }

    auto auth_sk = sealed::crypto::SigningKey::generate();
    auto auth_vk = sealed::crypto::VerificationKey::import_raw(auth_sk.export_public());
    const Bytes alice{'a', 'l', 'i', 'c', 'e'};

    // 1. Honest round-trips + measurements (Release numbers are what we report).
    for (std::size_t n : {std::size_t{1000}, std::size_t{4000}, std::size_t{16000}}) {
      const std::uint64_t epoch = 7;
      auto srv = PirServerState::create(n, epoch);
      auto bundle = srv.preprocess_and_sign(auth_sk);
      auto ck = srv.issue_designated_check(auth_sk, alice, bundle);
      const std::size_t hint_bytes = bundle.H.size() * sizeof(std::uint32_t);
      const std::size_t check_bytes = ck.W.size() * sizeof(std::uint64_t) + ck.coeff_seed.size();
      auto cli = VerifiedHintClient::init(std::move(bundle), ck, auth_vk, epoch, alice);
      const std::size_t tr = srv.rows / 2, tc = srv.cols / 3;
      const std::uint8_t expected = srv.D[tr * srv.cols + tc];
      const int runs = (n >= 16000) ? 5 : 10;
      double q_us = 0, s_us = 0, v_us = 0;
      for (int r = 0; r < runs; ++r) {
        auto t0 = Clock::now();
        auto qs = cli.make_query(tr, tc);
        auto t1 = Clock::now();
        auto ans = srv.answer(qs.query_q);
        auto t2 = Clock::now();
        std::uint8_t got = 0;
        const bool ok = cli.verify_and_decrypt(qs, ans, got);
        auto t3 = Clock::now();
        if (!ok || got != expected) throw std::runtime_error("honest verifiable PIR round-trip failed");
        q_us += std::chrono::duration<double, std::micro>(t1 - t0).count();
        s_us += std::chrono::duration<double, std::micro>(t2 - t1).count();
        v_us += std::chrono::duration<double, std::micro>(t3 - t2).count();
      }
      const std::size_t db_bytes = n * kRecordBytes;
      const std::size_t online = srv.cols * sizeof(std::uint32_t) + srv.rows * sizeof(std::uint64_t);
      std::cout << std::fixed << std::setprecision(2) << "bench vpir2 n=" << n << " db=" << db_bytes
                << "B hint=" << hint_bytes << "B secret_check=" << check_bytes
                << "B hint_db_ratio=" << (double(hint_bytes + check_bytes) / double(db_bytes))
                << "x online_wire=" << online << "B query_us=" << q_us / runs
                << " server_us=" << s_us / runs << " verify_dec_us=" << v_us / runs << '\n';
    }
    {
      auto srv = PirServerState::create(1000, 9, 1024);
      auto bundle = srv.preprocess_and_sign(auth_sk);
      auto ck = srv.issue_designated_check(auth_sk, alice, bundle);
      const std::size_t hint_b = bundle.H.size() * sizeof(std::uint32_t);
      auto cli = VerifiedHintClient::init(std::move(bundle), ck, auth_vk, 9, alice);
      const std::size_t tr = srv.rows / 2, tc = srv.cols / 3;
      auto qs = cli.make_query(tr, tc);
      std::uint8_t got = 0;
      expect(cli.verify_and_decrypt(qs, srv.answer(qs.query_q), got) &&
                 got == srv.D[tr * srv.cols + tc],
             "n_lwe=1024 round-trip recovers exact byte");
      std::cout << "bench vpir2_n1024 n=1000 hint=" << hint_b << "B hint_db_ratio=" << std::fixed
                << std::setprecision(2) << (double(hint_b) / 64000.0) << "x\n";
    }

    // 2. Adversarial controls on n=1000 (rows=253, odd).
    auto srv = PirServerState::create(1000, 11);
    auto bundle = srv.preprocess_and_sign(auth_sk);
    auto ck = srv.issue_designated_check(auth_sk, alice, bundle);
    auto cli = VerifiedHintClient::init(bundle, ck, auth_vk, 11, alice);
    const std::size_t tr = srv.rows / 2, tc = srv.cols / 3;
    const std::uint8_t expected = srv.D[tr * srv.cols + tc];
    auto qs = cli.make_query(tr, tc);
    const auto honest = srv.answer(qs.query_q);
    std::uint8_t out = 0;
    expect(cli.verify_and_decrypt(qs, honest, out) && out == expected,
           "honest answer passes range + F_p check and recovers exact byte");

    // 2a. Documented v1 failing witness (negative control MUST still demonstrate the flaw).
    {
      auto forged = low32(honest);
      forged[tr] ^= 0x80000000U;
      forged[(tr + 1) % srv.rows] ^= 0x80000000U;
      expect(legacy_v1_public_odd_check(srv, qs.query_q, low32(honest)) &&
                 legacy_v1_public_odd_check(srv, qs.query_q, forged),
             "negative control: v1 public odd-C Z_{2^32} check ACCEPTS a two-row MSB forgery");
    }
    // 2b. Same forgery against v2 -> rejected.
    {
      auto bad = honest;
      bad[tr] ^= 0x80000000ULL;
      bad[(tr + 1) % srv.rows] ^= 0x80000000ULL;
      expect(!cli.verify_and_decrypt(qs, bad, out), "v2 rejects the two-row MSB forgery");
    }
    // 2c. Index-oblivious all-but-one MSB forgery (252/253 success against v1) -> 0 accepted.
    {
      std::size_t accepted = 0;
      for (std::size_t skip = 0; skip < srv.rows; ++skip) {
        auto bad = honest;
        for (std::size_t r = 0; r < srv.rows; ++r)
          if (r != skip) bad[r] ^= 0x80000000ULL;
        if (cli.verify_answer(qs, bad)) ++accepted;
      }
      expect(accepted == 0, "v2 rejects all 253 index-oblivious all-but-one MSB forgeries");
    }
    // 2d. Low-32-bit-preserving and modulus-aliasing errors.
    {
      auto bad = honest;
      bad[tr] += (std::uint64_t{1} << 32);
      expect(!cli.verify_answer(qs, bad), "v2 rejects +2^32 (low-32-bit-preserving) error");
      auto alias = honest;
      alias[tr] += kP;
      expect(!cli.verify_answer(qs, alias), "v2 rejects +p aliasing error via range check");
      auto big = honest;
      big[0] = answer_bound(srv.cols) + 1;
      expect(!cli.verify_answer(qs, big), "v2 rejects out-of-range answer (> B)");
    }
    // 2e. Single-bit, DB substitution and truncation.
    {
      auto bad = honest;
      bad[tr] ^= 1ULL;
      expect(!cli.verify_and_decrypt(qs, bad, out), "1-bit tamper on target row rejected");
      auto bad2 = honest;
      bad2[(tr + 7) % srv.rows] ^= 1ULL;
      expect(!cli.verify_and_decrypt(qs, bad2, out), "1-bit tamper on non-target row rejected");
      auto evil = srv;
      evil.D[tr * evil.cols + tc] ^= 0x01U;
      expect(!cli.verify_and_decrypt(qs, evil.answer(qs.query_q), out),
             "post-preprocessing DB cell substitution rejected");
      auto shrt = honest;
      shrt.pop_back();
      expect(!cli.verify_and_decrypt(qs, shrt, out), "truncated answer rejected");
    }
    // 2f. Randomized sparse in-range forgery campaign (evidence consistent with p^-2, not a proof).
    {
      std::size_t accepted = 0;
      std::array<std::uint8_t, 4096> rnd{};
      for (int t = 0; t < 2000; ++t) {
        if (t % 1000 == 0) csprng(rnd.data(), rnd.size());
        auto bad = honest;
        const std::size_t r0 = rnd[(2 * t) % rnd.size()] % srv.rows;
        const std::size_t r1 = rnd[(2 * t + 1) % rnd.size()] % srv.rows;
        bad[r0] += 1 + static_cast<std::uint64_t>(t);
        if (r1 != r0) bad[r1] -= std::min<std::uint64_t>(bad[r1], 3);
        if (cli.verify_answer(qs, bad)) ++accepted;
      }
      expect(accepted == 0, "2,000 random sparse in-range forgeries: 0 accepted");
    }
    // 2g. Manifest / envelope binding.
    {
      auto bb = bundle;
      bb.manifest.authority_sig[0] ^= 0x80U;
      expect(!VerifiedHintClient::verify_bundle(bb, auth_vk, 11), "forged manifest signature rejected");
      expect(!VerifiedHintClient::verify_bundle(bundle, auth_vk, 12), "stale-epoch manifest rejected");
      auto bh = bundle;
      bh.H[0] ^= 1U;
      expect(!VerifiedHintClient::verify_bundle(bh, auth_vk, 11), "tampered public hint H rejected");
      auto bw = ck;
      bw.W[0] = fp_add(bw.W[0], 1);
      expect(!VerifiedHintClient::verify_check(bw, bundle, auth_vk, alice),
             "tampered secret check matrix W rejected by publisher signature");
      auto bs = ck;
      bs.coeff_seed[0] ^= 1U;
      expect(!VerifiedHintClient::verify_check(bs, bundle, auth_vk, alice),
             "tampered coefficient seed rejected by publisher signature");
      const Bytes bob{'b', 'o', 'b'};
      expect(!VerifiedHintClient::verify_check(ck, bundle, auth_vk, bob),
             "check envelope issued to alice rejected for bob");
      auto other = PirServerState::create(1000, 11).preprocess_and_sign(auth_sk);
      other.H[1] ^= 1U;
      other.manifest.hint_digest = sha256_bytes(other.H.data(), other.H.size() * 4);
      expect(!VerifiedHintClient::verify_check(ck, other, auth_vk, alice),
             "check envelope bound to a different hint digest rejected");
      auto bp = ck;
      bp.W[0] = kP;
      expect(!VerifiedHintClient::verify_check(bp, bundle, auth_vk, alice),
             "non-canonical W entry (>= p) rejected");
      auto ck2 = srv.issue_designated_check(auth_sk, alice, bundle);
      expect(ck2.coeff_seed != ck.coeff_seed, "each issued envelope uses a fresh secret seed");
    }
    // 2h. CSPRNG queries: two queries for the same target differ.
    {
      auto q1 = cli.make_query(tr, tc);
      auto q2 = cli.make_query(tr, tc);
      expect(q1.query_q != q2.query_q && q1.secret_s != q2.secret_s,
             "LWE secret/query sampled fresh from CSPRNG per query");
    }

    std::cout << "PASS: research-verifiable-pir v2 (designated-verifier F_p check, v1 witness reproduced)\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "FATAL: " << ex.what() << '\n';
    return 1;
  }
}
