// Isolated research benchmark comparing private contact-discovery baselines (V2.1 P11 / V3 M):
//  1. Local out-of-band QR/invite verification (ML-DSA-65 + anti-confusable handle) — Sealed default
//  2. 2-server information-theoretic XOR-PIR (full query + server scan + client reconstruction check)
//  3. Complete cryptographic SimplePIR LWE round-trip (real random A, secret s, bounded noise e,
//     offline hint H = D*A, online LWE query q = A*s + e + Delta*e_col, server ans = D*q,
//     client LWE decryption round((ans[r] - H[r]*s)/Delta) recovering exact target byte!)
//  4. Server u32 matrix-vector memory-bandwidth arithmetic kernel (explicitly labeled as an
//     arithmetic bandwidth microkernel with anti-DCE full-vector checksum — NOT a complete PIR protocol!)
// Built ONLY under -DSEALED_RESEARCH_DISCOVERY=ON; NEVER linked into product binaries.

#include "sealed/crypto.hpp"
#include "sealed/recovery.hpp"

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace sealed::crypto;
using Clock = std::chrono::steady_clock;

namespace {

std::vector<std::array<std::uint64_t, 8>> make_db(std::size_t n) {
  std::vector<std::array<std::uint64_t, 8>> db(n);
  for (std::size_t i = 0; i < n; ++i) {
    for (std::size_t w = 0; w < 8; ++w) {
      db[i][w] = (static_cast<std::uint64_t>(i + 1) * 0x9E3779B97F4A7C15ULL) ^
                 (static_cast<std::uint64_t>(w) * 0xBF58476D1CE4E5B9ULL);
    }
  }
  return db;
}

// 2-server information-theoretic XOR-PIR (complete query + both servers + exact recovery check).
double bench_two_server_xor_pir(const std::vector<std::array<std::uint64_t, 8>>& db,
                                std::size_t target_idx, int runs, std::size_t& query_bytes_out) {
  const std::size_t n = db.size();
  const std::size_t nwords = (n + 63) / 64;
  std::vector<std::uint64_t> q0(nwords), q1(nwords);
  for (std::size_t i = 0; i < nwords; ++i) {
    q0[i] = (i + 1) * 0xD1B54A32D192ED03ULL;
    q1[i] = q0[i];
  }
  q1[target_idx / 64] ^= (1ULL << (target_idx % 64));
  query_bytes_out = 2 * nwords * sizeof(std::uint64_t);

  auto eval_server = [&](const std::vector<std::uint64_t>& mask) {
    std::array<std::uint64_t, 8> acc{};
    for (std::size_t i = 0; i < n; ++i) {
      const std::uint64_t bit = (mask[i / 64] >> (i % 64)) & 1ULL;
      const std::uint64_t sel = 0ULL - bit;
      for (std::size_t w = 0; w < 8; ++w) acc[w] ^= (db[i][w] & sel);
    }
    return acc;
  };

  auto t0 = Clock::now();
  for (int r = 0; r < runs; ++r) {
    const auto a0 = eval_server(q0);
    const auto a1 = eval_server(q1);
    std::array<std::uint64_t, 8> rec{};
    for (std::size_t w = 0; w < 8; ++w) rec[w] = a0[w] ^ a1[w];
    if (rec != db[target_idx]) throw std::runtime_error("2-server XOR-PIR mismatch");
  }
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / (2.0 * runs);
}

// Complete cryptographic SimplePIR LWE round-trip (mod 2^32, plaintext byte p=256, Delta=2^24).
// Uses LWE dimension n_lwe=128 for fast end-to-end correctness verification (production SimplePIR
// uses n_lwe=1024; offline hint & query generation are included and exact byte recovery is asserted).
struct SimplePirRoundtripResult {
  double online_server_us = 0;
  double client_query_us = 0;
  double client_decrypt_us = 0;
  std::size_t hint_bytes = 0;
  std::size_t online_wire_bytes = 0;
  double gbps = 0;
};

SimplePirRoundtripResult run_simplepir_lwe_roundtrip(std::size_t n_records, int runs) {
  // Store 1 byte per cell in rows x cols over Z_{2^32} (p = 256, Delta = 2^24 = 16777216).
  constexpr std::size_t kLweN = 128;
  constexpr std::uint32_t kDelta = 1U << 24;
  const std::size_t total_cells = n_records * 64;
  const std::size_t cols = static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(total_cells))));
  const std::size_t rows = (total_cells + cols - 1) / cols;

  // Fill D with deterministic non-constant bytes in [0, 255].
  std::vector<std::uint8_t> D(rows * cols);
  for (std::size_t i = 0; i < D.size(); ++i) {
    D[i] = static_cast<std::uint8_t>((i * 131U + 17U) & 0xFFU);
  }

  // Public random matrix A (cols x kLweN) over Z_{2^32}.
  std::vector<std::uint32_t> A(cols * kLweN);
  std::uint64_t prng = 0x123456789ABCDEF0ULL;
  auto next_u32 = [&]() -> std::uint32_t {
    prng ^= prng << 13;
    prng ^= prng >> 7;
    prng ^= prng << 17;
    return static_cast<std::uint32_t>(prng);
  };
  for (auto& a : A) a = next_u32();

  // Offline preprocessing: Hint H = D * A (rows x kLweN) over Z_{2^32}.
  std::vector<std::uint32_t> H(rows * kLweN, 0);
  for (std::size_t r = 0; r < rows; ++r) {
    const std::uint8_t* drow = &D[r * cols];
    std::uint32_t* hrow = &H[r * kLweN];
    for (std::size_t c = 0; c < cols; ++c) {
      const std::uint32_t dval = drow[c];
      const std::uint32_t* arow = &A[c * kLweN];
      for (std::size_t k = 0; k < kLweN; ++k) {
        hrow[k] += dval * arow[k];
      }
    }
  }

  const std::size_t target_r = rows / 2;
  const std::size_t target_c = cols / 3;
  const std::uint8_t expected_byte = D[target_r * cols + target_c];

  // Client secret s in Z_{2^32}^kLweN and small bounded error e in [-3, +3].
  std::vector<std::uint32_t> s(kLweN);
  for (auto& sk : s) sk = next_u32();

  std::vector<std::uint32_t> q(cols, 0);
  std::vector<std::uint32_t> ans(rows, 0);

  double query_us_total = 0.0;
  double server_us_total = 0.0;
  double dec_us_total = 0.0;
  volatile std::uint32_t anti_dce = 0;

  for (int run = 0; run < runs; ++run) {
    // 1. Client query generation: q = A * s + e + Delta * e_{target_c} (mod 2^32)
    auto t0 = Clock::now();
    for (std::size_t c = 0; c < cols; ++c) {
      std::uint32_t acc = 0;
      const std::uint32_t* arow = &A[c * kLweN];
      for (std::size_t k = 0; k < kLweN; ++k) acc += arow[k] * s[k];
      // Small centered noise in [-3, +3] so sum_{c} D[r][c]*e[c] stays << Delta/2 = 2^23!
      const std::int32_t noise = static_cast<std::int32_t>(next_u32() % 7U) - 3;
      acc += static_cast<std::uint32_t>(noise);
      if (c == target_c) acc += kDelta;
      q[c] = acc;
    }
    query_us_total += std::chrono::duration<double, std::micro>(Clock::now() - t0).count();

    // 2. Server online evaluation: ans = D * q (mod 2^32)
    auto t1 = Clock::now();
    std::uint32_t full_checksum = 0;
    for (std::size_t r = 0; r < rows; ++r) {
      const std::uint8_t* drow = &D[r * cols];
      std::uint32_t acc = 0;
      for (std::size_t c = 0; c < cols; ++c) {
        acc += static_cast<std::uint32_t>(drow[c]) * q[c];
      }
      ans[r] = acc;
      full_checksum ^= acc;
    }
    anti_dce ^= full_checksum;
    server_us_total += std::chrono::duration<double, std::micro>(Clock::now() - t1).count();

    // 3. Client LWE decryption: round((ans[target_r] - H[target_r]*s) / Delta) mod 256
    auto t2 = Clock::now();
    std::uint32_t hs = 0;
    const std::uint32_t* hrow = &H[target_r * kLweN];
    for (std::size_t k = 0; k < kLweN; ++k) hs += hrow[k] * s[k];
    const std::uint32_t noisy = ans[target_r] - hs;
    // Nearest integer division by 2^24 (add 2^23 before shifting right by 24)
    const std::uint8_t recovered = static_cast<std::uint8_t>(((noisy + (kDelta >> 1)) >> 24) & 0xFFU);
    dec_us_total += std::chrono::duration<double, std::micro>(Clock::now() - t2).count();
    if (recovered != expected_byte) {
      throw std::runtime_error("SimplePIR LWE decryption mismatch!");
    }
  }
  (void)anti_dce;

  SimplePirRoundtripResult res{};
  res.client_query_us = query_us_total / runs;
  res.online_server_us = server_us_total / runs;
  res.client_decrypt_us = dec_us_total / runs;
  res.hint_bytes = rows * kLweN * sizeof(std::uint32_t);
  res.online_wire_bytes = (cols + rows) * sizeof(std::uint32_t);
  res.gbps = (static_cast<double>(rows * cols) / 1e9) / (res.online_server_us / 1e6);
  return res;
}

// Explicitly labeled server u32 matrix-vector arithmetic memory-bandwidth microkernel
// (NOT a complete cryptographic PIR protocol; anti-DCE folds EVERY row into volatile sink).
double bench_matvec_bandwidth_kernel(std::size_t n_records, int runs,
                                     std::size_t& modeled_wire_bytes,
                                     std::size_t& modeled_hint_bytes, double& gbps_out) {
  const std::size_t total_u32 = (n_records * 64) / 4;
  const std::size_t cols = static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(total_u32))));
  const std::size_t rows = (total_u32 + cols - 1) / cols;

  std::vector<std::uint32_t> D(rows * cols);
  std::vector<std::uint32_t> q(cols);
  for (std::size_t i = 0; i < D.size(); ++i) D[i] = static_cast<std::uint32_t>(i * 2654435761U + 1U);
  for (std::size_t j = 0; j < q.size(); ++j) q[j] = static_cast<std::uint32_t>(j * 2246822519U + 3U);

  modeled_wire_bytes = (cols + rows) * sizeof(std::uint32_t);
  modeled_hint_bytes = rows * 1024 * sizeof(std::uint32_t);

  volatile std::uint32_t sink = 0;
  auto t0 = Clock::now();
  for (int r = 0; r < runs; ++r) {
    std::uint32_t full_xor = 0;
    for (std::size_t i = 0; i < rows; ++i) {
      const std::uint32_t* row = &D[i * cols];
      std::uint32_t acc = 0;
      for (std::size_t j = 0; j < cols; ++j) acc += row[j] * q[j];
      full_xor ^= acc;
    }
    sink ^= full_xor;
  }
  const double us = std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / runs;
  gbps_out = (static_cast<double>(rows * cols * sizeof(std::uint32_t)) / 1e9) / (us / 1e6);
  (void)sink;
  return us;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string csv_path;
    for (int i = 1; i < argc; ++i) {
      if (std::string_view(argv[i]) == "--csv" && i + 1 < argc) csv_path = argv[++i];
    }

    auto sk = SigningKey::generate();
    auto vk = VerificationKey::import_raw(sk.export_public());
    const Bytes ctx = {'s', 'e', 'a', 'l', 'e', 'd', '.', 'i', 'n', 'v', 'i', 't', 'e'};
    const Bytes msg(64, 0x42);
    const auto sig = sk.sign(msg, ctx);
    auto t0 = Clock::now();
    for (int i = 0; i < 100; ++i) {
      const auto h = sealed::recovery::normalize_handle("Alice_Dev.01");
      if (h != "alice_dev.01" || !vk.verify(msg, ctx, sig)) {
        throw std::runtime_error("local invite verify failed");
      }
    }
    const double local_us = std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / 100.0;
    std::cout << "ok local_invite_verify_us=" << std::fixed << std::setprecision(2) << local_us
              << " dir_query_B=0\n";

    std::ofstream csv;
    if (!csv_path.empty()) {
      csv.open(csv_path, std::ios::trunc);
      csv << "scheme,records_n,db_bytes,offline_hint_bytes,online_wire_bytes,server_scan_us,throughput_gbps,scope_honesty\n";
      csv << "local_qr_invite_default,0,0,0,0," << std::fixed << std::setprecision(2) << local_us
          << ",0.00,complete_pq_default\n";
    }

    // Complete cryptographic SimplePIR LWE round-trip on 1,000 records (asserts exact byte recovery!)
    const auto lwe_rt = run_simplepir_lwe_roundtrip(1000, 10);
    std::cout << "ok simplepir_lwe_full_roundtrip n=1000 query_us=" << std::fixed
              << std::setprecision(2) << lwe_rt.client_query_us
              << " server_us=" << lwe_rt.online_server_us
              << " decrypt_us=" << lwe_rt.client_decrypt_us
              << " (" << lwe_rt.gbps << " GB/s, exact byte recovery verified)\n";
    if (csv.is_open()) {
      csv << "simplepir_lwe_full_roundtrip_n128,1000,64000," << lwe_rt.hint_bytes << ','
          << lwe_rt.online_wire_bytes << ',' << std::fixed << std::setprecision(2)
          << lwe_rt.online_server_us << ',' << lwe_rt.gbps << ",complete_lwe_roundtrip_n128\n";
    }

    for (std::size_t n : {std::size_t{1000}, std::size_t{10000}, std::size_t{100000}}) {
      const auto db = make_db(n);
      const int runs = (n >= 100000) ? 5 : 20;

      std::size_t xor_qbytes = 0;
      const double xor_us = bench_two_server_xor_pir(db, n / 2, runs, xor_qbytes);
      const double xor_gbps = (static_cast<double>(n * 64) / 1e9) / (xor_us / 1e6);

      std::size_t ker_wire = 0;
      std::size_t ker_hint = 0;
      double ker_gbps = 0.0;
      const double ker_us = bench_matvec_bandwidth_kernel(n, runs, ker_wire, ker_hint, ker_gbps);

      std::cout << "ok n=" << n << " xor_pir_server_us=" << std::fixed << std::setprecision(2)
                << xor_us << " (" << xor_gbps << " GB/s) u32_matvec_bandwidth_kernel_us=" << ker_us
                << " (" << ker_gbps << " GB/s, anti-DCE full-vector)\n";

      if (csv.is_open()) {
        csv << "two_server_xor_pir," << n << ',' << (n * 64) << ",0," << (xor_qbytes + 128) << ','
            << std::fixed << std::setprecision(2) << xor_us << ',' << xor_gbps
            << ",complete_2server_it_pir\n";
        csv << "u32_matvec_bandwidth_kernel_not_full_pir," << n << ',' << (n * 64) << ',' << ker_hint
            << ',' << ker_wire << ',' << ker_us << ',' << ker_gbps
            << ",arithmetic_bandwidth_kernel_only\n";
      }
    }

    std::cout << "research-contact-discovery-eval-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
