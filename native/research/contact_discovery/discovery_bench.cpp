// Isolated research benchmark comparing private contact-discovery baselines (V2.1 P11):
//  1. Local out-of-band QR/invite verification (ML-DSA-65 + anti-confusable handle)
//  2. 2-server information-theoretic XOR-PIR scan (1k / 10k / 100k x 64-byte records)
//  3. Single-server SimplePIR-style LWE u32 matrix-vector database scan (1k / 10k / 100k records)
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

// Deterministic synthetic 64-byte directory records (e.g., 32 B account_id + 32 B anchor digest).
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

// 2-server information-theoretic XOR-PIR: client sends random bitmask q0 to Server 0 and
// q1 = q0 ^ e_target to Server 1; neither server learns target index unless they collude.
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
      const std::uint64_t sel = 0ULL - bit;  // constant-time mask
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
  // Per-server scan time = total / (2 * runs)
  return std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / (2.0 * runs);
}

// Single-server SimplePIR-style LWE u32 matrix-vector database scan kernel:
// represents N x 64-byte DB as sqrt_rows x sqrt_cols uint32_t matrix and measures the exact
// server-side online answer computation ans = D * q (mod 2^32), which dominates SimplePIR CPU.
double bench_simplepir_scan(std::size_t n_records, int runs, std::size_t& query_bytes_out,
                            std::size_t& hint_bytes_out, double& gbps_out) {
  const std::size_t total_bytes = n_records * 64;
  const std::size_t total_u32 = total_bytes / 4;
  const std::size_t cols = static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(total_u32))));
  const std::size_t rows = (total_u32 + cols - 1) / cols;

  std::vector<std::uint32_t> D(rows * cols, 0x13579BDFU);
  std::vector<std::uint32_t> q(cols, 0x2468ACE1U);
  std::vector<std::uint32_t> ans(rows, 0);

  // SimplePIR LWE dimension n_lwe = 1024 (128-bit PQ security over mod 2^32):
  // online query = cols * 4 B, answer = rows * 4 B, offline hint = rows * 1024 * 4 B.
  query_bytes_out = (cols + rows) * sizeof(std::uint32_t);
  hint_bytes_out = rows * 1024 * sizeof(std::uint32_t);

  volatile std::uint32_t sink = 0;
  auto t0 = Clock::now();
  for (int r = 0; r < runs; ++r) {
    for (std::size_t i = 0; i < rows; ++i) {
      const std::uint32_t* row = &D[i * cols];
      std::uint32_t acc = 0;
      for (std::size_t j = 0; j < cols; ++j) {
        acc += row[j] * q[j];
      }
      ans[i] = acc;
    }
    sink ^= ans[0];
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

    // 1. Local out-of-band invite verification (Sealed default): normalize handle + ML-DSA-65 verify.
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
      csv << "scheme,records_n,db_bytes,offline_hint_bytes,online_wire_bytes,server_scan_us,throughput_gbps,pq_secure\n";
      csv << "local_qr_invite_default,0,0,0,0," << std::fixed << std::setprecision(2) << local_us
          << ",0.00,yes\n";
    }

    for (std::size_t n : {std::size_t{1000}, std::size_t{10000}, std::size_t{100000}}) {
      const auto db = make_db(n);
      const int runs = (n >= 100000) ? 5 : 20;

      std::size_t xor_qbytes = 0;
      const double xor_us = bench_two_server_xor_pir(db, n / 2, runs, xor_qbytes);
      const double xor_gbps = (static_cast<double>(n * 64) / 1e9) / (xor_us / 1e6);

      std::size_t spir_wire = 0;
      std::size_t spir_hint = 0;
      double spir_gbps = 0.0;
      const double spir_us = bench_simplepir_scan(n, runs, spir_wire, spir_hint, spir_gbps);

      std::cout << "ok n=" << n << " xor_pir_server_us=" << std::fixed << std::setprecision(2)
                << xor_us << " (" << xor_gbps << " GB/s) simplepir_scan_us=" << spir_us << " ("
                << spir_gbps << " GB/s, hint_KiB=" << (spir_hint / 1024)
                << ", online_B=" << spir_wire << ")\n";

      if (csv.is_open()) {
        csv << "two_server_xor_pir," << n << ',' << (n * 64) << ",0," << (xor_qbytes + 128) << ','
            << std::fixed << std::setprecision(2) << xor_us << ',' << xor_gbps << ",yes_noncolluding\n";
        csv << "single_server_simplepir_lwe," << n << ',' << (n * 64) << ',' << spir_hint << ','
            << spir_wire << ',' << spir_us << ',' << spir_gbps << ",yes_lwe\n";
      }
    }

    std::cout << "research-contact-discovery-eval-ok\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
