#pragma once

// Isolated Research Module (RES-PIR): Experimental Verifiable SimplePIR Harness
//
// HONESTY & ARCHITECTURAL BOUNDARY:
//   - Toy functional/negative harness at n_lwe=128 (NOT 128-bit concrete LWE security;
//     concrete SimplePIR requires n_lwe >= 1024 validated with lattice-estimator).
//   - Linear integrity check `C * ans == (C * D) * q (mod 2^32)` across `k_check = 16`
//     rows with odd multipliers C_{m,r} in Z_{2^32}^* (units mod 2^32) so ANY single-row
//     non-zero error — including an MSB-only flip 0x80000000 — is ALWAYS non-zero mod 2^32.
//   - Soundness honesty:
//       * Over Z_{2^32}, correlated multi-row adversarial tampering using zero-divisors
//         (multiples of 2^31) still has per-row cancellation probability <= 1/2, i.e.,
//         at most 2^{-16} across 16 rows — NOT 128-bit VeriSimplePIR SIS soundness!
//       * Do NOT treat 16 check rows over Z_{2^32} as a complete VeriSimplePIR proof.
//       * Offline client hint scales as O(sqrt(N) * n_lwe), conflicting with P1/P2
//         zero-persistence statelessness unless re-fetched ephemerally (compare PivotPIR
//         ePrint 2026/3302 for double-stateless PIR vs ePrint 2026/2804 for active vPIR).
//       * PIR hides the queried index ONLY — NOT network/timing anonymity.

#include "sealed/crypto.hpp"

#include <openssl/sha.h>

#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace sealed::research::vpir {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

inline constexpr std::size_t kDefaultLweN = 128;
inline constexpr std::size_t kCheckRows = 16;
inline constexpr std::uint32_t kDelta = 1U << 24;
inline constexpr std::size_t kRecordBytes = 64;

struct PirSecurityBoundary {
  bool hides_query_index = true;
  bool detects_malicious_server_answer = true;
  bool provides_network_anonymity = false;
  bool compatible_with_zero_hint_stateless_p2 = false;
  bool claims_128bit_soundness_at_n128_z2_32 = false;
};

struct Digest32 {
  std::array<Byte, 32> bytes{};
  bool operator==(const Digest32& o) const noexcept = default;
};

inline Digest32 sha256_bytes(const void* data, std::size_t len) {
  Digest32 out{};
  SHA256(static_cast<const unsigned char*>(data), len, out.bytes.data());
  return out;
}

inline void append_u64_le(Bytes& dst, std::uint64_t v) {
  for (int i = 0; i < 8; ++i) dst.push_back(static_cast<Byte>((v >> (8 * i)) & 0xFFU));
}

// Deterministic matrix expansion from 32-byte seed using SHA-256 counter mode.
inline std::vector<std::uint32_t> expand_u32_matrix(const Digest32& seed, const char* tag,
                                                    std::size_t count) {
  std::vector<std::uint32_t> out(count);
  const std::size_t tag_len = std::strlen(tag);
  std::size_t produced = 0;
  std::uint64_t ctr = 0;
  Bytes in;
  in.resize(tag_len + 32 + 8);
  std::memcpy(in.data(), tag, tag_len);
  std::memcpy(in.data() + tag_len, seed.bytes.data(), 32);

  while (produced < count) {
    for (int i = 0; i < 8; ++i) {
      in[tag_len + 32 + static_cast<std::size_t>(i)] =
          static_cast<Byte>((ctr >> (8 * i)) & 0xFFU);
    }
    const auto blk = sha256_bytes(in.data(), in.size());
    for (std::size_t w = 0; w < 8 && produced < count; ++w) {
      std::uint32_t val = 0;
      std::memcpy(&val, blk.bytes.data() + w * 4, 4);
      out[produced++] = val;
    }
    ++ctr;
  }
  return out;
}

struct SignedHintManifest {
  std::uint64_t epoch = 0;
  std::size_t n_records = 0;
  std::size_t rows = 0;
  std::size_t cols = 0;
  std::size_t lwe_n = kDefaultLweN;
  std::size_t check_rows = kCheckRows;
  Digest32 seed_A{};
  Digest32 hint_digest{};
  Digest32 check_digest{};
  crypto::Signature authority_sig{};
};

inline Bytes manifest_signing_body(const SignedHintManifest& m) {
  Bytes b;
  const char* magic = "SVPIR1";
  b.insert(b.end(), reinterpret_cast<const Byte*>(magic),
           reinterpret_cast<const Byte*>(magic) + 6);
  append_u64_le(b, m.epoch);
  append_u64_le(b, m.n_records);
  append_u64_le(b, m.rows);
  append_u64_le(b, m.cols);
  append_u64_le(b, m.lwe_n);
  append_u64_le(b, m.check_rows);
  b.insert(b.end(), m.seed_A.bytes.begin(), m.seed_A.bytes.end());
  b.insert(b.end(), m.hint_digest.bytes.begin(), m.hint_digest.bytes.end());
  b.insert(b.end(), m.check_digest.bytes.begin(), m.check_digest.bytes.end());
  return b;
}

inline Digest32 derive_check_seed(std::uint64_t epoch, const Digest32& hint_digest) {
  Bytes b;
  const char* ctx = "sealed.verisimplepir.check.v1";
  b.insert(b.end(), reinterpret_cast<const Byte*>(ctx),
           reinterpret_cast<const Byte*>(ctx) + std::strlen(ctx));
  append_u64_le(b, epoch);
  b.insert(b.end(), hint_digest.bytes.begin(), hint_digest.bytes.end());
  return sha256_bytes(b.data(), b.size());
}

struct ClientHintBundle {
  SignedHintManifest manifest;
  std::vector<std::uint32_t> H;  // rows x lwe_n
  std::vector<std::uint32_t> V;  // check_rows x cols (V = C * D mod 2^32)

  std::size_t total_client_hint_bytes() const noexcept {
    return (H.size() + V.size()) * sizeof(std::uint32_t) + manifest.authority_sig.size() + 144;
  }
};

struct PirServerState {
  std::uint64_t epoch = 0;
  std::size_t n_records = 0;
  std::size_t rows = 0;
  std::size_t cols = 0;
  std::size_t lwe_n = kDefaultLweN;
  std::vector<std::uint8_t> D;  // rows x cols
  Digest32 seed_A{};

  static PirServerState create(std::size_t n_records_in, std::uint64_t epoch_in,
                               std::size_t lwe_n_in = kDefaultLweN) {
    PirServerState s;
    s.epoch = epoch_in;
    s.n_records = n_records_in;
    s.lwe_n = lwe_n_in;
    const std::size_t total_cells = n_records_in * kRecordBytes;
    s.cols = static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(total_cells))));
    s.rows = (total_cells + s.cols - 1) / s.cols;
    s.D.resize(s.rows * s.cols);
    for (std::size_t i = 0; i < s.D.size(); ++i) {
      s.D[i] = static_cast<std::uint8_t>(((i * 131U) ^ (epoch_in * 17U) ^ 0x5AU) & 0xFFU);
    }
    Bytes seed_in;
    append_u64_le(seed_in, epoch_in);
    append_u64_le(seed_in, n_records_in);
    s.seed_A = sha256_bytes(seed_in.data(), seed_in.size());
    return s;
  }

  ClientHintBundle preprocess_and_sign(const crypto::SigningKey& authority_sk) const {
    const auto A = expand_u32_matrix(seed_A, "A", cols * lwe_n);
    std::vector<std::uint32_t> H(rows * lwe_n, 0);
    for (std::size_t r = 0; r < rows; ++r) {
      const std::uint8_t* drow = &D[r * cols];
      std::uint32_t* hrow = &H[r * lwe_n];
      for (std::size_t c = 0; c < cols; ++c) {
        const std::uint32_t dv = drow[c];
        const std::uint32_t* arow = &A[c * lwe_n];
        for (std::size_t k = 0; k < lwe_n; ++k) {
          hrow[k] += dv * arow[k];
        }
      }
    }
    const auto h_dig = sha256_bytes(H.data(), H.size() * sizeof(std::uint32_t));
    const auto c_seed = derive_check_seed(epoch, h_dig);
    // Force odd multipliers (units in Z_{2^32}^*) so no single-row error (including 0x80000000)
    // can annihilate C[m][r] modulo 2^32.
    auto C = expand_u32_matrix(c_seed, "C", kCheckRows * rows);
    for (auto& v : C) v |= 1U;

    // Precompute V = C * D (kCheckRows x cols) over Z_{2^32}.
    std::vector<std::uint32_t> V(kCheckRows * cols, 0);
    for (std::size_t m = 0; m < kCheckRows; ++m) {
      const std::uint32_t* crow = &C[m * rows];
      std::uint32_t* vrow = &V[m * cols];
      for (std::size_t r = 0; r < rows; ++r) {
        const std::uint32_t cv = crow[r];
        const std::uint8_t* drow = &D[r * cols];
        for (std::size_t c = 0; c < cols; ++c) {
          vrow[c] += cv * static_cast<std::uint32_t>(drow[c]);
        }
      }
    }
    const auto v_dig = sha256_bytes(V.data(), V.size() * sizeof(std::uint32_t));

    SignedHintManifest m{};
    m.epoch = epoch;
    m.n_records = n_records;
    m.rows = rows;
    m.cols = cols;
    m.lwe_n = lwe_n;
    m.check_rows = kCheckRows;
    m.seed_A = seed_A;
    m.hint_digest = h_dig;
    m.check_digest = v_dig;
    const auto body = manifest_signing_body(m);
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'v', 'p', 'i', 'r', '.', 'm', '1'};
    m.authority_sig = authority_sk.sign(body, ctx);
    return ClientHintBundle{std::move(m), std::move(H), std::move(V)};
  }

  std::vector<std::uint32_t> answer(const std::vector<std::uint32_t>& q) const {
    if (q.size() != cols) throw std::invalid_argument("query dimension mismatch");
    std::vector<std::uint32_t> ans(rows, 0);
    for (std::size_t r = 0; r < rows; ++r) {
      const std::uint8_t* drow = &D[r * cols];
      std::uint32_t acc = 0;
      for (std::size_t c = 0; c < cols; ++c) {
        acc += static_cast<std::uint32_t>(drow[c]) * q[c];
      }
      ans[r] = acc;
    }
    return ans;
  }
};

struct VerifiedHintClient {
  ClientHintBundle bundle;
  std::vector<std::uint32_t> A;  // cols x lwe_n
  std::vector<std::uint32_t> C;  // check_rows x rows

  static bool verify_bundle(const ClientHintBundle& b, const crypto::VerificationKey& authority_vk,
                            std::uint64_t expected_epoch) {
    if (b.manifest.epoch != expected_epoch) return false;
    if (b.manifest.rows == 0 || b.manifest.cols == 0 || b.manifest.lwe_n == 0 ||
        b.manifest.check_rows != kCheckRows) {
      return false;
    }
    if (b.H.size() != b.manifest.rows * b.manifest.lwe_n) return false;
    if (b.V.size() != b.manifest.check_rows * b.manifest.cols) return false;
    if (sha256_bytes(b.H.data(), b.H.size() * sizeof(std::uint32_t)) != b.manifest.hint_digest) {
      return false;
    }
    if (sha256_bytes(b.V.data(), b.V.size() * sizeof(std::uint32_t)) != b.manifest.check_digest) {
      return false;
    }
    const auto body = manifest_signing_body(b.manifest);
    const Bytes ctx{'s', 'e', 'a', 'l', 'e', 'd', '.', 'v', 'p', 'i', 'r', '.', 'm', '1'};
    return authority_vk.verify(body, ctx, b.manifest.authority_sig);
  }

  static VerifiedHintClient init(ClientHintBundle b, const crypto::VerificationKey& authority_vk,
                                 std::uint64_t expected_epoch) {
    if (!verify_bundle(b, authority_vk, expected_epoch)) {
      throw std::runtime_error("verifiable PIR hint manifest verification failed");
    }
    auto A = expand_u32_matrix(b.manifest.seed_A, "A", b.manifest.cols * b.manifest.lwe_n);
    const auto c_seed = derive_check_seed(b.manifest.epoch, b.manifest.hint_digest);
    auto C = expand_u32_matrix(c_seed, "C", b.manifest.check_rows * b.manifest.rows);
    for (auto& v : C) v |= 1U;
    return VerifiedHintClient{std::move(b), std::move(A), std::move(C)};
  }

  struct QueryState {
    std::size_t target_r = 0;
    std::size_t target_c = 0;
    std::vector<std::uint32_t> secret_s;
    std::vector<std::uint32_t> query_q;
  };

  QueryState make_query(std::size_t target_r, std::size_t target_c,
                        std::uint64_t prng_seed) const {
    if (target_r >= bundle.manifest.rows || target_c >= bundle.manifest.cols) {
      throw std::invalid_argument("PIR target out of range");
    }
    const std::size_t lwe_n = bundle.manifest.lwe_n;
    const std::size_t cols = bundle.manifest.cols;

    std::uint64_t st = prng_seed ? prng_seed : 0x9E3779B97F4A7C15ULL;
    auto next_u32 = [&]() -> std::uint32_t {
      st ^= st << 13;
      st ^= st >> 7;
      st ^= st << 17;
      return static_cast<std::uint32_t>(st);
    };

    QueryState qs;
    qs.target_r = target_r;
    qs.target_c = target_c;
    qs.secret_s.resize(lwe_n);
    for (auto& sk : qs.secret_s) sk = next_u32();

    qs.query_q.resize(cols, 0);
    for (std::size_t c = 0; c < cols; ++c) {
      std::uint32_t acc = 0;
      const std::uint32_t* arow = &A[c * lwe_n];
      for (std::size_t k = 0; k < lwe_n; ++k) acc += arow[k] * qs.secret_s[k];
      // Bounded centered error in [-2, +2] so sum_c D[r][c]*e[c] stays << Delta/2 = 2^23.
      const std::int32_t noise = static_cast<std::int32_t>(next_u32() % 5U) - 2;
      acc += static_cast<std::uint32_t>(noise);
      if (c == target_c) acc += kDelta;
      qs.query_q[c] = acc;
    }
    return qs;
  }

  // Fails closed (returns false) if ANY row of `ans` disagrees with the signed V = C * D check.
  bool verify_and_decrypt(const QueryState& qs, const std::vector<std::uint32_t>& ans,
                          std::uint8_t& byte_out) const {
    const std::size_t rows = bundle.manifest.rows;
    const std::size_t cols = bundle.manifest.cols;
    const std::size_t lwe_n = bundle.manifest.lwe_n;
    if (ans.size() != rows || qs.query_q.size() != cols || qs.secret_s.size() != lwe_n) {
      return false;
    }
    // Check C * ans == V * q (mod 2^32) across all kCheckRows independent linear combinations.
    for (std::size_t m = 0; m < kCheckRows; ++m) {
      const std::uint32_t* crow = &C[m * rows];
      std::uint32_t lhs = 0;
      for (std::size_t r = 0; r < rows; ++r) lhs += crow[r] * ans[r];

      const std::uint32_t* vrow = &bundle.V[m * cols];
      std::uint32_t rhs = 0;
      for (std::size_t c = 0; c < cols; ++c) rhs += vrow[c] * qs.query_q[c];

      if (lhs != rhs) {
        return false;  // Malicious server tamper / stale hint detected!
      }
    }

    // LWE decrypt: round((ans[target_r] - H[target_r] * s) / Delta) mod 256
    std::uint32_t hs = 0;
    const std::uint32_t* hrow = &bundle.H[qs.target_r * lwe_n];
    for (std::size_t k = 0; k < lwe_n; ++k) hs += hrow[k] * qs.secret_s[k];
    const std::uint32_t noisy = ans[qs.target_r] - hs;
    byte_out = static_cast<std::uint8_t>(((noisy + (kDelta >> 1)) >> 24) & 0xFFU);
    return true;
  }
};

struct BenchmarkRow {
  std::size_t n_records = 0;
  std::size_t db_bytes = 0;
  std::size_t hint_bytes = 0;
  std::size_t check_bytes = 0;
  std::size_t online_wire_bytes = 0;
  double query_us = 0.0;
  double server_us = 0.0;
  double verify_decrypt_us = 0.0;
  double hint_to_db_ratio = 0.0;
};

}  // namespace sealed::research::vpir
