#pragma once

// Isolated Research Module (RES-PIR): Experimental Verifiable SimplePIR Harness (v2)
//
// HONESTY & ARCHITECTURAL BOUNDARY:
//   - Toy functional/negative harness. n_lwe=128 is NOT 128-bit concrete LWE security;
//     concrete SimplePIR parameters (n_lwe >= 1024, Gaussian error) must be validated with
//     the lattice estimator. The query error here is uniform in [-2, 2] (toy), not a
//     discrete Gaussian.
//   - PIR hides the queried index ONLY — NOT network/timing anonymity.
//   - The offline client hint scales as O(sqrt(N) * n_lwe) and conflicts with P1/P2
//     zero-persistence statelessness unless re-fetched ephemerally.
//
// CORRECTION RECORD (2026-12-16): the v1 harness derived its check matrix C from PUBLIC data
// (epoch, hint digest) and forced every entry odd in Z_{2^32}. Both were unsound:
//   * flipping the MSB (0x80000000) of an EVEN number of answer rows changes every check row by
//     2^31 * (sum of an even number of odd values) = 0 mod 2^32, so it was ALWAYS accepted;
//     an index-oblivious server flipping all-but-one rows corrupted 252/253 targets at n=1000;
//   * a server that knows C can choose any error in the kernel of C.
//   The previously documented "<= 2^-16" bound was therefore false. v2 below replaces it.
//
// v2 INTEGRITY CHECK — designated-verifier, secret-coefficient linear check over F_p:
//   p = 2^61 - 1 (Mersenne prime). The trusted publisher P (holds D, signs manifests) samples
//   a fresh per-client secret seed, expands C in F_p^{k x rows} (k = kCheckRows = 2), computes
//   W = C * D mod p, signs a per-client check envelope, and delivers (seed, W) CONFIDENTIALLY to
//   the client. The answering server S returns EXACT integer answers ans_r = sum_c D[r][c] q_c
//   (u64, no modular reduction). The client accepts iff
//     (a) every ans_r is in [0, B] with B = 255 * (2^32 - 1) * cols < p, and
//     (b) for each m < k:  sum_r C[m][r] * ans_r == sum_c W[m][c] * q_c  (mod p).
//   Soundness lemma (statistical): let e = ans' - ans != 0. By (a), every |e_r| <= B < p, so
//   some e_r != 0 mod p. If S's view is independent of C (S sees only q, which depends on the
//   public A and the client's secret LWE state, never on C or W), then for each row m,
//   Pr_C[C_m . e == 0 mod p] = 1/p, independently across the k rows, so a single forged answer
//   is accepted with probability <= p^{-k} < 2^{-121.9}. Across Q answers with the same C the
//   union bound gives <= Q * p^{-k}. Verification is applied to the WHOLE answer before
//   decryption and does not depend on the target index, so accept/abort leaks nothing about it.
//
// REQUIRED ASSUMPTIONS (load-bearing; no soundness is claimed if any fails):
//   A1. P is trusted for database integrity and does NOT collude with S.
//   A2. (seed, W) reach the client over an authenticated, confidential channel and never reach S.
//       If C (or W, from which C is recoverable when D has full row rank) leaks, no soundness
//       is claimed.
//   A3. The client discards C after any rejection and requests a fresh envelope (fail closed).
// This is a designated-verifier, trusted-preprocessing construction. It is NOT VeriSimplePIR
// (de Castro & Lee, USENIX Security 2024) and does NOT provide verifiability against a
// malicious preprocessing party or public verifiability.

#include "sealed/crypto.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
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
inline constexpr std::size_t kCheckRows = 2;
inline constexpr std::uint64_t kP = (std::uint64_t{1} << 61) - 1;  // Mersenne prime 2^61 - 1
inline constexpr std::uint32_t kDelta = 1U << 24;
inline constexpr std::size_t kRecordBytes = 64;
// Decryption correctness: |sum_c D[r][c] * err_c| <= 255 * 2 * cols < Delta / 2 = 2^23
// requires cols <= 16447; we cap at 16384. This also gives B = 255*(2^32-1)*cols < 2^54 < p.
inline constexpr std::size_t kMaxCols = 16384;
inline constexpr std::size_t kMaxLweN = 4096;

inline constexpr std::uint64_t answer_bound(std::size_t cols) noexcept {
  return std::uint64_t{255} * std::uint64_t{0xFFFFFFFFU} * static_cast<std::uint64_t>(cols);
}
static_assert(answer_bound(kMaxCols) < kP, "range-check bound must stay below p");

struct PirSecurityBoundary {
  bool hides_query_index = true;
  bool detects_malicious_server_answer = true;          // under A1-A3 only
  bool requires_trusted_noncolluding_publisher = true;  // A1
  bool publicly_verifiable = false;
  bool provides_network_anonymity = false;
  bool compatible_with_zero_hint_stateless_p2 = false;
  bool claims_128bit_lwe_security_at_n128 = false;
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

inline void csprng(void* out, std::size_t len) {
  if (len > 0 && RAND_bytes(static_cast<unsigned char*>(out), static_cast<int>(len)) != 1) {
    throw std::runtime_error("CSPRNG failure");
  }
}

// Portable ISO C++23 F_p arithmetic, p = 2^61 - 1 (no __int128; works on MSVC/Clang/GCC).
// Inputs must be < p. Uses 2^61 == 1 (mod p).
inline std::uint64_t fp_add(std::uint64_t a, std::uint64_t b) noexcept {
  const std::uint64_t s = a + b;  // < 2^62
  return s >= kP ? s - kP : s;
}
inline std::uint64_t fp_mul(std::uint64_t a, std::uint64_t b) noexcept {
  const std::uint64_t a0 = a & 0xFFFFFFFFULL;
  const std::uint64_t a1 = a >> 32;  // < 2^29
  const std::uint64_t b0 = b & 0xFFFFFFFFULL;
  const std::uint64_t b1 = b >> 32;  // < 2^29
  const std::uint64_t p0 = a0 * b0;            // < 2^64
  const std::uint64_t mid = a0 * b1 + a1 * b0; // < 2^62
  const std::uint64_t p2 = a1 * b1;            // < 2^58
  // a*b = p0 + mid*2^32 + p2*2^64; mod p (2^61 == 1):
  //   mid*2^32 == ((mid & (2^29-1)) << 32) + (mid >> 29), and p2*2^64 == p2 << 3.
  // Sum of terms is strictly < 3*2^61 + 2^33 < 2^63 (no u64 overflow).
  std::uint64_t s = (p0 & kP) + (p0 >> 61) + ((mid & 0x1FFFFFFFULL) << 32) + (mid >> 29) + (p2 << 3);
  s = (s & kP) + (s >> 61);
  s = (s & kP) + (s >> 61);
  return s >= kP ? s - kP : s;
}

// Deterministic SHA-256 counter-mode expansion of 32-bit words (public matrix A).
inline std::vector<std::uint32_t> expand_u32_matrix(const Digest32& seed, const char* tag,
                                                    std::size_t count) {
  std::vector<std::uint32_t> out(count);
  const std::size_t tag_len = std::strlen(tag);
  std::size_t produced = 0;
  std::uint64_t ctr = 0;
  Bytes in(tag_len + 32 + 8);
  std::memcpy(in.data(), tag, tag_len);
  std::memcpy(in.data() + tag_len, seed.bytes.data(), 32);
  while (produced < count) {
    for (int i = 0; i < 8; ++i) {
      in[tag_len + 32 + static_cast<std::size_t>(i)] = static_cast<Byte>((ctr >> (8 * i)) & 0xFFU);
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

// Uniform F_p elements by rejection sampling 61-bit candidates from SHA-256 counter mode.
inline std::vector<std::uint64_t> expand_fp_matrix(const std::array<Byte, 32>& seed,
                                                   std::size_t count) {
  static constexpr char kTag[] = "sealed.vpir.v2.check-coefficients";
  std::vector<std::uint64_t> out(count);
  Bytes in(sizeof(kTag) - 1 + 32 + 8);
  std::memcpy(in.data(), kTag, sizeof(kTag) - 1);
  std::memcpy(in.data() + sizeof(kTag) - 1, seed.data(), 32);
  std::size_t produced = 0;
  std::uint64_t ctr = 0;
  while (produced < count) {
    for (int i = 0; i < 8; ++i) {
      in[sizeof(kTag) - 1 + 32 + static_cast<std::size_t>(i)] =
          static_cast<Byte>((ctr >> (8 * i)) & 0xFFU);
    }
    auto blk = sha256_bytes(in.data(), in.size());
    for (std::size_t w = 0; w < 4 && produced < count; ++w) {
      std::uint64_t v = 0;
      std::memcpy(&v, blk.bytes.data() + w * 8, 8);
      v &= kP;            // 61-bit candidate in [0, 2^61 - 1]
      if (v < kP) out[produced++] = v;  // reject the single value p (bias-free)
    }
    OPENSSL_cleanse(blk.bytes.data(), blk.bytes.size());
    ++ctr;
  }
  OPENSSL_cleanse(in.data(), in.size());
  return out;
}

struct SignedHintManifest {
  std::uint64_t epoch = 0;
  std::size_t n_records = 0;
  std::size_t rows = 0;
  std::size_t cols = 0;
  std::size_t lwe_n = kDefaultLweN;
  Digest32 seed_A{};
  Digest32 hint_digest{};
  crypto::Signature authority_sig{};
};

inline Bytes manifest_signing_body(const SignedHintManifest& m) {
  Bytes b{'S', 'V', 'P', 'I', 'R', '2'};
  append_u64_le(b, m.epoch);
  append_u64_le(b, m.n_records);
  append_u64_le(b, m.rows);
  append_u64_le(b, m.cols);
  append_u64_le(b, m.lwe_n);
  b.insert(b.end(), m.seed_A.bytes.begin(), m.seed_A.bytes.end());
  b.insert(b.end(), m.hint_digest.bytes.begin(), m.hint_digest.bytes.end());
  return b;
}
inline const Bytes& manifest_ctx() {
  static const Bytes c{'s', 'e', 'a', 'l', 'e', 'd', '.', 'v', 'p', 'i', 'r', '.', 'm', '2'};
  return c;
}

// Public, server-visible hint bundle.
struct ClientHintBundle {
  SignedHintManifest manifest;
  std::vector<std::uint32_t> H;  // rows x lwe_n (mod 2^32)
};

// Per-client SECRET check envelope (assumption A2: never visible to the answering server).
struct DesignatedCheck {
  std::uint64_t epoch = 0;
  Bytes client_id;
  Digest32 hint_digest{};
  std::array<Byte, 32> coeff_seed{};
  std::vector<std::uint64_t> W;  // kCheckRows x cols, W = C * D mod p
  crypto::Signature publisher_sig{};

  DesignatedCheck() = default;
  DesignatedCheck(const DesignatedCheck&) = default;
  DesignatedCheck& operator=(const DesignatedCheck&) = default;
  DesignatedCheck(DesignatedCheck&&) noexcept = default;
  DesignatedCheck& operator=(DesignatedCheck&&) noexcept = default;
  ~DesignatedCheck() {
    OPENSSL_cleanse(coeff_seed.data(), coeff_seed.size());
    if (!W.empty()) OPENSSL_cleanse(W.data(), W.size() * sizeof(std::uint64_t));
  }
};

inline Bytes check_signing_body(const DesignatedCheck& c) {
  Bytes b{'S', 'V', 'P', 'C', 'K', '2'};
  append_u64_le(b, c.epoch);
  append_u64_le(b, c.client_id.size());
  b.insert(b.end(), c.client_id.begin(), c.client_id.end());
  b.insert(b.end(), c.hint_digest.bytes.begin(), c.hint_digest.bytes.end());
  // Hiding binding of the secret material: SHA-256(domain || seed || W).
  Bytes secret{'s', 'v', 'p', 'c', 'k', '2', '.', 'b', 'i', 'n', 'd'};
  secret.insert(secret.end(), c.coeff_seed.begin(), c.coeff_seed.end());
  for (auto w : c.W) append_u64_le(secret, w);
  const auto d = sha256_bytes(secret.data(), secret.size());
  OPENSSL_cleanse(secret.data(), secret.size());
  b.insert(b.end(), d.bytes.begin(), d.bytes.end());
  return b;
}
inline const Bytes& check_ctx() {
  static const Bytes c{'s', 'e', 'a', 'l', 'e', 'd', '.', 'v', 'p', 'i', 'r', '.', 'c', '2'};
  return c;
}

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
    if (n_records_in == 0 || lwe_n_in == 0 || lwe_n_in > kMaxLweN) {
      throw std::invalid_argument("invalid PIR parameters");
    }
    PirServerState s;
    s.epoch = epoch_in;
    s.n_records = n_records_in;
    s.lwe_n = lwe_n_in;
    const std::size_t total_cells = n_records_in * kRecordBytes;
    s.cols = static_cast<std::size_t>(std::ceil(std::sqrt(static_cast<double>(total_cells))));
    if (s.cols > kMaxCols) throw std::invalid_argument("database too large for toy parameters");
    s.rows = (total_cells + s.cols - 1) / s.cols;
    s.D.resize(s.rows * s.cols);
    for (std::size_t i = 0; i < s.D.size(); ++i) {
      s.D[i] = static_cast<std::uint8_t>(((i * 131U) ^ (epoch_in * 17U) ^ 0x5AU) & 0xFFU);
    }
    Bytes seed_in{'s', 'v', 'p', 'i', 'r', '2', '.', 'A'};
    append_u64_le(seed_in, epoch_in);
    append_u64_le(seed_in, n_records_in);
    s.seed_A = sha256_bytes(seed_in.data(), seed_in.size());
    return s;
  }

  // Publisher role: public hint H = D * A (mod 2^32) + signed manifest.
  ClientHintBundle preprocess_and_sign(const crypto::SigningKey& authority_sk) const {
    const auto A = expand_u32_matrix(seed_A, "A", cols * lwe_n);
    std::vector<std::uint32_t> H(rows * lwe_n, 0);
    for (std::size_t r = 0; r < rows; ++r) {
      const std::uint8_t* drow = &D[r * cols];
      std::uint32_t* hrow = &H[r * lwe_n];
      for (std::size_t c = 0; c < cols; ++c) {
        const std::uint32_t dv = drow[c];
        const std::uint32_t* arow = &A[c * lwe_n];
        for (std::size_t k = 0; k < lwe_n; ++k) hrow[k] += dv * arow[k];
      }
    }
    SignedHintManifest m{};
    m.epoch = epoch;
    m.n_records = n_records;
    m.rows = rows;
    m.cols = cols;
    m.lwe_n = lwe_n;
    m.seed_A = seed_A;
    m.hint_digest = sha256_bytes(H.data(), H.size() * sizeof(std::uint32_t));
    m.authority_sig = authority_sk.sign(manifest_signing_body(m), manifest_ctx());
    return ClientHintBundle{std::move(m), std::move(H)};
  }

  // Publisher role: fresh per-client secret check envelope (deliver confidentially, A2).
  DesignatedCheck issue_designated_check(const crypto::SigningKey& publisher_sk, View client_id,
                                         const ClientHintBundle& hint) const {
    if (client_id.empty()) throw std::invalid_argument("client_id required");
    DesignatedCheck ck;
    ck.epoch = epoch;
    ck.client_id.assign(client_id.begin(), client_id.end());
    ck.hint_digest = hint.manifest.hint_digest;
    csprng(ck.coeff_seed.data(), ck.coeff_seed.size());
    auto C = expand_fp_matrix(ck.coeff_seed, kCheckRows * rows);
    ck.W.assign(kCheckRows * cols, 0);
    for (std::size_t m = 0; m < kCheckRows; ++m) {
      std::uint64_t* wrow = &ck.W[m * cols];
      for (std::size_t r = 0; r < rows; ++r) {
        const std::uint64_t cv = C[m * rows + r];
        const std::uint8_t* drow = &D[r * cols];
        for (std::size_t c = 0; c < cols; ++c) wrow[c] = fp_add(wrow[c], fp_mul(cv, drow[c]));
      }
    }
    OPENSSL_cleanse(C.data(), C.size() * sizeof(std::uint64_t));
    ck.publisher_sig = publisher_sk.sign(check_signing_body(ck), check_ctx());
    return ck;
  }

  // Answering-server role: EXACT integer answers (no modular reduction), u64.
  std::vector<std::uint64_t> answer(const std::vector<std::uint32_t>& q) const {
    if (q.size() != cols) throw std::invalid_argument("query dimension mismatch");
    std::vector<std::uint64_t> ans(rows, 0);
    for (std::size_t r = 0; r < rows; ++r) {
      const std::uint8_t* drow = &D[r * cols];
      std::uint64_t acc = 0;
      for (std::size_t c = 0; c < cols; ++c) {
        acc += static_cast<std::uint64_t>(drow[c]) * static_cast<std::uint64_t>(q[c]);
      }
      ans[r] = acc;
    }
    return ans;
  }
};

struct VerifiedHintClient {
  ClientHintBundle bundle;
  std::vector<std::uint32_t> A;  // cols x lwe_n (public)
  std::vector<std::uint64_t> C;  // kCheckRows x rows (SECRET, F_p)
  std::vector<std::uint64_t> W;  // kCheckRows x cols (SECRET, F_p)

  VerifiedHintClient() = default;
  VerifiedHintClient(const VerifiedHintClient&) = delete;
  VerifiedHintClient& operator=(const VerifiedHintClient&) = delete;
  VerifiedHintClient(VerifiedHintClient&&) noexcept = default;
  VerifiedHintClient& operator=(VerifiedHintClient&&) noexcept = default;
  ~VerifiedHintClient() {
    if (!C.empty()) OPENSSL_cleanse(C.data(), C.size() * sizeof(std::uint64_t));
    if (!W.empty()) OPENSSL_cleanse(W.data(), W.size() * sizeof(std::uint64_t));
  }

  static bool verify_bundle(const ClientHintBundle& b, const crypto::VerificationKey& authority_vk,
                            std::uint64_t expected_epoch) {
    const auto& m = b.manifest;
    if (m.epoch != expected_epoch) return false;
    if (m.rows == 0 || m.cols == 0 || m.cols > kMaxCols || m.lwe_n == 0 || m.lwe_n > kMaxLweN) {
      return false;
    }
    if (b.H.size() != m.rows * m.lwe_n) return false;
    if (sha256_bytes(b.H.data(), b.H.size() * sizeof(std::uint32_t)) != m.hint_digest) return false;
    return authority_vk.verify(manifest_signing_body(m), manifest_ctx(), m.authority_sig);
  }

  static bool verify_check(const DesignatedCheck& ck, const ClientHintBundle& b,
                           const crypto::VerificationKey& publisher_vk, View client_id) {
    if (ck.epoch != b.manifest.epoch || ck.hint_digest != b.manifest.hint_digest) return false;
    if (ck.client_id.size() != client_id.size() ||
        !std::equal(ck.client_id.begin(), ck.client_id.end(), client_id.begin())) {
      return false;
    }
    if (ck.W.size() != kCheckRows * b.manifest.cols) return false;
    for (auto w : ck.W) {
      if (w >= kP) return false;
    }
    return publisher_vk.verify(check_signing_body(ck), check_ctx(), ck.publisher_sig);
  }

  static VerifiedHintClient init(ClientHintBundle b, const DesignatedCheck& ck,
                                 const crypto::VerificationKey& authority_vk,
                                 std::uint64_t expected_epoch, View client_id) {
    if (!verify_bundle(b, authority_vk, expected_epoch)) {
      throw std::runtime_error("verifiable PIR hint manifest verification failed");
    }
    if (!verify_check(ck, b, authority_vk, client_id)) {
      throw std::runtime_error("verifiable PIR designated check envelope verification failed");
    }
    VerifiedHintClient cli;
    cli.A = expand_u32_matrix(b.manifest.seed_A, "A", b.manifest.cols * b.manifest.lwe_n);
    cli.C = expand_fp_matrix(ck.coeff_seed, kCheckRows * b.manifest.rows);
    cli.W = ck.W;
    cli.bundle = std::move(b);
    return cli;
  }

  struct QueryState {
    std::size_t target_r = 0;
    std::size_t target_c = 0;
    std::vector<std::uint32_t> secret_s;
    std::vector<std::uint32_t> query_q;
    QueryState() = default;
    QueryState(const QueryState&) = default;
    QueryState& operator=(const QueryState&) = default;
    QueryState(QueryState&&) noexcept = default;
    QueryState& operator=(QueryState&&) noexcept = default;
    ~QueryState() {
      if (!secret_s.empty()) {
        OPENSSL_cleanse(secret_s.data(), secret_s.size() * sizeof(std::uint32_t));
      }
    }
  };

  // LWE secret and error come from the OpenSSL CSPRNG (v1 used a seeded xorshift, which made the
  // LWE secret predictable). Error is uniform in [-2, 2] (toy; see header).
  QueryState make_query(std::size_t target_r, std::size_t target_c) const {
    if (target_r >= bundle.manifest.rows || target_c >= bundle.manifest.cols) {
      throw std::invalid_argument("PIR target out of range");
    }
    const std::size_t lwe_n = bundle.manifest.lwe_n;
    const std::size_t cols = bundle.manifest.cols;
    QueryState qs;
    qs.target_r = target_r;
    qs.target_c = target_c;
    qs.secret_s.resize(lwe_n);
    csprng(qs.secret_s.data(), lwe_n * sizeof(std::uint32_t));
    std::vector<std::uint8_t> noise_raw(cols);
    csprng(noise_raw.data(), noise_raw.size());
    qs.query_q.resize(cols, 0);
    for (std::size_t c = 0; c < cols; ++c) {
      std::uint32_t acc = 0;
      const std::uint32_t* arow = &A[c * lwe_n];
      for (std::size_t k = 0; k < lwe_n; ++k) acc += arow[k] * qs.secret_s[k];
      // Rejection-sample a uniform value in [0, 5) from a byte (accept < 250 = 5 * 50).
      std::uint8_t v = noise_raw[c];
      while (v >= 250) csprng(&v, 1);
      const std::int32_t noise = static_cast<std::int32_t>(v % 5U) - 2;
      acc += static_cast<std::uint32_t>(noise);
      if (c == target_c) acc += kDelta;
      qs.query_q[c] = acc;
    }
    OPENSSL_cleanse(noise_raw.data(), noise_raw.size());
    return qs;
  }

  // Index-independent integrity check over the WHOLE answer (fails closed), then decrypt.
  bool verify_answer(const QueryState& qs, const std::vector<std::uint64_t>& ans) const {
    const std::size_t rows = bundle.manifest.rows;
    const std::size_t cols = bundle.manifest.cols;
    if (ans.size() != rows || qs.query_q.size() != cols) return false;
    const std::uint64_t bound = answer_bound(cols);
    for (auto a : ans) {
      if (a > bound) return false;  // (a) range check: keeps every |e_r| < p
    }
    for (std::size_t m = 0; m < kCheckRows; ++m) {  // (b) secret F_p linear check
      const std::uint64_t* crow = &C[m * rows];
      std::uint64_t lhs = 0;
      for (std::size_t r = 0; r < rows; ++r) lhs = fp_add(lhs, fp_mul(crow[r], ans[r]));
      const std::uint64_t* wrow = &W[m * cols];
      std::uint64_t rhs = 0;
      for (std::size_t c = 0; c < cols; ++c) rhs = fp_add(rhs, fp_mul(wrow[c], qs.query_q[c]));
      if (lhs != rhs) return false;
    }
    return true;
  }

  bool verify_and_decrypt(const QueryState& qs, const std::vector<std::uint64_t>& ans,
                          std::uint8_t& byte_out) const {
    const std::size_t lwe_n = bundle.manifest.lwe_n;
    if (qs.secret_s.size() != lwe_n || !verify_answer(qs, ans)) return false;
    std::uint32_t hs = 0;
    const std::uint32_t* hrow = &bundle.H[qs.target_r * lwe_n];
    for (std::size_t k = 0; k < lwe_n; ++k) hs += hrow[k] * qs.secret_s[k];
    const std::uint32_t noisy = static_cast<std::uint32_t>(ans[qs.target_r]) - hs;
    byte_out = static_cast<std::uint8_t>(((noisy + (kDelta >> 1)) >> 24) & 0xFFU);
    return true;
  }
};

}  // namespace sealed::research::vpir
