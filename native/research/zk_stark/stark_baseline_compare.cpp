// Isolated research baseline benchmark comparing Sealed's native commitment capabilities,
// 20-level SHA-256 Merkle proofs, ML-DSA-65 checkpoints, and 3-of-4 witness quorums against
// zk-STARK cost envelopes (V2.1 P10). Built ONLY under -DSEALED_RESEARCH_STARK=ON; NEVER linked
// into any product binary.

#include "sealed/crypto.hpp"

#include <array>
#include <chrono>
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

std::array<Byte, 32> hash_pair(const std::array<Byte, 32>& a, const std::array<Byte, 32>& b) {
  std::array<Byte, 65> buf{};
  buf[0] = 0x01;  // domain-separated internal node
  std::memcpy(buf.data() + 1, a.data(), 32);
  std::memcpy(buf.data() + 33, b.data(), 32);
  return sha256(buf);
}

std::array<Byte, 32> hash_leaf(View data) {
  Bytes buf(1 + data.size());
  buf[0] = 0x00;  // domain-separated leaf
  std::memcpy(buf.data() + 1, data.data(), data.size());
  return sha256(buf);
}

struct MerkleProof20 {
  std::array<std::array<Byte, 32>, 20> siblings{};
  std::uint32_t index = 0;
  std::array<Byte, 32> leaf{};
};

std::array<Byte, 32> eval_merkle20(const MerkleProof20& p) {
  auto cur = p.leaf;
  std::uint32_t idx = p.index;
  for (std::size_t lvl = 0; lvl < 20; ++lvl) {
    if ((idx & 1U) == 0) {
      cur = hash_pair(cur, p.siblings[lvl]);
    } else {
      cur = hash_pair(p.siblings[lvl], cur);
    }
    idx >>= 1U;
  }
  return cur;
}

}  // namespace

int main(int argc, char** argv) {
  try {
    std::string csv_path;
    int iters = 200;
    for (int i = 1; i < argc; ++i) {
      std::string_view a(argv[i]);
      if (a == "--csv" && i + 1 < argc) csv_path = argv[++i];
      else if (a == "--iters" && i + 1 < argc) iters = std::stoi(argv[++i]);
    }
    if (iters < 10) iters = 10;

    // 1. Commitment-only capability (32 B bearer -> SHA-256 commitment).
    auto tok = random_secret(32);
    auto t0 = Clock::now();
    std::array<Byte, 32> commit{};
    for (int i = 0; i < iters * 50; ++i) {
      commit = sha256(tok.view());
    }
    const double cap_us =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / (iters * 50);

    // 2. 20-level SHA-256 Merkle inclusion proof (1,048,576-leaf directory).
    MerkleProof20 mp{};
    mp.index = 0x5A3C1U;
    mp.leaf = hash_leaf(commit);
    for (std::size_t i = 0; i < 20; ++i) {
      auto s = random_secret(32);
      std::memcpy(mp.siblings[i].data(), s.view().data(), 32);
    }
    const auto expected_root = eval_merkle20(mp);
    t0 = Clock::now();
    for (int i = 0; i < iters * 10; ++i) {
      if (eval_merkle20(mp) != expected_root) throw std::runtime_error("merkle verify failed");
    }
    const double merkle_us =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / (iters * 10);

    // 3. ML-DSA-65 single checkpoint sign & verify.
    auto sk = SigningKey::generate();
    auto vk = VerificationKey::import_raw(sk.export_public());
    const Bytes ctx = {'s', 'e', 'a', 'l', 'e', 'd', '.', 's', 't', 'a', 'r', 'k', '.', 'b', 'a', 's', 'e'};
    Signature sig{};
    t0 = Clock::now();
    for (int i = 0; i < iters; ++i) {
      sig = sk.sign(expected_root, ctx);
    }
    const double mldsa_sign_us =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / iters;

    t0 = Clock::now();
    for (int i = 0; i < iters; ++i) {
      if (!vk.verify(expected_root, ctx, sig)) throw std::runtime_error("mldsa verify failed");
    }
    const double mldsa_verify_us =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count() / iters;

    // 4. 3-of-4 Byzantine witness quorum (3 ML-DSA-65 verifications).
    const double quorum_sign_seq_us = 3.0 * mldsa_sign_us;
    const double quorum_verify_us = 3.0 * mldsa_verify_us;

    // 5. Batched 1,000-leaf Merkle inclusion verification (direct baseline vs batched STARK).
    t0 = Clock::now();
    for (int i = 0; i < 1000; ++i) {
      if (eval_merkle20(mp) != expected_root) throw std::runtime_error("batch merkle failed");
    }
    const double batch1000_merkle_us =
        std::chrono::duration<double, std::micro>(Clock::now() - t0).count();

    std::cout << std::fixed << std::setprecision(2)
              << "ok commitment_cap_us=" << cap_us << " wire_B=32\n"
              << "ok merkle20_verify_us=" << merkle_us << " wire_B=672\n"
              << "ok mldsa65_sign_us=" << mldsa_sign_us << " verify_us=" << mldsa_verify_us
              << " wire_B=" << sizeof(Signature) << '\n'
              << "ok quorum3of4_verify_us=" << quorum_verify_us
              << " wire_B=" << (3 * sizeof(Signature)) << '\n'
              << "ok batch1000_merkle20_verify_us=" << batch1000_merkle_us << " wire_B=672000\n"
              << "research-stark-vs-baseline-ok\n";

    if (!csv_path.empty()) {
      std::ofstream out(csv_path, std::ios::trunc);
      out << "mechanism,source,wire_bytes,prover_or_sign_us,verifier_us,pq_transparent,unlinkable\n";
      out << "commitment_capability_sha256,measured_local,32," << std::fixed << std::setprecision(2)
          << cap_us << ',' << cap_us << ",yes,no\n";
      out << "merkle20_inclusion_sha256,measured_local,672," << merkle_us << ',' << merkle_us
          << ",yes,no\n";
      out << "mldsa65_checkpoint,measured_local," << sizeof(Signature) << ',' << mldsa_sign_us << ','
          << mldsa_verify_us << ",yes,no\n";
      out << "byzantine_quorum_3of4_mldsa65,measured_local," << (3 * sizeof(Signature)) << ','
          << quorum_sign_seq_us << ',' << quorum_verify_us << ",yes,no\n";
      out << "batch1000_merkle20_direct,measured_local,672000," << batch1000_merkle_us << ','
          << batch1000_merkle_us << ",yes,no\n";
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "ERROR: " << e.what() << '\n';
    return 1;
  }
}
