#include "soak_workspace.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <fcntl.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using namespace sealed::streaming_files;

namespace {

double seconds_since(std::chrono::steady_clock::time_point t0) {
  const auto dt = std::chrono::steady_clock::now() - t0;
  return std::chrono::duration<double>(dt).count();
}

double peak_rss_mib() {
#if defined(__APPLE__)
  struct rusage ru {};
  if (::getrusage(RUSAGE_SELF, &ru) == 0) {
    return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
  }
#elif defined(__unix__)
  struct rusage ru {};
  if (::getrusage(RUSAGE_SELF, &ru) == 0) {
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
  }
#endif
  return 0.0;
}

std::string hex_digest(const Digest& d) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string s;
  s.reserve(64);
  for (Byte b : d) {
    s.push_back(kHex[(b >> 4) & 0x0f]);
    s.push_back(kHex[b & 0x0f]);
  }
  return s;
}

}  // namespace

int main(int argc, char** argv) try {
#ifdef SIGPIPE
  if (std::signal(SIGPIPE, SIG_IGN) == SIG_ERR) throw std::runtime_error("SIGPIPE setup");
#endif
  fs::path work_root;
  std::uint64_t target_bytes = kMaxPlaintextBytes;  // 4 GiB exact by default
  StreamOptions opts{};
  opts.backend = StreamBackend::OpenSSLStreaming;
  opts.stripe_chunk_bytes = kDefaultStripeChunkBytes;

  for (int i = 1; i < argc; ++i) {
    std::string_view arg(argv[i]);
    if (arg == "--work-dir" && i + 1 < argc) {
      work_root = argv[++i];
    } else if (arg == "--bytes" && i + 1 < argc) {
      target_bytes = sealed::soak::bytes(argv[++i]);
    } else if (arg == "--tink-helper" && i + 1 < argc) {
      opts.backend = StreamBackend::TinkHelperProcess;
      opts.tink_helper_path = argv[++i];
      if (opts.tink_helper_path.empty()) throw std::runtime_error("empty Tink helper path");
    } else {
      std::cerr << "usage: sealed-files-4gib-soak --work-dir <dir> [--bytes <n>] [--tink-helper <bin>]\n";
      return 64;
    }
  }
  if (work_root.empty()) {
    std::cerr << "--work-dir is required\n";
    return 64;
  }

  sealed::soak::Workspace workspace(work_root);
  work_root = workspace.path();

  const double mib = static_cast<double>(target_bytes) / (1024.0 * 1024.0);
  std::cout << std::fixed << std::setprecision(2);
  std::cout << "soak_target_bytes=" << target_bytes << " (" << mib << " MiB)\n";
  std::cout << "soak_backend="
            << (opts.backend == StreamBackend::TinkHelperProcess ? "tink-helper-process"
                                                                 : "openssl-tink-wire")
            << '\n';

  // Stage 1: Generate genuine non-sparse input stream.
  auto src = work_root / "input.bin";
  auto t0 = std::chrono::steady_clock::now();
  const Digest src_sha = sealed::soak::generate_non_sparse(src, target_bytes);
  const double t_gen = seconds_since(t0);
  std::cout << "stage_generate_sec=" << t_gen << " mib_per_s=" << (mib / t_gen)
            << " sha256=" << hex_digest(src_sha) << " rss_mib=" << peak_rss_mib() << '\n';

  const auto key = fresh_object_key();
  const auto id = fresh_object_id();
  auto obj_dir = work_root / "object";

  // Stage 2: Interrupted transfer — encrypt and stop after Encrypted phase.
  t0 = std::chrono::steady_clock::now();
  (void)seal_and_shard_resumable(obj_dir, id, key, src, opts, TransferPhase::Encrypted);
  const double t_enc = seconds_since(t0);
  std::cout << "stage_encrypt_sec=" << t_enc << " mib_per_s=" << (mib / t_enc)
            << " rss_mib=" << peak_rss_mib() << '\n';

  // Stage 3: Resume after interruption -> striped 3-of-5 RS sharding + authenticated manifest.
  t0 = std::chrono::steady_clock::now();
  auto manifest = seal_and_shard_resumable(obj_dir, id, key, src, opts, TransferPhase::Completed);
  const double t_shard = seconds_since(t0);
  const auto amp = compute_amplification(manifest);
  std::cout << "stage_resume_shard_sec=" << t_shard << " mib_per_s=" << (mib / t_shard)
            << " ct_bytes=" << manifest.ciphertext_size
            << " shard_total_bytes=" << amp.total_shard_bytes
            << " ct_ratio=" << std::setprecision(6) << amp.ciphertext_ratio
            << " shard_ratio=" << amp.shard_ratio << std::setprecision(2)
            << " rss_mib=" << peak_rss_mib() << '\n';

  // Reconstruction must use only shards. The earlier peak includes input, ciphertext and shards.
  if (!fs::remove(src) || !fs::remove(obj_dir / "object.ct")) {
    throw std::runtime_error("source cleanup failed");
  }

  // Stage 4: Delete 2 shards (0 and 2) and repair them from {1, 3, 4}.
  if (!fs::remove(obj_dir / "shards" / "shard-0.bin") ||
      !fs::remove(obj_dir / "shards" / "shard-2.bin")) {
    throw std::runtime_error("missing shard before repair test");
  }
  const std::array<int, 3> survivors = {1, 3, 4};
  t0 = std::chrono::steady_clock::now();
  repair_missing_shards(obj_dir / "shards", obj_dir / "manifest.bin", key, survivors);
  const double t_repair = seconds_since(t0);
  std::cout << "stage_repair_2shards_sec=" << t_repair << " mib_per_s=" << (mib / t_repair)
            << " rss_mib=" << peak_rss_mib() << '\n';

  // Stage 5: Reconstruct + decrypt from {0, 2, 4} (proving repaired shards work!) and verify SHA-256.
  const std::array<int, 3> repaired_set = {0, 2, 4};
  auto out_plain = work_root / "recovered.bin";
  t0 = std::chrono::steady_clock::now();
  (void)reconstruct_and_open(obj_dir / "shards", obj_dir / "manifest.bin", key, repaired_set,
                             out_plain, opts);
  const double t_rec = seconds_since(t0);

  std::uint64_t rec_size = 0;
  const Digest rec_sha = hash_file_streaming(out_plain, &rec_size);
  if (rec_size != target_bytes || rec_sha != src_sha) {
    std::cerr << "FAIL: recovered stream mismatch!\n";
    return 3;
  }
  std::cout << "stage_reconstruct_decrypt_sec=" << t_rec << " mib_per_s=" << (mib / t_rec)
            << " recovered_bytes=" << rec_size << " sha256_match=true"
            << " peak_rss_mib=" << peak_rss_mib() << '\n';

  workspace.cleanup();
  std::cout << "file-soak-ok bytes=" << rec_size << '\n';
  return 0;
} catch (const std::exception& e) {
  std::cerr << "FAIL: " << e.what() << '\n';
  return 1;
}
