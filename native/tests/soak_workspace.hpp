#pragma once

#include "sealed/streaming_files.hpp"
#include <openssl/evp.h>
#include <algorithm>
#include <charconv>
#include <csignal>
#include <fstream>
#include <memory>
#include <vector>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace sealed::soak {

inline std::uint64_t bytes(std::string_view input) {
  std::uint64_t count{};
  const auto end = input.data() + input.size();
  const auto result = std::from_chars(input.data(), end, count);
  if (result.ec != std::errc{} || result.ptr != end || count == 0 ||
      count > streaming_files::kMaxPlaintextBytes) {
    throw std::runtime_error("expected --bytes in [1, 4294967296]");
  }
  return count;
}

// Generate deterministic, non-sparse test data only. Never used for keys.
inline streaming_files::Digest generate_non_sparse(const std::filesystem::path& dest,
                                                  std::uint64_t total_bytes) {
  using namespace streaming_files;
  std::uint64_t s[4] = {
      0x243f6a8885a308d3ULL,
      0x13198a2e03707344ULL,
      0xa4093822299f31d0ULL,
      0x082efa98ec4e6c89ULL,
  };
  auto rotl = [](std::uint64_t x, int k) { return (x << k) | (x >> (64 - k)); };
  auto next64 = [&]() -> std::uint64_t {
    const std::uint64_t res = rotl(s[1] * 5, 7) * 9;
    const std::uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl(s[3], 45);
    return res;
  };
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (!md || EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr) != 1) {
    throw std::runtime_error("sha256 init");
  }
  std::ofstream out(dest, std::ios::binary | std::ios::trunc);
  if (!out) throw std::runtime_error("open input file");

  constexpr std::size_t kBuf = 1024U * 1024U;
  std::vector<std::uint64_t> words(kBuf / sizeof(std::uint64_t));
  std::uint64_t rem = total_bytes;
  while (rem > 0) {
    const std::size_t chunk = static_cast<std::size_t>(std::min<std::uint64_t>(rem, kBuf));
    const std::size_t nw = (chunk + 7) / 8;
    for (std::size_t i = 0; i < nw; ++i) words[i] = next64();
    const auto* raw = reinterpret_cast<const Byte*>(words.data());
    out.write(reinterpret_cast<const char*>(raw), static_cast<std::streamsize>(chunk));
    if (!out) throw std::runtime_error("write input stream");
    if (EVP_DigestUpdate(md.get(), raw, chunk) != 1) throw std::runtime_error("sha256 update");
    rem -= chunk;
  }
  out.flush();
  out.close();
  if (!out) throw std::runtime_error("close input file");
  Digest d{};
  unsigned int dlen = 0;
  if (EVP_DigestFinal_ex(md.get(), d.data(), &dlen) != 1 || dlen != d.size()) {
    throw std::runtime_error("sha256 final");
  }
  return d;
}

// The caller owns the parent. Remove only the child created for this invocation.
class Workspace {
 public:
  explicit Workspace(const std::filesystem::path& parent) {
    namespace fs = std::filesystem;
    if (parent.empty()) throw std::runtime_error("missing work directory");
    fs::create_directories(parent);
    const auto root = fs::canonical(parent);
#if defined(_WIN32)
    std::random_device rand;
    for (int i = 0; i < 16; ++i) {
      const auto candidate = root / ("sealed-soak-" + std::to_string(rand()));
      if (fs::create_directory(candidate)) {
        dir_ = candidate;
        return;
      }
    }
    throw std::runtime_error("cannot create private soak directory");
#else
    auto name = (root / "sealed-soak-XXXXXX").string();
    if (!::mkdtemp(name.data())) throw std::runtime_error("cannot create private soak directory");
    dir_ = name;
#endif
  }
  Workspace(const Workspace&) = delete;
  Workspace& operator=(const Workspace&) = delete;
  const std::filesystem::path& path() const { return dir_; }

  void cleanup() {
    std::filesystem::remove_all(dir_);
    dir_.clear();
  }
  ~Workspace() {
    if (!dir_.empty()) {
      std::error_code ignored;
      std::filesystem::remove_all(dir_, ignored);
    }
  }

 private:
  std::filesystem::path dir_;
};

}  // namespace sealed::soak
