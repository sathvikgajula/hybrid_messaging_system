#pragma once

// Development file object + 3-of-5 shard harness. Not a Tink-compatible
// streaming AEAD and not a public storage network.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <stdexcept>
#include <vector>

namespace sealed::files {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using ObjectId = std::array<Byte, 16>;
using ObjectKey = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;

inline constexpr std::uint32_t segment_plaintext = 64 * 1024;  // development size
inline constexpr int shard_total = 5;
inline constexpr int shard_need = 3;

struct Manifest {
  ObjectId id{};
  std::uint64_t plaintext_size = 0;
  std::uint32_t segment_count = 0;
  Digest plaintext_digest{};
  Digest ciphertext_digest{};
  std::uint64_t ciphertext_size = 0;
};

struct Amplification {
  std::uint64_t plaintext_bytes = 0;
  std::uint64_t ciphertext_bytes = 0;
  std::uint64_t shard_bytes = 0;  // sum of five shard ciphertexts
};

class Error : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

ObjectKey fresh_object_key();
ObjectId fresh_object_id();

// Stream plaintext from `source` into durable ciphertext under `object_dir`.
// Writes a `ready` marker only after the full ciphertext and manifest exist.
Manifest seal_object(const std::filesystem::path& object_dir, ObjectId id, View key,
                     const std::filesystem::path& source);

// Authenticate and write plaintext to `dest`. Rejects truncation/tamper.
Manifest open_object(const std::filesystem::path& object_dir, View key,
                     const std::filesystem::path& dest);

// Split durable object ciphertext into five authenticated shards.
Amplification shard_object(const std::filesystem::path& object_dir, View key,
                           const std::filesystem::path& shard_dir);

// Reconstruct ciphertext from any three valid shard files, then open.
Manifest repair_and_open(const std::filesystem::path& shard_dir, View key, ObjectId id,
                         std::span<const int, shard_need> which,
                         const std::filesystem::path& dest);

}  // namespace sealed::files
