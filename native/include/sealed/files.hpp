#pragma once

// RESEARCH-ONLY file/shard harness (SEALED_RESEARCH_FILES). Not Tink-compatible,
// not a production attachment path, and not linked into client/node targets.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <span>
#include <stdexcept>

namespace sealed::files {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using ObjectId = std::array<Byte, 16>;
using ObjectKey = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;
using SealContext = std::array<Byte, 32>;  // fresh random per encryption attempt

inline constexpr std::uint32_t segment_plaintext = 64 * 1024;
inline constexpr int shard_total = 5;
inline constexpr int shard_need = 3;
// Respect crypto::record_limit: development objects must fit one AEAD record for
// shard wrappers. 4 GiB requires a reviewed streaming dependency (see FILES_GATE).
inline constexpr std::uint64_t max_plaintext = crypto::record_limit;

struct Manifest {
  ObjectId id{};
  SealContext seal{};
  std::uint64_t plaintext_size = 0;
  std::uint32_t segment_count = 0;
  Digest plaintext_digest{};
  Digest ciphertext_digest{};
  std::uint64_t ciphertext_size = 0;
};

struct Amplification {
  std::uint64_t plaintext_bytes = 0;
  std::uint64_t ciphertext_bytes = 0;
  std::uint64_t shard_bytes = 0;
};

class Error : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

ObjectKey fresh_object_key();
ObjectId fresh_object_id();

// Exclusive create of object_dir. Fresh seal context; refuses incomplete or ready dirs.
Manifest seal_object(const std::filesystem::path& object_dir, ObjectId id, View key,
                     const std::filesystem::path& source);

// Authenticate fully into a staging path, then publish atomically to dest.
// Never truncates an existing dest before authentication succeeds.
Manifest open_object(const std::filesystem::path& object_dir, View key,
                     const std::filesystem::path& dest);

Amplification shard_object(const std::filesystem::path& object_dir, View key,
                           const std::filesystem::path& shard_dir);

Manifest repair_and_open(const std::filesystem::path& shard_dir, View key, ObjectId id,
                         std::span<const int, shard_need> which,
                         const std::filesystem::path& dest);

}  // namespace sealed::files
