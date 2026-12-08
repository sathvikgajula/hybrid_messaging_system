#pragma once

// Bounded-memory streaming file encryption (Tink AES256_GCM_HKDF_1MB wire format)
// and striped 3-of-5 Reed-Solomon erasure coding for up to 4 GiB attachments.
//
// Security boundaries:
// - Hard 4 GiB (4,294,967,296 bytes) plaintext ceiling enforced before I/O.
// - Exact Tink AES256_GCM_HKDF_1MB wire format (40-byte header = [40] || 32B salt ||
//   7B nonce prefix; HKDF-SHA256 derived 256-bit key bound to associated data; 1 MiB
//   ciphertext segments; 12B nonce = prefix || be32(segment) || last_flag).
// - Supports both the isolated upstream Tink helper process (key + AAD passed strictly
//   over an anonymous stdin pipe, never argv/env/files) and portable OpenSSL 3.5+ EVP
//   streaming with identical wire format, cross-verified bidirectionally.
// - Striped 3-of-5 GF(2^8) systematic Reed-Solomon operates in O(1) bounded memory
//   (256 KiB per shard per stripe = 768 KiB input stripe) over already-authenticated
//   Tink ciphertext (no redundant double encryption, no 16 MiB record cap).
// - Manifest is HMAC-SHA384 authenticated under an HKDF-SHA384 domain-separated key
//   binding object_id, sizes, plaintext/ciphertext SHA-256, stripe layout, and all 5
//   shard SHA-256 digests.
// - Resumable transfer checkpoints bind source size + SHA-256 commitment; mutated
//   sources are refused so keys/streams are never mixed across modified inputs.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <string>

namespace sealed::streaming_files {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

using ObjectId = std::array<Byte, 16>;
using ObjectKey = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;
using ManifestMac = std::array<Byte, 48>;

// Hard architectural ceiling: 4 GiB exact (4,294,967,296 bytes).
inline constexpr std::uint64_t kMaxPlaintextBytes = 4294967296ULL;

// Exact Tink AES256_GCM_HKDF_1MB parameters.
inline constexpr std::uint32_t kTinkHeaderBytes = 40;
inline constexpr std::uint32_t kTinkSaltBytes = 32;
inline constexpr std::uint32_t kTinkNoncePrefixBytes = 7;
inline constexpr std::uint32_t kTinkTagBytes = 16;
inline constexpr std::uint32_t kTinkCiphertextSegmentBytes = 1048576U;  // 1 MiB
inline constexpr std::uint32_t kTinkFirstPlaintextSegmentBytes =
    kTinkCiphertextSegmentBytes - kTinkHeaderBytes - kTinkTagBytes;     // 1,048,520 B
inline constexpr std::uint32_t kTinkPlaintextSegmentBytes =
    kTinkCiphertextSegmentBytes - kTinkTagBytes;                        // 1,048,560 B

// Striped 3-of-5 Reed-Solomon parameters (O(1) bounded memory).
inline constexpr int kShardTotal = 5;
inline constexpr int kShardNeed = 3;
inline constexpr std::uint32_t kDefaultStripeChunkBytes = 256U * 1024U;  // 256 KiB / shard / stripe

enum class StreamBackend {
  OpenSSLStreaming,   // Portable OpenSSL 3.5+ EVP implementing exact Tink AES256_GCM_HKDF_1MB format
  TinkHelperProcess,  // Isolated sealed-tink-stream-helper child process (stdin pipe key passing)
};

struct StreamOptions {
  StreamBackend backend = StreamBackend::OpenSSLStreaming;
  // Required when backend == StreamBackend::TinkHelperProcess.
  std::filesystem::path tink_helper_path{};
  // Per-shard stripe size for RS encoding (must be in [4096, 4 MiB]).
  std::uint32_t stripe_chunk_bytes = kDefaultStripeChunkBytes;
};

struct ObjectManifest {
  ObjectId object_id{};
  std::uint64_t plaintext_size = 0;
  std::uint64_t ciphertext_size = 0;
  Digest plaintext_sha256{};
  Digest ciphertext_sha256{};
  std::uint32_t stripe_chunk_bytes = kDefaultStripeChunkBytes;
  std::uint64_t stripe_count = 0;
  std::array<std::uint64_t, kShardTotal> shard_sizes{};
  std::array<Digest, kShardTotal> shard_sha256{};
  ManifestMac mac{};
};

struct StorageAmplification {
  std::uint64_t plaintext_bytes = 0;
  std::uint64_t ciphertext_bytes = 0;
  std::uint64_t total_shard_bytes = 0;
  double ciphertext_ratio = 0.0;
  double shard_ratio = 0.0;
};

enum class TransferPhase : std::uint8_t {
  Initialized = 1,
  Encrypted = 2,
  Sharded = 3,
  Completed = 4,
};

struct TransferCheckpoint {
  ObjectId object_id{};
  std::uint64_t source_size = 0;
  Digest source_sha256{};
  TransferPhase phase = TransferPhase::Initialized;
  std::uint64_t completed_stripes = 0;
  std::uint8_t shards_ready_mask = 0;
};

class Error : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

ObjectKey fresh_object_key();
ObjectId fresh_object_id();

// Computes streaming SHA-256 and regular file size without loading into RAM.
// Refuses symlinks and non-regular files.
Digest hash_file_streaming(const std::filesystem::path& path, std::uint64_t* out_size = nullptr);

// Pure streaming AEAD primitives (exact Tink AES256_GCM_HKDF_1MB wire format).
// Refuses inputs > kMaxPlaintextBytes, refuses symlinks, creates exclusive output.
void tink_encrypt_file(const std::filesystem::path& in_plain,
                       const std::filesystem::path& out_ct,
                       View object_key, View associated_data,
                       const StreamOptions& options = {});

void tink_decrypt_file(const std::filesystem::path& in_ct,
                       const std::filesystem::path& out_plain,
                       View object_key, View associated_data,
                       const StreamOptions& options = {});

// Canonical associated data binding object_id to the streaming AEAD ciphertext.
Bytes object_associated_data(const ObjectId& object_id);

// Serializes / parses and authenticates ObjectManifest with HMAC-SHA384.
void sign_manifest(ObjectManifest& manifest, View object_key);
void verify_manifest(const ObjectManifest& manifest, View object_key);
void write_manifest_file(const std::filesystem::path& path, const ObjectManifest& manifest);
ObjectManifest read_manifest_file(const std::filesystem::path& path, View object_key);

// Full bounded-memory pipeline:
// 1. Encrypts source -> object_dir/object.ct using Tink AES256_GCM_HKDF_1MB.
// 2. Stripes object.ct -> object_dir/shards/shard-{0..4}.bin via 3-of-5 GF(2^8) RS.
// 3. Writes authenticated object_dir/manifest.bin and commits object_dir/ready.
// Refuses > 4 GiB, symlinks, and already-existing object_dir.
ObjectManifest seal_and_shard(const std::filesystem::path& object_dir,
                              const ObjectId& object_id, View object_key,
                              const std::filesystem::path& source_path,
                              const StreamOptions& options = {});

// Resumable seal + shard with persistent TransferCheckpoint in work_dir.
// - If stop_after_phase is set (e.g. Encrypted), persists checkpoint and returns
//   before advancing further (for crash/interruption recovery testing).
// - On resume, re-verifies source_path size and SHA-256 against checkpoint; refuses
//   if source mutated (caller must allocate a fresh ObjectId + ObjectKey).
// - Never leaves unencrypted plaintext staging files behind.
ObjectManifest seal_and_shard_resumable(const std::filesystem::path& work_dir,
                                        const ObjectId& object_id, View object_key,
                                        const std::filesystem::path& source_path,
                                        const StreamOptions& options = {},
                                        TransferPhase stop_after_phase = TransferPhase::Completed);

TransferCheckpoint load_checkpoint(const std::filesystem::path& work_dir);

// Opens object_dir/object.ct directly (verifying manifest + ciphertext SHA-256 + Tink auth)
// into a private staging path, then atomically publishes to dest_path.
// Existing dest_path is NEVER modified or truncated on error.
ObjectManifest open_sealed(const std::filesystem::path& object_dir, View object_key,
                           const std::filesystem::path& dest_path,
                           const StreamOptions& options = {});

// Reconstructs the ciphertext in O(1) bounded memory from ANY 3 of 5 shards (verifying
// manifest HMAC, each selected shard SHA-256, reconstructed ciphertext SHA-256, and Tink
// streaming authentication), then atomically publishes plaintext to dest_path.
ObjectManifest reconstruct_and_open(const std::filesystem::path& shard_dir,
                                    const std::filesystem::path& manifest_path,
                                    View object_key,
                                    std::span<const int, kShardNeed> available_shards,
                                    const std::filesystem::path& dest_path,
                                    const StreamOptions& options = {});

// Repairs all missing shards in shard_dir in O(1) bounded memory from any 3 intact shards,
// verifying every input shard and every repaired shard against the authenticated manifest.
void repair_missing_shards(const std::filesystem::path& shard_dir,
                           const std::filesystem::path& manifest_path,
                           View object_key,
                           std::span<const int, kShardNeed> available_shards);

StorageAmplification compute_amplification(const ObjectManifest& manifest);

}  // namespace sealed::streaming_files
