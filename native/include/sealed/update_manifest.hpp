#pragma once

// Hardened Post-Quantum 4-Role TUF-style Release Update Manifest & Anti-Rollback Verifier (V3 Phase 1).
//
// Role separation & pure-PQ cryptographic bindings:
// - Root role (`SLUR2`): threshold `t`-of-`n` offline FIPS 205 `SLH-DSA-SHAKE-192s` keys delegating
//   THREE strictly pairwise-distinct online FIPS 204 `ML-DSA-65` keys (Snapshot, Timestamp, Targets).
//   Enforces strict sequential root rotation (`N -> N+1` only) with dual authorization:
//   `>= old_threshold` signatures from pinned Root N AND `>= new_threshold` signatures from Root N+1.
// - Timestamp role (`SLUM2`): short-lived `ML-DSA-65` freshness binding `(timestamp_version,
//   snapshot_version, SHA-384(snapshot_wire), expires_at)`.
// - Snapshot role (`SLUN2`): `ML-DSA-65` consistency binding `(snapshot_version, targets_version,
//   SHA-384(targets_wire), expires_at)`.
// - Targets role (`SLUT2`): `ML-DSA-65` release manifest pinning `(targets_version, expires_at)` and
//   unique `(artifact_name, platform, byte_size, SHA-384)` entries.
// - Anti-equivocation & anti-rollback state (`SLUS2`): persists `(root/snapshot/timestamp/targets
//   versions)` AND exact `SHA-384` digests of accepted metadata wires so conflicting signed metadata
//   at identical version numbers ALWAYS fails closed. Reloads persisted disk state before verifying
//   so stale in-memory state cannot regress monotonic versions.
//
// Security honesty boundary: atomic disk persistence (`fs_atomic`) guarantees crash durability, NOT
// hardware monotonic counter defense against an offline disk-image snapshot rollback adversary.

#include "sealed/crypto.hpp"
#include "sealed/fs_atomic.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::release_update {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using Sha384 = std::array<Byte, 48>;

inline constexpr std::size_t kMaxRootKeys = 7;
inline constexpr std::size_t kMaxMetadataWireBytes = 512U * 1024U;

struct Error : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct RootSignature {
  std::array<Byte, 32> key_id{};  // SHA-256(SLH-DSA-SHAKE-192s public key)
  Bytes signature;                // 16,224 B SLH-DSA-SHAKE-192s
};

struct ArtifactEntry {
  std::string name;      // bounded ASCII filename (1..128 B, no traversal)
  std::string platform;  // e.g. "linux-x86_64", "macos-arm64", "windows-x86_64", "android-arm64"
  std::uint64_t size = 0;
  Sha384 sha384{};
};

// SLUR2: Threshold offline SLH-DSA-SHAKE-192s Root metadata delegating 3 distinct ML-DSA-65 roles.
struct RootMetadata {
  std::uint64_t root_version = 1;
  std::uint64_t expires_at = 0;
  std::uint32_t root_threshold = 1;
  std::vector<Bytes> root_verify_keys;  // 1..7 pairwise-distinct 48 B SLH-DSA-SHAKE-192s keys
  Bytes snapshot_verify_key;            // 1952 B ML-DSA-65
  Bytes timestamp_verify_key;           // 1952 B ML-DSA-65
  Bytes targets_verify_key;             // 1952 B ML-DSA-65
  std::vector<RootSignature> signatures;
};

// SLUN2: Online ML-DSA-65 Snapshot metadata committing to exact Targets wire digest.
struct SnapshotMetadata {
  std::uint64_t snapshot_version = 1;
  std::uint64_t expires_at = 0;
  std::uint64_t targets_version = 1;
  Sha384 targets_wire_sha384{};
  crypto::Signature snapshot_signature{};
};

// SLUM2: Short-lived online ML-DSA-65 Timestamp metadata committing to exact Snapshot wire digest.
struct TimestampMetadata {
  std::uint64_t timestamp_version = 1;
  std::uint64_t expires_at = 0;
  std::uint64_t snapshot_version = 1;
  Sha384 snapshot_wire_sha384{};
  crypto::Signature timestamp_signature{};
};

// SLUT2: Online ML-DSA-65 Targets metadata binding platform-specific artifact SHA-384 digests.
struct TargetsMetadata {
  std::uint64_t targets_version = 1;
  std::uint64_t expires_at = 0;
  std::vector<ArtifactEntry> artifacts;
  crypto::Signature targets_signature{};
};

// SLUS2: Persisted monotonic anti-rollback & anti-equivocation verifier state.
struct VerifierState {
  std::uint64_t root_version = 0;
  std::uint64_t snapshot_version = 0;
  std::uint64_t timestamp_version = 0;
  std::uint64_t targets_version = 0;
  std::uint32_t root_threshold = 1;
  std::vector<Bytes> pinned_root_vks;
  Sha384 last_root_sha384{};
  Sha384 last_snapshot_sha384{};
  Sha384 last_timestamp_sha384{};
  Sha384 last_targets_sha384{};
};

Sha384 compute_sha384(View data);
std::array<Byte, 32> root_key_id(View slh_vk);

RootMetadata sign_root_metadata(
    std::uint64_t root_version, std::uint64_t expires_at, std::uint32_t root_threshold,
    std::vector<Bytes> next_root_vks, View snapshot_vk, View timestamp_vk, View targets_vk,
    const std::vector<const crypto::RecoverySigningKey*>& signing_keys);
Bytes encode_root_metadata(const RootMetadata& m);
RootMetadata decode_root_metadata(View wire);

SnapshotMetadata sign_snapshot_metadata(std::uint64_t snapshot_version, std::uint64_t expires_at,
                                        std::uint64_t targets_version, View targets_wire,
                                        const crypto::SigningKey& snapshot_key);
Bytes encode_snapshot_metadata(const SnapshotMetadata& m);
SnapshotMetadata decode_snapshot_metadata(View wire);

TimestampMetadata sign_timestamp_metadata(std::uint64_t timestamp_version, std::uint64_t expires_at,
                                          std::uint64_t snapshot_version, View snapshot_wire,
                                          const crypto::SigningKey& timestamp_key);
Bytes encode_timestamp_metadata(const TimestampMetadata& m);
TimestampMetadata decode_timestamp_metadata(View wire);

TargetsMetadata sign_targets_metadata(std::uint64_t targets_version, std::uint64_t expires_at,
                                      std::vector<ArtifactEntry> artifacts,
                                      const crypto::SigningKey& targets_key);
Bytes encode_targets_metadata(const TargetsMetadata& m);
TargetsMetadata decode_targets_metadata(View wire);

void save_verifier_state(const std::filesystem::path& path, const VerifierState& st);
VerifierState load_verifier_state(const std::filesystem::path& path);

// Full 4-role PQ TUF verification:
//  1. Reloads persisted SLUS2 disk state if present (defeating stale in-memory state).
//  2. Verifies Root (threshold SLH-DSA-SHAKE-192s, sequential N->N+1, dual old+new auth on rotation,
//     exact SHA-384 pinning if version == N).
//  3. Verifies Timestamp -> Snapshot -> Targets chain (distinct ML-DSA-65 keys, expiry, monotonic
//     versions, exact SHA-384 pinning on equal versions).
//  4. Verifies exact (artifact_name, platform, size, SHA-384) against artifact_bytes.
//  5. Atomically persists updated SLUS2 state ONLY after every check passes.
ArtifactEntry verify_release_artifact(VerifierState& state,
                                      const std::filesystem::path& state_path, View root_wire,
                                      View timestamp_wire, View snapshot_wire, View targets_wire,
                                      std::string_view artifact_name,
                                      std::string_view expected_platform, View artifact_bytes,
                                      std::uint64_t now_s);

// TOCTOU-safe file variant: reads artifact file once via symlink-safe bounded reader, verifies the
// entire 4-role PQ TUF chain, and atomically stages the verified bytes to `verified_out_path`.
ArtifactEntry verify_and_stage_release_file(
    VerifierState& state, const std::filesystem::path& state_path, View root_wire,
    View timestamp_wire, View snapshot_wire, View targets_wire, std::string_view artifact_name,
    std::string_view expected_platform, const std::filesystem::path& downloaded_artifact_path,
    const std::filesystem::path& verified_out_path, std::uint64_t now_s,
    std::size_t max_artifact_bytes = fs_atomic::kDefaultMaxFileBytes);

}  // namespace sealed::release_update
