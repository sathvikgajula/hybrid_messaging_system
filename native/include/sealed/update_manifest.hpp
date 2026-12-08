#pragma once

// Post-Quantum TUF-style Release Update Manifest Signer & Anti-Rollback Verifier (V2.1 P14).
//
// Role separation & pure-PQ cryptographic bindings:
// - Root role (`SLUR1`): signed by offline FIPS 205 `SLH-DSA-SHAKE-192s` root key (delegates
//   distinct online FIPS 204 `ML-DSA-65` Targets and Timestamp keys; supports signed root rotation).
// - Targets role (`SLUT1`): signed by delegated `ML-DSA-65` Targets key; pins release version,
//   expiry, and exact (artifact_name, byte_size, SHA-384 digest) entries.
// - Timestamp role (`SLUM1`): signed by delegated `ML-DSA-65` Timestamp key; short-lived freshness
//   commitment over (timestamp_version, targets_version, SHA-384(targets_wire), expires_at).
// - Monotonic anti-rollback persistence via cross-platform `sealed::fs_atomic::write_file_atomic`.
//
// Fail-closed: rejects rollback, expired metadata, wrong-role keys, cross-context signatures,
// unknown/mismatched targets digest, and any single-bit artifact tampering.

#include "sealed/crypto.hpp"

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

struct Error : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct ArtifactEntry {
  std::string name;      // bounded ASCII filename (1..128 B, no path traversal)
  std::uint64_t size = 0;
  Sha384 sha384{};
};

// SLUR1: Offline SLH-DSA-SHAKE-192s Root metadata delegating online ML-DSA-65 Targets & Timestamp.
struct RootMetadata {
  std::uint64_t root_version = 1;
  std::uint64_t expires_at = 0;
  Bytes root_verify_key;       // 48 B SLH-DSA-SHAKE-192s (next/active root key)
  Bytes targets_verify_key;    // 1952 B ML-DSA-65
  Bytes timestamp_verify_key;  // 1952 B ML-DSA-65 (must differ from targets_verify_key)
  Bytes root_signature;        // 16224 B SLH-DSA-SHAKE-192s by pinned/previous root key
};

// SLUT1: Online ML-DSA-65 Targets metadata binding release version and SHA-384 artifact digests.
struct TargetsMetadata {
  std::uint64_t targets_version = 1;
  std::uint64_t expires_at = 0;
  std::vector<ArtifactEntry> artifacts;
  crypto::Signature targets_signature{};  // 3309 B ML-DSA-65
};

// SLUM1: Short-lived ML-DSA-65 Timestamp metadata preventing freeze attacks.
struct TimestampMetadata {
  std::uint64_t timestamp_version = 1;
  std::uint64_t expires_at = 0;
  std::uint64_t targets_version = 1;
  Sha384 targets_wire_sha384{};
  crypto::Signature timestamp_signature{};  // 3309 B ML-DSA-65
};

// Persisted monotonic anti-rollback state (SLUS1).
struct VerifierState {
  std::uint64_t root_version = 0;
  std::uint64_t targets_version = 0;
  std::uint64_t timestamp_version = 0;
  Bytes pinned_root_vk;  // 48 B SLH-DSA-SHAKE-192s
};

Sha384 compute_sha384(View data);

RootMetadata sign_root_metadata(std::uint64_t root_version, std::uint64_t expires_at,
                                View next_root_vk, View targets_vk, View timestamp_vk,
                                const crypto::RecoverySigningKey& signing_root_key);
Bytes encode_root_metadata(const RootMetadata& m);
RootMetadata decode_root_metadata(View wire);

TargetsMetadata sign_targets_metadata(std::uint64_t targets_version, std::uint64_t expires_at,
                                      std::vector<ArtifactEntry> artifacts,
                                      const crypto::SigningKey& targets_key);
Bytes encode_targets_metadata(const TargetsMetadata& m);
TargetsMetadata decode_targets_metadata(View wire);

TimestampMetadata sign_timestamp_metadata(std::uint64_t timestamp_version, std::uint64_t expires_at,
                                          std::uint64_t targets_version, View targets_wire,
                                          const crypto::SigningKey& timestamp_key);
Bytes encode_timestamp_metadata(const TimestampMetadata& m);
TimestampMetadata decode_timestamp_metadata(View wire);

void save_verifier_state(const std::filesystem::path& path, const VerifierState& st);
VerifierState load_verifier_state(const std::filesystem::path& path);

// Full PQ TUF verification: validates Root (SLH-DSA-SHAKE-192s), Timestamp (ML-DSA-65),
// Targets (ML-DSA-65), monotonic anti-rollback, freshness, and exact SHA-384 artifact digest.
// Updates & atomically persists VerifierState ONLY after every check passes!
ArtifactEntry verify_release_artifact(VerifierState& state,
                                      const std::filesystem::path& state_path, View root_wire,
                                      View timestamp_wire, View targets_wire,
                                      std::string_view artifact_name, View artifact_bytes,
                                      std::uint64_t now_s);

}  // namespace sealed::release_update
