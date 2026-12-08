#pragma once

// Controlled development network directory (V2-13):
// Independently authorized ML-DSA-65 node descriptors (node PoP + distinct Directory
// Authority issuer signature), authenticated freshness-bounded checkpoints, k-of-n
// witness quorum verification, and equivocation detection.
// Not permissionless admission, Outfox, or public routing.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::network {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using NodeId = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;

inline constexpr std::uint32_t kControlledDevProfile = 1;
inline constexpr std::uint8_t kValidRolesMask = 1 | 2 | 4 | 8 | 16;
inline constexpr std::size_t kMaxDescriptorFileBytes = 16384;

enum class Role : std::uint8_t {
  mailbox = 1,
  relay = 2,
  storage = 4,
  witness = 8,
  sfu = 16,
};

struct Limits {
  std::uint64_t max_bytes_per_day = 64 * 1024 * 1024;
  std::uint32_t max_objects_per_day = 10'000;
  std::uint32_t max_connections = 256;
};

// Descriptor carries BOTH proof-of-possession by the node key AND independent
// authorization by the Directory Authority issuer key. Self-signed descriptors
// without a valid authority_signature are always rejected.
struct NodeDescriptor {
  NodeId id{};
  NodeId operator_id{};
  std::uint32_t network_profile = kControlledDevProfile;
  std::uint64_t revision = 1;
  std::uint8_t roles = 0;
  std::uint64_t not_before = 0;
  std::uint64_t not_after = 0;
  Limits limits{};
  Bytes verify_key;                       // ML-DSA-65 node public key (1952 bytes)
  crypto::Signature node_signature{};     // ML-DSA-65 PoP by node key over body
  crypto::Signature authority_signature{};  // ML-DSA-65 authorization by Directory Authority
};

struct DirectoryCheckpoint {
  std::uint64_t sequence = 0;
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  NodeId operator_id{};
  Digest state_digest{};
  crypto::Signature authority_signature{};
};

struct WitnessEndorsement {
  NodeId witness_id{};  // SHA-256(witness ML-DSA-65 verify key)
  crypto::Signature signature{};
};

struct WitnessKey {
  NodeId id{};
  Bytes verify_key;
};

struct AdmissionPolicy {
  // Explicitly false for the controlled network. Permissionless remains blocked.
  bool permissionless = false;
  bool allow_anonymous = false;
  std::string blocker =
      "no reviewed PQ-compatible anonymous admission / Sybil resistance available";
};

class Denied : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// Independent k-of-n ML-DSA-65 witness quorum verifier with freshness and equivocation checks.
class WitnessQuorum {
public:
  WitnessQuorum(std::vector<WitnessKey> witnesses, std::size_t threshold);

  // Sign a directory checkpoint as a witness (test/witness node helper).
  static WitnessEndorsement endorse(const DirectoryCheckpoint& cp, crypto::SigningKey& witness_key);

  // Verify authority signature, freshness window [issued_at, expires_at), and at least
  // `threshold` distinct pinned witness signatures.
  bool verify_checkpoint(const DirectoryCheckpoint& cp,
                         const std::vector<WitnessEndorsement>& endorsements,
                         View authority_verify_key, std::uint64_t now) const;

  // True if two authority-signed checkpoints demonstrate equivocation (same sequence with
  // divergent state_digest, or sequence advance with regressed issued_at).
  static bool detect_equivocation(const DirectoryCheckpoint& a, const DirectoryCheckpoint& b,
                                  View authority_verify_key);

private:
  std::vector<WitnessKey> witnesses_;
  std::size_t threshold_ = 0;
};

// Monotonic client-side checkpoint tracker: refuses stale/replayed sequences and flags equivocation.
class CheckpointTracker {
public:
  bool accept(const DirectoryCheckpoint& cp, const std::vector<WitnessEndorsement>& endorsements,
              const WitnessQuorum& quorum, View authority_verify_key, std::uint64_t now);
  std::optional<DirectoryCheckpoint> latest() const;
  bool equivocation_detected() const noexcept;

private:
  std::optional<DirectoryCheckpoint> latest_;
  bool equivocated_ = false;
};

// Controlled directory backed by an independent ML-DSA-65 authority signing key.
class Directory {
public:
  // Creates a directory with an independent ML-DSA-65 authority keypair.
  static Directory create(const std::filesystem::path& root, NodeId operator_id);
  static Directory open(const std::filesystem::path& root, NodeId operator_id);
  ~Directory();
  Directory(Directory&&) noexcept;
  Directory& operator=(Directory&&) noexcept;

  const NodeId& operator_id() const noexcept;
  Bytes authority_verify_key() const;
  void set_clock(std::uint64_t now) noexcept;
  const AdmissionPolicy& admission() const noexcept;

  // Signs PoP with node_key AND independent authorization with this directory's authority key.
  NodeDescriptor provision(crypto::SigningKey& node_key, std::uint8_t roles, std::uint64_t ttl,
                           Limits limits);

  // Publish an externally constructed descriptor ONLY if both node PoP and authority_signature
  // verify under this directory's authority key, operator_id matches, and revision advances.
  void publish_authorized(const NodeDescriptor& desc);

  std::optional<NodeDescriptor> lookup(const NodeId& id) const;
  void revoke(const NodeId& id);
  bool authorized(const NodeId& id, Role role) const;
  std::vector<NodeDescriptor> list() const;

  // Produce a fresh, monotonic, authority-signed DirectoryCheckpoint over the active+revoked set.
  DirectoryCheckpoint sign_checkpoint(std::uint64_t ttl);

  // Verify an externally presented descriptor against this directory's authority key,
  // operator_id, and revocation state. Rejects self-signed descriptors without valid authority sig.
  bool verify_published(const NodeDescriptor& desc) const;

private:
  struct Impl;
  explicit Directory(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

Bytes encode_descriptor_body(const NodeDescriptor& desc);
Bytes encode_descriptor_wire(const NodeDescriptor& desc);
NodeDescriptor decode_descriptor_wire(View wire);  // strict exact length, rejects trailing bytes
Digest descriptor_digest(const NodeDescriptor& desc);
Bytes encode_checkpoint_body(const DirectoryCheckpoint& cp);
bool verify_descriptor_offline(const NodeDescriptor& desc, View authority_verify_key,
                               const NodeId& expected_operator);
bool has_role(std::uint8_t roles, Role role) noexcept;

}  // namespace sealed::network
