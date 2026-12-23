#pragma once

// Controlled development network directory (V2-13):
// Independently authorized ML-DSA-65 node descriptors (node PoP + distinct Directory
// Authority issuer signature), hash-chained freshness-bounded checkpoints, durable
// Byzantine-tolerant witness quorum nodes (3-of-4 for f=1), durable monotonic client
// checkpoint tracking, verifiable equivocation evidence, and signed authority/witness
// trust transitions.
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
inline constexpr std::size_t kMaxNetworkWireBytes = 262144;
inline constexpr std::size_t kMaxWitnessCount = 64;
// Upper bound for the controlled directory, including checkpoints received from other nodes.
inline constexpr std::uint64_t kMaxCheckpointLifetimeSeconds = 300;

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

// Hash-chained, epoch-bound, authority-signed directory checkpoint.
struct DirectoryCheckpoint {
  std::uint64_t sequence = 0;
  std::uint64_t epoch = 1;
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  NodeId operator_id{};
  Digest authority_key_id{};        // SHA-256(authority ML-DSA-65 verify key)
  Digest witness_set_digest{};      // Canonical WitnessQuorum::digest()
  Digest prev_checkpoint_digest{};  // All-zero for sequence == 1; checkpoint_digest(prev) for > 1
  Digest state_digest{};            // Canonical digest over active descriptors + revoked set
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

// A checkpoint paired with witness endorsements (used for multi-step chain catch-up).
struct SignedCheckpoint {
  DirectoryCheckpoint checkpoint{};
  std::vector<WitnessEndorsement> endorsements;
};

// Cryptographic proof that the Directory Authority signed two mutually inconsistent checkpoints.
struct EquivocationEvidence {
  DirectoryCheckpoint first{};
  DirectoryCheckpoint second{};
};

// Explicit dual-authority + outgoing-witness-quorum-endorsed trust transition for
// authority key rotation and/or witness-set updates.
struct TrustTransition {
  std::uint64_t from_epoch = 0;
  std::uint64_t to_epoch = 0;
  std::uint64_t at_sequence = 0;
  Digest anchor_checkpoint_digest{};  // All-zero iff at_sequence == 0
  std::uint64_t issued_at = 0;
  std::uint64_t expires_at = 0;
  NodeId operator_id{};
  Bytes new_authority_verify_key;  // ML-DSA-65 public key (1952 bytes)
  Digest new_witness_set_digest{};
  crypto::Signature prev_authority_signature{};
  crypto::Signature new_authority_pop_signature{};
  std::vector<WitnessEndorsement> old_quorum_endorsements;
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

// Independent k-of-n ML-DSA-65 witness quorum verifier with canonical digest, Byzantine
// intersection guarantees, freshness checks, and equivocation detection.
class WitnessQuorum {
public:
  WitnessQuorum(std::vector<WitnessKey> witnesses, std::size_t threshold);

  // Construct a Byzantine-fault-tolerant quorum tolerating `max_byzantine_faults`
  // compromised witnesses for both split-view safety (|Q1 ∩ Q2| > f) and liveness (n - k >= f).
  // Requires n >= 3f + 1 (e.g., 3-of-4 for f = 1).
  static WitnessQuorum for_byzantine_tolerance(std::vector<WitnessKey> witnesses,
                                               std::size_t max_byzantine_faults = 1);

  std::size_t threshold() const noexcept { return threshold_; }
  std::size_t size() const noexcept { return witnesses_.size(); }
  const std::vector<WitnessKey>& witnesses() const noexcept { return witnesses_; }

  // Minimum overlap between any two valid quorums: max(0, 2*threshold - n).
  std::size_t min_quorum_intersection() const noexcept;
  // Maximum Byzantine witnesses tolerated while preserving BOTH split-view safety
  // (intersection > f) and liveness (n - threshold >= f). For 2-of-3 this is 0; for 3-of-4 it is 1.
  std::size_t tolerated_byzantine_faults() const noexcept;
  // Canonical SHA-256 digest binding the threshold and sorted witness set.
  Digest digest() const;

  // Low-level stateless signing helper (prefer durable WitnessNode in operational paths).
  static WitnessEndorsement endorse(const DirectoryCheckpoint& cp, crypto::SigningKey& witness_key);
  static WitnessEndorsement endorse_transition(const TrustTransition& tr,
                                               crypto::SigningKey& witness_key);

  // Verify authority signature, authority_key_id, witness_set_digest, freshness window
  // [issued_at, expires_at), and at least `threshold` distinct pinned witness signatures.
  bool verify_checkpoint(const DirectoryCheckpoint& cp,
                         const std::vector<WitnessEndorsement>& endorsements,
                         View authority_verify_key, std::uint64_t now) const;

  // Verify a signed TrustTransition under the outgoing authority key and this outgoing quorum.
  bool verify_trust_transition(const TrustTransition& tr, View current_authority_verify_key,
                               const NodeId& expected_operator, std::uint64_t expected_from_epoch,
                               std::uint64_t expected_at_sequence,
                               const Digest& expected_anchor_digest, std::uint64_t now) const;

  // True if two authority-signed checkpoints demonstrate equivocation (same sequence with
  // divergent content, timestamp regression on advancing sequence, or broken consecutive hash link).
  static bool detect_equivocation(const DirectoryCheckpoint& a, const DirectoryCheckpoint& b,
                                  View authority_verify_key);

  // Verify every witness in this quorum is backed by a verified, unexpired Role::witness
  // descriptor operated by a pairwise distinct operator_id (prevents single-operator quorum Sybils).
  bool verify_operator_diversity(
      const std::vector<std::pair<NodeDescriptor, Bytes>>& witness_descriptors_with_auth_vk,
      std::uint64_t now) const;

private:
  std::vector<WitnessKey> witnesses_;
  std::size_t threshold_ = 0;
  Digest digest_{};
};

// Durable witness node with persistent ML-DSA-65 key (0600) and fsync'd monotonic state.
// Persists state BEFORE returning any endorsement, enforces contiguous hash-chain continuity,
// supports idempotent exact retries, refuses rollbacks/gaps/divergent views, and records
// verifiable EquivocationEvidence on disk.
class WitnessNode {
public:
  static WitnessNode create(const std::filesystem::path& root, NodeId operator_id,
                            Bytes authority_verify_key, Digest witness_set_digest,
                            std::uint64_t initial_epoch = 1);
  // Create a witness node with a pre-generated key (useful when assembling a quorum before launch).
  static WitnessNode create_with_key(const std::filesystem::path& root,
                                     crypto::SigningKey witness_key, NodeId operator_id,
                                     Bytes authority_verify_key, Digest witness_set_digest,
                                     std::uint64_t initial_epoch = 1);
  // Onboard a new witness joining at a verified quorum-endorsed TrustTransition so it enforces
  // hash-chain continuity starting at tr.at_sequence + 1 / tr.anchor_checkpoint_digest.
  static WitnessNode create_from_transition(const std::filesystem::path& root,
                                            crypto::SigningKey witness_key,
                                            const TrustTransition& tr,
                                            View old_authority_verify_key,
                                            const WitnessQuorum& old_quorum,
                                            const WitnessQuorum& new_quorum, std::uint64_t now);
  static WitnessNode open(const std::filesystem::path& root);
  ~WitnessNode();
  WitnessNode(WitnessNode&&) noexcept;
  WitnessNode& operator=(WitnessNode&&) noexcept;

  const NodeId& id() const noexcept;
  WitnessKey witness_key() const;
  std::uint64_t epoch() const noexcept;
  Bytes authority_verify_key() const;
  const Digest& witness_set_digest() const noexcept;
  std::optional<DirectoryCheckpoint> latest_checkpoint() const;
  bool equivocation_detected() const noexcept;
  std::optional<EquivocationEvidence> equivocation() const;

  // Verify checkpoint authenticity, freshness, epoch, witness_set_digest, and contiguous hash-chain
  // consistency; persist durably with fsync BEFORE returning endorsement.
  WitnessEndorsement endorse_checkpoint(const DirectoryCheckpoint& cp, std::uint64_t now);

  // Verify and durably endorse an authority/witness trust transition (refuses conflicting
  // transitions for the same from_epoch).
  WitnessEndorsement endorse_trust_transition(const TrustTransition& tr,
                                              const WitnessQuorum& new_quorum, std::uint64_t now);

  // Apply a quorum-endorsed trust transition, durably updating pinned epoch, authority key, and
  // witness_set_digest.
  void apply_trust_transition(const TrustTransition& tr, const WitnessQuorum& old_quorum,
                              const WitnessQuorum& new_quorum, std::uint64_t now);

private:
  struct Impl;
  explicit WitnessNode(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

// Monotonic client-side checkpoint tracker (in-memory or durable fsync'd file):
// refuses stale/replayed sequences, enforces contiguous hash-chain continuity, detects and
// persists equivocation across restarts, supports cross-client comparison, and verifies
// signed trust transitions.
class CheckpointTracker {
public:
  CheckpointTracker();
  // Durable client tracker backed by an atomic fsync'd state file.
  static CheckpointTracker open_or_create(const std::filesystem::path& state_path,
                                          NodeId operator_id, Bytes authority_verify_key,
                                          WitnessQuorum quorum, std::uint64_t initial_epoch = 1);
  ~CheckpointTracker();
  CheckpointTracker(CheckpointTracker&&) noexcept;
  CheckpointTracker& operator=(CheckpointTracker&&) noexcept;

  bool accept(const DirectoryCheckpoint& cp, const std::vector<WitnessEndorsement>& endorsements,
              const WitnessQuorum& quorum, View authority_verify_key, std::uint64_t now);

  // Convenience overload using pinned trust state (requires open_or_create).
  bool accept(const DirectoryCheckpoint& cp, const std::vector<WitnessEndorsement>& endorsements,
              std::uint64_t now);

  // Atomically verify and accept a contiguous sequence of signed checkpoints (for catch-up).
  bool accept_chain(const std::vector<SignedCheckpoint>& chain, const WitnessQuorum& quorum,
                    View authority_verify_key, std::uint64_t now);
  bool accept_chain(const std::vector<SignedCheckpoint>& chain, std::uint64_t now);

  // Compare an external/peer checkpoint against this client's state. If equivocation is proved,
  // durably records EquivocationEvidence, halts further acceptance, and returns the evidence.
  std::optional<EquivocationEvidence> compare_checkpoint(const DirectoryCheckpoint& other,
                                                         View authority_verify_key);
  std::optional<EquivocationEvidence> compare_checkpoint(const DirectoryCheckpoint& other);

  // Apply a quorum-endorsed trust transition to update pinned epoch, authority key, and quorum.
  bool apply_trust_transition(const TrustTransition& tr, const WitnessQuorum& new_quorum,
                              std::uint64_t now);

  // Historical anchor only. Revalidate endorsements and time with accept() before use.
  std::optional<DirectoryCheckpoint> latest() const;
  std::uint64_t epoch() const noexcept;
  std::optional<Bytes> pinned_authority_verify_key() const;
  std::optional<WitnessQuorum> pinned_quorum() const;
  bool equivocation_detected() const noexcept;
  std::optional<EquivocationEvidence> equivocation() const;

private:
  struct Impl;
  explicit CheckpointTracker(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

// Public-only view. The caller provisions the exact checkpoint digest out of band.
// A verified authority signature does not replace the client's witness quorum.
class DirectorySnapshot {
public:
  static DirectorySnapshot open(const std::filesystem::path& root, const NodeId& expected_operator,
                                const Digest& expected_checkpoint, std::uint64_t now);
  const DirectoryCheckpoint& checkpoint() const noexcept { return checkpoint_; }
  const Bytes& authority_verify_key() const noexcept { return authority_vk_; }
  const std::vector<NodeDescriptor>& descriptors() const noexcept { return descriptors_; }
  bool current(std::uint64_t now) const noexcept;

private:
  DirectorySnapshot() = default;
  DirectoryCheckpoint checkpoint_{};
  Bytes authority_vk_;
  std::vector<NodeDescriptor> descriptors_;
};

// Controlled directory backed by an independent ML-DSA-65 authority signing key and a single
// atomic fsync'd directory.state snapshot.
class Directory {
public:
  // Creates a directory with an independent ML-DSA-65 authority keypair.
  static Directory create(const std::filesystem::path& root, NodeId operator_id,
                          Digest witness_set_digest = {});
  static Directory open(const std::filesystem::path& root, NodeId operator_id);
  ~Directory();
  Directory(Directory&&) noexcept;
  Directory& operator=(Directory&&) noexcept;

  const NodeId& operator_id() const noexcept;
  Bytes authority_verify_key() const;
  Digest authority_key_id() const;
  std::uint64_t epoch() const noexcept;
  const Digest& witness_set_digest() const noexcept;
  // Bind the initial witness quorum digest before signing checkpoints (sequence == 0).
  void set_witness_set_digest(const Digest& digest);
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

  // Produce a fresh, monotonic, hash-chained, authority-signed DirectoryCheckpoint and persist
  // directory.state atomically before returning.
  DirectoryCheckpoint sign_checkpoint(std::uint64_t ttl);
  std::optional<DirectoryCheckpoint> latest_checkpoint() const;
  // Write only public state into a new directory. Never advance the sequence.
  Digest export_snapshot(const std::filesystem::path& destination) const;
  // For local continuity after an interrupted export, including after expiry.
  // Authenticates the previous checkpoint only, never the freshness of the current state.
  Digest authenticated_predecessor() const;

  // Two-phase authority key rotation & witness-set transition:
  // 1) prepare_trust_transition generates a fresh ML-DSA-65 authority keypair and signs a
  //    TrustTransition with both the current and incoming authority keys.
  // 2) After collecting outgoing-quorum witness endorsements, commit_trust_transition atomically
  //    activates the new key, increments epoch, updates witness_set_digest, and re-authorizes
  //    existing active descriptors under the new authority key.
  TrustTransition prepare_trust_transition(const WitnessQuorum& new_quorum, std::uint64_t ttl);
  void commit_trust_transition(const TrustTransition& tr, const WitnessQuorum& old_quorum,
                               const WitnessQuorum& new_quorum);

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
Bytes encode_checkpoint_wire(const DirectoryCheckpoint& cp);
DirectoryCheckpoint decode_checkpoint_wire(View wire);  // strict exact length
Digest checkpoint_digest(const DirectoryCheckpoint& cp);

Bytes encode_endorsement_wire(const WitnessEndorsement& end);
WitnessEndorsement decode_endorsement_wire(View wire);  // strict exact length

Bytes encode_trust_transition_body(const TrustTransition& tr);
Bytes encode_trust_transition_wire(const TrustTransition& tr);
TrustTransition decode_trust_transition_wire(View wire);  // strict exact length

Bytes encode_equivocation_wire(const EquivocationEvidence& ev);
EquivocationEvidence decode_equivocation_wire(View wire);  // strict exact length
bool verify_equivocation_evidence(const EquivocationEvidence& ev, View authority_verify_key);

bool verify_descriptor_offline(const NodeDescriptor& desc, View authority_verify_key,
                               const NodeId& expected_operator);
bool has_role(std::uint8_t roles, Role role) noexcept;

}  // namespace sealed::network
