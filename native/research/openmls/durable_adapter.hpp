#pragma once

// Isolated experimental durable OpenMLS 0x0021 adapter & non-circular bulk artifact transport.
// Built ONLY under -DSEALED_RESEARCH_MLS=ON; never linked into sealed-client/cli/desktop while
// Gate G remains open.

#include "sealed/client.hpp"
#include "sealed/crypto.hpp"
#include "sealed/streaming_files.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace sealed::research_mls {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

enum class GroupRole : std::uint8_t {
  member = 0,
  admin = 1,
};

struct VerifiedMlsMember {
  std::uint32_t leaf_index = 0;
  GroupRole role = GroupRole::member;
  client::VerifiedDeviceCredential device_cred;
  Bytes mls_leaf_vk;
};

struct MlsPolicyContext {
  // Trusted account root public keys indexed by AccountId.
  std::map<client::AccountId, Bytes> trusted_account_roots;
  // Devices revoked via verified root-signed SLRV1 records.
  std::set<client::DeviceId> revoked_devices;
  std::int64_t now_s = 0;
  // When supplied, require the exact enrolled SLML1 bytes, including the
  // signed role, device and leaf. An explicitly empty map authorizes nobody.
  std::optional<std::map<std::uint32_t, Bytes>> enrolled_leaves;

  void trust_root_vk(View root_vk);
  void apply_revocation_wire(View slrv1_wire);
};

// Creates a device-signed SLML1 credential binding a root-signed SLCR1 device credential,
// a GroupRole, and the device's OpenMLS ML-DSA-65 leaf verification key.
Bytes make_mls_credential_binding(View slcr1_wire, const crypto::SigningKey& device_signing_key,
                                  View mls_leaf_vk, GroupRole role, std::int64_t now_s = 0);

// Verifies the full AccountRoot -> SLCR1 -> SLML1 -> mls_leaf_vk chain and checks revocations.
VerifiedMlsMember verify_mls_credential_binding(View slml1_wire, View expected_leaf_vk,
                                                const MlsPolicyContext& policy,
                                                std::uint32_t leaf_index = 0);

struct CommitResult {
  Bytes commit_wire;
  Bytes welcome_wire;  // non-empty for add_members
  std::uint64_t epoch = 0;
  Bytes epoch_authenticator;
};

struct InboundCommitInfo {
  std::uint64_t epoch = 0;
  Bytes epoch_authenticator;
  bool active = false;
  bool changed_membership = false;
  VerifiedMlsMember committer;
  std::vector<VerifiedMlsMember> members;
};

struct GroupSnapshotInfo {
  std::uint64_t epoch = 0;
  Bytes epoch_authenticator;
  bool active = false;
  bool forked = false;
  std::vector<VerifiedMlsMember> members;
};

// Supplied by the controlled test's independent ordering fixture.
// Never infer authorization from a Welcome itself.
struct RecoveryHead {
  Bytes group_id;
  std::uint64_t epoch;
  Bytes authenticator;
};

struct ReceivedAppMessage {
  Bytes plaintext;
  VerifiedMlsMember sender;
};

// Encrypted, atomically persisted experimental OpenMLS 0x0021 device state.
// Survives real OS process restarts; never stores plaintext MLS keys or group state on disk.
class DurableMlsDevice {
public:
  static DurableMlsDevice create(const std::filesystem::path& state_path,
                                 const std::array<Byte, 32>& storage_key, View slcr1_wire,
                                 const crypto::SigningKey& device_signing_key, GroupRole role,
                                 std::int64_t now_s = 0);

  static DurableMlsDevice reopen(const std::filesystem::path& state_path,
                                 const std::array<Byte, 32>& storage_key);

  GroupRole role() const noexcept { return role_; }
  bool is_forked() const noexcept { return forked_; }
  const Bytes& leaf_verify_key() const noexcept { return leaf_vk_; }
  const Bytes& credential_wire() const noexcept { return slml1_cred_; }

  // Creates a fresh one-time MLS KeyPackage (0x0021) and persists the private init key atomically.
  Bytes create_key_package();

  // Validates an external KeyPackage's suite (0x0021) and Sealed SLCR1+SLML1 chain.
  static VerifiedMlsMember inspect_and_verify_key_package(View kp_wire,
                                                          const MlsPolicyContext& policy);

  // Admin creates a new 0x0021 group.
  GroupSnapshotInfo create_group(View group_id, const MlsPolicyContext& policy);

  // Admin adds one or more verified KeyPackages (fails closed if caller is not admin or any KP invalid).
  CommitResult add_members(View group_id, const std::vector<Bytes>& key_packages,
                           const MlsPolicyContext& policy);

  // Joins a group from Welcome, verifying every existing member's SLCR1+SLML1 chain BEFORE persisting.
  std::pair<Bytes, GroupSnapshotInfo> join_welcome(View welcome_wire,
                                                   const MlsPolicyContext& policy);

  // Processes an inbound Commit transactionally: enforces admin-only add/remove policy and verifies
  // all resulting members' credentials BEFORE persisting the new encrypted state.
  InboundCommitInfo process_commit(View group_id, View commit_wire, const MlsPolicyContext& policy);

  // Performs an ML-KEM-768 leaf self-update (PCS key refresh).
  CommitResult self_update(View group_id);

  // Admin removes a member leaf and rekeys.
  CommitResult remove_member(View group_id, std::uint32_t leaf_index);

  // Protects an application message (refuses if group is forked or inactive).
  Bytes protect_app(View group_id, View plaintext);

  // Unprotects & authenticates an application message (rejects tamper, replay, cross-fork, revoked sender).
  ReceivedAppMessage unprotect_app(View group_id, View ciphertext, const MlsPolicyContext& policy);

  // Inspects persisted group state (useful after process restart).
  GroupSnapshotInfo group_info(View group_id, const MlsPolicyContext& policy) const;

  // Compares local (epoch, epoch_authenticator) against an observed canonical authenticator;
  // if divergent, atomically marks the group forked and blocks application delivery until recovery.
  bool check_and_mark_fork(View group_id, std::uint64_t expected_epoch,
                           View expected_epoch_authenticator);

  // Purges an inactive (removed) group entry from local encrypted storage so this device can
  // cleanly accept a fresh admin-authorized Welcome if re-added to the same GroupId.
  // Fails closed if the group is still active.
  void purge_inactive_group(View group_id);

  // Explicit authorized fork recovery: joins a fresh admin-issued Welcome for the canonical group
  // after verifying all members' SLCR1 credentials, preserving this device's identity and clearing fork.
  std::pair<Bytes, GroupSnapshotInfo> recover_from_fork(View admin_welcome_wire,
                                                        const MlsPolicyContext& policy,
                                                        const RecoveryHead& approved);

private:
  DurableMlsDevice() = default;
  std::pair<Bytes, GroupSnapshotInfo> join_verified(View welcome_wire, const MlsPolicyContext& policy,
                                                      const RecoveryHead* approved = nullptr);
  void persist_atomic(Bytes next_state, bool next_forked, View new_fork = {});
  Bytes fork_id_;
  std::optional<std::array<Byte, 32>> disk_digest_;

  std::filesystem::path state_path_;
  std::array<Byte, 32> storage_key_{};
  GroupRole role_ = GroupRole::member;
  bool forked_ = false;
  Bytes leaf_vk_;
  Bytes slml1_cred_;
  Bytes rust_state_;
};

// ============================================================================
// Non-Circular Bulk Commit / Welcome Transport (ML-KEM-768 + streaming_files)
// ============================================================================

enum class BulkArtifactKind : std::uint8_t {
  welcome = 1,
  commit = 2,
};

struct BulkRecipientKey {
  client::DeviceId device_id{};
  Bytes ml_kem_768_pk;
};

struct BulkRecipientEnvelope {
  client::DeviceId device_id{};
  Bytes kem_ciphertext;  // 1088-byte ML-KEM-768 ciphertext
  std::array<Byte, 12> nonce{};
  Bytes ciphertext_and_tag;  // AES-256-GCM over (object_key(32) || manifest_wire)
};

struct SealedBulkArtifact {
  streaming_files::ObjectId object_id{};
  streaming_files::ObjectManifest manifest;
  std::vector<BulkRecipientEnvelope> envelopes;
};

// Seals a large Commit or Welcome blob into 3-of-5 striped RS shards (Tink AES256_GCM_HKDF_1MB)
// and wraps (object_key || manifest) independently per recipient via ML-KEM-768 + HKDF-SHA-384 +
// AES-256-GCM — zero circular dependency on the MLS epoch key.
SealedBulkArtifact seal_bulk_group_artifact(
    View artifact_bytes, View group_id, std::uint64_t target_epoch, BulkArtifactKind kind,
    const std::vector<BulkRecipientKey>& recipients, const std::filesystem::path& object_dir,
    const streaming_files::StreamOptions& stream_opts = {});

// Recipient decapsulates their per-device ML-KEM-768 envelope, verifies manifest integrity,
// and reconstructs + Tink-decrypts the bulk Commit/Welcome from any 3 surviving RS shards.
Bytes open_bulk_group_artifact(const BulkRecipientEnvelope& envelope,
                               const crypto::KemPrivate& recipient_kem_key, View group_id,
                               std::uint64_t target_epoch, BulkArtifactKind kind,
                               const std::filesystem::path& shards_dir,
                               const std::array<int, 3>& survivor_indices,
                               const std::filesystem::path& scratch_dir,
                               const streaming_files::StreamOptions& stream_opts = {});

}  // namespace sealed::research_mls
