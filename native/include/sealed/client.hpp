#pragma once

// Shared native client application service. CLI and desktop call this layer only.
// Does not establish messaging sessions, contact the network, or fabricate success.
// Account metadata, contacts, trust state, ML-DSA-65 identity keys, device credentials,
// and import provenance live inside the encrypted SQLCipher vault and require an unlocked session.

#include "sealed/crypto.hpp"
#include "sealed/direct_session.hpp"
#include "sealed/platform.hpp"
#include "sealed/vault.hpp"

#include <array>
#include <cstdint>
#include <exception>
#include <limits>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::client {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using storage::Id;
using AccountId = std::array<Byte, 32>;
using DeviceId = std::array<Byte, 32>;
using PeerId = std::array<Byte, 32>;

enum class Availability : std::uint8_t {
  unavailable = 0,       // required protocol path not authorized for use
  research_only = 1,     // harness exists; not linked into messaging mode
  development_only = 2,  // synthetic local component; no public network
  ready = 3,             // not claimed for any messaging protocol yet
};

struct ProtocolStatus {
  Availability direct_session = Availability::unavailable;
  Availability group_mls = Availability::unavailable;
  Availability transport = Availability::development_only;
  Availability mailbox = Availability::development_only;
  Availability files = Availability::development_only;
  Availability vault = Availability::development_only;
  Availability media = Availability::research_only;
  Availability network = Availability::development_only;
  Availability platform = Availability::development_only;
  std::string direct_reason =
      "gate D production review open; owner-selected D2b dev candidate available via explicit d2b_* APIs";
  std::string group_reason =
      "gate G open: isolated durable OpenMLS 0x0021 research adapter only; 2nd-impl interop & review open";
  std::string transport_reason =
      "pure-PQ TLS 1.3 + persistent H2 TCP + H3 UDP loopback daemons; public WAN open";
  std::string mailbox_reason =
      "SQLite WAL schema v2 O(1) counters + ML-DSA receipts + ShardStore; permissionless admission open";
  std::string files_reason =
      "Tink AES256_GCM_HKDF_1MB (CI verified) + 3-of-5 RS + 4 GiB 5-node network soak; WAN soak open";
  std::string media_reason = "SFrame research harness; no PQ session-derived call keys";
  std::string network_reason =
      "durable 3-of-4 Byzantine witness directory & loopback daemons; permissionless blocked";
  std::string platform_reason =
      "SLWK v2 Argon2id wrap + encrypted SQLCipher schema 12 metadata; mobile hardware verification open";
};

enum class Trust : std::uint8_t { unverified = 0, locally_marked = 1 };

struct Account {
  AccountId account{};
  DeviceId device{};
  std::string label;
};

struct Contact {
  PeerId peer{};
  std::string label;
  Trust trust = Trust::unverified;
  bool key_changed = false;
  bool identity_pinned = false;
  bool verified() const noexcept {
    return identity_pinned && !key_changed && trust == Trust::locally_marked;
  }
};

struct ImportProvenance {
  std::array<Byte, 16> import_id{};
  std::array<Byte, 32> source_sha256{};
  bool complete = false;
  std::uint32_t imported_rows = 0;
};

struct OutboxEntry {
  Id op{};
  Id stream{};
  Bytes wire;
};

enum class DeviceRole : std::uint8_t { primary_root = 0, linked = 1 };
enum class DeviceStatus : std::uint8_t { active = 0, revoked = 1 };
enum class CredentialPurpose : std::uint8_t {
  primary_genesis = 0,
  device_link = 1,
  device_rotation = 2,
};

struct DeviceInfo {
  DeviceId device{};
  std::string label;
  DeviceRole role = DeviceRole::primary_root;
  DeviceStatus status = DeviceStatus::active;
  std::int64_t issued_at_s = 0;
  std::int64_t revoked_at_s = 0;
  bool is_self = false;
};

struct HistoryItem {
  Id op{};
  Id stream{};
  crypto::Secret payload{0};
};

struct PrivacySettings {
  std::uint32_t retention_days = 14;
  std::uint32_t auto_lock_minutes = 15;
  bool hide_previews_when_locked = true;
  bool no_clobber_downloads = true;
};

struct NetworkEndpoint {
  std::string role;          // "authority", "witness", or "mailbox" (loopback 127.0.0.1 only)
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;
  std::string ca_cert_path;
  std::string spki_pin_hex;  // 64 hex chars
};

// Verified parsed wire structures for independent peer / directory validation.
struct VerifiedDeviceLinkRequest {
  std::array<Byte, 32> request_id{};
  DeviceId device{};
  std::int64_t created_at_s = 0;
  std::int64_t expires_at_s = 0;
  std::string label;
  Bytes device_vk;
};

struct VerifiedDeviceRotationRequest {
  AccountId account{};
  std::array<Byte, 32> request_id{};
  DeviceId old_device{};
  DeviceId new_device{};
  std::int64_t created_at_s = 0;
  std::int64_t expires_at_s = 0;
  Bytes new_device_vk;
  crypto::Signature old_device_sig{};
  Bytes signable_body;
};

struct VerifiedDeviceCredential {
  AccountId account{};
  DeviceId approver_device{};
  std::array<Byte, 32> request_id{};
  DeviceId device{};
  CredentialPurpose purpose = CredentialPurpose::device_link;
  DeviceRole role = DeviceRole::linked;
  std::int64_t issued_at_s = 0;
  std::int64_t expires_at_s = 0;
  DeviceId prev_device{};  // all-zero unless purpose == device_rotation
  Bytes root_vk;
  Bytes device_vk;
  crypto::Signature root_signature{};
};

struct VerifiedDeviceRevocation {
  AccountId account{};
  DeviceId revoked_device{};
  std::int64_t revoked_at_s = 0;
  Bytes root_vk;
  crypto::Signature root_signature{};
};

// Standalone peer/directory verifiers (fail closed on self-signed, tampered, expired, or trailing bytes).
VerifiedDeviceLinkRequest verify_device_link_request(View wire, std::int64_t now_s = 0);
VerifiedDeviceRotationRequest verify_device_rotation_request(View wire, View enrolled_old_device_vk,
                                                             std::int64_t now_s = 0);
VerifiedDeviceCredential verify_device_credential(View wire, std::int64_t now_s = 0,
                                                  std::optional<AccountId> expected_account = std::nullopt);
VerifiedDeviceRevocation verify_device_revocation(View wire,
                                                  std::optional<AccountId> expected_account = std::nullopt);

// Fixed-buffer callers must be able to take the entire result before the
// corresponding vault update. Native callers that own the result need no limit.
struct DirectOutputTooSmall final : std::exception {
  DirectOutputTooSmall(std::size_t bytes, std::size_t ack_bytes) noexcept
      : required(bytes), ack_required(ack_bytes) {}
  const char* what() const noexcept override { return "direct output buffer too small"; }
  const std::size_t required;
  const std::size_t ack_required;
};

struct DirectOutputLimits {
  std::size_t capacity = std::numeric_limits<std::size_t>::max();
  std::size_t ack_capacity = std::numeric_limits<std::size_t>::max();

  void require(std::size_t bytes, std::size_t ack_bytes = 0) const {
    if (bytes > capacity || ack_bytes > ack_capacity)
      throw DirectOutputTooSmall(bytes, ack_bytes);
  }
};

struct DirectSendResult {
  Id msg_id{};
  direct::SessionId session_id{};
  std::uint64_t epoch = 0;
  std::uint64_t msg_index = 0;
  bool initiated_new_session = false;
  Bytes wire;
};

enum class DirectWireEvent : std::uint8_t {
  received_init = 0,
  received_message = 1,
  received_ack = 2,
};

struct DirectReceiveResult {
  DirectWireEvent kind = DirectWireEvent::received_message;
  DeviceId peer_device{};
  direct::SessionId session_id{};
  std::uint64_t epoch = 0;
  std::uint64_t msg_index = 0;
  crypto::Secret plaintext{0};
  Bytes ack_wire;  // non-empty for received_init and received_message
  bool key_confirmed_now = false;
  bool kem_ratcheted_now = false;
  bool superseded = false;
};

enum class DirectMessageDirection : std::uint8_t { outgoing = 0, incoming = 1 };
enum class DirectMessageStatus : std::uint8_t { queued = 0, acked = 1, received = 2 };
enum class DirectDelivery { preview_mailbox, external };

struct DirectMessage {
  Id msg_id{};
  DeviceId peer_device{};
  DirectMessageDirection direction = DirectMessageDirection::outgoing;
  std::uint64_t epoch = 0;
  std::uint64_t msg_index = 0;
  DirectMessageStatus status = DirectMessageStatus::queued;
  std::int64_t timestamp_s = 0;
  crypto::Secret body{0};
  storage::MessageDispatch dispatch;
};

// Exact encrypted outbound wire committed atomically with the D2b ratchet inside SQLCipher.
// Enables crash-safe idempotent outbox recovery without ever re-encrypting or rolling back the ratchet.
struct DirectPendingWire {
  Id msg_id{};
  DeviceId peer_device{};
  std::uint64_t epoch = 0;
  std::uint64_t msg_index = 0;
  Bytes wire;
};

struct DirectSessionInfo {
  DeviceId peer_device{};
  direct::SessionId session_id{};
  bool is_initiator = false;
  bool key_confirmed = false;
  bool terminated = false;
  std::uint64_t send_epoch = 0;
  std::uint64_t recv_epoch = 0;
  std::uint64_t send_msg_index = 0;
  std::uint64_t recv_msg_index = 0;
};

class Core {
public:
  // Argon2id-wrapped vault keys via sealed-platform (SLWK v2, >=64 MiB/t=3/p=4);
  // lock clears in-memory keys and denies all private metadata/vault operations.
  static Core create_with_passphrase(const std::filesystem::path& root, View passphrase,
                                     std::string_view label = "local");
  // Step 1 of authorized device linking: new device generates its own independent vault keys
  // and ML-DSA-65 device keypair locally, stores pending state inside encrypted SQLCipher active.db,
  // and exports a PoP-signed SLRQ1 device-link request binding its exact device_id & device_vk.
  static Core create_pending_device_with_passphrase(const std::filesystem::path& root,
                                                    View passphrase,
                                                    const std::filesystem::path& request_out_path,
                                                    std::string_view label = "linked",
                                                    std::int64_t ttl_seconds = 600,
                                                    std::int64_t now_s_override = 0);
  static Core open_with_passphrase(const std::filesystem::path& root, View passphrase);
#if defined(__APPLE__) && defined(SEALED_HAVE_KEYCHAIN)
  // Username-only onboarding: random wrap key in macOS Keychain; vault keys stay file-local SLWK.
  static Core create_with_keychain(const std::filesystem::path& root, std::string_view label,
                                   std::string_view keychain_service = "dev.sealed.preview");
  static Core open_with_keychain(const std::filesystem::path& root,
                                 std::string_view keychain_service = "dev.sealed.preview");
  // After authenticated passphrase unlock, re-wrap vault keys under Keychain (migration).
  void migrate_passphrase_wrap_to_keychain(View passphrase,
                                           std::string_view keychain_service = "dev.sealed.preview");
  void unlock_with_keychain(std::string_view keychain_service = "dev.sealed.preview");
#endif
  static std::string protection_marker(const std::filesystem::path& root);
  ~Core();
  Core(Core&&) noexcept;
  Core& operator=(Core&&) noexcept;

  const std::filesystem::path& root() const noexcept;
  ProtocolStatus status() const;

  bool unlocked() const noexcept;
  void lock() noexcept;
  void unlock(View passphrase);

  bool is_pending_link() const;

  // All methods below require an unlocked, activated (non-pending) session.
  Account account() const;
  void set_account_label(std::string_view label);

  void upsert_contact(const PeerId& peer, std::string_view label, Trust trust);
  void remove_contact(const PeerId& peer);
  std::vector<Contact> contacts() const;

  // Opaque durable outbox via the vault. Callers must not treat this as a sent message.
  void enqueue(const Id& op, const Id& stream, std::int64_t expected_revision, View next_state,
               View wire);
  std::optional<Bytes> queued(const Id& op);
  std::optional<Id> pending_outgoing();
  void confirm_delivered(const Id& op);

  void stage_verified(const Id& op, const Id& stream, std::int64_t expected_revision,
                      View next_state, View authenticated_wire, View history_record);
  void complete_received(const Id& op);
  std::optional<Id> pending_received();
  std::optional<crypto::Secret> history(const Id& op);
  std::vector<HistoryItem> list_history(std::size_t limit = 100) const;
  std::vector<HistoryItem> search_history(std::string_view needle, std::size_t limit = 100) const;

  // Root-authorized device linking (SLRQ1 -> SLCR1), rotation (SLRT1 -> SLCR1), and revocation (SLRV1).
  // AccountId = SHA-256("sealed.v2.account-root-id.v1:" || root_vk).
  // DeviceId  = SHA-256("sealed.v2.device-id.v1:" || device_vk).
  // No root signing seed is ever copied to linked devices; no self-signed credentials are accepted.
  bool has_root_authority() const;
  bool linked_from_credential() const;

  // Step 2 (Root device): verify PoP-signed SLRQ1, enforce active device cap & single-use request_id
  // atomically (with idempotent retry), enroll device, and write root-signed SLCR1 credential.
  DeviceId approve_device_link_request(const std::filesystem::path& request_path,
                                       const std::filesystem::path& credential_out_path,
                                       std::int64_t credential_ttl_seconds = 30 * 86400,
                                       std::uint32_t max_active_devices = 64,
                                       std::int64_t now_s_override = 0);

  // Step 3 (Pending device): verify root-signed SLCR1 matches this device's locally generated
  // pending request_id/device_id/device_vk and atomically activate the vault (idempotent on retry).
  void complete_device_link(const std::filesystem::path& credential_path,
                            std::int64_t now_s_override = 0);

  // Device roster, credential export, and authenticated rotation/revocation.
  std::vector<DeviceInfo> devices() const;
  std::optional<Bytes> device_credential_wire(const DeviceId& device_id) const;

  // Atomic root-authorized rotation for the primary root device ONLY.
  // Fails closed on secondary linked devices (use export/approve/complete_device_rotation instead).
  DeviceId rotate_device_key(std::int64_t credential_ttl_seconds = 30 * 86400,
                             std::int64_t now_s_override = 0);

  // Authenticated two-step rotation for linked secondary devices (old-device + new-device PoP -> root SLCR1).
  DeviceId export_device_rotation_request(const std::filesystem::path& request_out_path,
                                          std::int64_t ttl_seconds = 600,
                                          std::int64_t now_s_override = 0);
  DeviceId approve_device_rotation_request(const std::filesystem::path& request_path,
                                           const std::filesystem::path& credential_out_path,
                                           std::int64_t credential_ttl_seconds = 30 * 86400,
                                           std::int64_t now_s_override = 0);
  void complete_device_rotation(const std::filesystem::path& credential_path,
                                std::int64_t now_s_override = 0);

  // Root-authorized device revocation producing a verifiable SLRV1 certificate.
  Bytes revoke_device(const DeviceId& device_id,
                      const std::filesystem::path& revocation_out_path = {},
                      std::int64_t now_s_override = 0);

  // Portable encrypted history-only backup (SLWK v2 backup.wrap + SHA-256 commitment).
  void backup_history(const std::filesystem::path& destination, View backup_passphrase);

  // Authenticated crash-recoverable offline history-only import with atomic fresh-trust reset.
  std::uint32_t import_offline_history(const std::filesystem::path& backup_directory,
                                       View backup_passphrase);
  storage::HistoryImportResult import_offline_history_report(
      const std::filesystem::path& backup_directory, View backup_passphrase);
  std::vector<ImportProvenance> import_provenance() const;
  bool has_incomplete_import() const;

  // Encrypted privacy/retention settings and controlled-dev loopback endpoints (inside active.db).
  PrivacySettings privacy_settings() const;
  void set_privacy_settings(const PrivacySettings& settings);
  void upsert_network_endpoint(const NetworkEndpoint& endpoint);
  void remove_network_endpoint(std::string_view role);
  std::vector<NetworkEndpoint> network_endpoints() const;

  // Owner-selected D2b direct-messaging development-candidate APIs (Gate D production review
  // remains open; all state, prekeys, sessions, and messages live strictly in encrypted active.db).
  Bytes export_root_verify_key() const;
  // First observation is unverified. A different root records a durable conflict and throws.
  void pin_peer_identity(const DeviceId& peer_device_id, View peer_root_vk, std::string_view label);
  // An imported QR can contradict a pin, but cannot establish or replace it.
  void import_pairing_contact(const DeviceId& peer, const AccountId& account,
                              const std::array<Byte, 32>& root_vk_sha256, std::string_view label);
  bool peer_key_changed(const DeviceId& peer_device_id) const;
  void confirm_peer_safety_number(const DeviceId& peer_device_id, std::string_view compared,
                                  bool saw_conflict = false);
  std::string compute_peer_safety_number(const DeviceId& peer_device_id) const;
  static constexpr std::size_t default_prekey_batch = 16;
  static constexpr std::int64_t default_prekey_ttl = 7 * 86400;
  Bytes d2b_export_prekey_bundle(std::size_t replenish_batch = default_prekey_batch,
                                 std::int64_t ttl_seconds = default_prekey_ttl,
                                 std::int64_t now_s_override = 0, DirectOutputLimits output = {});
  DirectSendResult d2b_send_message(const DeviceId& peer_device_id, View plaintext,
                                    std::optional<View> peer_bundle_wire = std::nullopt,
                                    std::int64_t now_s_override = 0, DirectOutputLimits output = {},
                                    DirectDelivery delivery = DirectDelivery::preview_mailbox);
  DirectReceiveResult d2b_receive_wire(View wire, std::int64_t now_s_override = 0,
                                       DirectOutputLimits output = {},
                                       DirectDelivery receipts = DirectDelivery::external,
                                       std::optional<storage::InboxSlot> slot = std::nullopt);
  std::optional<storage::InboxProgress> inbox_progress(const DeviceId& peer) const;
  void d2b_import_peer_revocation(const DeviceId& peer_device_id, View slrv1_wire);
  // Most recent local commits for this peer, displayed oldest to newest.
  std::vector<DirectMessage> d2b_conversation_messages(const DeviceId& peer_device_id,
                                                       std::size_t limit = 200) const;
  // Inspection of retained wires in the oldest records. This can include
  // cancelled messages. Only pending_handoffs authorizes recovery.
  std::vector<DirectPendingWire> d2b_pending_outgoing_wires(const DeviceId& peer_device_id,
                                                            std::size_t limit = 200) const;
  std::vector<DirectSessionInfo> d2b_sessions() const;
  std::vector<Id> d2b_acknowledged_ids(const std::vector<Id>& candidates) const;
  std::vector<storage::D2bHandoff> pending_handoffs(const DeviceId& peer) const;
  std::uint64_t next_outbox_seq(const DeviceId& peer) const;
  std::optional<Id> pending_handoff_id(const DeviceId& peer, View wire) const;
  void bind_outbox(const DeviceId& peer, std::uint64_t seq, View wire);
  void require_outbox_files(const std::vector<storage::OutboxFile>& files) const;
  std::optional<std::uint64_t> recorded_outbox_seq(const DeviceId& peer, View wire) const;
  storage::OutboxState outbox_state(const DeviceId& peer, std::uint64_t seq, View wire) const;
  // True only when this call records the terminal decision.
  bool retire_outbox(const DeviceId& peer, View wire, bool cancelled,
                     std::optional<std::uint64_t> expected_slot = std::nullopt);

  // Production messaging paths remain false while independent Gate D/G reviews remain open.
  bool can_send_direct() const noexcept;
  bool can_send_group() const noexcept;

private:
  struct Impl;
  explicit Core(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

std::string availability_name(Availability value);

}  // namespace sealed::client
