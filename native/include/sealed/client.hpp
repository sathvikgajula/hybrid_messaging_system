#pragma once

// Shared native client application service. CLI and desktop call this layer only.
// Does not establish messaging sessions, contact the network, or fabricate success.
// Account metadata, contacts, trust state, and import provenance live inside the
// encrypted SQLCipher vault and require an unlocked session.

#include "sealed/crypto.hpp"
#include "sealed/platform.hpp"
#include "sealed/vault.hpp"

#include <array>
#include <cstdint>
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
  Availability files = Availability::research_only;
  Availability vault = Availability::development_only;
  Availability media = Availability::research_only;
  Availability network = Availability::development_only;
  Availability platform = Availability::development_only;
  std::string direct_reason = "gate D blocked: no reviewed pure-PQ asynchronous AKE";
  std::string group_reason = "gate G open: research OpenMLS harness only";
  std::string transport_reason =
      "pure-PQ TLS + nghttp2 H2 TCP + nghttp3 H3 UDP loopback; public WAN & directory trust open";
  std::string mailbox_reason =
      "transactional SQLite WAL harness + ML-DSA receipts; permissionless admission open";
  std::string files_reason =
      "Tink AES256_GCM_HKDF_1MB + striped 3-of-5 RS + 4 GiB local soak; CI Tink pin & relay soak open";
  std::string media_reason = "SFrame research harness; no PQ session-derived call keys";
  std::string network_reason = "controlled provisioned directory; permissionless blocked";
  std::string platform_reason =
      "SLWK v2 Argon2id wrap + encrypted vault metadata; mobile hardware verification open";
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

struct DeviceInfo {
  DeviceId device{};
  std::string label;
  DeviceRole role = DeviceRole::primary_root;
  DeviceStatus status = DeviceStatus::active;
  std::int64_t issued_at_s = 0;
  std::int64_t revoked_at_s = 0;
  bool is_self = false;
};

struct LinkOfferInfo {
  std::array<Byte, 32> offer_id{};
  DeviceId issuer{};
  std::int64_t issued_at_s = 0;
  std::int64_t expires_at_s = 0;
  std::uint8_t status = 0;  // 0 = issued, 1 = accepted, 2 = revoked
};

struct HistoryItem {
  Id op{};
  Id stream{};
  crypto::Secret payload{0};
};

class Core {
public:
  // Argon2id-wrapped vault keys via sealed-platform (SLWK v2, >=64 MiB/t=3/p=4);
  // lock clears in-memory keys and denies all private metadata/vault operations.
  static Core create_with_passphrase(const std::filesystem::path& root, View passphrase,
                                     std::string_view label = "local");
  static Core open_with_passphrase(const std::filesystem::path& root, View passphrase);
  ~Core();
  Core(Core&&) noexcept;
  Core& operator=(Core&&) noexcept;

  const std::filesystem::path& root() const noexcept;
  ProtocolStatus status() const;

  bool unlocked() const noexcept;
  void lock() noexcept;
  void unlock(View passphrase);

  // All methods below require an unlocked session and read/write inside SQLCipher.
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

  // ML-DSA-65 authorized offline device linking, rotation, and revocation.
  // All private seeds, device rosters, offer journals, and link provenance stay inside
  // encrypted SQLCipher active.db (never plaintext disk files).
  // AccountId is cryptographically bound to SHA-256("sealed.v2.account-root-id.v1" || root_vk).
  bool has_root_authority() const;
  bool linked_from_offer() const;
  std::array<Byte, 32> export_device_link_offer(const std::filesystem::path& offer_path,
                                                std::int64_t ttl_seconds = 600,
                                                std::int64_t now_s_override = 0);
  void revoke_device_link_offer(const std::array<Byte, 32>& offer_id);
  std::vector<LinkOfferInfo> link_offers() const;
  static Core create_from_device_link_offer_with_passphrase(
      const std::filesystem::path& root, const std::filesystem::path& offer_path,
      View passphrase, std::string_view label = "linked", std::int64_t now_s_override = 0);

  // Device roster, local device key rotation, and root-authorized revocation.
  std::vector<DeviceInfo> devices() const;
  DeviceId rotate_device_key(std::int64_t now_s_override = 0);
  void revoke_device(const DeviceId& device_id, std::int64_t now_s_override = 0);

  // Portable encrypted history-only backup. Wraps a fresh random 256-bit backup key and
  // the history-backup.db SHA-256 commitment under backup_passphrase (SLWK v2).
  // Never writes an unwrapped backup.key, never includes active.db/sessions, never overwrites.
  void backup_history(const std::filesystem::path& destination, View backup_passphrase);

  // Authenticated crash-recoverable offline history-only import with atomic fresh-trust reset.
  // Verifies backup.wrap + history-backup.db SHA-256 before opening. Refuses legacy unwrapped
  // backup.key exports, active.db files, symlinks, and tampered/swapped archives.
  std::uint32_t import_offline_history(const std::filesystem::path& backup_directory,
                                       View backup_passphrase);
  std::vector<ImportProvenance> import_provenance() const;
  bool has_incomplete_import() const;

  // Messaging paths refuse transmission while gates remain blocked.
  bool can_send_direct() const noexcept;
  bool can_send_group() const noexcept;

private:
  struct Impl;
  explicit Core(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

std::string availability_name(Availability value);

}  // namespace sealed::client
