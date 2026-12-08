#pragma once

// Shared native client application service. CLI and desktop call this layer only.
// Does not establish messaging sessions, contact the network, or fabricate success.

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
  unavailable = 0,      // required protocol path not authorized for use
  research_only = 1,    // harness exists; not linked into messaging mode
  development_only = 2, // synthetic local component; no public network
  ready = 3,            // not claimed for any messaging protocol yet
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
      "pure-PQ TLS + H2 + OpenSSL QUIC loopback; HTTP/3 framing (nghttp3) outstanding";
  std::string mailbox_reason = "development harness; not permissionless admission";
  std::string files_reason = "Tink streaming AEAD not pinned; research profile only";
  std::string media_reason = "SFrame research harness; no PQ session-derived call keys";
  std::string network_reason = "controlled provisioned directory; permissionless blocked";
  std::string platform_reason = "passphrase wrap integrated; mobile shells outstanding";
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

struct OutboxEntry {
  Id op{};
  Id stream{};
  Bytes wire;
};

// Development key material lives under the account root. Not OS keychain wrapping.
class DevelopmentKeyMaterial {
public:
  static DevelopmentKeyMaterial create(const std::filesystem::path& root);
  static DevelopmentKeyMaterial open(const std::filesystem::path& root);
  ~DevelopmentKeyMaterial();
  DevelopmentKeyMaterial(DevelopmentKeyMaterial&&) noexcept;
  DevelopmentKeyMaterial& operator=(DevelopmentKeyMaterial&&) noexcept;
  View active_key() const;
  View history_key() const;

private:
  struct Impl;
  explicit DevelopmentKeyMaterial(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

class Core {
public:
  // Development-file key material (legacy local path). Prefer passphrase create/open.
  static Core create(const std::filesystem::path& root, std::string_view label = "local");
  static Core open(const std::filesystem::path& root);
  // Argon2id-wrapped vault keys via sealed-platform; lock clears in-memory keys.
  static Core create_with_passphrase(const std::filesystem::path& root, View passphrase,
                                     std::string_view label = "local");
  static Core open_with_passphrase(const std::filesystem::path& root, View passphrase);
  ~Core();
  Core(Core&&) noexcept;
  Core& operator=(Core&&) noexcept;

  const std::filesystem::path& root() const noexcept;
  Account account() const;
  void set_account_label(std::string_view label);
  ProtocolStatus status() const;

  bool unlocked() const noexcept;
  void lock() noexcept;
  void unlock(View passphrase);

  void upsert_contact(const PeerId& peer, std::string_view label, Trust trust);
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

  void backup_history(const std::filesystem::path& destination);
  // Offline history-only import. Requires backup.key next to history-backup.db.
  // Fresh trust: all contacts become unverified. No sessions are restored (gates remain blocked).
  std::uint32_t import_offline_history(const std::filesystem::path& backup_directory);

  // Offline authorized device linking (ML-DSA-65). Bearer offer; physical transfer is the
  // authorization channel. Creates a new vault/device under the same account id. No sessions,
  // outbox, or vault keys are copied. Gates D/G remain blocked.
  void export_device_link_offer(const std::filesystem::path& offer_path);
  static Core create_from_device_link_offer(const std::filesystem::path& root,
                                           const std::filesystem::path& offer_path,
                                           std::string_view label = "linked");
  static Core create_from_device_link_offer_with_passphrase(const std::filesystem::path& root,
                                                           const std::filesystem::path& offer_path,
                                                           View passphrase,
                                                           std::string_view label = "linked");
  bool linked_from_offer() const;

  // Messaging paths refuse transmission while gates remain blocked.
  bool can_send_direct() const noexcept;
  bool can_send_group() const noexcept;

private:
  struct Impl;
  explicit Core(std::unique_ptr<Impl>);
  void bind_linked_account(const AccountId& account, const DeviceId& issuer,
                           const std::array<Byte, 32>& offer_id, View verify_key,
                           std::string_view label);
  std::unique_ptr<Impl> impl_;
};

std::string availability_name(Availability value);

}  // namespace sealed::client
