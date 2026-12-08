#pragma once
#include "sealed/crypto.hpp"
#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace sealed::storage {
using crypto::View;
using Id = std::array<crypto::Byte, 16>; // local opaque operation / stream identifiers, not crypto counters
struct State { std::int64_t revision; crypto::Secret record; };
struct Limits { unsigned pending_count = 1024; unsigned pending_bytes = 16 * 1024 * 1024; };

struct AccountMeta {
    std::array<crypto::Byte, 32> account_id{};
    std::array<crypto::Byte, 32> device_id{};
    std::string label;
};

struct ContactRecord {
    std::array<crypto::Byte, 32> peer{};
    std::string label;
    std::uint8_t trust = 0;  // 0 = unverified, 1 = locally_marked
};

struct ImportRecord {
    std::array<crypto::Byte, 16> import_id{};
    std::array<crypto::Byte, 32> source_sha256{};
    bool complete = false;
    std::uint32_t imported_rows = 0;
};

struct IdentityKeys {
    std::optional<crypto::Secret> root_seed;  // nullopt on secondary linked devices
    crypto::Bytes root_vk;                    // 1952-byte ML-DSA-65 verification key
    crypto::Secret device_seed{32};           // 32-byte ML-DSA-65 seed
    crypto::Bytes device_vk;                  // 1952-byte ML-DSA-65 verification key
};

struct DeviceRecord {
    std::array<crypto::Byte, 32> device_id{};
    crypto::Bytes verify_key;
    std::string label;
    std::uint8_t role = 0;    // 0 = primary/root, 1 = linked
    std::uint8_t status = 0;  // 0 = active, 1 = revoked
    std::int64_t issued_at_s = 0;
    std::int64_t revoked_at_s = 0;
    crypto::Bytes cert_sig;   // 3309-byte ML-DSA-65 signature
};

struct LinkOfferRecord {
    std::array<crypto::Byte, 32> offer_id{};
    std::array<crypto::Byte, 32> issuer_device_id{};
    std::int64_t issued_at_s = 0;
    std::int64_t expires_at_s = 0;
    std::uint8_t status = 0;  // 0 = issued, 1 = accepted, 2 = revoked
};

struct LinkProvenanceRecord {
    std::array<crypto::Byte, 32> issuer_device_id{};
    std::array<crypto::Byte, 32> offer_id{};
    std::int64_t issued_at_s = 0;
    std::int64_t expires_at_s = 0;
};

struct HistoryEntry {
    Id op{};
    Id stream{};
    crypto::Secret payload{0};
};

// Local development component. No session algorithm, file importer or network.
// The caller authenticates and prepares state transitions. Supply independently
// generated 32-byte keys, and an owner-controlled parent directory.
class Vault {
public:
    static Vault create(const std::filesystem::path&, View active_key, View history_key, Limits = {});
    static Vault reopen(const std::filesystem::path&, View active_key, View history_key, Limits = {});
    ~Vault();
    Vault(Vault&&) noexcept;
    Vault& operator=(Vault&&) noexcept;
    std::optional<State> state(const Id& stream);

    // Encrypted transactional account metadata and contact/trust state (inside active.db).
    void init_account_meta(const AccountMeta& meta);
    std::optional<AccountMeta> account_meta();
    void set_account_label(std::string_view label);
    void set_account_device_id(const std::array<crypto::Byte, 32>& device_id);
    void upsert_contact(const ContactRecord& contact);
    void remove_contact(const std::array<crypto::Byte, 32>& peer);
    std::vector<ContactRecord> contacts();

    // Encrypted ML-DSA-65 identity keys, device roster, and link-offer journal (inside active.db, schema v4).
    void store_identity_keys(std::optional<View> root_seed, View root_vk,
                             View device_seed, View device_vk);
    std::optional<IdentityKeys> identity_keys();
    void upsert_device(const DeviceRecord& device);
    void revoke_device(const std::array<crypto::Byte, 32>& device_id, std::int64_t revoked_at_s);
    std::vector<DeviceRecord> devices();
    void record_link_offer(const LinkOfferRecord& offer);
    void set_link_offer_status(const std::array<crypto::Byte, 32>& offer_id, std::uint8_t status);
    std::optional<LinkOfferRecord> link_offer(const std::array<crypto::Byte, 32>& offer_id);
    std::vector<LinkOfferRecord> link_offers();
    void store_link_provenance(const LinkProvenanceRecord& prov);
    std::optional<LinkProvenanceRecord> link_provenance();

    // Atomically apply a compare-and-swap revision and persist exact wire bytes.
    // Retry an uncertain send using queued(), not fresh encryption.
    void enqueue(const Id& op, const Id& stream, std::int64_t expected, View next_state, View wire);
    std::optional<crypto::Bytes> queued(const Id& op);
    std::optional<Id> pending_outgoing();
    void confirm_delivered(const Id& op); // call only after authenticated confirmation

    void stage_verified(const Id& op, const Id& stream, std::int64_t expected,
                        View next_state, View authenticated_wire, View history_record);
    // Idempotently complete active -> history -> active handoff. Only a
    // successful return is a durable delivered-ACK boundary.
    void complete_received(const Id& op);
    std::optional<Id> pending_received();
    std::optional<crypto::Secret> history(const Id& op);
    std::vector<HistoryEntry> list_history(std::size_t limit = 100);
    std::vector<HistoryEntry> search_history(std::string_view needle, std::size_t limit = 100);

    // Consistent encrypted history snapshot in a newly created directory;
    // never copies the active database, queue, contacts, or opaque protocol state.
    void backup_history(const std::filesystem::path& new_directory, View backup_key);
    // Low-level history-only import (legacy harness compatibility).
    std::uint32_t import_history_backup(const std::filesystem::path& backup_directory, View backup_key);
    // Crash-recoverable cross-vault history import with atomic fresh-trust reset:
    // Phase 1 (active.db): journal pending import + reset all contacts to trust=0.
    // Phase 2 (history.db): idempotently import history rows (fail closed on conflict).
    // Phase 3 (active.db): mark import committed with row count and provenance digest.
    std::uint32_t import_history_with_fresh_trust(const std::filesystem::path& backup_directory,
                                                  View backup_key,
                                                  const std::array<crypto::Byte, 16>& import_id,
                                                  const std::array<crypto::Byte, 32>& source_sha256);
    std::vector<ImportRecord> import_provenance();
    bool has_incomplete_import();

private:
    struct Impl;
    explicit Vault(std::unique_ptr<Impl>);
    std::unique_ptr<Impl> db_;
};
}  // namespace sealed::storage
