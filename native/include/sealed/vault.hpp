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
    void upsert_contact(const ContactRecord& contact);
    void remove_contact(const std::array<crypto::Byte, 32>& peer);
    std::vector<ContactRecord> contacts();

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
