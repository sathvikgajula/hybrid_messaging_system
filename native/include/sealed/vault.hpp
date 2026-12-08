#pragma once
#include "sealed/crypto.hpp"
#include <cstdint>
#include <filesystem>
#include <optional>

namespace sealed::storage {
using crypto::View;
using Id = std::array<crypto::Byte,16>; // local opaque operation / stream identifiers, not crypto counters
struct State { std::int64_t revision; crypto::Secret record; };
struct Limits { unsigned pending_count=1024; unsigned pending_bytes=16*1024*1024; };

// Local development component. No session algorithm, file importer or network.
// The caller authenticates and prepares state transitions. Supply independently
// generated 32-byte keys, and an owner-controlled parent directory.
class Vault {
public:
    static Vault create(const std::filesystem::path&, View active_key, View history_key, Limits={});
    static Vault reopen(const std::filesystem::path&, View active_key, View history_key, Limits={});
    ~Vault();
    Vault(Vault&&) noexcept;
    Vault& operator=(Vault&&) noexcept;
    std::optional<State> state(const Id& stream);

    // Atomically apply a compare-and-swap revision and persist exact wire bytes.
    // Retry an uncertain send using queued(), not fresh encryption.
    void enqueue(const Id& op,const Id& stream,std::int64_t expected,View next_state,View wire);
    std::optional<crypto::Bytes> queued(const Id& op);
    std::optional<Id> pending_outgoing();
    void confirm_delivered(const Id& op); // call only after authenticated confirmation

    void stage_verified(const Id& op,const Id& stream,std::int64_t expected,
                        View next_state,View authenticated_wire,View history_record);
    // Idempotently complete active -> history -> active handoff. Only a
    // successful return is a durable delivered-ACK boundary.
    void complete_received(const Id& op);
    std::optional<Id> pending_received();
    std::optional<crypto::Secret> history(const Id& op);
    // Consistent encrypted history snapshot in a newly created directory;
    // never copies the active database, queue or opaque protocol state.
    void backup_history(const std::filesystem::path& new_directory, View backup_key);
    // Import rows from a history-only backup. Conflicting ops fail closed; identical rows are
    // idempotent. Does not restore active/outbox/received state or any session material.
    std::uint32_t import_history_backup(const std::filesystem::path& backup_directory, View backup_key);
private:
    struct Impl;
    explicit Vault(std::unique_ptr<Impl>);
    std::unique_ptr<Impl> db_;
};
}
