#pragma once
#include "sealed/crypto.hpp"
#include "sealed/preview_inbox.hpp"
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

struct PairingObservation {
    std::array<crypto::Byte, 32> account_id{};
    std::array<crypto::Byte, 32> root_vk_sha256{};
};

struct ContactRecord {
    std::array<crypto::Byte, 32> peer{};
    std::string label;
    std::uint8_t trust = 0;  // 0 = unverified, 1 = locally_marked
    bool key_changed = false;  // derived from the pin, never set by contact edits
    bool identity_pinned = false;
};

struct HistoryImportResult {
    std::uint32_t rows_added = 0;   // New rows in this call, including zero on recovery.
    bool already_complete = false;  // A completed replay makes no trust changes.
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
    std::array<crypto::Byte, 32> offer_id{};  // request_id of approved SLRQ1/SLCR1
    std::int64_t issued_at_s = 0;
    std::int64_t expires_at_s = 0;
};

struct PendingLinkRecord {
    std::array<crypto::Byte, 32> request_id{};
    std::array<crypto::Byte, 32> device_id{};
    crypto::Secret device_seed{32};
    crypto::Bytes device_vk;
    std::string label;
    std::int64_t created_at_s = 0;
    std::int64_t expires_at_s = 0;
};

struct PendingRotationRecord {
    std::array<crypto::Byte, 32> request_id{};
    std::array<crypto::Byte, 32> old_device_id{};
    std::array<crypto::Byte, 32> new_device_id{};
    crypto::Secret new_device_seed{32};
    crypto::Bytes new_device_vk;
    std::int64_t created_at_s = 0;
    std::int64_t expires_at_s = 0;
};

struct DeviceCredentialRecord {
    std::array<crypto::Byte, 32> device_id{};
    std::array<crypto::Byte, 32> prev_device_id{};
    std::uint8_t purpose = 1;  // 1 = device_link, 2 = device_rotation
    std::int64_t expires_at_s = 0;
    crypto::Bytes credential_blob;
};

struct LinkRequestApproval {
    std::array<crypto::Byte, 32> request_id{};
    std::array<crypto::Byte, 32> device_id{};
    crypto::Bytes device_vk;
    std::string label;
    std::uint8_t purpose = 1;  // 1 = device_link, 2 = device_rotation
    std::int64_t issued_at_s = 0;
    std::int64_t expires_at_s = 0;
    crypto::Bytes credential_blob;
};

struct DeviceRevocationRecord {
    std::array<crypto::Byte, 32> device_id{};
    std::int64_t revoked_at_s = 0;
    crypto::Bytes revocation_blob;
};

struct HistoryEntry {
    Id op{};
    Id stream{};
    crypto::Secret payload{0};
};

struct PrivacySettingsRecord {
    std::uint32_t retention_days = 14;
    std::uint32_t auto_lock_minutes = 15;
    bool hide_previews_when_locked = true;
    bool no_clobber_downloads = true;
};

struct NetworkEndpointRecord {
    std::string role;          // "authority", "witness", or "mailbox"
    std::uint16_t h2_port = 0;
    std::uint16_t h3_port = 0;
    std::string ca_cert_path;
    std::string spki_pin_hex;  // 64-hex SHA-256 SPKI pin
};

struct D2bPeerRootRecord {
    std::array<crypto::Byte, 32> peer_device_id{};
    std::array<crypto::Byte, 32> account_id{};
    crypto::Bytes root_vk;  // 1952 B ML-DSA-65
};

struct D2bSessionRecord {
    std::array<crypto::Byte, 32> peer_device_id{};
    std::array<crypto::Byte, 32> session_id{};
    crypto::Secret state_blob{0};  // SLDS1 snapshot
    bool draining = false;
    std::int64_t revision = 0;
};

// Read-only history metadata. A binding alone does not prove that the file
// is still present. Never use these display fields to authorize dispatch.
struct MessageDispatch {
    enum class State { unknown, pending, bound, retired, cancelled };
    State state = State::unknown;
    std::uint64_t seq = 0;  // meaningful only for bound
};

struct D2bMessageRecord {
    Id msg_id{};
    std::array<crypto::Byte, 32> peer_device_id{};
    std::uint8_t direction = 0;  // 0 = outgoing, 1 = incoming
    std::uint64_t epoch = 0;
    std::uint64_t msg_index = 0;
    std::uint8_t status = 0;     // 0 = queued, 1 = acked, 2 = received
    std::int64_t timestamp_s = 0;
    crypto::Secret body{0};
    crypto::Bytes wire_blob;     // exact outbox wire for idempotent retry (cleared on ack)
    bool recover_to_outbox = false;  // explicitly owned by the preview mailbox
    crypto::Bytes pending_receipt;
    MessageDispatch dispatch;
};

enum class OutboxState { held, queued, retired };

// Non-owning view of a file in a locked desktop queue snapshot.
struct OutboxFile {
    std::array<crypto::Byte, 32> peer;
    std::uint64_t seq;
    crypto::View wire;
};

struct D2bHandoff {
    Id msg_id{};
    crypto::Bytes wire;
};

struct D2bRevocationRecord {
    std::array<crypto::Byte, 32> device_id{};
    crypto::Bytes rev_blob;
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
    void upsert_contact(const ContactRecord& contact,
                        std::optional<PairingObservation> pairing = std::nullopt);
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

    // Schema v5 atomic request/approval device linking, rotation, and revocation.
    void store_pending_link(const PendingLinkRecord& rec);
    std::optional<PendingLinkRecord> pending_link();
    // Single-transaction root approval: enforces max_active_devices, single-use request_id,
    // unique device_id, and idempotent retry for identical requests. For purpose==2 (rotation),
    // also atomically revokes cred.prev_device_id. Returns the committed credential_blob.
    crypto::Bytes approve_link_request_atomic(const LinkRequestApproval& req,
                                              const DeviceRecord& dev,
                                              const DeviceCredentialRecord& cred,
                                              std::uint32_t max_active_devices = 64);
    // Single-transaction activation of a pending linked device from its verified root-signed credential.
    // Idempotent when called again with the exact same (request_id, account_id, device_id).
    void finalize_pending_device_link_atomic(const AccountMeta& meta, View root_vk,
                                             const DeviceRecord& dev,
                                             const DeviceCredentialRecord& cred,
                                             const LinkProvenanceRecord& prov);
    // Single-transaction device key rotation: revokes old_device_id, enrolls new_dev + credential,
    // replaces identity_keys device key, updates account_meta.device_id, preserves outbox/history.
    void atomic_rotate_device(const std::array<crypto::Byte, 32>& old_device_id,
                              const DeviceRecord& new_dev,
                              const DeviceCredentialRecord& new_cred,
                              std::optional<View> root_seed, View root_vk,
                              View new_device_seed, std::int64_t now_s,
                              bool clear_pending_rotation = false);
    void store_pending_rotation(const PendingRotationRecord& rec);
    std::optional<PendingRotationRecord> pending_rotation();
    void clear_pending_rotation();
    void store_device_credential(const DeviceCredentialRecord& cred);
    std::optional<DeviceCredentialRecord> device_credential(const std::array<crypto::Byte, 32>& device_id);
    void revoke_device_with_cert(const std::array<crypto::Byte, 32>& device_id,
                                 std::int64_t revoked_at_s, View revocation_blob);
    std::optional<DeviceRevocationRecord> device_revocation(const std::array<crypto::Byte, 32>& device_id);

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
    // Completed replay checks history and any receipt without resetting trust or restoring rows.
    std::uint32_t import_history_with_fresh_trust(const std::filesystem::path& backup_directory,
                                                  View backup_key,
                                                  const std::array<crypto::Byte, 16>& import_id,
                                                  const std::array<crypto::Byte, 32>& source_sha256);
    HistoryImportResult import_history_report(const std::filesystem::path& backup_directory,
                                              View backup_key, const Id& import_id,
                                              const std::array<crypto::Byte, 32>& source_sha256);
    std::vector<ImportRecord> import_provenance();
    bool has_incomplete_import();

    // Schema v6 encrypted privacy/retention settings & controlled-network loopback endpoints (active.db).
    void set_privacy_settings(const PrivacySettingsRecord& settings);
    PrivacySettingsRecord privacy_settings();
    void upsert_network_endpoint(const NetworkEndpointRecord& endpoint);
    void remove_network_endpoint(std::string_view role);
    std::vector<NetworkEndpointRecord> network_endpoints();

    // Schema v8 encrypted D2b direct-session persistence (strictly inside active.db).
    void store_d2b_prekeys(View slks1_blob, std::optional<View> previous = std::nullopt);
    std::optional<crypto::Secret> load_d2b_prekeys();
    void pin_d2b_peer_root(const D2bPeerRootRecord& rec, std::string_view label);
    bool peer_key_changed(const std::array<crypto::Byte, 32>& peer);
    void confirm_d2b_peer_root(const std::array<crypto::Byte, 32>& peer, bool saw_conflict);
    std::optional<D2bPeerRootRecord> d2b_peer_root(const std::array<crypto::Byte, 32>& peer_device_id);
    std::vector<D2bPeerRootRecord> d2b_peer_roots();
    void store_d2b_session_atomic(const D2bSessionRecord& session,
                                  const D2bMessageRecord* msg,
                                  std::optional<View> updated_prekeys_blob = std::nullopt,
                                  std::optional<InboxSlot> slot = std::nullopt,
                                  std::optional<View> previous_prekeys = std::nullopt,
                                  const D2bSessionRecord* retired = nullptr,
                                  bool init_is_retired = false);
    std::optional<D2bSessionRecord> load_d2b_session(const std::array<crypto::Byte, 32>& peer_device_id);
    std::optional<D2bSessionRecord> load_d2b_session_by_id(const std::array<crypto::Byte, 32>& session_id,
                                                         std::int64_t now_s);
    std::vector<D2bSessionRecord> list_d2b_sessions();
    bool mark_d2b_message_acked(const std::array<crypto::Byte, 32>& peer_device_id,
                                const std::array<crypto::Byte, 32>& session_id,
                                std::uint64_t epoch, std::uint64_t msg_index,
                                std::optional<InboxSlot> slot = std::nullopt,
                                std::int64_t drain_revision = 0, std::int64_t now_s = 0);
    std::vector<Id> acknowledged_d2b_ids(const std::vector<Id>& candidates);
    using DispatchPeer = std::array<crypto::Byte, 32>;
    std::optional<InboxProgress> inbox_progress(const DispatchPeer& peer);
    std::uint64_t next_outbox_seq(const DispatchPeer& peer);
    std::vector<D2bHandoff> pending_handoffs(const DispatchPeer& peer);
    std::optional<Id> pending_handoff_id(const DispatchPeer& peer, View wire);
    void bind_outbox(const DispatchPeer& peer, std::uint64_t seq, View wire, bool auxiliary);
    void require_outbox_files(const std::vector<OutboxFile>& files);
    std::optional<std::uint64_t> recorded_outbox_seq(const DispatchPeer& peer, View wire);
    OutboxState outbox_state(const DispatchPeer& peer, std::uint64_t seq, View wire);
    // False for a repeated completion. Conflicting bindings still throw.
    bool retire_outbox(const DispatchPeer& peer, View wire, bool cancelled,
                       std::optional<std::uint64_t> expected_slot = std::nullopt);
    enum class MessageWindow { oldest_records, recent_conversation };
    std::vector<D2bMessageRecord> list_d2b_messages(const std::array<crypto::Byte, 32>& peer_device_id,
                                                    std::size_t limit = 200,
                                                    MessageWindow window = MessageWindow::oldest_records);
    void store_d2b_peer_revocation(const D2bRevocationRecord& rec);
    std::vector<D2bRevocationRecord> list_d2b_peer_revocations();

private:
    struct Impl;
    explicit Vault(std::unique_ptr<Impl>);
    std::unique_ptr<Impl> db_;
};
}  // namespace sealed::storage
