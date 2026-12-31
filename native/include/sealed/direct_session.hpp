#pragma once

// Sealed V3 — Native Pure-PQ Direct-Session Engine (Option D2b, sealed.v3.d2b.v1)
//
// Authoritative spec: docs/v3/D2B_PROTOCOL_SPEC.md
// Formal verification: docs/v3/FORMAL_VERIFICATION_LOG.md (ProVerif 2.05, 18/18 assertions)
//
// Security properties:
// - P1-P7 strictly enforced: pure-PQ ML-KEM-768 + ML-DSA-65 + AES-256-GCM + HKDF/HMAC-SHA-384,
//   0-RTT asynchronous first contact with mandatory single-use OPK (fail-closed on OPK exhaustion),
//   per-message symmetric Forward Secrecy, continuous ML-KEM-768 Post-Compromise Security ratchet,
//   ZERO public signatures on ordinary direct messages (SLD2M) or delivery ACKs (SLD2A),
//   and symmetric ordinary-DM non-transferability (P7).
// - P8 (handshake-participation deniability) is explicitly scoped out per Owner decision:
//   SLD2I carries ML-DSA-65 sig_init over the setup transcript.
// - Independent external cryptographic/systems review remains mandatory before production activation.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace sealed::direct {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

using AccountId = std::array<Byte, 32>;
using DeviceId = std::array<Byte, 32>;
using SessionId = std::array<Byte, 32>;
using Digest384 = std::array<Byte, 48>;

inline constexpr std::uint8_t kWireVersion = 0x01;
inline constexpr std::uint16_t kSuiteIdD2b = 0x0301;  // ML-KEM-768 + ML-DSA-65 + AES-256-GCM + SHA-384

inline constexpr std::size_t kMlKemPkBytes = 1184;
inline constexpr std::size_t kMlKemCtBytes = 1088;
inline constexpr std::size_t kMlKemSeedBytes = 64;
inline constexpr std::size_t kMlDsaPkBytes = 1952;
inline constexpr std::size_t kMlDsaSigBytes = 3309;
inline constexpr std::size_t kMaxSlcr1Bytes = 16384;
inline constexpr std::size_t kMaxPlaintextBytes = 1024 * 1024;  // 1 MiB DM cap
inline constexpr std::uint64_t kMaxSkipPerChain = 256;
inline constexpr std::size_t kMaxSkippedKeysPerSession = 1024;
inline constexpr std::size_t kSupersededWindow = 16;
inline constexpr std::uint64_t kMaxEpochJump = 64;

inline constexpr std::uint8_t kFlagKemRatchet = 0x01;
inline constexpr std::uint8_t kFlagKeyConfirm = 0x02;

struct Error : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct OpkExhaustedError : Error {
  using Error::Error;
};

struct ReplayError : Error {
  using Error::Error;
};

struct AuthError : Error {
  using Error::Error;
};

struct DowngradeError : Error {
  using Error::Error;
};

// Cross-platform SLCR1 / SLRV1 credential helpers (wire-identical to sealed-client).
struct VerifiedCredential {
  AccountId account{};
  DeviceId device{};
  std::int64_t issued_at_s = 0;
  std::int64_t expires_at_s = 0;
  Bytes root_vk;    // 1952 B ML-DSA-65
  Bytes device_vk;  // 1952 B ML-DSA-65
};

struct VerifiedRevocation {
  AccountId account{};
  DeviceId revoked_device{};
  std::int64_t revoked_at_s = 0;
  Bytes root_vk;
};

AccountId derive_account_id(View root_vk);
DeviceId derive_device_id(View device_vk);

// Builds an SLCR1 wire identical to sealed-client (useful for cross-platform tests and provisioning).
Bytes issue_device_credential(const AccountId& account, const DeviceId& approver_device,
                              const std::array<Byte, 32>& request_id, const DeviceId& device,
                              std::uint8_t purpose, std::uint8_t role, std::int64_t issued_at_s,
                              std::int64_t expires_at_s, const DeviceId& prev_device, View root_vk,
                              View device_vk, crypto::SigningKey& root_sk);

// Builds an SLRV1 revocation wire identical to sealed-client.
Bytes issue_device_revocation(const AccountId& account, const DeviceId& revoked_device,
                              std::int64_t revoked_at_s, View root_vk, crypto::SigningKey& root_sk);

// Verifies an SLCR1 credential wire against a pinned peer root_vk and optional expected time.
VerifiedCredential verify_slcr1(View wire, View pinned_root_vk, std::int64_t now_s);
VerifiedRevocation verify_slrv1(View wire, View pinned_root_vk);

// Verified SLRV1 revocation set for a peer account.
class RevocationList {
 public:
  void add_verified_revocation(View slrv1_wire, View pinned_root_vk);
  bool is_revoked(const DeviceId& device_id) const noexcept;
  std::size_t size() const noexcept { return revoked_.size(); }

 private:
  std::set<DeviceId> revoked_;
};

// Verified parsed SLPK1 prekey bundle.
struct PrekeyBundle {
  DeviceId device_id{};
  Bytes slcr1_wire;
  VerifiedCredential credential;
  std::uint64_t spk_id = 0;
  Bytes spk_pk;  // 1184 B ML-KEM-768
  std::uint64_t opk_id = 0;
  Bytes opk_pk;  // 1184 B ML-KEM-768
  std::uint64_t not_before_s = 0;
  std::uint64_t not_after_s = 0;
};

Bytes create_prekey_bundle(const DeviceId& device_id, View slcr1_wire,
                           const crypto::SigningKey& device_sk, std::uint64_t spk_id, View spk_pk,
                           std::uint64_t opk_id, View opk_pk, std::uint64_t not_before_s,
                           std::uint64_t not_after_s);

PrekeyBundle verify_prekey_bundle(View wire, View pinned_peer_root_vk,
                                  const RevocationList& revocations, std::int64_t now_s);

// Local device prekey store with single-use transactional OPK consumption and SLKS1 persistence.
enum class OpkConsumeStatus : std::uint8_t {
  consumed = 0,
  idempotent_retry = 1,
  already_consumed_by_other = 2,
  not_found = 3,
};

struct OpkConsumeResult {
  OpkConsumeStatus status = OpkConsumeStatus::not_found;
  std::optional<crypto::Secret> opk_seed;  // 64 B FIPS 203 seed when status == consumed
};

class PrekeyStore {
 public:
  PrekeyStore() = default;
  ~PrekeyStore();
  PrekeyStore(PrekeyStore&&) noexcept = default;
  PrekeyStore& operator=(PrekeyStore&&) noexcept = default;
  PrekeyStore(const PrekeyStore&) = delete;
  PrekeyStore& operator=(const PrekeyStore&) = delete;

  // Generates a new signed prekey (ML-KEM-768) with given nonzero spk_id.
  Bytes generate_spk(std::uint64_t spk_id);
  // Generates `count` one-time prekeys starting at `start_opk_id` (all nonzero).
  std::vector<std::pair<std::uint64_t, Bytes>> generate_opks(std::uint64_t start_opk_id,
                                                             std::size_t count);

  std::optional<std::uint64_t> active_spk_id() const noexcept;
  std::optional<std::uint64_t> next_available_opk_id() const noexcept;
  std::size_t available_opk_count() const noexcept { return opk_seeds_.size(); }

  // Exports a signed SLPK1 bundle for a specific available opk_id (fails closed if missing).
  Bytes export_bundle(const DeviceId& device_id, View slcr1_wire,
                      const crypto::SigningKey& device_sk, std::uint64_t opk_id,
                      std::uint64_t not_before_s, std::uint64_t not_after_s) const;

  // Looks up SPK private key for decapsulation.
  crypto::KemPrivate load_spk(std::uint64_t spk_id) const;

  // Atomically consumes an OPK for `session_id` (erasing the secret seed on first consume).
  // Exact same `session_id` returns idempotent_retry; any other session returns already_consumed_by_other.
  OpkConsumeResult consume_opk(std::uint64_t opk_id, const SessionId& session_id);

  // Canonical authenticated-state blob (`SLKS1`) for SQLCipher persistence across restarts.
  crypto::Secret serialize() const;
  static PrekeyStore deserialize(View blob);

 private:
  void cleanse_all() noexcept;
  std::uint64_t active_spk_id_ = 0;
  std::map<std::uint64_t, std::array<Byte, kMlKemSeedBytes>> spk_seeds_;
  std::map<std::uint64_t, std::array<Byte, kMlKemSeedBytes>> opk_seeds_;
  std::map<std::uint64_t, SessionId> consumed_opks_;
};

// Parsed delivery ACK (SLD2A) — symmetric HMAC-SHA-384 only, zero signatures.
struct DeliveryAck {
  SessionId session_id{};
  std::uint8_t acked_dir = 0;
  std::uint64_t acked_epoch = 0;
  std::uint64_t acked_index = 0;
};

struct DecryptOutput {
  crypto::Secret plaintext{0};
  Bytes ack_wire;
  std::uint64_t epoch = 0;
  std::uint64_t msg_index = 0;
  bool key_confirmed_now = false;
  bool kem_ratcheted_now = false;
};

// Inspects a raw wire frame's magic header cleanly without decrypting.
enum class WireKind : std::uint8_t {
  unknown = 0,
  prekey_bundle = 1,  // SLPK1
  session_init = 2,   // SLD2I
  direct_msg = 3,     // SLD2M
  delivery_ack = 4,   // SLD2A
};

WireKind inspect_wire_kind(View wire) noexcept;
// Validates that an SLD2M wire contains ZERO ML-DSA-65 signatures and exact structural bounds.
bool verify_sld2m_has_no_public_signature(View wire) noexcept;

class DirectSession {
 public:
  DirectSession() = default;
  ~DirectSession();
  DirectSession(DirectSession&&) noexcept = default;
  DirectSession& operator=(DirectSession&&) noexcept = default;
  DirectSession(const DirectSession& other);
  DirectSession& operator=(const DirectSession& other);

  struct InitResult;
  struct AcceptResult;

  // Initiator Alice: verifies Bob's SLPK1 bundle, encapsulates SPK+OPK, signs SLD2I,
  // encrypts Message 0 with AES-256-GCM, and returns {session, SLD2I wire}.
  static InitResult initiate(const DeviceId& local_device_id, View local_slcr1_wire,
                             const crypto::SigningKey& local_device_sk, View peer_bundle_wire,
                             View pinned_peer_root_vk, const RevocationList& peer_revocations,
                             View dm0_plaintext, std::int64_t now_s);

  // Responder Bob: verifies SLD2I + Alice's SLCR1 + sig_init, atomically consumes OPK from
  // `prekey_store`, decapsulates SPK+OPK, authenticates & decrypts DM0, and prepares PCS Epoch 1.
  static AcceptResult accept(const DeviceId& local_device_id, View local_slcr1_wire,
                             PrekeyStore& prekey_store, View init_wire, View pinned_peer_root_vk,
                             const RevocationList& peer_revocations, std::int64_t now_s);

  // Exact size of the next SLD2M, without deriving a message key or advancing state.
  std::size_t encrypted_message_size(std::size_t plaintext_size) const;

  // Encrypts an ordinary DM (SLD2M) with ZERO public signatures. Automatically attaches a fresh
  // ML-KEM-768 PCS ratchet step on every directional turn (and kc_mac on responder's first reply).
  Bytes encrypt_message(View plaintext);

  // Atomically authenticates and decrypts an incoming SLD2M message (handling out-of-order,
  // bounded skipped keys, replay rejection, PCS KEM ratchet, and key confirmation).
  // Strong exception guarantee: on ANY error, `*this` state is completely unmodified!
  DecryptOutput decrypt_message(View wire);

  // Verifies an incoming symmetric SLD2A delivery acknowledgement in constant time.
  DeliveryAck verify_ack(View ack_wire) const;

  // Terminates the session and cleanses all secret key material.
  void terminate() noexcept;

  // Deterministic canonical tie-breaker for simultaneous offline initiation.
  // Returns true if `initiated` is the canonical primary session (smaller device_id),
  // false if `accepted` is canonical; marks the non-canonical session superseded.
  static bool resolve_simultaneous_initiation(DirectSession& initiated, DirectSession& accepted);

  // Canonical snapshot (`SLDS1`) for transactional SQLCipher persistence across restarts.
  crypto::Secret serialize() const;
  static DirectSession deserialize(View blob);

  // Test/audit inspection & explicit compromise/deniability verification hooks:
  const SessionId& session_id() const noexcept { return session_id_; }
  const DeviceId& local_device_id() const noexcept { return local_device_id_; }
  const DeviceId& peer_device_id() const noexcept { return peer_device_id_; }
  bool is_initiator() const noexcept { return is_initiator_; }
  bool is_key_confirmed() const noexcept { return key_confirmed_; }
  bool is_terminated() const noexcept { return terminated_; }
  bool is_superseded() const noexcept { return superseded_; }
  std::uint64_t send_epoch() const noexcept { return send_epoch_; }
  std::uint64_t recv_epoch() const noexcept { return recv_epoch_; }
  std::uint64_t send_msg_index() const noexcept { return send_msg_index_; }
  std::uint64_t recv_msg_index() const noexcept { return recv_msg_index_; }
  std::size_t skipped_key_count() const noexcept { return skipped_keys_.size(); }

  // Explicit security-verification helpers (used by E2E tests #26 FS, #27 PCS, #30 P7 deniability):
  // Returns current root key bytes for simulating a temporary Epoch-0 state compromise in tests.
  std::array<Byte, 48> debug_export_root_key_for_compromise_test() const;
  // Demonstrates P7 (ordinary-DM authorship non-transferability): using only Bob's own symmetric
  // recv_ck, Bob can forge a byte-for-byte valid SLD2M frame claiming Alice sent `forged_plaintext`.
  Bytes forge_incoming_dm_for_deniability_test(View forged_plaintext) const;

 private:
  struct SkippedKeyId {
    std::uint64_t epoch = 0;
    std::uint8_t dir = 0;
    std::uint64_t index = 0;
    auto operator<=>(const SkippedKeyId&) const = default;
  };

  struct StoredKem {
    std::array<Byte, kMlKemSeedBytes> seed{};
    Bytes pk;  // 1184 B
  };

  void cleanse_all() noexcept;
  void freeze_receive_window();
  void store_skipped_key(const SkippedKeyId& id, const std::array<Byte, 32>& mk);
  Bytes make_ack(std::uint8_t acked_dir, std::uint64_t acked_epoch,
                 std::uint64_t acked_index) const;

  SessionId session_id_{};
  Digest384 transcript_hash_{};
  DeviceId local_device_id_{};
  DeviceId peer_device_id_{};
  bool is_initiator_ = false;
  bool key_confirmed_ = false;
  bool kc_pending_send_ = false;
  bool needs_kem_ratchet_ = false;
  bool terminated_ = false;
  bool superseded_ = false;

  std::array<Byte, 48> rk_{};
  std::array<Byte, 48> send_ck_{};
  std::array<Byte, 48> recv_ck_{};
  std::array<Byte, 48> kc_key_{};
  std::array<Byte, 48> ack_key_{};

  std::uint64_t send_epoch_ = 0;
  std::uint64_t recv_epoch_ = 0;
  std::uint64_t send_msg_index_ = 0;
  std::uint64_t recv_msg_index_ = 0;
  std::uint64_t prev_send_chain_len_ = 0;

  // Bounded local ratchet KEM keys (current + up to 2 previous for out-of-order across epoch)
  std::deque<StoredKem> my_kem_keys_;
  Bytes peer_kem_pk_;  // 1184 B ML-KEM-768

  // Bounded skipped message keys (<= kMaxSkippedKeysPerSession = 1024), FIFO eviction on overflow
  std::map<SkippedKeyId, std::array<Byte, 32>> skipped_keys_;
  std::deque<SkippedKeyId> skipped_order_;
};

struct DirectSession::InitResult {
  DirectSession session;
  Bytes init_wire;  // SLD2I
};

struct DirectSession::AcceptResult {
  DirectSession session;
  crypto::Secret dm0_plaintext{0};
  Bytes ack_wire;  // SLD2A
};

}  // namespace sealed::direct
