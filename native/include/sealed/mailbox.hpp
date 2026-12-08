#pragma once

// Development-only transactional opaque mailbox node (V2-08).
// Uses transactional SQLite WAL metadata + immutable bounded ciphertext files,
// commitment-only capability verification (never persists bearer tokens),
// cross-process serialization, flock-coordinated crash recovery, and both
// local HMAC and remotely verifiable ML-DSA-65 receipts.
// Not anonymous permissionless admission or multi-hop privacy routing.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace sealed::mailbox {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using NodeId = std::array<Byte, 32>;
using CapToken = std::array<Byte, 32>;
using ResourceId = std::array<Byte, 16>;  // mailbox namespace / object binding
using ObjectId = std::array<Byte, 16>;
using Digest = std::array<Byte, 32>;

inline constexpr std::uint64_t kDefaultRetentionTtlSeconds = 14ULL * 86400ULL;
inline constexpr std::uint64_t kMaxRetentionTtlSeconds = 30ULL * 86400ULL;

enum class Scope : std::uint8_t {
  put = 1,
  get = 2,
  remove = 4,
  receipt = 8,
};

struct Limits {
  std::uint64_t max_object_bytes = 1024 * 1024;
  std::uint64_t max_store_bytes = 16 * 1024 * 1024;
  std::uint32_t max_objects = 1024;
  std::uint32_t max_capabilities = 4096;
  std::uint64_t default_ttl_seconds = kDefaultRetentionTtlSeconds;
  std::uint64_t max_ttl_seconds = kMaxRetentionTtlSeconds;
};

struct Capability {
  CapToken token{};       // returned once by issue(); NEVER persisted on disk
  NodeId issuer{};
  ResourceId resource{};  // authorized object namespace (exact object id)
  std::uint8_t scopes = 0;
  std::uint64_t expires_at = 0;
  std::uint64_t byte_budget = 0;
  std::uint32_t put_budget = 0;
  std::uint32_t get_budget = 0;
};

// Durable authenticated receipt. Never contains raw bearer token bytes.
// Remotely verifiable via ML-DSA-65 node_signature + verify_receipt(), and
// locally integrity-bound via auth_tag (HMAC-SHA256).
struct Receipt {
  NodeId issuer{};
  ObjectId object{};
  Digest capability_commitment{};  // SHA-256(token)
  Digest wire_digest{};            // SHA-256(wire)
  std::uint64_t size = 0;
  std::uint64_t accepted_at = 0;
  std::uint64_t expires_at = 0;
  Digest auth_tag{};               // HMAC-SHA256 under node-local receipt key
  crypto::Signature node_signature{};  // ML-DSA-65 signature over canonical receipt transcript
};

struct OperatorView {
  NodeId node{};
  std::uint32_t objects = 0;
  std::uint64_t stored_bytes = 0;
  std::uint32_t puts_accepted = 0;
  std::uint32_t gets_served = 0;
  std::uint32_t rejects = 0;
  std::uint32_t retries = 0;
  std::uint32_t gc_removed = 0;
};

class Denied : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// Offline remote verification of a Receipt against the mailbox node's ML-DSA-65 verify key.
bool verify_receipt(const Receipt& receipt, View node_verify_key);

class Node {
public:
  static Node provision(const std::filesystem::path& root, NodeId id, Limits limits = {});
  static Node reopen(const std::filesystem::path& root, NodeId id, Limits limits = {});
  ~Node();
  Node(Node&&) noexcept;
  Node& operator=(Node&&) noexcept;

  const NodeId& id() const noexcept;
  Bytes verify_key() const;  // 1952-byte ML-DSA-65 public key for remote receipt verification
  void set_clock(std::uint64_t now) noexcept;

  // resource binds the capability to exactly one object id.
  // Returns the bearer token once; only SHA-256(token) is stored in SQLite.
  Capability issue(ResourceId resource, std::uint8_t scopes, std::uint64_t ttl,
                   std::uint64_t byte_budget, std::uint32_t put_budget, std::uint32_t get_budget);

  // Immediately revoke a capability by its SHA-256 commitment (without needing bearer token).
  bool revoke(const Digest& capability_commitment);

  // Exact-ciphertext retry recovers an existing valid accepted receipt without spending
  // admission budget — even when put_budget/byte_budget reached 0 on the original put.
  Receipt put(const Capability& cap, const ObjectId& object, View wire);
  Bytes get(const Capability& cap, const ObjectId& object);
  void remove(const Capability& cap, const ObjectId& object);
  std::optional<Receipt> receipt(const Capability& cap, const ObjectId& object);

  // Drop expired capabilities and expired objects (recoverable deletion); returns total removed.
  std::uint32_t gc_expired();
  OperatorView visibility() const;

private:
  struct Impl;
  explicit Node(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

}  // namespace sealed::mailbox
