#pragma once

// Development-only opaque mailbox harness. Explicit synthetic node identities
// and resource-scoped expiring capabilities — not anonymous admission.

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
};

struct Capability {
  CapToken token{};
  NodeId issuer{};
  ResourceId resource{};  // authorized object namespace (exact object id)
  std::uint8_t scopes = 0;
  std::uint64_t expires_at = 0;
  std::uint64_t byte_budget = 0;
  std::uint32_t put_budget = 0;
  std::uint32_t get_budget = 0;
};

// Durable receipt never contains the bearer token.
struct Receipt {
  ObjectId object{};
  Digest capability_commitment{};  // SHA-256(token)
  Digest wire_digest{};
  std::uint64_t size = 0;
  std::uint64_t accepted_at = 0;
  Digest auth_tag{};  // HMAC-SHA256 under node-local receipt key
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

class Node {
public:
  static Node provision(const std::filesystem::path& root, NodeId id, Limits limits = {});
  static Node reopen(const std::filesystem::path& root, NodeId id, Limits limits = {});
  ~Node();
  Node(Node&&) noexcept;
  Node& operator=(Node&&) noexcept;

  const NodeId& id() const noexcept;
  void set_clock(std::uint64_t now) noexcept;

  // resource binds the capability to exactly one object id.
  Capability issue(ResourceId resource, std::uint8_t scopes, std::uint64_t ttl,
                   std::uint64_t byte_budget, std::uint32_t put_budget, std::uint32_t get_budget);

  Receipt put(const Capability& cap, const ObjectId& object, View wire);
  Bytes get(const Capability& cap, const ObjectId& object);
  void remove(const Capability& cap, const ObjectId& object);
  std::optional<Receipt> receipt(const Capability& cap, const ObjectId& object);
  // Drop expired capability records; returns how many were removed.
  std::uint32_t gc_expired();
  OperatorView visibility() const;

private:
  struct Impl;
  explicit Node(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

}  // namespace sealed::mailbox
