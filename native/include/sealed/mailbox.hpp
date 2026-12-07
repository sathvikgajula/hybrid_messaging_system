#pragma once

// Development-only opaque mailbox/relay harness. Explicit synthetic node
// identities and expiring capabilities — not anonymous admission or a mixnet.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace sealed::mailbox {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using NodeId = std::array<Byte, 32>;
using CapToken = std::array<Byte, 32>;
using ObjectId = std::array<Byte, 16>;
using Digest = std::array<Byte, 32>;

enum class Scope : std::uint8_t {
  put = 1,
  get = 2,
  remove = 4,
};

struct Limits {
  std::uint64_t max_object_bytes = 1024 * 1024;
  std::uint64_t max_store_bytes = 16 * 1024 * 1024;
  std::uint32_t max_objects = 1024;
};

struct Capability {
  CapToken token{};
  NodeId issuer{};
  std::uint8_t scopes = 0;
  std::uint64_t expires_at = 0;  // virtual clock; exclusive upper bound
  std::uint64_t byte_budget = 0;
  std::uint32_t put_budget = 0;
  std::uint32_t get_budget = 0;
};

struct Receipt {
  ObjectId object{};
  CapToken capability{};
  Digest wire_digest{};
  std::uint64_t size = 0;
  std::uint64_t accepted_at = 0;
};

struct OperatorView {
  NodeId node{};
  std::uint32_t objects = 0;
  std::uint64_t stored_bytes = 0;
  std::uint32_t puts_accepted = 0;
  std::uint32_t gets_served = 0;
  std::uint32_t rejects = 0;
  std::uint32_t retries = 0;
  // No plaintext, capability secrets, or object contents.
};

class Denied : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// One independently provisioned mailbox operator. Durable under `root`.
class Node {
public:
  static Node provision(const std::filesystem::path& root, NodeId id, Limits limits = {});
  static Node reopen(const std::filesystem::path& root, NodeId id, Limits limits = {});
  ~Node();
  Node(Node&&) noexcept;
  Node& operator=(Node&&) noexcept;

  const NodeId& id() const noexcept;
  void set_clock(std::uint64_t now) noexcept;

  Capability issue(std::uint8_t scopes, std::uint64_t ttl, std::uint64_t byte_budget,
                   std::uint32_t put_budget, std::uint32_t get_budget);

  // Persist exact wire bytes before returning a receipt. Identical retry is
  // idempotent and counted; conflicting bytes for the same object are denied.
  Receipt put(const Capability& cap, const ObjectId& object, View wire);
  Bytes get(const Capability& cap, const ObjectId& object);
  void remove(const Capability& cap, const ObjectId& object);

  std::optional<Receipt> receipt(const ObjectId& object) const;
  OperatorView visibility() const;

private:
  struct Impl;
  explicit Node(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

}  // namespace sealed::mailbox
