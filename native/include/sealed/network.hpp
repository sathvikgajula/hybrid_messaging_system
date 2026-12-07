#pragma once

// Controlled development network: provisioned node descriptors, signed with
// ML-DSA-65. Not permissionless admission, Outfox, or public routing.

#include "sealed/crypto.hpp"

#include <array>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace sealed::network {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;
using NodeId = std::array<Byte, 32>;
using Digest = std::array<Byte, 32>;

enum class Role : std::uint8_t {
  mailbox = 1,
  relay = 2,
  storage = 4,
  witness = 8,
  sfu = 16,
};

struct Limits {
  std::uint64_t max_bytes_per_day = 64 * 1024 * 1024;
  std::uint32_t max_objects_per_day = 10'000;
  std::uint32_t max_connections = 256;
};

struct NodeDescriptor {
  NodeId id{};
  std::uint8_t roles = 0;
  std::uint64_t not_before = 0;
  std::uint64_t not_after = 0;
  Limits limits{};
  Bytes verify_key;                 // ML-DSA-65 public key bytes
  crypto::Signature signature{};    // over canonical encoding without signature
};

struct AdmissionPolicy {
  // Explicitly false for the controlled network. Permissionless remains blocked.
  bool permissionless = false;
  bool allow_anonymous = false;
  std::string blocker =
      "no reviewed PQ-compatible anonymous admission / Sybil resistance available";
};

class Denied : public std::runtime_error {
public:
  using std::runtime_error::runtime_error;
};

// Operator registry of independently provisioned nodes (filesystem-backed).
class Directory {
public:
  static Directory create(const std::filesystem::path& root, NodeId operator_id);
  static Directory open(const std::filesystem::path& root, NodeId operator_id);
  ~Directory();
  Directory(Directory&&) noexcept;
  Directory& operator=(Directory&&) noexcept;

  const NodeId& operator_id() const noexcept;
  void set_clock(std::uint64_t now) noexcept;
  const AdmissionPolicy& admission() const noexcept;

  // Signs and publishes a descriptor. Returns the durable descriptor.
  NodeDescriptor provision(crypto::SigningKey& node_key, std::uint8_t roles, std::uint64_t ttl,
                           Limits limits);

  std::optional<NodeDescriptor> lookup(const NodeId& id) const;
  void revoke(const NodeId& id);
  bool authorized(const NodeId& id, Role role) const;
  std::vector<NodeDescriptor> list() const;

  // Verify an externally presented descriptor against this directory's view.
  bool verify_published(const NodeDescriptor& desc) const;

private:
  struct Impl;
  explicit Directory(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

Bytes encode_descriptor_body(const NodeDescriptor& desc);
Digest descriptor_digest(const NodeDescriptor& desc);
bool has_role(std::uint8_t roles, Role role) noexcept;

}  // namespace sealed::network
