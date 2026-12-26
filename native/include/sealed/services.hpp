#pragma once

// Controlled-network persistent services library (V2-07 / V2-08 / V2-13):
// - Controlled-dev ML-DSA-65 X.509 PKI helpers with mandatory SPKI pinning.
// - Bounded (<= 1 MiB) chunked encrypted shard store with commitment-only capabilities
//   and offline-verifiable ML-DSA-65 shard receipts.
// - Service HTTP/2 + HTTP/3 RPC handlers for Authority, Witness, and Mailbox/Storage daemons.
// - Persistent keep-alive typed pure-PQ RPC client with automatic reconnect.
// Strictly loopback / controlled development network only; no public routing or messaging activation.

#include "sealed/crypto.hpp"
#include "sealed/mailbox.hpp"
#include "sealed/network.hpp"
#include "sealed/transport.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/evp.h>
#include <openssl/x509.h>

namespace sealed::services {

using crypto::Byte;
using crypto::Bytes;
using crypto::View;

inline constexpr std::size_t kMaxShardChunkBytes = 1024U * 1024U;           // 1 MiB per RPC chunk
inline constexpr std::uint64_t kMaxShardTotalBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;  // 2 GiB

struct X509Deleter {
  void operator()(X509* p) const noexcept { X509_free(p); }
};
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

struct PkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

// Controlled-dev ML-DSA-65 X.509 PKI helpers (0600 private keys).
void generate_ca_files(const std::filesystem::path& cert_pem, const std::filesystem::path& key_pem,
                       const std::string& cn);
void issue_node_cert_files(const std::filesystem::path& ca_cert_pem,
                           const std::filesystem::path& ca_key_pem,
                           const std::filesystem::path& cert_pem,
                           const std::filesystem::path& key_pem, const std::string& cn,
                           long serial);
X509Ptr load_x509_pem(const std::filesystem::path& cert_pem);
PkeyPtr load_pkey_pem(const std::filesystem::path& key_pem);
transport::SpkiDigest spki_sha256_pem(const std::filesystem::path& cert_pem);

// Hex utilities & atomic port-announcement file helpers.
std::string to_hex(View v);
Bytes from_hex(std::string_view hex);
void write_port_file(const std::filesystem::path& path, std::uint16_t h2_port,
                     std::uint16_t h3_port);
bool read_port_file(const std::filesystem::path& path, std::uint16_t* h2_port,
                    std::uint16_t* h3_port);

// Canonical binary wire codecs for mailbox Capability, Receipt, and OperatorView.
Bytes encode_capability_wire(const mailbox::Capability& cap);
mailbox::Capability decode_capability_wire(View wire);
Bytes encode_receipt_wire(const mailbox::Receipt& r);
mailbox::Receipt decode_receipt_wire(View wire);
Bytes encode_operator_view_wire(const mailbox::OperatorView& v);
mailbox::OperatorView decode_operator_view_wire(View wire);

// Offline-verifiable ML-DSA-65 receipt for a committed encrypted RS shard.
struct ShardReceipt {
  mailbox::NodeId node_id{};
  mailbox::ObjectId object_id{};
  std::uint8_t shard_index = 0;
  std::uint64_t total_size = 0;
  mailbox::Digest shard_sha256{};
  crypto::Signature node_signature{};
};

struct ShardHeadInfo {
  bool exists = false;
  std::uint64_t committed_size = 0;
  std::uint64_t partial_offset = 0;
  mailbox::Digest shard_sha256{};
};

Bytes encode_shard_receipt_wire(const ShardReceipt& r);
ShardReceipt decode_shard_receipt_wire(View wire);
bool verify_shard_receipt(const ShardReceipt& r, View shard_verify_key);

// Durable bounded-chunk encrypted shard storage backing sealed-mailbox-node.
// Stores ONLY SHA-256(cap_token) commitments on disk (never raw bearer tokens).
class ShardStore {
public:
  static ShardStore open_or_create(const std::filesystem::path& root, mailbox::NodeId node_id,
                                   std::uint64_t max_store_bytes = 8ULL * 1024ULL * 1024ULL *
                                                                   1024ULL);
  ~ShardStore();
  ShardStore(ShardStore&&) noexcept;
  ShardStore& operator=(ShardStore&&) noexcept;

  const mailbox::NodeId& node_id() const noexcept;
  Bytes verify_key() const;
  void set_clock(std::uint64_t now) noexcept;

  // Issue a capability bound to a single object_id. Returns raw token once; persists commitment.
  mailbox::CapToken issue_capability(const mailbox::ObjectId& object_id, std::uint8_t scopes,
                                     std::uint64_t ttl, std::uint64_t byte_budget);
  bool revoke_capability(const mailbox::Digest& commitment);

  ShardHeadInfo head(const mailbox::CapToken& token, const mailbox::ObjectId& object_id,
                     std::uint8_t shard_index) const;

  // Writes a bounded chunk (<= 1 MiB) at `offset`. When `offset + chunk.size() == total_size`,
  // fsyncs, atomically commits shard, and returns a signed ShardReceipt. Otherwise returns nullopt.
  std::optional<ShardReceipt> put_chunk(const mailbox::CapToken& token,
                                        const mailbox::ObjectId& object_id,
                                        std::uint8_t shard_index, std::uint64_t offset,
                                        std::uint64_t total_size, View chunk);

  // Reads bounded slice [offset, offset + min(max_len, rem)) from a committed shard.
  Bytes get_chunk(const mailbox::CapToken& token, const mailbox::ObjectId& object_id,
                  std::uint8_t shard_index, std::uint64_t offset, std::uint32_t max_len,
                  std::uint64_t* total_size_out = nullptr) const;

  std::uint64_t stored_bytes() const noexcept;

private:
  struct Impl;
  explicit ShardStore(std::unique_ptr<Impl>);
  std::unique_ptr<Impl> impl_;
};

// Generic HTTP request/response shape shared across H2 and H3 service handlers.
struct RpcRequest {
  std::string method;
  std::string path;
  std::string body;
};

struct RpcResponse {
  std::string status;
  std::string body;
};

using RpcHandler = std::function<RpcResponse(const RpcRequest&)>;

// Only a previously verified public snapshot can be served. No signing handle or live reload.
RpcHandler make_authority_handler(const network::DirectorySnapshot& snapshot);
RpcHandler make_witness_handler(network::WitnessNode& witness, std::mutex& mu);
RpcHandler make_mailbox_handler(mailbox::Node& mb, ShardStore& shards, std::mutex& mu);

// Parsed RPC info structs.
struct AuthorityInfo {
  network::NodeId operator_id{};
  std::uint64_t epoch = 0;
  Bytes authority_vk;
  network::Digest witness_set_digest{};
};

struct WitnessInfo {
  network::NodeId witness_id{};
  std::uint64_t epoch = 0;
  Bytes witness_vk;
  bool has_latest = false;
  std::uint64_t latest_seq = 0;
  bool equivocated = false;
};

struct MailboxInfo {
  mailbox::NodeId node_id{};
  Bytes mailbox_verify_key;
  Bytes shard_verify_key;
};

enum class Protocol { Http2, Http3 };

// Persistent keep-alive typed pure-PQ RPC client (strictly 127.0.0.1 or RFC 1918 private LAN +
// mandatory SPKI pin; fails closed on public IPs).
class ServiceClient {
public:
  ServiceClient(Protocol proto, std::uint16_t port, const std::filesystem::path& ca_cert_pem,
                const transport::SpkiDigest& expected_spki,
                std::chrono::milliseconds timeout = std::chrono::milliseconds(10000),
                std::string host = "127.0.0.1");
  ~ServiceClient();
  ServiceClient(ServiceClient&&) noexcept;
  ServiceClient& operator=(ServiceClient&&) noexcept;

  bool ensure_connected(transport::Negotiated* negotiated_out = nullptr);
  void disconnect();
  std::uint64_t total_client_bytes_sent() const noexcept;

  bool health();

  // Authority endpoints
  AuthorityInfo authority_info();
  std::optional<network::DirectoryCheckpoint> authority_latest_checkpoint();
  std::vector<network::NodeDescriptor> authority_list_descriptors();

  // Witness endpoints
  WitnessInfo witness_info();
  // Each witness uses its own local clock to decide whether to endorse.
  network::WitnessEndorsement witness_endorse(const network::DirectoryCheckpoint& cp);

  // Mailbox endpoints
  MailboxInfo mailbox_info();
  mailbox::OperatorView mailbox_visibility();
  mailbox::Capability mailbox_issue(const mailbox::ObjectId& oid, std::uint8_t scopes,
                                    std::uint64_t ttl, std::uint64_t byte_budget,
                                    std::uint32_t put_budget, std::uint32_t get_budget);
  mailbox::Receipt mailbox_put(const mailbox::Capability& cap, const mailbox::ObjectId& oid,
                               View wire);
  Bytes mailbox_get(const mailbox::Capability& cap, const mailbox::ObjectId& oid);
  std::optional<mailbox::Receipt> mailbox_receipt(const mailbox::Capability& cap,
                                                  const mailbox::ObjectId& oid);
  void mailbox_revoke(const mailbox::Digest& commitment);

  // Bounded chunked encrypted shard endpoints
  mailbox::CapToken shard_issue(const mailbox::ObjectId& oid, std::uint8_t scopes,
                                std::uint64_t ttl, std::uint64_t byte_budget);
  ShardHeadInfo shard_head(const mailbox::CapToken& token, const mailbox::ObjectId& oid,
                           std::uint8_t shard_index);
  std::optional<ShardReceipt> shard_put_chunk(const mailbox::CapToken& token,
                                              const mailbox::ObjectId& oid,
                                              std::uint8_t shard_index, std::uint64_t offset,
                                              std::uint64_t total_size, View chunk);
  Bytes shard_get_chunk(const mailbox::CapToken& token, const mailbox::ObjectId& oid,
                        std::uint8_t shard_index, std::uint64_t offset, std::uint32_t max_len,
                        std::uint64_t* total_size_out = nullptr);

private:
  bool connect_with_budget(std::chrono::milliseconds budget, transport::Negotiated* negotiated_out);
  RpcResponse call(const std::string& method, const std::string& path, const std::string& body);
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

struct LoopbackServiceConfig {
  std::string service_name;
  std::filesystem::path cert_pem;
  std::filesystem::path key_pem;
  std::filesystem::path port_file;
  std::uint16_t h2_port = 0;
  std::uint16_t h3_port = 0;
  std::size_t max_body = 512U * 1024U;
  // Strictly 127.0.0.1 or explicit RFC 1918 private host IPv4 ONLY (fails closed on public IPs).
  std::string bind_host = "127.0.0.1";
};

// Shared pure-PQ loopback HTTP/2 + HTTP/3 daemon server lifecycle (used by Authority,
// Witness, and Mailbox nodes so TLS/QUIC context setup and shutdown never diverge).
void serve_loopback_rpc(const LoopbackServiceConfig& cfg, RpcHandler rpc, std::atomic<bool>& stop);

}  // namespace sealed::services
