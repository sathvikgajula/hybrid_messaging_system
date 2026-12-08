#include "sealed/mailbox.hpp"

#include <openssl/hmac.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <unordered_map>
#include <vector>

namespace sealed::mailbox {
namespace {

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

std::string hex(View bytes) {
  static constexpr char alphabet[] = "0123456789abcdef";
  std::string out(bytes.size() * 2, '\0');
  for (std::size_t i = 0; i < bytes.size(); ++i) {
    out[2 * i] = alphabet[bytes[i] >> 4];
    out[2 * i + 1] = alphabet[bytes[i] & 15];
  }
  return out;
}

template <std::size_t N>
std::array<Byte, N> require_random() {
  auto secret = crypto::random_secret(N);
  std::array<Byte, N> out{};
  std::copy_n(secret.view().begin(), N, out.begin());
  return out;
}

void write_atomic(const std::filesystem::path& path, View bytes) {
  auto tmp = path;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    need(static_cast<bool>(out), "open tmp");
    if (!bytes.empty()) {
      out.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }
    out.flush();
    need(static_cast<bool>(out), "flush tmp");
    out.close();
    need(static_cast<bool>(out), "close tmp");
  }
  std::error_code ec;
  std::filesystem::rename(tmp, path, ec);
  need(!ec, "rename publish");
}

Bytes read_all(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open object");
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0, "size");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read object");
  }
  return out;
}

void append_u64(Bytes& out, std::uint64_t value) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<Byte>((value >> shift) & 0xff));
  }
}

void append_u32(Bytes& out, std::uint32_t value) {
  for (int shift = 24; shift >= 0; shift -= 8) {
    out.push_back(static_cast<Byte>((value >> shift) & 0xff));
  }
}

std::uint64_t read_u64(const Byte* p) {
  std::uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value = (value << 8) | p[i];
  }
  return value;
}

std::uint32_t read_u32(const Byte* p) {
  std::uint32_t value = 0;
  for (int i = 0; i < 4; ++i) {
    value = (value << 8) | p[i];
  }
  return value;
}

bool has_scope(std::uint8_t scopes, Scope want) {
  return (scopes & static_cast<std::uint8_t>(want)) != 0;
}

Digest commit_token(const CapToken& token) {
  return crypto::sha256(View{token.data(), token.size()});
}

bool same_resource(const ResourceId& resource, const ObjectId& object) {
  return std::equal(resource.begin(), resource.end(), object.begin());
}

Digest hmac_sha256(View key, View msg) {
  Digest out{};
  unsigned int len = 0;
  need(HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), msg.data(), msg.size(), out.data(),
            &len) != nullptr &&
           len == out.size(),
       "hmac");
  return out;
}

// Capability on-disk layout. Filename is SHA-256(token), never the bearer itself.
constexpr std::size_t kCapBlob =
    32 + 32 + 16 + 1 + 8 + 8 + 4 + 4;  // token|issuer|resource|scopes|exp|byte|put|get
constexpr std::size_t kReceiptBlob = 16 + 32 + 32 + 8 + 8 + 32;  // + auth_tag

}  // namespace

struct Node::Impl {
  NodeId id{};
  Limits limits{};
  std::filesystem::path root;
  std::array<Byte, 32> receipt_key{};
  std::uint64_t now = 0;
  OperatorView stats{};
  // Map keyed by hex(SHA-256(token)), not the bearer token.
  std::unordered_map<std::string, Capability> caps;
  std::unordered_map<std::string, Receipt> receipts;

  std::filesystem::path objects_dir() const { return root / "objects"; }
  std::filesystem::path meta_dir() const { return root / "meta"; }
  std::filesystem::path caps_dir() const { return root / "caps"; }
  std::filesystem::path staging_dir() const { return root / "staging"; }
  std::filesystem::path object_path(const ObjectId& object) const {
    return objects_dir() / hex(object);
  }
  std::filesystem::path receipt_path(const ObjectId& object) const {
    return meta_dir() / (hex(object) + ".receipt");
  }
  std::filesystem::path cap_path(const Digest& commitment) const {
    return caps_dir() / (hex(commitment) + ".cap");
  }

  [[noreturn]] void deny(const char* why) {
    ++stats.rejects;
    throw Denied(why);
  }

  Digest receipt_mac(const Receipt& receipt) const {
    Bytes msg;
    msg.insert(msg.end(), receipt.object.begin(), receipt.object.end());
    msg.insert(msg.end(), receipt.capability_commitment.begin(), receipt.capability_commitment.end());
    msg.insert(msg.end(), receipt.wire_digest.begin(), receipt.wire_digest.end());
    append_u64(msg, receipt.size);
    append_u64(msg, receipt.accepted_at);
    return hmac_sha256(View{receipt_key.data(), receipt_key.size()}, msg);
  }

  void persist_receipt(const Receipt& receipt) {
    Bytes blob;
    blob.reserve(kReceiptBlob);
    blob.insert(blob.end(), receipt.object.begin(), receipt.object.end());
    blob.insert(blob.end(), receipt.capability_commitment.begin(), receipt.capability_commitment.end());
    blob.insert(blob.end(), receipt.wire_digest.begin(), receipt.wire_digest.end());
    append_u64(blob, receipt.size);
    append_u64(blob, receipt.accepted_at);
    blob.insert(blob.end(), receipt.auth_tag.begin(), receipt.auth_tag.end());
    need(blob.size() == kReceiptBlob, "receipt blob");
    write_atomic(receipt_path(receipt.object), blob);
  }

  std::optional<Receipt> load_receipt(const ObjectId& object) const {
    auto path = receipt_path(object);
    if (!std::filesystem::exists(path)) {
      return std::nullopt;
    }
    auto blob = read_all(path);
    if (blob.size() != kReceiptBlob) {
      return std::nullopt;
    }
    Receipt out{};
    std::copy_n(blob.begin(), 16, out.object.begin());
    std::copy_n(blob.begin() + 16, 32, out.capability_commitment.begin());
    std::copy_n(blob.begin() + 48, 32, out.wire_digest.begin());
    out.size = read_u64(blob.data() + 80);
    out.accepted_at = read_u64(blob.data() + 88);
    std::copy_n(blob.begin() + 96, 32, out.auth_tag.begin());
    if (receipt_mac(out) != out.auth_tag) {
      return std::nullopt;
    }
    return out;
  }

  void persist_cap(const Capability& cap) {
    Bytes blob;
    blob.reserve(kCapBlob);
    blob.insert(blob.end(), cap.token.begin(), cap.token.end());
    blob.insert(blob.end(), cap.issuer.begin(), cap.issuer.end());
    blob.insert(blob.end(), cap.resource.begin(), cap.resource.end());
    blob.push_back(cap.scopes);
    append_u64(blob, cap.expires_at);
    append_u64(blob, cap.byte_budget);
    append_u32(blob, cap.put_budget);
    append_u32(blob, cap.get_budget);
    need(blob.size() == kCapBlob, "cap blob size");
    write_atomic(cap_path(commit_token(cap.token)), blob);
  }

  std::optional<Capability> load_cap(const std::filesystem::path& path) const {
    if (!std::filesystem::exists(path)) {
      return std::nullopt;
    }
    auto blob = read_all(path);
    if (blob.size() != kCapBlob) {
      return std::nullopt;
    }
    Capability out{};
    std::copy_n(blob.begin(), 32, out.token.begin());
    std::copy_n(blob.begin() + 32, 32, out.issuer.begin());
    std::copy_n(blob.begin() + 64, 16, out.resource.begin());
    out.scopes = blob[80];
    out.expires_at = read_u64(blob.data() + 81);
    out.byte_budget = read_u64(blob.data() + 89);
    out.put_budget = read_u32(blob.data() + 97);
    out.get_budget = read_u32(blob.data() + 101);
    const auto expect_name = hex(commit_token(out.token)) + ".cap";
    if (path.filename().string() != expect_name) {
      return std::nullopt;
    }
    return out;
  }

  void refresh_stats_from_disk() {
    stats.objects = 0;
    stats.stored_bytes = 0;
    if (!std::filesystem::exists(objects_dir())) {
      return;
    }
    for (const auto& entry : std::filesystem::directory_iterator(objects_dir())) {
      if (!entry.is_regular_file()) {
        continue;
      }
      ++stats.objects;
      stats.stored_bytes += static_cast<std::uint64_t>(entry.file_size());
    }
  }

  // Recover interrupted publication/deletion before serving traffic.
  void recover_filesystem() {
    std::error_code ec;
    if (std::filesystem::exists(staging_dir())) {
      for (const auto& entry : std::filesystem::directory_iterator(staging_dir(), ec)) {
        std::filesystem::remove_all(entry.path(), ec);
      }
    }
    if (!std::filesystem::exists(objects_dir())) {
      return;
    }
    for (const auto& entry : std::filesystem::directory_iterator(objects_dir())) {
      if (!entry.is_regular_file()) {
        continue;
      }
      const auto name = entry.path().filename().string();
      if (name.size() != 32) {
        continue;
      }
      ObjectId object{};
      for (std::size_t i = 0; i < 16; ++i) {
        auto nibble = [](char c) -> int {
          if (c >= '0' && c <= '9') {
            return c - '0';
          }
          if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
          }
          return -1;
        };
        const int hi = nibble(name[2 * i]);
        const int lo = nibble(name[2 * i + 1]);
        if (hi < 0 || lo < 0) {
          continue;
        }
        object[i] = static_cast<Byte>((hi << 4) | lo);
      }
      auto meta = receipt_path(object);
      if (!std::filesystem::exists(meta)) {
        // Object bytes without authenticated receipt: unpublished — reclaim.
        std::filesystem::remove(entry.path(), ec);
        continue;
      }
      if (!load_receipt(object)) {
        // Corrupt/unauthentic receipt: fail closed by removing both.
        std::filesystem::remove(entry.path(), ec);
        std::filesystem::remove(meta, ec);
      }
    }
    if (std::filesystem::exists(meta_dir())) {
      for (const auto& entry : std::filesystem::directory_iterator(meta_dir())) {
        if (!entry.is_regular_file()) {
          continue;
        }
        auto name = entry.path().filename().string();
        if (!name.ends_with(".receipt") || name.size() != 40) {
          continue;
        }
        ObjectId object{};
        auto hex_id = name.substr(0, 32);
        bool ok = true;
        for (std::size_t i = 0; i < 16; ++i) {
          auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') {
              return c - '0';
            }
            if (c >= 'a' && c <= 'f') {
              return c - 'a' + 10;
            }
            return -1;
          };
          const int hi = nibble(hex_id[2 * i]);
          const int lo = nibble(hex_id[2 * i + 1]);
          if (hi < 0 || lo < 0) {
            ok = false;
            break;
          }
          object[i] = static_cast<Byte>((hi << 4) | lo);
        }
        if (!ok || !std::filesystem::exists(object_path(object))) {
          // Receipt without object (interrupted delete or orphan): drop receipt.
          std::filesystem::remove(entry.path(), ec);
        }
      }
    }
  }

  Capability& require_cap(const Capability& presented, Scope scope, const ObjectId& object,
                          std::uint64_t bytes_needed = 0) {
    if (presented.issuer != id) {
      deny("foreign capability issuer");
    }
    if (!same_resource(presented.resource, object)) {
      deny("capability resource mismatch");
    }
    const auto commitment = commit_token(presented.token);
    auto key = hex(commitment);
    // Reload from disk before authorizing to avoid stale in-memory budgets.
    if (auto disk = load_cap(cap_path(commitment))) {
      if (disk->token != presented.token || disk->issuer != id) {
        deny("unknown capability");
      }
      caps[key] = *disk;
    }
    auto it = caps.find(key);
    if (it == caps.end() || it->second.token != presented.token) {
      deny("unknown capability");
    }
    auto& live = it->second;
    if (live.scopes != presented.scopes || live.expires_at != presented.expires_at ||
        live.resource != presented.resource) {
      deny("capability mismatch");
    }
    if (now >= live.expires_at) {
      deny("capability expired");
    }
    if (!has_scope(live.scopes, scope)) {
      deny("capability scope");
    }
    if (scope == Scope::put) {
      if (live.put_budget == 0) {
        deny("put budget exhausted");
      }
      if (bytes_needed > live.byte_budget) {
        deny("byte budget exhausted");
      }
    }
    if (scope == Scope::get && live.get_budget == 0) {
      deny("get budget exhausted");
    }
    return live;
  }

  void spend_put(Capability& live, std::uint64_t bytes) {
    need(live.put_budget > 0 && live.byte_budget >= bytes, "budget accounting");
    live.put_budget -= 1;
    live.byte_budget -= bytes;
    persist_cap(live);
    caps[hex(commit_token(live.token))] = live;
  }

  void spend_get(Capability& live) {
    need(live.get_budget > 0, "get budget accounting");
    live.get_budget -= 1;
    persist_cap(live);
    caps[hex(commit_token(live.token))] = live;
  }
};

Node::Node(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Node::~Node() = default;
Node::Node(Node&&) noexcept = default;
Node& Node::operator=(Node&&) noexcept = default;

Node Node::provision(const std::filesystem::path& root, NodeId id, Limits limits) {
  need(!std::filesystem::exists(root), "mailbox root exists");
  std::filesystem::create_directories(root / "objects");
  std::filesystem::create_directories(root / "meta");
  std::filesystem::create_directories(root / "caps");
  std::filesystem::create_directories(root / "staging");
  write_atomic(root / "node.id", View{id.data(), id.size()});
  auto receipt_key = require_random<32>();
  write_atomic(root / "receipt.key", View{receipt_key.data(), receipt_key.size()});
  auto impl = std::make_unique<Impl>();
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  impl->receipt_key = receipt_key;
  impl->stats.node = id;
  return Node{std::move(impl)};
}

Node Node::reopen(const std::filesystem::path& root, NodeId id, Limits limits) {
  need(std::filesystem::exists(root / "node.id"), "mailbox missing");
  auto stored = read_all(root / "node.id");
  need(stored.size() == id.size() && std::equal(stored.begin(), stored.end(), id.begin()),
       "node id mismatch");
  auto key_blob = read_all(root / "receipt.key");
  need(key_blob.size() == 32, "receipt key");
  auto impl = std::make_unique<Impl>();
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  std::copy_n(key_blob.begin(), 32, impl->receipt_key.begin());
  impl->stats.node = id;
  impl->recover_filesystem();
  impl->refresh_stats_from_disk();
  if (std::filesystem::exists(impl->caps_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->caps_dir())) {
      if (!entry.is_regular_file()) {
        continue;
      }
      auto name = entry.path().filename().string();
      if (!name.ends_with(".cap")) {
        continue;
      }
      if (auto cap = impl->load_cap(entry.path())) {
        if (cap->issuer == id) {
          impl->caps[hex(commit_token(cap->token))] = *cap;
        }
      }
    }
  }
  if (std::filesystem::exists(impl->meta_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->meta_dir())) {
      if (!entry.is_regular_file()) {
        continue;
      }
      auto name = entry.path().filename().string();
      if (!name.ends_with(".receipt") || name.size() != 40) {
        continue;
      }
      ObjectId object{};
      auto hex_id = name.substr(0, 32);
      for (std::size_t i = 0; i < 16; ++i) {
        auto nibble = [](char c) -> int {
          if (c >= '0' && c <= '9') {
            return c - '0';
          }
          if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
          }
          fail("hex");
          return 0;
        };
        object[i] = static_cast<Byte>((nibble(hex_id[2 * i]) << 4) | nibble(hex_id[2 * i + 1]));
      }
      if (auto receipt = impl->load_receipt(object)) {
        impl->receipts[hex(object)] = *receipt;
      }
    }
  }
  return Node{std::move(impl)};
}

const NodeId& Node::id() const noexcept { return impl_->id; }
void Node::set_clock(std::uint64_t now) noexcept { impl_->now = now; }

Capability Node::issue(ResourceId resource, std::uint8_t scopes, std::uint64_t ttl,
                       std::uint64_t byte_budget, std::uint32_t put_budget,
                       std::uint32_t get_budget) {
  need(scopes != 0 && ttl > 0, "capability parameters");
  if (impl_->caps.size() >= impl_->limits.max_capabilities) {
    impl_->deny("capability quota");
  }
  Capability cap{};
  cap.token = require_random<32>();
  cap.issuer = impl_->id;
  cap.resource = resource;
  cap.scopes = scopes;
  need(impl_->now <= UINT64_MAX - ttl, "ttl overflow");
  cap.expires_at = impl_->now + ttl;
  cap.byte_budget = byte_budget;
  cap.put_budget = put_budget;
  cap.get_budget = get_budget;
  impl_->persist_cap(cap);
  impl_->caps[hex(commit_token(cap.token))] = cap;
  return cap;
}

Receipt Node::put(const Capability& cap, const ObjectId& object, View wire) {
  auto& live = impl_->require_cap(cap, Scope::put, object, wire.size());
  if (wire.empty() || wire.size() > impl_->limits.max_object_bytes) {
    impl_->deny("object size");
  }
  const auto digest = crypto::sha256(wire);
  const auto key = hex(object);
  if (auto existing = impl_->load_receipt(object)) {
    if (existing->wire_digest == digest && existing->size == wire.size()) {
      // Exact-byte retry: count only — do not consume another admission budget.
      ++impl_->stats.retries;
      return *existing;
    }
    impl_->deny("object conflict");
  }
  if (impl_->stats.objects >= impl_->limits.max_objects) {
    impl_->deny("object quota");
  }
  if (impl_->stats.stored_bytes > impl_->limits.max_store_bytes ||
      wire.size() > impl_->limits.max_store_bytes - impl_->stats.stored_bytes) {
    impl_->deny("store quota");
  }

  // Stage object then publish receipt; object-without-receipt is reclaimed on reopen.
  const auto staged = impl_->staging_dir() / (key + ".obj");
  write_atomic(staged, wire);
  std::error_code ec;
  std::filesystem::rename(staged, impl_->object_path(object), ec);
  need(!ec, "publish object");

  Receipt receipt{};
  receipt.object = object;
  receipt.capability_commitment = commit_token(live.token);
  receipt.wire_digest = digest;
  receipt.size = wire.size();
  receipt.accepted_at = impl_->now;
  receipt.auth_tag = impl_->receipt_mac(receipt);
  impl_->persist_receipt(receipt);
  impl_->receipts[key] = receipt;
  impl_->spend_put(live, wire.size());
  ++impl_->stats.objects;
  impl_->stats.stored_bytes += wire.size();
  ++impl_->stats.puts_accepted;
  return receipt;
}

Bytes Node::get(const Capability& cap, const ObjectId& object) {
  auto& live = impl_->require_cap(cap, Scope::get, object);
  auto path = impl_->object_path(object);
  if (!std::filesystem::exists(path)) {
    impl_->deny("missing object");
  }
  auto wire = read_all(path);
  auto receipt = impl_->load_receipt(object);
  need(receipt.has_value(), "missing receipt");
  need(crypto::sha256(wire) == receipt->wire_digest, "durable digest mismatch");
  impl_->spend_get(live);
  ++impl_->stats.gets_served;
  return wire;
}

void Node::remove(const Capability& cap, const ObjectId& object) {
  impl_->require_cap(cap, Scope::remove, object);
  auto path = impl_->object_path(object);
  auto meta = impl_->receipt_path(object);
  if (!std::filesystem::exists(path) && !std::filesystem::exists(meta)) {
    impl_->deny("missing object");
  }
  std::error_code ec;
  auto size = std::filesystem::exists(path) ? std::filesystem::file_size(path, ec) : 0;
  // Drop authenticated receipt first so interrupted delete cannot serve the object.
  std::filesystem::remove(meta, ec);
  std::filesystem::remove(path, ec);
  if (std::filesystem::exists(path)) {
    impl_->deny("delete failed");
  }
  impl_->receipts.erase(hex(object));
  if (impl_->stats.objects > 0) {
    --impl_->stats.objects;
  }
  if (impl_->stats.stored_bytes >= size) {
    impl_->stats.stored_bytes -= size;
  } else {
    impl_->stats.stored_bytes = 0;
  }
}

std::optional<Receipt> Node::receipt(const Capability& cap, const ObjectId& object) {
  const auto scope = has_scope(cap.scopes, Scope::receipt) ? Scope::receipt : Scope::get;
  impl_->require_cap(cap, scope, object);
  return impl_->load_receipt(object);
}

std::uint32_t Node::gc_expired() {
  std::uint32_t removed = 0;
  std::vector<std::string> dead;
  for (const auto& [key, cap] : impl_->caps) {
    if (impl_->now >= cap.expires_at) {
      dead.push_back(key);
    }
  }
  std::error_code ec;
  for (const auto& key : dead) {
    auto it = impl_->caps.find(key);
    if (it == impl_->caps.end()) {
      continue;
    }
    std::filesystem::remove(impl_->cap_path(commit_token(it->second.token)), ec);
    impl_->caps.erase(it);
    ++removed;
  }
  impl_->stats.gc_removed += removed;
  return removed;
}

OperatorView Node::visibility() const { return impl_->stats; }

}  // namespace sealed::mailbox
