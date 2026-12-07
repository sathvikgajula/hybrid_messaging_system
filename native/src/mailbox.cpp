#include "sealed/mailbox.hpp"

#include <algorithm>
#include <fstream>
#include <stdexcept>
#include <unordered_map>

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
  std::string out;
  out.resize(bytes.size() * 2);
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
  auto view = secret.view();
  need(view.size() == N, "rng size");
  std::copy(view.begin(), view.end(), out.begin());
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
    need(static_cast<bool>(out), "write tmp");
    out.close();
    need(static_cast<bool>(out), "close tmp");
  }
  std::filesystem::rename(tmp, path);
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

bool has_scope(std::uint8_t scopes, Scope want) {
  return (scopes & static_cast<std::uint8_t>(want)) != 0;
}

}  // namespace

struct Node::Impl {
  NodeId id{};
  Limits limits{};
  std::filesystem::path root;
  std::uint64_t now = 0;
  OperatorView stats{};
  std::unordered_map<std::string, Capability> caps;
  std::unordered_map<std::string, Receipt> receipts;

  std::filesystem::path objects_dir() const { return root / "objects"; }
  std::filesystem::path meta_dir() const { return root / "meta"; }
  std::filesystem::path object_path(const ObjectId& object) const {
    return objects_dir() / hex(object);
  }
  std::filesystem::path receipt_path(const ObjectId& object) const {
    return meta_dir() / (hex(object) + ".receipt");
  }

  void deny(const char* why) {
    ++stats.rejects;
    throw Denied(why);
  }

  void persist_receipt(const Receipt& receipt) {
    Bytes blob;
    blob.reserve(32 + 32 + 32 + 8 + 8);
    blob.insert(blob.end(), receipt.object.begin(), receipt.object.end());
    blob.insert(blob.end(), receipt.capability.begin(), receipt.capability.end());
    blob.insert(blob.end(), receipt.wire_digest.begin(), receipt.wire_digest.end());
    for (int shift = 56; shift >= 0; shift -= 8) {
      blob.push_back(static_cast<Byte>((receipt.size >> shift) & 0xff));
    }
    for (int shift = 56; shift >= 0; shift -= 8) {
      blob.push_back(static_cast<Byte>((receipt.accepted_at >> shift) & 0xff));
    }
    write_atomic(receipt_path(receipt.object), blob);
  }

  std::optional<Receipt> load_receipt(const ObjectId& object) const {
    auto path = receipt_path(object);
    if (!std::filesystem::exists(path)) {
      return std::nullopt;
    }
    auto blob = read_all(path);
    need(blob.size() == 16 + 32 + 32 + 8 + 8, "receipt size");
    Receipt out{};
    std::copy_n(blob.begin(), 16, out.object.begin());
    std::copy_n(blob.begin() + 16, 32, out.capability.begin());
    std::copy_n(blob.begin() + 48, 32, out.wire_digest.begin());
    for (int i = 0; i < 8; ++i) {
      out.size = (out.size << 8) | blob[80 + i];
    }
    for (int i = 0; i < 8; ++i) {
      out.accepted_at = (out.accepted_at << 8) | blob[88 + i];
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

  Capability& require_cap(const Capability& presented, Scope scope, std::uint64_t bytes_needed = 0) {
    if (presented.issuer != id) {
      deny("foreign capability issuer");
    }
    auto key = hex(presented.token);
    auto it = caps.find(key);
    if (it == caps.end() || it->second.token != presented.token) {
      deny("unknown capability");
    }
    auto& live = it->second;
    if (live.scopes != presented.scopes || live.expires_at != presented.expires_at) {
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
};

Node::Node(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Node::~Node() = default;
Node::Node(Node&&) noexcept = default;
Node& Node::operator=(Node&&) noexcept = default;

Node Node::provision(const std::filesystem::path& root, NodeId id, Limits limits) {
  need(!std::filesystem::exists(root), "mailbox root exists");
  std::filesystem::create_directories(root / "objects");
  std::filesystem::create_directories(root / "meta");
  write_atomic(root / "node.id", View{id.data(), id.size()});
  auto impl = std::make_unique<Impl>();
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  impl->stats.node = id;
  return Node{std::move(impl)};
}

Node Node::reopen(const std::filesystem::path& root, NodeId id, Limits limits) {
  need(std::filesystem::exists(root / "node.id"), "mailbox missing");
  auto stored = read_all(root / "node.id");
  need(stored.size() == id.size(), "node id size");
  need(std::equal(stored.begin(), stored.end(), id.begin()), "node id mismatch");
  auto impl = std::make_unique<Impl>();
  impl->id = id;
  impl->limits = limits;
  impl->root = root;
  impl->stats.node = id;
  impl->refresh_stats_from_disk();
  if (std::filesystem::exists(impl->meta_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->meta_dir())) {
      if (!entry.is_regular_file()) {
        continue;
      }
      auto name = entry.path().filename().string();
      if (!name.ends_with(".receipt") || name.size() != 32 + 8) {  // 16-byte id hex + ".receipt"
        continue;
      }
      // Reload receipt index from durable meta; capabilities are not restored
      // across reopen (issuer must mint fresh development capabilities).
      ObjectId object{};
      // object id is hex in filename prefix
      auto hex_id = name.substr(0, 32);
      need(hex_id.size() == 32, "object hex");
      for (std::size_t i = 0; i < 16; ++i) {
        auto nibble = [](char c) -> int {
          if (c >= '0' && c <= '9') return c - '0';
          if (c >= 'a' && c <= 'f') return c - 'a' + 10;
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

Capability Node::issue(std::uint8_t scopes, std::uint64_t ttl, std::uint64_t byte_budget,
                       std::uint32_t put_budget, std::uint32_t get_budget) {
  need(scopes != 0 && ttl > 0, "capability parameters");
  Capability cap{};
  cap.token = require_random<32>();
  cap.issuer = impl_->id;
  cap.scopes = scopes;
  need(impl_->now <= UINT64_MAX - ttl, "ttl overflow");
  cap.expires_at = impl_->now + ttl;
  cap.byte_budget = byte_budget;
  cap.put_budget = put_budget;
  cap.get_budget = get_budget;
  impl_->caps[hex(cap.token)] = cap;
  return cap;
}

Receipt Node::put(const Capability& cap, const ObjectId& object, View wire) {
  auto& live = impl_->require_cap(cap, Scope::put, wire.size());
  if (wire.size() == 0 || wire.size() > impl_->limits.max_object_bytes) {
    impl_->deny("object size");
  }
  const auto digest = crypto::sha256(wire);
  const auto key = hex(object);
  if (auto existing = impl_->load_receipt(object)) {
    if (existing->wire_digest == digest && existing->size == wire.size()) {
      // Exact retry of durable ciphertext.
      ++impl_->stats.retries;
      live.put_budget -= 1;
      live.byte_budget -= wire.size();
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

  write_atomic(impl_->object_path(object), wire);
  Receipt receipt{};
  receipt.object = object;
  receipt.capability = live.token;
  receipt.wire_digest = digest;
  receipt.size = wire.size();
  receipt.accepted_at = impl_->now;
  impl_->persist_receipt(receipt);
  impl_->receipts[key] = receipt;
  live.put_budget -= 1;
  live.byte_budget -= wire.size();
  ++impl_->stats.objects;
  impl_->stats.stored_bytes += wire.size();
  ++impl_->stats.puts_accepted;
  return receipt;
}

Bytes Node::get(const Capability& cap, const ObjectId& object) {
  auto& live = impl_->require_cap(cap, Scope::get);
  auto path = impl_->object_path(object);
  if (!std::filesystem::exists(path)) {
    impl_->deny("missing object");
  }
  auto wire = read_all(path);
  auto receipt = impl_->load_receipt(object);
  need(receipt.has_value(), "missing receipt");
  need(crypto::sha256(wire) == receipt->wire_digest, "durable digest mismatch");
  live.get_budget -= 1;
  ++impl_->stats.gets_served;
  return wire;
}

void Node::remove(const Capability& cap, const ObjectId& object) {
  impl_->require_cap(cap, Scope::remove);
  auto path = impl_->object_path(object);
  auto meta = impl_->receipt_path(object);
  if (!std::filesystem::exists(path) && !std::filesystem::exists(meta)) {
    impl_->deny("missing object");
  }
  std::error_code ec;
  auto size = std::filesystem::exists(path) ? std::filesystem::file_size(path, ec) : 0;
  std::filesystem::remove(path, ec);
  std::filesystem::remove(meta, ec);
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

std::optional<Receipt> Node::receipt(const ObjectId& object) const {
  return impl_->load_receipt(object);
}

OperatorView Node::visibility() const { return impl_->stats; }

}  // namespace sealed::mailbox
