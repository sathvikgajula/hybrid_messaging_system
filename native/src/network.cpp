#include "sealed/network.hpp"

#include <algorithm>
#include <fstream>
#include <cstring>

namespace sealed::network {
namespace {

[[noreturn]] void fail(const char* why) { throw std::runtime_error(why); }
void need(bool ok, const char* why) {
  if (!ok) {
    fail(why);
  }
}

void append_u64(Bytes& out, std::uint64_t v) {
  for (int i = 56; i >= 0; i -= 8) {
    out.push_back(static_cast<Byte>((v >> i) & 0xff));
  }
}

void append_u32(Bytes& out, std::uint32_t v) {
  for (int i = 24; i >= 0; i -= 8) {
    out.push_back(static_cast<Byte>((v >> i) & 0xff));
  }
}

std::uint64_t read_u64(const Byte* p) {
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | p[i];
  }
  return v;
}

std::uint32_t read_u32(const Byte* p) {
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v = (v << 8) | p[i];
  }
  return v;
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

void write_atomic(const std::filesystem::path& path, View bytes) {
  auto tmp = path;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    need(static_cast<bool>(out), "tmp");
    if (!bytes.empty()) {
      out.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }
    out.close();
    need(static_cast<bool>(out), "close");
  }
  std::filesystem::rename(tmp, path);
}

Bytes read_all(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open");
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0, "size");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
  }
  return out;
}

const View kDescContext{reinterpret_cast<const Byte*>("sealed.v2.network.descriptor.v1"), 32};

}  // namespace

bool has_role(std::uint8_t roles, Role role) noexcept {
  return (roles & static_cast<std::uint8_t>(role)) != 0;
}

Bytes encode_descriptor_body(const NodeDescriptor& desc) {
  Bytes out;
  out.insert(out.end(), desc.id.begin(), desc.id.end());
  out.push_back(desc.roles);
  append_u64(out, desc.not_before);
  append_u64(out, desc.not_after);
  append_u64(out, desc.limits.max_bytes_per_day);
  append_u32(out, desc.limits.max_objects_per_day);
  append_u32(out, desc.limits.max_connections);
  append_u32(out, static_cast<std::uint32_t>(desc.verify_key.size()));
  out.insert(out.end(), desc.verify_key.begin(), desc.verify_key.end());
  return out;
}

Digest descriptor_digest(const NodeDescriptor& desc) {
  return crypto::sha256(encode_descriptor_body(desc));
}

struct Directory::Impl {
  std::filesystem::path root;
  NodeId operator_id{};
  std::uint64_t now = 0;
  AdmissionPolicy policy{};
  std::unordered_map<std::string, NodeDescriptor> nodes;
  std::unordered_map<std::string, bool> revoked;

  std::filesystem::path nodes_dir() const { return root / "nodes"; }
  std::filesystem::path revoked_dir() const { return root / "revoked"; }

  void persist(const NodeDescriptor& desc) {
    Bytes blob = encode_descriptor_body(desc);
    blob.insert(blob.end(), desc.signature.begin(), desc.signature.end());
    write_atomic(nodes_dir() / (hex(desc.id) + ".desc"), blob);
  }

  std::optional<NodeDescriptor> load_file(const std::filesystem::path& path) const {
    if (!std::filesystem::exists(path)) {
      return std::nullopt;
    }
    auto blob = read_all(path);
    need(blob.size() > 32 + 1 + 8 + 8 + 8 + 4 + 4 + 4 + 1952, "descriptor size");
    NodeDescriptor desc{};
    std::size_t off = 0;
    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 32, desc.id.begin());
    off += 32;
    desc.roles = blob[off++];
    desc.not_before = read_u64(blob.data() + off);
    off += 8;
    desc.not_after = read_u64(blob.data() + off);
    off += 8;
    desc.limits.max_bytes_per_day = read_u64(blob.data() + off);
    off += 8;
    desc.limits.max_objects_per_day = read_u32(blob.data() + off);
    off += 4;
    desc.limits.max_connections = read_u32(blob.data() + off);
    off += 4;
    const auto key_len = read_u32(blob.data() + off);
    off += 4;
    need(key_len == 1952, "ML-DSA-65 verify key length");
    need(blob.size() >= off + key_len + 3309, "signature truncated");
    desc.verify_key.assign(blob.begin() + static_cast<std::ptrdiff_t>(off),
                          blob.begin() + static_cast<std::ptrdiff_t>(off + key_len));
    off += key_len;
    std::copy_n(blob.begin() + static_cast<std::ptrdiff_t>(off), 3309, desc.signature.begin());
    return desc;
  }
};

Directory::Directory(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
Directory::~Directory() = default;
Directory::Directory(Directory&&) noexcept = default;
Directory& Directory::operator=(Directory&&) noexcept = default;

Directory Directory::create(const std::filesystem::path& root, NodeId operator_id) {
  need(!std::filesystem::exists(root), "directory exists");
  std::filesystem::create_directories(root / "nodes");
  std::filesystem::create_directories(root / "revoked");
  write_atomic(root / "operator.id", View{operator_id.data(), operator_id.size()});
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->operator_id = operator_id;
  return Directory{std::move(impl)};
}

Directory Directory::open(const std::filesystem::path& root, NodeId operator_id) {
  need(std::filesystem::exists(root / "operator.id"), "directory missing");
  auto stored = read_all(root / "operator.id");
  need(stored.size() == 32 && std::equal(stored.begin(), stored.end(), operator_id.begin()),
       "operator mismatch");
  auto impl = std::make_unique<Impl>();
  impl->root = root;
  impl->operator_id = operator_id;
  if (std::filesystem::exists(impl->nodes_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->nodes_dir())) {
      if (!entry.is_regular_file() || entry.path().extension() != ".desc") {
        continue;
      }
      if (auto desc = impl->load_file(entry.path())) {
        impl->nodes[hex(desc->id)] = *desc;
      }
    }
  }
  if (std::filesystem::exists(impl->revoked_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->revoked_dir())) {
      if (entry.is_regular_file()) {
        impl->revoked[entry.path().stem().string()] = true;
      }
    }
  }
  return Directory{std::move(impl)};
}

const NodeId& Directory::operator_id() const noexcept { return impl_->operator_id; }
void Directory::set_clock(std::uint64_t now) noexcept { impl_->now = now; }
const AdmissionPolicy& Directory::admission() const noexcept { return impl_->policy; }

NodeDescriptor Directory::provision(crypto::SigningKey& node_key, std::uint8_t roles,
                                    std::uint64_t ttl, Limits limits) {
  need(roles != 0 && ttl > 0, "provision params");
  need(!impl_->policy.permissionless && !impl_->policy.allow_anonymous, "admission policy");
  NodeDescriptor desc{};
  // Derive node id from verify key digest (stable).
  desc.verify_key = node_key.export_public();
  const auto id_digest = crypto::sha256(desc.verify_key);
  std::copy(id_digest.begin(), id_digest.end(), desc.id.begin());
  desc.roles = roles;
  desc.not_before = impl_->now;
  need(impl_->now <= UINT64_MAX - ttl, "ttl");
  desc.not_after = impl_->now + ttl;
  desc.limits = limits;
  auto body = encode_descriptor_body(desc);
  desc.signature = node_key.sign(body, kDescContext);
  impl_->persist(desc);
  impl_->nodes[hex(desc.id)] = desc;
  impl_->revoked.erase(hex(desc.id));
  return desc;
}

std::optional<NodeDescriptor> Directory::lookup(const NodeId& id) const {
  if (impl_->revoked.contains(hex(id))) {
    return std::nullopt;
  }
  auto it = impl_->nodes.find(hex(id));
  if (it == impl_->nodes.end()) {
    return std::nullopt;
  }
  return it->second;
}

void Directory::revoke(const NodeId& id) {
  const auto key = hex(id);
  write_atomic(impl_->revoked_dir() / (key + ".rev"), View{id.data(), id.size()});
  impl_->revoked[key] = true;
  std::error_code ec;
  std::filesystem::remove(impl_->nodes_dir() / (key + ".desc"), ec);
  impl_->nodes.erase(key);
}

bool Directory::authorized(const NodeId& id, Role role) const {
  auto desc = lookup(id);
  if (!desc) {
    return false;
  }
  if (impl_->now < desc->not_before || impl_->now >= desc->not_after) {
    return false;
  }
  if (!verify_published(*desc)) {
    return false;
  }
  return has_role(desc->roles, role);
}

std::vector<NodeDescriptor> Directory::list() const {
  std::vector<NodeDescriptor> out;
  for (const auto& [_, desc] : impl_->nodes) {
    if (!impl_->revoked.contains(hex(desc.id))) {
      out.push_back(desc);
    }
  }
  return out;
}

bool Directory::verify_published(const NodeDescriptor& desc) const {
  if (impl_->revoked.contains(hex(desc.id))) {
    return false;
  }
  try {
    auto pk = crypto::VerificationKey::import_raw(desc.verify_key);
    auto body = encode_descriptor_body(desc);
    if (!pk.verify(body, kDescContext, desc.signature)) {
      return false;
    }
    const auto expect = crypto::sha256(desc.verify_key);
    return std::equal(expect.begin(), expect.end(), desc.id.begin());
  } catch (const std::exception&) {
    return false;
  }
}

}  // namespace sealed::network
