#include "sealed/network.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <set>
#include <unordered_map>

#if !defined(_WIN32)
#include <sys/stat.h>
#endif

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

std::uint64_t read_u64(View in, std::size_t off) {
  need(off + 8 <= in.size(), "u64 bounds");
  std::uint64_t v = 0;
  for (int i = 0; i < 8; ++i) {
    v = (v << 8) | in[off + i];
  }
  return v;
}

std::uint32_t read_u32(View in, std::size_t off) {
  need(off + 4 <= in.size(), "u32 bounds");
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) {
    v = (v << 8) | in[off + i];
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

void write_atomic(const std::filesystem::path& path, View bytes, bool secret_mode = false) {
  auto tmp = path;
  tmp += ".tmp";
  {
    std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
    need(static_cast<bool>(out), "tmp");
    if (!bytes.empty()) {
      out.write(reinterpret_cast<const char*>(bytes.data()),
                static_cast<std::streamsize>(bytes.size()));
    }
    out.flush();
    out.close();
    need(static_cast<bool>(out), "close");
  }
#if !defined(_WIN32)
  if (secret_mode) {
    ::chmod(tmp.c_str(), 0600);
  }
#else
  (void)secret_mode;
#endif
  std::filesystem::rename(tmp, path);
}

Bytes read_bounded(const std::filesystem::path& path, std::size_t max_bytes) {
  std::error_code ec;
  const auto st = std::filesystem::symlink_status(path, ec);
  need(!ec && !std::filesystem::is_symlink(st) && std::filesystem::is_regular_file(st),
       "regular non-symlink file required");
  std::ifstream in(path, std::ios::binary);
  need(static_cast<bool>(in), "open");
  in.seekg(0, std::ios::end);
  const auto n = in.tellg();
  need(n >= 0 && static_cast<std::uint64_t>(n) <= max_bytes, "file size bound");
  in.seekg(0, std::ios::beg);
  Bytes out(static_cast<std::size_t>(n));
  if (!out.empty()) {
    in.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    need(static_cast<bool>(in), "read");
  }
  return out;
}

const View kNodePopContext{reinterpret_cast<const Byte*>("sealed.v2.network.node-pop.v2"), 29};
const View kAuthorityContext{reinterpret_cast<const Byte*>("sealed.v2.network.auth-issue.v2"), 31};
const View kCheckpointContext{reinterpret_cast<const Byte*>("sealed.v2.network.checkpoint.v2"), 31};
const View kWitnessContext{reinterpret_cast<const Byte*>("sealed.v2.network.witness.v2"), 28};

Bytes authority_signing_input(const NodeDescriptor& desc) {
  Bytes msg = encode_descriptor_body(desc);
  msg.insert(msg.end(), desc.node_signature.begin(), desc.node_signature.end());
  return msg;
}

bool verify_checkpoint_authority(const DirectoryCheckpoint& cp, View authority_verify_key) {
  try {
    if (cp.sequence == 0 || cp.expires_at <= cp.issued_at) {
      return false;
    }
    auto apk = crypto::VerificationKey::import_raw(authority_verify_key);
    auto body = encode_checkpoint_body(cp);
    return apk.verify(body, kCheckpointContext, cp.authority_signature);
  } catch (...) {
    return false;
  }
}

}  // namespace

bool has_role(std::uint8_t roles, Role role) noexcept {
  return (roles & static_cast<std::uint8_t>(role)) != 0;
}

Bytes encode_descriptor_body(const NodeDescriptor& desc) {
  Bytes out;
  out.reserve(32 + 32 + 4 + 8 + 1 + 8 + 8 + 8 + 4 + 4 + 4 + desc.verify_key.size());
  out.insert(out.end(), desc.id.begin(), desc.id.end());
  out.insert(out.end(), desc.operator_id.begin(), desc.operator_id.end());
  append_u32(out, desc.network_profile);
  append_u64(out, desc.revision);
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

Bytes encode_descriptor_wire(const NodeDescriptor& desc) {
  Bytes out = encode_descriptor_body(desc);
  out.insert(out.end(), desc.node_signature.begin(), desc.node_signature.end());
  out.insert(out.end(), desc.authority_signature.begin(), desc.authority_signature.end());
  return out;
}

NodeDescriptor decode_descriptor_wire(View wire) {
  need(wire.size() <= kMaxDescriptorFileBytes, "descriptor exceeds max size");
  constexpr std::size_t kFixedHeader = 32 + 32 + 4 + 8 + 1 + 8 + 8 + 8 + 4 + 4 + 4;
  constexpr std::size_t kVerifyKeyLen = 1952;
  constexpr std::size_t kSigLen = 3309;
  constexpr std::size_t kExactWireLen = kFixedHeader + kVerifyKeyLen + kSigLen + kSigLen;
  need(wire.size() == kExactWireLen, "descriptor wire length invalid or trailing bytes");

  NodeDescriptor desc{};
  std::size_t off = 0;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, desc.id.begin());
  off += 32;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), 32, desc.operator_id.begin());
  off += 32;
  desc.network_profile = read_u32(wire, off);
  off += 4;
  desc.revision = read_u64(wire, off);
  off += 8;
  desc.roles = wire[off++];
  desc.not_before = read_u64(wire, off);
  off += 8;
  desc.not_after = read_u64(wire, off);
  off += 8;
  desc.limits.max_bytes_per_day = read_u64(wire, off);
  off += 8;
  desc.limits.max_objects_per_day = read_u32(wire, off);
  off += 4;
  desc.limits.max_connections = read_u32(wire, off);
  off += 4;
  const auto key_len = read_u32(wire, off);
  off += 4;
  need(key_len == kVerifyKeyLen, "ML-DSA-65 verify key length");
  desc.verify_key.assign(wire.begin() + static_cast<std::ptrdiff_t>(off),
                         wire.begin() + static_cast<std::ptrdiff_t>(off + key_len));
  off += key_len;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), kSigLen, desc.node_signature.begin());
  off += kSigLen;
  std::copy_n(wire.begin() + static_cast<std::ptrdiff_t>(off), kSigLen,
              desc.authority_signature.begin());
  off += kSigLen;
  need(off == wire.size(), "trailing descriptor bytes");
  return desc;
}

Digest descriptor_digest(const NodeDescriptor& desc) {
  return crypto::sha256(encode_descriptor_wire(desc));
}

Bytes encode_checkpoint_body(const DirectoryCheckpoint& cp) {
  Bytes out;
  out.reserve(8 + 8 + 8 + 32 + 32);
  append_u64(out, cp.sequence);
  append_u64(out, cp.issued_at);
  append_u64(out, cp.expires_at);
  out.insert(out.end(), cp.operator_id.begin(), cp.operator_id.end());
  out.insert(out.end(), cp.state_digest.begin(), cp.state_digest.end());
  return out;
}

bool verify_descriptor_offline(const NodeDescriptor& desc, View authority_verify_key,
                               const NodeId& expected_operator) {
  if (desc.network_profile != kControlledDevProfile || desc.revision == 0 || desc.roles == 0 ||
      (desc.roles & ~kValidRolesMask) != 0 || desc.not_after <= desc.not_before) {
    return false;
  }
  if (CRYPTO_memcmp(desc.operator_id.data(), expected_operator.data(), 32) != 0) {
    return false;
  }
  if (desc.verify_key.size() != 1952 || authority_verify_key.size() != 1952) {
    return false;
  }
  // Reject self-certification: authority key must be distinct from the node's own key.
  if (CRYPTO_memcmp(desc.verify_key.data(), authority_verify_key.data(), 1952) == 0) {
    return false;
  }
  try {
    const auto expected_id = crypto::sha256(desc.verify_key);
    if (CRYPTO_memcmp(expected_id.data(), desc.id.data(), 32) != 0) {
      return false;
    }
    auto node_pk = crypto::VerificationKey::import_raw(desc.verify_key);
    const auto body = encode_descriptor_body(desc);
    if (!node_pk.verify(body, kNodePopContext, desc.node_signature)) {
      return false;
    }
    auto auth_pk = crypto::VerificationKey::import_raw(authority_verify_key);
    const auto auth_msg = authority_signing_input(desc);
    return auth_pk.verify(auth_msg, kAuthorityContext, desc.authority_signature);
  } catch (...) {
    return false;
  }
}

WitnessQuorum::WitnessQuorum(std::vector<WitnessKey> witnesses, std::size_t threshold)
    : witnesses_(std::move(witnesses)), threshold_(threshold) {
  need(threshold_ > 0 && threshold_ <= witnesses_.size(), "invalid witness quorum threshold");
  std::set<std::string> seen;
  for (const auto& w : witnesses_) {
    need(w.verify_key.size() == 1952, "witness verify key size");
    const auto expected = crypto::sha256(w.verify_key);
    need(CRYPTO_memcmp(expected.data(), w.id.data(), 32) == 0, "witness id mismatch");
    need(seen.insert(hex(w.id)).second, "duplicate witness key");
  }
}

WitnessEndorsement WitnessQuorum::endorse(const DirectoryCheckpoint& cp,
                                          crypto::SigningKey& witness_key) {
  auto pub = witness_key.export_public();
  WitnessEndorsement out{};
  out.witness_id = crypto::sha256(pub);
  Bytes msg = encode_checkpoint_body(cp);
  msg.insert(msg.end(), cp.authority_signature.begin(), cp.authority_signature.end());
  out.signature = witness_key.sign(msg, kWitnessContext);
  return out;
}

bool WitnessQuorum::verify_checkpoint(const DirectoryCheckpoint& cp,
                                      const std::vector<WitnessEndorsement>& endorsements,
                                      View authority_verify_key, std::uint64_t now) const {
  if (!verify_checkpoint_authority(cp, authority_verify_key)) {
    return false;
  }
  if (now < cp.issued_at || now >= cp.expires_at) {
    return false;
  }
  Bytes msg = encode_checkpoint_body(cp);
  msg.insert(msg.end(), cp.authority_signature.begin(), cp.authority_signature.end());

  std::set<std::string> valid_witnesses;
  for (const auto& end : endorsements) {
    const auto key_hex = hex(end.witness_id);
    if (valid_witnesses.contains(key_hex)) {
      continue;  // duplicate witness endorsement never counts twice toward quorum
    }
    const WitnessKey* matched = nullptr;
    for (const auto& w : witnesses_) {
      if (CRYPTO_memcmp(w.id.data(), end.witness_id.data(), 32) == 0) {
        matched = &w;
        break;
      }
    }
    if (!matched) {
      continue;
    }
    try {
      auto wpk = crypto::VerificationKey::import_raw(matched->verify_key);
      if (wpk.verify(msg, kWitnessContext, end.signature)) {
        valid_witnesses.insert(key_hex);
      }
    } catch (...) {
    }
  }
  return valid_witnesses.size() >= threshold_;
}

bool WitnessQuorum::detect_equivocation(const DirectoryCheckpoint& a, const DirectoryCheckpoint& b,
                                        View authority_verify_key) {
  if (!verify_checkpoint_authority(a, authority_verify_key) ||
      !verify_checkpoint_authority(b, authority_verify_key)) {
    return false;
  }
  if (a.sequence == b.sequence) {
    return CRYPTO_memcmp(a.state_digest.data(), b.state_digest.data(), 32) != 0;
  }
  if (a.sequence < b.sequence && b.issued_at < a.issued_at) {
    return true;
  }
  if (b.sequence < a.sequence && a.issued_at < b.issued_at) {
    return true;
  }
  return false;
}

bool CheckpointTracker::accept(const DirectoryCheckpoint& cp,
                               const std::vector<WitnessEndorsement>& endorsements,
                               const WitnessQuorum& quorum, View authority_verify_key,
                               std::uint64_t now) {
  if (!quorum.verify_checkpoint(cp, endorsements, authority_verify_key, now)) {
    return false;
  }
  if (latest_) {
    if (WitnessQuorum::detect_equivocation(*latest_, cp, authority_verify_key)) {
      equivocated_ = true;
      return false;
    }
    if (cp.sequence < latest_->sequence) {
      return false;  // stale/replayed checkpoint refused
    }
    if (cp.sequence == latest_->sequence) {
      return true;  // idempotent identical checkpoint
    }
  }
  latest_ = cp;
  return true;
}

std::optional<DirectoryCheckpoint> CheckpointTracker::latest() const { return latest_; }
bool CheckpointTracker::equivocation_detected() const noexcept { return equivocated_; }

struct Directory::Impl {
  std::filesystem::path root;
  NodeId operator_id{};
  crypto::SigningKey authority_key;
  Bytes authority_vk;
  std::uint64_t now = 0;
  std::uint64_t checkpoint_seq = 0;
  AdmissionPolicy policy{};
  std::unordered_map<std::string, NodeDescriptor> nodes;
  std::unordered_map<std::string, bool> revoked;

  explicit Impl(crypto::SigningKey ak) : authority_key(std::move(ak)) {}

  std::filesystem::path nodes_dir() const { return root / "nodes"; }
  std::filesystem::path revoked_dir() const { return root / "revoked"; }
  std::filesystem::path seq_path() const { return root / "checkpoint.seq"; }

  void persist_desc(const NodeDescriptor& desc) {
    write_atomic(nodes_dir() / (hex(desc.id) + ".desc"), encode_descriptor_wire(desc));
  }

  void persist_seq() {
    Bytes b;
    append_u64(b, checkpoint_seq);
    write_atomic(seq_path(), b);
  }

  Digest compute_state_digest() const {
    std::vector<std::pair<std::string, Digest>> active;
    for (const auto& [k, d] : nodes) {
      if (!revoked.contains(k)) {
        active.emplace_back(k, descriptor_digest(d));
      }
    }
    std::sort(active.begin(), active.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    std::vector<std::string> rev_keys;
    for (const auto& [k, is_rev] : revoked) {
      if (is_rev) {
        rev_keys.push_back(k);
      }
    }
    std::sort(rev_keys.begin(), rev_keys.end());

    Bytes buf;
    append_u32(buf, static_cast<std::uint32_t>(active.size()));
    for (const auto& [k, dig] : active) {
      buf.insert(buf.end(), k.begin(), k.end());
      buf.insert(buf.end(), dig.begin(), dig.end());
    }
    append_u32(buf, static_cast<std::uint32_t>(rev_keys.size()));
    for (const auto& k : rev_keys) {
      buf.insert(buf.end(), k.begin(), k.end());
    }
    return crypto::sha256(buf);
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

  auto auth_key = crypto::SigningKey::generate();
  auto seed = auth_key.export_seed();
  write_atomic(root / "authority.key", seed.view(), /*secret_mode=*/true);
  auto vk = auth_key.export_public();
  write_atomic(root / "authority.pub", vk);

  auto impl = std::make_unique<Impl>(std::move(auth_key));
  impl->root = root;
  impl->operator_id = operator_id;
  impl->authority_vk = std::move(vk);
  impl->persist_seq();
  return Directory{std::move(impl)};
}

Directory Directory::open(const std::filesystem::path& root, NodeId operator_id) {
  need(std::filesystem::exists(root / "operator.id"), "directory missing");
  auto stored = read_bounded(root / "operator.id", 64);
  need(stored.size() == 32 && CRYPTO_memcmp(stored.data(), operator_id.data(), 32) == 0,
       "operator mismatch");
  auto seed = read_bounded(root / "authority.key", 64);
  auto auth_key = crypto::SigningKey::import_seed(seed);
  auto vk = auth_key.export_public();
  auto stored_vk = read_bounded(root / "authority.pub", 4096);
  need(stored_vk.size() == vk.size() && CRYPTO_memcmp(stored_vk.data(), vk.data(), vk.size()) == 0,
       "authority verify key mismatch");

  auto impl = std::make_unique<Impl>(std::move(auth_key));
  impl->root = root;
  impl->operator_id = operator_id;
  impl->authority_vk = std::move(vk);

  if (std::filesystem::exists(impl->seq_path())) {
    auto seq_b = read_bounded(impl->seq_path(), 16);
    need(seq_b.size() == 8, "checkpoint seq size");
    impl->checkpoint_seq = read_u64(seq_b, 0);
  }
  if (std::filesystem::exists(impl->revoked_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->revoked_dir())) {
      if (entry.is_regular_file()) {
        impl->revoked[entry.path().stem().string()] = true;
      }
    }
  }
  if (std::filesystem::exists(impl->nodes_dir())) {
    for (const auto& entry : std::filesystem::directory_iterator(impl->nodes_dir())) {
      if (!entry.is_regular_file() || entry.path().extension() != ".desc") {
        continue;
      }
      auto wire = read_bounded(entry.path(), kMaxDescriptorFileBytes);
      auto desc = decode_descriptor_wire(wire);
      need(verify_descriptor_offline(desc, impl->authority_vk, operator_id),
           "unauthenticated or tampered stored descriptor");
      const auto k = hex(desc.id);
      if (!impl->revoked.contains(k)) {
        impl->nodes[k] = std::move(desc);
      }
    }
  }
  return Directory{std::move(impl)};
}

const NodeId& Directory::operator_id() const noexcept { return impl_->operator_id; }
Bytes Directory::authority_verify_key() const { return impl_->authority_vk; }
void Directory::set_clock(std::uint64_t now) noexcept { impl_->now = now; }
const AdmissionPolicy& Directory::admission() const noexcept { return impl_->policy; }

NodeDescriptor Directory::provision(crypto::SigningKey& node_key, std::uint8_t roles,
                                    std::uint64_t ttl, Limits limits) {
  need(roles != 0 && (roles & ~kValidRolesMask) == 0 && ttl > 0, "provision params");
  need(!impl_->policy.permissionless && !impl_->policy.allow_anonymous, "admission policy");
  NodeDescriptor desc{};
  desc.verify_key = node_key.export_public();
  need(desc.verify_key.size() == 1952 &&
           CRYPTO_memcmp(desc.verify_key.data(), impl_->authority_vk.data(), 1952) != 0,
       "node key must be distinct from authority key");
  desc.id = crypto::sha256(desc.verify_key);
  desc.operator_id = impl_->operator_id;
  desc.network_profile = kControlledDevProfile;
  const auto key_hex = hex(desc.id);
  auto it = impl_->nodes.find(key_hex);
  desc.revision = (it != impl_->nodes.end()) ? (it->second.revision + 1) : 1;
  desc.roles = roles;
  desc.not_before = impl_->now;
  need(impl_->now <= UINT64_MAX - ttl, "ttl");
  desc.not_after = impl_->now + ttl;
  desc.limits = limits;

  const auto body = encode_descriptor_body(desc);
  desc.node_signature = node_key.sign(body, kNodePopContext);
  const auto auth_msg = authority_signing_input(desc);
  desc.authority_signature = impl_->authority_key.sign(auth_msg, kAuthorityContext);

  impl_->persist_desc(desc);
  impl_->nodes[key_hex] = desc;
  impl_->revoked.erase(key_hex);
  std::error_code ec;
  std::filesystem::remove(impl_->revoked_dir() / (key_hex + ".rev"), ec);
  return desc;
}

void Directory::publish_authorized(const NodeDescriptor& desc) {
  if (!verify_descriptor_offline(desc, impl_->authority_vk, impl_->operator_id)) {
    throw Denied("descriptor failed independent authority verification");
  }
  const auto key_hex = hex(desc.id);
  if (impl_->revoked.contains(key_hex)) {
    throw Denied("node is revoked");
  }
  auto it = impl_->nodes.find(key_hex);
  if (it != impl_->nodes.end() && desc.revision <= it->second.revision) {
    throw Denied("stale descriptor revision");
  }
  impl_->persist_desc(desc);
  impl_->nodes[key_hex] = desc;
}

std::optional<NodeDescriptor> Directory::lookup(const NodeId& id) const {
  const auto k = hex(id);
  if (impl_->revoked.contains(k)) {
    return std::nullopt;
  }
  auto it = impl_->nodes.find(k);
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
  for (const auto& [k, desc] : impl_->nodes) {
    if (!impl_->revoked.contains(k)) {
      out.push_back(desc);
    }
  }
  return out;
}

DirectoryCheckpoint Directory::sign_checkpoint(std::uint64_t ttl) {
  need(ttl > 0 && impl_->now <= UINT64_MAX - ttl, "checkpoint ttl");
  ++impl_->checkpoint_seq;
  impl_->persist_seq();

  DirectoryCheckpoint cp{};
  cp.sequence = impl_->checkpoint_seq;
  cp.issued_at = impl_->now;
  cp.expires_at = impl_->now + ttl;
  cp.operator_id = impl_->operator_id;
  cp.state_digest = impl_->compute_state_digest();
  cp.authority_signature = impl_->authority_key.sign(encode_checkpoint_body(cp), kCheckpointContext);
  return cp;
}

bool Directory::verify_published(const NodeDescriptor& desc) const {
  if (impl_->revoked.contains(hex(desc.id))) {
    return false;
  }
  return verify_descriptor_offline(desc, impl_->authority_vk, impl_->operator_id);
}

}  // namespace sealed::network
